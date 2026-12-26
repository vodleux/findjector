use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Deserialize;

use crate::fsio;
use crate::intel::distro::Family;
use crate::intel::version::VersionScheme;
use crate::messages;

const BUILTIN: [(&str, &str); 7] = [
    ("servers.toml", include_str!("../../rules/servers.toml")),
    ("cms.toml", include_str!("../../rules/cms.toml")),
    (
        "frameworks.toml",
        include_str!("../../rules/frameworks.toml"),
    ),
    (
        "javascript.toml",
        include_str!("../../rules/javascript.toml"),
    ),
    (
        "applications.toml",
        include_str!("../../rules/applications.toml"),
    ),
    ("edge.toml", include_str!("../../rules/edge.toml")),
    ("services.toml", include_str!("../../rules/services.toml")),
];

const MAX_RULE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_RULE_FILES: usize = 64;
const MAX_ENTRIES_PER_FILE: usize = 4_000;
const MAX_PATTERN_BYTES: usize = 512;
const MAX_NAME_CHARS: usize = 80;
const MAX_NOTE_CHARS: usize = 300;
const MAX_OSV_NAME_CHARS: usize = 128;
const MAX_ID_CHARS: usize = 48;
const MAX_KEY_CHARS: usize = 64;
const MAX_PROBE_PATH_CHARS: usize = 200;
const MAX_SOURCE_PACKAGES: usize = 4;
const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const REGEX_SET_SIZE_LIMIT: usize = 64 * 1024 * 1024;
const MAX_VERSION_GROUP: usize = 9;
const MIN_EXACT_COMPONENTS: usize = 1;
const MAX_EXACT_COMPONENTS: usize = 4;
const DEFAULT_EXACT_COMPONENTS: usize = 3;
const MAJOR_MARK: &str = "{major}";
const MINOR_MARK: &str = "{minor}";
const DISTRO_PATTERN: &str = r"(?i)\b(?:ubuntu|debian|deb\d+u\d+|centos|red ?hat|rhel|el(?:[6-9]|1\d)|fedora|open ?suse|suse|sles|amzn|amazon|alpine|raspbian|rocky|almalinux|oracle ?linux)\b|[.~+-](?:el(?:[6-9]|1\d)(?:_\d+)?|fc\d+|amzn\d*|deb\d+u?\d*|\d*ubuntu\d*|fips)\b";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub file: String,
    pub detail: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&messages::rule_file_invalid(&self.file, &self.detail))
    }
}

impl std::error::Error for RuleError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Header,
    Cookie,
    Meta,
    Body,
    Script,
    Url,
    Javascript,
    Greeting,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Meta => "meta_generator",
            Self::Body => "body",
            Self::Script => "script_src",
            Self::Url => "url",
            Self::Javascript => "javascript",
            Self::Greeting => "greeting",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SchemeDef {
    #[default]
    Generic,
    Openssl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeWhen {
    #[default]
    Detected,
    Always,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    product: Vec<ProductDef>,
    #[serde(default)]
    rule: Vec<RuleDef>,
    #[serde(default)]
    probe: Vec<ProbeDef>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum Names {
    #[default]
    None,
    One(String),
    Several(Vec<String>),
}

impl Names {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::One(name) => vec![name],
            Self::Several(names) => names,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductDef {
    id: String,
    name: String,
    category: String,
    #[serde(default)]
    cpe: Vec<String>,
    #[serde(default)]
    osv: Vec<String>,
    eol: Option<String>,
    #[serde(default)]
    source_package: Names,
    rpm_package: Option<String>,
    #[serde(default)]
    scheme: SchemeDef,
    exact_components: Option<usize>,
    version_note: Option<String>,
    #[serde(default)]
    hosted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDef {
    product: String,
    kind: RuleKind,
    key: Option<String>,
    pattern: String,
    version: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeDef {
    product: String,
    path: String,
    pattern: String,
    version: Option<usize>,
    #[serde(default)]
    when: ProbeWhen,
}

#[derive(Debug, Clone)]
pub struct Product {
    pub id: String,
    pub name: String,
    pub category: String,
    pub cpes: Vec<(String, String)>,
    pub osv: Vec<(String, String)>,
    pub eol: Option<String>,
    pub source_packages: Vec<String>,
    pub rpm_package: Option<String>,
    pub scheme: VersionScheme,
    pub exact_components: usize,
    pub version_note: Option<String>,
    pub hosted: bool,
}

fn fill_template(template: &str, version: &str) -> Option<String> {
    let mut parts = version.split('.');
    let mut number = || {
        parts
            .next()
            .filter(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    };
    let (major, minor) = (number(), number());
    let mut name = template.to_owned();
    for (mark, value) in [(MAJOR_MARK, major), (MINOR_MARK, minor)] {
        if name.contains(mark) {
            name = name.replace(mark, value?);
        }
    }
    Some(name)
}

impl Product {
    pub fn source_packages(&self, version: &str) -> Vec<String> {
        self.source_packages
            .iter()
            .filter_map(|template| fill_template(template, version))
            .collect()
    }

    pub fn packages(&self, family: Family, version: &str) -> Vec<String> {
        if family.publisher() == Family::RedHat {
            self.rpm_package.iter().cloned().collect()
        } else {
            self.source_packages(version)
        }
    }

    pub fn is_exact_version(&self, version: &str) -> bool {
        crate::intel::version::Version::parse(version, self.scheme)
            .is_some_and(|parsed| parsed.component_count() >= self.exact_components)
    }
}

#[derive(Debug)]
pub struct Rule {
    pub product: usize,
    pub kind: RuleKind,
    pub key: Option<String>,
    pub regex: Regex,
    pub version: Option<usize>,
}

#[derive(Debug)]
pub struct Probe {
    pub product: usize,
    pub path: String,
    pub regex: Regex,
    pub version: Option<usize>,
    pub when: ProbeWhen,
}

#[derive(Debug)]
pub struct RuleGroup {
    pub rules: Vec<Rule>,
    pub set: Option<RegexSet>,
}

impl RuleGroup {
    fn build(rules: Vec<Rule>) -> Result<Self, String> {
        if rules.is_empty() {
            return Ok(Self { rules, set: None });
        }
        let set = RegexSetBuilder::new(rules.iter().map(|rule| rule.regex.as_str()))
            .size_limit(REGEX_SET_SIZE_LIMIT)
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            rules,
            set: Some(set),
        })
    }

    pub fn matching<'a>(&'a self, text: &str) -> Vec<&'a Rule> {
        let Some(set) = &self.set else {
            return Vec::new();
        };
        set.matches(text)
            .into_iter()
            .filter_map(|index| self.rules.get(index))
            .collect()
    }
}

#[derive(Debug)]
pub struct RuleSet {
    pub products: Vec<Product>,
    index: BTreeMap<String, usize>,
    pub keyed: BTreeMap<(RuleKind, String), Vec<Rule>>,
    pub body: RuleGroup,
    pub javascript: RuleGroup,
    pub script: RuleGroup,
    pub url: RuleGroup,
    pub meta: RuleGroup,
    pub cookie: RuleGroup,
    pub probes: Vec<Probe>,
    pub distro: Regex,
    pub sources: Vec<String>,
}

impl RuleSet {
    pub fn product(&self, index: usize) -> Option<&Product> {
        self.products.get(index)
    }

    pub fn find(&self, id: &str) -> Option<usize> {
        self.index.get(id).copied()
    }

    fn keyed_rules(&self, kind: RuleKind, key: &str) -> &[Rule] {
        self.keyed
            .get(&(kind, key.to_ascii_lowercase()))
            .map_or(&[], Vec::as_slice)
    }

    pub fn header_rules(&self, name: &str) -> &[Rule] {
        self.keyed_rules(RuleKind::Header, name)
    }

    pub fn greeting_rules(&self, service: &str) -> &[Rule] {
        self.keyed_rules(RuleKind::Greeting, service)
    }

    pub fn rule_count(&self) -> usize {
        let keyed: usize = self.keyed.values().map(Vec::len).sum();
        [
            &self.body,
            &self.javascript,
            &self.script,
            &self.url,
            &self.meta,
            &self.cookie,
        ]
        .iter()
        .map(|group| group.rules.len())
        .fold(keyed, usize::saturating_add)
    }
}

struct Builder {
    products: Vec<Product>,
    index: BTreeMap<String, usize>,
    pending_rules: Vec<(String, RuleDef, String)>,
    pending_probes: Vec<(String, ProbeDef, String)>,
    sources: Vec<String>,
}

fn invalid(file: &str, detail: impl Into<String>) -> RuleError {
    RuleError {
        file: file.to_owned(),
        detail: detail.into(),
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && id
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
}

fn parse_osv_pair(text: &str) -> Option<(String, String)> {
    let (ecosystem, name) = text.split_once(':')?;
    let valid_name = !name.is_empty()
        && name.len() <= MAX_OSV_NAME_CHARS
        && name.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '@' | '/' | '.' | '_' | '-' | ':')
        });
    (crate::intel::osv::is_valid_ecosystem(ecosystem) && valid_name)
        .then(|| (ecosystem.to_owned(), name.to_owned()))
}

fn valid_source_package(template: &str) -> bool {
    let plain = template.replace(MAJOR_MARK, "0").replace(MINOR_MARK, "0");
    template.len() <= MAX_ID_CHARS
        && plain.starts_with(|ch: char| ch.is_ascii_lowercase())
        && plain.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '+' | '-')
        })
}

fn valid_rpm_package(name: &str) -> bool {
    !name.contains('{') && valid_source_package(&name.replace('_', "-"))
}

fn valid_label(text: &str) -> bool {
    let count = text.chars().count();
    count > 0 && count <= MAX_NAME_CHARS && text.chars().all(|ch| !ch.is_control())
}

fn valid_cpe_part(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_ID_CHARS
        && text.chars().all(|ch| {
            ch.is_ascii_lowercase()
                || ch.is_ascii_digit()
                || matches!(ch, '_' | '-' | '.' | '!' | '+' | '~')
        })
}

pub fn parse_cpe_pair(text: &str) -> Option<(String, String)> {
    let (vendor, product) = text.split_once(':')?;
    (valid_cpe_part(vendor) && valid_cpe_part(product))
        .then(|| (vendor.to_owned(), product.to_owned()))
}

fn valid_probe_path(path: &str) -> bool {
    path.starts_with('/')
        && path.chars().count() <= MAX_PROBE_PATH_CHARS
        && !path.contains("..")
        && !path.contains("//")
        && !path.contains('#')
        && path
            .chars()
            .all(|ch| ch.is_ascii_graphic() && !matches!(ch, '\\' | '"' | '<' | '>'))
}

fn compile(pattern: &str) -> Result<Regex, String> {
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
        return Err(messages::RULE_PATTERN_LENGTH.to_owned());
    }
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|error| error.to_string())
}

fn check_group(regex: &Regex, group: Option<usize>) -> Result<(), String> {
    match group {
        Some(index) if index == 0 || index > MAX_VERSION_GROUP => {
            Err(messages::RULE_VERSION_GROUP.to_owned())
        }
        Some(index) if index >= regex.captures_len() => {
            Err(messages::RULE_VERSION_GROUP.to_owned())
        }
        _ => Ok(()),
    }
}

impl Builder {
    fn new() -> Self {
        Self {
            products: Vec::new(),
            index: BTreeMap::new(),
            pending_rules: Vec::new(),
            pending_probes: Vec::new(),
            sources: Vec::new(),
        }
    }

    fn add_text(&mut self, file: &str, text: &str) -> Result<(), RuleError> {
        let parsed: RuleFile =
            toml::from_str(text).map_err(|error| invalid(file, error.message()))?;
        let entries = parsed
            .product
            .len()
            .saturating_add(parsed.rule.len())
            .saturating_add(parsed.probe.len());
        if entries > MAX_ENTRIES_PER_FILE {
            return Err(invalid(file, messages::RULE_TOO_MANY_ENTRIES));
        }
        for product in parsed.product {
            self.add_product(file, product)?;
        }
        for rule in parsed.rule {
            self.pending_rules
                .push((file.to_owned(), rule, file.to_owned()));
        }
        for probe in parsed.probe {
            self.pending_probes
                .push((file.to_owned(), probe, file.to_owned()));
        }
        self.sources.push(file.to_owned());
        Ok(())
    }

    fn add_product(&mut self, file: &str, product: ProductDef) -> Result<(), RuleError> {
        if !valid_id(&product.id) {
            return Err(invalid(file, messages::rule_bad_id(&product.id)));
        }
        if self.index.contains_key(&product.id) {
            return Err(invalid(file, messages::rule_duplicate_product(&product.id)));
        }
        if !valid_label(&product.name) || !valid_id(&product.category) {
            return Err(invalid(file, messages::rule_bad_label(&product.id)));
        }
        let mut cpes = Vec::with_capacity(product.cpe.len());
        for text in &product.cpe {
            let pair =
                parse_cpe_pair(text).ok_or_else(|| invalid(file, messages::rule_bad_cpe(text)))?;
            cpes.push(pair);
        }
        let mut osv = Vec::with_capacity(product.osv.len());
        for text in &product.osv {
            let pair =
                parse_osv_pair(text).ok_or_else(|| invalid(file, messages::rule_bad_osv(text)))?;
            osv.push(pair);
        }
        if let Some(slug) = &product.eol
            && !valid_id(slug)
        {
            return Err(invalid(file, messages::rule_bad_id(slug)));
        }
        let source_packages = product.source_package.into_vec();
        if source_packages.len() > MAX_SOURCE_PACKAGES {
            return Err(invalid(file, messages::RULE_TOO_MANY_PACKAGES));
        }
        if let Some(template) = source_packages
            .iter()
            .find(|template| !valid_source_package(template))
        {
            return Err(invalid(file, messages::rule_bad_source_package(template)));
        }
        if let Some(name) = product
            .rpm_package
            .as_ref()
            .filter(|name| !valid_rpm_package(name))
        {
            return Err(invalid(file, messages::rule_bad_source_package(name)));
        }
        if let Some(note) = &product.version_note
            && (note.chars().count() > MAX_NOTE_CHARS || note.chars().any(char::is_control))
        {
            return Err(invalid(file, messages::rule_bad_label(&product.id)));
        }
        let exact_components = product.exact_components.unwrap_or(DEFAULT_EXACT_COMPONENTS);
        if !(MIN_EXACT_COMPONENTS..=MAX_EXACT_COMPONENTS).contains(&exact_components) {
            return Err(invalid(file, messages::RULE_EXACT_COMPONENTS));
        }
        let scheme = match product.scheme {
            SchemeDef::Generic => VersionScheme::Generic,
            SchemeDef::Openssl => VersionScheme::OpenSslLetter,
        };
        let position = self.products.len();
        self.index.insert(product.id.clone(), position);
        self.products.push(Product {
            id: product.id,
            name: product.name,
            category: product.category,
            cpes,
            osv,
            eol: product.eol,
            source_packages,
            rpm_package: product.rpm_package,
            scheme,
            exact_components,
            version_note: product.version_note,
            hosted: product.hosted,
        });
        Ok(())
    }

    fn finish(self) -> Result<RuleSet, RuleError> {
        let mut keyed: BTreeMap<(RuleKind, String), Vec<Rule>> = BTreeMap::new();
        let mut grouped: BTreeMap<u8, Vec<Rule>> = BTreeMap::new();
        for (file, definition, _) in self.pending_rules {
            let product = *self.index.get(&definition.product).ok_or_else(|| {
                invalid(&file, messages::rule_unknown_product(&definition.product))
            })?;
            let regex = compile(&definition.pattern).map_err(|detail| invalid(&file, detail))?;
            check_group(&regex, definition.version).map_err(|detail| invalid(&file, detail))?;
            let key = definition.key.map(|key| key.to_ascii_lowercase());
            if let Some(key) = &key
                && (key.is_empty()
                    || key.chars().count() > MAX_KEY_CHARS
                    || !key
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')))
            {
                return Err(invalid(&file, messages::rule_bad_key(key)));
            }
            let rule = Rule {
                product,
                kind: definition.kind,
                key: key.clone(),
                regex,
                version: definition.version,
            };
            match (definition.kind, key) {
                (kind @ (RuleKind::Header | RuleKind::Greeting), Some(name)) => {
                    keyed.entry((kind, name)).or_default().push(rule);
                }
                (RuleKind::Header, None) => {
                    return Err(invalid(&file, messages::RULE_HEADER_NEEDS_KEY));
                }
                (RuleKind::Greeting, None) => {
                    return Err(invalid(&file, messages::RULE_GREETING_NEEDS_KEY));
                }
                (kind, _) => {
                    let slot = match kind {
                        RuleKind::Body => 0,
                        RuleKind::Javascript => 1,
                        RuleKind::Script => 2,
                        RuleKind::Url => 3,
                        RuleKind::Meta => 4,
                        RuleKind::Cookie | RuleKind::Header | RuleKind::Greeting => 5,
                    };
                    grouped.entry(slot).or_default().push(rule);
                }
            }
        }
        let mut probes = Vec::new();
        let mut seen_probes: BTreeSet<(usize, String)> = BTreeSet::new();
        for (file, definition, _) in self.pending_probes {
            let product = *self.index.get(&definition.product).ok_or_else(|| {
                invalid(&file, messages::rule_unknown_product(&definition.product))
            })?;
            if !valid_probe_path(&definition.path) {
                return Err(invalid(
                    &file,
                    messages::rule_bad_probe_path(&definition.path),
                ));
            }
            let regex = compile(&definition.pattern).map_err(|detail| invalid(&file, detail))?;
            check_group(&regex, definition.version).map_err(|detail| invalid(&file, detail))?;
            if seen_probes.insert((product, definition.path.clone())) {
                probes.push(Probe {
                    product,
                    path: definition.path,
                    regex,
                    version: definition.version,
                    when: definition.when,
                });
            }
        }
        let mut take = |slot: u8| -> Result<RuleGroup, RuleError> {
            RuleGroup::build(grouped.remove(&slot).unwrap_or_default())
                .map_err(|detail| invalid("ruleset", detail))
        };
        let body = take(0)?;
        let javascript = take(1)?;
        let script = take(2)?;
        let url = take(3)?;
        let meta = take(4)?;
        let cookie = take(5)?;
        let distro = compile(DISTRO_PATTERN).map_err(|detail| invalid("ruleset", detail))?;
        Ok(RuleSet {
            products: self.products,
            index: self.index,
            keyed,
            body,
            javascript,
            script,
            url,
            meta,
            cookie,
            probes,
            distro,
            sources: self.sources,
        })
    }
}

fn collect_rule_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>, RuleError> {
    let mut files = Vec::new();
    for path in paths {
        let display = path.display().to_string();
        if path.is_dir() {
            let entries =
                std::fs::read_dir(path).map_err(|error| invalid(&display, error.to_string()))?;
            let mut found: Vec<PathBuf> = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|error| invalid(&display, error.to_string()))?;
                let file_type = entry
                    .file_type()
                    .map_err(|error| invalid(&display, error.to_string()))?;
                let candidate = entry.path();
                if file_type.is_file()
                    && candidate
                        .extension()
                        .is_some_and(|extension| extension == "toml")
                {
                    found.push(candidate);
                }
            }
            found.sort();
            files.extend(found);
        } else {
            files.push(path.clone());
        }
        if files.len() > MAX_RULE_FILES {
            return Err(invalid(&display, messages::RULE_TOO_MANY_FILES));
        }
    }
    Ok(files)
}

fn read_rule_file(path: &Path) -> Result<String, RuleError> {
    let display = path.display().to_string();
    let bytes = fsio::read_bounded(path, MAX_RULE_FILE_BYTES)
        .map_err(|error| invalid(&display, error.to_string()))?;
    String::from_utf8(bytes).map_err(|error| invalid(&display, error.to_string()))
}

pub fn load(extra: &[PathBuf]) -> Result<RuleSet, RuleError> {
    let mut builder = Builder::new();
    for (name, text) in BUILTIN {
        builder.add_text(&format!("builtin:{name}"), text)?;
    }
    for path in collect_rule_paths(extra)? {
        let text = read_rule_file(&path)?;
        builder.add_text(&path.display().to_string(), &text)?;
    }
    builder.finish()
}

pub fn builtin() -> Result<RuleSet, RuleError> {
    load(&[])
}

pub fn validate_text(name: &str, text: &str) -> Result<RuleSet, RuleError> {
    let mut builder = Builder::new();
    for (builtin_name, builtin_text) in BUILTIN {
        builder.add_text(&format!("builtin:{builtin_name}"), builtin_text)?;
    }
    builder.add_text(name, text)?;
    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile_and_reference_known_products() {
        let rules = builtin().unwrap();
        assert!(rules.products.len() >= 40, "{}", rules.products.len());
        assert!(rules.rule_count() >= 80, "{}", rules.rule_count());
        assert!(rules.find("php").is_some());
        assert!(rules.find("wordpress").is_some());
        assert!(rules.find("cloudflare").is_some());
    }

    #[test]
    fn every_builtin_product_has_at_least_one_signal() {
        let rules = builtin().unwrap();
        let mut covered: BTreeSet<usize> = BTreeSet::new();
        for list in rules.keyed.values() {
            covered.extend(list.iter().map(|rule| rule.product));
        }
        for group in [
            &rules.body,
            &rules.javascript,
            &rules.script,
            &rules.url,
            &rules.meta,
            &rules.cookie,
        ] {
            covered.extend(group.rules.iter().map(|rule| rule.product));
        }
        for (index, product) in rules.products.iter().enumerate() {
            assert!(covered.contains(&index), "{} has no rule", product.id);
        }
    }

    #[test]
    fn external_rules_extend_the_builtin_set() {
        let text = r#"
[[product]]
id = "acme_portal"
name = "Acme Portal"
category = "application"

[[rule]]
product = "acme_portal"
kind = "header"
key = "X-Acme-Version"
pattern = '^(\d+\.\d+\.\d+)$'
version = 1
"#;
        let rules = validate_text("acme.toml", text).unwrap();
        let index = rules.find("acme_portal").unwrap();
        assert_eq!(rules.header_rules("x-acme-version").len(), 1);
        assert_eq!(rules.product(index).unwrap().name, "Acme Portal");
    }

    #[test]
    fn invalid_rules_are_rejected_with_the_file_name() {
        let cases = [
            "[[rule]]\nproduct = \"missing\"\nkind = \"body\"\npattern = \"x\"\n",
            "[[product]]\nid = \"Bad Id\"\nname = \"x\"\ncategory = \"server\"\n",
            "[[product]]\nid = \"php\"\nname = \"dup\"\ncategory = \"language\"\n",
            "[[rule]]\nproduct = \"php\"\nkind = \"body\"\npattern = \"(\"\n",
            "[[rule]]\nproduct = \"php\"\nkind = \"body\"\npattern = \"(x)\"\nversion = 2\n",
            "[[rule]]\nproduct = \"php\"\nkind = \"header\"\npattern = \"x\"\n",
            "[[probe]]\nproduct = \"php\"\npath = \"../etc/passwd\"\npattern = \"x\"\n",
            "[[probe]]\nproduct = \"php\"\npath = \"http://evil.test/\"\npattern = \"x\"\n",
            "[[product]]\nid = \"z\"\nname = \"z\"\ncategory = \"server\"\ncpe = [\"bad\"]\n",
            "unknown = 1\n",
        ];
        for text in cases {
            let error = validate_text("custom.toml", text).unwrap_err();
            assert_eq!(error.file, "custom.toml", "{text}");
        }
    }

    #[test]
    fn oversized_patterns_are_rejected() {
        let pattern = "a".repeat(MAX_PATTERN_BYTES.saturating_add(1));
        let text =
            format!("[[rule]]\nproduct = \"php\"\nkind = \"body\"\npattern = \"{pattern}\"\n");
        assert!(validate_text("big.toml", &text).is_err());
        let explosive =
            "[[rule]]\nproduct = \"php\"\nkind = \"body\"\npattern = '(\\w{1000}){1000}'\n";
        assert!(validate_text("big.toml", explosive).is_err());
    }

    #[test]
    fn distribution_markers_are_recognised() {
        let rules = builtin().unwrap();
        for banner in [
            "Apache/2.4.41 (Ubuntu)",
            "nginx/1.18.0 (Debian)",
            "PHP/7.4.3-4ubuntu2.19",
            "OpenSSL/1.0.2k-fips el7",
            "OpenSSL/1.0.2k-fips",
            "Apache/2.4.37 (Rocky Linux)",
            "PHP/7.2.24-0ubuntu0.18.04.17",
            "nginx/1.26.1.el10",
            "openssl-3.0.0-1.el10_1",
            "Apache/2.4.62 (OracleLinux)",
            "httpd/2.4.62-1.amzn2023",
            "Apache/2.4.58 (openSUSE)",
            "nginx/1.24.0-2.fc39",
        ] {
            assert!(rules.distro.is_match(banner), "{banner}");
        }
        for banner in [
            "Apache/2.4.58 (Unix)",
            "nginx/1.25.3",
            "PHP/8.3.1",
            "Apache/2.4.58 (Win64)",
            "jquery.helper-1.2.js",
        ] {
            assert!(!rules.distro.is_match(banner), "{banner}");
        }
    }

    #[test]
    fn source_packages_are_filled_in_from_the_version() {
        let rules = builtin().unwrap();
        let package = |id: &str, version: &str| {
            rules
                .product(rules.find(id).unwrap())
                .unwrap()
                .source_packages(version)
                .join(" ")
        };
        for (id, version, expected) in [
            ("php", "8.1.2", "php8.1"),
            ("tomcat", "9.0.58", "tomcat9"),
            ("apache_httpd", "2.4.52", "apache2"),
            ("openssl", "1.1.1f", "openssl"),
            ("mariadb", "10.6.18", "mariadb mariadb-10.6"),
            ("php", "8", ""),
            ("php", "x.1", ""),
            ("iis", "10.0", ""),
        ] {
            assert_eq!(package(id, version), expected, "{id} {version}");
        }
        for (template, valid) in [
            ("php{major}.{minor}", true),
            ("libapache2-mod-perl2", true),
            ("{major}", false),
            ("Apache2", false),
            ("a/b", false),
            ("", false),
            ("a{patch}", false),
        ] {
            assert_eq!(valid_source_package(template), valid, "{template}");
        }
        let text = "[[product]]\nid = \"demo\"\nname = \"Demo\"\ncategory = \"cms\"\nsource_package = \"../x\"\n";
        let mut builder = Builder::new();
        assert!(builder.add_text("demo.toml", text).is_err());
        let many = text.replace("\"../x\"", "[\"a1\", \"b1\", \"c1\", \"d1\", \"e1\"]");
        assert!(Builder::new().add_text("demo.toml", &many).is_err());
    }

    #[test]
    fn greeting_rules_need_the_name_of_a_service() {
        let product = "[[product]]\nid = \"demo\"\nname = \"Demo\"\ncategory = \"cms\"\n";
        let rule = "[[rule]]\nproduct = \"demo\"\nkind = \"greeting\"\npattern = 'x'\n";
        let load = |text: String| {
            let mut builder = Builder::new();
            builder.add_text("demo.toml", &text)?;
            builder.finish()
        };
        assert!(load(format!("{product}{rule}")).is_err());
        let rules = load(format!("{product}{rule}key = \"SSH\"\n")).unwrap();
        assert_eq!(rules.greeting_rules("ssh").len(), 1);
        assert!(rules.greeting_rules("ftp").is_empty());
        assert!(rules.header_rules("ssh").is_empty());
    }
}
