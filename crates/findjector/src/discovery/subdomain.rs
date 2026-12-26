use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use serde::Deserialize;
use tokio::task::JoinSet;
use url::Url;

use crate::cancel::Cancel;
use crate::config::SubdomainSettings;
use crate::messages;
use crate::net::HttpClient;
use crate::net::dns::{DnsError, DnsResolver, Resolution};
use crate::report::model::{
    Note, SubdomainRecord, SubdomainSection, SubdomainSource, WildcardInfo,
};
use crate::sanitize::SafeText;
use crate::scope::{self, Scope};

const STAGE: &str = "subdomain";
const WILDCARD_LABEL_LEN: usize = 14;
const MAX_NAMES_PER_SOURCE: usize = 20_000;

pub struct PassiveSources {
    pub client: Arc<HttpClient>,
    pub crtsh: Url,
    pub certspotter: Url,
    pub archive: Url,
}

pub struct SubdomainRequest {
    pub domain: String,
    pub scope: Scope,
    pub resolver: Arc<DnsResolver>,
    pub passive: Option<PassiveSources>,
    pub words: Arc<Vec<String>>,
    pub settings: SubdomainSettings,
    pub cancel: Cancel,
}

#[derive(Debug, Clone)]
pub struct ResolvedHost {
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub cname_chain: Vec<String>,
}

pub struct SubdomainOutcome {
    pub section: SubdomainSection,
    pub resolved: Vec<ResolvedHost>,
    pub archived: Vec<Url>,
    pub notes: Vec<Note>,
    pub expansion: Expansion,
}

#[derive(Debug, Deserialize)]
struct CrtShEntry {
    #[serde(default)]
    common_name: Option<String>,
    #[serde(default)]
    name_value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CertSpotterIssuance {
    #[serde(default)]
    id: serde_json::Value,
    #[serde(default)]
    dns_names: Vec<String>,
}

pub fn normalize_name(raw: &str, scope: &Scope) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    let without_wildcard = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    let name = scope::validate_hostname(without_wildcard).ok()?;
    scope.contains_host(&name).then_some(name)
}

pub fn parse_crtsh(body: &[u8], scope: &Scope) -> Result<BTreeSet<String>, String> {
    let entries: Vec<CrtShEntry> =
        serde_json::from_slice(body).map_err(|error| error.to_string())?;
    let mut names = BTreeSet::new();
    for entry in entries {
        let fields = [entry.common_name, entry.name_value];
        for field in fields.iter().flatten() {
            for line in field.lines() {
                if names.len() >= MAX_NAMES_PER_SOURCE {
                    return Ok(names);
                }
                if let Some(name) = normalize_name(line, scope) {
                    names.insert(name);
                }
            }
        }
    }
    Ok(names)
}

pub struct CertSpotterPage {
    pub names: BTreeSet<String>,
    pub last_id: Option<String>,
    pub issuances: usize,
}

pub fn parse_certspotter(body: &[u8], scope: &Scope) -> Result<CertSpotterPage, String> {
    let issuances: Vec<CertSpotterIssuance> =
        serde_json::from_slice(body).map_err(|error| error.to_string())?;
    let mut page = CertSpotterPage {
        names: BTreeSet::new(),
        last_id: None,
        issuances: issuances.len(),
    };
    for issuance in issuances {
        page.last_id = match &issuance.id {
            serde_json::Value::String(id) => Some(id.clone()),
            serde_json::Value::Number(id) => Some(id.to_string()),
            _ => page.last_id,
        };
        for raw in &issuance.dns_names {
            if page.names.len() >= MAX_NAMES_PER_SOURCE {
                break;
            }
            if let Some(name) = normalize_name(raw, scope) {
                page.names.insert(name);
            }
        }
    }
    Ok(page)
}

fn is_valid_cursor(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|ch| ch.is_ascii_alphanumeric())
}

async fn query_crtsh(
    sources: &PassiveSources,
    domain: &str,
    scope: &Scope,
) -> Result<BTreeSet<String>, String> {
    let mut url = sources.crtsh.clone();
    url.query_pairs_mut()
        .clear()
        .append_pair("q", &format!("%.{domain}"))
        .append_pair("output", "json");
    let response = sources
        .client
        .get(&url)
        .await
        .map_err(|error| error.to_string())?;
    if response.status != 200 {
        return Err(messages::source_http_status(response.status));
    }
    if response.truncated {
        return Err(messages::SOURCE_RESPONSE_TOO_LARGE.to_owned());
    }
    parse_crtsh(&response.body, scope)
}

async fn query_certspotter(
    sources: &PassiveSources,
    domain: &str,
    scope: &Scope,
    max_pages: usize,
    cancel: &Cancel,
) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    let mut cursor: Option<String> = None;
    for _ in 0..max_pages {
        if cancel.is_cancelled() {
            break;
        }
        let mut url = sources.certspotter.clone();
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .clear()
                .append_pair("domain", domain)
                .append_pair("include_subdomains", "true")
                .append_pair("expand", "dns_names");
            if let Some(after) = &cursor {
                pairs.append_pair("after", after);
            }
        }
        let response = sources
            .client
            .get(&url)
            .await
            .map_err(|error| error.to_string())?;
        if response.status != 200 {
            if names.is_empty() {
                return Err(messages::source_http_status(response.status));
            }
            break;
        }
        if response.truncated {
            return Err(messages::SOURCE_RESPONSE_TOO_LARGE.to_owned());
        }
        let page = parse_certspotter(&response.body, scope)?;
        names.extend(page.names);
        match page.last_id {
            Some(id) if page.issuances > 0 && is_valid_cursor(&id) => cursor = Some(id),
            _ => break,
        }
    }
    Ok(names)
}

fn random_label() -> String {
    (0..WILDCARD_LABEL_LEN)
        .map(|_| fastrand::lowercase())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Wildcard {
    addresses: BTreeSet<IpAddr>,
    rotating: bool,
}

impl Wildcard {
    fn from_probes(probes: &[Option<Vec<IpAddr>>]) -> Option<Self> {
        let mut shared: Option<BTreeSet<IpAddr>> = None;
        let mut all = BTreeSet::new();
        for probe in probes {
            let addresses: BTreeSet<IpAddr> = probe.as_ref()?.iter().copied().collect();
            if addresses.is_empty() {
                return None;
            }
            all.extend(addresses.iter().copied());
            shared = Some(match shared {
                None => addresses,
                Some(previous) => previous.intersection(&addresses).copied().collect(),
            });
        }
        shared.map(|addresses| Self {
            rotating: addresses.is_empty(),
            addresses: all,
        })
    }

    fn matches(&self, resolution: &Resolution) -> bool {
        !resolution.addresses.is_empty()
            && (self.rotating
                || resolution
                    .addresses
                    .iter()
                    .all(|address| self.addresses.contains(address)))
    }
}

async fn detect_wildcard(resolver: &DnsResolver, domain: &str, probes: usize) -> Option<Wildcard> {
    let mut results: Vec<Option<Vec<IpAddr>>> = Vec::with_capacity(probes);
    for _ in 0..probes.max(1) {
        let name = format!("{}.{domain}", random_label());
        results.push(
            resolver
                .resolve(&name)
                .await
                .ok()
                .map(|resolution| resolution.addresses),
        );
    }
    Wildcard::from_probes(&results)
}

type Lookup = (String, Result<Resolution, DnsError>);

async fn resolve_all(
    resolver: &Arc<DnsResolver>,
    names: Vec<String>,
    concurrency: usize,
    cancel: &Cancel,
) -> Vec<Lookup> {
    let mut results: Vec<Lookup> = Vec::with_capacity(names.len());
    let mut queue = names.into_iter();
    let mut in_flight: JoinSet<Lookup> = JoinSet::new();
    loop {
        while in_flight.len() < concurrency.max(1) && !cancel.is_cancelled() {
            let Some(name) = queue.next() else { break };
            let resolver = Arc::clone(resolver);
            in_flight.spawn(async move {
                let result = resolver.resolve(&name).await;
                (name, result)
            });
        }
        match in_flight.join_next().await {
            Some(Ok(lookup)) => results.push(lookup),
            Some(Err(_)) => {}
            None => break,
        }
    }
    results
}

type Candidates = BTreeMap<String, BTreeSet<SubdomainSource>>;

fn add_candidates(candidates: &mut Candidates, names: BTreeSet<String>, source: SubdomainSource) {
    for name in names {
        candidates.entry(name).or_default().insert(source);
    }
}

fn record_source_result(
    notes: &mut Vec<Note>,
    candidates: &mut Candidates,
    label: &str,
    source: SubdomainSource,
    result: Result<BTreeSet<String>, String>,
) {
    match result {
        Ok(names) => {
            notes.push(Note::info(
                STAGE,
                &messages::passive_source_result(label, names.len()),
            ));
            add_candidates(candidates, names, source);
        }
        Err(detail) => notes.push(Note::warning(
            STAGE,
            &messages::passive_source_failed(label, &detail),
        )),
    }
}

async fn collect_passive(
    sources: &PassiveSources,
    request: &SubdomainRequest,
    candidates: &mut Candidates,
    notes: &mut Vec<Note>,
) -> Vec<Url> {
    let crtsh = query_crtsh(sources, &request.domain, &request.scope).await;
    record_source_result(notes, candidates, "crt.sh", SubdomainSource::CrtSh, crtsh);
    let pages = request.settings.certspotter_max_pages;
    let certspotter = query_certspotter(
        sources,
        &request.domain,
        &request.scope,
        pages,
        &request.cancel,
    )
    .await;
    record_source_result(
        notes,
        candidates,
        "CertSpotter",
        SubdomainSource::CertSpotter,
        certspotter,
    );
    if request.cancel.is_cancelled() {
        return Vec::new();
    }
    match query_archive(
        sources,
        &request.domain,
        &request.scope,
        request.settings.max_archive_urls,
    )
    .await
    {
        Ok(urls) => {
            let names: BTreeSet<String> = urls
                .iter()
                .filter_map(|url| url.host_str().map(str::to_owned))
                .collect();
            record_source_result(
                notes,
                candidates,
                "Wayback Machine",
                SubdomainSource::Archive,
                Ok(names),
            );
            urls
        }
        Err(detail) => {
            record_source_result(
                notes,
                candidates,
                "Wayback Machine",
                SubdomainSource::Archive,
                Err(detail),
            );
            Vec::new()
        }
    }
}

pub fn parse_archive(body: &[u8], scope: &Scope, limit: usize) -> Result<Vec<Url>, String> {
    let rows: Vec<Vec<String>> = serde_json::from_slice(body).map_err(|error| error.to_string())?;
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    for row in rows {
        let Some(original) = row.first() else {
            continue;
        };
        if original == "original" {
            continue;
        }
        let Ok(mut url) = Url::parse(original.trim()) else {
            continue;
        };
        if url.set_port(None).is_err() || !scope.contains_url(&url) {
            continue;
        }
        url.set_fragment(None);
        let Some(host) = url.host_str() else {
            continue;
        };
        if normalize_name(host, scope).is_none() {
            continue;
        }
        if seen.insert(url.as_str().to_owned()) {
            urls.push(url);
            if urls.len() >= limit {
                break;
            }
        }
    }
    Ok(urls)
}

async fn query_archive(
    sources: &PassiveSources,
    domain: &str,
    scope: &Scope,
    limit: usize,
) -> Result<Vec<Url>, String> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut url = sources.archive.clone();
    url.query_pairs_mut()
        .clear()
        .append_pair("url", &format!("*.{domain}/*"))
        .append_pair("output", "json")
        .append_pair("fl", "original")
        .append_pair("collapse", "urlkey")
        .append_pair("filter", "statuscode:[23]..")
        .append_pair("limit", &limit.to_string());
    let response = sources
        .client
        .get(&url)
        .await
        .map_err(|error| error.to_string())?;
    if response.status != 200 {
        return Err(messages::source_http_status(response.status));
    }
    if response.truncated {
        return Err(messages::SOURCE_RESPONSE_TOO_LARGE.to_owned());
    }
    parse_archive(&response.body, scope, limit)
}

fn is_guess_source(source: SubdomainSource) -> bool {
    matches!(
        source,
        SubdomainSource::Wordlist | SubdomainSource::Permutation
    )
}

fn is_only_guessed(sources: &BTreeSet<SubdomainSource>) -> bool {
    sources.iter().all(|source| is_guess_source(*source))
}

fn keeps_unresolved(sources: &BTreeSet<SubdomainSource>) -> bool {
    sources.iter().any(|source| {
        matches!(
            source,
            SubdomainSource::Target
                | SubdomainSource::CrtSh
                | SubdomainSource::CertSpotter
                | SubdomainSource::Archive
                | SubdomainSource::Dns
                | SubdomainSource::Cname
        )
    })
}

fn resolved_record(
    name: &str,
    sources: BTreeSet<SubdomainSource>,
    resolution: &Resolution,
    wildcard_match: bool,
) -> SubdomainRecord {
    SubdomainRecord {
        name: SafeText::from_untrusted(name),
        sources: sources.into_iter().collect(),
        resolved: true,
        addresses: resolution
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect(),
        cname_chain: resolution
            .cname_chain
            .iter()
            .map(|alias| SafeText::from_untrusted(alias))
            .collect(),
        wildcard_match,
        live: false,
    }
}

fn unresolved_record(name: &str, sources: BTreeSet<SubdomainSource>) -> SubdomainRecord {
    SubdomainRecord {
        name: SafeText::from_untrusted(name),
        sources: sources.into_iter().collect(),
        resolved: false,
        addresses: Vec::new(),
        cname_chain: Vec::new(),
        wildcard_match: false,
        live: false,
    }
}

const PERMUTATION_WORDS: [&str; 16] = [
    "dev", "staging", "stage", "test", "qa", "uat", "beta", "demo", "admin", "api", "internal",
    "old", "new", "backup", "prod", "v2",
];

pub fn permutations(name: &str, domain: &str, limit: usize) -> Vec<String> {
    let Some(prefix) = name
        .strip_suffix(domain)
        .and_then(|rest| rest.strip_suffix('.'))
    else {
        return Vec::new();
    };
    let (first, rest) = prefix.split_once('.').unwrap_or((prefix, ""));
    if first.is_empty() || first.len() > 40 {
        return Vec::new();
    }
    let tail = if rest.is_empty() {
        domain.to_owned()
    } else {
        format!("{rest}.{domain}")
    };
    let mut out = BTreeSet::new();
    for word in PERMUTATION_WORDS {
        if first == word || first.split('-').any(|part| part == word) {
            continue;
        }
        out.insert(format!("{word}-{first}.{tail}"));
        out.insert(format!("{first}-{word}.{tail}"));
        out.insert(format!("{word}.{first}.{tail}"));
    }
    let digits: String = first
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect();
    if !digits.is_empty() && digits.len() <= 3 {
        let stem = first.trim_end_matches(|ch: char| ch.is_ascii_digit());
        let number: u32 = digits
            .chars()
            .rev()
            .collect::<String>()
            .parse()
            .unwrap_or(0);
        for next in [
            number.saturating_add(1),
            number.saturating_add(2),
            number.saturating_sub(1),
        ] {
            if next != number {
                out.insert(format!("{stem}{next}.{tail}"));
            }
        }
    }
    out.remove(name);
    out.into_iter().take(limit).collect()
}

pub struct Expansion {
    pub domain: String,
    pub scope: Scope,
    pub resolver: Arc<DnsResolver>,
    pub settings: SubdomainSettings,
    pub cancel: Cancel,
    wildcard: Option<Wildcard>,
    parent_wildcards: BTreeMap<String, Option<Wildcard>>,
    records: BTreeMap<String, SubdomainRecord>,
    resolved: BTreeMap<String, Vec<IpAddr>>,
    attempted: BTreeSet<String>,
    suppressed_names: BTreeSet<String>,
    suppressed: usize,
    dns_failures: usize,
    notes: Vec<Note>,
}

impl Expansion {
    pub fn new(request: &SubdomainRequest) -> Self {
        Self {
            domain: request.domain.clone(),
            scope: request.scope.clone(),
            resolver: Arc::clone(&request.resolver),
            settings: request.settings.clone(),
            cancel: request.cancel.clone(),
            wildcard: None,
            parent_wildcards: BTreeMap::new(),
            records: BTreeMap::new(),
            resolved: BTreeMap::new(),
            attempted: BTreeSet::new(),
            suppressed_names: BTreeSet::new(),
            suppressed: 0,
            dns_failures: 0,
            notes: Vec::new(),
        }
    }

    pub fn from_section(request: &SubdomainRequest, section: &SubdomainSection) -> Self {
        let mut expansion = Self::new(request);
        for record in &section.records {
            let name = record.name.as_str().to_owned();
            expansion.attempted.insert(name.clone());
            if record.resolved {
                let addresses = record
                    .addresses
                    .iter()
                    .filter_map(|text| text.parse().ok())
                    .collect();
                expansion.resolved.insert(name.clone(), addresses);
            }
            expansion.records.insert(name, record.clone());
        }
        expansion.wildcard = section.wildcard.as_ref().map(|info| Wildcard {
            addresses: info
                .addresses
                .iter()
                .filter_map(|text| text.parse().ok())
                .collect(),
            rotating: info.rotating,
        });
        expansion.suppressed = section
            .wildcard
            .as_ref()
            .map_or(0, |info| info.suppressed_candidates);
        expansion
    }

    fn wildcard_for(&self, name: &str) -> Option<&Wildcard> {
        let parent = name.split_once('.').map_or("", |(_, parent)| parent);
        if parent != self.domain
            && let Some(found) = self.parent_wildcards.get(parent)
        {
            return found.as_ref();
        }
        self.wildcard.as_ref()
    }

    fn known(&self, name: &str) -> bool {
        self.attempted.contains(name)
    }

    pub fn admits(&self, name: &str, sources: &BTreeSet<SubdomainSource>) -> bool {
        if self.records.contains_key(name) {
            return false;
        }
        !self.known(name) || (self.suppressed_names.contains(name) && !is_only_guessed(sources))
    }

    pub async fn resolve(&mut self, mut candidates: Candidates) -> Vec<String> {
        let mut added = Vec::new();
        for _ in 0..self.settings.cname_rounds.max(1) {
            for (name, sources) in std::mem::take(&mut candidates) {
                if let Some(record) = self.records.get_mut(&name) {
                    for source in sources {
                        if !record.sources.contains(&source) {
                            record.sources.push(source);
                            record.sources.sort();
                        }
                    }
                } else if self.attempted.len() < self.settings.max_candidates
                    || self.suppressed_names.contains(&name)
                {
                    candidates.insert(name, sources);
                }
            }
            let fresh: Candidates = candidates
                .into_iter()
                .filter(|(name, sources)| self.admits(name, sources))
                .collect();
            let mut readmitted = 0_usize;
            for name in fresh.keys() {
                if self.suppressed_names.remove(name) {
                    self.suppressed = self.suppressed.saturating_sub(1);
                    readmitted = readmitted.saturating_add(1);
                }
            }
            if fresh.is_empty() || self.cancel.is_cancelled() {
                break;
            }
            let room = self
                .settings
                .max_candidates
                .saturating_sub(self.attempted.len())
                .saturating_add(readmitted);
            if fresh.len() > room {
                self.notes.push(Note::warning(
                    STAGE,
                    &messages::subdomain_candidates_capped(
                        self.attempted.len().saturating_add(fresh.len()),
                        self.settings.max_candidates,
                    ),
                ));
            }
            let mut ordered: Vec<String> = fresh.keys().cloned().collect();
            ordered.sort_by_key(|name| {
                let only_guessed = fresh.get(name).is_some_and(is_only_guessed);
                (only_guessed, name.clone())
            });
            ordered.truncate(room);
            self.attempted.extend(ordered.iter().cloned());
            let lookups = resolve_all(
                &self.resolver,
                ordered,
                self.settings.dns_concurrency,
                &self.cancel,
            )
            .await;
            let mut next = Candidates::new();
            for (name, result) in lookups {
                let sources = fresh.get(&name).cloned().unwrap_or_default();
                if let Some(resolved) = self.absorb(&name, sources, result) {
                    for alias in resolved {
                        if !self.known(&alias) {
                            next.entry(alias)
                                .or_default()
                                .insert(SubdomainSource::Cname);
                        }
                    }
                    added.push(name);
                }
            }
            candidates = next;
        }
        added.sort();
        added
    }

    fn absorb(
        &mut self,
        name: &str,
        sources: BTreeSet<SubdomainSource>,
        result: Result<Resolution, DnsError>,
    ) -> Option<Vec<String>> {
        let only_guessed = is_only_guessed(&sources);
        match result {
            Ok(resolution) => {
                let wildcard_match = name != self.domain
                    && self
                        .wildcard_for(name)
                        .is_some_and(|wildcard| wildcard.matches(&resolution));
                if wildcard_match && only_guessed {
                    self.suppressed = self.suppressed.saturating_add(1);
                    self.suppressed_names.insert(name.to_owned());
                    return None;
                }
                let aliases: Vec<String> = resolution
                    .cname_chain
                    .iter()
                    .filter_map(|alias| normalize_name(alias, &self.scope))
                    .collect();
                self.resolved
                    .insert(name.to_owned(), resolution.addresses.clone());
                self.records.insert(
                    name.to_owned(),
                    resolved_record(name, sources, &resolution, wildcard_match),
                );
                Some(aliases)
            }
            Err(error) => {
                if matches!(error, DnsError::Failed(_) | DnsError::Setup(_)) {
                    self.dns_failures = self.dns_failures.saturating_add(1);
                }
                if keeps_unresolved(&sources) {
                    self.records
                        .insert(name.to_owned(), unresolved_record(name, sources));
                }
                None
            }
        }
    }

    fn confirmed_names(&self) -> Vec<String> {
        self.records
            .values()
            .filter(|record| {
                record.resolved && !record.wildcard_match && record.name.as_str() != self.domain
            })
            .map(|record| record.name.as_str().to_owned())
            .collect()
    }

    pub async fn permute(&mut self) -> Vec<String> {
        if self.settings.max_permutations == 0 || self.cancel.is_cancelled() {
            return Vec::new();
        }
        let mut candidates = Candidates::new();
        for name in self.confirmed_names() {
            for variant in permutations(&name, &self.domain, self.settings.max_permutations) {
                if candidates.len() >= self.settings.max_permutations {
                    break;
                }
                if let Some(valid) = normalize_name(&variant, &self.scope)
                    && !self.known(&valid)
                {
                    candidates
                        .entry(valid)
                        .or_default()
                        .insert(SubdomainSource::Permutation);
                }
            }
        }
        self.resolve(candidates).await
    }

    pub async fn recurse(&mut self, words: &[String]) -> Vec<String> {
        if self.settings.recursive_parents == 0 || words.is_empty() || self.cancel.is_cancelled() {
            return Vec::new();
        }
        let parents: Vec<String> = self
            .records
            .values()
            .filter(|record| {
                record.resolved
                    && !record.wildcard_match
                    && record.name.as_str() != self.domain
                    && !record.sources.iter().all(|source| is_guess_source(*source))
            })
            .map(|record| record.name.as_str().to_owned())
            .take(self.settings.recursive_parents)
            .collect();
        let mut candidates = Candidates::new();
        for parent in parents {
            if self.cancel.is_cancelled() {
                break;
            }
            let wildcard =
                detect_wildcard(&self.resolver, &parent, self.settings.wildcard_probes).await;
            let saturated = wildcard.is_some();
            self.parent_wildcards.insert(parent.clone(), wildcard);
            if saturated {
                continue;
            }
            for word in words.iter().take(self.settings.recursive_words) {
                if let Some(name) = normalize_name(&format!("{word}.{parent}"), &self.scope)
                    && !self.known(&name)
                {
                    candidates
                        .entry(name)
                        .or_default()
                        .insert(SubdomainSource::Wordlist);
                }
            }
        }
        self.resolve(candidates).await
    }

    pub fn resolved_hosts(&self, names: &[String]) -> Vec<ResolvedHost> {
        names
            .iter()
            .filter_map(|name| {
                self.resolved.get(name).map(|addresses| ResolvedHost {
                    name: name.clone(),
                    addresses: addresses.clone(),
                    cname_chain: self
                        .records
                        .get(name)
                        .map(|record| {
                            record
                                .cname_chain
                                .iter()
                                .map(|alias| alias.as_str().to_owned())
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    pub fn take_notes(&mut self) -> Vec<Note> {
        std::mem::take(&mut self.notes)
    }

    pub fn section(
        &self,
        takeovers: Vec<crate::report::model::TakeoverFinding>,
    ) -> SubdomainSection {
        SubdomainSection {
            wildcard: self.wildcard.as_ref().map(|wildcard| WildcardInfo {
                addresses: wildcard.addresses.iter().map(ToString::to_string).collect(),
                rotating: wildcard.rotating,
                suppressed_candidates: self.suppressed,
            }),
            records: self.records.values().cloned().collect(),
            takeovers,
        }
    }

    fn finish_notes(&mut self) {
        if self.dns_failures > 0 {
            self.notes.push(Note::warning(
                STAGE,
                &messages::subdomain_dns_failures(self.dns_failures),
            ));
            self.dns_failures = 0;
        }
    }
}

pub async fn discover(request: SubdomainRequest) -> SubdomainOutcome {
    let mut notes: Vec<Note> = Vec::new();
    let mut candidates = Candidates::new();
    candidates
        .entry(request.domain.clone())
        .or_default()
        .insert(SubdomainSource::Target);
    let archived = match &request.passive {
        Some(sources) => collect_passive(sources, &request, &mut candidates, &mut notes).await,
        None => Vec::new(),
    };
    if !request.cancel.is_cancelled() {
        let related: BTreeSet<String> = request
            .resolver
            .related_names(&request.domain)
            .await
            .into_iter()
            .filter_map(|name| normalize_name(&name, &request.scope))
            .collect();
        if !related.is_empty() {
            notes.push(Note::info(
                STAGE,
                &messages::passive_source_result("DNS records", related.len()),
            ));
        }
        add_candidates(&mut candidates, related, SubdomainSource::Dns);
    }
    let mut expansion = Expansion::new(&request);
    expansion.wildcard = detect_wildcard(
        &request.resolver,
        &request.domain,
        request.settings.wildcard_probes,
    )
    .await;
    let guesses = request
        .words
        .iter()
        .filter_map(|word| normalize_name(&format!("{word}.{}", request.domain), &request.scope))
        .collect();
    add_candidates(&mut candidates, guesses, SubdomainSource::Wordlist);
    expansion.resolve(candidates).await;
    expansion.permute().await;
    expansion.recurse(&request.words).await;
    expansion.finish_notes();
    if expansion.wildcard.is_some() {
        notes.push(Note::info(
            STAGE,
            &messages::subdomain_wildcard_detected(expansion.suppressed),
        ));
    }
    notes.append(&mut expansion.notes);
    let names: Vec<String> = expansion.resolved.keys().cloned().collect();
    let resolved = expansion.resolved_hosts(&names);
    SubdomainOutcome {
        section: expansion.section(Vec::new()),
        resolved,
        archived,
        notes,
        expansion,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::Target;

    fn scope() -> Scope {
        Scope::for_target(&Target::parse("target.test").unwrap())
    }

    #[test]
    fn permutations_vary_the_first_label() {
        let variants = permutations("api.target.test", "target.test", 1_000);
        assert!(variants.contains(&"dev-api.target.test".to_owned()));
        assert!(variants.contains(&"api-staging.target.test".to_owned()));
        assert!(variants.contains(&"dev.api.target.test".to_owned()));
        assert!(!variants.contains(&"api-api.target.test".to_owned()));
        let numbered = permutations("web2.eu.target.test", "target.test", 1_000);
        assert!(numbered.contains(&"web3.eu.target.test".to_owned()));
        assert!(numbered.contains(&"web1.eu.target.test".to_owned()));
        assert!(numbered.contains(&"dev-web2.eu.target.test".to_owned()));
        assert!(permutations("target.test", "target.test", 10).is_empty());
        assert!(permutations("elsewhere.test", "target.test", 10).is_empty());
        assert_eq!(permutations("api.target.test", "target.test", 3).len(), 3);
        let long = "a".repeat(40);
        assert!(!permutations(&format!("{long}.target.test"), "target.test", 10).is_empty());
        assert!(permutations(&format!("{long}b.target.test"), "target.test", 10).is_empty());
        assert!(permutations(".target.test", "target.test", 10).is_empty());
        let wide = permutations("web1234.target.test", "target.test", 1_000);
        assert!(!wide.contains(&"web1235.target.test".to_owned()));
        assert!(wide.contains(&"dev-web1234.target.test".to_owned()));
        let own = permutations("dev.target.test", "target.test", 1_000);
        assert!(!own.contains(&"dev-dev.target.test".to_owned()));
        assert!(own.contains(&"dev-staging.target.test".to_owned()));
        let compound = permutations("dev-api.target.test", "target.test", 1_000);
        assert!(!compound.contains(&"dev-dev-api.target.test".to_owned()));
        assert!(compound.contains(&"staging-dev-api.target.test".to_owned()));
    }

    #[test]
    fn archive_rows_become_in_scope_urls() {
        let body = br#"[["original"],["http://www.target.test:80/old/page.php?id=1#x"],["https://target.test/a"],["http://evil.test/"],["not a url"],["http://www.target.test:80/old/page.php?id=1"],[]]"#;
        let urls = parse_archive(body, &scope(), 10).unwrap();
        let texts: Vec<&str> = urls.iter().map(Url::as_str).collect();
        assert_eq!(
            texts,
            vec![
                "http://www.target.test/old/page.php?id=1",
                "https://target.test/a"
            ]
        );
        assert_eq!(parse_archive(body, &scope(), 1).unwrap().len(), 1);
        assert!(parse_archive(b"{}", &scope(), 10).is_err());
    }

    #[test]
    fn unresolved_names_are_kept_only_for_reliable_sources() {
        assert!(keeps_unresolved(&BTreeSet::from([SubdomainSource::CrtSh])));
        assert!(keeps_unresolved(&BTreeSet::from([SubdomainSource::Cname])));
        assert!(!keeps_unresolved(&BTreeSet::from([SubdomainSource::Http])));
        assert!(!keeps_unresolved(&BTreeSet::from([
            SubdomainSource::Certificate,
            SubdomainSource::Permutation
        ])));
        assert!(is_only_guessed(&BTreeSet::from([
            SubdomainSource::Wordlist,
            SubdomainSource::Permutation
        ])));
        assert!(!is_only_guessed(&BTreeSet::from([
            SubdomainSource::Wordlist,
            SubdomainSource::Dns
        ])));
    }

    #[test]
    fn names_are_normalised_and_filtered_by_scope() {
        let scope = scope();
        assert_eq!(
            normalize_name("*.API.target.test.", &scope),
            Some("api.target.test".to_owned())
        );
        assert_eq!(
            normalize_name("target.test", &scope),
            Some("target.test".to_owned())
        );
        assert_eq!(normalize_name("eviltarget.test", &scope), None);
        assert_eq!(normalize_name("target.test.evil.example", &scope), None);
        assert_eq!(normalize_name("a b.target.test", &scope), None);
        assert_eq!(normalize_name("\u{1b}[31m.target.test", &scope), None);
        assert_eq!(normalize_name("", &scope), None);
    }

    #[test]
    fn crtsh_response_is_parsed_with_multiline_names() {
        let body = br#"[
            {"common_name":"target.test","name_value":"www.target.test\n*.target.test\nmail.target.test"},
            {"common_name":"other.example","name_value":"other.example"},
            {"name_value":null},
            {"unexpected":1}
        ]"#;
        let names = parse_crtsh(body, &scope()).unwrap();
        assert_eq!(names.len(), 3);
        for name in ["target.test", "mail.target.test", "www.target.test"] {
            assert!(names.iter().any(|entry| entry == name));
        }
    }

    #[test]
    fn malformed_passive_responses_are_errors_not_panics() {
        assert!(parse_crtsh(b"<html>502</html>", &scope()).is_err());
        assert!(parse_crtsh(b"{\"a\":1}", &scope()).is_err());
        assert!(parse_crtsh(b"", &scope()).is_err());
        assert!(parse_certspotter(b"[{\"id\":", &scope()).is_err());
        assert!(parse_certspotter(b"[{\"dns_names\":\"metin\"}]", &scope()).is_err());
    }

    #[test]
    fn certspotter_page_tracks_cursor() {
        let body = br#"[
            {"id":"101","dns_names":["a.target.test","*.target.test"]},
            {"id":"205","dns_names":["b.target.test","outside.example"]}
        ]"#;
        let page = parse_certspotter(body, &scope()).unwrap();
        assert_eq!(page.issuances, 2);
        assert_eq!(page.last_id.as_deref(), Some("205"));
        assert_eq!(page.names.len(), 3);
        let empty = parse_certspotter(b"[]", &scope()).unwrap();
        assert_eq!(empty.issuances, 0);
        assert!(empty.last_id.is_none());
        let numeric =
            parse_certspotter(br#"[{"id":307,"dns_names":["c.target.test"]}]"#, &scope()).unwrap();
        assert_eq!(numeric.last_id.as_deref(), Some("307"));
    }

    #[test]
    fn cursor_values_are_validated_before_reuse() {
        assert!(is_valid_cursor("123456"));
        assert!(!is_valid_cursor(""));
        assert!(!is_valid_cursor("1&domain=other.example"));
    }

    fn addresses(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn wildcard_covers_every_address_seen_for_random_names() {
        let wildcard = Wildcard::from_probes(&[
            Some(addresses(&["10.0.0.1", "10.0.0.2"])),
            Some(addresses(&["10.0.0.2", "10.0.0.3"])),
            Some(addresses(&["10.0.0.2"])),
        ])
        .unwrap();
        assert_eq!(
            wildcard.addresses,
            BTreeSet::from(["10.0.0.1", "10.0.0.2", "10.0.0.3"].map(|text| text.parse().unwrap()))
        );
        assert!(!wildcard.rotating);
        let same = Resolution {
            addresses: addresses(&["10.0.0.2"]),
            cname_chain: Vec::new(),
        };
        let partly = Resolution {
            addresses: addresses(&["10.0.0.2", "10.0.0.8"]),
            cname_chain: Vec::new(),
        };
        let same_alias_other_address = Resolution {
            addresses: addresses(&["10.0.0.9"]),
            cname_chain: vec!["joker.cdn.test".to_owned()],
        };
        let empty = Resolution {
            addresses: Vec::new(),
            cname_chain: Vec::new(),
        };
        assert!(wildcard.matches(&same));
        assert!(!wildcard.matches(&partly));
        assert!(!wildcard.matches(&same_alias_other_address));
        assert!(!wildcard.matches(&empty));
    }

    #[test]
    fn a_wildcard_without_a_stable_address_covers_every_guess() {
        assert!(Wildcard::from_probes(&[Some(addresses(&["10.0.0.1"])), None]).is_none());
        let wildcard = Wildcard::from_probes(&[
            Some(addresses(&["10.0.0.1"])),
            Some(addresses(&["10.0.0.2"])),
        ])
        .unwrap();
        assert!(wildcard.rotating);
        let resolution = |list: &[&str]| Resolution {
            addresses: addresses(list),
            cname_chain: Vec::new(),
        };
        assert!(wildcard.matches(&resolution(&["10.0.0.9"])));
        assert!(!wildcard.matches(&resolution(&[])));
        assert!(Wildcard::from_probes(&[Some(Vec::new())]).is_none());
        assert!(Wildcard::from_probes(&[]).is_none());
    }

    fn sources(list: &[SubdomainSource]) -> BTreeSet<SubdomainSource> {
        list.iter().copied().collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expansion_follows_aliases_and_readmits_referenced_guesses() {
        let fixture = hostile_target::start("127.0.0.1:0", "127.0.0.1:0")
            .await
            .unwrap();
        let request = SubdomainRequest {
            domain: "target.test".to_owned(),
            scope: scope(),
            resolver: Arc::new(DnsResolver::new(Some(fixture.dns)).unwrap()),
            passive: None,
            words: Arc::new(Vec::new()),
            settings: SubdomainSettings {
                max_permutations: 30,
                ..SubdomainSettings::defaults()
            },
            cancel: Cancel::new(),
        };
        let mut expansion = Expansion::new(&request);
        expansion.wildcard = detect_wildcard(
            &request.resolver,
            "target.test",
            request.settings.wildcard_probes,
        )
        .await;
        assert!(expansion.wildcard.is_some());
        let mut first = Candidates::new();
        first.insert(
            "assets.target.test".to_owned(),
            sources(&[SubdomainSource::Wordlist]),
        );
        first.insert(
            "alias.target.test".to_owned(),
            sources(&[SubdomainSource::CrtSh]),
        );
        first.insert(
            "missing.target.test".to_owned(),
            sources(&[SubdomainSource::CrtSh]),
        );
        first.insert(
            "rebind.target.test".to_owned(),
            sources(&[SubdomainSource::Dns]),
        );
        let added = expansion.resolve(first).await;
        assert_eq!(
            added,
            vec![
                "alias.target.test",
                "origin-backend.target.test",
                "rebind.target.test"
            ]
        );
        assert_eq!(expansion.suppressed, 1);
        assert!(expansion.known("assets.target.test"));
        assert!(!expansion.known("fresh.target.test"));
        let http = sources(&[SubdomainSource::Http]);
        assert!(expansion.admits("assets.target.test", &http));
        assert!(!expansion.admits(
            "assets.target.test",
            &sources(&[SubdomainSource::Permutation])
        ));
        assert!(!expansion.admits("alias.target.test", &http));
        assert!(!expansion.admits("missing.target.test", &http));
        assert!(expansion.admits("fresh.target.test", &sources(&[SubdomainSource::Wordlist])));
        assert_eq!(expansion.confirmed_names(), vec!["rebind.target.test"]);
        let mut second = Candidates::new();
        second.insert("assets.target.test".to_owned(), http);
        second.insert(
            "alias.target.test".to_owned(),
            sources(&[SubdomainSource::Certificate]),
        );
        assert_eq!(expansion.resolve(second).await, vec!["assets.target.test"]);
        assert_eq!(expansion.suppressed, 0);
        let permuted = expansion.permute().await;
        assert!(permuted.is_empty());
        assert!(expansion.suppressed > 0 && expansion.suppressed <= 30);
        let section = expansion.section(Vec::new());
        let record = |name: &str| {
            section
                .records
                .iter()
                .find(|record| record.name.as_str() == name)
                .cloned()
        };
        assert_eq!(
            record("alias.target.test").unwrap().sources,
            vec![SubdomainSource::CrtSh, SubdomainSource::Certificate]
        );
        assert_eq!(
            record("origin-backend.target.test").unwrap().sources,
            vec![SubdomainSource::Cname]
        );
        assert!(!record("missing.target.test").unwrap().resolved);
        assert!(record("assets.target.test").unwrap().wildcard_match);
        assert!(!record("rebind.target.test").unwrap().wildcard_match);
        assert!(record("dev-rebind.target.test").is_none());
        let hosts = expansion.resolved_hosts(&[
            "rebind.target.test".to_owned(),
            "missing.target.test".to_owned(),
        ]);
        assert_eq!(hosts.len(), 1);
        assert_eq!(
            hosts.first().map(|host| host.addresses.clone()),
            Some(vec!["169.254.169.254".parse::<IpAddr>().unwrap()])
        );
        assert!(expansion.recurse(&[]).await.is_empty());
        assert!(expansion.parent_wildcards.is_empty());
        let zone = expansion.wildcard.clone().unwrap().addresses;
        assert!(expansion.recurse(&["deep".to_owned()]).await.is_empty());
        assert!(!expansion.known("deep.rebind.target.test"));
        assert_eq!(
            expansion.parent_wildcards.keys().collect::<Vec<_>>(),
            vec!["rebind.target.test"]
        );
        assert!(
            expansion
                .parent_wildcards
                .get("rebind.target.test")
                .is_some_and(Option::is_some)
        );
        expansion
            .parent_wildcards
            .insert("rebind.target.test".to_owned(), None);
        assert!(expansion.wildcard_for("x.rebind.target.test").is_none());
        assert_eq!(
            expansion
                .wildcard_for("x.target.test")
                .map(|wildcard| wildcard.addresses.clone()),
            Some(zone)
        );
        expansion.take_notes();
        expansion.finish_notes();
        assert!(expansion.take_notes().is_empty());
        expansion.dns_failures = 2;
        expansion.finish_notes();
        assert_eq!(expansion.take_notes().len(), 1);
        assert_eq!(expansion.dns_failures, 0);
        let capped_request = SubdomainRequest {
            settings: SubdomainSettings {
                max_candidates: 2,
                ..SubdomainSettings::defaults()
            },
            ..request
        };
        let dns = sources(&[SubdomainSource::Dns]);
        let mut over = Expansion::new(&capped_request);
        let three: Candidates = ["a1.target.test", "a2.target.test", "a3.target.test"]
            .into_iter()
            .map(|name| (name.to_owned(), dns.clone()))
            .collect();
        assert_eq!(over.resolve(three).await.len(), 2);
        assert_eq!(over.take_notes().len(), 1);
        let mut exact = Expansion::new(&capped_request);
        let two: Candidates = ["b1.target.test", "b2.target.test"]
            .into_iter()
            .map(|name| (name.to_owned(), dns.clone()))
            .collect();
        assert_eq!(exact.resolve(two).await.len(), 2);
        assert!(exact.take_notes().is_empty());
        let late: Candidates = [("b3.target.test".to_owned(), dns.clone())].into();
        assert!(exact.resolve(late).await.is_empty());
        assert!(!exact.known("b3.target.test"));
        assert!(exact.take_notes().is_empty());
    }
}
