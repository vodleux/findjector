pub mod rules;
pub mod wordpress;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use url::Url;

use crate::discovery::content::ResponseObserver;
use crate::discovery::urls::same_origin;
use crate::intel::distro;
use crate::intel::version::Version;
use crate::markup::{HtmlFacts, LinkKind};
use crate::messages;
use crate::net::{Headers, HttpClient, HttpResponse};
use crate::report::model::{Confidence, SignalRecord, Technology};
use crate::sanitize::SafeText;

use self::rules::{Probe, ProbeWhen, Product, Rule, RuleKind, RuleSet};

const BODY_SCAN_BYTES: usize = 512 * 1024;
const EVIDENCE_CHARS: usize = 160;
const MAX_SIGNALS_PER_PRODUCT: usize = 12;
const MAX_PROBES_PER_HOST: usize = 24;
const MAX_WORDPRESS_SLUGS: usize = 100;
const EXIM_MARK: &str = " ESMTP Exim ";
const SCRIPT_CATEGORY: &str = "javascript_";

#[derive(Debug, Clone)]
struct Hit {
    source: String,
    record: SignalRecord,
    version: Option<String>,
    distro: bool,
}

pub struct Collector {
    rules: Arc<RuleSet>,
    hits: BTreeMap<usize, Vec<Hit>>,
    seen: BTreeSet<(usize, String, String)>,
    wordpress: wordpress::SlugTracker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionChoice {
    text: String,
    supporting_sources: BTreeSet<String>,
    conflicting: bool,
}

fn is_textual(response: &HttpResponse) -> bool {
    if response.undecoded {
        return false;
    }
    let content_type = response.content_type();
    content_type.is_empty()
        || content_type.starts_with("text/")
        || content_type.contains("json")
        || content_type.contains("xml")
        || content_type.contains("javascript")
}

fn is_static_asset(response: &HttpResponse) -> bool {
    let content_type = response.content_type();
    let path = response.url.path().to_ascii_lowercase();
    content_type.contains("javascript")
        || content_type == "text/css"
        || path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".css")
}

fn bounded_text(response: &HttpResponse) -> String {
    let end = response.body.len().min(BODY_SCAN_BYTES);
    String::from_utf8_lossy(response.body.get(..end).unwrap_or_default()).into_owned()
}

fn reflections(url: &Url) -> Vec<String> {
    let path = url.path();
    if path.len() <= 1 {
        return Vec::new();
    }
    let mut forms = vec![url.as_str().to_owned(), path.to_owned()];
    let decoded = url::form_urlencoded::parse(path.as_bytes())
        .map(|(key, value)| {
            if value.is_empty() {
                key.into_owned()
            } else {
                format!("{key}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    forms.push(decoded);
    let trimmed = path.trim_end_matches('/');
    if trimmed.len() > 1 {
        forms.push(trimmed.to_owned());
    }
    forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
    forms.dedup();
    forms
}

fn without_reflections(text: &str, url: &Url) -> String {
    let mut cleaned = text.to_owned();
    for form in reflections(url) {
        if form.len() > 1 && cleaned.contains(&form) {
            cleaned = cleaned.replace(&form, " ");
        }
    }
    cleaned
}

pub fn cookie_names(headers: &Headers) -> Vec<String> {
    headers
        .all("set-cookie")
        .filter_map(|value| {
            value
                .split_once('=')
                .map(|(name, _)| name.trim().to_owned())
        })
        .filter(|name| !name.is_empty() && name.len() <= 128)
        .collect()
}

fn with_dotted_patch_level(text: &str) -> String {
    let Some((before, after)) = text.split_once(EXIM_MARK) else {
        return text.to_owned();
    };
    let end = after.find(' ').unwrap_or(after.len());
    let (version, rest) = after.split_at_checked(end).unwrap_or((after, ""));
    format!("{before}{EXIM_MARK}{}{rest}", version.replace('_', "."))
}

fn capture_version(rule: &Rule, text: &str) -> (Option<String>, String) {
    let Some(captures) = rule.regex.captures(text) else {
        return (None, String::new());
    };
    let matched = captures
        .get(0)
        .map(|found| found.as_str().to_owned())
        .unwrap_or_default();
    let version = rule
        .version
        .and_then(|group| captures.get(group))
        .map(|found| found.as_str().to_owned())
        .filter(|value| !value.is_empty());
    (version, matched)
}

fn compatible(shorter: &Version, longer: &Version) -> bool {
    shorter.component_count() <= longer.component_count()
        && shorter
            .numbers()
            .iter()
            .zip(longer.numbers())
            .all(|(left, right)| left == right)
        && shorter.is_plain_release()
}

struct VersionGroup {
    text: String,
    sources: BTreeSet<String>,
    support: usize,
    members: Vec<usize>,
}

fn version_groups(product: &Product, hits: &[Hit]) -> Vec<VersionGroup> {
    let mut parsed: Vec<(Version, usize, &Hit)> = hits
        .iter()
        .enumerate()
        .filter_map(|(position, hit)| {
            let text = hit.version.as_deref()?;
            Version::parse(text, product.scheme).map(|version| (version, position, hit))
        })
        .collect();
    parsed.sort_by(|left, right| {
        right
            .0
            .component_count()
            .cmp(&left.0.component_count())
            .then_with(|| left.0.as_str().cmp(right.0.as_str()))
    });
    let mut groups: Vec<VersionGroup> = Vec::new();
    let mut covered: BTreeSet<usize> = BTreeSet::new();
    for (candidate, position, _) in &parsed {
        if covered.contains(position) {
            continue;
        }
        let mut group = VersionGroup {
            text: candidate.as_str().to_owned(),
            sources: BTreeSet::new(),
            support: 0,
            members: Vec::new(),
        };
        for (other, other_position, hit) in &parsed {
            if other == candidate || compatible(other, candidate) {
                covered.insert(*other_position);
                group.sources.insert(hit.source.clone());
                group.support = group.support.saturating_add(1);
                group.members.push(*other_position);
            }
        }
        groups.push(group);
    }
    groups
}

fn choose_version(product: &Product, hits: &[Hit]) -> Option<VersionChoice> {
    let groups = version_groups(product, hits);
    let conflicting = groups.len() > 1;
    let mut best: Option<VersionGroup> = None;
    for group in groups {
        if best
            .as_ref()
            .is_none_or(|best| group.support > best.support)
        {
            best = Some(group);
        }
    }
    best.map(|group| VersionChoice {
        text: group.text,
        supporting_sources: group.sources,
        conflicting,
    })
}

fn script_copies(product: &Product, hits: &[Hit]) -> Vec<(VersionChoice, Vec<SignalRecord>)> {
    if !product.category.starts_with(SCRIPT_CATEGORY) {
        return Vec::new();
    }
    let groups = version_groups(product, hits);
    if groups.len() < 2 {
        return Vec::new();
    }
    groups
        .into_iter()
        .map(|group| {
            let signals = hits
                .iter()
                .enumerate()
                .filter(|(position, _)| group.members.contains(position))
                .map(|(_, hit)| hit.record.clone())
                .collect();
            (
                VersionChoice {
                    text: group.text,
                    supporting_sources: group.sources,
                    conflicting: false,
                },
                signals,
            )
        })
        .collect()
}

fn technology(
    product: &Product,
    choice: Option<&VersionChoice>,
    distro: bool,
    mut signals: Vec<SignalRecord>,
) -> Technology {
    let (confidence, reason) = assess_confidence(product, choice, distro);
    signals.sort();
    Technology {
        product: product.id.clone(),
        name: product.name.clone(),
        category: product.category.clone(),
        version: choice.map(|choice| SafeText::from_untrusted(&choice.text)),
        confidence,
        confidence_reason: SafeText::from_trusted(&reason),
        distribution_hint: distro.then(|| SafeText::from_trusted(messages::DISTRIBUTION_HINT)),
        signals,
        cpe: None,
        lifecycle: None,
        vulnerability_note: SafeText::from_trusted(messages::VERSION_UNKNOWN_NOTE),
        cves_checked: false,
        package: None,
        findings: Vec::new(),
    }
}

fn assess_confidence(
    product: &Product,
    choice: Option<&VersionChoice>,
    distro: bool,
) -> (Confidence, String) {
    let Some(choice) = choice else {
        return (
            Confidence::Low,
            messages::fingerprint_confidence_low(messages::CONFIDENCE_NO_VERSION),
        );
    };
    if choice.conflicting {
        return (
            Confidence::Low,
            messages::fingerprint_confidence_low(messages::CONFIDENCE_CONFLICT),
        );
    }
    if !product.is_exact_version(&choice.text) {
        return (
            Confidence::Low,
            messages::fingerprint_confidence_low(messages::CONFIDENCE_PARTIAL),
        );
    }
    if distro {
        return (
            Confidence::Medium,
            messages::fingerprint_confidence_distro(),
        );
    }
    if choice.supporting_sources.len() >= 2 {
        (Confidence::High, messages::fingerprint_confidence_high())
    } else {
        (
            Confidence::Medium,
            messages::fingerprint_confidence_medium(),
        )
    }
}

impl Collector {
    pub fn new(rules: Arc<RuleSet>) -> Self {
        Self {
            rules,
            hits: BTreeMap::new(),
            seen: BTreeSet::new(),
            wordpress: wordpress::SlugTracker::new(MAX_WORDPRESS_SLUGS),
        }
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn detected(&self) -> BTreeSet<usize> {
        self.hits.keys().copied().collect()
    }

    pub fn is_detected(&self, id: &str) -> bool {
        self.rules
            .find(id)
            .is_some_and(|index| self.hits.contains_key(&index))
    }

    pub fn wordpress_slugs(&self) -> &wordpress::SlugTracker {
        &self.wordpress
    }

    fn record(
        &mut self,
        rule: &Rule,
        source: String,
        url: &Url,
        evidence: &str,
        version: Option<String>,
        distro: bool,
    ) {
        let evidence = SafeText::from_untrusted_with_limit(evidence, EVIDENCE_CHARS);
        let key = (rule.product, source.clone(), evidence.as_str().to_owned());
        if !self.seen.insert(key) {
            if version.is_some()
                && let Some(existing) = self.hits.get_mut(&rule.product).and_then(|hits| {
                    hits.iter_mut().find(|hit| {
                        hit.version.is_none()
                            && hit.source == source
                            && hit.record.evidence.as_str() == evidence.as_str()
                    })
                })
            {
                existing.version = version;
                existing.distro = distro;
            }
            return;
        }
        let entry = self.hits.entry(rule.product).or_default();
        if entry.len() >= MAX_SIGNALS_PER_PRODUCT
            || (version.is_none()
                && entry
                    .iter()
                    .any(|hit| hit.source == source && hit.version.is_none()))
        {
            return;
        }
        entry.push(Hit {
            source,
            record: SignalRecord {
                kind: rule.kind.as_str().to_owned(),
                url: SafeText::from_url(url),
                evidence,
            },
            version,
            distro,
        });
    }

    fn apply(
        &mut self,
        rule_indices: Vec<(RuleKind, usize)>,
        text: &str,
        url: &Url,
        source_key: &str,
        evidence_prefix: &str,
    ) {
        let rules = Arc::clone(&self.rules);
        for (kind, index) in rule_indices {
            let Some(rule) = rules_by_kind(&rules, kind, index) else {
                continue;
            };
            let (version, matched) = capture_version(rule, text);
            if matched.is_empty() && !rule.regex.is_match(text) {
                continue;
            }
            let shown = if evidence_prefix.is_empty() {
                matched
            } else {
                format!("{evidence_prefix}{text}")
            };
            let distro = version
                .as_deref()
                .filter(|_| kind == RuleKind::Body)
                .and_then(|version| distro::comment_after(&shown, version))
                .is_some_and(|comment| rules.distro.is_match(comment));
            self.record(rule, source_key.to_owned(), url, &shown, version, distro);
        }
    }

    fn observe_headers(&mut self, response: &HttpResponse) {
        let rules = Arc::clone(&self.rules);
        for (name, value) in response.headers.iter() {
            if name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            for rule in rules.header_rules(name) {
                if !rule.regex.is_match(value) {
                    continue;
                }
                let (version, _) = capture_version(rule, value);
                let distro = version.is_some() && rules.distro.is_match(value);
                let source = format!("header:{}", name.to_ascii_lowercase());
                let evidence = format!("{name}: {value}");
                self.record(rule, source, &response.url, &evidence, version, distro);
            }
        }
        for cookie in cookie_names(&response.headers) {
            let indices: Vec<(RuleKind, usize)> = matching_indices(&rules.cookie, &cookie)
                .into_iter()
                .map(|index| (RuleKind::Cookie, index))
                .collect();
            self.apply(indices, &cookie, &response.url, "cookie", "Set-Cookie: ");
        }
    }

    fn observe_html(&mut self, response: &HttpResponse, facts: &HtmlFacts) {
        let rules = Arc::clone(&self.rules);
        for generator in &facts.generators {
            let indices: Vec<(RuleKind, usize)> = matching_indices(&rules.meta, generator)
                .into_iter()
                .map(|index| (RuleKind::Meta, index))
                .collect();
            self.apply(indices, generator, &response.url, "meta", "generator: ");
        }
        for link in &facts.links {
            let Ok(target) = response.url.join(&link.target) else {
                continue;
            };
            if target.path() == response.url.path() {
                continue;
            }
            self.wordpress
                .observe_path(target.path(), same_origin(&target, &response.url));
            if link.kind != LinkKind::Script && link.kind != LinkKind::Stylesheet {
                continue;
            }
            let text = target.as_str().to_owned();
            let indices: Vec<(RuleKind, usize)> = matching_indices(&rules.script, &text)
                .into_iter()
                .map(|index| (RuleKind::Script, index))
                .collect();
            self.apply(indices, &text, &response.url, "script", "");
        }
    }

    pub fn observe_probe(&mut self, probe: &Probe, response: &HttpResponse) {
        if response.status != 200 || !is_textual(response) {
            return;
        }
        let text = bounded_text(response);
        let Some(captures) = probe.regex.captures(&text) else {
            return;
        };
        let matched = captures
            .get(0)
            .map(|found| found.as_str().to_owned())
            .unwrap_or_default();
        let version = probe
            .version
            .and_then(|group| captures.get(group))
            .map(|found| found.as_str().to_owned());
        let evidence = SafeText::from_untrusted_with_limit(&matched, EVIDENCE_CHARS);
        let source = format!("probe:{}", probe.path);
        let key = (probe.product, source.clone(), evidence.as_str().to_owned());
        if !self.seen.insert(key) {
            return;
        }
        self.hits.entry(probe.product).or_default().push(Hit {
            source,
            record: SignalRecord {
                kind: "probe".to_owned(),
                url: SafeText::from_url(&response.url),
                evidence,
            },
            version,
            distro: false,
        });
    }

    pub fn observe_greeting(&mut self, service: &str, text: &str, location: &Url) {
        let rules = Arc::clone(&self.rules);
        let text = &with_dotted_patch_level(text);
        for rule in rules.greeting_rules(service) {
            if !rule.regex.is_match(text) {
                continue;
            }
            let (version, _) = capture_version(rule, text);
            let distro = version
                .as_deref()
                .and_then(|version| distro::after_version(text, version))
                .is_some_and(|rest| rules.distro.is_match(rest));
            let source = format!("greeting:{service}");
            self.record(rule, source, location, text, version, distro);
        }
    }

    pub fn finish(self) -> Vec<Technology> {
        let mut output = Vec::new();
        for (index, hits) in &self.hits {
            let Some(product) = self.rules.product(*index) else {
                continue;
            };
            let copies = script_copies(product, hits);
            if copies.is_empty() {
                let distro = hits.iter().any(|hit| hit.distro);
                let choice = choose_version(product, hits);
                let signals = hits.iter().map(|hit| hit.record.clone()).collect();
                output.push(technology(product, choice.as_ref(), distro, signals));
            }
            for (choice, signals) in copies {
                output.push(technology(product, Some(&choice), false, signals));
            }
        }
        output.sort_by(|left, right| {
            left.category
                .cmp(&right.category)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.version.cmp(&right.version))
        });
        output
    }
}

fn matching_indices(group: &rules::RuleGroup, text: &str) -> Vec<usize> {
    group
        .set
        .as_ref()
        .map(|set| set.matches(text).into_iter().collect())
        .unwrap_or_default()
}

fn rules_by_kind(rules: &RuleSet, kind: RuleKind, index: usize) -> Option<&Rule> {
    let group = match kind {
        RuleKind::Body => &rules.body,
        RuleKind::Javascript => &rules.javascript,
        RuleKind::Script => &rules.script,
        RuleKind::Url => &rules.url,
        RuleKind::Meta => &rules.meta,
        RuleKind::Cookie => &rules.cookie,
        RuleKind::Header | RuleKind::Greeting => return None,
    };
    group.rules.get(index)
}

impl ResponseObserver for Collector {
    fn confirmed(&mut self, response: &HttpResponse) {
        let rules = Arc::clone(&self.rules);
        let path = response.url.path().to_owned();
        if (200..300).contains(&response.status) {
            self.wordpress.observe_path(&path, true);
        }
        if (200..400).contains(&response.status) {
            let indices: Vec<(RuleKind, usize)> = matching_indices(&rules.url, &path)
                .into_iter()
                .map(|index| (RuleKind::Url, index))
                .collect();
            self.apply(indices, &path, &response.url, "url", "");
        }
    }

    fn observe(&mut self, response: &HttpResponse, facts: Option<&HtmlFacts>) {
        self.observe_headers(response);
        let rules = Arc::clone(&self.rules);
        if let Some(facts) = facts {
            self.observe_html(response, facts);
            self.wordpress
                .observe_plugin_list(&response.url, &response.text());
        }
        if !is_textual(response) {
            return;
        }
        let text = without_reflections(&bounded_text(response), &response.url);
        let (group, kind, source) = if is_static_asset(response) {
            (&rules.javascript, RuleKind::Javascript, "javascript")
        } else {
            (&rules.body, RuleKind::Body, "body")
        };
        let indices: Vec<(RuleKind, usize)> = matching_indices(group, &text)
            .into_iter()
            .map(|index| (kind, index))
            .collect();
        self.apply(indices, &text, &response.url, source, "");
    }
}

pub fn planned_probes<'a>(rules: &'a RuleSet, detected: &BTreeSet<usize>) -> Vec<&'a Probe> {
    rules
        .probes
        .iter()
        .filter(|probe| probe.when == ProbeWhen::Always || detected.contains(&probe.product))
        .take(MAX_PROBES_PER_HOST)
        .collect()
}

pub async fn run_probes(
    client: &HttpClient,
    origin: &Url,
    collector: &mut Collector,
    cancel: &crate::cancel::Cancel,
) -> usize {
    let rules = Arc::clone(&collector.rules);
    let detected = collector.detected();
    let mut requests = 0_usize;
    for probe in planned_probes(&rules, &detected) {
        if cancel.is_cancelled() {
            break;
        }
        let Ok(url) = origin.join(probe.path.trim_start_matches('/')) else {
            continue;
        };
        if !client.scope().contains_url(&url) {
            continue;
        }
        requests = requests.saturating_add(1);
        if let Ok(response) = client.get(&url).await {
            collector.observe_probe(probe, &response);
        }
    }
    requests
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rules() -> Arc<RuleSet> {
        Arc::new(rules::builtin().unwrap())
    }

    fn response(url: &str, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            url: Url::parse(url).unwrap(),
            status: 200,
            headers: Headers::from_pairs(headers),
            body: body.as_bytes().to_vec(),
            truncated: false,
            undecoded: false,
            remote_address: None,
            certificate: None,
            elapsed: Duration::ZERO,
        }
    }

    fn observe(collector: &mut Collector, response: &HttpResponse) {
        let facts = response
            .looks_like_html()
            .then(|| crate::markup::analyze(&response.body, 500));
        collector.observe(response, facts.as_ref());
        collector.confirmed(response);
    }

    fn observe_only(collector: &mut Collector, response: &HttpResponse) {
        let facts = response
            .looks_like_html()
            .then(|| crate::markup::analyze(&response.body, 500));
        collector.observe(response, facts.as_ref());
    }

    #[test]
    fn service_greetings_name_the_product_and_its_version() {
        let rules = Arc::new(rules::load(&[]).unwrap());
        let location = Url::parse("tcp://203.0.113.5:1").unwrap();
        for (service, text, expected) in [
            (
                "ssh",
                "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
                "openssh 8.9p1",
            ),
            ("ssh", "SSH-2.0-OpenSSH_9.8", "openssh 9.8"),
            ("ssh", "SSH-1.99-OpenSSH_3.9p1", "openssh 3.9p1"),
            ("ssh", "SSH-2.0-OpenSSH_7.2 FreeBSD-20161230", "openssh 7.2"),
            ("ssh", "SSH-2.0-OpenSSH_for_Windows_8.1", "openssh 8.1"),
            ("ssh", "SSH-2.0-dropbear_2020.81", "dropbear 2020.81"),
            ("ssh", "SSH-2.0-dropbear", "dropbear"),
            ("ssh", "SSH-2.0-Cisco-1.25", ""),
            ("ftp", "220 (vsFTPd 3.0.5)", "vsftpd 3.0.5"),
            (
                "ftp",
                "220 ProFTPD 1.3.5e Server (Debian) [203.0.113.5]",
                "proftpd 1.3.5e",
            ),
            ("ftp", "220 ProFTPD Server (lab) [203.0.113.5]", "proftpd"),
            (
                "ftp",
                "220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------",
                "pure_ftpd",
            ),
            (
                "ftp",
                "220-FileZilla Server 1.8.2\n220 Please visit",
                "filezilla_server 1.8.2",
            ),
            ("ftp", "220 Microsoft FTP Service", "microsoft_ftp"),
            (
                "smtp",
                "220 mail.example.com ESMTP Exim 4.96.2 Tue, 01 Dec 2026",
                "exim 4.96.2",
            ),
            (
                "smtp",
                "220 mail.example.com ESMTP Exim 4.90_1 Ubuntu Tue, 01 Dec 2026",
                "exim 4.90.1",
            ),
            (
                "smtp",
                "220 mail.example.com ESMTP Postfix (Ubuntu)",
                "postfix",
            ),
            (
                "smtp",
                "220 mail.example.com ESMTP Sendmail 8.15.2/8.15.2/Debian-22; Tue",
                "sendmail 8.15.2",
            ),
            ("smtp", "220 mail.example.com ESMTP OpenSMTPD", "opensmtpd"),
            (
                "smtp",
                "220 mx.example.com Microsoft ESMTP MAIL Service ready at Tue",
                "exchange",
            ),
            ("imap", "* OK Dovecot (Ubuntu) ready.", "dovecot"),
            ("pop3", "+OK Dovecot ready.", "dovecot"),
            (
                "sieve",
                "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"",
                "dovecot",
            ),
            (
                "imap",
                "* OK mail.example.com Cyrus IMAP 3.4.3-Debian server ready",
                "cyrus_imap 3.4.3",
            ),
            ("mysql", "8.0.36-0ubuntu0.22.04.1", "mysql 8.0.36"),
            ("mysql", "8.4.3", "mysql 8.4.3"),
            ("mysql", "5.7.44-log", "mysql 5.7.44"),
            ("mysql", "8.0.36-28", "percona_server 8.0.36"),
            ("mysql", "5.7.44-48-log", "percona_server 5.7.44"),
            (
                "mysql",
                "5.5.5-10.6.16-MariaDB-0ubuntu0.22.04.1",
                "mariadb 10.6.16",
            ),
            (
                "mysql",
                "11.4.2-MariaDB-1:11.4.2+maria~ubu2404",
                "mariadb 11.4.2",
            ),
            ("mysql", "5.7.25-TiDB-v6.5.0", ""),
            ("mysql", "8.0.mysql_aurora.3.04.0", ""),
            ("redis", "redis_version:7.2.4", "redis 7.2.4"),
            (
                "redis",
                "redis_version:7.2.4 server_name:valkey valkey_version:8.0.1",
                "valkey 8.0.1",
            ),
            ("redis", "redis_version:6.3.4 server_name:keydb", ""),
            (
                "redis",
                "redis_version:7.2.0 dragonfly_version:df-v1.13.0",
                "",
            ),
            ("memcached", "VERSION 1.6.24", "memcached 1.6.24"),
            ("mongodb", "7.0.5", "mongodb 7.0.5"),
            ("mssql", "16.0.4205", "mssql_server 16.0.4205"),
            ("amqp", "RabbitMQ 3.12.1", "rabbitmq 3.12.1"),
            ("amqp", "RabbitMQ", ""),
            ("activemq", "ActiveMQ 5.17.6", "activemq 5.17.6"),
            (
                "zookeeper",
                "Zookeeper version: 3.8.0-5a02, built on 2022",
                "zookeeper 3.8.0",
            ),
            ("http", "SSH-2.0-OpenSSH_9.8", ""),
        ] {
            let mut collector = Collector::new(Arc::clone(&rules));
            collector.observe_greeting(service, text, &location);
            let found: Vec<String> = collector
                .finish()
                .iter()
                .map(|technology| match &technology.version {
                    Some(version) => format!("{} {}", technology.product, version.as_str()),
                    None => technology.product.clone(),
                })
                .collect();
            assert_eq!(found.join(", "), expected, "{text}");
        }
    }

    #[test]
    fn greeting_versions_are_exact_enough_to_be_matched() {
        let rules = Arc::new(rules::load(&[]).unwrap());
        let location = Url::parse("tcp://203.0.113.5:1").unwrap();
        for (service, text) in [
            ("ssh", "SSH-2.0-OpenSSH_9.8"),
            ("ssh", "SSH-2.0-dropbear_2020.81"),
            ("ftp", "220 ProFTPD 1.3.5e Server ready."),
            ("smtp", "220 mail.example.com ESMTP Exim 4.96 Tue"),
            ("mysql", "8.4.3"),
        ] {
            let mut collector = Collector::new(Arc::clone(&rules));
            collector.observe_greeting(service, text, &location);
            let technologies = collector.finish();
            assert_eq!(technologies[0].confidence, Confidence::Medium, "{text}");
        }
    }

    #[test]
    fn reflected_request_paths_do_not_trigger_body_rules() {
        let mut collector = Collector::new(rules());
        observe_only(
            &mut collector,
            &response(
                "http://example.test/wp-includes/",
                &[("Content-Type", "text/html")],
                "<html><body>Sorry, nothing at /wp-includes/ <a href=\"/wp-includes/\">retry</a></body></html>",
            ),
        );
        observe_only(
            &mut collector,
            &response(
                "http://example.test/wp-content/uploads/x",
                &[("Content-Type", "text/html")],
                "<html><body>http://example.test/wp-content/uploads/x was not found</body></html>",
            ),
        );
        let found: Vec<String> = collector
            .finish()
            .into_iter()
            .map(|tech| tech.product)
            .collect();
        assert!(!found.contains(&"wordpress".to_owned()), "{found:?}");
    }

    #[test]
    fn unconfirmed_responses_do_not_trigger_url_rules() {
        let mut collector = Collector::new(rules());
        let soft = response(
            "http://example.test/abcdefghijkl.php",
            &[("Content-Type", "text/html")],
            "<html><body>not here</body></html>",
        );
        let facts = crate::markup::analyze(&soft.body, 10);
        collector.observe(&soft, Some(&facts));
        let plugin_probe = response(
            "http://example.test/wp-content/plugins/abcdefghijkl/",
            &[("Content-Type", "text/html")],
            "<html></html>",
        );
        collector.observe(&plugin_probe, None);
        assert!(collector.finish().is_empty());
    }

    fn find<'a>(technologies: &'a [Technology], id: &str) -> &'a Technology {
        technologies
            .iter()
            .find(|technology| technology.product == id)
            .unwrap_or_else(|| panic!("{id} not detected"))
    }

    fn versions_of(responses: &[HttpResponse]) -> BTreeMap<String, Option<String>> {
        let mut collector = Collector::new(rules());
        for response in responses {
            observe(&mut collector, response);
        }
        collector
            .finish()
            .into_iter()
            .map(|technology| {
                (
                    technology.product,
                    technology
                        .version
                        .map(|version| version.as_str().to_owned()),
                )
            })
            .collect()
    }

    #[test]
    fn server_stack_versions_are_read_from_banners() {
        let found = versions_of(&[
            response(
                "http://a.test/",
                &[
                    (
                        "Server",
                        "Apache/2.4.57 (Unix) mod_perl/2.0.12 Perl/v5.36.0 mod_wsgi/4.9.4 Python/3.11",
                    ),
                    ("Content-Type", "text/plain"),
                ],
                "",
            ),
            response(
                "http://b.test/",
                &[
                    ("Server", "WEBrick/1.8.1 (Ruby/3.2.2/2023-03-30)"),
                    ("Content-Type", "text/plain"),
                ],
                "",
            ),
            response(
                "http://c.test/",
                &[
                    ("Server", "nginx/1.24.0 + Phusion Passenger 6.0.18"),
                    ("X-Powered-By", "Phusion Passenger(R) 6.0.18"),
                    ("Content-Type", "text/plain"),
                ],
                "",
            ),
            response(
                "http://d.test/",
                &[("Server", "Tengine/2.3.3"), ("Content-Type", "text/plain")],
                "",
            ),
            response(
                "http://e.test/",
                &[
                    ("Server", "Microsoft-IIS/10.0"),
                    ("X-AspNet-Version", "4.0.30319"),
                    ("X-AspNetMvc-Version", "5.2"),
                    ("X-Powered-By", "ASP.NET"),
                    ("X-OWA-Version", "15.2.1118.40"),
                    ("MicrosoftSharePointTeamServices", "16.0.0.10337"),
                    ("Content-Type", "text/plain"),
                ],
                "",
            ),
        ]);
        let expected = [
            ("apache_httpd", "2.4.57"),
            ("mod_perl", "2.0.12"),
            ("perl", "5.36.0"),
            ("mod_wsgi", "4.9.4"),
            ("webrick", "1.8.1"),
            ("ruby", "3.2.2"),
            ("passenger", "6.0.18"),
            ("nginx", "1.24.0"),
            ("tengine", "2.3.3"),
            ("iis", "10.0"),
            ("aspnet", "4.0.30319"),
            ("aspnet_mvc", "5.2"),
            ("exchange", "15.2.1118"),
            ("sharepoint", "16.0.0"),
        ];
        for (product, version) in expected {
            assert_eq!(
                found.get(product).cloned().flatten().as_deref(),
                Some(version),
                "{product}: {found:?}"
            );
        }
    }

    #[test]
    fn application_versions_are_read_from_pages() {
        let found = versions_of(&[
            response(
                "http://es.test/",
                &[
                    ("Content-Type", "application/json"),
                    ("X-Elastic-Product", "Elasticsearch"),
                ],
                "{\n  \"name\" : \"node-1\",\n  \"version\" : {\n    \"number\" : \"7.17.9\",\n    \"build_flavor\" : \"default\",\n    \"lucene_version\" : \"8.11.1\"\n  },\n  \"tagline\" : \"You Know, for Search\"\n}",
            ),
            response(
                "http://git.test/",
                &[
                    ("Content-Type", "text/html"),
                    ("Set-Cookie", "i_like_gitea=abc; Path=/"),
                ],
                "<html><body><footer><a target=\"_blank\" href=\"https://about.gitea.com\">Powered by Gitea</a>\n<span>\nVersion:\n\t\t\t\t1.21.4\n</span></footer></body></html>",
            ),
            response(
                "http://forum.test/",
                &[("Content-Type", "text/html")],
                "<html><head><meta name=\"generator\" content=\"vBulletin 4.2.5\"></head></html>",
            ),
            response(
                "http://cms.test/",
                &[("Content-Type", "text/html")],
                "<html><head><meta name=\"generator\" content=\"TYPO3 8.7 CMS\"></head></html>",
            ),
            response(
                "http://portal.test/",
                &[
                    ("Content-Type", "text/html"),
                    (
                        "Liferay-Portal",
                        "Liferay Community Edition Portal 7.4.3.112 CE GA112 (Cavanaugh / Build 7413 / March 11, 2024)",
                    ),
                ],
                "<html></html>",
            ),
            response(
                "http://mail.test/owa/auth/logon.aspx",
                &[("Content-Type", "text/html")],
                "<html><head><link rel=\"shortcut icon\" href=\"/owa/auth/15.1.2507/themes/resources/favicon.ico\"></head></html>",
            ),
        ]);
        let expected = [
            ("elasticsearch", "7.17.9"),
            ("gitea", "1.21.4"),
            ("vbulletin", "4.2.5"),
            ("typo3", "8.7"),
            ("liferay", "7.4.3.112"),
            ("exchange", "15.1.2507"),
        ];
        for (product, version) in expected {
            assert_eq!(
                found.get(product).cloned().flatten().as_deref(),
                Some(version),
                "{product}: {found:?}"
            );
        }
    }

    #[test]
    fn distribution_banner_lowers_confidence_but_keeps_version() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[
                    ("Server", "Apache/2.4.41 (Ubuntu)"),
                    ("X-Powered-By", "PHP/7.4.3"),
                    ("Content-Type", "text/html"),
                ],
                "<html></html>",
            ),
        );
        let technologies = collector.finish();
        let apache = find(&technologies, "apache_httpd");
        assert_eq!(apache.version.as_ref().unwrap().as_str(), "2.4.41");
        assert_eq!(apache.confidence, Confidence::Medium);
        assert!(apache.distribution_hint.is_some());
        let php = find(&technologies, "php");
        assert_eq!(php.version.as_ref().unwrap().as_str(), "7.4.3");
        assert_eq!(php.confidence, Confidence::Medium);
    }

    #[test]
    fn repeated_versionless_header_counts_once() {
        let mut collector = Collector::new(rules());
        for path in ["a", "b", "c", "d"] {
            let page = response(
                &format!("https://h.test/{path}"),
                &[("cf-ray", "8a1b2c3d4e5f-IST"), ("server", "cloudflare")],
                "",
            );
            observe(&mut collector, &page);
        }
        let found = collector.finish();
        let cloudflare = found
            .iter()
            .find(|technology| technology.product == "cloudflare")
            .unwrap();
        let mut names: Vec<&str> = cloudflare
            .signals
            .iter()
            .map(|signal| {
                signal
                    .evidence
                    .as_str()
                    .split(':')
                    .next()
                    .unwrap_or_default()
            })
            .collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert!(total > 0);
        assert_eq!(total, names.len());
    }

    #[test]
    fn two_independent_signals_give_high_confidence() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[("Server", "nginx/1.25.3"), ("Content-Type", "text/html")],
                "<html><head><title>x</title></head></html>",
            ),
        );
        observe(
            &mut collector,
            &response(
                "http://example.test/missing",
                &[("Content-Type", "text/html")],
                "<html><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.25.3</center></body></html>",
            ),
        );
        let technologies = collector.finish();
        let nginx = find(&technologies, "nginx");
        assert_eq!(nginx.version.as_ref().unwrap().as_str(), "1.25.3");
        assert_eq!(nginx.confidence, Confidence::High);
        assert!(nginx.signals.len() >= 2);
    }

    #[test]
    fn partial_and_full_versions_are_reconciled() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[("Content-Type", "text/html")],
                r#"<html><head><meta name="generator" content="WordPress 6.4"><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2"></head><body><img src="/wp-content/uploads/a.png"></body></html>"#,
            ),
        );
        let technologies = collector.finish();
        let wordpress = find(&technologies, "wordpress");
        assert_eq!(wordpress.version.as_ref().unwrap().as_str(), "6.4.2");
        assert_eq!(wordpress.confidence, Confidence::High);
    }

    #[test]
    fn conflicting_versions_are_low_confidence() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[
                    ("X-Powered-By", "PHP/7.4.3"),
                    ("Content-Type", "text/plain"),
                ],
                "x",
            ),
        );
        observe(
            &mut collector,
            &response(
                "http://example.test/b",
                &[
                    ("X-Powered-By", "PHP/8.2.1"),
                    ("Content-Type", "text/plain"),
                ],
                "x",
            ),
        );
        let technologies = collector.finish();
        assert_eq!(find(&technologies, "php").confidence, Confidence::Low);
    }

    #[test]
    fn two_versions_of_a_script_library_are_two_entries() {
        let mut collector = Collector::new(rules());
        let page = r#"<html><script src="/lodash@4.17.20/lodash.js"></script><script src="/lodash@3.10.1/lodash.js"></script></html>"#;
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[("Content-Type", "text/html")],
                page,
            ),
        );
        let technologies = collector.finish();
        let versions: Vec<&str> = technologies
            .iter()
            .filter(|technology| technology.product == "lodash")
            .filter_map(|technology| technology.version.as_ref().map(SafeText::as_str))
            .collect();
        assert_eq!(versions, ["3.10.1", "4.17.20"]);
    }

    #[test]
    fn the_best_supported_of_conflicting_versions_is_shown() {
        let rules = rules();
        let product = rules.product(rules.find("php").unwrap()).unwrap();
        let shown = |versions: &[&str]| {
            let hits: Vec<Hit> = versions
                .iter()
                .enumerate()
                .map(|(index, version)| Hit {
                    source: format!("source {index}"),
                    record: SignalRecord {
                        kind: "header".to_owned(),
                        url: SafeText::from_trusted("http://example.test/"),
                        evidence: SafeText::from_trusted(version),
                    },
                    version: Some((*version).to_owned()),
                    distro: false,
                })
                .collect();
            let choice = choose_version(product, &hits).unwrap();
            (
                choice.text,
                choice.supporting_sources.len(),
                choice.conflicting,
            )
        };
        assert_eq!(shown(&["7.4.3"]), ("7.4.3".to_owned(), 1, false));
        assert_eq!(shown(&["7.4.3", "7.4"]), ("7.4.3".to_owned(), 2, false));
        let supported = ("8.2".to_owned(), 2, true);
        assert_eq!(shown(&["7.4.3", "8.2", "8.2"]), supported);
        assert_eq!(shown(&["8.2", "7.4.3", "8.2"]), supported);
        assert_eq!(shown(&["8.2", "7.4.3"]), ("7.4.3".to_owned(), 1, true));
        assert_eq!(shown(&["7.4.3", "8.2"]), ("7.4.3".to_owned(), 1, true));
        assert_eq!(shown(&["7.4.3", "7.4", "8.2.1"]).0, "7.4.3");
        assert_eq!(shown(&["8.2.1", "7.4", "7.4.3"]).0, "7.4.3");
    }

    #[test]
    fn error_pages_of_distribution_packages_are_recognised() {
        for (product, page, version, distribution) in [
            (
                "nginx",
                "<html><body><h1>404 Not Found</h1><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>",
                "1.18.0",
                true,
            ),
            (
                "tomcat",
                "<html><body><h1>HTTP Status 404</h1><h3>Apache Tomcat/9.0.58 (Ubuntu)</h3></body></html>",
                "9.0.58",
                true,
            ),
            (
                "apache_httpd",
                "<html><body><address>Apache/2.4.57 (Debian) Server at example.test Port 80</address></body></html>",
                "2.4.57",
                true,
            ),
            (
                "apache_httpd",
                "<html><body><address>Apache/2.4.57 (Unix) Server at debian.example.test Port 80</address></body></html>",
                "2.4.57",
                false,
            ),
        ] {
            let mut collector = Collector::new(rules());
            observe(
                &mut collector,
                &response(
                    "http://example.test/missing",
                    &[("Content-Type", "text/html")],
                    page,
                ),
            );
            let technologies = collector.finish();
            let found = find(&technologies, product);
            assert_eq!(found.version.as_ref().unwrap().as_str(), version);
            assert_eq!(found.distribution_hint.is_some(), distribution, "{page}");
            assert_eq!(
                distro::identify(version, &found.signals).is_some(),
                distribution
            );
        }
    }

    #[test]
    fn copies_of_a_script_library_are_reported_separately() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[("Content-Type", "text/html")],
                r#"<html><script src="/a/jquery-3.7.1.min.js"></script><script src="/b/jquery-1.12.4.min.js"></script><script src="/c/jquery-2.2.4.min.js"></script></html>"#,
            ),
        );
        observe(
            &mut collector,
            &response(
                "http://example.test/b/jquery-1.12.4.min.js",
                &[("Content-Type", "application/javascript")],
                "/*! jQuery v1.12.4 | (c) jQuery Foundation */",
            ),
        );
        let copies: Vec<(String, Confidence, usize)> = collector
            .finish()
            .into_iter()
            .filter(|technology| technology.product == "jquery")
            .map(|technology| {
                (
                    technology.version.unwrap().as_str().to_owned(),
                    technology.confidence,
                    technology.signals.len(),
                )
            })
            .collect();
        assert_eq!(
            copies,
            [
                ("1.12.4".to_owned(), Confidence::High, 2),
                ("2.2.4".to_owned(), Confidence::Medium, 1),
                ("3.7.1".to_owned(), Confidence::Medium, 1),
            ]
        );
    }

    #[test]
    fn javascript_banners_and_script_urls_are_detected() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[("Content-Type", "text/html")],
                r#"<html><script src="https://code.jquery.com/jquery-3.5.1.min.js"></script></html>"#,
            ),
        );
        observe(
            &mut collector,
            &response(
                "http://example.test/static/app.js",
                &[("Content-Type", "application/javascript")],
                "/*! jQuery v3.5.1 | (c) OpenJS Foundation */",
            ),
        );
        let technologies = collector.finish();
        let jquery = find(&technologies, "jquery");
        assert_eq!(jquery.version.as_ref().unwrap().as_str(), "3.5.1");
        assert_eq!(jquery.confidence, Confidence::High);
    }

    #[test]
    fn edge_services_and_cookies_are_detected_without_versions() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[
                    ("Server", "cloudflare"),
                    ("CF-RAY", "8a1b2c3d4e5f6a7b-FRA"),
                    ("Set-Cookie", "PHPSESSID=abc; path=/"),
                    ("Set-Cookie", "BIGipServerpool_web=123.456.789; path=/"),
                    ("Content-Type", "text/plain"),
                ],
                "x",
            ),
        );
        let technologies = collector.finish();
        let cloudflare = find(&technologies, "cloudflare");
        assert!(cloudflare.version.is_none());
        assert_eq!(cloudflare.category, "cdn");
        find(&technologies, "f5_bigip");
        let php = find(&technologies, "php");
        assert!(php.version.is_none());
        assert_eq!(php.confidence, Confidence::Low);
    }

    #[test]
    fn hostile_banners_are_sanitised_in_evidence() {
        let mut collector = Collector::new(rules());
        observe(
            &mut collector,
            &response(
                "http://example.test/",
                &[
                    ("Server", "nginx/1.25.3\u{1b}]0;pwned\u{07}"),
                    ("Content-Type", "text/plain"),
                ],
                "x",
            ),
        );
        let technologies = collector.finish();
        let nginx = find(&technologies, "nginx");
        for signal in &nginx.signals {
            assert!(!signal.evidence.as_str().contains('\u{1b}'));
            assert!(!signal.evidence.as_str().contains("pwned"));
        }
    }

    #[test]
    fn probes_are_planned_only_for_detected_products() {
        let rules = rules();
        let wordpress = rules.find("wordpress").unwrap();
        let none = planned_probes(&rules, &BTreeSet::new());
        assert!(none.iter().all(|probe| probe.when == ProbeWhen::Always));
        let some = planned_probes(&rules, &BTreeSet::from([wordpress]));
        assert!(some.iter().any(|probe| probe.path == "/feed/"));
    }

    #[test]
    fn probe_responses_must_match_the_pattern() {
        let rules = rules();
        let mut collector = Collector::new(Arc::clone(&rules));
        let probe = rules
            .probes
            .iter()
            .find(|probe| probe.path == "/feed/")
            .unwrap();
        collector.observe_probe(
            probe,
            &response(
                "http://example.test/feed/",
                &[("Content-Type", "text/html")],
                "<html>Page not found</html>",
            ),
        );
        assert!(collector.finish().is_empty());
        let mut collector = Collector::new(Arc::clone(&rules));
        collector.observe_probe(
            probe,
            &response(
                "http://example.test/feed/",
                &[("Content-Type", "application/rss+xml")],
                "<rss><channel><generator>https://wordpress.org/?v=6.4.2</generator></channel></rss>",
            ),
        );
        let technologies = collector.finish();
        assert_eq!(
            find(&technologies, "wordpress")
                .version
                .as_ref()
                .unwrap()
                .as_str(),
            "6.4.2"
        );
    }
}
