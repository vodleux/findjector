use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::sanitize::SafeText;
use crate::scope::bracketed;

pub const SCHEMA_VERSION: u32 = 3;
pub const OLDEST_READABLE_SCHEMA: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool: ToolInfo,
    pub target: SafeText,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub started_at: String,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub finished_at: String,
    pub duration_seconds: u64,
    #[serde(
        deserialize_with = "crate::sanitize::clean_option",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rechecked_at: Option<String>,
    pub interrupted: bool,
    pub settings: SettingsSummary,
    pub intel_sources: Vec<IntelSourceStatus>,
    pub subdomains: SubdomainSection,
    #[serde(default)]
    pub ports: Vec<AddressReport>,
    pub hosts: Vec<HostReport>,
    pub notes: Vec<Note>,
    pub summary: Summary,
}

pub struct Component<'a> {
    pub host: Cow<'a, str>,
    pub location: &'a str,
    pub technologies: &'a [Technology],
    pub posture: &'a [PostureFinding],
}

impl ScanReport {
    pub fn services(&self) -> impl Iterator<Item = &ServiceReport> {
        self.ports
            .iter()
            .flat_map(|address| address.services.iter())
    }

    pub fn components(&self) -> impl Iterator<Item = Component<'_>> {
        self.hosts
            .iter()
            .map(HostReport::component)
            .chain(self.services().map(ServiceReport::component))
    }

    pub fn technologies(&self) -> impl Iterator<Item = &Technology> {
        self.components()
            .flat_map(|component| component.technologies.iter())
    }

    pub fn technologies_mut(&mut self) -> impl Iterator<Item = &mut Technology> {
        technologies_mut(&mut self.hosts, &mut self.ports)
    }
}

pub fn technologies_mut<'a>(
    hosts: &'a mut [HostReport],
    ports: &'a mut [AddressReport],
) -> impl Iterator<Item = &'a mut Technology> {
    hosts
        .iter_mut()
        .flat_map(|host| host.technologies.iter_mut())
        .chain(
            ports
                .iter_mut()
                .flat_map(|address| address.services.iter_mut())
                .flat_map(|service| service.technologies.iter_mut()),
        )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddressReport {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub address: String,
    #[serde(default)]
    pub names: Vec<SafeText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<SafeText>,
    pub ports_checked: usize,
    pub closed: usize,
    pub unanswered: usize,
    #[serde(default)]
    pub answers_everywhere: bool,
    #[serde(default)]
    pub services: Vec<ServiceReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceReport {
    pub endpoint: SafeText,
    pub host: SafeText,
    pub port: u16,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub service: String,
    pub confirmed: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub greeting: Option<SafeText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<SafeText>,
    #[serde(default)]
    pub web: Vec<SafeText>,
    #[serde(default)]
    pub technologies: Vec<Technology>,
    #[serde(default)]
    pub posture: Vec<PostureFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsSummary>,
}

impl ServiceReport {
    pub fn component(&self) -> Component<'_> {
        Component {
            host: Cow::Owned(format!("{}:{}", bracketed(self.host.as_str()), self.port)),
            location: self.endpoint.as_str(),
            technologies: &self.technologies,
            posture: &self.posture,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub name: String,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SettingsSummary {
    pub requests_per_second: u32,
    pub concurrency_per_host: usize,
    pub parallel_hosts: usize,
    pub max_depth: usize,
    pub max_requests_per_host: usize,
    pub max_minutes_per_host: u64,
    pub allow_private: bool,
    pub insecure_tls: bool,
    pub subdomain_discovery: bool,
    pub passive_sources: bool,
    pub content_discovery: bool,
    pub exposure_checks: bool,
    pub takeover_checks: bool,
    #[serde(deserialize_with = "crate::sanitize::clean_string", default)]
    pub ports: String,
    #[serde(default)]
    pub port_connections_per_second: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SafeText>,
    pub online_intel: bool,
    pub content_wordlist_entries: usize,
    pub subdomain_wordlist_entries: usize,
    pub rule_files: Vec<SafeText>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelSourceStatus {
    pub source: SafeText,
    pub available: bool,
    #[serde(deserialize_with = "crate::sanitize::clean_option", default)]
    pub fetched_at: Option<String>,
    pub age_days: Option<u64>,
    pub stale: bool,
    pub entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteLevel {
    Info,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Note {
    pub level: NoteLevel,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub stage: String,
    pub message: SafeText,
}

impl Note {
    pub fn info(stage: &str, message: &str) -> Self {
        Self {
            level: NoteLevel::Info,
            stage: stage.to_owned(),
            message: SafeText::from_untrusted_with_limit(message, 600),
        }
    }

    pub fn warning(stage: &str, message: &str) -> Self {
        Self {
            level: NoteLevel::Warning,
            stage: stage.to_owned(),
            message: SafeText::from_untrusted_with_limit(message, 600),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubdomainSource {
    Target,
    CrtSh,
    CertSpotter,
    Archive,
    Dns,
    Cname,
    Certificate,
    Http,
    Permutation,
    Wordlist,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubdomainSection {
    pub wildcard: Option<WildcardInfo>,
    pub records: Vec<SubdomainRecord>,
    #[serde(default)]
    pub takeovers: Vec<TakeoverFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WildcardInfo {
    #[serde(deserialize_with = "crate::sanitize::clean_list", default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotating: bool,
    pub suppressed_candidates: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainRecord {
    pub name: SafeText,
    pub sources: Vec<SubdomainSource>,
    pub resolved: bool,
    #[serde(deserialize_with = "crate::sanitize::clean_list", default)]
    pub addresses: Vec<String>,
    pub cname_chain: Vec<SafeText>,
    pub wildcard_match: bool,
    pub live: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverStatus {
    Likely,
    Possible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TakeoverFinding {
    pub subdomain: SafeText,
    pub cname: SafeText,
    pub service: SafeText,
    pub status: TakeoverStatus,
    pub evidence: Vec<SafeText>,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub statement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostReport {
    pub origin: SafeText,
    pub host: SafeText,
    #[serde(deserialize_with = "crate::sanitize::clean_list", default)]
    pub addresses: Vec<String>,
    pub status: u16,
    pub final_url: SafeText,
    pub title: Option<SafeText>,
    pub server_banner: Option<SafeText>,
    pub redirect_note: Option<SafeText>,
    pub content: Vec<ContentRecord>,
    pub technologies: Vec<Technology>,
    #[serde(default)]
    pub exposures: Vec<ExposureFinding>,
    #[serde(default)]
    pub javascript: JavaScriptSummary,
    #[serde(default)]
    pub posture: Vec<PostureFinding>,
    #[serde(default)]
    pub tls: Option<TlsSummary>,
    #[serde(default)]
    pub favicon_hash: Option<i32>,
    pub stats: HostStats,
    pub notes: Vec<Note>,
}

impl HostReport {
    pub fn component(&self) -> Component<'_> {
        Component {
            host: self.label(),
            location: self.origin.as_str(),
            technologies: &self.technologies,
            posture: &self.posture,
        }
    }

    pub fn other_port(&self) -> Option<u16> {
        Url::parse(self.origin.as_str())
            .ok()
            .and_then(|url| url.port_or_known_default())
            .filter(|port| !matches!(port, 80 | 443))
    }

    pub fn label(&self) -> Cow<'_, str> {
        let host = self.host.as_str();
        self.other_port().map_or(Cow::Borrowed(host), |port| {
            Cow::Owned(format!("{}:{port}", bracketed(host)))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureFinding {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub check: String,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub title: String,
    pub severity: Severity,
    pub url: SafeText,
    pub evidence: SafeText,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsSummary {
    pub subject: Option<SafeText>,
    pub issuer: Option<SafeText>,
    #[serde(default)]
    pub names: Vec<SafeText>,
    #[serde(deserialize_with = "crate::sanitize::clean_option", default)]
    pub not_before: Option<String>,
    #[serde(deserialize_with = "crate::sanitize::clean_option", default)]
    pub not_after: Option<String>,
    pub days_remaining: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostStats {
    pub requests: usize,
    pub failed_requests: usize,
    pub directories_calibrated: usize,
    pub directories_wordlisted: usize,
    pub soft404_suppressed: usize,
    pub trap_rejections: usize,
    pub out_of_scope_links: usize,
    pub budget_exhausted: bool,
    pub duration_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentSource {
    Seed,
    Crawl,
    Redirect,
    Wordlist,
    Learned,
    Fingerprint,
    Robots,
    Sitemap,
    Script,
    Header,
    Comment,
    Archive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    Page,
    Directory,
    Asset,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentRecord {
    pub url: SafeText,
    pub status: u16,
    pub kind: ContentKind,
    pub length: usize,
    pub content_type: SafeText,
    pub title: Option<SafeText>,
    pub redirect: Option<SafeText>,
    pub sources: Vec<ContentSource>,
    pub reason: SafeText,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<PageAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageAccess {
    LoginOnly,
    Differs,
    Open,
    Unchecked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Technology {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub product: String,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub name: String,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub category: String,
    pub version: Option<SafeText>,
    pub confidence: Confidence,
    pub confidence_reason: SafeText,
    pub distribution_hint: Option<SafeText>,
    pub signals: Vec<SignalRecord>,
    #[serde(deserialize_with = "crate::sanitize::clean_option", default)]
    pub cpe: Option<String>,
    pub lifecycle: Option<Lifecycle>,
    pub vulnerability_note: SafeText,
    #[serde(default)]
    pub cves_checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<DistributionPackage>,
    pub findings: Vec<CveFinding>,
}

impl Technology {
    pub fn release(&self) -> String {
        self.version.as_ref().map_or_else(
            || self.name.clone(),
            |version| format!("{} {}", self.name, version.as_str()),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SignalRecord {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub kind: String,
    pub url: SafeText,
    pub evidence: SafeText,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lifecycle {
    pub cycle: SafeText,
    pub end_of_life: bool,
    pub end_of_life_date: Option<SafeText>,
    pub latest_in_cycle: Option<SafeText>,
    pub behind_latest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveFinding {
    pub cve: SafeText,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub statement: String,
    pub summary: SafeText,
    pub published: Option<SafeText>,
    pub cvss: Option<CvssScore>,
    pub known_exploited: Option<KnownExploited>,
    pub epss: Option<EpssScore>,
    pub exploit_references: Vec<ExploitReference>,
    pub match_evidence: SafeText,
    pub caveats: Vec<SafeText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_fix: Option<PackageFix>,
}

impl CveFinding {
    pub fn is_unlisted(&self) -> bool {
        self.package_fix
            .as_ref()
            .is_some_and(|fix| fix.status == PackageFixStatus::NotListed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageFixStatus {
    Unpatched,
    Undetermined,
    NotListed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseFixState {
    Unfixed,
    PerhapsFixed,
    Fixed,
    NotAffected,
    NoRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFix {
    pub release: SafeText,
    pub state: ReleaseFixState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<SafeText>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageFix {
    pub status: PackageFixStatus,
    #[serde(default)]
    pub releases: Vec<ReleaseFix>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuledOutCve {
    pub cve: SafeText,
    pub reason: SafeText,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributionPackage {
    pub distribution: SafeText,
    pub name: SafeText,
    pub releases: Vec<SafeText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<SafeText>,
    #[serde(default)]
    pub ruled_out: Vec<RuledOutCve>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssScore {
    pub version: SafeText,
    pub score: f64,
    pub severity: SafeText,
    pub vector: SafeText,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownExploited {
    pub date_added: SafeText,
    pub ransomware_use: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpssScore {
    pub score: f64,
    pub percentile: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitReference {
    pub edb_id: u64,
    pub title: SafeText,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub url: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureFinding {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub check: String,
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub title: String,
    pub severity: Severity,
    pub url: SafeText,
    pub status: u16,
    pub evidence: SafeText,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JavaScriptSummary {
    pub files_analyzed: usize,
    pub endpoints: Vec<SafeText>,
    pub source_maps: Vec<SafeText>,
    pub secrets: Vec<SecretFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretFinding {
    #[serde(deserialize_with = "crate::sanitize::clean_string")]
    pub kind: String,
    pub url: SafeText,
    pub masked: SafeText,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub subdomains_found: usize,
    pub subdomains_resolved: usize,
    pub takeover_candidates: usize,
    pub live_hosts: usize,
    #[serde(default)]
    pub open_ports: usize,
    pub content_records: usize,
    pub technologies: usize,
    pub versions_identified: usize,
    pub potential_cves: usize,
    pub known_exploited_cves: usize,
    pub cves_with_public_exploit: usize,
    #[serde(default)]
    pub ruled_out_cves: usize,
    pub end_of_life_products: usize,
    pub exposures: usize,
    #[serde(default)]
    pub posture_findings: usize,
    pub javascript_endpoints: usize,
    pub javascript_secrets: usize,
    #[serde(deserialize_with = "crate::sanitize::clean_list", default)]
    pub edge_services: Vec<String>,
}
