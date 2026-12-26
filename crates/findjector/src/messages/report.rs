use super::counted;

pub const REPORT_SUMMARY: &str = "Summary";
pub const REPORT_METRIC: &str = "Metric";
pub const REPORT_VALUE: &str = "Value";
pub const REPORT_SUBDOMAINS: &str = "Subdomains";
pub const REPORT_RESOLVED_SUBDOMAINS: &str = "Resolved subdomains";
pub const REPORT_TAKEOVER_CANDIDATES: &str = "Takeover candidates";
pub const REPORT_SUBDOMAIN_TAKEOVER_CANDIDATES: &str = "Subdomain takeover candidates";
pub const REPORT_LIVE_HOSTS: &str = "Live hosts";
pub const REPORT_CONTENT_RECORDS: &str = "Content records";
pub const REPORT_TECHNOLOGIES: &str = "Technologies";
pub const REPORT_VERSIONS_IDENTIFIED: &str = "Versions identified";
pub const REPORT_POTENTIAL_CVES: &str = "Potentially affecting CVEs";
pub const REPORT_POTENTIAL_CVES_SHORT: &str = "Potential CVEs";
pub const REPORT_CISA_KEV: &str = "CISA KEV";
pub const REPORT_PUBLIC_EXPLOITS: &str = "CVEs with public exploit reference";
pub const REPORT_PUBLIC_EXPLOITS_SHORT: &str = "Public exploit refs";
pub const REPORT_END_OF_LIFE_PRODUCTS: &str = "End-of-life products";
pub const REPORT_END_OF_LIFE_SHORT: &str = "End-of-life";
pub const REPORT_EXPOSURES: &str = "Exposures";
pub const REPORT_POSTURE: &str = "Security posture";
pub const REPORT_TLS: &str = "TLS certificate";
pub const REPORT_TLS_SUBJECT: &str = "Subject";
pub const REPORT_TLS_ISSUER: &str = "Issuer";
pub const REPORT_TLS_EXPIRES: &str = "Expires";
pub const REPORT_TLS_NAMES: &str = "Names";
pub const REPORT_FAVICON_HASH: &str = "Favicon hash (Shodan http.favicon.hash)";
pub const REPORT_JAVASCRIPT: &str = "JavaScript";
pub const REPORT_JAVASCRIPT_ENDPOINTS: &str = "JavaScript endpoints";
pub const REPORT_JAVASCRIPT_SECRETS: &str = "JavaScript secrets (masked)";
pub const REPORT_EDGE_SERVICES: &str = "Edge services";
pub const REPORT_CVE: &str = "CVE";
pub const REPORT_CVSS: &str = "CVSS";
pub const REPORT_KEV: &str = "KEV";
pub const REPORT_EPSS: &str = "EPSS";
pub const REPORT_EXPLOIT_REFS: &str = "Exploit refs";
pub const REPORT_SUMMARY_AND_EVIDENCE: &str = "Summary / evidence";
pub const REPORT_SINCE: &str = "since";
pub const REPORT_RANSOMWARE: &str = "ransomware";
pub const REPORT_RANSOMWARE_KNOWN: &str = "ransomware use known";
pub const REPORT_EVIDENCE: &str = "Evidence";
pub const REPORT_VERIFIED: &str = "verified";
pub const REPORT_UNVERIFIED: &str = "unverified";
pub const REPORT_EXPLOIT_DB: &str = "Exploit-DB";
pub const REPORT_REFERENCE_ONLY: &str = "reference only";
pub const REPORT_CAVEAT: &str = "Caveat";
pub const REPORT_UNKNOWN_VERSION: &str = "unknown";
pub const REPORT_CATEGORY: &str = "Category";
pub const REPORT_CONFIDENCE: &str = "Confidence";
pub const REPORT_NOTE: &str = "Note";
pub const REPORT_CPE: &str = "CPE";
pub const REPORT_RELEASE_CYCLE: &str = "Release cycle";
pub const REPORT_END_OF_LIFE: &str = "end of life";
pub const REPORT_EOL_TAG: &str = "EOL";
pub const REPORT_LATEST: &str = "latest";
pub const REPORT_BEHIND: &str = "behind";
pub const REPORT_ASSESSMENT: &str = "Assessment";
pub const REPORT_SIGNAL: &str = "Signal";
pub const REPORT_AT: &str = "at";
pub const REPORT_CVE_FINDINGS: &str = "CVE findings";
pub const REPORT_NEWLY_EXPLOITED: &str = "Now listed in CISA KEV";
pub const REPORT_HOST: &str = "Host";
pub const REPORT_DETAILS: &str = "Details";
pub const REPORT_HTTP_STATUS: &str = "HTTP status";
pub const REPORT_FINAL_URL: &str = "Final URL";
pub const REPORT_TITLE: &str = "Title";
pub const REPORT_SERVER_BANNER: &str = "Server banner";
pub const REPORT_ADDRESSES: &str = "Addresses";
pub const REPORT_REDIRECTS: &str = "Redirects";
pub const REPORT_SEVERITY: &str = "Severity";
pub const REPORT_CHECK: &str = "Check";
pub const REPORT_URL: &str = "URL";
pub const REPORT_SOURCE_MAP_PUBLISHED: &str = "Source map published";
pub const REPORT_CONTENT: &str = "Content";
pub const REPORT_STATUS: &str = "Status";
pub const REPORT_KIND: &str = "Kind";
pub const REPORT_SOURCES: &str = "Sources";
pub const REPORT_REASON: &str = "Reason";
pub const REPORT_STARTED: &str = "Started";
pub const REPORT_FINISHED: &str = "Finished";
pub const REPORT_RECHECKED: &str = "Rechecked";
pub const REPORT_DURATION: &str = "Duration";
pub const REPORT_TOOL: &str = "Tool";
pub const REPORT_INTEL_SOURCES: &str = "Intel sources";
pub const REPORT_SOURCE: &str = "Source";
pub const REPORT_AVAILABLE: &str = "Available";
pub const REPORT_AGE_DAYS: &str = "Age (days)";
pub const REPORT_STALE: &str = "Stale";
pub const REPORT_ENTRIES: &str = "Entries";
pub const REPORT_SUBDOMAIN: &str = "Subdomain";
pub const REPORT_CNAME: &str = "CNAME";
pub const REPORT_SERVICE: &str = "Service";
pub const REPORT_NAME: &str = "Name";
pub const REPORT_RESOLVED: &str = "Resolved";
pub const REPORT_LIVE: &str = "Live";
pub const REPORT_NOTES: &str = "Notes";
pub const REPORT_NOT_AVAILABLE: &str = "-";
pub const REPORT_NO_CHANGES: &str = "No changes.";
pub const REPORT_VERSION_CHANGES: &str = "Version changes";

pub fn report_title(product: &str, target: &str) -> String {
    format!("{product} report: {target}")
}

pub fn report_diff_title(product: &str, before: &str, after: &str) -> String {
    format!("{product} diff: {before} → {after}")
}

pub fn report_rechecked(time: &str) -> String {
    format!(" · rechecked {time}")
}

pub fn report_duration_seconds(seconds: u64) -> String {
    format!("{seconds} s")
}

pub fn report_cve_count(count: usize) -> String {
    format!("{count} CVE")
}

pub fn report_request_stats(
    requests: usize,
    failed: usize,
    suppressed: usize,
    calibrated: usize,
) -> String {
    format!(
        "{}, {failed} failed, {suppressed} soft-404 suppressed, {calibrated} directories calibrated",
        counted(requests, "request")
    )
}

pub fn report_files_analysed(count: usize) -> String {
    format!("{} analysed", counted(count, "file"))
}

pub fn report_possible_secret(kind: &str, location: &str, masked: &str) -> String {
    format!("Possible {kind} in {location}: {masked}")
}

pub fn report_referenced_endpoints(count: usize) -> String {
    format!("{count} referenced endpoints")
}

pub fn report_content_count(count: usize) -> String {
    format!("Content ({count})")
}

pub fn report_subdomain_names(count: usize) -> String {
    counted(count, "name")
}

pub fn report_tls_expiry(not_after: Option<&str>, days: Option<i64>) -> String {
    match (not_after, days) {
        (Some(date), Some(days)) if days < 0 => {
            format!("{date} (expired {} days ago)", days.saturating_neg())
        }
        (Some(date), Some(days)) => format!("{date} ({days} days left)"),
        (Some(date), None) => date.to_owned(),
        (None, _) => "-".to_owned(),
    }
}

pub fn report_paths_count(count: usize) -> String {
    counted(count, "path")
}

pub fn report_ruled_out(distribution: &str, cve: &str, reason: &str) -> String {
    format!("Ruled out by {distribution} records: {cve} ({reason})")
}
