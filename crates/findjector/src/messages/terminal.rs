use super::counted;

pub const VIEW_OVERVIEW: &str = "Overview";
pub const VIEW_SUBDOMAINS: &str = "Subdomains";
pub const VIEW_HOSTS: &str = "Hosts";
pub const VIEW_TECHNOLOGIES: &str = "Technologies";
pub const VIEW_VULNERABILITIES: &str = "Vulnerabilities";
pub const VIEW_RECHECK_NEW: &str = "New vulnerabilities";
pub const VIEW_RECHECK_EXPLOITED: &str = "Now known to be exploited";
pub const VIEW_RECHECK_GONE: &str = "No longer matched";
pub const VIEW_RECHECK_END_OF_LIFE: &str = "Reached end of life";
pub const RECHECK_NO_CHANGES: &str = "No changes since that scan.";
pub const VIEW_EXPOSURES: &str = "Exposures";
pub const VIEW_TAKEOVERS: &str = "Takeover candidates";
pub const VIEW_POSTURE: &str = "Security posture";
pub const VIEW_PATHS: &str = "Discovered paths";
pub const VIEW_NOTABLE_PATHS: &str = "Notable paths";
pub const VIEW_SECRETS: &str = "JavaScript secrets (masked)";

pub const VIEW_METRIC: &str = "Metric";
pub const VIEW_VALUE: &str = "Value";
pub const VIEW_HOST: &str = "Host";
pub const VIEW_ADDRESS: &str = "Address";
pub const VIEW_HTTP: &str = "HTTP";
pub const VIEW_SERVER: &str = "Server";
pub const VIEW_TITLE: &str = "Title";
pub const VIEW_FOUND_VIA: &str = "Found via";
pub const VIEW_TECHNOLOGY: &str = "Technology";
pub const VIEW_VERSION: &str = "Version";
pub const VIEW_CATEGORY: &str = "Category";
pub const VIEW_CONFIDENCE: &str = "Confidence";
pub const VIEW_HOSTS_COLUMN: &str = "Hosts";
pub const VIEW_CVES: &str = "CVEs";
pub const VIEW_STATUS: &str = "Status";
pub const VIEW_CVE: &str = "CVE";
pub const VIEW_PRODUCT: &str = "Product";
pub const VIEW_CVSS: &str = "CVSS";
pub const VIEW_EPSS: &str = "EPSS";
pub const VIEW_KEV: &str = "KEV";
pub const VIEW_EXPLOIT: &str = "Exploit";
pub const VIEW_DISTRO_FIX: &str = "Distro fix";
pub const VIEW_FIX_MISSING: &str = "missing";
pub const VIEW_FIX_NONE_YET: &str = "none yet";
pub const VIEW_FIX_POSSIBLE: &str = "possible";
pub const VIEW_FIX_NOT_LISTED: &str = "not listed";
pub const VIEW_SEVERITY: &str = "Severity";
pub const VIEW_FINDING: &str = "Finding";
pub const VIEW_URL: &str = "URL";
pub const VIEW_SUBDOMAIN: &str = "Subdomain";
pub const VIEW_CNAME: &str = "CNAME";
pub const VIEW_SERVICE: &str = "Service";
pub const VIEW_PATHS_COLUMN: &str = "Paths";
pub const VIEW_PAGES: &str = "Pages";
pub const VIEW_DIRECTORIES: &str = "Dirs";
pub const VIEW_FILES: &str = "Files";
pub const VIEW_ASSETS: &str = "Assets";
pub const VIEW_BLOCKED: &str = "401/403";
pub const VIEW_KIND: &str = "Kind";
pub const VIEW_PATH: &str = "Path";
pub const VIEW_TYPE: &str = "Type";
pub const VIEW_LOCATION: &str = "Location";

pub const VIEW_METRIC_SUBDOMAINS: &str = "Subdomains";
pub const VIEW_METRIC_RESOLVED: &str = "Resolved";
pub const VIEW_METRIC_LIVE: &str = "Live hosts";
pub const VIEW_METRIC_PATHS: &str = "Paths";
pub const VIEW_METRIC_TECHNOLOGIES: &str = "Technologies";
pub const VIEW_METRIC_VERSIONS: &str = "Versions";
pub const VIEW_METRIC_ENDPOINTS: &str = "JS endpoints";
pub const VIEW_METRIC_CVES: &str = "CVEs";
pub const VIEW_METRIC_KEV: &str = "CISA KEV";
pub const VIEW_METRIC_EXPLOITS: &str = "Public exploits";
pub const VIEW_METRIC_EOL: &str = "End-of-life";
pub const VIEW_METRIC_EXPOSURES: &str = "Exposures";
pub const VIEW_METRIC_POSTURE: &str = "Posture";
pub const VIEW_METRIC_TAKEOVERS: &str = "Takeovers";
pub const VIEW_METRIC_SECRETS: &str = "JS secrets";
pub const VIEW_METRIC_RULED_OUT: &str = "CVEs ruled out";

pub const VIEW_FIELD: &str = "Field";
pub const VIEW_TLS_SUBJECT: &str = "TLS subject";
pub const VIEW_TLS_ISSUER: &str = "TLS issuer";
pub const VIEW_TLS_EXPIRES: &str = "TLS expires";
pub const VIEW_TLS_NAMES: &str = "TLS names";
pub const VIEW_REQUESTS: &str = "Requests";
pub const VIEW_ENDPOINT: &str = "endpoint";
pub const VIEW_STAGE: &str = "Stage";
pub const VIEW_MESSAGE: &str = "Message";
pub const VIEW_NO: &str = "no";
pub const VIEW_DETAILS_HINT: &str = "click a host to expand its full record";

pub const VIEW_NONE: &str = "—";

pub fn view_hidden_columns(names: &str) -> String {
    format!("hidden at this width: {names}")
}
pub const VIEW_UNKNOWN: &str = "unknown";
pub const VIEW_NOT_CHECKED: &str = "not checked";
pub const VIEW_END_OF_LIFE: &str = "end of life";
pub const VIEW_CURRENT: &str = "current";
pub const VIEW_YES: &str = "yes";
pub const VIEW_LIKELY: &str = "likely";
pub const VIEW_POSSIBLE: &str = "possible";

pub fn view_caption(target: &str, duration: &str) -> String {
    format!("{target} · {duration}")
}

pub fn recheck_caption(target: &str, scanned: &str, cves: usize) -> String {
    format!(
        "{target} · scanned {scanned} · {} now",
        counted(cves, "potential CVE")
    )
}

pub fn view_behind(services: &str) -> String {
    format!(" · behind {services}")
}

pub fn view_duration(seconds: u64) -> String {
    let minutes = seconds / 60;
    if minutes == 0 {
        format!("{seconds}s")
    } else {
        format!("{minutes}m {:02}s", seconds % 60)
    }
}

pub fn view_more_rows(count: usize) -> String {
    format!("… {count} more in the report files (--html, --json, --markdown)")
}

pub fn view_unresolved(count: usize) -> String {
    format!("{count} names did not resolve; they are listed in the report files")
}

pub fn view_wildcard(suppressed: usize) -> String {
    format!("wildcard DNS detected; {suppressed} candidates matching it were dropped")
}

pub fn view_host_count(count: usize) -> String {
    counted(count, "host")
}

pub fn view_hosts_list(count: usize, names: &str) -> String {
    format!("{}: {names}", counted(count, "host"))
}

pub fn view_kev_count(cves: usize, kev: usize) -> String {
    format!("{cves} (KEV {kev})")
}

pub fn view_latest(version: &str) -> String {
    format!("latest {version}")
}

pub fn view_redirect(target: &str) -> String {
    format!("→ {target}")
}

pub fn view_extra_addresses(first: &str, extra: usize) -> String {
    format!("{first} +{extra}")
}

pub fn view_score(score: f64, label: &str) -> String {
    format!("{score:.1} {label}")
}

pub fn view_percent(value: f64) -> String {
    format!("{value:.1}%")
}

pub fn view_tables_caption(found: usize, resolved: usize, live: usize) -> String {
    format!("{found} found · {resolved} resolved · {live} live")
}

pub fn view_records_caption(count: usize) -> String {
    counted(count, "record")
}
