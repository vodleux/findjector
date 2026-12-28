mod ports;
mod report;
mod session;
mod terminal;

pub use ports::*;
pub use report::*;
pub use session::*;
pub use terminal::*;

use std::fmt::Display;
use std::net::IpAddr;
use std::path::Path;

use crate::scope::AddressClass;

pub fn counted(count: impl Display, noun: &str) -> String {
    let count = count.to_string();
    let plural = if count == "1" { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

pub const PRODUCT_NAME: &str = "Findjector";
pub const PRODUCT_URL: &str = "https://findjector.com";
pub const PRODUCT_TAGLINE: &str = "web recon and prioritization";

pub const CLI_ABOUT: &str = "Discovers subdomains, content, and software versions; maps findings to CVE, KEV, EPSS, and end-of-life data. Never exploits targets. Use only on systems you own or are authorized to test.";
pub const CLI_USAGE: &str = "findjector [OPTIONS] <COMMAND>";
pub const CLI_HELP_TEMPLATE: &str = "{about}\n\nUsage: {usage}\n\n{all-args}\n";
pub const CLI_HEADING_COMMANDS: &str = "Commands";
pub const CLI_HEADING_OPTIONS: &str = "Options";
pub const CLI_HEADING_ARGUMENTS: &str = "Arguments";
pub const CLI_HELP_FLAG: &str = "Print help";
pub const CLI_VERSION_FLAG: &str = "Print version";
pub const CLI_QUIET: &str = "Hide banner and progress lines";
pub const CLI_CONFIG: &str = "Config file (default: ~/.config/findjector/config.toml)";
pub const CLI_SCAN_ABOUT: &str = "Scan a target and produce a report";
pub const CLI_SCAN_USAGE: &str =
    "findjector scan [OPTIONS] <TARGET>\n       findjector scan [OPTIONS] --targets-file <FILE>";
pub const CLI_UPDATE_ABOUT: &str =
    "Refresh the intel cache (NVD, OSV, Exploit-DB, CISA KEV, EPSS, endoflife.date)";
pub const CLI_UPDATE_USAGE: &str = "findjector update [OPTIONS]";
pub const CLI_SCAN_TARGET: &str =
    "Domain, IP address, or URL (e.g. example.com, http://example.com:8080)";
pub const CLI_SCAN_TARGETS_FILE: &str =
    "Read targets from this file, one per line; blank lines and lines starting with # are skipped";
pub const CLI_SCAN_PROFILE: &str = "Preset budgets: quick (fast overview), standard (default), deep (more requests, rounds and permutations); explicit limits still win";
pub const CLI_SCAN_FAIL_ON: &str =
    "Exit with code 3 when a finding at or above this severity is reported (for CI)";
pub const CLI_SCAN_JSONL: &str =
    "Stream one JSON object per finished host, address and target to this new file";
pub const CLI_DIFF_FAIL_ON_NEW: &str = "Exit with code 3 when the newer report adds CVEs, KEV listings, exposures, posture findings, takeover candidates or open ports";
pub const CLI_SCAN_JSON: &str = "Write the JSON report to this file";
pub const CLI_SCAN_MARKDOWN: &str = "Write the Markdown report to this file";
pub const CLI_SCAN_WORDLIST: &str = "Wordlist for content discovery (default: embedded list)";
pub const CLI_SCAN_SUBDOMAIN_WORDLIST: &str =
    "Wordlist for subdomain discovery (default: embedded list)";
pub const CLI_SCAN_NO_SUBDOMAINS: &str = "Skip subdomain discovery";
pub const CLI_SCAN_NO_PASSIVE: &str =
    "Do not query passive sources (crt.sh, CertSpotter, Wayback Machine)";
pub const CLI_SCAN_NO_CONTENT: &str = "Skip content discovery; probe landing pages only";
pub const CLI_SCAN_RATE: &str = "Max requests per second per host (default: 10)";
pub const CLI_SCAN_CONCURRENCY: &str = "Concurrent connections per host (default: 4)";
pub const CLI_SCAN_MAX_DEPTH: &str = "Max directory depth for wordlist brute force (default: 2)";
pub const CLI_SCAN_MAX_REQUESTS: &str = "Max content-discovery requests per host (default: 2000); version probes and exposure checks add up to about 100";
pub const CLI_SCAN_MAX_MINUTES: &str = "Max content-discovery time per host, in minutes (default: 10); the version and exposure checks after it get the same limit; intel downloads are not counted";
pub const CLI_SCAN_MAX_HOSTS: &str = "Max hosts for content discovery (default: 25)";
pub const CLI_RESOLVER: &str = "DNS resolver to use (default: system)";
pub const CLI_SCAN_ALLOW_PRIVATE: &str =
    "Allow connections to loopback, private, and link-local addresses";
pub const CLI_SCAN_ALLOW_PUBLIC_SUFFIX: &str = "Allow a target that is a public suffix or a single-label name (every host under it is in scope)";
pub const CLI_SCAN_INSECURE: &str = "Do not verify the target TLS certificate";
pub const CLI_UPDATE_FORCE: &str = "Re-download every source, even data from the last day";
pub const CLI_UPDATE_SOURCE: &str =
    "Only refresh this source (kev, epss, exploitdb, eol, nvd, osv); repeatable";
pub const CLI_UPDATE_CPE: &str =
    "Only refresh NVD data for this vendor:product (e.g. php:php); repeatable";
pub const CLI_HEADING_OUTPUT: &str = "Output";
pub const CLI_HEADING_DISCOVERY: &str = "Discovery";
pub const CLI_HEADING_LIMITS: &str = "Limits";
pub const CLI_HEADING_NETWORK: &str = "Network";
pub const CLI_SCAN_HTML: &str = "Write a self-contained HTML report to this file";
pub const CLI_SCAN_SARIF: &str = "Write a SARIF 2.1.0 report to this file";
pub const CLI_SCAN_CSV: &str = "Write a CSV export to this file";
pub const CLI_SCAN_OUTPUT_DIR: &str = "Write every report format into this directory";
pub const CLI_SCAN_RESUME: &str =
    "Checkpoint file: resume an interrupted scan from it, or create it for this scan";
pub const CLI_SCAN_NO_EXPOSURE: &str =
    "Skip evidence-verified exposure checks (.git, .env, backups, phpinfo, ...)";
pub const CLI_SCAN_NO_TAKEOVER: &str = "Skip subdomain takeover checks";
pub const CLI_SCAN_OFFLINE: &str =
    "Use only the local intel cache; do not fetch missing NVD or end-of-life data";
pub const CLI_SCAN_PARALLEL_HOSTS: &str = "Hosts scanned in parallel (default: 2)";
pub const CLI_RULES_PATH: &str =
    "Extra fingerprint rule file or directory of .toml files; repeatable";
pub const CLI_DIFF_ABOUT: &str = "Compare two JSON reports and show what changed";
pub const CLI_DIFF_USAGE: &str = "findjector diff [OPTIONS] <BEFORE> <AFTER>";
pub const CLI_DIFF_BEFORE: &str = "Older JSON report";
pub const CLI_DIFF_AFTER: &str = "Newer JSON report";
pub const CLI_DIFF_JSON: &str = "Print the difference as JSON instead of Markdown";
pub const CLI_RECHECK_ABOUT: &str = "Match the versions in a JSON report against current vulnerability data, without contacting the target";
pub const CLI_RECHECK_USAGE: &str = "findjector recheck [OPTIONS] <REPORT>...";
pub const CLI_RECHECK_REPORT: &str = "JSON reports written by earlier scans";
pub const CLI_RECHECK_IN_PLACE: &str =
    "Replace each JSON report with the rechecked one, so the next recheck lists only later changes";
pub const CLI_RECHECK_FAIL_ON_NEW: &str =
    "Exit with code 3 when a CVE is new or has been added to CISA KEV since the report";
pub const CLI_RULES_ABOUT: &str = "List or validate fingerprint rules";
pub const CLI_RULES_USAGE: &str = "findjector rules <list|check> [OPTIONS]";
pub const CLI_RULES_LIST_ABOUT: &str = "List known products and rule counts";
pub const CLI_RULES_CHECK_ABOUT: &str = "Validate rule files without scanning";

pub const SECRET_PLACEHOLDER: &str = "[redacted]";
pub const MASKED_ENTIRELY: &str = "[masked]";
pub const MASKED_PREFIX: &str = "[masked";
pub const FALLBACK_FILE_COMPONENT: &str = "target";
pub const SECRET_KIND_URL_PASSWORD: &str = "password in an address";
pub const SECRET_KIND_PRIVATE_KEY: &str = "private key";
pub const SECRET_KIND_JWT: &str = "JWT";
pub const SECRET_KIND_AWS_KEY: &str = "AWS access key";
pub const SECRET_KIND_GITHUB_TOKEN: &str = "GitHub token";
pub const SECRET_KIND_SLACK_TOKEN: &str = "Slack token";
pub const SECRET_KIND_STRIPE_KEY: &str = "Stripe key";
pub const SECRET_KIND_GOOGLE_KEY: &str = "Google API key";
pub const SECRET_KIND_ASSIGNMENT: &str = "password or secret assignment";
pub const SECRET_KIND_LONG_TOKEN: &str = "long token";
pub const SECRET_KIND_QUERY: &str = "query parameter";

pub fn masked_secret(kind: &str, preview: &str, length: usize) -> String {
    if preview.is_empty() {
        return format!("[masked: {kind}, {length} chars]");
    }
    format!("[masked: {kind}, {preview}…, {length} chars]")
}

pub const IO_NOT_A_FILE: &str = "not a regular file";
pub const IO_NOT_A_REGULAR_FILE: &str = "not a regular file";
pub const IO_NOT_A_DIRECTORY: &str = "not a directory that can be used safely";
pub const IO_SYMLINK_DIRECTORY: &str =
    "is a symbolic link; pass the directory it points to instead";
pub const IO_TEMP_COLLISION: &str = "temporary file name collision";
pub const IO_FILE_TOO_LARGE: &str = "file exceeds size limit";

pub const TARGET_EMPTY: &str = "target cannot be empty";
pub const TARGET_HAS_CREDENTIALS: &str = "target URL must not include credentials";
pub const TARGET_HAS_NO_HOST: &str = "target has no host";
pub const HOSTNAME_LENGTH_INVALID: &str = "hostname is empty or longer than 253 characters";

pub fn target_invalid(detail: &str) -> String {
    format!("invalid target: {detail}")
}

pub fn target_scheme_unsupported(scheme: &str) -> String {
    format!("unsupported scheme: {scheme} (only http and https)")
}

pub fn hostname_label_invalid(hostname: &str) -> String {
    format!("hostname contains an invalid label: {hostname}")
}

fn address_class_name(class: AddressClass) -> &'static str {
    match class {
        AddressClass::Public => "public",
        AddressClass::Loopback => "loopback",
        AddressClass::Private => "private network",
        AddressClass::LinkLocal => "link-local",
        AddressClass::Metadata => "cloud metadata",
        AddressClass::Reserved => "reserved",
        AddressClass::Unroutable => "unroutable",
    }
}

pub fn address_denied(address: IpAddr, class: AddressClass) -> String {
    format!(
        "connection to {address} denied ({class} address)",
        class = address_class_name(class)
    )
}

pub const CONFIG_NO_HOME: &str =
    "cannot determine cache directory: HOME is unset; set FINDJECTOR_CACHE_DIR";
pub const SOURCE_URL_MUST_BE_HTTPS: &str = "source URL must use https";
pub const RESOLVER_FORMAT: &str = "must be IP or IP:PORT";
pub const USER_AGENT_INVALID: &str = "must contain printable ASCII only";

pub fn config_read_failed(path: &Path, detail: &str) -> String {
    format!("failed to read config file ({}): {detail}", path.display())
}

pub fn config_parse_failed(path: &Path, detail: &str) -> String {
    format!("invalid config file ({}): {detail}", path.display())
}

pub fn config_value_invalid(field: &str, detail: &str) -> String {
    format!("invalid value ({field}): {detail}")
}

pub fn value_out_of_range(min: &str, max: &str) -> String {
    format!("must be between {min} and {max}")
}

pub fn config_permissions_too_open(path: &Path) -> String {
    format!(
        "{} contains an API key and is readable by other users; chmod 600",
        path.display()
    )
}

pub const DNS_NOT_FOUND: &str = "no records found";

pub fn dns_setup_failed(detail: &str) -> String {
    format!("failed to set up DNS resolver: {detail}")
}

pub fn dns_query_failed(detail: &str) -> String {
    format!("DNS query failed: {detail}")
}

pub const NET_PLAIN_HTTP_REFUSED: &str = "plain http request refused";
pub const NET_ACTION_REFUSED: &str =
    "not opened with the login, because it could sign out, start a new session or change data";
pub const NET_TIMEOUT: &str = "timeout";
pub const NET_POST_REFUSED: &str = "this client only sends GET requests";
pub const NET_CANCELLED: &str = "cancelled";
pub const NET_HEADERS_TOO_LARGE: &str = "response headers exceed limit";

pub fn net_out_of_scope(url: &str) -> String {
    format!("out-of-scope URL refused: {url}")
}

pub fn net_dns_failed(detail: &str) -> String {
    format!("name resolution failed: {detail}")
}

pub fn net_connect_failed(detail: &str) -> String {
    format!("connection failed: {detail}")
}

pub fn net_tls_failed(detail: &str) -> String {
    format!("TLS error: {detail}")
}

pub fn net_protocol_failed(detail: &str) -> String {
    format!("HTTP error: {detail}")
}

pub fn net_setup_failed(detail: &str) -> String {
    format!("failed to set up HTTP client: {detail}")
}

pub const SOURCE_RESPONSE_TOO_LARGE: &str = "source response exceeds size limit";
pub const REDIRECT_LOOP: &str = "redirect loop detected";
pub const REDIRECT_TOO_MANY: &str = "too many redirects";
pub const CONTENT_HOST_UNHEALTHY: &str = "content discovery stopped after repeated host failures";

pub fn source_http_status(status: u16) -> String {
    format!("source returned HTTP {status}")
}

pub fn wordlist_read_failed(path: &Path, detail: &str) -> String {
    format!("failed to read wordlist ({}): {detail}", path.display())
}

pub fn wordlist_empty(path: &Path) -> String {
    format!("wordlist is empty ({}): no usable entries", path.display())
}

pub fn wordlist_long_lines_skipped(path: &Path, count: usize, max_bytes: usize) -> String {
    format!(
        "skipped {count} lines over {max_bytes} bytes in {}",
        path.display()
    )
}

pub fn wordlist_truncated(path: &Path) -> String {
    format!("wordlist truncated at entry limit in {}", path.display())
}

pub fn wordlist_entries_rejected(path: &Path, count: usize) -> String {
    format!("skipped {count} invalid entries in {}", path.display())
}

pub fn passive_source_result(source: &str, count: usize) -> String {
    format!("{source}: {count} subdomain candidates")
}

pub fn passive_source_failed(source: &str, detail: &str) -> String {
    format!("{source} query failed: {detail}")
}

pub fn subdomain_candidates_capped(found: usize, limit: usize) -> String {
    format!("found {found} candidates; capped at {limit}")
}

pub fn discovery_round(round: usize, names: usize) -> String {
    format!(
        "round {round}: resolving {} referenced by live hosts and certificates",
        counted(names, "name")
    )
}

pub fn subdomain_dns_failures(count: usize) -> String {
    format!("DNS failed for {}", counted(count, "subdomain"))
}

pub fn subdomain_wildcard_detected(suppressed: usize) -> String {
    format!("wildcard DNS detected; suppressed {suppressed} guessed candidates")
}

pub fn redirect_out_of_scope(url: &str) -> String {
    format!("out-of-scope redirect stopped: {url}")
}

pub fn redirect_refused(detail: &str) -> String {
    format!("redirect refused: {detail}")
}

pub fn redirect_followed(hops: usize, final_url: &str) -> String {
    format!("followed {hops} redirects; final URL: {final_url}")
}

pub fn probe_failed(origin: &str, detail: &str) -> String {
    format!("live host check failed ({origin}): {detail}")
}

pub fn content_calibration_failed(directory: &str) -> String {
    format!("soft-404 baseline could not be established for directory {directory}")
}

pub fn content_baseline_unstable(directory: &str) -> String {
    format!("unstable soft-404 baseline for {directory}; using loose matching")
}

pub fn content_recalibrated(directory: &str, removed: usize) -> String {
    format!("recalibrated {directory}; removed {removed} guessed records")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKeepEvidence {
    NoBaseline,
    StatusDiffers,
    StructureDiffers,
    UnstableBaselineDiffers,
    Seed,
}

pub fn content_reason(
    status: u16,
    evidence: ContentKeepEvidence,
    baseline_status: u16,
    samples: usize,
) -> String {
    match evidence {
        ContentKeepEvidence::NoBaseline => {
            format!("HTTP {status}; no baseline; structure looks different")
        }
        ContentKeepEvidence::StatusDiffers => {
            format!("HTTP {status}; baseline status {baseline_status}; structure differs")
        }
        ContentKeepEvidence::StructureDiffers => {
            format!("HTTP {status}; structurally different from baseline ({samples} samples)")
        }
        ContentKeepEvidence::UnstableBaselineDiffers => {
            format!("HTTP {status}; materially different from unstable baseline")
        }
        ContentKeepEvidence::Seed => format!("HTTP {status}; scan start page"),
    }
}

pub fn content_request_budget_reached(limit: usize) -> String {
    format!("host request budget reached ({limit})")
}

pub fn checks_time_budget_reached(minutes: u64) -> String {
    format!("version and exposure checks stopped after {minutes} min; some were not run")
}

pub fn content_time_budget_reached(minutes: u64) -> String {
    format!("host time budget reached ({minutes} min)")
}

pub fn content_directory_cap_reached(limit: usize) -> String {
    format!("tracked directory count capped at {limit}")
}

pub fn content_url_cap_reached(limit: usize) -> String {
    format!("tracked URL count capped at {limit}")
}

pub fn content_throttled(count: usize) -> String {
    format!(
        "the host rate-limited or failed {} (HTTP 429/502/503/504); results may be incomplete, consider a lower --rate",
        counted(count, "request")
    )
}

pub fn content_traps_rejected(count: usize) -> String {
    format!("rejected {count} trap or excessive URL candidates")
}

pub fn content_origin_unreachable(count: usize) -> String {
    format!(
        "{count} responses were edge errors saying the origin server is down or unreachable (HTTP 520-527, 530); they were not recorded as content"
    )
}

pub fn content_challenges_skipped(count: usize) -> String {
    format!(
        "{count} responses were browser or bot challenges; they were not used as content or fingerprint evidence"
    )
}

pub const SCAN_INTERRUPTED: &str = "scan interrupted by user";
pub const RECHECK_STOPPING: &str =
    "stopping without writing a report; press Ctrl-C again to quit now";
pub const RECHECK_INTERRUPTED: &str = "recheck interrupted; no report was written";

pub const RECHECK_NEEDS_OUTPUT_DIR: &str =
    "with more than one report, use --output-dir or --in-place instead of single report files";

pub fn recheck_same_target(target: &str) -> String {
    format!(
        "two of the reports are for {target} and would overwrite each other in --output-dir; use --in-place or separate directories"
    )
}

pub fn recheck_versions_note(scanned: &str) -> String {
    format!(
        "vulnerability data was matched again without contacting the target; versions are those seen by the scan of {scanned}"
    )
}

pub fn recheck_kept_note(products: &str) -> String {
    format!(
        "vulnerability data is missing or incomplete, so the earlier results were kept for: {products}"
    )
}

pub const SCAN_STOPPING: &str = "stopping: finishing requests in flight and writing a partial report; press Ctrl-C again to quit now";

pub fn scan_progress(stage: &str, detail: &str) -> String {
    format!("[{stage}] {detail}")
}

pub const UPDATE_STARTED: &str = "refreshing intel cache";
pub const UPDATE_DONE: &str = "intel cache updated";
pub const UPDATE_PARTIAL: &str = "some sources could not be updated";

pub fn update_source_ok(source: &str, entries: usize) -> String {
    format!("{source}: ok ({entries} entries)")
}

pub fn update_source_fresh(source: &str) -> String {
    format!("{source}: downloaded within the last day, skipped (use --force to refresh)")
}

pub fn update_nvd_progress(position: usize, total: usize, vendor: &str, product: &str) -> String {
    format!("nvd: {position}/{total} {vendor}:{product}")
}

pub fn osv_fetched_on_demand(ecosystem: &str, package: &str) -> String {
    format!("fetched OSV advisories for {ecosystem}:{package}")
}

pub fn distribution_fetched_on_demand(distribution: &str, package: &str) -> String {
    format!("fetched {distribution} package records for {package}")
}

pub fn osv_incomplete(pages: usize) -> String {
    format!("OSV returned more than {pages} pages; the cache was left unchanged")
}

pub fn red_hat_incomplete(pages: usize) -> String {
    format!("Red Hat returned more than {pages} pages; the cache was left unchanged")
}

pub fn nvd_fetched_on_demand(vendor: &str, product: &str) -> String {
    format!("NVD records for {vendor}:{product} were fetched on demand and cached")
}

pub fn source_redirect_stopped(detail: &str) -> String {
    format!("source redirect not followed: {detail}")
}

pub const SOURCE_EMPTY: &str = "source returned no usable records";
pub const EXPLOITDB_HEADER_MISSING: &str = "Exploit-DB CSV header is missing required columns";

pub fn update_source_failed(source: &str, detail: &str) -> String {
    format!("{source}: failed — {detail}")
}

pub fn intel_stale_warning(source: &str, age_days: u64) -> String {
    format!("{source} data is {age_days} days old; findings may be incomplete")
}

pub const CVE_STATEMENT: &str = "potentially affected";
pub const VERSION_UNKNOWN_NOTE: &str = "version unknown; no CVE mapping performed";
pub const INTEL_CACHE_MISSING: &str = "local intel cache missing; run `findjector update`";

pub fn fingerprint_confidence_high() -> String {
    "same version confirmed by at least two independent signals".to_owned()
}

pub fn fingerprint_confidence_medium() -> String {
    "single independent version signal".to_owned()
}

pub fn fingerprint_confidence_low(reason: &str) -> String {
    format!("low confidence: {reason}")
}

pub fn fingerprint_confidence_distro() -> String {
    "version comes from a distribution package banner; upstream version may not reflect backported fixes".to_owned()
}

pub const CONFIDENCE_NO_VERSION: &str = "product detected without a version signal";
pub const CONFIDENCE_CONFLICT: &str = "conflicting version signals";
pub const CONFIDENCE_PARTIAL: &str = "partial version";
pub const DISTRIBUTION_HINT: &str = "distribution package banner";

pub const VERSION_UNPARSEABLE_NOTE: &str =
    "version string not recognised; no CVE mapping performed";
pub const VERSION_INCOMPLETE_NOTE: &str =
    "version is partial or low confidence; no CVE mapping performed";
pub const PARTIAL_DATA_NOTE: &str = "part of the vulnerability data for this product is not cached";
pub const NO_CPE_NOTE: &str =
    "no CPE or OSV package mapping for this product; CVE matching not available";
pub const NVD_CACHE_MISSING_NOTE: &str =
    "NVD and OSV data for this product are not cached; run `findjector update` or scan online";
pub const NO_MATCHING_CVE_NOTE: &str =
    "no NVD or OSV record matches this exact version in the local cache";
pub const CVE_FOUND_NOTE: &str =
    "version falls inside NVD affected ranges; potentially affected, verify before acting";
pub const CVE_DISTRO_NOTE: &str = "upstream version falls inside NVD affected ranges, but distribution packages often backport fixes; verify with the vendor advisory";
pub const CAVEAT_BACKPORT: &str =
    "distribution package: fixes may be backported without changing the upstream version";
pub const PACKAGE_UNPATCHED: &str = "without the fix";
pub const PACKAGE_UNDETERMINED: &str = "possibly fixed by an update";
pub const PACKAGE_NOT_LISTED: &str = "not listed by the distribution";
pub const PACKAGE_RULED_OUT: &str = "ruled out";

pub fn package_records_missing(distribution: &str, package: &str) -> String {
    format!("{distribution} package records for {package} are not cached")
}

pub fn package_label(
    name: &str,
    installed: Option<&str>,
    distribution: &str,
    releases: &[&str],
) -> String {
    let package = installed.map_or_else(
        || format!("package {name}"),
        |version| format!("package {name} {version}"),
    );
    format!("{package} on {distribution} {}", releases.join(" or "))
}

pub const RULED_OUT_OTHER_SYSTEM: &str = "NVD lists it only together with other operating systems";

pub fn package_assessment(
    label: &str,
    counts: &[(usize, &str)],
    newest: &[(&str, &str)],
) -> String {
    let parts: Vec<String> = counts
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, text)| format!("{count} {text}"))
        .collect();
    let mut output = if parts.is_empty() {
        format!("{label}: no NVD or OSV record matches")
    } else {
        format!("{label}: {}", parts.join(", "))
    };
    if !newest.is_empty() {
        let versions: Vec<String> = match newest {
            [(_, version)] => vec![(*version).to_owned()],
            several => several
                .iter()
                .map(|(release, version)| format!("{version} ({release})"))
                .collect(),
        };
        output.push_str(&format!(
            "; all available fixes are in {} or later",
            versions.join(", ")
        ));
    }
    output
}

pub const RELEASE_NOT_AFFECTED: &str = "not affected";
pub const RELEASE_WITHOUT_RECORD: &str = "no record";

pub const UBUNTU_PRO: &str = " with Ubuntu Pro";
pub const EXTENDED_SUPPORT: &str = " with extended support";

pub fn release_fixed_in(version: &str, channel: &str) -> String {
    format!("fixed in {version}{channel}")
}

pub fn release_not_affected_from(version: &str) -> String {
    format!("not affected in {version}")
}

pub fn release_without_fix(unimportant: bool) -> String {
    let rating = if unimportant {
        " (rated unimportant)"
    } else {
        ""
    };
    format!("no fixed package{rating}")
}

pub fn caveat_unpatched(releases: &str) -> String {
    format!("the detected package does not contain the fix ({releases})")
}

pub fn caveat_undetermined(releases: &str) -> String {
    format!("a package update may already have fixed this ({releases})")
}

pub fn caveat_not_listed(distribution: &str, package: &str) -> String {
    format!(
        "{distribution} tracks {package} but does not list this CVE for it, so the package may not be affected"
    )
}

pub const CAVEAT_UNANALYSED: &str = "NVD has not finished analysing this record";

pub fn target_public_suffix(name: &str) -> String {
    format!(
        "{name} is a public suffix or a single-label name, so hosts under it belong to many owners; pass --allow-public-suffix only if you are authorized to test all of them"
    )
}

pub fn nvd_incomplete(received: usize, expected: usize) -> String {
    format!(
        "NVD reported {expected} records but only {received} could be downloaded; the cached file was left unchanged"
    )
}

pub fn negated_condition(condition: &str) -> String {
    format!("not {condition}")
}

pub fn more_conditions(count: usize) -> String {
    format!("{count} more")
}

pub fn condition_build(build: &str) -> String {
    format!("the {build} build")
}

pub fn caveat_conditions(conditions: &str) -> String {
    format!("applies only together with: {conditions}")
}

pub fn match_exact(version: &str) -> String {
    format!("listed version {version}")
}

pub fn match_range(range: &str) -> String {
    format!("affected range {range}")
}

pub fn match_evidence(criteria: &str, range: &str) -> String {
    format!("NVD configuration {criteria}: {range}")
}

pub fn exploit_db_url(id: u64) -> String {
    format!("https://www.exploit-db.com/exploits/{id}")
}

pub fn intel_cache_unreadable(detail: &str) -> String {
    format!("intel cache unavailable: {detail}")
}

pub fn intel_source_unreadable(source: &str, detail: &str) -> String {
    format!("intel source {source} could not be read: {detail}")
}

pub const WORDPRESS_PLUGIN_LABEL: &str = "WordPress plugin";
pub const WORDPRESS_THEME_LABEL: &str = "WordPress theme";
pub fn wordpress_listed_evidence(version: &str) -> String {
    format!("plugin list of the dashboard: {version}")
}

pub const WORDPRESS_LISTED_REASON: &str = "version shown in the WordPress dashboard";
pub const WORDPRESS_PATH_EVIDENCE: &str = "referenced under /wp-content/";
pub const SOURCE_UNEXPECTED_RESPONSE: &str = "the source returned an unexpected response";
pub const WORDPRESS_NOT_CACHED_NOTE: &str =
    "WPVulnerability data for this extension is not cached; scan online to download it";
pub const WORDPRESS_UNKNOWN_SLUG_NOTE: &str = "WPVulnerability has no entry for this slug, which is common for premium and custom extensions; no CVE mapping performed";
pub const WORDPRESS_NO_MATCH_NOTE: &str =
    "no WPVulnerability record matches this exact version in the local cache";
pub const WORDPRESS_FOUND_NOTE: &str = "version falls inside WPVulnerability affected ranges; potentially affected, verify before acting";
pub const WORDPRESS_STATEMENT: &str = "WPVulnerability lists the detected version as affected";
pub fn caveat_narrower_range(range: &str) -> String {
    format!(
        "an advisory for this issue names only versions {range} as affected, which does not include the detected version"
    )
}

pub const CAVEAT_UNFIXED: &str = "no fixed version is known";
pub const CAVEAT_POSSIBLE_DUPLICATE: &str =
    "no CVE assigned; may describe the same issue as a CVE fixed in the same version";

pub fn wordpress_closed_note(date: Option<&str>, reason: Option<&str>) -> String {
    let when = date.map(|date| format!(" on {date}")).unwrap_or_default();
    let why = reason
        .filter(|reason| *reason != "unknown")
        .map(|reason| format!(" ({reason})"))
        .unwrap_or_default();
    format!("removed from the WordPress.org directory{when}{why}")
}

pub fn wordpress_unusable_records(count: usize) -> String {
    format!("records without a usable version range, not matched: {count}")
}

pub fn wordpress_match_evidence(slug: &str, version: &str, range: &str, link: &str) -> String {
    let source = if link.is_empty() {
        String::new()
    } else {
        format!("; {link}")
    };
    format!("WPVulnerability: {slug} {version} is in range {range}{source}")
}

pub fn wordpress_lookups_capped(limit: usize, total: usize) -> String {
    format!("only {limit} of {total} WordPress extensions were looked up")
}

pub fn wordpress_fetched_on_demand(kind: &str, slug: &str) -> String {
    format!("fetched WPVulnerability records for {kind} {slug}")
}

pub fn wordpress_extension_version_reason(file: &str) -> String {
    format!("version read from the public {file} file; it may lag behind the installed code")
}

pub fn wordpress_metadata_evidence(file: &str, version: &str, from_changelog: bool) -> String {
    if from_changelog {
        format!("newest changelog entry in {file} is {version}")
    } else {
        format!("{file} reports version {version}")
    }
}

pub fn rule_file_invalid(file: &str, detail: &str) -> String {
    format!("invalid rule file {file}: {detail}")
}

pub const RULE_PATTERN_LENGTH: &str = "pattern must be 1 to 512 bytes";
pub const RULE_VERSION_GROUP: &str = "version must name an existing capture group (1-9)";
pub const RULE_TOO_MANY_ENTRIES: &str = "too many entries in one rule file";
pub const RULE_TOO_MANY_FILES: &str = "too many rule files";
pub const RULE_EXACT_COMPONENTS: &str = "exact_components must be between 1 and 4";
pub const RULE_HEADER_NEEDS_KEY: &str = "header rules need a key (the header name)";
pub const RULE_GREETING_NEEDS_KEY: &str =
    "greeting rules need a key (the service name, such as ssh)";

pub fn rule_bad_id(id: &str) -> String {
    format!("invalid identifier {id:?}: use lowercase letters, digits, '-' and '_'")
}

pub fn rule_duplicate_product(id: &str) -> String {
    format!("product {id:?} is already defined")
}

pub fn rule_bad_label(id: &str) -> String {
    format!("product {id:?} has an invalid name or category")
}

pub const RULE_TOO_MANY_PACKAGES: &str = "at most four source packages can be named";

pub fn rule_bad_source_package(text: &str) -> String {
    format!(
        "invalid source package {text:?}; expected a lower-case package name, optionally with {{major}} and {{minor}}"
    )
}

pub fn rule_bad_osv(text: &str) -> String {
    format!("invalid OSV package {text:?}; expected ecosystem:name with a supported ecosystem")
}

pub fn rule_bad_cpe(text: &str) -> String {
    format!("invalid cpe {text:?}: expected vendor:product")
}

pub fn rule_unknown_product(id: &str) -> String {
    format!("rule refers to unknown product {id:?}")
}

pub fn rule_bad_key(key: &str) -> String {
    format!("invalid header name {key:?}")
}

pub fn rule_bad_probe_path(path: &str) -> String {
    format!("invalid probe path {path:?}: must be an absolute path on the same origin")
}

pub fn output_unwritable(path: &Path, detail: &str) -> String {
    format!("cannot write {}: {detail}", path.display())
}

pub fn output_same_file(path: &Path, other: &str) -> String {
    format!("{} is also the file of {other}", path.display())
}

pub fn target_failed(target: &str, detail: &str) -> String {
    let shown = match target.rsplit_once('@') {
        Some((before, after)) => match before.split_once("://") {
            Some((scheme, _)) => format!("{scheme}://***@{after}"),
            None => format!("***@{after}"),
        },
        None => target.to_owned(),
    };
    format!("{shown}: {detail}")
}

pub fn report_write_failed(kind: &str, detail: &str) -> String {
    format!("failed to write {kind} report: {detail}")
}

pub const AUTHORIZED_USE_REMINDER: &str =
    "Scan only systems you own or are explicitly authorized to test.";
pub const INSECURE_TLS_WARNING: &str = "TLS certificate verification is disabled for the target (--insecure); results may come from an intercepted connection";
pub const NVD_WITHOUT_KEY: &str = "no NVD API key set (FINDJECTOR_NVD_API_KEY); NVD allows about 5 requests per 30 seconds, so this can take several minutes. A free personal key from https://nvd.nist.gov/developers/request-an-api-key raises the limit tenfold";
pub const NO_LIVE_ORIGINS: &str =
    "no live web origin answered; check the target, the port and --allow-private for lab targets";
pub const HOST_TASK_FAILED: &str = "a host task stopped unexpectedly";
pub const RESUME_VERSION_MISMATCH: &str = "checkpoint was written by an incompatible version";
pub const REPORT_DISCLAIMER: &str = "Findings are evidence-based leads, not proof of exploitability. \"Potentially affected\" means the detected version falls inside a published affected range. Exploit references are listed for prioritisation only; Findjector never runs them. Verify before acting and test only with authorisation.";
pub const SARIF_SECRET_RULE: &str = "Possible secret in client-side JavaScript";
pub const SARIF_TAKEOVER_RULE: &str = "Subdomain takeover candidate";
pub const TAKEOVER_UNKNOWN_SERVICE: &str = "unknown service";
pub const TAKEOVER_STATEMENT: &str = "candidate only: confirm ownership of the target resource before reporting; Findjector never claims resources";

pub fn report_written(kind: &str, path: &str) -> String {
    format!("{kind} report written to {path}")
}

pub fn report_read_failed(path: &str, detail: &str) -> String {
    format!("cannot read report {path}: {detail}")
}

pub fn report_schema_mismatch(found: u32, expected: u32) -> String {
    format!("report schema version {found} is not supported (expected {expected})")
}

pub fn report_rows_truncated(limit: usize) -> String {
    format!("Only the first {limit} rows are shown; see the JSON report for everything.")
}

pub fn resume_loaded(hosts: usize) -> String {
    format!(
        "resuming from checkpoint: {} already finished",
        counted(hosts, "host")
    )
}

pub fn resume_load_failed(detail: &str) -> String {
    format!("cannot use checkpoint: {detail}")
}

pub fn resume_save_failed(detail: &str) -> String {
    format!("cannot write checkpoint: {detail}")
}

pub fn resume_target_mismatch(saved: &str, requested: &str) -> String {
    format!("checkpoint belongs to {saved}, not {requested}")
}

pub fn targets_file_incomplete(path: &str, used: usize) -> String {
    format!("{path} is too large or has overlong lines; only {used} targets are used")
}

pub fn wordpress_extensions_capped(limit: usize) -> String {
    format!("only the first {limit} WordPress plugins and themes were examined")
}

pub fn hosts_capped(found: usize, limit: usize) -> String {
    format!("{found} hosts resolved; only the first {limit} are probed (raise --max-hosts)")
}

pub fn probing_hosts(count: usize) -> String {
    format!("checking {} for live web origins", counted(count, "host"))
}

pub fn host_finished(requests: &str, records: usize, seconds: u64) -> String {
    format!(
        "{} · {} · {seconds}s",
        counted(requests, "request"),
        counted(records, "path")
    )
}

pub fn subdomain_stage(domain: &str, passive: bool) -> String {
    if passive {
        format!("{domain} · certificate logs, web archive, DNS records, wordlist")
    } else {
        format!("{domain} · DNS records, wordlist")
    }
}

pub fn item_finished(name: &str, summary: &str) -> String {
    format!("finished {name}: {summary}")
}

pub fn live_requests(count: &str) -> String {
    counted(count, "request")
}

pub fn stage_label(key: &str) -> &'static str {
    match key {
        "subdomains" => "Subdomain discovery",
        "probe" => "Probing hosts",
        "ports" => "Checking ports",
        "host" | "hosts" => "Scanning hosts",
        "takeover" => "Takeover checks",
        "intel" => "Vulnerability intel",
        "update" => "Updating intel",
        "report" => "Writing reports",
        _ => "Working",
    }
}

pub fn refreshing_intel(feeds: &[&str], counts: &[(usize, &str)]) -> String {
    let counted = counts
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, source)| format!("{source} ({count})"));
    let parts: Vec<String> = feeds
        .iter()
        .map(|feed| (*feed).to_owned())
        .chain(counted)
        .collect();
    format!("refreshing missing or outdated data: {}", parts.join(", "))
}

pub fn invalid_cpe_argument(text: &str) -> String {
    format!("invalid --cpe {text:?}; expected vendor:product as used by NVD")
}

pub fn unknown_source(name: &str) -> String {
    format!("unknown source {name:?}; use kev, epss, exploitdb, eol, nvd or osv")
}

pub fn rules_valid(products: usize, rules: usize, probes: usize) -> String {
    format!("rules OK: {products} products, {rules} rules, {probes} version probes")
}

pub fn rules_list_line(id: &str, name: &str, category: &str, cpes: &str) -> String {
    format!("{id:<22} {name:<32} {category:<20} {cpes}")
}

pub fn sarif_eol_rule(name: &str) -> String {
    format!("{name} release is end of life")
}

pub fn sarif_eol_message(name: &str, version: &str, cycle: &str) -> String {
    format!(
        "{name} {version} belongs to release cycle {cycle}, which no longer receives security fixes"
    )
}

pub fn sarif_cve_message(name: &str, version: &str, cve: &str, statement: &str) -> String {
    format!("{name} {version} is {statement} by {cve}")
}

pub fn sarif_takeover_message(subdomain: &str, cname: &str, service: &str) -> String {
    format!("{subdomain} points to {cname} ({service}), which appears unclaimed")
}

pub fn takeover_dangling(subdomain: &str, target: &str) -> String {
    format!("{subdomain} has a CNAME to {target}, which does not resolve")
}

pub fn takeover_fingerprint(fingerprint: &str) -> String {
    format!("service returned its unclaimed-resource page: {fingerprint}")
}

pub const EXPOSURE_GIT: &str = "Git repository metadata is publicly readable";
pub const EXPOSURE_SVN: &str = "Subversion working copy database is publicly readable";
pub const EXPOSURE_HG: &str = "Mercurial repository metadata is publicly readable";
pub const EXPOSURE_ENV: &str = "Environment file is publicly readable";
pub const EXPOSURE_DS_STORE: &str = "macOS .DS_Store file lists directory contents";
pub const EXPOSURE_PHPINFO: &str = "phpinfo() page is public";
pub const EXPOSURE_SERVER_STATUS: &str = "Apache status or info page is public";
pub const EXPOSURE_HTPASSWD: &str = "Password hash file is publicly readable";
pub const EXPOSURE_ARCHIVE: &str = "Backup archive is downloadable";
pub const EXPOSURE_SQL: &str = "Database dump is downloadable";
pub const EXPOSURE_CONFIG_BACKUP: &str = "Configuration backup exposes server-side source";
pub const EXPOSURE_CROSSDOMAIN: &str = "Flash cross-domain policy allows every domain";
pub const EXPOSURE_DOTNET: &str = "ASP.NET diagnostics page is public";
pub const EXPOSURE_ACTUATOR_ENV: &str = "Spring Boot actuator environment endpoint is public";
pub const EXPOSURE_ACTUATOR: &str = "Spring Boot actuator index is public";
pub const EXPOSURE_PPROF: &str = "Go pprof profiling endpoint is public";
pub const EXPOSURE_DOCKER_API: &str = "Docker API answers without a login";
pub const EXPOSURE_SEARCH_CLUSTER: &str = "Elasticsearch or OpenSearch answers without a login";
pub const EXPOSURE_KUBELET: &str = "Kubernetes node API lists its pods without a login";
pub const EXPOSURE_JUPYTER: &str = "Jupyter lists its files without a login";
pub const EXPOSURE_COUCHDB: &str = "CouchDB lists its databases without a login";
pub const EXPOSURE_CONSUL: &str = "Consul agent API answers without a login";
pub const EXPOSURE_SOLR: &str = "Solr admin API answers without a login";
pub const EXPOSURE_PROMETHEUS: &str = "Prometheus configuration is public";
pub const EXPOSURE_API_DESCRIPTION: &str = "API description document is public";
pub const EXPOSURE_AWS: &str = "AWS credentials file is publicly readable";
pub const EXPOSURE_PRIVATE_KEY: &str = "Private key is publicly readable";
pub const EXPOSURE_REGISTRY_TOKEN: &str =
    "Package or container registry credentials are publicly readable";
pub const EXPOSURE_WEB_CONFIG: &str = "web.config is publicly readable";
pub const EXPOSURE_ADMINER: &str = "Adminer database tool is reachable";
pub const EXPOSURE_MANIFEST: &str = "Dependency manifest is public";
pub const EXPOSURE_DIRECTORY_LISTING: &str = "Directory listing is enabled";

pub const EVIDENCE_GIT_DETACHED: &str = "HEAD contains a commit hash";
pub const EVIDENCE_GIT_CONFIG: &str = "file contains a [core] section with repositoryformatversion";
pub const EVIDENCE_SVN_DATABASE: &str = "SQLite database header";
pub const EVIDENCE_HG: &str = "file lists Mercurial repository requirements";
pub const EVIDENCE_DS_STORE: &str = "Bud1 file signature";
pub const EVIDENCE_SERVER_STATUS: &str = "page title: Apache Server Status";
pub const EVIDENCE_SERVER_INFO: &str = "page title: Apache Server Information";
pub const EVIDENCE_SQL_DUMP: &str = "SQL dump header and statements";
pub const EVIDENCE_PHP_SOURCE: &str = "raw PHP source with database settings (values not stored)";
pub const EVIDENCE_CROSSDOMAIN: &str = "allow-access-from domain=\"*\"";
pub const EVIDENCE_ELMAH: &str = "ELMAH error log page";
pub const EVIDENCE_TRACE_AXD: &str = "ASP.NET application trace page";
pub const EVIDENCE_ACTUATOR_ENV: &str =
    "JSON with propertySources and activeProfiles (values not stored)";
pub const EVIDENCE_ACTUATOR: &str = "actuator links document";
pub const EVIDENCE_PPROF: &str = "pprof index page";
pub const EVIDENCE_DOCKER_API: &str = "version reply of the Docker Engine API";
pub const EVIDENCE_SEARCH_CLUSTER: &str = "cluster health reply";
pub const EVIDENCE_KUBELET: &str = "pod list (contents not stored)";
pub const EVIDENCE_JUPYTER: &str = "directory listing of the contents API (names not stored)";
pub const EVIDENCE_COUCHDB: &str = "database list (names not stored)";
pub const EVIDENCE_CONSUL: &str = "agent configuration (contents not stored)";
pub const EVIDENCE_SOLR: &str = "system information reply";
pub const EVIDENCE_PROMETHEUS: &str = "configuration reply (contents not stored)";
pub const EVIDENCE_API_DESCRIPTION: &str = "Swagger/OpenAPI document with paths";
pub const EVIDENCE_AWS_CREDENTIALS: &str =
    "profile section with aws_access_key_id (values not stored)";
pub const EVIDENCE_PRIVATE_KEY: &str = "PEM private key header (key not stored)";
pub const EVIDENCE_NPM_TOKEN: &str = "npm configuration with _authToken (value not stored)";
pub const EVIDENCE_DOCKER_AUTH: &str = "Docker configuration with auths (values not stored)";
pub const EVIDENCE_WEB_CONFIG: &str = "XML configuration with system.web";
pub const EVIDENCE_ADMINER: &str = "Adminer login page";
pub const EVIDENCE_DIRECTORY_LISTING: &str = "page title starts with \"Index of /\"";

pub fn evidence_git_head(head: &str) -> String {
    format!("HEAD file: {head}")
}

pub fn evidence_env(count: usize, names: &str) -> String {
    format!("{count} variables defined, including {names} (values not stored)")
}

pub fn evidence_phpinfo(version: &str) -> String {
    format!("phpinfo() output for PHP {version}")
}

pub fn evidence_htpasswd(count: usize) -> String {
    format!("{count} user entries with password hashes (hashes not stored)")
}

pub fn evidence_archive(kind: &str) -> String {
    format!("{kind} file signature")
}

pub fn evidence_manifest(path: &str) -> String {
    format!("{path} lists project dependencies")
}

pub const POSTURE_HEADER_ABSENT: &str = "header not sent";
pub const POSTURE_HSTS_MISSING: &str = "Strict-Transport-Security is not set";
pub const POSTURE_HSTS_SHORT: &str = "Strict-Transport-Security max-age is shorter than 180 days";
pub const POSTURE_CSP_MISSING: &str = "Content-Security-Policy is not set";
pub const POSTURE_CSP_UNSAFE_INLINE: &str =
    "Content-Security-Policy allows inline scripts without a nonce or hash";
pub const POSTURE_CSP_UNSAFE_EVAL: &str = "Content-Security-Policy allows eval";
pub const POSTURE_CSP_WILDCARD: &str =
    "Content-Security-Policy allows scripts from any host or scheme";
pub const POSTURE_CSP_NO_SCRIPT_POLICY: &str =
    "Content-Security-Policy has neither script-src nor default-src";
pub const POSTURE_CLICKJACKING: &str =
    "Page can be framed: neither X-Frame-Options nor frame-ancestors is set";
pub const POSTURE_NOSNIFF_MISSING: &str = "X-Content-Type-Options: nosniff is not set";
pub const POSTURE_VERSION_DISCLOSURE: &str = "Response headers disclose software versions";
pub const POSTURE_CORS_WILDCARD: &str = "CORS allows every origin";
pub const POSTURE_CORS_NULL: &str = "CORS allows the null origin";
pub const POSTURE_COOKIE_FLAGS: &str = "Cookie is missing protective attributes";
pub const POSTURE_CLEARTEXT_LOGIN: &str = "Password form is served over plain HTTP";
pub const POSTURE_PASSWORD_FIELD: &str = "page contains a password input";
pub const POSTURE_TLS_EXPIRED: &str = "TLS certificate has expired";
pub const POSTURE_TLS_EXPIRING: &str = "TLS certificate expires within 30 days";
pub const POSTURE_TLS_SELF_SIGNED: &str = "TLS certificate is self-issued";
pub const POSTURE_TLS_NAME_MISMATCH: &str = "TLS certificate does not cover this host name";

pub fn posture_cookie_evidence(name: &str, missing: &str) -> String {
    format!("{name}: missing {missing}")
}

pub fn posture_days(days: i64) -> String {
    if days < 0 {
        format!("expired {} days ago", days.saturating_neg())
    } else {
        format!("{days} days remaining")
    }
}

pub const OSV_STATEMENT: &str = "OSV lists the detected package version as affected";
pub const CAVEAT_NO_CVE_ALIAS: &str = "the advisory has no CVE identifier yet";

pub fn caveat_advisory_severity(label: &str) -> String {
    format!("advisory severity: {label}")
}

pub fn osv_match_evidence(id: &str, ecosystem: &str, package: &str, version: &str) -> String {
    format!("{id} lists {ecosystem}:{package} {version} as affected")
}

pub const NO_TARGETS: &str = "no targets given";
pub const MULTI_TARGET_OUTPUTS: &str =
    "with more than one target, use --output-dir instead of single report files or --resume";

pub fn targets_file_failed(path: &str, detail: &str) -> String {
    format!("cannot read targets file {path}: {detail}")
}

pub fn jsonl_create_failed(path: &str, detail: &str) -> String {
    format!("cannot create {path} for --jsonl (the file must not exist yet): {detail}")
}
