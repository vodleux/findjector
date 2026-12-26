pub mod csv;
pub mod detail;
pub mod diff;
pub mod html;
pub mod markdown;
pub mod model;
pub mod sarif;
pub mod view;

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use crate::cli::FailLevel;
use crate::fsio;
use crate::messages;
use crate::output::Console;
use crate::recheck::Changes;
use crate::sanitize::SafeText;
use crate::terminal;

use model::{CveFinding, ScanReport, Severity, Summary, TakeoverStatus};

const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;

fn invalid_data(error: &impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub fn to_json(report: &ScanReport) -> io::Result<String> {
    serde_json::to_string_pretty(report).map_err(|error| invalid_data(&error))
}

pub fn write_json(path: &Path, report: &ScanReport) -> io::Result<()> {
    fsio::write_atomic(path, to_json(report)?.as_bytes())
}

pub fn write_markdown(path: &Path, report: &ScanReport) -> io::Result<()> {
    fsio::write_atomic(path, markdown::render(report).as_bytes())
}

pub fn write_html(path: &Path, report: &ScanReport) -> io::Result<()> {
    fsio::write_atomic(path, html::render(report).as_bytes())
}

pub fn write_sarif(path: &Path, report: &ScanReport) -> io::Result<()> {
    let text = serde_json::to_string_pretty(&sarif::build(report))
        .map_err(|error| invalid_data(&error))?;
    fsio::write_atomic(path, text.as_bytes())
}

pub fn write_csv(path: &Path, report: &ScanReport) -> io::Result<()> {
    fsio::write_atomic(path, &csv::render(report)?)
}

pub fn read_json(path: &Path) -> io::Result<ScanReport> {
    let bytes = fsio::read_bounded(path, MAX_REPORT_BYTES)?;
    let report: ScanReport =
        serde_json::from_slice(&bytes).map_err(|error| invalid_data(&error))?;
    if !(model::OLDEST_READABLE_SCHEMA..=model::SCHEMA_VERSION).contains(&report.schema_version) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            messages::report_schema_mismatch(report.schema_version, model::SCHEMA_VERSION),
        ));
    }
    Ok(report)
}

fn severity_level(severity: Severity) -> Option<FailLevel> {
    match severity {
        Severity::Info => None,
        Severity::Low => Some(FailLevel::Low),
        Severity::Medium => Some(FailLevel::Medium),
        Severity::High => Some(FailLevel::High),
    }
}

fn cve_level(finding: &CveFinding) -> FailLevel {
    if finding.is_unlisted() {
        return FailLevel::Low;
    }
    if finding.known_exploited.is_some() {
        return FailLevel::Critical;
    }
    match finding.cvss.as_ref().map(|cvss| cvss.score) {
        Some(score) if score >= 9.0 => FailLevel::Critical,
        Some(score) if score >= 7.0 => FailLevel::High,
        Some(score) if score >= 4.0 => FailLevel::Medium,
        Some(_) => FailLevel::Low,
        None => FailLevel::Medium,
    }
}

pub fn worst_level(report: &ScanReport) -> Option<FailLevel> {
    let mut levels: Vec<FailLevel> = Vec::new();
    for component in report.components() {
        for technology in component.technologies {
            levels.extend(technology.findings.iter().map(cve_level));
        }
        levels.extend(
            component
                .posture
                .iter()
                .filter_map(|finding| severity_level(finding.severity)),
        );
    }
    for host in &report.hosts {
        levels.extend(
            host.exposures
                .iter()
                .filter_map(|exposure| severity_level(exposure.severity)),
        );
        if !host.javascript.secrets.is_empty() {
            levels.push(FailLevel::High);
        }
    }
    for takeover in &report.subdomains.takeovers {
        levels.push(match takeover.status {
            TakeoverStatus::Likely => FailLevel::High,
            _ => FailLevel::Medium,
        });
    }
    levels.into_iter().max()
}

pub(crate) fn host_rank(host: &str, domain: &str) -> u8 {
    let host = host.trim_end_matches('.');
    if host.eq_ignore_ascii_case(domain) {
        0
    } else if host
        .strip_prefix("www.")
        .is_some_and(|rest| rest.eq_ignore_ascii_case(domain))
    {
        1
    } else {
        2
    }
}

pub fn print_summary(console: &Console, report: &ScanReport) {
    if console.is_quiet() {
        return;
    }
    let lines = view::render(report, terminal::stdout_width(), terminal::stdout_colour());
    console.block(&lines);
    print_warnings(console, report);
}

pub fn print_recheck(
    console: &Console,
    before: &ScanReport,
    after: &ScanReport,
    changes: &Changes,
) {
    if console.is_quiet() {
        return;
    }
    let lines = view::render_recheck(
        before,
        after,
        changes,
        terminal::stdout_width(),
        terminal::stdout_colour(),
    );
    console.block(&lines);
    let mut fresh = after.clone();
    fresh
        .notes
        .retain(|note| matches!(note.stage.as_str(), "intel" | "recheck"));
    print_warnings(console, &fresh);
}

pub fn print_warnings(console: &Console, report: &ScanReport) {
    for note in &report.notes {
        if matches!(note.level, model::NoteLevel::Warning) {
            console.warn(note.message.as_str());
        }
    }
    for source in &report.intel_sources {
        if source.stale {
            console.warn(&messages::intel_stale_warning(
                source.source.as_str(),
                source.age_days.unwrap_or(0),
            ));
        }
    }
}

pub fn compute_summary(report: &ScanReport) -> Summary {
    let mut summary = Summary {
        subdomains_found: report.subdomains.records.len(),
        subdomains_resolved: report
            .subdomains
            .records
            .iter()
            .filter(|record| record.resolved)
            .count(),
        takeover_candidates: report.subdomains.takeovers.len(),
        live_hosts: report.hosts.len(),
        open_ports: report.services().count(),
        ..Summary::default()
    };
    let mut edge = BTreeSet::new();
    let mut technologies = BTreeSet::new();
    let mut versions = BTreeSet::new();
    let mut end_of_life = BTreeSet::new();
    let mut cves = BTreeSet::new();
    let mut known_exploited = BTreeSet::new();
    let mut public_exploit = BTreeSet::new();
    let mut ruled_out = BTreeSet::new();
    for host in &report.hosts {
        summary.content_records = summary.content_records.saturating_add(host.content.len());
        summary.exposures = summary.exposures.saturating_add(host.exposures.len());
        summary.javascript_endpoints = summary
            .javascript_endpoints
            .saturating_add(host.javascript.endpoints.len());
        summary.javascript_secrets = summary
            .javascript_secrets
            .saturating_add(host.javascript.secrets.len());
    }
    for component in report.components() {
        summary.posture_findings = summary
            .posture_findings
            .saturating_add(component.posture.len());
        for tech in component.technologies {
            if matches!(tech.category.as_str(), "cdn" | "waf") {
                edge.insert(tech.name.clone());
                continue;
            }
            let release = (
                tech.name.as_str(),
                tech.version.as_ref().map(SafeText::as_str),
            );
            technologies.insert(release);
            if tech.version.is_some() {
                versions.insert(release);
            }
            if tech.lifecycle.as_ref().is_some_and(|life| life.end_of_life) {
                end_of_life.insert(release);
            }
            if let Some(package) = &tech.package {
                ruled_out.extend(
                    package
                        .ruled_out
                        .iter()
                        .map(|entry| (entry.cve.as_str(), release)),
                );
            }
            for finding in &tech.findings {
                let key = (finding.cve.as_str(), release);
                cves.insert(key);
                if finding.known_exploited.is_some() {
                    known_exploited.insert(key);
                }
                if !finding.exploit_references.is_empty() {
                    public_exploit.insert(key);
                }
            }
        }
    }
    summary.technologies = technologies.len();
    summary.versions_identified = versions.len();
    summary.end_of_life_products = end_of_life.len();
    summary.potential_cves = cves.len();
    summary.known_exploited_cves = known_exploited.len();
    summary.cves_with_public_exploit = public_exploit.len();
    summary.ruled_out_cves = ruled_out.len();
    summary.edge_services = edge.into_iter().collect();
    summary
}

#[cfg(test)]
pub mod fixtures {
    use super::model::*;
    use crate::sanitize::SafeText;

    pub fn hostile_text() -> &'static str {
        "<script>alert(1)</script>\u{1b}]0;x\u{07}=cmd|' /C calc'!A0 [x](javascript:alert(1)) | ` *"
    }

    pub fn report() -> ScanReport {
        let hostile = SafeText::from_untrusted(hostile_text());
        let finding = CveFinding {
            cve: SafeText::from_trusted("CVE-2024-4577"),
            statement: "potentially affected".to_owned(),
            summary: hostile.clone(),
            published: Some(SafeText::from_trusted("2024-06-09")),
            cvss: Some(CvssScore {
                version: SafeText::from_trusted("3.1"),
                score: 9.8,
                severity: SafeText::from_trusted("CRITICAL"),
                vector: SafeText::from_trusted("CVSS:3.1/AV:N"),
            }),
            known_exploited: Some(KnownExploited {
                date_added: SafeText::from_trusted("2024-06-12"),
                ransomware_use: true,
            }),
            epss: Some(EpssScore {
                score: 0.94,
                percentile: 0.99,
            }),
            exploit_references: vec![ExploitReference {
                edb_id: 52047,
                title: hostile.clone(),
                url: "https://www.exploit-db.com/exploits/52047".to_owned(),
                verified: true,
            }],
            match_evidence: SafeText::from_trusted("range"),
            caveats: vec![SafeText::from_trusted("caveat")],
            package_fix: Some(PackageFix {
                status: PackageFixStatus::Undetermined,
                releases: vec![ReleaseFix {
                    release: hostile.clone(),
                    state: ReleaseFixState::PerhapsFixed,
                    fixed_in: Some(hostile.clone()),
                    paid: true,
                }],
            }),
        };
        let technology = Technology {
            product: "php".to_owned(),
            name: "PHP".to_owned(),
            category: "language".to_owned(),
            version: Some(SafeText::from_trusted("7.4.3")),
            confidence: Confidence::Medium,
            confidence_reason: SafeText::from_trusted("single signal"),
            distribution_hint: None,
            signals: vec![SignalRecord {
                kind: "header".to_owned(),
                url: SafeText::from_trusted("http://target.test/"),
                evidence: hostile.clone(),
            }],
            cpe: Some("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*".to_owned()),
            lifecycle: Some(Lifecycle {
                cycle: SafeText::from_trusted("7.4"),
                end_of_life: true,
                end_of_life_date: Some(SafeText::from_trusted("2022-11-28")),
                latest_in_cycle: Some(SafeText::from_trusted("7.4.33")),
                behind_latest: true,
            }),
            vulnerability_note: SafeText::from_trusted("note"),
            cves_checked: true,
            package: Some(DistributionPackage {
                distribution: hostile.clone(),
                name: hostile.clone(),
                releases: vec![hostile.clone()],
                installed: Some(hostile.clone()),
                ruled_out: vec![RuledOutCve {
                    cve: SafeText::from_trusted("CVE-2024-0001"),
                    reason: hostile.clone(),
                }],
            }),
            findings: vec![finding],
        };
        let host = HostReport {
            origin: SafeText::from_trusted("http://target.test/"),
            host: SafeText::from_trusted("target.test"),
            addresses: vec!["192.0.2.10".to_owned()],
            status: 200,
            final_url: SafeText::from_trusted("http://target.test/"),
            title: Some(hostile.clone()),
            server_banner: Some(hostile.clone()),
            redirect_note: None,
            content: vec![ContentRecord {
                url: SafeText::from_trusted("http://target.test/admin/"),
                status: 200,
                kind: ContentKind::Directory,
                length: 10,
                content_type: SafeText::from_trusted("text/html"),
                title: Some(hostile.clone()),
                redirect: None,
                sources: vec![ContentSource::Wordlist],
                reason: SafeText::from_trusted("structure differs"),
                truncated: false,
                access: None,
            }],
            technologies: vec![technology],
            exposures: vec![ExposureFinding {
                check: "git-head".to_owned(),
                title: "Git repository exposed".to_owned(),
                severity: Severity::High,
                url: SafeText::from_trusted("http://target.test/.git/HEAD"),
                status: 200,
                evidence: hostile.clone(),
            }],
            javascript: JavaScriptSummary {
                files_analyzed: 1,
                endpoints: vec![SafeText::from_trusted("/api/v1/users")],
                source_maps: Vec::new(),
                secrets: Vec::new(),
            },
            posture: vec![PostureFinding {
                check: "csp-missing".to_owned(),
                title: "Content-Security-Policy is missing".to_owned(),
                severity: Severity::Low,
                url: SafeText::from_trusted("http://target.test/"),
                evidence: hostile.clone(),
            }],
            tls: Some(TlsSummary {
                subject: Some(hostile.clone()),
                issuer: Some(SafeText::from_trusted("Example CA")),
                names: vec![SafeText::from_trusted("target.test")],
                not_before: Some("2026-01-01T00:00:00Z".to_owned()),
                not_after: Some("2027-01-01T00:00:00Z".to_owned()),
                days_remaining: Some(20),
            }),
            favicon_hash: Some(-1_417_047_721),
            stats: HostStats::default(),
            notes: Vec::new(),
        };
        let mut report = ScanReport {
            schema_version: SCHEMA_VERSION,
            tool: ToolInfo {
                name: "Findjector".to_owned(),
                version: "0.0.0".to_owned(),
            },
            target: SafeText::from_trusted("target.test"),
            started_at: "2026-01-01T00:00:00Z".to_owned(),
            finished_at: "2026-01-01T00:01:00Z".to_owned(),
            duration_seconds: 60,
            rechecked_at: None,
            interrupted: false,
            settings: SettingsSummary::default(),
            intel_sources: Vec::new(),
            subdomains: SubdomainSection {
                wildcard: None,
                records: Vec::new(),
                takeovers: vec![TakeoverFinding {
                    subdomain: SafeText::from_trusted("old.target.test"),
                    cname: SafeText::from_trusted("old.azurewebsites.net"),
                    service: SafeText::from_trusted("Microsoft Azure"),
                    status: TakeoverStatus::Likely,
                    evidence: vec![hostile],
                    statement: "candidate".to_owned(),
                }],
            },
            ports: Vec::new(),
            hosts: vec![host],
            notes: vec![Note::warning("scan", hostile_text())],
            summary: Summary::default(),
        };
        report.summary = super::compute_summary(&report);
        report
    }

    pub fn report_with_services() -> ScanReport {
        let hostile = SafeText::from_untrusted(hostile_text());
        let mut report = report();
        let mut technology = report.hosts[0].technologies[0].clone();
        technology.name = "OpenSSH".to_owned();
        technology.product = "openssh".to_owned();
        technology.version = Some(SafeText::from_trusted("8.9p1"));
        let tls = report.hosts[0].tls.clone();
        let service = |port: u16, service: &str, confirmed: bool| ServiceReport {
            endpoint: SafeText::from_trusted(&format!("{service}://target.test:{port}")),
            host: SafeText::from_trusted("target.test"),
            port,
            service: service.to_owned(),
            confirmed,
            encrypted: false,
            greeting: None,
            remark: None,
            web: Vec::new(),
            technologies: Vec::new(),
            posture: Vec::new(),
            tls: None,
        };
        let address = AddressReport {
            address: "203.0.113.5".to_owned(),
            names: vec![SafeText::from_trusted("target.test"), hostile.clone()],
            skipped: None,
            ports_checked: 104,
            closed: 100,
            unanswered: 1,
            answers_everywhere: false,
            services: vec![
                ServiceReport {
                    greeting: Some(hostile.clone()),
                    technologies: vec![technology],
                    ..service(22, "ssh", true)
                },
                ServiceReport {
                    remark: Some(hostile.clone()),
                    tls,
                    posture: vec![PostureFinding {
                        check: "service-without-login".to_owned(),
                        title: "Redis answers without a login".to_owned(),
                        severity: Severity::High,
                        url: SafeText::from_trusted("redis://target.test:6379"),
                        evidence: hostile.clone(),
                    }],
                    ..service(6379, "redis", true)
                },
                service(8009, "ajp", false),
            ],
        };
        let skipped = AddressReport {
            address: "104.16.0.1".to_owned(),
            names: vec![SafeText::from_trusted("cdn.target.test")],
            skipped: Some(hostile),
            ..AddressReport::default()
        };
        report.settings.ports = "22,6379,8009".to_owned();
        report.ports = vec![address, skipped];
        report.summary = super::compute_summary(&report);
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worst_level_follows_kev_cvss_and_finding_severity() {
        let mut report = fixtures::report();
        assert_eq!(worst_level(&report), Some(FailLevel::Critical));
        for host in &mut report.hosts {
            for technology in &mut host.technologies {
                for finding in &mut technology.findings {
                    finding.known_exploited = None;
                    if let Some(cvss) = finding.cvss.as_mut() {
                        cvss.score = 5.0;
                    }
                }
            }
            host.exposures.clear();
            host.javascript.secrets.clear();
        }
        report.subdomains.takeovers.clear();
        assert_eq!(worst_level(&report), Some(FailLevel::Medium));
        for host in &mut report.hosts {
            host.posture.clear();
        }
        let mut unlisted = report.clone();
        let finding = &mut unlisted.hosts[0].technologies[0].findings[0];
        finding.package_fix.as_mut().unwrap().status = model::PackageFixStatus::NotListed;
        assert_eq!(worst_level(&unlisted), Some(FailLevel::Low));
        report.hosts[0].posture = fixtures::report().hosts[0].posture.clone();
        for host in &mut report.hosts {
            host.technologies.clear();
        }
        assert_eq!(worst_level(&report), Some(FailLevel::Low));
        for host in &mut report.hosts {
            host.posture.clear();
        }
        assert_eq!(worst_level(&report), None);
    }

    #[test]
    fn summary_counts_findings_and_separates_edge_services() {
        let report = fixtures::report();
        assert_eq!(report.summary.potential_cves, 1);
        assert_eq!(report.summary.known_exploited_cves, 1);
        assert_eq!(report.summary.ruled_out_cves, 1);
        assert_eq!(report.summary.cves_with_public_exploit, 1);
        assert_eq!(report.summary.end_of_life_products, 1);
        assert_eq!(report.summary.exposures, 1);
        assert_eq!(report.summary.takeover_candidates, 1);
    }

    #[test]
    fn terminal_and_html_order_findings_by_kev_then_epss_then_cvss() {
        let mut report = fixtures::report();
        let sample = report.hosts[0].technologies[0].findings[0].clone();
        let finding = |id: &str, kev: bool, epss: f64, score: f64| {
            let mut finding = sample.clone();
            finding.cve = SafeText::from_trusted(id);
            finding.summary = SafeText::from_trusted("summary");
            if !kev {
                finding.known_exploited = None;
            }
            finding.epss = Some(model::EpssScore {
                score: epss,
                percentile: epss,
            });
            finding.cvss.as_mut().unwrap().score = score;
            finding
        };
        let mut second = report.hosts[0].technologies[0].clone();
        second.name = "WordPress".to_owned();
        report.hosts[0].technologies[0].findings = vec![
            finding("CVE-2024-0002", true, 0.57, 9.8),
            finding("CVE-2024-0004", false, 0.90, 5.0),
        ];
        second.findings = vec![
            finding("CVE-2024-0001", true, 0.95, 8.1),
            finding("CVE-2024-0003", false, 0.90, 7.5),
            finding("CVE-2024-0005", false, 0.10, 10.0),
        ];
        report.hosts[0].technologies.push(second);
        let positions = |text: &str| -> Vec<usize> {
            (1..=5)
                .map(|number| text.rfind(&format!("CVE-2024-000{number}")).unwrap())
                .collect()
        };
        let terminal = view::render(&report, 160, false).join("\n");
        assert!(positions(&terminal).is_sorted());
        assert!(positions(&html::render(&report)).is_sorted());
        for finding in report.hosts[0].technologies[1].findings.iter_mut().take(1) {
            finding.package_fix.as_mut().unwrap().status = model::PackageFixStatus::NotListed;
        }
        let terminal = view::render(&report, 160, false).join("\n");
        let found = positions(&terminal);
        assert!(found.first() > found.last(), "{terminal}");
    }

    #[test]
    fn software_that_was_not_matched_is_not_shown_as_free_of_cves() {
        let mut report = fixtures::report();
        report.hosts[0].technologies[0].findings.clear();
        report.hosts[0].technologies[0].cves_checked = false;
        let row = |report: &ScanReport| {
            view::render(report, 160, false)
                .into_iter()
                .find(|line| line.contains("PHP") && line.contains("7.4.3"))
                .unwrap()
        };
        assert!(row(&report).contains("not checked"));
        report.hosts[0].technologies[0].cves_checked = true;
        let checked = row(&report);
        assert!(!checked.contains("not checked"));
        assert!(checked.contains(" 0 "));
    }

    #[test]
    fn refresh_progress_names_each_source() {
        assert_eq!(
            messages::refreshing_intel(&["kev", "epss"], &[(0, "nvd"), (2, "osv")]),
            "refreshing missing or outdated data: kev, epss, osv (2)"
        );
    }

    #[test]
    fn summary_counts_the_same_release_on_several_hosts_once() {
        let mut report = fixtures::report();
        let mut second = report.hosts[0].clone();
        second.origin = SafeText::from_trusted("http://www.target.test/");
        let mut third = second.clone();
        third.technologies[0].version = Some(SafeText::from_trusted("7.4.4"));
        report.hosts.push(second);
        let twice = compute_summary(&report);
        assert_eq!(twice.live_hosts, 2);
        assert_eq!(twice.technologies, 1);
        assert_eq!(twice.versions_identified, 1);
        assert_eq!(twice.end_of_life_products, 1);
        assert_eq!(twice.potential_cves, 1);
        assert_eq!(twice.known_exploited_cves, 1);
        assert_eq!(twice.cves_with_public_exploit, 1);
        assert_eq!(twice.exposures, 2);
        report.hosts.push(third);
        assert_eq!(compute_summary(&report).potential_cves, 2);
    }

    #[test]
    fn every_text_field_is_cleaned_when_a_report_is_read_back() {
        let report = fixtures::report_with_services();
        let mut value: serde_json::Value =
            serde_json::from_str(&to_json(&report).unwrap()).unwrap();
        fn poison(value: &mut serde_json::Value, key: &str) {
            const ENUMS: [&str; 7] = [
                "kind",
                "level",
                "confidence",
                "severity",
                "state",
                "status",
                "sources",
            ];
            match value {
                serde_json::Value::String(text) if !ENUMS.contains(&key) => {
                    text.push_str("\u{1b}]8;;http://evil/\u{07}x\u{1b}[2J\u{202e}");
                }
                serde_json::Value::Array(items) => {
                    items.iter_mut().for_each(|item| poison(item, key));
                }
                serde_json::Value::Object(map) => {
                    map.iter_mut().for_each(|(name, item)| poison(item, name));
                }
                _ => {}
            }
        }
        poison(&mut value, "");
        let parsed: ScanReport = serde_json::from_value(value).unwrap();
        let text = to_json(&parsed).unwrap();
        assert!(!text.contains("\\u001b"), "{text}");
        assert!(!text.contains('\u{202e}'));
        for rendered in [
            markdown::render(&parsed),
            html::render(&parsed),
            diff::render_markdown(&diff::compare(&parsed, &report)),
        ] {
            assert!(!rendered.contains('\u{1b}'));
            assert!(!rendered.contains('\u{202e}'));
        }
    }

    #[test]
    fn json_round_trips_and_resanitises() {
        let report = fixtures::report_with_services();
        let text = to_json(&report).unwrap();
        assert!(!text.contains('\u{1b}'));
        let parsed: ScanReport = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.hosts.len(), 1);
        let hostile = text.replace("CVE-2024-4577", "CVE-2024-4577\\u001b[31m");
        let reparsed: ScanReport = serde_json::from_str(&hostile).unwrap();
        let cve = &reparsed.hosts[0].technologies[0].findings[0].cve;
        assert!(!cve.as_str().contains('\u{1b}'));
    }

    #[test]
    fn open_ports_reach_every_report_format() {
        let report = fixtures::report_with_services();
        assert_eq!(report.summary.open_ports, 3);
        assert_eq!(
            report.summary.technologies,
            fixtures::report().summary.technologies + 1
        );
        assert_eq!(
            report.summary.posture_findings,
            report.hosts[0].posture.len() + 1
        );
        let markdown = markdown::render(&report);
        let html = html::render(&report);
        let table = String::from_utf8(csv::render(&report).unwrap()).unwrap();
        let sarif = sarif::build(&report).to_string();
        for (format, text) in [("markdown", &markdown), ("html", &html), ("csv", &table)] {
            for expected in [
                "6379",
                "redis",
                "ajp?",
                "OpenSSH",
                "203.0.113.5",
                "not checked",
            ] {
                assert!(text.contains(expected), "{expected} missing from {format}");
            }
        }
        for expected in ["ssh://target.test:22", "redis://target.test:6379"] {
            assert!(
                table.contains(expected) && sarif.contains(expected),
                "{expected}"
            );
        }
        let view = view::render(&report, 140, false).join("\n");
        for expected in [
            "Open ports",
            "3 open",
            "1 not checked",
            "ajp?",
            "did not identify",
        ] {
            assert!(view.contains(expected), "{expected}:\n{view}");
        }
    }

    #[test]
    fn service_names_show_encryption_and_doubt() {
        let report = fixtures::report_with_services();
        let mut service = report.ports[0].services[0].clone();
        let mut name = |text: &str, encrypted: bool, confirmed: bool| {
            text.clone_into(&mut service.service);
            service.encrypted = encrypted;
            service.confirmed = confirmed;
            messages::view_service(&service)
        };
        assert_eq!(name("ssh", false, true), "ssh");
        assert_eq!(name("imap", true, true), "imap/tls");
        assert_eq!(name("imap", true, false), "imap/tls?");
        assert_eq!(name("https", true, true), "https");
        assert_eq!(name("ajp", false, false), "ajp?");
        assert_eq!(name("unknown", false, false), "unknown");
    }

    #[test]
    fn a_service_finding_decides_the_exit_level() {
        let mut report = fixtures::report_with_services();
        report.hosts.clear();
        report.subdomains.takeovers.clear();
        for technology in report.technologies_mut() {
            technology.findings.clear();
        }
        assert_eq!(worst_level(&report), Some(FailLevel::High));
        report.ports[0].services.remove(1);
        assert_eq!(worst_level(&report), None);
    }

    #[test]
    fn reports_without_port_data_can_still_be_read() {
        let mut value = serde_json::to_value(fixtures::report()).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("ports");
        object["settings"].as_object_mut().unwrap().remove("ports");
        object["summary"]
            .as_object_mut()
            .unwrap()
            .remove("open_ports");
        let parsed: ScanReport = serde_json::from_value(value).unwrap();
        assert!(parsed.ports.is_empty() && parsed.settings.ports.is_empty());
        assert!(
            !view::render(&parsed, 120, false)
                .join("\n")
                .contains("Open ports")
        );
    }
}
