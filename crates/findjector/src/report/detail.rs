use crate::intel::nvd::is_valid_cve_id;
use crate::intel::store::finding_priority;
use crate::messages;
use crate::sanitize::SafeText;
use crate::terminal::{Cell, Column, Table, Tone};

use super::model::{
    AddressReport, ContentKind, CveFinding, DistributionPackage, HostReport, PostureFinding,
    ScanReport, Severity, TakeoverStatus, Technology, TlsSummary,
};

const MAX_CONTENT_ROWS: usize = 1_000;
const MAX_ENDPOINT_ROWS: usize = 200;

fn severity_cell(severity: Severity) -> Cell {
    match severity {
        Severity::High => Cell::new("high", Tone::Bad),
        Severity::Medium => Cell::new("medium", Tone::Warn),
        Severity::Low => Cell::new("low", Tone::Info),
        Severity::Info => Cell::new("info", Tone::Dim),
    }
    .signal()
}

fn status_cell(status: u16) -> Cell {
    let tone = match status {
        200..=299 => Tone::Good,
        300..=399 => Tone::Info,
        401 | 403 => Tone::Warn,
        400..=499 => Tone::Dim,
        500..=599 => Tone::Bad,
        _ => Tone::Plain,
    };
    Cell::new(&status.to_string(), tone).signal()
}

fn kind_label(kind: ContentKind) -> &'static str {
    match kind {
        ContentKind::Page => "page",
        ContentKind::Directory => "dir",
        ContentKind::Asset => "asset",
        ContentKind::File => "file",
    }
}

fn field_table(title: &str) -> Table {
    Table::new(
        title,
        vec![
            Column::fixed(messages::VIEW_FIELD),
            Column::flexible(messages::VIEW_VALUE, 20).wrapped(),
        ],
    )
}

fn tls_facts(tls: &TlsSummary) -> [(&'static str, String); 4] {
    let shown = |value: Option<&SafeText>| {
        value
            .map_or(messages::REPORT_NOT_AVAILABLE, SafeText::as_str)
            .to_owned()
    };
    let names: Vec<&str> = tls.names.iter().map(SafeText::as_str).collect();
    [
        (messages::VIEW_TLS_SUBJECT, shown(tls.subject.as_ref())),
        (messages::VIEW_TLS_ISSUER, shown(tls.issuer.as_ref())),
        (
            messages::VIEW_TLS_EXPIRES,
            messages::report_tls_expiry(tls.not_after.as_deref(), tls.days_remaining),
        ),
        (messages::VIEW_TLS_NAMES, names.join(", ")),
    ]
}

fn host_facts(host: &HostReport) -> Table {
    let mut table = field_table(messages::REPORT_HOST);
    table.caption(host.origin.as_str());
    let mut push = |label: &str, value: Cell| table.push(vec![Cell::dim(label), value]);
    push(messages::REPORT_HTTP_STATUS, status_cell(host.status));
    push(
        messages::REPORT_FINAL_URL,
        Cell::plain(host.final_url.as_str()),
    );
    if let Some(title) = &host.title {
        push(messages::REPORT_TITLE, Cell::plain(title.as_str()));
    }
    if let Some(banner) = &host.server_banner {
        push(messages::REPORT_SERVER_BANNER, Cell::plain(banner.as_str()));
    }
    if !host.addresses.is_empty() {
        push(
            messages::REPORT_ADDRESSES,
            Cell::plain(&host.addresses.join(", ")),
        );
    }
    if let Some(note) = &host.redirect_note {
        push(messages::REPORT_REDIRECTS, Cell::plain(note.as_str()));
    }
    if let Some(tls) = &host.tls {
        for (label, value) in tls_facts(tls) {
            push(label, Cell::plain(&value));
        }
    }
    if let Some(hash) = host.favicon_hash {
        push(
            messages::REPORT_FAVICON_HASH,
            Cell::plain(&hash.to_string()),
        );
    }
    push(
        messages::VIEW_REQUESTS,
        Cell::dim(&messages::report_request_stats(
            host.stats.requests,
            host.stats.failed_requests,
            host.stats.soft404_suppressed,
            host.stats.directories_calibrated,
        )),
    );
    table
}

pub fn ruled_out_lines(package: &DistributionPackage) -> impl Iterator<Item = String> {
    package.ruled_out.iter().map(|entry| {
        messages::report_ruled_out(
            package.distribution.as_str(),
            entry.cve.as_str(),
            entry.reason.as_str(),
        )
    })
}

fn technology_evidence(tech: &Technology) -> Vec<String> {
    let mut lines = vec![format!(
        "{}: {} · {}",
        messages::REPORT_CATEGORY,
        tech.category.replace('_', " "),
        tech.confidence_reason.as_str()
    )];
    if let Some(hint) = &tech.distribution_hint {
        lines.push(format!("{}: {}", messages::REPORT_NOTE, hint.as_str()));
    }
    if let Some(cpe) = &tech.cpe {
        lines.push(format!("{}: {cpe}", messages::REPORT_CPE));
    }
    if let Some(life) = &tech.lifecycle {
        let mut text = format!(
            "{}: {}",
            messages::REPORT_RELEASE_CYCLE,
            life.cycle.as_str()
        );
        if life.end_of_life {
            text.push_str(&format!(" · {}", messages::REPORT_END_OF_LIFE));
            if let Some(date) = &life.end_of_life_date {
                text.push_str(&format!(" {} {}", messages::REPORT_SINCE, date.as_str()));
            }
        }
        if let Some(latest) = &life.latest_in_cycle {
            text.push_str(&format!(
                " · {} {}",
                messages::REPORT_LATEST,
                latest.as_str()
            ));
            if life.behind_latest {
                text.push_str(&format!(" ({})", messages::REPORT_BEHIND));
            }
        }
        lines.push(text);
    }
    lines.push(format!(
        "{}: {}",
        messages::REPORT_ASSESSMENT,
        tech.vulnerability_note.as_str()
    ));
    lines.extend(tech.package.iter().flat_map(ruled_out_lines));
    for signal in &tech.signals {
        lines.push(format!(
            "{} ({}): {} {} {}",
            messages::REPORT_SIGNAL,
            signal.kind,
            signal.evidence.as_str(),
            messages::REPORT_AT,
            signal.url.as_str()
        ));
    }
    lines
}

fn technology_table(origin: &str, technologies: &[Technology]) -> Option<Table> {
    if technologies.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::REPORT_TECHNOLOGIES,
        vec![
            Column::fixed(messages::VIEW_TECHNOLOGY),
            Column::fixed(messages::VIEW_VERSION),
            Column::flexible(messages::REPORT_EVIDENCE, 24).wrapped(),
        ],
    );
    table.caption(origin);
    for tech in technologies {
        let version = tech.version.as_ref().map_or_else(
            || Cell::dim(messages::REPORT_UNKNOWN_VERSION),
            |version| Cell::plain(version.as_str()),
        );
        table.push(vec![
            Cell::new(&tech.name, Tone::Bold),
            version,
            Cell::lines(&technology_evidence(tech), Tone::Plain),
        ]);
    }
    Some(table)
}

fn finding_details(finding: &CveFinding) -> Vec<String> {
    let mut lines = vec![
        finding.statement.clone(),
        finding.summary.as_str().to_owned(),
        finding.match_evidence.as_str().to_owned(),
    ];
    if let Some(published) = &finding.published {
        lines.push(published.as_str().to_owned());
    }
    for reference in &finding.exploit_references {
        let state = if reference.verified {
            messages::REPORT_VERIFIED
        } else {
            messages::REPORT_UNVERIFIED
        };
        lines.push(format!(
            "{} {} ({state}): {} {}",
            messages::REPORT_EXPLOIT_DB,
            reference.edb_id,
            reference.title.as_str(),
            messages::exploit_db_url(reference.edb_id)
        ));
    }
    for caveat in &finding.caveats {
        lines.push(format!("{}: {}", messages::REPORT_CAVEAT, caveat.as_str()));
    }
    lines
}

fn finding_table(origin: &str, technologies: &[Technology]) -> Option<Table> {
    let mut rows: Vec<(&Technology, &CveFinding)> = technologies
        .iter()
        .flat_map(|tech| tech.findings.iter().map(move |finding| (tech, finding)))
        .collect();
    if rows.is_empty() {
        return None;
    }
    rows.sort_by(|(_, left), (_, right)| finding_priority(left, right));
    let mut table = Table::new(
        messages::REPORT_CVE_FINDINGS,
        vec![
            Column::fixed(messages::REPORT_CVE),
            Column::fixed(messages::VIEW_PRODUCT),
            Column::fixed(messages::REPORT_CVSS),
            Column::fixed(messages::REPORT_KEV),
            Column::fixed(messages::REPORT_EPSS).right(),
            Column::flexible(messages::REPORT_SUMMARY_AND_EVIDENCE, 24).wrapped(),
        ],
    );
    table.caption(origin);
    for (tech, finding) in rows {
        let product = match &tech.version {
            Some(version) => format!("{} {}", tech.name, version.as_str()),
            None => tech.name.clone(),
        };
        let cve = Cell::new(finding.cve.as_str(), Tone::Bold);
        let cve = if is_valid_cve_id(finding.cve.as_str()) {
            cve.link(&format!(
                "https://nvd.nist.gov/vuln/detail/{}",
                finding.cve.as_str()
            ))
        } else {
            cve
        };
        let cvss = finding.cvss.as_ref().map_or_else(
            || Cell::dim(messages::REPORT_NOT_AVAILABLE),
            |cvss| {
                let tone = if cvss.score >= 9.0 {
                    Tone::Critical
                } else if cvss.score >= 7.0 {
                    Tone::Bad
                } else if cvss.score >= 4.0 {
                    Tone::Warn
                } else {
                    Tone::Info
                };
                Cell::new(
                    &messages::view_score(cvss.score, &cvss.severity.as_str().to_ascii_lowercase()),
                    tone,
                )
                .signal()
            },
        );
        let kev = finding.known_exploited.as_ref().map_or_else(
            || Cell::dim(messages::REPORT_NOT_AVAILABLE),
            |kev| {
                let mut text = kev.date_added.as_str().to_owned();
                if kev.ransomware_use {
                    text.push_str(&format!(" {}", messages::REPORT_RANSOMWARE));
                }
                Cell::new(&text, Tone::Critical).signal()
            },
        );
        let epss = finding.epss.as_ref().map_or_else(
            || Cell::dim(messages::REPORT_NOT_AVAILABLE),
            |epss| Cell::plain(&format!("{:.3}", epss.score)),
        );
        table.push(vec![
            cve,
            Cell::plain(&product),
            cvss,
            kev,
            epss,
            Cell::lines(&finding_details(finding), Tone::Plain),
        ]);
    }
    Some(table)
}

fn checks(
    title: &str,
    origin: &str,
    rows: impl Iterator<Item = (Severity, String, String, String)>,
) -> Option<Table> {
    let mut table = Table::new(
        title,
        vec![
            Column::fixed(messages::REPORT_SEVERITY),
            Column::flexible(messages::REPORT_CHECK, 16).wrapped(),
            Column::flexible(messages::REPORT_URL, 16).wrapped(),
            Column::flexible(messages::REPORT_EVIDENCE, 16).wrapped(),
        ],
    );
    table.caption(origin);
    for (severity, check, url, evidence) in rows {
        table.push(vec![
            severity_cell(severity),
            Cell::plain(&check),
            Cell::plain(&url),
            Cell::dim(&evidence),
        ]);
    }
    (!table.is_empty()).then_some(table)
}

fn javascript(host: &HostReport) -> Option<Table> {
    let script = &host.javascript;
    if script.files_analyzed == 0 {
        return None;
    }
    let mut table = Table::new(
        messages::REPORT_JAVASCRIPT,
        vec![
            Column::fixed(messages::VIEW_TYPE),
            Column::flexible(messages::VIEW_VALUE, 20).wrapped(),
        ],
    );
    table.caption(&messages::report_files_analysed(script.files_analyzed));
    for map in &script.source_maps {
        table.push(vec![
            Cell::new(messages::REPORT_SOURCE_MAP_PUBLISHED, Tone::Warn).signal(),
            Cell::plain(map.as_str()),
        ]);
    }
    for secret in &script.secrets {
        table.push(vec![
            Cell::new(&secret.kind, Tone::Bad).signal(),
            Cell::plain(&format!(
                "{} · {}",
                secret.masked.as_str(),
                secret.url.as_str()
            )),
        ]);
    }
    for endpoint in script.endpoints.iter().take(MAX_ENDPOINT_ROWS) {
        table.push(vec![
            Cell::dim(messages::VIEW_ENDPOINT),
            Cell::plain(endpoint.as_str()),
        ]);
    }
    (!table.is_empty()).then_some(table)
}

fn content(host: &HostReport) -> Option<Table> {
    if host.content.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::REPORT_CONTENT,
        vec![
            Column::fixed(messages::VIEW_HTTP).right(),
            Column::fixed(messages::VIEW_KIND),
            Column::flexible(messages::REPORT_URL, 24).wrapped(),
            Column::flexible(messages::REPORT_REASON, 16).wrapped(),
        ],
    );
    table.caption(&messages::report_content_count(host.content.len()));
    for record in host.content.iter().take(MAX_CONTENT_ROWS) {
        table.push(vec![
            status_cell(record.status),
            Cell::dim(kind_label(record.kind)),
            Cell::plain(record.url.as_str()),
            Cell::dim(record.reason.as_str()),
        ]);
    }
    if host.content.len() > MAX_CONTENT_ROWS {
        table.footer(&messages::view_more_rows(
            host.content.len().saturating_sub(MAX_CONTENT_ROWS),
        ));
    }
    Some(table)
}

fn posture_table(origin: &str, posture: &[PostureFinding]) -> Option<Table> {
    checks(
        messages::REPORT_POSTURE,
        origin,
        posture.iter().map(|item| {
            (
                item.severity,
                item.title.clone(),
                item.url.as_str().to_owned(),
                item.evidence.as_str().to_owned(),
            )
        }),
    )
}

fn address_facts(address: &AddressReport) -> Table {
    let mut table = field_table(messages::REPORT_ADDRESS);
    table.caption(&address.address);
    let mut push = |label: &str, text: &str| {
        table.push(vec![Cell::dim(label), Cell::plain(text)]);
    };
    if !address.names.is_empty() {
        let names: Vec<&str> = address.names.iter().map(SafeText::as_str).collect();
        push(messages::REPORT_NAMES, &names.join(", "));
    }
    push(
        messages::REPORT_OPEN_PORTS,
        &messages::report_address(address),
    );
    for service in &address.services {
        for (label, value) in service.tls.iter().flat_map(tls_facts) {
            push(&format!("{} · {label}", service.port), &value);
        }
    }
    table
}

pub fn address_tables(address: &AddressReport) -> Vec<Table> {
    let mut tables = vec![address_facts(address)];
    for service in &address.services {
        let endpoint = service.endpoint.as_str();
        tables.extend(
            [
                technology_table(endpoint, &service.technologies),
                finding_table(endpoint, &service.technologies),
                posture_table(endpoint, &service.posture),
            ]
            .into_iter()
            .flatten(),
        );
    }
    tables
}

pub fn host_tables(host: &HostReport) -> Vec<Table> {
    let origin = host.origin.as_str();
    let exposures = checks(
        messages::REPORT_EXPOSURES,
        origin,
        host.exposures.iter().map(|item| {
            (
                item.severity,
                item.title.clone(),
                item.url.as_str().to_owned(),
                item.evidence.as_str().to_owned(),
            )
        }),
    );
    [
        Some(host_facts(host)),
        technology_table(origin, &host.technologies),
        finding_table(origin, &host.technologies),
        exposures,
        posture_table(origin, &host.posture),
        javascript(host),
        content(host),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub fn scan_tables(report: &ScanReport) -> Vec<Table> {
    let mut tables = Vec::new();
    if !report.subdomains.takeovers.is_empty() {
        let mut table = Table::new(
            messages::REPORT_SUBDOMAIN_TAKEOVER_CANDIDATES,
            vec![
                Column::fixed(messages::VIEW_STATUS),
                Column::fixed(messages::REPORT_SUBDOMAIN),
                Column::flexible(messages::REPORT_CNAME, 12).wrapped(),
                Column::flexible(messages::REPORT_EVIDENCE, 20).wrapped(),
            ],
        );
        for takeover in &report.subdomains.takeovers {
            let status = match takeover.status {
                TakeoverStatus::Likely => Cell::new(messages::VIEW_LIKELY, Tone::Critical),
                TakeoverStatus::Possible => Cell::new(messages::VIEW_POSSIBLE, Tone::Warn),
            }
            .signal();
            let mut evidence: Vec<String> = takeover
                .evidence
                .iter()
                .map(|item| item.as_str().to_owned())
                .collect();
            evidence.push(takeover.statement.clone());
            table.push(vec![
                status,
                Cell::new(takeover.subdomain.as_str(), Tone::Bold),
                Cell::plain(&format!(
                    "{} ({})",
                    takeover.cname.as_str(),
                    takeover.service.as_str()
                )),
                Cell::lines(&evidence, Tone::Dim),
            ]);
        }
        tables.push(table);
    }
    if !report.subdomains.records.is_empty() {
        let mut table = Table::new(
            messages::REPORT_SUBDOMAINS,
            vec![
                Column::fixed(messages::REPORT_NAME),
                Column::fixed(messages::REPORT_RESOLVED),
                Column::fixed(messages::REPORT_LIVE),
                Column::flexible(messages::REPORT_CNAME, 16).wrapped(),
            ],
        );
        table.caption(&messages::report_subdomain_names(
            report.subdomains.records.len(),
        ));
        for record in &report.subdomains.records {
            let chain: Vec<&str> = record.cname_chain.iter().map(SafeText::as_str).collect();
            let flag = |value: bool| {
                if value {
                    Cell::new(messages::VIEW_YES, Tone::Good)
                } else {
                    Cell::dim(messages::VIEW_NO)
                }
            };
            table.push(vec![
                Cell::plain(record.name.as_str()),
                flag(record.resolved),
                flag(record.live),
                Cell::dim(&chain.join(" → ")),
            ]);
        }
        tables.push(table);
    }
    if !report.intel_sources.is_empty() {
        let mut table = Table::new(
            messages::REPORT_INTEL_SOURCES,
            vec![
                Column::fixed(messages::REPORT_SOURCE),
                Column::fixed(messages::REPORT_AVAILABLE),
                Column::fixed(messages::REPORT_AGE_DAYS).right(),
                Column::fixed(messages::REPORT_ENTRIES).right(),
            ],
        );
        for source in &report.intel_sources {
            let available = if source.available && !source.stale {
                Cell::new(messages::VIEW_YES, Tone::Good)
            } else if source.available {
                Cell::new(messages::REPORT_STALE, Tone::Warn)
            } else {
                Cell::new(messages::VIEW_NO, Tone::Warn)
            };
            table.push(vec![
                Cell::plain(source.source.as_str()),
                available,
                Cell::plain(&source.age_days.map_or_else(
                    || messages::REPORT_NOT_AVAILABLE.to_owned(),
                    |days| days.to_string(),
                )),
                Cell::plain(&source.entries.to_string()),
            ]);
        }
        tables.push(table);
    }
    if !report.notes.is_empty() {
        let mut table = Table::new(
            messages::REPORT_NOTES,
            vec![
                Column::fixed(messages::VIEW_STAGE),
                Column::flexible(messages::VIEW_MESSAGE, 20).wrapped(),
            ],
        );
        for note in &report.notes {
            table.push(vec![
                Cell::dim(&note.stage),
                Cell::plain(note.message.as_str()),
            ]);
        }
        tables.push(table);
    }
    tables
}
