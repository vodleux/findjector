use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use crate::intel::nvd::is_valid_cve_id;
use crate::intel::store::finding_priority;
use crate::messages;
use crate::recheck::{Changes, FindingKey};
use crate::sanitize::SafeText;
use crate::terminal::{Cell, Column, Table, Tone};

use super::host_rank;
use super::model::{
    Confidence, ContentKind, ContentRecord, ContentSource, CveFinding, HostReport,
    PackageFixStatus, PageAccess, ScanReport, ServiceReport, Severity, SubdomainSource,
    TakeoverStatus, Technology,
};

const HIDE_FIRST: u8 = 4;
const HIDE_SECOND: u8 = 3;
const HIDE_THIRD: u8 = 2;
const HIDE_LAST: u8 = 1;
const MAX_SUBDOMAIN_ROWS: usize = 60;
const MAX_PORT_ROWS: usize = 40;
const MAX_TECHNOLOGY_ROWS: usize = 40;
const MAX_CVE_ROWS: usize = 30;
const MAX_POSTURE_ROWS: usize = 30;
const MAX_NOTABLE_PATHS: usize = 25;
const MAX_PATH_HOST_ROWS: usize = 30;
const MAX_SOURCES_SHOWN: usize = 2;
const MAX_HOSTS_NAMED: usize = 3;
const FULL_ROW_LIMIT: usize = 1_000;
const OVERVIEW_CELLS: usize = 6;

pub fn tables(report: &ScanReport, full: bool) -> Vec<Table> {
    [
        overview(report),
        subdomains(report, full),
        ports(report, full),
        technologies(report, full),
        vulnerabilities(report, full),
        exposures(report, full),
        takeovers(report),
        posture(report, full),
        path_overview(report, full),
        notable_paths(report, full),
        behind_login(report, full),
        secrets(report, full),
    ]
    .into_iter()
    .flatten()
    .map(|mut table| {
        if full {
            table.wrap_flexible();
        }
        table
    })
    .collect()
}

fn cap(limit: usize, full: bool) -> usize {
    if full { FULL_ROW_LIMIT } else { limit }
}

fn finding_filter(keys: &BTreeSet<FindingKey>) -> Box<FindingFilter<'_>> {
    Box::new(|origin, technology, finding| {
        keys.contains(&FindingKey::new(origin, technology, finding))
    })
}

pub fn render_recheck(
    before: &ScanReport,
    after: &ScanReport,
    changes: &Changes,
    width: usize,
    colour: bool,
) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        messages::recheck_caption(
            after.target.as_str(),
            &after.started_at,
            after.summary.potential_cves,
        ),
        String::new(),
    ];
    if changes.is_empty() {
        lines.push(messages::RECHECK_NO_CHANGES.to_owned());
        lines.push(String::new());
        return lines;
    }
    let tables = [
        vulnerability_table(
            after,
            false,
            messages::VIEW_RECHECK_NEW,
            &*finding_filter(&changes.added),
        ),
        vulnerability_table(
            after,
            false,
            messages::VIEW_RECHECK_EXPLOITED,
            &*finding_filter(&changes.exploited),
        ),
        vulnerability_table(
            before,
            false,
            messages::VIEW_RECHECK_GONE,
            &*finding_filter(&changes.removed),
        ),
        end_of_life_table(&changes.end_of_life),
    ];
    for table in tables.iter().flatten() {
        lines.extend(table.render(width, colour));
        lines.push(String::new());
    }
    lines
}

fn end_of_life_table(products: &BTreeSet<String>) -> Option<Table> {
    if products.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::VIEW_RECHECK_END_OF_LIFE,
        vec![Column::flexible(messages::VIEW_PRODUCT, 12)],
    );
    for product in products.iter().take(MAX_TECHNOLOGY_ROWS) {
        table.push(vec![Cell::plain(product)]);
    }
    overflow(&mut table, products.len(), MAX_TECHNOLOGY_ROWS);
    Some(table)
}

pub fn render(report: &ScanReport, width: usize, colour: bool) -> Vec<String> {
    let tables = tables(report, false);
    let mut lines = vec![String::new()];
    for table in &tables {
        lines.extend(table.render(width, colour));
        lines.push(String::new());
    }
    lines
}

fn count_cell(value: usize, risky: Tone) -> Cell {
    let tone = if value == 0 { Tone::Dim } else { risky };
    Cell::new(&value.to_string(), tone)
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

fn severity_cell(severity: Severity) -> Cell {
    match severity {
        Severity::High => Cell::new("high", Tone::Bad),
        Severity::Medium => Cell::new("medium", Tone::Warn),
        Severity::Low => Cell::new("low", Tone::Info),
        Severity::Info => Cell::new("info", Tone::Dim),
    }
    .signal()
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::High => 0,
        Severity::Medium => 1,
        Severity::Low => 2,
        Severity::Info => 3,
    }
}

fn confidence_cell(confidence: Confidence) -> Cell {
    match confidence {
        Confidence::High => Cell::new("high", Tone::Good),
        Confidence::Medium => Cell::new("medium", Tone::Plain),
        Confidence::Low => Cell::new("low", Tone::Dim),
    }
}

fn subdomain_source(source: SubdomainSource) -> &'static str {
    match source {
        SubdomainSource::Target => "target",
        SubdomainSource::CrtSh => "crt.sh",
        SubdomainSource::CertSpotter => "certspotter",
        SubdomainSource::Archive => "archive",
        SubdomainSource::Dns => "dns",
        SubdomainSource::Cname => "cname",
        SubdomainSource::Certificate => "tls cert",
        SubdomainSource::Http => "http ref",
        SubdomainSource::Permutation => "permutation",
        SubdomainSource::Wordlist => "wordlist",
    }
}

fn content_source(source: ContentSource) -> &'static str {
    match source {
        ContentSource::Seed => "seed",
        ContentSource::Crawl => "crawl",
        ContentSource::Redirect => "redirect",
        ContentSource::Wordlist => "wordlist",
        ContentSource::Learned => "learned",
        ContentSource::Fingerprint => "fingerprint",
        ContentSource::Robots => "robots",
        ContentSource::Sitemap => "sitemap",
        ContentSource::Script => "javascript",
        ContentSource::Header => "header",
        ContentSource::Comment => "comment",
        ContentSource::Archive => "archive",
    }
}

fn kind_label(kind: ContentKind) -> &'static str {
    match kind {
        ContentKind::Page => "page",
        ContentKind::Directory => "dir",
        ContentKind::Asset => "asset",
        ContentKind::File => "file",
    }
}

fn hosts_column(report: &ScanReport, min: usize) -> Column {
    let labels: BTreeSet<_> = report
        .components()
        .map(|component| component.host)
        .collect();
    let single = labels.len() <= 1;
    Column::flexible(messages::VIEW_HOSTS_COLUMN, min)
        .shrink_first()
        .optional(if single { HIDE_SECOND } else { HIDE_LAST })
}

fn addresses_text(addresses: &[String]) -> String {
    match addresses.split_first() {
        None => String::new(),
        Some((first, [])) => first.clone(),
        Some((first, rest)) => messages::view_extra_addresses(first, rest.len()),
    }
}

fn short_label<'a>(name: &'a str, domain: &str) -> &'a str {
    name.strip_prefix(domain)
        .filter(|rest| rest.starts_with(':'))
        .unwrap_or(name)
}

fn hosts_text(names: &BTreeSet<String>, domain: &str, full: bool) -> String {
    let mut ordered: Vec<&str> = names.iter().map(String::as_str).collect();
    ordered.sort_by_key(|name| host_rank(name, domain));
    if !full {
        for name in &mut ordered {
            *name = short_label(name, domain);
        }
    }
    if let [only] = ordered.as_slice() {
        return (*only).to_owned();
    }
    let shown: Vec<&str> = ordered
        .into_iter()
        .take(cap(MAX_HOSTS_NAMED, full))
        .collect();
    let mut text = shown.join(", ");
    if names.len() > cap(MAX_HOSTS_NAMED, full) {
        text.push_str(", …");
    }
    messages::view_hosts_list(names.len(), &text)
}

fn overflow(table: &mut Table, total: usize, shown: usize) {
    if total > shown {
        table.footer(&messages::view_more_rows(total.saturating_sub(shown)));
    }
}

fn target_domain(report: &ScanReport) -> String {
    let target = report.target.as_str().trim();
    let host = Url::parse(target)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| {
            target
                .split(['/', ':'])
                .next()
                .unwrap_or_default()
                .to_owned()
        });
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn overview(report: &ScanReport) -> Option<Table> {
    let summary = &report.summary;
    let mut table = Table::new(
        messages::VIEW_OVERVIEW,
        vec![
            Column::fixed(messages::VIEW_METRIC),
            Column::fixed(messages::VIEW_VALUE).right(),
            Column::fixed(messages::VIEW_METRIC),
            Column::fixed(messages::VIEW_VALUE).right(),
            Column::fixed(messages::VIEW_METRIC),
            Column::fixed(messages::VIEW_VALUE).right(),
        ],
    );
    let mut caption = messages::view_caption(
        report.target.as_str(),
        &messages::view_duration(report.duration_seconds),
    );
    if !summary.edge_services.is_empty() {
        caption.push_str(&messages::view_behind(&summary.edge_services.join(", ")));
    }
    table.caption(&caption);
    let grid: [[(&str, usize, Tone); 3]; 4] = [
        [
            (
                messages::VIEW_METRIC_SUBDOMAINS,
                summary.subdomains_found,
                Tone::Plain,
            ),
            (
                messages::VIEW_METRIC_TECHNOLOGIES,
                summary.technologies,
                Tone::Plain,
            ),
            (
                messages::VIEW_METRIC_CVES,
                summary.potential_cves,
                Tone::Bad,
            ),
        ],
        [
            (messages::VIEW_METRIC_LIVE, summary.live_hosts, Tone::Good),
            (
                messages::VIEW_METRIC_VERSIONS,
                summary.versions_identified,
                Tone::Plain,
            ),
            (
                messages::VIEW_METRIC_KEV,
                summary.known_exploited_cves,
                Tone::Critical,
            ),
        ],
        [
            (
                messages::VIEW_METRIC_PATHS,
                summary.content_records,
                Tone::Plain,
            ),
            (
                messages::VIEW_METRIC_ENDPOINTS,
                summary.javascript_endpoints,
                Tone::Plain,
            ),
            (
                messages::VIEW_METRIC_EXPLOITS,
                summary.cves_with_public_exploit,
                Tone::Bad,
            ),
        ],
        [
            (
                messages::VIEW_METRIC_POSTURE,
                summary.posture_findings,
                Tone::Warn,
            ),
            (
                messages::VIEW_METRIC_EXPOSURES,
                summary.exposures,
                Tone::Bad,
            ),
            (
                messages::VIEW_METRIC_EOL,
                summary.end_of_life_products,
                Tone::Warn,
            ),
        ],
    ];
    for row in grid {
        let mut cells = Vec::new();
        for (label, value, tone) in row {
            cells.push(Cell::plain(label));
            cells.push(count_cell(value, tone));
        }
        table.push(cells);
    }
    let extras = [
        (
            messages::VIEW_METRIC_TAKEOVERS,
            summary.takeover_candidates,
            Tone::Bad,
        ),
        (
            messages::VIEW_METRIC_SECRETS,
            summary.javascript_secrets,
            Tone::Bad,
        ),
    ];
    let mut cells = Vec::new();
    for (label, value, tone) in extras {
        cells.push(Cell::plain(label));
        cells.push(count_cell(value, tone));
    }
    let ports = (!report.settings.ports.is_empty()).then_some((
        messages::VIEW_METRIC_PORTS,
        summary.open_ports,
        Tone::Plain,
    ));
    let ruled_out = (summary.ruled_out_cves > 0).then_some((
        messages::VIEW_METRIC_RULED_OUT,
        summary.ruled_out_cves,
        Tone::Good,
    ));
    for (label, value, tone) in ports.into_iter().chain(ruled_out) {
        if cells.len() >= OVERVIEW_CELLS {
            table.push(std::mem::take(&mut cells));
        }
        cells.push(Cell::plain(label));
        cells.push(count_cell(value, tone));
    }
    table.push(cells);
    Some(table)
}

fn subdomains(report: &ScanReport, full: bool) -> Option<Table> {
    let mut live: BTreeMap<&str, &HostReport> = BTreeMap::new();
    for host in report
        .hosts
        .iter()
        .filter(|host| host.other_port().is_none())
        .chain(&report.hosts)
    {
        live.entry(host.host.as_str()).or_insert(host);
    }
    let records: BTreeMap<&str, _> = report
        .subdomains
        .records
        .iter()
        .map(|record| (record.name.as_str(), record))
        .collect();
    let mut names: BTreeSet<&str> = records
        .iter()
        .filter(|(_, record)| record.resolved)
        .map(|(name, _)| *name)
        .collect();
    names.extend(live.keys().copied());
    if names.is_empty() {
        return None;
    }
    let domain = target_domain(report);
    let mut ordered: Vec<&str> = names.into_iter().collect();
    ordered.sort_by(|left, right| {
        host_rank(left, &domain)
            .cmp(&host_rank(right, &domain))
            .then_with(|| live.contains_key(right).cmp(&live.contains_key(left)))
            .then_with(|| left.cmp(right))
    });
    let from_discovery = !report.subdomains.records.is_empty();
    let title = if from_discovery {
        messages::VIEW_SUBDOMAINS
    } else {
        messages::VIEW_HOSTS
    };
    let mut table = Table::new(
        title,
        vec![
            Column::fixed(messages::VIEW_HOST),
            Column::flexible(messages::VIEW_ADDRESS, 9),
            Column::fixed(messages::VIEW_HTTP).right(),
            Column::flexible(messages::VIEW_SERVER, 10).shrink_first(),
            Column::flexible(messages::VIEW_TITLE, 12),
            Column::flexible(messages::VIEW_FOUND_VIA, 10).shrink_first(),
        ],
    );
    if from_discovery {
        table.caption(&messages::view_tables_caption(
            report.summary.subdomains_found,
            report.summary.subdomains_resolved,
            report.summary.live_hosts,
        ));
    }
    for name in ordered.iter().take(cap(MAX_SUBDOMAIN_ROWS, full)) {
        let record = records.get(name);
        let host = live.get(name);
        let addresses = record
            .map(|record| record.addresses.as_slice())
            .filter(|addresses| !addresses.is_empty())
            .or_else(|| host.map(|host| host.addresses.as_slice()))
            .unwrap_or_default();
        let sources: Vec<&str> = record
            .map(|record| {
                record
                    .sources
                    .iter()
                    .take(cap(MAX_SOURCES_SHOWN, full))
                    .map(|source| subdomain_source(*source))
                    .collect()
            })
            .unwrap_or_default();
        let (status, server, title) = match host {
            Some(host) => {
                let title = if (300..400).contains(&host.status) {
                    Cell::new(
                        &messages::view_redirect(host.final_url.as_str()),
                        Tone::Info,
                    )
                } else {
                    host.title.as_ref().map_or_else(
                        || Cell::dim(messages::VIEW_NONE),
                        |title| Cell::plain(title.as_str()),
                    )
                };
                let server = host.server_banner.as_ref().map_or_else(
                    || Cell::dim(messages::VIEW_NONE),
                    |banner| Cell::plain(banner.as_str()),
                );
                (status_cell(host.status), server, title)
            }
            None => (
                Cell::dim(messages::VIEW_NONE),
                Cell::dim(messages::VIEW_NONE),
                Cell::dim(messages::VIEW_NONE),
            ),
        };
        let name_tone = if host.is_some() {
            Tone::Bold
        } else {
            Tone::Plain
        };
        let sources = if sources.is_empty() && host_rank(name, &domain) == 0 {
            vec![subdomain_source(SubdomainSource::Target)]
        } else {
            sources
        };
        table.push(vec![
            Cell::new(name, name_tone),
            Cell::dim(&addresses_text(addresses)),
            status,
            server,
            title,
            Cell::dim(&sources.join(", ")),
        ]);
    }
    overflow(&mut table, ordered.len(), cap(MAX_SUBDOMAIN_ROWS, full));
    let unresolved = report
        .subdomains
        .records
        .iter()
        .filter(|record| !record.resolved)
        .count();
    if table.len() >= ordered.len() {
        if unresolved > 0 {
            table.footer(&messages::view_unresolved(unresolved));
        } else if let Some(wildcard) = &report.subdomains.wildcard {
            table.footer(&messages::view_wildcard(wildcard.suppressed_candidates));
        }
    }
    Some(table)
}

fn service_cell(service: &ServiceReport) -> Cell {
    let text = messages::view_service(service);
    if service.confirmed {
        Cell::plain(&text)
    } else {
        Cell::dim(&text)
    }
}

fn ports(report: &ScanReport, full: bool) -> Option<Table> {
    if report.ports.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::VIEW_PORTS,
        vec![
            Column::flexible(messages::VIEW_HOST, 14).keep(),
            Column::flexible(messages::VIEW_ADDRESS, 9)
                .shrink_first()
                .optional(HIDE_FIRST),
            Column::fixed(messages::VIEW_PORT).right(),
            Column::fixed(messages::VIEW_SERVICE),
            Column::flexible(messages::VIEW_PORT_ANSWER, 16),
        ],
    );
    let checked = report
        .ports
        .iter()
        .filter(|address| address.skipped.is_none())
        .count();
    table.caption(&messages::view_ports_caption(
        checked,
        report.summary.open_ports,
        report.ports.len().saturating_sub(checked),
    ));
    let mut rows: Vec<Vec<Cell>> = Vec::new();
    let mut guessed = false;
    for address in &report.ports {
        let name = address
            .names
            .first()
            .map_or(address.address.as_str(), SafeText::as_str);
        let address_cell = |shown: &str| {
            Cell::dim(if shown == address.address {
                messages::VIEW_NONE
            } else {
                &address.address
            })
        };
        let state = match &address.skipped {
            Some(reason) => Some((messages::VIEW_NOT_CHECKED_ADDRESS, reason.as_str())),
            None if address.services.is_empty() => Some((messages::VIEW_NO_OPEN_PORTS, "")),
            None => None,
        };
        if let Some((state, reason)) = state {
            rows.push(vec![
                Cell::plain(name),
                address_cell(name),
                Cell::dim(messages::VIEW_NONE),
                Cell::dim(state),
                Cell::dim(reason),
            ]);
        }
        for service in &address.services {
            guessed |= messages::view_service(service).ends_with('?');
            let host = service.host.as_str();
            let host = if host == address.address { name } else { host };
            rows.push(vec![
                Cell::new(host, Tone::Bold),
                address_cell(host),
                Cell::plain(&service.port.to_string()),
                service_cell(service),
                Cell::dim(match messages::view_answer(service).as_str() {
                    "" => messages::VIEW_NONE,
                    answer => answer,
                }),
            ]);
        }
    }
    let total = rows.len();
    let limit = cap(MAX_PORT_ROWS, full);
    for row in rows.into_iter().take(limit) {
        table.push(row);
    }
    if total > limit {
        overflow(&mut table, total, limit);
    } else if guessed {
        table.footer(messages::VIEW_UNCONFIRMED_SERVICE);
    }
    Some(table)
}

struct TechnologyGroup<'a> {
    sample: &'a Technology,
    hosts: BTreeSet<String>,
    cves: BTreeSet<&'a str>,
    kev: BTreeSet<&'a str>,
    checked: bool,
}

fn technologies(report: &ScanReport, full: bool) -> Option<Table> {
    let domain = target_domain(report);
    let mut groups: BTreeMap<(String, String), TechnologyGroup<'_>> = BTreeMap::new();
    for component in report.components() {
        for technology in component.technologies {
            let version = technology
                .version
                .as_ref()
                .map(|version| version.as_str().to_owned())
                .unwrap_or_default();
            let group = groups
                .entry((technology.name.clone(), version))
                .or_insert_with(|| TechnologyGroup {
                    sample: technology,
                    hosts: BTreeSet::new(),
                    cves: BTreeSet::new(),
                    kev: BTreeSet::new(),
                    checked: false,
                });
            group.checked |= technology.cves_checked;
            group.hosts.insert(component.host.to_string());
            for finding in &technology.findings {
                group.cves.insert(finding.cve.as_str());
                if finding.known_exploited.is_some() {
                    group.kev.insert(finding.cve.as_str());
                }
            }
        }
    }
    if groups.is_empty() {
        return None;
    }
    let mut ordered: Vec<(&(String, String), &TechnologyGroup<'_>)> = groups.iter().collect();
    ordered.sort_by(|(left_key, left), (right_key, right)| {
        right
            .kev
            .len()
            .cmp(&left.kev.len())
            .then_with(|| right.cves.len().cmp(&left.cves.len()))
            .then_with(|| left_key.1.is_empty().cmp(&right_key.1.is_empty()))
            .then_with(|| left_key.cmp(right_key))
    });
    let mut table = Table::new(
        messages::VIEW_TECHNOLOGIES,
        vec![
            Column::flexible(messages::VIEW_TECHNOLOGY, 20).keep(),
            Column::flexible(messages::VIEW_VERSION, 7).keep(),
            Column::flexible(messages::VIEW_CATEGORY, 8)
                .shrink_first()
                .optional(HIDE_FIRST),
            Column::fixed(messages::VIEW_CONFIDENCE).optional(HIDE_THIRD),
            hosts_column(report, 8),
            Column::fixed(messages::VIEW_CVES).right(),
            Column::fixed(messages::VIEW_STATUS),
        ],
    );
    for ((name, version), group) in ordered.iter().take(cap(MAX_TECHNOLOGY_ROWS, full)) {
        let version_cell = if version.is_empty() {
            Cell::dim(messages::VIEW_UNKNOWN)
        } else {
            Cell::new(version, Tone::Accent)
        };
        let cves = if !group.checked {
            Cell::dim(messages::VIEW_NOT_CHECKED)
        } else if group.kev.is_empty() {
            count_cell(group.cves.len(), Tone::Bad)
        } else {
            Cell::new(
                &messages::view_kev_count(group.cves.len(), group.kev.len()),
                Tone::Critical,
            )
            .signal()
        };
        let status = match &group.sample.lifecycle {
            Some(life) if life.end_of_life => {
                Cell::new(messages::VIEW_END_OF_LIFE, Tone::Bad).signal()
            }
            Some(life) if life.behind_latest => life.latest_in_cycle.as_ref().map_or_else(
                || Cell::dim(messages::VIEW_NONE),
                |latest| Cell::new(&messages::view_latest(latest.as_str()), Tone::Warn),
            ),
            Some(_) => Cell::new(messages::VIEW_CURRENT, Tone::Good),
            None => Cell::dim(messages::VIEW_NONE),
        };
        let hosts = if !full && group.hosts.len() > MAX_HOSTS_NAMED {
            messages::view_host_count(group.hosts.len())
        } else {
            hosts_text(&group.hosts, &domain, full)
        };
        table.push(vec![
            Cell::new(name, Tone::Bold),
            version_cell,
            Cell::dim(&group.sample.category.replace('_', " ")),
            confidence_cell(group.sample.confidence),
            Cell::plain(&hosts),
            cves,
            status,
        ]);
    }
    overflow(&mut table, ordered.len(), cap(MAX_TECHNOLOGY_ROWS, full));
    Some(table)
}

fn cvss_cell(finding: &CveFinding) -> Cell {
    let Some(cvss) = &finding.cvss else {
        return Cell::dim(messages::VIEW_NONE);
    };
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
}

fn distro_fix_cell(finding: &CveFinding) -> Cell {
    let Some(fix) = &finding.package_fix else {
        return Cell::dim(messages::VIEW_NONE);
    };
    match fix.status {
        PackageFixStatus::Unpatched
            if fix.releases.iter().all(|entry| entry.fixed_in.is_none()) =>
        {
            Cell::new(messages::VIEW_FIX_NONE_YET, Tone::Warn).signal()
        }
        PackageFixStatus::Unpatched => Cell::new(messages::VIEW_FIX_MISSING, Tone::Bad).signal(),
        PackageFixStatus::Undetermined => Cell::plain(messages::VIEW_FIX_POSSIBLE),
        PackageFixStatus::NotListed => Cell::dim(messages::VIEW_FIX_NOT_LISTED),
    }
}

fn vulnerabilities(report: &ScanReport, full: bool) -> Option<Table> {
    vulnerability_table(report, full, messages::VIEW_VULNERABILITIES, &|_, _, _| {
        true
    })
}

type FindingFilter<'a> = dyn Fn(&str, &Technology, &CveFinding) -> bool + 'a;

fn vulnerability_table(
    report: &ScanReport,
    full: bool,
    title: &str,
    keep: &FindingFilter<'_>,
) -> Option<Table> {
    let domain = target_domain(report);
    let mut rows: BTreeMap<(String, String), (&CveFinding, String, BTreeSet<String>)> =
        BTreeMap::new();
    for component in report.components() {
        for technology in component.technologies {
            let product = technology.release();
            for finding in technology
                .findings
                .iter()
                .filter(|finding| keep(component.location, technology, finding))
            {
                let entry = rows
                    .entry((finding.cve.as_str().to_owned(), product.clone()))
                    .or_insert_with(|| (finding, product.clone(), BTreeSet::new()));
                entry.2.insert(component.host.to_string());
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    let mut ordered: Vec<&(&CveFinding, String, BTreeSet<String>)> = rows.values().collect();
    ordered.sort_by(|(left, left_product, _), (right, right_product, _)| {
        finding_priority(left, right).then_with(|| left_product.cmp(right_product))
    });
    let mut columns = vec![
        Column::fixed(messages::VIEW_CVE),
        Column::flexible(messages::VIEW_PRODUCT, 12).keep(),
        Column::fixed(messages::VIEW_CVSS),
        Column::fixed(messages::VIEW_EPSS)
            .right()
            .optional(HIDE_LAST),
        Column::fixed(messages::VIEW_KEV),
        Column::fixed(messages::VIEW_EXPLOIT).optional(HIDE_THIRD),
    ];
    let packaged = ordered
        .iter()
        .any(|(finding, _, _)| finding.package_fix.is_some());
    if packaged {
        columns.push(Column::fixed(messages::VIEW_DISTRO_FIX));
    }
    columns.push(hosts_column(report, 8));
    let mut table = Table::new(title, columns);
    for (finding, product, hosts) in ordered.iter().take(cap(MAX_CVE_ROWS, full)) {
        let epss = finding.epss.as_ref().map_or_else(
            || Cell::dim(messages::VIEW_NONE),
            |epss| {
                let percent = (epss.score * 1000.0).floor() / 10.0;
                let tone = if epss.score >= 0.1 {
                    Tone::Bad
                } else {
                    Tone::Plain
                };
                Cell::new(&messages::view_percent(percent), tone)
            },
        );
        let kev = if finding.known_exploited.is_some() {
            Cell::new(messages::VIEW_YES, Tone::Critical).signal()
        } else {
            Cell::dim(messages::VIEW_NONE)
        };
        let exploit = if finding.exploit_references.is_empty() {
            Cell::dim(messages::VIEW_NONE)
        } else {
            Cell::new(&finding.exploit_references.len().to_string(), Tone::Bad)
        };
        let mut cells = vec![
            if is_valid_cve_id(finding.cve.as_str()) {
                Cell::new(finding.cve.as_str(), Tone::Bold).link(&format!(
                    "https://nvd.nist.gov/vuln/detail/{}",
                    finding.cve.as_str()
                ))
            } else {
                Cell::new(finding.cve.as_str(), Tone::Bold)
            },
            Cell::plain(product),
            cvss_cell(finding),
            epss,
            kev,
            exploit,
        ];
        if packaged {
            cells.push(distro_fix_cell(finding));
        }
        cells.push(Cell::plain(&hosts_text(hosts, &domain, full)));
        table.push(cells);
    }
    overflow(&mut table, ordered.len(), cap(MAX_CVE_ROWS, full));
    Some(table)
}

type ExposureKey = (u8, String, String);

fn exposures(report: &ScanReport, full: bool) -> Option<Table> {
    let domain = target_domain(report);
    let mut groups: BTreeMap<ExposureKey, (Severity, u16, BTreeSet<String>)> = BTreeMap::new();
    for host in &report.hosts {
        for exposure in &host.exposures {
            groups
                .entry((
                    severity_rank(exposure.severity),
                    exposure.title.clone(),
                    path_text(exposure.url.as_str()),
                ))
                .or_insert_with(|| (exposure.severity, exposure.status, BTreeSet::new()))
                .2
                .insert(host.label().into_owned());
        }
    }
    if groups.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::VIEW_EXPOSURES,
        vec![
            Column::fixed(messages::VIEW_SEVERITY),
            Column::flexible(messages::VIEW_FINDING, 20).keep(),
            Column::fixed(messages::VIEW_PATH),
            Column::fixed(messages::VIEW_HTTP).right(),
            hosts_column(report, 10),
        ],
    );
    for ((_, title, path), (severity, status, hosts)) in &groups {
        table.push(vec![
            severity_cell(*severity),
            Cell::new(title, Tone::Bold),
            Cell::plain(path),
            status_cell(*status),
            Cell::dim(&hosts_text(hosts, &domain, full)),
        ]);
    }
    Some(table)
}

fn takeovers(report: &ScanReport) -> Option<Table> {
    let mut table = Table::new(
        messages::VIEW_TAKEOVERS,
        vec![
            Column::fixed(messages::VIEW_STATUS),
            Column::flexible(messages::VIEW_SUBDOMAIN, 12),
            Column::flexible(messages::VIEW_CNAME, 12),
            Column::flexible(messages::VIEW_SERVICE, 8),
        ],
    );
    for takeover in &report.subdomains.takeovers {
        let status = match takeover.status {
            TakeoverStatus::Likely => Cell::new(messages::VIEW_LIKELY, Tone::Critical).signal(),
            TakeoverStatus::Possible => Cell::new(messages::VIEW_POSSIBLE, Tone::Warn).signal(),
        };
        table.push(vec![
            status,
            Cell::new(takeover.subdomain.as_str(), Tone::Bold),
            Cell::plain(takeover.cname.as_str()),
            Cell::plain(takeover.service.as_str()),
        ]);
    }
    (!table.is_empty()).then_some(table)
}

fn posture(report: &ScanReport, full: bool) -> Option<Table> {
    let domain = target_domain(report);
    let mut groups: BTreeMap<(u8, String), (Severity, BTreeSet<String>)> = BTreeMap::new();
    for component in report.components() {
        for finding in component.posture {
            groups
                .entry((severity_rank(finding.severity), finding.title.clone()))
                .or_insert_with(|| (finding.severity, BTreeSet::new()))
                .1
                .insert(component.host.to_string());
        }
    }
    if groups.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::VIEW_POSTURE,
        vec![
            Column::fixed(messages::VIEW_SEVERITY),
            Column::flexible(messages::VIEW_FINDING, 24).keep(),
            hosts_column(report, 16),
        ],
    );
    for ((_, title), (severity, hosts)) in groups.iter().take(cap(MAX_POSTURE_ROWS, full)) {
        table.push(vec![
            severity_cell(*severity),
            Cell::plain(title),
            Cell::dim(&hosts_text(hosts, &domain, full)),
        ]);
    }
    overflow(&mut table, groups.len(), cap(MAX_POSTURE_ROWS, full));
    Some(table)
}

fn ordered_hosts(report: &ScanReport) -> Vec<&HostReport> {
    let domain = target_domain(report);
    let mut hosts: Vec<&HostReport> = report.hosts.iter().collect();
    hosts.sort_by(|left, right| {
        host_rank(left.host.as_str(), &domain)
            .cmp(&host_rank(right.host.as_str(), &domain))
            .then_with(|| left.origin.as_str().cmp(right.origin.as_str()))
    });
    hosts
}

fn path_overview(report: &ScanReport, full: bool) -> Option<Table> {
    let hosts: Vec<&HostReport> = ordered_hosts(report)
        .into_iter()
        .filter(|host| !host.content.is_empty())
        .collect();
    if hosts.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::VIEW_PATHS,
        vec![
            Column::flexible(messages::VIEW_HOST, 14),
            Column::fixed(messages::VIEW_PATHS_COLUMN).right(),
            Column::fixed(messages::VIEW_PAGES)
                .right()
                .optional(HIDE_LAST),
            Column::fixed(messages::VIEW_DIRECTORIES)
                .right()
                .optional(HIDE_THIRD),
            Column::fixed(messages::VIEW_FILES)
                .right()
                .optional(HIDE_SECOND),
            Column::fixed(messages::VIEW_ASSETS)
                .right()
                .optional(HIDE_FIRST),
            Column::fixed(messages::VIEW_BLOCKED)
                .right()
                .optional(HIDE_LAST),
        ],
    );
    table.caption(&messages::view_records_caption(
        report.summary.content_records,
    ));
    for host in hosts.iter().take(cap(MAX_PATH_HOST_ROWS, full)) {
        let count = |kind: ContentKind| {
            host.content
                .iter()
                .filter(|record| record.kind == kind)
                .count()
        };
        let blocked = host
            .content
            .iter()
            .filter(|record| matches!(record.status, 401 | 403))
            .count();
        table.push(vec![
            Cell::new(host.origin.as_str().trim_end_matches('/'), Tone::Bold),
            Cell::plain(&host.content.len().to_string()),
            count_cell(count(ContentKind::Page), Tone::Plain),
            count_cell(count(ContentKind::Directory), Tone::Plain),
            count_cell(count(ContentKind::File), Tone::Plain),
            count_cell(count(ContentKind::Asset), Tone::Plain),
            count_cell(blocked, Tone::Warn),
        ]);
    }
    overflow(&mut table, hosts.len(), cap(MAX_PATH_HOST_ROWS, full));
    Some(table)
}

fn is_notable(record: &ContentRecord) -> bool {
    if record.kind == ContentKind::Asset {
        return false;
    }
    if !matches!(record.status, 200..=299 | 401 | 403) {
        return false;
    }
    Url::parse(record.url.as_str()).is_ok_and(|url| url.path() != "/" || url.query().is_some())
}

fn path_text(url: &str) -> String {
    Url::parse(url).map_or_else(
        |_| url.to_owned(),
        |parsed| match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        },
    )
}

struct PathGroup {
    first_host: usize,
    status: u16,
    kind: ContentKind,
    hosts: BTreeSet<String>,
    via: BTreeSet<&'static str>,
}

fn notable_paths(report: &ScanReport, full: bool) -> Option<Table> {
    let domain = target_domain(report);
    let mut groups: BTreeMap<(String, u16), PathGroup> = BTreeMap::new();
    for (position, host) in ordered_hosts(report).into_iter().enumerate() {
        let public = host.content.iter().filter(|record| record.access.is_none());
        for record in public.filter(|record| is_notable(record)) {
            let group = groups
                .entry((path_text(record.url.as_str()), record.status))
                .or_insert_with(|| PathGroup {
                    first_host: position,
                    status: record.status,
                    kind: record.kind,
                    hosts: BTreeSet::new(),
                    via: BTreeSet::new(),
                });
            group.hosts.insert(host.label().into_owned());
            group
                .via
                .extend(record.sources.iter().map(|source| content_source(*source)));
        }
    }
    if groups.is_empty() {
        return None;
    }
    let mut ordered: Vec<(&(String, u16), &PathGroup)> = groups.iter().collect();
    ordered.sort_by(|(left_key, left), (right_key, right)| {
        left.first_host
            .cmp(&right.first_host)
            .then_with(|| (left.status / 100).cmp(&(right.status / 100)))
            .then_with(|| left_key.cmp(right_key))
    });
    let mut table = Table::new(
        messages::VIEW_NOTABLE_PATHS,
        vec![
            Column::flexible(messages::VIEW_PATH, 24).keep(),
            Column::fixed(messages::VIEW_HTTP).right(),
            Column::fixed(messages::VIEW_KIND),
            Column::flexible(messages::VIEW_FOUND_VIA, 10),
            hosts_column(report, 16),
        ],
    );
    for ((path, _), group) in ordered.iter().take(cap(MAX_NOTABLE_PATHS, full)) {
        let via: Vec<&str> = group.via.iter().copied().collect();
        table.push(vec![
            Cell::new(path, Tone::Bold),
            status_cell(group.status),
            Cell::dim(kind_label(group.kind)),
            Cell::dim(&via.join(", ")),
            Cell::dim(&hosts_text(&group.hosts, &domain, full)),
        ]);
    }
    overflow(&mut table, ordered.len(), cap(MAX_NOTABLE_PATHS, full));
    Some(table)
}

fn access_tone(access: PageAccess) -> Tone {
    match access {
        PageAccess::Open => Tone::Warn,
        PageAccess::LoginOnly | PageAccess::Differs => Tone::Plain,
        PageAccess::Unchecked => Tone::Dim,
    }
}

fn behind_login(report: &ScanReport, full: bool) -> Option<Table> {
    let domain = target_domain(report);
    let mut rows: Vec<(PageAccess, String, &HostReport, &ContentRecord)> = Vec::new();
    for host in ordered_hosts(report) {
        for record in &host.content {
            if let Some(access) = record.access
                && record.kind != ContentKind::Asset
                && (200..300).contains(&record.status)
            {
                rows.push((access, path_text(record.url.as_str()), host, record));
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    let rank = |access: PageAccess| match access {
        PageAccess::Open => 0_u8,
        PageAccess::LoginOnly => 1,
        PageAccess::Differs => 2,
        PageAccess::Unchecked => 3,
    };
    rows.sort_by(|left, right| {
        rank(left.0)
            .cmp(&rank(right.0))
            .then_with(|| left.1.cmp(&right.1))
    });
    let mut table = Table::new(
        messages::VIEW_BEHIND_LOGIN,
        vec![
            Column::flexible(messages::VIEW_PATH, 24).keep(),
            Column::fixed(messages::VIEW_HTTP).right(),
            Column::fixed(messages::VIEW_ACCESS),
            Column::flexible(messages::VIEW_TITLE, 12),
            hosts_column(report, 16),
        ],
    );
    table.caption(&messages::view_records_caption(rows.len()));
    for (access, path, host, record) in rows.iter().take(cap(MAX_NOTABLE_PATHS, full)) {
        let label = BTreeSet::from([host.label().into_owned()]);
        table.push(vec![
            Cell::new(path, Tone::Bold),
            status_cell(record.status),
            Cell::new(messages::access_label(*access), access_tone(*access)),
            Cell::dim(record.title.as_ref().map_or("—", SafeText::as_str)),
            Cell::dim(&hosts_text(&label, &domain, full)),
        ]);
    }
    overflow(&mut table, rows.len(), cap(MAX_NOTABLE_PATHS, full));
    Some(table)
}

fn secrets(report: &ScanReport, full: bool) -> Option<Table> {
    let domain = target_domain(report);
    let mut groups: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    for host in &report.hosts {
        for secret in &host.javascript.secrets {
            groups
                .entry((
                    secret.kind.clone(),
                    path_text(secret.url.as_str()),
                    secret.masked.as_str().to_owned(),
                ))
                .or_default()
                .insert(host.label().into_owned());
        }
    }
    if groups.is_empty() {
        return None;
    }
    let mut table = Table::new(
        messages::VIEW_SECRETS,
        vec![
            Column::fixed(messages::VIEW_TYPE),
            Column::fixed(messages::VIEW_LOCATION),
            Column::flexible(messages::VIEW_VALUE, 8),
            hosts_column(report, 10),
        ],
    );
    for ((kind, path, masked), hosts) in &groups {
        table.push(vec![
            Cell::new(kind, Tone::Bad),
            Cell::plain(path),
            Cell::dim(masked),
            Cell::dim(&hosts_text(hosts, &domain, full)),
        ]);
    }
    Some(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixtures;
    use crate::report::model::PackageFix;
    use crate::sanitize::SafeText;
    use crate::terminal::display_width;

    fn text(report: &ScanReport) -> String {
        render(report, 200, false).join("\n")
    }

    #[test]
    fn the_distribution_fix_column_appears_only_with_package_data() {
        let mut report = fixtures::report();
        let label = messages::VIEW_DISTRO_FIX.to_uppercase();
        for (status, fixed_in, expected) in [
            (
                PackageFixStatus::Undetermined,
                Some("1-2"),
                messages::VIEW_FIX_POSSIBLE,
            ),
            (
                PackageFixStatus::Unpatched,
                Some("1-2"),
                messages::VIEW_FIX_MISSING,
            ),
            (
                PackageFixStatus::Unpatched,
                None,
                messages::VIEW_FIX_NONE_YET,
            ),
            (
                PackageFixStatus::NotListed,
                None,
                messages::VIEW_FIX_NOT_LISTED,
            ),
        ] {
            let finding = &mut report.hosts[0].technologies[0].findings[0];
            let mut releases = finding.package_fix.take().unwrap().releases;
            releases[0].fixed_in = fixed_in.map(SafeText::from_trusted);
            finding.package_fix = Some(PackageFix { status, releases });
            let shown = text(&report);
            assert!(shown.to_uppercase().contains(&label), "{shown}");
            assert!(shown.contains(expected), "{shown}");
            assert!(shown.contains(messages::VIEW_METRIC_RULED_OUT));
        }
        for width in 40..=220 {
            for line in render(&report, width, false) {
                assert!(display_width(&line) <= width, "{width}: {line}");
            }
            assert!(
                width < 70
                    || render(&report, width, false)
                        .join("\n")
                        .contains("CVE-2024-4577")
            );
        }
        let technology = &mut report.hosts[0].technologies[0];
        technology.findings[0].package_fix = None;
        technology.package = None;
        let shown = text(&report);
        assert!(!shown.to_uppercase().contains(&label));
    }

    #[test]
    fn labels_on_the_target_itself_keep_only_the_port() {
        for (name, expected) in [
            ("example.com:22", ":22"),
            ("example.com", "example.com"),
            ("example.com.evil.test:22", "example.com.evil.test:22"),
            ("api.example.com:22", "api.example.com:22"),
        ] {
            assert_eq!(super::short_label(name, "example.com"), expected);
        }
        let names = BTreeSet::from(["example.com:22".to_owned(), "example.com".to_owned()]);
        assert_eq!(
            super::hosts_text(&names, "example.com", true),
            "2 hosts: example.com, example.com:22"
        );
    }
}
