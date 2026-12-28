use std::fmt::Write;

use crate::intel::nvd::is_valid_cve_id;
use crate::messages;
use crate::sanitize::{SafeText, escape_markdown as md};

use super::detail::ruled_out_lines;
use super::model::{
    AddressReport, ContentSource, CveFinding, HostReport, PostureFinding, ScanReport, Summary,
    Technology, TlsSummary,
};

const MAX_CONTENT_ROWS: usize = 500;
const MAX_ENDPOINT_ROWS: usize = 100;

fn line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

fn source_label(source: ContentSource) -> &'static str {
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

fn code(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|ch| match ch {
            '`' => '\'',
            '|' => '¦',
            other => other,
        })
        .collect();
    format!("`{cleaned}`")
}

fn cve_link(id: &str) -> String {
    if is_valid_cve_id(id) {
        format!("[{id}](https://nvd.nist.gov/vuln/detail/{id})")
    } else {
        md(id)
    }
}

fn summary(out: &mut String, summary: &Summary) {
    line(out, &format!("## {}\n", messages::REPORT_SUMMARY));
    line(
        out,
        &format!(
            "| {} | {} |",
            messages::REPORT_METRIC,
            messages::REPORT_VALUE
        ),
    );
    line(out, "| --- | --- |");
    let rows: [(&str, usize); 16] = [
        (messages::REPORT_SUBDOMAINS, summary.subdomains_found),
        (
            messages::REPORT_RESOLVED_SUBDOMAINS,
            summary.subdomains_resolved,
        ),
        (
            messages::REPORT_TAKEOVER_CANDIDATES,
            summary.takeover_candidates,
        ),
        (messages::REPORT_LIVE_HOSTS, summary.live_hosts),
        (messages::REPORT_OPEN_PORTS, summary.open_ports),
        (messages::REPORT_CONTENT_RECORDS, summary.content_records),
        (messages::REPORT_TECHNOLOGIES, summary.technologies),
        (
            messages::REPORT_VERSIONS_IDENTIFIED,
            summary.versions_identified,
        ),
        (messages::REPORT_POTENTIAL_CVES, summary.potential_cves),
        (messages::REPORT_CISA_KEV, summary.known_exploited_cves),
        (
            messages::REPORT_PUBLIC_EXPLOITS,
            summary.cves_with_public_exploit,
        ),
        (
            messages::REPORT_END_OF_LIFE_PRODUCTS,
            summary.end_of_life_products,
        ),
        (messages::REPORT_EXPOSURES, summary.exposures),
        (messages::REPORT_POSTURE, summary.posture_findings),
        (
            messages::REPORT_JAVASCRIPT_ENDPOINTS,
            summary.javascript_endpoints,
        ),
        (
            messages::REPORT_JAVASCRIPT_SECRETS,
            summary.javascript_secrets,
        ),
    ];
    for (label, value) in rows {
        line(out, &format!("| {label} | {value} |"));
    }
    if !summary.edge_services.is_empty() {
        line(
            out,
            &format!(
                "\n{}: {}",
                messages::REPORT_EDGE_SERVICES,
                md(&summary.edge_services.join(", "))
            ),
        );
    }
    out.push('\n');
}

fn finding(out: &mut String, finding: &CveFinding) {
    let mut head = format!(
        "- {} — {}",
        cve_link(finding.cve.as_str()),
        md(&finding.statement)
    );
    if let Some(cvss) = &finding.cvss {
        let _ = write!(
            head,
            " — {} {} {} ({})",
            messages::REPORT_CVSS,
            md(cvss.version.as_str()),
            cvss.score,
            md(cvss.severity.as_str())
        );
    }
    if let Some(kev) = &finding.known_exploited {
        let _ = write!(
            head,
            " — **{}** {} {}",
            messages::REPORT_CISA_KEV,
            messages::REPORT_SINCE,
            md(kev.date_added.as_str())
        );
        if kev.ransomware_use {
            let _ = write!(head, " ({})", messages::REPORT_RANSOMWARE_KNOWN);
        }
    }
    if let Some(epss) = &finding.epss {
        let _ = write!(
            head,
            " — {} {:.3} (p{:.0})",
            messages::REPORT_EPSS,
            epss.score,
            epss.percentile * 100.0
        );
    }
    line(out, &head);
    if !finding.summary.is_empty() {
        line(out, &format!("  - {}", md(finding.summary.as_str())));
    }
    line(
        out,
        &format!(
            "  - {}: {}",
            messages::REPORT_EVIDENCE,
            md(finding.match_evidence.as_str())
        ),
    );
    for reference in &finding.exploit_references {
        let verified = if reference.verified {
            messages::REPORT_VERIFIED
        } else {
            messages::REPORT_UNVERIFIED
        };
        line(
            out,
            &format!(
                "  - {} [{}]({}) ({verified}, {}): {}",
                messages::REPORT_EXPLOIT_DB,
                reference.edb_id,
                messages::exploit_db_url(reference.edb_id),
                messages::REPORT_REFERENCE_ONLY,
                md(reference.title.as_str())
            ),
        );
    }
    for caveat in &finding.caveats {
        line(
            out,
            &format!("  - {}: {}", messages::REPORT_CAVEAT, md(caveat.as_str())),
        );
    }
}

fn technology(out: &mut String, tech: &Technology) {
    let version = tech
        .version
        .as_ref()
        .map_or(messages::REPORT_UNKNOWN_VERSION, |version| version.as_str());
    line(out, &format!("#### {} {}\n", md(&tech.name), md(version)));
    line(
        out,
        &format!("- {}: {}", messages::REPORT_CATEGORY, md(&tech.category)),
    );
    line(
        out,
        &format!(
            "- {}: {:?} — {}",
            messages::REPORT_CONFIDENCE,
            tech.confidence,
            md(tech.confidence_reason.as_str())
        ),
    );
    if let Some(hint) = &tech.distribution_hint {
        line(
            out,
            &format!("- {}: {}", messages::REPORT_NOTE, md(hint.as_str())),
        );
    }
    if let Some(cpe) = &tech.cpe {
        line(out, &format!("- {}: {}", messages::REPORT_CPE, code(cpe)));
    }
    if let Some(life) = &tech.lifecycle {
        let mut text = format!(
            "- {} {}",
            messages::REPORT_RELEASE_CYCLE,
            md(life.cycle.as_str())
        );
        if life.end_of_life {
            let _ = write!(text, " — **{}**", messages::REPORT_END_OF_LIFE);
            if let Some(date) = &life.end_of_life_date {
                let _ = write!(text, " {} {}", messages::REPORT_SINCE, md(date.as_str()));
            }
        }
        if let Some(latest) = &life.latest_in_cycle {
            let _ = write!(
                text,
                " — {} {}",
                messages::REPORT_LATEST,
                md(latest.as_str())
            );
            if life.behind_latest {
                let _ = write!(text, " ({})", messages::REPORT_BEHIND);
            }
        }
        line(out, &text);
    }
    line(
        out,
        &format!(
            "- {}: {}",
            messages::REPORT_ASSESSMENT,
            md(tech.vulnerability_note.as_str())
        ),
    );
    for text in tech.package.iter().flat_map(ruled_out_lines) {
        line(out, &format!("- {}", md(&text)));
    }
    for signal in &tech.signals {
        line(
            out,
            &format!(
                "- {} ({}): {} {} {}",
                messages::REPORT_SIGNAL,
                md(&signal.kind),
                md(signal.evidence.as_str()),
                messages::REPORT_AT,
                code(signal.url.as_str())
            ),
        );
    }
    if !tech.findings.is_empty() {
        line(out, &format!("\n**{}**\n", messages::REPORT_CVE_FINDINGS));
        for item in &tech.findings {
            finding(out, item);
        }
    }
    out.push('\n');
}

fn tls(out: &mut String, tls: &TlsSummary) {
    line(out, &format!("### {}\n", messages::REPORT_TLS));
    let show =
        |value: Option<&SafeText>| value.map_or_else(|| "-".to_owned(), |text| md(text.as_str()));
    line(
        out,
        &format!(
            "- {}: {}",
            messages::REPORT_TLS_SUBJECT,
            show(tls.subject.as_ref())
        ),
    );
    line(
        out,
        &format!(
            "- {}: {}",
            messages::REPORT_TLS_ISSUER,
            show(tls.issuer.as_ref())
        ),
    );
    line(
        out,
        &format!(
            "- {}: {}",
            messages::REPORT_TLS_EXPIRES,
            messages::report_tls_expiry(tls.not_after.as_deref(), tls.days_remaining)
        ),
    );
    if !tls.names.is_empty() {
        let names: Vec<String> = tls.names.iter().map(|name| code(name.as_str())).collect();
        line(
            out,
            &format!("- {}: {}", messages::REPORT_TLS_NAMES, names.join(", ")),
        );
    }
    out.push('\n');
}

fn posture(out: &mut String, findings: &[PostureFinding]) {
    if findings.is_empty() {
        return;
    }
    line(out, &format!("### {}\n", messages::REPORT_POSTURE));
    line(
        out,
        &format!(
            "| {} | {} | {} | {} |",
            messages::REPORT_SEVERITY,
            messages::REPORT_CHECK,
            messages::REPORT_URL,
            messages::REPORT_EVIDENCE
        ),
    );
    line(out, "| --- | --- | --- | --- |");
    for finding in findings {
        line(
            out,
            &format!(
                "| {:?} | {} | {} | {} |",
                finding.severity,
                md(&finding.title),
                code(finding.url.as_str()),
                md(finding.evidence.as_str())
            ),
        );
    }
    out.push('\n');
}

fn address(out: &mut String, address: &AddressReport) {
    line(
        out,
        &format!(
            "## {} {}\n",
            messages::REPORT_ADDRESS,
            code(&address.address)
        ),
    );
    if !address.names.is_empty() {
        let names: Vec<String> = address.names.iter().map(|name| md(name.as_str())).collect();
        line(
            out,
            &format!("- {}: {}", messages::REPORT_NAMES, names.join(", ")),
        );
    }
    line(
        out,
        &format!("- {}\n", md(&messages::report_address(address))),
    );
    if !address.services.is_empty() {
        line(
            out,
            &format!(
                "| {} | {} | {} |",
                messages::REPORT_PORT,
                messages::REPORT_SERVICE,
                messages::REPORT_ANSWER
            ),
        );
        line(out, "| --- | --- | --- |");
        for service in &address.services {
            line(
                out,
                &format!(
                    "| {} | {} | {} |",
                    service.port,
                    md(&messages::view_service(service)),
                    md(&messages::view_answer(service))
                ),
            );
        }
        out.push('\n');
    }
    for service in &address.services {
        if service.technologies.is_empty() && service.posture.is_empty() && service.tls.is_none() {
            continue;
        }
        line(
            out,
            &format!(
                "### {} {}\n",
                messages::REPORT_SERVICE,
                code(service.endpoint.as_str())
            ),
        );
        posture(out, &service.posture);
        if let Some(summary) = &service.tls {
            tls(out, summary);
        }
        for tech in &service.technologies {
            technology(out, tech);
        }
    }
}

fn host(out: &mut String, host: &HostReport) {
    line(
        out,
        &format!(
            "## {} {}\n",
            messages::REPORT_HOST,
            code(host.origin.as_str())
        ),
    );
    line(
        out,
        &format!("- {}: {}", messages::REPORT_HTTP_STATUS, host.status),
    );
    line(
        out,
        &format!(
            "- {}: {}",
            messages::REPORT_FINAL_URL,
            code(host.final_url.as_str())
        ),
    );
    if let Some(title) = &host.title {
        line(
            out,
            &format!("- {}: {}", messages::REPORT_TITLE, md(title.as_str())),
        );
    }
    if let Some(banner) = &host.server_banner {
        line(
            out,
            &format!(
                "- {}: {}",
                messages::REPORT_SERVER_BANNER,
                md(banner.as_str())
            ),
        );
    }
    if !host.addresses.is_empty() {
        line(
            out,
            &format!(
                "- {}: {}",
                messages::REPORT_ADDRESSES,
                md(&host.addresses.join(", "))
            ),
        );
    }
    if let Some(note) = &host.redirect_note {
        line(
            out,
            &format!("- {}: {}", messages::REPORT_REDIRECTS, md(note.as_str())),
        );
    }
    line(
        out,
        &format!(
            "- {}",
            messages::report_request_stats(
                host.stats.requests,
                host.stats.failed_requests,
                host.stats.soft404_suppressed,
                host.stats.directories_calibrated
            )
        ),
    );
    out.push('\n');
    if !host.exposures.is_empty() {
        line(out, &format!("### {}\n", messages::REPORT_EXPOSURES));
        line(
            out,
            &format!(
                "| {} | {} | {} | {} |",
                messages::REPORT_SEVERITY,
                messages::REPORT_CHECK,
                messages::REPORT_URL,
                messages::REPORT_EVIDENCE
            ),
        );
        line(out, "| --- | --- | --- | --- |");
        for exposure in &host.exposures {
            line(
                out,
                &format!(
                    "| {:?} | {} | {} | {} |",
                    exposure.severity,
                    md(&exposure.title),
                    code(exposure.url.as_str()),
                    md(exposure.evidence.as_str())
                ),
            );
        }
        out.push('\n');
    }
    posture(out, &host.posture);
    if let Some(summary) = &host.tls {
        tls(out, summary);
    }
    if let Some(hash) = host.favicon_hash {
        line(
            out,
            &format!("{}: `{hash}`\n", messages::REPORT_FAVICON_HASH),
        );
    }
    if !host.technologies.is_empty() {
        line(out, &format!("### {}\n", messages::REPORT_TECHNOLOGIES));
        for tech in &host.technologies {
            technology(out, tech);
        }
    }
    let javascript = &host.javascript;
    if javascript.files_analyzed > 0 {
        line(out, &format!("### {}\n", messages::REPORT_JAVASCRIPT));
        line(
            out,
            &format!(
                "- {}",
                messages::report_files_analysed(javascript.files_analyzed)
            ),
        );
        for map in &javascript.source_maps {
            line(
                out,
                &format!(
                    "- {}: {}",
                    messages::REPORT_SOURCE_MAP_PUBLISHED,
                    code(map.as_str())
                ),
            );
        }
        for secret in &javascript.secrets {
            line(
                out,
                &format!(
                    "- {}",
                    messages::report_possible_secret(
                        &md(&secret.kind),
                        &code(secret.url.as_str()),
                        &md(secret.masked.as_str())
                    )
                ),
            );
        }
        if !javascript.endpoints.is_empty() {
            line(
                out,
                &format!(
                    "- {}:",
                    messages::report_referenced_endpoints(javascript.endpoints.len())
                ),
            );
            for endpoint in javascript.endpoints.iter().take(MAX_ENDPOINT_ROWS) {
                line(out, &format!("  - {}", code(endpoint.as_str())));
            }
        }
        out.push('\n');
    }
    if !host.content.is_empty() {
        line(out, &format!("### {}\n", messages::REPORT_CONTENT));
        line(
            out,
            &format!(
                "| {} | {} | {} | {} | {} |",
                messages::REPORT_STATUS,
                messages::REPORT_KIND,
                messages::REPORT_URL,
                messages::REPORT_SOURCES,
                messages::REPORT_REASON
            ),
        );
        line(out, "| --- | --- | --- | --- | --- |");
        for record in host.content.iter().take(MAX_CONTENT_ROWS) {
            let sources: Vec<&str> = record
                .sources
                .iter()
                .map(|source| source_label(*source))
                .collect();
            line(
                out,
                &format!(
                    "| {} | {:?} | {} | {} | {} |",
                    record.status,
                    record.kind,
                    code(record.url.as_str()),
                    sources.join(", "),
                    md(record.reason.as_str())
                ),
            );
        }
        if host.content.len() > MAX_CONTENT_ROWS {
            line(
                out,
                &format!("\n{}", messages::report_rows_truncated(MAX_CONTENT_ROWS)),
            );
        }
        out.push('\n');
    }
    for note in &host.notes {
        line(
            out,
            &format!(
                "- {:?} ({}): {}",
                note.level,
                md(&note.stage),
                md(note.message.as_str())
            ),
        );
    }
}

pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    line(
        &mut out,
        &format!(
            "# {}\n",
            messages::report_title(messages::PRODUCT_NAME, &md(report.target.as_str()))
        ),
    );
    line(&mut out, &format!("> {}\n", messages::REPORT_DISCLAIMER));
    line(
        &mut out,
        &format!("- {}: {}", messages::REPORT_STARTED, md(&report.started_at)),
    );
    line(
        &mut out,
        &format!(
            "- {}: {}",
            messages::REPORT_FINISHED,
            md(&report.finished_at)
        ),
    );
    if let Some(rechecked) = &report.rechecked_at {
        line(
            &mut out,
            &format!("- {}: {}", messages::REPORT_RECHECKED, md(rechecked)),
        );
    }
    line(
        &mut out,
        &format!(
            "- {}: {}",
            messages::REPORT_DURATION,
            messages::report_duration_seconds(report.duration_seconds)
        ),
    );
    line(
        &mut out,
        &format!(
            "- {}: {} {}",
            messages::REPORT_TOOL,
            md(&report.tool.name),
            md(&report.tool.version)
        ),
    );
    if report.interrupted {
        line(&mut out, &format!("- **{}**", messages::SCAN_INTERRUPTED));
    }
    out.push('\n');
    summary(&mut out, &report.summary);
    if !report.intel_sources.is_empty() {
        line(
            &mut out,
            &format!("## {}\n", messages::REPORT_INTEL_SOURCES),
        );
        line(
            &mut out,
            &format!(
                "| {} | {} | {} | {} | {} |",
                messages::REPORT_SOURCE,
                messages::REPORT_AVAILABLE,
                messages::REPORT_AGE_DAYS,
                messages::REPORT_STALE,
                messages::REPORT_ENTRIES
            ),
        );
        line(&mut out, "| --- | --- | --- | --- | --- |");
        for source in &report.intel_sources {
            line(
                &mut out,
                &format!(
                    "| {} | {} | {} | {} | {} |",
                    md(source.source.as_str()),
                    source.available,
                    source.age_days.map_or_else(
                        || messages::REPORT_NOT_AVAILABLE.to_owned(),
                        |days| days.to_string()
                    ),
                    source.stale,
                    source.entries
                ),
            );
        }
        out.push('\n');
    }
    if !report.subdomains.takeovers.is_empty() {
        line(
            &mut out,
            &format!("## {}\n", messages::REPORT_SUBDOMAIN_TAKEOVER_CANDIDATES),
        );
        for takeover in &report.subdomains.takeovers {
            line(
                &mut out,
                &format!(
                    "- {} → {} ({}, {:?}): {}",
                    md(takeover.subdomain.as_str()),
                    md(takeover.cname.as_str()),
                    md(takeover.service.as_str()),
                    takeover.status,
                    md(&takeover.statement)
                ),
            );
            for evidence in &takeover.evidence {
                line(&mut out, &format!("  - {}", md(evidence.as_str())));
            }
        }
        out.push('\n');
    }
    if !report.subdomains.records.is_empty() {
        line(&mut out, &format!("## {}\n", messages::REPORT_SUBDOMAINS));
        line(
            &mut out,
            &format!(
                "| {} | {} | {} | {} | {} |",
                messages::REPORT_NAME,
                messages::REPORT_RESOLVED,
                messages::REPORT_LIVE,
                messages::REPORT_CNAME,
                messages::REPORT_ADDRESSES
            ),
        );
        line(&mut out, "| --- | --- | --- | --- | --- |");
        for record in &report.subdomains.records {
            let chain: Vec<&str> = record.cname_chain.iter().map(SafeText::as_str).collect();
            line(
                &mut out,
                &format!(
                    "| {} | {} | {} | {} | {} |",
                    md(record.name.as_str()),
                    record.resolved,
                    record.live,
                    md(&chain.join(" → ")),
                    md(&record.addresses.join(", "))
                ),
            );
        }
        out.push('\n');
    }
    for item in &report.ports {
        address(&mut out, item);
    }
    for item in &report.hosts {
        host(&mut out, item);
    }
    if !report.notes.is_empty() {
        line(&mut out, &format!("## {}\n", messages::REPORT_NOTES));
        for note in &report.notes {
            line(
                &mut out,
                &format!(
                    "- {:?} ({}): {}",
                    note.level,
                    md(&note.stage),
                    md(note.message.as_str())
                ),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixtures;

    #[test]
    fn hostile_strings_cannot_inject_markdown_or_html() {
        let text = render(&fixtures::report_with_services());
        assert!(!text.contains("<script>"));
        assert!(!text.contains("](javascript:"));
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("[CVE-2024-4577](https://nvd.nist.gov/vuln/detail/CVE-2024-4577)"));
        assert!(text.contains("potentially affected"));
        assert!(text.contains("reference only"));
    }

    #[test]
    fn target_urls_are_code_spans_that_cannot_break_out() {
        assert_eq!(code("http://evil.test/a`b|c"), "`http://evil.test/a'b¦c`");
        let text = render(&fixtures::report_with_services());
        assert!(text.contains("`http://target.test/admin/`"));
        assert!(text.contains("`cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*`"));
    }

    #[test]
    fn malformed_cve_identifiers_are_not_linked() {
        assert_eq!(
            cve_link("CVE-2024-4577"),
            "[CVE-2024-4577](https://nvd.nist.gov/vuln/detail/CVE-2024-4577)"
        );
        assert!(!cve_link("CVE-1](javascript:x)").contains("](javascript"));
    }
}
