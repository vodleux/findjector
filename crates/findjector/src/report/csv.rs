use std::io;

use crate::messages;
use crate::sanitize::SafeText;

use super::model::{AddressReport, ScanReport};

const HEADER: [&str; 10] = [
    "type",
    "host",
    "item",
    "version",
    "identifier",
    "severity",
    "cvss",
    "kev",
    "epss",
    "detail",
];

fn is_formula_start(ch: char) -> bool {
    matches!(
        ch,
        '=' | '+'
            | '-'
            | '@'
            | '\t'
            | '\r'
            | '\n'
            | '|'
            | '%'
            | '\u{ff1d}'
            | '\u{ff0b}'
            | '\u{ff0d}'
            | '\u{ff20}'
            | '\u{fe62}'
            | '\u{fe63}'
            | '\u{fe66}'
            | '\u{2212}'
    )
}

pub fn neutralise(cell: &str) -> String {
    let first = cell
        .trim_start_matches(|ch: char| ch.is_whitespace() && !matches!(ch, '\t' | '\r' | '\n'))
        .chars()
        .next();
    match first {
        Some(ch) if is_formula_start(ch) => format!("'{cell}"),
        _ => cell.to_owned(),
    }
}

fn row(writer: &mut csv::Writer<Vec<u8>>, cells: [&str; 10]) -> io::Result<()> {
    let safe: Vec<String> = cells.iter().map(|cell| neutralise(cell)).collect();
    writer.write_record(&safe).map_err(io::Error::other)
}

fn address_rows(writer: &mut csv::Writer<Vec<u8>>, address: &AddressReport) -> io::Result<()> {
    let names: Vec<&str> = address.names.iter().map(SafeText::as_str).collect();
    row(
        writer,
        [
            "address",
            &address.address,
            &names.join(" "),
            "",
            "",
            "",
            "",
            "",
            "",
            &messages::report_address(address),
        ],
    )?;
    for service in &address.services {
        row(
            writer,
            [
                "port",
                &address.address,
                &messages::view_service(service),
                "",
                service.endpoint.as_str(),
                "",
                "",
                "",
                "",
                &messages::view_answer(service),
            ],
        )?;
    }
    Ok(())
}

pub fn render(report: &ScanReport) -> io::Result<Vec<u8>> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(HEADER).map_err(io::Error::other)?;
    for address in &report.ports {
        address_rows(&mut writer, address)?;
    }
    for component in report.components() {
        let origin = component.location;
        for technology in component.technologies {
            let version = technology
                .version
                .as_ref()
                .map_or("", |version| version.as_str());
            let confidence = format!("{:?}", technology.confidence);
            row(
                &mut writer,
                [
                    "technology",
                    origin,
                    &technology.name,
                    version,
                    &technology.product,
                    &confidence,
                    "",
                    "",
                    "",
                    technology.vulnerability_note.as_str(),
                ],
            )?;
            for finding in &technology.findings {
                let cvss = finding
                    .cvss
                    .as_ref()
                    .map(|cvss| cvss.score.to_string())
                    .unwrap_or_default();
                let severity = finding
                    .cvss
                    .as_ref()
                    .map(|cvss| cvss.severity.as_str().to_owned())
                    .unwrap_or_default();
                let kev = if finding.known_exploited.is_some() {
                    "yes"
                } else {
                    "no"
                };
                let epss = finding
                    .epss
                    .as_ref()
                    .map(|epss| format!("{:.4}", epss.score))
                    .unwrap_or_default();
                let detail = finding
                    .caveats
                    .first()
                    .filter(|_| finding.package_fix.is_some())
                    .map_or_else(
                        || finding.statement.clone(),
                        |caveat| format!("{}; {}", finding.statement, caveat.as_str()),
                    );
                row(
                    &mut writer,
                    [
                        "cve",
                        origin,
                        &technology.name,
                        version,
                        finding.cve.as_str(),
                        &severity,
                        &cvss,
                        kev,
                        &epss,
                        &detail,
                    ],
                )?;
            }
        }
        for finding in component.posture {
            let severity = format!("{:?}", finding.severity);
            row(
                &mut writer,
                [
                    "posture",
                    origin,
                    &finding.title,
                    "",
                    finding.url.as_str(),
                    &severity,
                    "",
                    "",
                    "",
                    finding.evidence.as_str(),
                ],
            )?;
        }
    }
    for host in &report.hosts {
        let origin = host.origin.as_str();
        for exposure in &host.exposures {
            let severity = format!("{:?}", exposure.severity);
            row(
                &mut writer,
                [
                    "exposure",
                    origin,
                    &exposure.title,
                    "",
                    exposure.url.as_str(),
                    &severity,
                    "",
                    "",
                    "",
                    exposure.evidence.as_str(),
                ],
            )?;
        }
        for record in &host.content {
            let status = record.status.to_string();
            row(
                &mut writer,
                [
                    "content",
                    origin,
                    record.url.as_str(),
                    "",
                    &status,
                    "",
                    "",
                    "",
                    "",
                    record.reason.as_str(),
                ],
            )?;
        }
    }
    for takeover in &report.subdomains.takeovers {
        let status = format!("{:?}", takeover.status);
        row(
            &mut writer,
            [
                "takeover",
                takeover.subdomain.as_str(),
                takeover.service.as_str(),
                "",
                takeover.cname.as_str(),
                &status,
                "",
                "",
                "",
                &takeover.statement,
            ],
        )?;
    }
    writer
        .into_inner()
        .map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixtures;

    #[test]
    fn formula_cells_are_neutralised() {
        assert_eq!(neutralise("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(neutralise("+1"), "'+1");
        assert_eq!(neutralise("@SUM(1)"), "'@SUM(1)");
        assert_eq!(neutralise("PHP"), "PHP");
        assert_eq!(neutralise("  =1+1"), "'  =1+1");
        assert_eq!(neutralise("\u{ff1d}cmd"), "'\u{ff1d}cmd");
        assert_eq!(neutralise("\u{3000}\u{ff0b}1"), "'\u{3000}\u{ff0b}1");
        assert_eq!(neutralise("\u{a0}-1"), "'\u{a0}-1");
        assert_eq!(neutralise("\tx"), "'\tx");
        assert_eq!(neutralise("%0A"), "'%0A");
        assert_eq!(neutralise("|x"), "'|x");
        assert_eq!(neutralise("a=b"), "a=b");
        assert_eq!(neutralise(""), "");
    }

    #[test]
    fn csv_parses_back_with_a_fixed_column_count() {
        let bytes = render(&fixtures::report_with_services()).unwrap();
        let mut reader = csv::Reader::from_reader(bytes.as_slice());
        let mut types = Vec::new();
        for record in reader.records() {
            let record = record.unwrap();
            assert_eq!(record.len(), HEADER.len());
            types.push(record.get(0).unwrap().to_owned());
        }
        for expected in ["technology", "cve", "exposure", "content", "takeover"] {
            assert!(types.iter().any(|kind| kind == expected), "{expected}");
        }
    }

    #[test]
    fn the_package_state_is_part_of_the_detail() {
        let mut report = fixtures::report();
        let detail = |report: &ScanReport| {
            let bytes = render(report).unwrap();
            csv::Reader::from_reader(bytes.as_slice())
                .records()
                .map(Result::unwrap)
                .find(|record| &record[0] == "cve")
                .map(|record| record[9].to_owned())
                .unwrap()
        };
        assert_eq!(detail(&report), "potentially affected; caveat");
        report.hosts[0].technologies[0].findings[0].package_fix = None;
        assert_eq!(detail(&report), "potentially affected");
    }
}
