use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::intel::nvd::is_valid_cve_id;
use crate::intel::wpvuln::ID_PREFIX;
use crate::messages;
use crate::sanitize::SafeText;

use super::model::{CveFinding, ScanReport, Severity, TakeoverStatus};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

fn level_for_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn location(uri: &str) -> Value {
    json!([{ "physicalLocation": { "artifactLocation": { "uri": uri } } }])
}

fn help_uri(id: &str) -> Option<String> {
    if is_valid_cve_id(id) {
        return Some(format!("https://nvd.nist.gov/vuln/detail/{id}"));
    }
    let safe = !id.is_empty()
        && !id.starts_with(ID_PREFIX)
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'));
    safe.then(|| format!("https://osv.dev/vulnerability/{id}"))
}

fn vulnerability_rule(finding: &CveFinding) -> Value {
    let id = finding.cve.as_str();
    let mut rule = serde_json::Map::new();
    rule.insert("id".to_owned(), json!(id));
    rule.insert(
        "shortDescription".to_owned(),
        json!({ "text": finding.summary.as_str() }),
    );
    if let Some(uri) = help_uri(id) {
        rule.insert("helpUri".to_owned(), json!(uri));
    }
    if let Some(cvss) = &finding.cvss {
        rule.insert(
            "properties".to_owned(),
            json!({ "security-severity": format!("{:.1}", cvss.score) }),
        );
    }
    Value::Object(rule)
}

pub fn build(report: &ScanReport) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();
    for component in report.components() {
        let origin = component.location;
        for technology in component.technologies {
            let version = technology
                .version
                .as_ref()
                .map_or("", |version| version.as_str());
            if let Some(life) = &technology.lifecycle
                && life.end_of_life
            {
                let rule_id = format!("eol/{}", technology.product);
                rules.entry(rule_id.clone()).or_insert_with(|| {
                    json!({ "id": rule_id, "shortDescription": { "text": messages::sarif_eol_rule(&technology.name) } })
                });
                results.push(json!({
                    "ruleId": rule_id,
                    "level": "warning",
                    "message": { "text": messages::sarif_eol_message(&technology.name, version, life.cycle.as_str()) },
                    "locations": location(origin),
                }));
            }
            for finding in &technology.findings {
                let id = finding.cve.as_str();
                let score = finding.cvss.as_ref().map_or(0.0, |cvss| cvss.score);
                let level = if finding.is_unlisted() {
                    "note"
                } else if finding.known_exploited.is_some() || score >= 9.0 {
                    "error"
                } else if score >= 4.0 {
                    "warning"
                } else {
                    "note"
                };
                rules
                    .entry(id.to_owned())
                    .or_insert_with(|| vulnerability_rule(finding));
                results.push(json!({
                    "ruleId": id,
                    "level": level,
                    "message": { "text": messages::sarif_cve_message(&technology.name, version, id, &finding.statement) },
                    "locations": location(origin),
                    "properties": {
                        "product": technology.product,
                        "version": version,
                        "confidence": technology.confidence,
                        "cvss": finding.cvss.as_ref().map(|cvss| cvss.score),
                        "epss": finding.epss.as_ref().map(|epss| epss.score),
                        "knownExploited": finding.known_exploited.is_some(),
                        "exploitReferences": finding.exploit_references.iter().map(|reference| reference.edb_id).collect::<Vec<_>>(),
                        "evidence": finding.match_evidence.as_str(),
                        "packageFix": finding.package_fix.as_ref(),
                        "caveats": finding.caveats.iter().map(SafeText::as_str).collect::<Vec<_>>(),
                    },
                }));
            }
        }
        for finding in component.posture {
            let rule_id = format!("posture/{}", finding.check);
            rules.entry(rule_id.clone()).or_insert_with(
                || json!({ "id": rule_id, "shortDescription": { "text": finding.title } }),
            );
            results.push(json!({
                "ruleId": rule_id,
                "level": level_for_severity(finding.severity),
                "message": { "text": format!("{}: {}", finding.title, finding.evidence.as_str()) },
                "locations": location(finding.url.as_str()),
            }));
        }
    }
    for host in &report.hosts {
        for exposure in &host.exposures {
            let rule_id = format!("exposure/{}", exposure.check);
            rules.entry(rule_id.clone()).or_insert_with(
                || json!({ "id": rule_id, "shortDescription": { "text": exposure.title } }),
            );
            results.push(json!({
                "ruleId": rule_id,
                "level": level_for_severity(exposure.severity),
                "message": { "text": format!("{}: {}", exposure.title, exposure.evidence.as_str()) },
                "locations": location(exposure.url.as_str()),
            }));
        }
        for secret in &host.javascript.secrets {
            let rule_id = "javascript/secret".to_owned();
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({ "id": rule_id, "shortDescription": { "text": messages::SARIF_SECRET_RULE } })
            });
            results.push(json!({
                "ruleId": rule_id,
                "level": "error",
                "message": { "text": format!("{}: {}", secret.kind, secret.masked.as_str()) },
                "locations": location(secret.url.as_str()),
            }));
        }
    }
    for takeover in &report.subdomains.takeovers {
        let rule_id = "subdomain/takeover".to_owned();
        rules.entry(rule_id.clone()).or_insert_with(|| {
            json!({ "id": rule_id, "shortDescription": { "text": messages::SARIF_TAKEOVER_RULE } })
        });
        let level = match takeover.status {
            TakeoverStatus::Likely => "error",
            TakeoverStatus::Possible => "warning",
        };
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": messages::sarif_takeover_message(takeover.subdomain.as_str(), takeover.cname.as_str(), takeover.service.as_str()) },
            "locations": location(&format!("dns:{}", takeover.subdomain.as_str())),
        }));
    }
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": report.tool.name,
                "version": report.tool.version,
                "informationUri": messages::PRODUCT_URL,
                "rules": rules.into_values().collect::<Vec<_>>(),
            } },
            "invocations": [{ "executionSuccessful": !report.interrupted, "startTimeUtc": report.started_at, "endTimeUtc": report.finished_at }],
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixtures;
    use crate::report::model::PackageFixStatus;

    #[test]
    fn sarif_contains_rules_and_results_for_every_finding_type() {
        let value = build(&fixtures::report_with_services());
        assert_eq!(value["version"], "2.1.0");
        let run = &value["runs"][0];
        let results = run["results"].as_array().unwrap();
        let ids: Vec<&str> = results
            .iter()
            .filter_map(|result| result["ruleId"].as_str())
            .collect();
        assert!(ids.contains(&"CVE-2024-4577"));
        assert!(ids.contains(&"exposure/git-head"));
        assert!(ids.contains(&"subdomain/takeover"));
        assert!(ids.contains(&"eol/php"));
        let kev = results
            .iter()
            .find(|result| result["ruleId"] == "CVE-2024-4577")
            .unwrap();
        assert_eq!(kev["level"], "error");
        let rule_ids: Vec<&str> = run["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|rule| rule["id"].as_str())
            .collect();
        for id in ids {
            assert!(rule_ids.contains(&id), "{id}");
        }
    }

    #[test]
    fn findings_the_distribution_does_not_list_are_notes() {
        let mut report = fixtures::report();
        let level = |report: &ScanReport| {
            build(report)["runs"][0]["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|result| result["ruleId"] == "CVE-2024-4577")
                .map(|result| {
                    (
                        result["level"].clone(),
                        result["properties"]["packageFix"]["status"].clone(),
                    )
                })
                .unwrap()
        };
        assert_eq!(level(&report), ("error".into(), "undetermined".into()));
        report.hosts[0].technologies[0].findings[0]
            .package_fix
            .as_mut()
            .unwrap()
            .status = PackageFixStatus::NotListed;
        assert_eq!(level(&report), ("note".into(), "not_listed".into()));
    }

    #[test]
    fn advisories_without_a_cve_or_a_score_are_not_misreported() {
        let mut report = fixtures::report();
        let finding = &mut report.hosts[0].technologies[0].findings[0];
        finding.cve = SafeText::from_trusted("GHSA-xxxx-yyyy-zzzz");
        finding.cvss = None;
        let value = build(&report);
        let run = &value["runs"][0];
        let rule = run["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["id"] == "GHSA-xxxx-yyyy-zzzz")
            .unwrap();
        assert_eq!(
            rule["helpUri"],
            "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz"
        );
        assert!(rule.get("properties").is_none());
        let result = run["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|result| result["ruleId"] == "GHSA-xxxx-yyyy-zzzz")
            .unwrap();
        assert!(result["properties"]["cvss"].is_null());
        assert_eq!(help_uri("GHSA x/../y"), None);
        assert_eq!(help_uri("WPV-0123456789ab"), None);
    }
}
