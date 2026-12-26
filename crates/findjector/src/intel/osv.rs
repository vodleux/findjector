use serde::{Deserialize, Serialize};

use crate::intel::version::{Version, VersionScheme};

pub const ECOSYSTEMS: [&str; 8] = [
    "npm",
    "PyPI",
    "Packagist",
    "RubyGems",
    "Maven",
    "Go",
    "NuGet",
    "crates.io",
];
const MAX_EVENTS: usize = 64;
const MAX_LISTED_VERSIONS: usize = 4_096;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct OsvPage<T> {
    #[serde(default = "Vec::new")]
    pub vulns: Vec<T>,
    #[serde(default)]
    pub next_page_token: Option<String>,
}

pub type OsvResponse = OsvPage<OsvVulnerability>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvVulnerability {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub severity: Vec<OsvSeverity>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvSeverity {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub score: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvAffected {
    #[serde(default)]
    pub package: Option<OsvPackage>,
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
    #[serde(default)]
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvPackage {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ecosystem: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvRange {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<OsvEvent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvEvent {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

pub fn is_valid_ecosystem(name: &str) -> bool {
    ECOSYSTEMS.contains(&name)
}

pub fn query_body(ecosystem: &str, package: &str, page_token: Option<&str>) -> Vec<u8> {
    let mut body = serde_json::json!({
        "package": { "name": package, "ecosystem": ecosystem },
    });
    if let Some(token) = page_token
        && let Some(object) = body.as_object_mut()
    {
        object.insert(
            "page_token".to_owned(),
            serde_json::Value::String(token.to_owned()),
        );
    }
    serde_json::to_vec(&body).unwrap_or_default()
}

fn parse(text: &str) -> Option<Version> {
    let trimmed = text.trim().trim_start_matches('v');
    let core = trimmed.split('+').next().unwrap_or(trimmed);
    Version::parse(core, VersionScheme::Generic).or_else(|| {
        let position = core.find(|ch: char| ch.is_ascii_alphabetic())?;
        let (head, tail) = core.split_at(position);
        let digits = tail
            .strip_prefix('c')
            .filter(|rest| !rest.starts_with(|ch: char| ch.is_ascii_alphabetic()))?;
        Version::parse(&format!("{head}rc{digits}"), VersionScheme::Generic)
    })
}

fn is_zero(text: &str) -> bool {
    text.trim() == "0"
}

fn range_contains(range: &OsvRange, version: &Version) -> bool {
    if !matches!(range.kind.as_str(), "SEMVER" | "ECOSYSTEM") {
        return false;
    }
    let mut affected = false;
    let mut events: Vec<(Version, u8)> = Vec::new();
    let mut open_from_zero = false;
    if range.events.len() > MAX_EVENTS {
        return false;
    }
    for event in &range.events {
        if let Some(introduced) = &event.introduced {
            if is_zero(introduced) {
                open_from_zero = true;
            } else {
                let Some(parsed) = parse(introduced) else {
                    return false;
                };
                events.push((parsed, 0));
            }
        }
        for (value, kind) in [(&event.fixed, 1_u8), (&event.last_affected, 2_u8)] {
            if let Some(text) = value {
                let Some(parsed) = parse(text) else {
                    return false;
                };
                events.push((parsed, kind));
            }
        }
    }
    events.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
    if open_from_zero {
        affected = true;
    }
    for (point, kind) in &events {
        match kind {
            0 if version >= point => affected = true,
            1 if version >= point => affected = false,
            2 if version > point => affected = false,
            _ => {}
        }
    }
    affected
}

pub fn affects(
    vulnerability: &OsvVulnerability,
    ecosystem: &str,
    package: &str,
    version: &str,
) -> bool {
    if vulnerability.withdrawn.is_some() {
        return false;
    }
    let Some(parsed) = parse(version) else {
        return false;
    };
    vulnerability.affected.iter().any(|affected| {
        let Some(target) = &affected.package else {
            return false;
        };
        if target.ecosystem != ecosystem || !target.name.eq_ignore_ascii_case(package) {
            return false;
        }
        if affected
            .versions
            .iter()
            .take(MAX_LISTED_VERSIONS)
            .any(|listed| {
                listed.trim().trim_start_matches('v') == version.trim().trim_start_matches('v')
            })
        {
            return true;
        }
        affected
            .ranges
            .iter()
            .any(|range| range_contains(range, &parsed))
    })
}

pub fn cve_alias(vulnerability: &OsvVulnerability) -> Option<&str> {
    if vulnerability.id.starts_with("CVE-") {
        return Some(&vulnerability.id);
    }
    vulnerability
        .aliases
        .iter()
        .find(|alias| alias.starts_with("CVE-"))
        .map(String::as_str)
}

pub fn severity_label(vulnerability: &OsvVulnerability) -> Option<String> {
    vulnerability
        .database_specific
        .as_ref()
        .and_then(|value| value.get("severity"))
        .and_then(serde_json::Value::as_str)
        .map(|label| match label.to_ascii_uppercase().as_str() {
            "MODERATE" => "MEDIUM".to_owned(),
            other => other.to_owned(),
        })
}

pub fn cvss_vector(vulnerability: &OsvVulnerability) -> Option<&str> {
    vulnerability
        .severity
        .iter()
        .find(|entry| entry.kind == "CVSS_V3")
        .map(|entry| entry.score.as_str())
}

fn metric<'a>(vector: &'a str, name: &str) -> Option<&'a str> {
    vector.split('/').find_map(|part| {
        part.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(':'))
    })
}

fn round_up(value: f64) -> f64 {
    let scaled = (value * 100_000.0).round();
    if scaled % 10_000.0 == 0.0 {
        scaled / 100_000.0
    } else {
        ((scaled / 10_000.0).floor() + 1.0) / 10.0
    }
}

pub fn cvss3_base_score(vector: &str) -> Option<f64> {
    if !(vector.starts_with("CVSS:3.0/") || vector.starts_with("CVSS:3.1/")) {
        return None;
    }
    let attack_vector: f64 = match metric(vector, "AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let complexity: f64 = match metric(vector, "AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let scope_changed = match metric(vector, "S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let privileges: f64 = match (metric(vector, "PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let interaction: f64 = match metric(vector, "UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let impact_value = |name: &str| -> Option<f64> {
        match metric(vector, name) {
            Some("H") => Some(0.56),
            Some("L") => Some(0.22),
            Some("N") => Some(0.0),
            _ => None,
        }
    };
    let confidentiality = impact_value("C")?;
    let integrity = impact_value("I")?;
    let availability = impact_value("A")?;
    let base = 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability);
    let impact = if scope_changed {
        7.52 * (base - 0.029) - 3.25 * (base - 0.02).powi(15)
    } else {
        6.42 * base
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * attack_vector * complexity * privileges * interaction;
    let total = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    if vector.starts_with("CVSS:3.0/") {
        Some((total * 10.0).ceil() / 10.0)
    } else {
        Some(round_up(total))
    }
}

pub fn severity_for_score(score: f64) -> &'static str {
    if score >= 9.0 {
        "CRITICAL"
    } else if score >= 7.0 {
        "HIGH"
    } else if score >= 4.0 {
        "MEDIUM"
    } else if score > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vulnerability(json: &str) -> OsvVulnerability {
        serde_json::from_str(json).unwrap()
    }

    const JQUERY: &str = r#"{"id":"GHSA-gxr4-xjj5-5px2","aliases":["CVE-2020-11022"],"summary":"Potential XSS vulnerability in jQuery","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"}],"database_specific":{"severity":"MODERATE"},"affected":[{"package":{"name":"jquery","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.2.0"},{"fixed":"3.5.0"}]}]},{"package":{"name":"jQuery","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]}]}"#;

    #[test]
    fn semver_ranges_decide_membership() {
        let advisory = vulnerability(JQUERY);
        assert!(affects(&advisory, "npm", "jquery", "3.4.1"));
        assert!(affects(&advisory, "npm", "jquery", "1.2.0"));
        assert!(!affects(&advisory, "npm", "jquery", "3.5.0"));
        assert!(!affects(&advisory, "npm", "jquery", "1.1.4"));
        assert!(!affects(&advisory, "PyPI", "jquery", "3.4.1"));
        assert!(!affects(&advisory, "npm", "jquery-ui", "1.8.0"));
        assert!(!affects(&advisory, "npm", "jquery", "not a version"));
        assert_eq!(cve_alias(&advisory), Some("CVE-2020-11022"));
        assert_eq!(severity_label(&advisory).as_deref(), Some("MEDIUM"));
        assert_eq!(
            cvss_vector(&advisory),
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N")
        );
        let newer = vulnerability(
            r#"{"id":"GHSA-v","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"},{"type":"CVSS_V3","score":"CVSS:3.0/AV:L"}],"affected":[]}"#,
        );
        assert_eq!(cvss_vector(&newer), Some("CVSS:3.0/AV:L"));
        assert_eq!(
            cvss_vector(&vulnerability(r#"{"id":"GHSA-u","affected":[]}"#)),
            None
        );
    }

    #[test]
    fn last_affected_explicit_versions_and_withdrawn_entries() {
        let advisory = vulnerability(
            r#"{"id":"GHSA-x","affected":[{"package":{"name":"lib","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"2.0.0"}]},{"type":"SEMVER","events":[{"introduced":"4.0.0"}]}],"versions":["3.1.0"]}]}"#,
        );
        assert!(affects(&advisory, "npm", "lib", "2.0.0"));
        assert!(!affects(&advisory, "npm", "lib", "2.0.1"));
        assert!(affects(&advisory, "npm", "lib", "3.1.0"));
        assert!(!affects(&advisory, "npm", "lib", "3.2.0"));
        assert!(affects(&advisory, "npm", "lib", "5.0.0"));
        assert_eq!(cve_alias(&advisory), None);
        let mut withdrawn = advisory;
        withdrawn.withdrawn = Some("2024-01-01T00:00:00Z".to_owned());
        assert!(!affects(&withdrawn, "npm", "lib", "2.0.0"));
    }

    #[test]
    fn unparseable_events_make_a_range_unusable() {
        let advisory = vulnerability(
            r#"{"id":"PYSEC-x","affected":[{"package":{"name":"django","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.7a1"},{"fixed":"1.7c3"}]},{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.0.zz"}]}]}]}"#,
        );
        assert!(!affects(&advisory, "PyPI", "django", "3.2.0"));
        assert!(!affects(&advisory, "PyPI", "django", "2.1.0"));
        assert!(affects(&advisory, "PyPI", "django", "1.7b2"));
    }

    #[test]
    fn multiple_fixed_branches_are_respected() {
        let advisory = vulnerability(
            r#"{"id":"GHSA-y","affected":[{"package":{"name":"lib","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.4.2"},{"introduced":"2.0.0"},{"fixed":"2.1.3"}]},{"type":"GIT","events":[{"introduced":"0"}]}]}]}"#,
        );
        assert!(affects(&advisory, "npm", "lib", "1.4.1"));
        assert!(!affects(&advisory, "npm", "lib", "1.9.0"));
        assert!(affects(&advisory, "npm", "lib", "2.1.0"));
        assert!(!affects(&advisory, "npm", "lib", "2.1.3"));
    }

    #[test]
    fn event_limits_and_zero_introduction() {
        let events = |count: usize| {
            let mut list = vec![r#"{"introduced":"0"}"#.to_owned()];
            for index in 1..count {
                list.push(format!(r#"{{"introduced":"{index}.0.0"}}"#));
            }
            vulnerability(&format!(
                r#"{{"id":"GHSA-z","affected":[{{"package":{{"name":"lib","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{}]}}]}}]}}"#,
                list.join(",")
            ))
        };
        assert!(affects(&events(MAX_EVENTS), "npm", "lib", "1.0.0"));
        assert!(!affects(&events(MAX_EVENTS + 1), "npm", "lib", "1.0.0"));
        let prerelease = vulnerability(
            r#"{"id":"GHSA-w","affected":[{"package":{"name":"lib","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}"#,
        );
        assert!(affects(&prerelease, "npm", "lib", "0.0.0-alpha"));
    }

    #[test]
    fn cvss3_scores_match_the_specification_calculator() {
        let cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ];
        for (vector, expected) in cases {
            assert_eq!(cvss3_base_score(vector), Some(expected), "{vector}");
        }
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N"), None);
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            None
        );
        assert_eq!(severity_for_score(9.8), "CRITICAL");
        assert_eq!(severity_for_score(6.1), "MEDIUM");
        assert_eq!(severity_for_score(0.0), "NONE");
        assert_eq!(severity_for_score(2.0), "LOW");
    }

    #[test]
    fn query_bodies_are_json() {
        let body: serde_json::Value =
            serde_json::from_slice(&query_body("npm", "@angular/core", Some("abc"))).unwrap();
        assert_eq!(body["package"]["name"], "@angular/core");
        assert_eq!(body["package"]["ecosystem"], "npm");
        assert_eq!(body["page_token"], "abc");
        assert!(is_valid_ecosystem("npm"));
        assert!(!is_valid_ecosystem("Debian"));
    }
}
