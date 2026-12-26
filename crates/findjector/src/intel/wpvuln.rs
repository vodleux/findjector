use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::intel::nvd::is_valid_cve_id;
use crate::intel::version::{Version, VersionScheme};
use crate::markup::decode_entities;

const ID_CHARS: usize = 12;
pub const ID_PREFIX: &str = "WPV-";

fn lenient_text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::String(text) => Some(text),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(u8::from(flag).to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    })
}

fn lenient_impact<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WpImpact, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpResponse {
    #[serde(default, deserialize_with = "lenient_text")]
    pub error: Option<String>,
    pub data: Option<WpExtension>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpExtension {
    #[serde(default, deserialize_with = "lenient_text")]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub plugin: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub theme: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub closed: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub closed_reason: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub closed_date: Option<String>,
    pub vulnerability: Option<Vec<WpVulnerability>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpVulnerability {
    #[serde(default, deserialize_with = "lenient_text")]
    pub uuid: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub name: Option<String>,
    #[serde(default)]
    pub operator: WpRange,
    #[serde(default)]
    pub source: Vec<WpSource>,
    #[serde(default, deserialize_with = "lenient_impact")]
    pub impact: WpImpact,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WpRange {
    #[serde(default, deserialize_with = "lenient_text")]
    pub min_version: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub min_operator: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub max_version: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub max_operator: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub unfixed: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpSource {
    #[serde(default, deserialize_with = "lenient_text")]
    pub id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub link: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub description: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub date: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpImpact {
    pub cvss3: Option<WpCvss>,
    pub cvss4: Option<WpCvss>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpCvss {
    #[serde(default, deserialize_with = "lenient_text")]
    pub version: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub vector: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub score: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WpScore {
    pub version: String,
    pub vector: String,
    pub score: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeMatch {
    Affected,
    NotAffected,
    Unusable,
}

fn title_range_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| {
            Regex::new(
                r"(?:^|\s)v?([0-9]{1,6}(?:\.[0-9]{1,6}){1,5}) ?[-–] ?v?([0-9]{1,6}(?:\.[0-9]{1,6}){1,5})(?:\s|$)",
            )
            .ok()
        })
        .as_ref()
}

fn bound(version: Option<&String>, operator: Option<&String>) -> Option<(Version, String)> {
    let parsed = Version::parse(version?, VersionScheme::Generic)?;
    Some((parsed, operator?.trim().to_ascii_lowercase()))
}

fn satisfies(version: &Version, limit: &Version, operator: &str) -> Option<bool> {
    match operator {
        "lt" => Some(version < limit),
        "le" => Some(version <= limit),
        "gt" => Some(version > limit),
        "ge" => Some(version >= limit),
        "eq" => Some(version == limit),
        _ => None,
    }
}

impl WpRange {
    pub fn check(&self, version: &Version) -> RangeMatch {
        let mut bounds = 0_usize;
        let mut affected = true;
        for (limit, operator) in [
            (&self.min_version, &self.min_operator),
            (&self.max_version, &self.max_operator),
        ] {
            if limit.as_deref().is_none_or(str::is_empty) {
                continue;
            }
            let Some(holds) = bound(limit.as_ref(), operator.as_ref())
                .and_then(|(limit, operator)| satisfies(version, &limit, &operator))
            else {
                return RangeMatch::Unusable;
            };
            bounds = bounds.saturating_add(1);
            affected &= holds;
        }
        match (bounds, affected) {
            (0, _) => RangeMatch::Unusable,
            (_, true) => RangeMatch::Affected,
            (_, false) => RangeMatch::NotAffected,
        }
    }

    pub fn is_unfixed(&self) -> bool {
        self.unfixed.as_deref() == Some("1")
    }

    pub fn describe(&self) -> String {
        [
            (&self.min_operator, &self.min_version),
            (&self.max_operator, &self.max_version),
        ]
        .into_iter()
        .filter_map(|(operator, version)| {
            let symbol = match operator.as_deref()? {
                "lt" => "<",
                "le" => "<=",
                "gt" => ">",
                "ge" => ">=",
                "eq" => "=",
                _ => return None,
            };
            Some(format!("{symbol} {}", version.as_deref()?))
        })
        .collect::<Vec<_>>()
        .join(", ")
    }
}

impl WpExtension {
    pub fn slug(&self) -> Option<&str> {
        self.plugin.as_deref().or(self.theme.as_deref())
    }

    pub fn is_known(&self) -> bool {
        self.name.is_some()
            || self
                .vulnerability
                .as_ref()
                .is_some_and(|list| !list.is_empty())
    }

    pub fn is_closed(&self) -> bool {
        self.closed.as_deref() == Some("1")
    }
}

impl WpVulnerability {
    pub fn cve(&self) -> Option<&str> {
        self.source
            .iter()
            .filter_map(|source| source.id.as_deref())
            .find(|id| is_valid_cve_id(id))
    }

    fn preferred_source(&self) -> Option<&WpSource> {
        let from_cve = |source: &&WpSource| source.id.as_deref().is_some_and(is_valid_cve_id);
        self.source
            .iter()
            .find(from_cve)
            .or_else(|| self.source.first())
    }

    pub fn advisory_link(&self) -> Option<&str> {
        self.source
            .iter()
            .filter(|source| !source.id.as_deref().is_some_and(is_valid_cve_id))
            .chain(self.source.iter())
            .filter_map(|source| source.link.as_deref())
            .find(|link| link.starts_with("https://"))
    }

    pub fn published(&self) -> Option<&str> {
        self.preferred_source()?.date.as_deref()
    }

    pub fn summary(&self) -> String {
        let source = self.preferred_source();
        let text = if self.cve().is_some() {
            source.and_then(|source| source.description.as_deref())
        } else {
            source.and_then(|source| source.name.as_deref())
        }
        .or(self.name.as_deref())
        .unwrap_or_default();
        decode_entities(text.strip_prefix("[en]").unwrap_or(text))
            .trim()
            .to_owned()
    }

    pub fn score(&self) -> Option<WpScore> {
        [&self.impact.cvss3, &self.impact.cvss4]
            .into_iter()
            .flatten()
            .find_map(|cvss| {
                let score: f64 = cvss.score.as_deref()?.trim().parse().ok()?;
                (score.is_finite() && (0.0..=10.0).contains(&score)).then(|| WpScore {
                    version: cvss.version.clone().unwrap_or_default(),
                    vector: cvss.vector.clone().unwrap_or_default(),
                    score,
                })
            })
    }

    pub fn narrower_range(&self, version: &Version) -> Option<String> {
        if self
            .operator
            .min_version
            .as_deref()
            .is_some_and(|limit| !limit.is_empty())
        {
            return None;
        }
        self.source
            .iter()
            .filter_map(|source| source.name.as_deref())
            .find_map(|title| {
                let captures = title_range_pattern()?.captures(title)?;
                let (first, last) = (captures.get(1)?.as_str(), captures.get(2)?.as_str());
                let start = Version::parse(first, VersionScheme::Generic)?;
                (*version < start).then(|| format!("{first} - {last}"))
            })
    }

    pub fn local_id(&self) -> Option<String> {
        let digest: String = self
            .uuid
            .as_deref()?
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(ID_CHARS)
            .collect();
        (digest.len() == ID_CHARS).then(|| format!("{ID_PREFIX}{}", digest.to_ascii_lowercase()))
    }
}

#[derive(Debug, Default)]
pub struct WpMatches<'a> {
    pub with_cve: BTreeMap<String, &'a WpVulnerability>,
    pub without_cve: Vec<&'a WpVulnerability>,
    pub unusable: usize,
}

pub fn matches<'a>(extension: &'a WpExtension, version: &Version) -> WpMatches<'a> {
    let mut output = WpMatches::default();
    let mut groups: BTreeMap<&WpRange, &WpVulnerability> = BTreeMap::new();
    for entry in extension.vulnerability.iter().flatten() {
        match entry.operator.check(version) {
            RangeMatch::NotAffected => {}
            RangeMatch::Unusable => output.unusable = output.unusable.saturating_add(1),
            RangeMatch::Affected => match entry.cve() {
                Some(cve) => {
                    output.with_cve.entry(cve.to_owned()).or_insert(entry);
                }
                None if entry.local_id().is_some() => {
                    groups
                        .entry(&entry.operator)
                        .and_modify(|kept| {
                            if entry.uuid < kept.uuid {
                                *kept = entry;
                            }
                        })
                        .or_insert(entry);
                }
                None => {}
            },
        }
    }
    output.without_cve = groups.into_values().collect();
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        Version::parse(text, VersionScheme::Generic).unwrap()
    }

    fn range(min: Option<(&str, &str)>, max: Option<(&str, &str)>) -> WpRange {
        WpRange {
            min_operator: min.map(|(operator, _)| operator.to_owned()),
            min_version: min.map(|(_, limit)| limit.to_owned()),
            max_operator: max.map(|(operator, _)| operator.to_owned()),
            max_version: max.map(|(_, limit)| limit.to_owned()),
            unfixed: None,
        }
    }

    #[test]
    fn ranges_follow_their_operators() {
        let before = range(None, Some(("lt", "5.9.2")));
        assert_eq!(before.check(&version("5.8.4")), RangeMatch::Affected);
        assert_eq!(before.check(&version("5.9.2")), RangeMatch::NotAffected);
        assert_eq!(before.check(&version("5.9.2.0")), RangeMatch::NotAffected);
        let through = range(Some(("ge", "4.1.0")), Some(("le", "4.1.0")));
        assert_eq!(through.check(&version("4.1")), RangeMatch::Affected);
        assert_eq!(through.check(&version("4.0.9")), RangeMatch::NotAffected);
        assert_eq!(
            range(None, Some(("eq", "2.0"))).check(&version("2.0.1")),
            RangeMatch::NotAffected
        );
        assert_eq!(
            range(None, Some(("lt", "3.22.0-beta2"))).check(&version("3.22.0")),
            RangeMatch::NotAffected
        );
    }

    #[test]
    fn records_without_a_usable_range_never_match() {
        assert_eq!(
            range(None, None).check(&version("1.0")),
            RangeMatch::Unusable
        );
        assert_eq!(
            range(None, Some(("about", "5"))).check(&version("1.0")),
            RangeMatch::Unusable
        );
        assert_eq!(
            range(None, Some(("lt", "next release"))).check(&version("1.0")),
            RangeMatch::Unusable
        );
        assert_eq!(
            range(Some(("ge", "junk")), Some(("lt", "9"))).check(&version("1.0")),
            RangeMatch::Unusable
        );
    }

    #[test]
    fn duplicate_advisories_without_a_cve_are_reported_once() {
        let text = r#"{"error":0,"data":{"name":"Demo","plugin":"demo","closed":1,"closed_reason":"security-issue","closed_date":"2026-01-02","vulnerability":[
            {"uuid":"bbbbbbbbbbbbbbbb","operator":{"max_version":"2.0","max_operator":"lt","unfixed":"0"},"source":[{"id":"x","name":"Demo &lt; 2.0 - XSS","link":"https://wpscan.com/a"}],"impact":[]},
            {"uuid":"aaaaaaaaaaaaaaaa","operator":{"max_version":"2.0","max_operator":"lt","unfixed":"0"},"source":[{"id":"y","name":"Demo &lt;= 1.9 - XSS","link":"https://www.wordfence.com/b"}],"impact":[]},
            {"uuid":"cccccccccccccccc","operator":{"max_version":"3.0","max_operator":"lt","unfixed":0},"source":[{"id":"CVE-2026-0001","description":"[en] Injection","link":"https://www.cve.org/x"},{"id":"z","link":"https://patchstack.com/z"}],"impact":{"cvss3":{"version":"3.1","vector":"CVSS:3.1/AV:N","score":"9.8"}}},
            {"uuid":"dddddddddddddddd","operator":{"max_version":null},"source":[]}
        ]}}"#;
        let parsed: WpResponse = serde_json::from_str(text).unwrap();
        let extension = parsed.data.unwrap();
        assert!(extension.is_known() && extension.is_closed());
        let found = matches(&extension, &version("1.5"));
        assert_eq!(found.unusable, 1);
        assert_eq!(found.without_cve.len(), 1);
        assert_eq!(
            found.without_cve[0].local_id().as_deref(),
            Some("WPV-aaaaaaaaaaaa")
        );
        assert_eq!(found.without_cve[0].summary(), "Demo <= 1.9 - XSS");
        let cve = found.with_cve.get("CVE-2026-0001").unwrap();
        assert_eq!(cve.summary(), "Injection");
        assert_eq!(cve.advisory_link(), Some("https://patchstack.com/z"));
        assert_eq!(cve.score().unwrap().score.to_string(), "9.8");
    }

    #[test]
    fn unknown_slugs_are_not_treated_as_clean() {
        let text = r#"{"error":0,"message":null,"data":{"name":null,"plugin":"js_composer","link":null,"closed":null,"vulnerability":null}}"#;
        let parsed: WpResponse = serde_json::from_str(text).unwrap();
        assert!(!parsed.data.unwrap().is_known());
    }
    #[test]
    fn a_title_range_warns_only_about_older_versions() {
        let titled = |title: &str, min: Option<(&str, &str)>| WpVulnerability {
            operator: range(min, Some(("lt", "8.9.3"))),
            source: vec![
                WpSource {
                    name: Some("CVE-2024-37297".to_owned()),
                    ..WpSource::default()
                },
                WpSource {
                    name: Some(title.to_owned()),
                    ..WpSource::default()
                },
            ],
            ..WpVulnerability::default()
        };
        let entry = titled("WooCommerce 8.8.0 - 8.9.2 - Reflected XSS", None);
        assert_eq!(
            entry.narrower_range(&version("8.0.0")).as_deref(),
            Some("8.8.0 - 8.9.2")
        );
        assert_eq!(entry.narrower_range(&version("8.8.0")), None);
        assert_eq!(entry.narrower_range(&version("8.9.1")), None);
        for title in [
            "WooCommerce <= 8.9.2 - Reflected XSS",
            "Example 2 - 5 items",
            "Example 1.2.3-beta - XSS",
        ] {
            assert_eq!(titled(title, None).narrower_range(&version("0.1")), None);
        }
        let bounded = titled("Example 8.8.0-8.9.2 - XSS", Some(("ge", "8.0")));
        assert_eq!(bounded.narrower_range(&version("8.1")), None);
    }
    #[test]
    fn every_operator_is_compared_and_described() {
        let cases = [
            ("lt", "< 2.0", [true, false, false]),
            ("le", "<= 2.0", [true, true, false]),
            ("gt", "> 2.0", [false, false, true]),
            ("ge", ">= 2.0", [false, true, true]),
            ("eq", "= 2.0", [false, true, false]),
        ];
        for (operator, text, expected) in cases {
            let single = range(None, Some((operator, "2.0")));
            assert_eq!(single.describe(), text);
            for (candidate, affected) in ["1.9", "2.0", "2.1"].into_iter().zip(expected) {
                assert_eq!(
                    single.check(&version(candidate)) == RangeMatch::Affected,
                    affected,
                    "{candidate} {text}"
                );
            }
        }
        assert_eq!(
            range(Some(("ge", "1.0")), Some(("lt", "2.0"))).describe(),
            ">= 1.0, < 2.0"
        );
        assert_eq!(range(None, Some(("near", "2.0"))).describe(), "");
    }

    #[test]
    fn extension_flags_follow_the_record() {
        let mut extension = WpExtension::default();
        assert!(!extension.is_known() && !extension.is_closed());
        assert_eq!(extension.slug(), None);
        extension.vulnerability = Some(Vec::new());
        assert!(!extension.is_known());
        extension.vulnerability = Some(vec![WpVulnerability::default()]);
        assert!(extension.is_known());
        extension.vulnerability = None;
        extension.name = Some("Example".to_owned());
        assert!(extension.is_known());
        extension.theme = Some("example-theme".to_owned());
        assert_eq!(extension.slug(), Some("example-theme"));
        extension.closed = Some("0".to_owned());
        assert!(!extension.is_closed());
        extension.closed = Some("1".to_owned());
        assert!(extension.is_closed());
        assert!(!WpRange::default().is_unfixed());
        assert!(
            WpRange {
                unfixed: Some("1".to_owned()),
                ..WpRange::default()
            }
            .is_unfixed()
        );
    }
    #[test]
    fn dates_and_scores_are_read_from_the_record() {
        let scored = |score: &str| WpVulnerability {
            impact: WpImpact {
                cvss3: Some(WpCvss {
                    score: Some(score.to_owned()),
                    ..WpCvss::default()
                }),
                cvss4: None,
            },
            source: vec![WpSource {
                date: Some("2024-06-12".to_owned()),
                ..WpSource::default()
            }],
            ..WpVulnerability::default()
        };
        assert_eq!(scored("7.5").published(), Some("2024-06-12"));
        assert!((scored(" 7.5 ").score().unwrap().score - 7.5).abs() < f64::EPSILON);
        for invalid in ["10.1", "-1", "NaN", "inf", "n/a", ""] {
            assert!(scored(invalid).score().is_none(), "{invalid}");
        }
    }
}
