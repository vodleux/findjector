use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::intel::distro::{FeedRecord, Fix, Judgement, State};
use crate::intel::nvd::is_valid_cve_id;
use crate::intel::rpm;

pub const WEB_SERVER: &str = "httpd";
pub const CRYPTO_LIBRARY: &str = "openssl";
const PRODUCT: &str = "Red Hat Enterprise Linux ";
const MAIN_CHANNEL: &str = "enterprise_linux";
const EXTENDED_CHANNELS: [&str; 8] = [
    "enterprise_linux_eus",
    "rhel_aus",
    "rhel_e4s",
    "rhel_els",
    "rhel_eus",
    "rhel_eus_long_life",
    "rhel_mission_critical",
    "rhel_tus",
];
const LITTLE_ENDIAN_MARK: &str = ".ael7b";
const RELEASE_7_MARK: &str = ".el7";
const MODULE_MARK: &str = ".module";
const MAX_CVES: usize = 20_000;
const MAX_LINES: usize = 128;
const MAX_VERSIONS: usize = 1_024;
const MAX_FIXES: usize = 64;
const MAX_NAME_BYTES: usize = 64;

#[derive(Debug, Default, Deserialize)]
pub struct StateRecord {
    #[serde(rename = "CVE", default)]
    pub cve: String,
    #[serde(default)]
    pub affected_packages: Option<Vec<String>>,
    #[serde(default)]
    pub package_state: Option<Vec<ProductState>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ProductState {
    #[serde(default)]
    pub product_name: String,
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub fix_state: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Position {
    NotAffected,
    Unfixed,
    Unclear,
}

impl Position {
    fn of(state: &str) -> Self {
        match state {
            "Not affected" => Self::NotAffected,
            "Affected" | "Fix deferred" | "Will not fix" | "Out of support scope" => Self::Unfixed,
            _ => Self::Unclear,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fixes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub extended: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<Position>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unclear: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedHatRecords {
    #[serde(default)]
    pub lines: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub cves: BTreeMap<String, BTreeMap<String, Statement>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installation {
    pub rebuilt: bool,
    pub keeps_fixes: bool,
}

struct Channel<'a> {
    major: &'a str,
    extended: bool,
}

fn is_major(text: &str) -> bool {
    (1..=2).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn channel(ecosystem: &str) -> Option<Channel<'_>> {
    let mut parts = ecosystem.strip_prefix("Red Hat:")?.split(':');
    let product = parts.next()?;
    let extended = EXTENDED_CHANNELS.contains(&product);
    if !extended && product != MAIN_CHANNEL {
        return None;
    }
    let major = parts.next()?.split('.').next()?;
    is_major(major).then_some(Channel { major, extended })
}

fn advisory_number(id: &str) -> Option<(u32, u64)> {
    let rest = ["RHSA-", "RHBA-", "RHEA-"]
        .iter()
        .find_map(|prefix| id.strip_prefix(prefix))?;
    let (year, number) = rest.split_once(':')?;
    Some((year.parse().ok()?, number.parse().ok()?))
}

fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_NAME_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

fn line_name(major: &str, package: &str, stream: Option<&str>) -> String {
    stream.map_or_else(
        || major.to_owned(),
        |stream| format!("{major} {package}:{stream}"),
    )
}

pub fn major_of(line: &str) -> &str {
    line.split(' ').next().unwrap_or(line)
}

fn same_release(version: &str) -> String {
    version.replace(LITTLE_ENDIAN_MARK, RELEASE_7_MARK)
}

fn belongs_to(stream: &str, upstream: &str) -> bool {
    upstream
        .strip_prefix(stream)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

struct Builder<'a> {
    package: &'a str,
    streams: BTreeSet<&'a str>,
    named: BTreeMap<&'a str, BTreeSet<&'a str>>,
    first_use: BTreeMap<&'a str, (u32, u64)>,
    records: RedHatRecords,
}

impl<'a> Builder<'a> {
    fn module_stream<'b>(&self, text: &'b str) -> Option<&'b str> {
        text.strip_prefix(self.package)?.strip_prefix(':')
    }

    fn read_names(&mut self, states: &'a [StateRecord]) {
        for record in states.iter().filter(|record| is_valid_cve_id(&record.cve)) {
            let names = self.named.entry(record.cve.as_str()).or_default();
            names.extend(
                record
                    .affected_packages
                    .iter()
                    .flatten()
                    .map(String::as_str)
                    .filter(|name| name.starts_with(self.package)),
            );
        }
        let mut streams = BTreeSet::new();
        for record in states {
            for name in record.affected_packages.iter().flatten() {
                if let Some((stream, _)) = self
                    .module_stream(name)
                    .and_then(|rest| rest.rsplit_once('-'))
                {
                    streams.insert(stream);
                }
            }
            for state in record.package_state.iter().flatten() {
                if let Some((stream, package)) = self
                    .module_stream(&state.package_name)
                    .and_then(|rest| rest.split_once('/'))
                    && package == self.package
                {
                    streams.insert(stream);
                }
            }
        }
        self.streams = streams.into_iter().filter(|name| is_name(name)).collect();
    }

    fn stream_of(&self, upstream: &str) -> Option<&'a str> {
        self.streams
            .iter()
            .copied()
            .filter(|stream| belongs_to(stream, upstream))
            .max_by_key(|stream| stream.len())
    }

    fn is_confirmed(&self, cve: &str, version: &str, stream: Option<&str>) -> bool {
        self.named.get(cve).is_some_and(|names| {
            names.iter().any(|name| {
                let Some(rest) = name.strip_prefix(self.package) else {
                    return false;
                };
                match stream {
                    Some(stream) => rest
                        .strip_prefix(':')
                        .and_then(|rest| rest.rsplit_once('-'))
                        .is_some_and(|(known, _)| known == stream),
                    None => rest.strip_prefix('-').is_some_and(|known| {
                        rpm::compare(&same_release(known), &same_release(version))
                            == Ordering::Equal
                    }),
                }
            })
        })
    }

    fn fixes(&self, record: &'a FeedRecord) -> Vec<(Channel<'a>, &'a str)> {
        record
            .affected
            .iter()
            .filter_map(|affected| {
                let target = affected.package.as_ref()?;
                (target.name == self.package).then_some(())?;
                Some((channel(&target.ecosystem)?, affected))
            })
            .flat_map(|(channel, affected)| {
                affected
                    .ranges
                    .iter()
                    .filter(|range| range.kind == "ECOSYSTEM")
                    .flat_map(|range| range.events.iter())
                    .filter_map(|event| event.fixed.as_deref())
                    .filter(|version| rpm::is_valid(version))
                    .map(move |version| {
                        (
                            Channel {
                                major: channel.major,
                                extended: channel.extended,
                            },
                            version,
                        )
                    })
            })
            .collect()
    }

    fn note_first_use(&mut self, advisories: &'a [FeedRecord]) {
        for record in advisories {
            let Some(number) = advisory_number(&record.id) else {
                continue;
            };
            for (_, version) in self.fixes(record) {
                self.first_use
                    .entry(version)
                    .and_modify(|known| *known = number.min(*known))
                    .or_insert(number);
            }
        }
    }

    fn statement(&mut self, cve: &str, line: &str) -> Option<&mut Statement> {
        let cves = &mut self.records.cves;
        if cves.len() >= MAX_CVES && !cves.contains_key(cve) {
            return None;
        }
        Some(
            cves.entry(cve.to_owned())
                .or_default()
                .entry(line.to_owned())
                .or_default(),
        )
    }

    fn add_advisory(&mut self, record: &'a FeedRecord) {
        let Some(number) = advisory_number(&record.id) else {
            return;
        };
        for (channel, version) in self.fixes(record) {
            let upstream = rpm::upstream(version);
            let modular = rpm::release(version).contains(MODULE_MARK);
            let stream = if modular {
                let Some(stream) = self.stream_of(upstream) else {
                    continue;
                };
                Some(stream)
            } else {
                None
            };
            let line = line_name(channel.major, self.package, stream);
            let lines = &mut self.records.lines;
            if lines.len() >= MAX_LINES && !lines.contains_key(&line) {
                continue;
            }
            let versions = lines.entry(line.clone()).or_default();
            if versions.len() < MAX_VERSIONS {
                versions.insert(upstream.to_owned());
            }
            let carried_over = modular && self.first_use.get(version) != Some(&number);
            for cve in record.upstream.iter().filter(|id| is_valid_cve_id(id)) {
                let confirmed = self.is_confirmed(cve, version, stream);
                let Some(statement) = self.statement(cve, &line) else {
                    continue;
                };
                if carried_over || !confirmed {
                    statement.unclear = true;
                    continue;
                }
                let fixes = if channel.extended {
                    &mut statement.extended
                } else {
                    &mut statement.fixes
                };
                if fixes.len() < MAX_FIXES {
                    fixes.insert(same_release(rpm::without_epoch(version)));
                }
            }
        }
    }

    fn add_states(&mut self, record: &StateRecord) {
        if !is_valid_cve_id(&record.cve) {
            return;
        }
        for state in record.package_state.iter().flatten() {
            let Some(major) = state
                .product_name
                .strip_prefix(PRODUCT)
                .filter(|major| is_major(major))
            else {
                continue;
            };
            let stream = if state.package_name == self.package {
                None
            } else {
                match self
                    .module_stream(&state.package_name)
                    .and_then(|rest| rest.split_once('/'))
                {
                    Some((stream, package)) if package == self.package && is_name(stream) => {
                        Some(stream)
                    }
                    _ => continue,
                }
            };
            let position = Position::of(&state.fix_state);
            let line = line_name(major, self.package, stream);
            if let Some(statement) = self.statement(&record.cve, &line) {
                statement.position = statement.position.max(Some(position));
            }
        }
    }
}

fn highest<'a>(versions: impl Iterator<Item = &'a String>) -> Option<&'a String> {
    versions.max_by(|left, right| rpm::compare(left, right))
}

impl RedHatRecords {
    pub fn build(package: &str, states: &[StateRecord], advisories: &[FeedRecord]) -> Self {
        let mut builder = Builder {
            package,
            streams: BTreeSet::new(),
            named: BTreeMap::new(),
            first_use: BTreeMap::new(),
            records: Self::default(),
        };
        builder.read_names(states);
        builder.note_first_use(advisories);
        for record in advisories
            .iter()
            .filter(|record| record.withdrawn.is_none())
        {
            builder.add_advisory(record);
        }
        for record in states {
            builder.add_states(record);
        }
        builder.records
    }

    fn ships(versions: &BTreeSet<String>, version: &str) -> bool {
        versions
            .iter()
            .any(|known| rpm::compare_upstream(known, version) == Ordering::Equal)
    }

    pub fn majors(&self, version: &str) -> BTreeSet<&str> {
        self.lines
            .iter()
            .filter(|(_, versions)| Self::ships(versions, version))
            .map(|(line, _)| major_of(line))
            .collect()
    }

    pub fn candidates(&self, version: &str, majors: &BTreeSet<&str>) -> Vec<String> {
        self.lines
            .iter()
            .filter(|(line, versions)| {
                majors.contains(major_of(line)) && Self::ships(versions, version)
            })
            .map(|(line, _)| line.clone())
            .collect()
    }

    fn statement(&self, cve: &str, line: &str) -> Option<&Statement> {
        let statements = self.cves.get(cve)?;
        statements.get(line).or_else(|| {
            let major = major_of(line);
            (!self.lines.contains_key(major))
                .then(|| statements.get(major))
                .flatten()
        })
    }

    fn state(&self, cve: &str, line: &str, version: &str, installation: Installation) -> State {
        let Some(statement) = self.statement(cve, line).filter(|known| !known.unclear) else {
            return State::NoRecord;
        };
        let order = |fix: &String| rpm::compare_upstream(version, fix);
        let all = || statement.fixes.iter().chain(&statement.extended);
        let newest = || {
            let paid = statement.fixes.is_empty();
            Fix {
                fixed: highest(statement.fixes.iter())
                    .or_else(|| highest(all()))
                    .cloned(),
                paid,
                ..Fix::default()
            }
        };
        if all().next().is_some() {
            if all().all(|fix| order(fix) == Ordering::Greater) {
                return if installation.keeps_fixes {
                    State::Fixed(newest())
                } else {
                    State::PerhapsFixed(newest())
                };
            }
            let extended = (!installation.rebuilt).then_some(&statement.extended);
            for (fixes, paid) in [(Some(&statement.fixes), false), (extended, true)] {
                let same = fixes
                    .into_iter()
                    .flatten()
                    .filter(|fix| order(fix) == Ordering::Equal);
                if let Some(fix) = highest(same) {
                    return State::PerhapsFixed(Fix {
                        fixed: Some(fix.clone()),
                        paid,
                        ..Fix::default()
                    });
                }
            }
            let older = statement
                .fixes
                .iter()
                .chain(extended.into_iter().flatten())
                .any(|fix| order(fix) == Ordering::Greater);
            return if older {
                State::PerhapsFixed(newest())
            } else {
                State::Unfixed(newest())
            };
        }
        match statement.position {
            Some(Position::NotAffected) => {
                let latest = self
                    .lines
                    .get(line)
                    .and_then(|versions| highest(versions.iter()));
                match latest {
                    Some(latest) if order(latest) == Ordering::Less => {
                        State::NotAffectedFrom(latest.clone())
                    }
                    Some(_) => State::NotAffected,
                    None => State::NoRecord,
                }
            }
            Some(Position::Unfixed) => State::Unfixed(Fix::default()),
            Some(Position::Unclear) | None => State::NoRecord,
        }
    }

    pub fn judge(
        &self,
        cve: &str,
        lines: &[String],
        version: &str,
        installation: Installation,
    ) -> Option<Judgement> {
        let states: Vec<(String, State)> = lines
            .iter()
            .map(|line| (line.clone(), self.state(cve, line, version, installation)))
            .collect();
        Judgement::from_states(states)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATES: &str = r#"[
        {"CVE":"CVE-2024-38474","affected_packages":["jbcs-httpd24-httpd-0:2.4.57-13.el8jbcs","httpd-0:2.4.53-11.el9_2.8","httpd-0:2.4.57-11.el9_4","httpd:2.4-8100020240712114234.489197e6","httpd-0:2.4.6-99.el7_9.2"],
         "package_state":[{"product_name":"Red Hat Enterprise Linux 10","fix_state":"Not affected","package_name":"httpd","cpe":"cpe:/o:redhat:enterprise_linux:10"},
                          {"product_name":"Red Hat Enterprise Linux 6","fix_state":"Not affected","package_name":"httpd"}]},
        {"CVE":"CVE-2024-27316","affected_packages":["httpd:2.4-8090020240405093943.a75119d5","mod_http2-0:2.0.26-2.el9_4"],
         "package_state":[{"product_name":"Red Hat Enterprise Linux 7","fix_state":"Not affected","package_name":"httpd"},
                          {"product_name":"Red Hat Enterprise Linux 6","fix_state":"Out of support scope","package_name":"httpd"}]},
        {"CVE":"CVE-2022-28330","affected_packages":[],
         "package_state":[{"product_name":"Red Hat Enterprise Linux 7","fix_state":"Not affected","package_name":"httpd"},
                          {"product_name":"Red Hat Enterprise Linux 8","fix_state":"Not affected","package_name":"httpd:2.4/httpd"},
                          {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Not affected","package_name":"httpd"},
                          {"product_name":"Red Hat JBoss Core Services","fix_state":"Affected","package_name":"httpd"}]},
        {"CVE":"CVE-2025-0001","package_state":[{"product_name":"Red Hat Enterprise Linux 7","fix_state":"Will not fix","package_name":"httpd"},
                          {"product_name":"Red Hat Enterprise Linux 8","fix_state":"Not affected","package_name":"httpd"},
                          {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Under investigation","package_name":"httpd"}]},
        {"CVE":"CVE-2025-0002","package_state":[{"product_name":"Red Hat Enterprise Linux 9","fix_state":"Not affected","package_name":"httpd"},
                          {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Affected","package_name":"httpd"}]},
        {"CVE":"CVE-2025-0003","affected_packages":["httpd-0:2.4.62-7.el9_7.3"],"package_state":null},
        {"CVE":"not-a-cve","package_state":[{"product_name":"Red Hat Enterprise Linux 9","fix_state":"Affected","package_name":"httpd"}]}
    ]"#;

    fn advisory(id: &str, cves: &[&str], affected: &[(&str, &str, &str)]) -> FeedRecord {
        let affected: Vec<serde_json::Value> = affected
            .iter()
            .map(|(name, product, fixed)| {
                serde_json::json!({
                    "package": {"name": name, "ecosystem": format!("Red Hat:{product}")},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
                })
            })
            .collect();
        serde_json::from_value(
            serde_json::json!({"id": id, "upstream": cves, "affected": affected}),
        )
        .unwrap()
    }

    fn httpd() -> RedHatRecords {
        let states: Vec<StateRecord> = serde_json::from_str(STATES).unwrap();
        let advisories = [
            advisory(
                "RHSA-2024:4720",
                &["CVE-2024-38474"],
                &[(
                    "httpd",
                    "enterprise_linux:8::appstream",
                    "0:2.4.37-65.module+el8.10.0+22069+b47f5c72.1",
                )],
            ),
            advisory(
                "RHSA-2024:4726",
                &["CVE-2024-38474"],
                &[
                    (
                        "httpd",
                        "enterprise_linux:9::appstream",
                        "0:2.4.57-11.el9_4",
                    ),
                    (
                        "mod_ssl",
                        "enterprise_linux:9::appstream",
                        "1:2.4.57-11.el9_4",
                    ),
                ],
            ),
            advisory(
                "RHSA-2024:4862",
                &["CVE-2024-38474"],
                &[("httpd", "rhel_eus:9.2::appstream", "0:2.4.53-11.el9_2.8")],
            ),
            advisory(
                "RHSA-2024:4943",
                &["CVE-2024-38474"],
                &[("httpd", "rhel_els:7", "0:2.4.6-99.el7_9.2")],
            ),
            advisory(
                "RHSA-2024:5240",
                &["CVE-2024-38474"],
                &[("httpd", "jboss_core_services:1::el9", "0:2.4.99-1.el9jbcs")],
            ),
            advisory(
                "RHSA-2023:9999",
                &["CVE-2023-0001"],
                &[(
                    "httpd",
                    "enterprise_linux:8::appstream",
                    "0:2.4.37-62.module+el8.9.0+19699+7a7a2044",
                )],
            ),
            advisory(
                "RHSA-2024:1786",
                &["CVE-2024-27316"],
                &[(
                    "httpd",
                    "enterprise_linux:8::appstream",
                    "0:2.4.37-62.module+el8.9.0+19699+7a7a2044",
                )],
            ),
            advisory(
                "RHSA-2024:1872",
                &["CVE-2024-27316"],
                &[("httpd", "enterprise_linux:9::appstream", "0:2.4.57-5.el9")],
            ),
            advisory(
                "RHSA-2025:0003",
                &["CVE-2025-0003"],
                &[(
                    "httpd",
                    "enterprise_linux:9::appstream",
                    "0:2.4.62-7.el9_7.3",
                )],
            ),
            advisory(
                "CVE-2025-0003",
                &["CVE-2025-0003"],
                &[("httpd", "enterprise_linux:7", "0:9.9-1.el7")],
            ),
        ];
        RedHatRecords::build("httpd", &states, &advisories)
    }

    const RED_HAT: Installation = Installation {
        rebuilt: false,
        keeps_fixes: true,
    };
    const REBUILD: Installation = Installation {
        rebuilt: true,
        keeps_fixes: true,
    };

    fn fixed(version: &str, paid: bool) -> Fix {
        Fix {
            fixed: Some(version.to_owned()),
            paid,
            ..Fix::default()
        }
    }

    #[test]
    fn a_version_belongs_to_the_releases_that_shipped_it() {
        let records = httpd();
        let lines: Vec<&str> = records.lines.keys().map(String::as_str).collect();
        assert_eq!(lines, ["7", "8 httpd:2.4", "9"]);
        let candidates = |version: &str| records.candidates(version, &records.majors(version));
        assert_eq!(candidates("2.4.6"), ["7"]);
        assert_eq!(candidates("2.4.37"), ["8 httpd:2.4"]);
        assert_eq!(candidates("2.4.53"), ["9"]);
        assert_eq!(candidates("2.4.62"), ["9"]);
        for other in ["2.4.58", "2.4", "2.4.99", "9.9", "2.4.5"] {
            assert!(candidates(other).is_empty(), "{other}");
        }
        assert!(
            records
                .candidates("2.4.37", &BTreeSet::from(["9"]))
                .is_empty()
        );
    }

    #[test]
    fn fixes_and_statements_decide_together() {
        let records = httpd();
        let state = |cve: &str, line: &str, version: &str, installation: Installation| {
            records.state(cve, line, version, installation)
        };
        for (cve, line, version, installation, expected) in [
            (
                "CVE-2024-38474",
                "9",
                "2.4.62",
                RED_HAT,
                State::Fixed(fixed("2.4.57-11.el9_4", false)),
            ),
            (
                "CVE-2024-38474",
                "9",
                "2.4.57",
                REBUILD,
                State::PerhapsFixed(fixed("2.4.57-11.el9_4", false)),
            ),
            (
                "CVE-2024-38474",
                "9",
                "2.4.53",
                RED_HAT,
                State::PerhapsFixed(fixed("2.4.53-11.el9_2.8", true)),
            ),
            (
                "CVE-2024-38474",
                "9",
                "2.4.53",
                REBUILD,
                State::Unfixed(fixed("2.4.57-11.el9_4", false)),
            ),
            (
                "CVE-2024-38474",
                "9",
                "2.4.51",
                RED_HAT,
                State::Unfixed(fixed("2.4.57-11.el9_4", false)),
            ),
            (
                "CVE-2024-38474",
                "8 httpd:2.4",
                "2.4.37",
                REBUILD,
                State::PerhapsFixed(fixed("2.4.37-65.module+el8.10.0+22069+b47f5c72.1", false)),
            ),
            (
                "CVE-2024-38474",
                "7",
                "2.4.6",
                RED_HAT,
                State::PerhapsFixed(fixed("2.4.6-99.el7_9.2", true)),
            ),
            (
                "CVE-2024-38474",
                "7",
                "2.4.6",
                REBUILD,
                State::Unfixed(fixed("2.4.6-99.el7_9.2", true)),
            ),
            ("CVE-2024-27316", "7", "2.4.6", REBUILD, State::NotAffected),
            (
                "CVE-2024-27316",
                "8 httpd:2.4",
                "2.4.37",
                RED_HAT,
                State::NoRecord,
            ),
            ("CVE-2024-27316", "9", "2.4.57", RED_HAT, State::NoRecord),
            (
                "CVE-2022-28330",
                "8 httpd:2.4",
                "2.4.37",
                RED_HAT,
                State::NotAffected,
            ),
            ("CVE-2022-28330", "9", "2.4.62", RED_HAT, State::NotAffected),
            (
                "CVE-2022-28330",
                "9",
                "2.4.57",
                RED_HAT,
                State::NotAffectedFrom("2.4.62".to_owned()),
            ),
            (
                "CVE-2025-0001",
                "7",
                "2.4.6",
                RED_HAT,
                State::Unfixed(Fix::default()),
            ),
            (
                "CVE-2025-0001",
                "8 httpd:2.4",
                "2.4.37",
                RED_HAT,
                State::NotAffected,
            ),
            ("CVE-2025-0001", "9", "2.4.62", RED_HAT, State::NoRecord),
            (
                "CVE-2025-0002",
                "9",
                "2.4.62",
                RED_HAT,
                State::Unfixed(Fix::default()),
            ),
            (
                "CVE-2025-0003",
                "9",
                "2.4.57",
                RED_HAT,
                State::Unfixed(fixed("2.4.62-7.el9_7.3", false)),
            ),
            ("CVE-2025-0003", "7", "2.4.6", RED_HAT, State::NoRecord),
            ("CVE-2099-0001", "9", "2.4.62", RED_HAT, State::NoRecord),
        ] {
            assert_eq!(
                state(cve, line, version, installation),
                expected,
                "{cve} {line} {version}"
            );
        }
        let third_party = Installation {
            rebuilt: true,
            keeps_fixes: false,
        };
        assert_eq!(
            state("CVE-2024-38474", "9", "2.4.62", third_party),
            State::PerhapsFixed(fixed("2.4.57-11.el9_4", false))
        );
        assert_eq!(
            state("CVE-2022-28330", "7", "2.4.6", third_party),
            State::NotAffected
        );
    }

    #[test]
    fn a_version_between_two_fixes_is_only_certain_for_rebuilds() {
        let states: Vec<StateRecord> = serde_json::from_str(
            r#"[{"CVE":"CVE-2023-0286","affected_packages":["openssl-1:1.1.1c-21.el8_2","openssl-1:1.1.1k-9.el8_7"]}]"#,
        )
        .unwrap();
        let advisories = [
            advisory(
                "RHSA-2023:1",
                &["CVE-2023-0286"],
                &[("openssl", "rhel_aus:8.2::baseos", "1:1.1.1c-21.el8_2")],
            ),
            advisory(
                "RHSA-2023:2",
                &["CVE-2023-0286"],
                &[("openssl", "enterprise_linux:8::baseos", "1:1.1.1k-9.el8_7")],
            ),
        ];
        let records = RedHatRecords::build("openssl", &states, &advisories);
        let state = |installation: Installation| {
            records.state("CVE-2023-0286", "8", "1.1.1g", installation)
        };
        let newest = fixed("1.1.1k-9.el8_7", false);
        assert_eq!(state(RED_HAT), State::PerhapsFixed(newest.clone()));
        assert_eq!(state(REBUILD), State::Unfixed(newest));
    }

    #[test]
    fn a_verdict_needs_every_possible_release() {
        let records = httpd();
        let judge = |cve: &str, lines: &[&str], version: &str| {
            let lines: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
            records
                .judge(cve, &lines, version, RED_HAT)
                .map(|judgement| judgement.verdict)
        };
        use crate::intel::distro::Verdict;
        assert_eq!(
            judge("CVE-2022-28330", &["7"], "2.4.6"),
            Some(Verdict::RuledOut)
        );
        assert_eq!(
            judge("CVE-2022-28330", &["9"], "2.4.57"),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge("CVE-2025-0001", &["8 httpd:2.4", "9"], "2.4.37"),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge("CVE-2025-0001", &["7"], "2.4.6"),
            Some(Verdict::Unpatched)
        );
        assert_eq!(judge("CVE-2025-0001", &["9"], "2.4.62"), None);
        assert_eq!(judge("CVE-2022-28330", &[], "2.4.6"), None);
    }

    #[test]
    fn module_streams_are_kept_apart() {
        let states: Vec<StateRecord> = serde_json::from_str(
            r#"[{"CVE":"CVE-2025-1000","affected_packages":["php:7.4-8100020241101.1ab","php:8.2-8100020250201.2cd","php-0:8.0.30-3.el9_6"],
                 "package_state":[{"product_name":"Red Hat Enterprise Linux 8","fix_state":"Will not fix","package_name":"php:7.2/php"},
                                  {"product_name":"Red Hat Enterprise Linux 8","fix_state":"Not affected","package_name":"php:8.0/php"},
                                  {"product_name":"Red Hat Enterprise Linux 8","fix_state":"Affected","package_name":"php:7.4/php-pear"}]}]"#,
        )
        .unwrap();
        let product = "enterprise_linux:8::appstream";
        let advisories = [
            advisory(
                "RHSA-2025:1",
                &["CVE-2025-1000"],
                &[("php", product, "0:7.4.33-2.module+el8.10.0+22485+4f8b0d3c")],
            ),
            advisory(
                "RHSA-2025:2",
                &["CVE-2025-1000"],
                &[("php", product, "0:8.2.28-1.module+el8.10.0+22960+1b2c3d4e")],
            ),
            advisory(
                "RHSA-2021:3",
                &["CVE-2021-1000"],
                &[("php", product, "0:7.2.24-1.module+el8.2.0+4601+7c76a223")],
            ),
            advisory(
                "RHSA-2021:4",
                &["CVE-2021-1000"],
                &[("php", product, "0:8.0.13-1.module+el8.5.0+13100+aaaaaaaa")],
            ),
            advisory(
                "RHSA-2021:5",
                &["CVE-2021-1000"],
                &[("php", product, "0:5.6.40-1.module+el8.5.0+13100+aaaaaaaa")],
            ),
        ];
        let records = RedHatRecords::build("php", &states, &advisories);
        let lines: Vec<&str> = records.lines.keys().map(String::as_str).collect();
        assert_eq!(lines, ["8 php:7.2", "8 php:7.4", "8 php:8.0", "8 php:8.2"]);
        let state =
            |line: &str, version: &str| records.state("CVE-2025-1000", line, version, RED_HAT);
        assert_eq!(
            state("8 php:7.4", "7.4.33"),
            State::PerhapsFixed(fixed("7.4.33-2.module+el8.10.0+22485+4f8b0d3c", false))
        );
        assert_eq!(state("8 php:7.2", "7.2.24"), State::Unfixed(Fix::default()));
        assert_eq!(state("8 php:8.0", "8.0.13"), State::NotAffected);
        assert!(matches!(
            state("8 php:8.2", "8.2.28"),
            State::PerhapsFixed(_)
        ));
    }

    #[test]
    fn builds_for_other_processors_confirm_a_fix() {
        let states: Vec<StateRecord> = serde_json::from_str(
            r#"[{"CVE":"CVE-2015-3183","affected_packages":["httpd-0:2.4.6-31.ael7b_1.1"]}]"#,
        )
        .unwrap();
        let advisories = [advisory(
            "RHSA-2015:1667",
            &["CVE-2015-3183"],
            &[
                ("httpd", "enterprise_linux:7::server", "0:2.4.6-31.el7_1.1"),
                (
                    "httpd",
                    "enterprise_linux:7::server",
                    "0:2.4.6-31.ael7b_1.1",
                ),
            ],
        )];
        assert_eq!(
            RedHatRecords::build("httpd", &states, &advisories).state(
                "CVE-2015-3183",
                "7",
                "2.4.6",
                RED_HAT
            ),
            State::PerhapsFixed(fixed("2.4.6-31.el7_1.1", false))
        );
    }

    #[test]
    fn unusual_records_are_ignored() {
        for (ecosystem, expected) in [
            ("Red Hat:enterprise_linux:9::appstream", Some(("9", false))),
            ("Red Hat:enterprise_linux:10.2", Some(("10", false))),
            ("Red Hat:rhel_eus:9.4::appstream", Some(("9", true))),
            ("Red Hat:enterprise_linux_eus:10.0", Some(("10", true))),
            ("Red Hat:rhel_els:7", Some(("7", true))),
            ("Red Hat:jboss_core_services:1::el8", None),
            ("Red Hat:rhel_software_collections:3::el7", None),
            ("Red Hat:enterprise_linux", None),
            ("Red Hat:enterprise_linux:", None),
            ("Red Hat:enterprise_linux:x", None),
            ("Red Hat:enterprise_linux:123", None),
            ("AlmaLinux:9", None),
            ("Red Hat", None),
        ] {
            assert_eq!(
                channel(ecosystem).map(|known| (known.major, known.extended)),
                expected,
                "{ecosystem}"
            );
        }
        for (id, expected) in [
            ("RHSA-2024:4720", Some((2024, 4720))),
            ("RHBA-2015:2194", Some((2015, 2194))),
            ("RHEA-2020:1", Some((2020, 1))),
            ("RHSA-2024", None),
            ("ALSA-2024:4720", None),
            ("RHSA-x:1", None),
        ] {
            assert_eq!(advisory_number(id), expected, "{id}");
        }
        let odd = [
            advisory(
                "RHSA-2024:1",
                &["CVE-2024-1"],
                &[("httpd", "enterprise_linux:9", "bad")],
            ),
            advisory(
                "RHSA-2024:2",
                &["nonsense"],
                &[("httpd", "enterprise_linux:9", "0:2.4.57-1.el9")],
            ),
        ];
        let records = RedHatRecords::build("httpd", &[], &odd);
        assert_eq!(records.lines.len(), 1);
        assert!(records.cves.is_empty());
        let mut withdrawn = advisory(
            "RHSA-2024:3",
            &["CVE-2024-1"],
            &[("httpd", "enterprise_linux:9", "0:2.4.57-1.el9")],
        );
        withdrawn.withdrawn = Some("2024-01-01T00:00:00Z".to_owned());
        assert!(
            RedHatRecords::build("httpd", &[], &[withdrawn])
                .lines
                .is_empty()
        );
    }

    #[test]
    fn names_from_the_records_are_checked() {
        for name in ["8.2", "rhel8", "1.0-next", "a_b+c"] {
            assert!(is_name(name), "{name}");
        }
        for name in ["", "a b", "x/y", "<b>", "8:2"] {
            assert!(!is_name(name), "{name}");
        }
        assert!(is_name(&"1".repeat(MAX_NAME_BYTES)));
        assert!(!is_name(&"1".repeat(MAX_NAME_BYTES + 1)));
        let states: Vec<StateRecord> = serde_json::from_str(
            r#"[{"CVE":"CVE-2025-1","package_state":[{"product_name":"Red Hat Enterprise Linux 8","fix_state":"Not affected","package_name":"php:<b>/php"}]}]"#,
        )
        .unwrap();
        assert!(RedHatRecords::build("php", &states, &[]).cves.is_empty());
    }

    #[test]
    fn stored_records_read_back_the_same() {
        let records = httpd();
        let text = serde_json::to_string(&records).unwrap();
        assert_eq!(
            serde_json::from_str::<RedHatRecords>(&text).unwrap(),
            records
        );
    }
}
