use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::intel::nvd::is_valid_cve_id;
use crate::intel::osv::{OsvPackage, OsvRange};
use crate::intel::{cpe, deb, rpm};
use crate::messages;
use crate::report::model::SignalRecord;

const MAX_VERSIONS_PER_RELEASE: usize = 4_096;
const MAX_CVES_PER_PACKAGE: usize = 20_000;
const MAX_ADVISORIES: usize = 10_000;
const MAX_CVES_PER_ADVISORY: usize = 500;
const MAX_RELEASES: usize = 64;
const TRACKED_SHARE: usize = 20;
const DATE_CHARS: usize = 10;
const ELLIPSIS: char = '…';
const MARIADB_MARK: &str = "MariaDB-";
const WEB_SERVER_MARK: &str = "Apache/";
const FIPS_BUILD: &str = "-fips";
const OLD_RED_HAT: &str = "red hat";
const OLD_RED_HAT_SERVERS: &str = "2.2.";
const RED_HAT_VENDORS: [&str; 7] = [
    "redhat",
    "centos",
    "fedoraproject",
    "rocky",
    "rockylinux",
    "resf",
    "almalinux",
];
const OFFICIAL_REVISION: &str = r"^\d[\d.]*(?:(?:ubuntu|build)[\d.]+)?(?:~\d\d\.\d\d(?:\.\d+)*)?(?:\+esm\d+)?$|^\d[\d.]*(?:[+~]deb\d+u\d+)*$";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    Debian,
    Ubuntu,
    RedHat,
    CentOs,
    CentOsStream,
    Rocky,
    Alma,
}

const SERVER_MARKS: [(&str, Family); 7] = [
    ("red hat", Family::RedHat),
    ("red hat enterprise linux", Family::RedHat),
    ("centos", Family::CentOs),
    ("centos stream", Family::CentOsStream),
    ("rocky linux", Family::Rocky),
    ("rocky", Family::Rocky),
    ("almalinux", Family::Alma),
];

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Self::Debian => "Debian",
            Self::Ubuntu => "Ubuntu",
            Self::RedHat => "Red Hat Enterprise Linux",
            Self::CentOs => "CentOS",
            Self::CentOsStream => "CentOS Stream",
            Self::Rocky => "Rocky Linux",
            Self::Alma => "AlmaLinux",
        }
    }

    pub fn publisher(self) -> Self {
        match self {
            Self::Debian | Self::Ubuntu => self,
            Self::RedHat | Self::CentOs | Self::CentOsStream | Self::Rocky | Self::Alma => {
                Self::RedHat
            }
        }
    }

    pub fn is_rebuilt(self) -> bool {
        self != Self::RedHat && self.publisher() == Self::RedHat
    }

    pub fn paid_channel(self) -> &'static str {
        if self == Self::Ubuntu {
            messages::UBUNTU_PRO
        } else {
            messages::EXTENDED_SUPPORT
        }
    }

    pub fn compare_versions(self, left: &str, right: &str) -> Ordering {
        if self.publisher() == Self::RedHat {
            rpm::compare(left, right)
        } else {
            deb::compare(left, right)
        }
    }

    fn of(text: &str) -> Option<Self> {
        let lowered = text.to_ascii_lowercase();
        if lowered.contains("ubuntu") {
            Some(Self::Ubuntu)
        } else if lowered.contains("debian") || deb_release(&lowered).is_some() {
            Some(Self::Debian)
        } else {
            None
        }
    }

    fn runs_on(self, vendor: &str) -> bool {
        vendor == "linux"
            || match self {
                Self::Debian => vendor == "debian",
                Self::Ubuntu => vendor == "canonical",
                Self::RedHat | Self::CentOs | Self::CentOsStream | Self::Rocky | Self::Alma => {
                    RED_HAT_VENDORS.contains(&vendor)
                }
            }
    }

    pub fn excluded_by(self, conditions: &[String]) -> bool {
        !conditions.is_empty()
            && conditions.iter().all(|condition| {
                cpe::parse(condition)
                    .is_some_and(|system| system.part == "o" && !self.runs_on(&system.vendor))
            })
    }

    fn record_prefix(self) -> &'static str {
        match self {
            Self::Ubuntu => "UBUNTU-",
            _ => "DEBIAN-",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub family: Family,
    pub installed: Option<String>,
    pub web_server: Option<String>,
}

fn official(revision: &str) -> bool {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(OFFICIAL_REVISION).ok())
        .as_ref()
        .is_some_and(|pattern| pattern.is_match(revision))
}

fn deb_release(text: &str) -> Option<&str> {
    text.rmatch_indices("deb").find_map(|(index, mark)| {
        let digits = text.get(index.saturating_add(mark.len())..)?;
        let end = digits.find(|ch: char| !ch.is_ascii_digit())?;
        (end > 0 && digits.get(end..)?.starts_with('u')).then(|| digits.get(..end))?
    })
}

fn package_text<'a>(evidence: &'a str, version: &str) -> Option<&'a str> {
    evidence.match_indices(version).find_map(|(index, _)| {
        let before = evidence.get(..index)?;
        (before.ends_with('/') || before.ends_with("/v")).then_some(())?;
        let rest = evidence.get(index..)?;
        let end = rest
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-' | '~')))
            .unwrap_or(rest.len());
        let word = rest.get(..end)?;
        if rest.get(end..)?.starts_with(ELLIPSIS) {
            return None;
        }
        let tail = word.get(version.len()..)?;
        (tail.is_empty() || tail.starts_with('-')).then_some(word)
    })
}

pub fn comment_after<'a>(text: &'a str, version: &str) -> Option<&'a str> {
    let word = package_text(text, version)?;
    let (_, rest) = text.split_once(word)?;
    let (gap, rest) = rest.split_once('(')?;
    gap.trim().is_empty().then_some(())?;
    rest.split_once(')').map(|(comment, _)| comment)
}

pub fn after_version<'a>(text: &'a str, version: &str) -> Option<&'a str> {
    let part_of_number = |ch: char| ch.is_ascii_alphanumeric() || ch == '.';
    text.rmatch_indices(version).find_map(|(index, _)| {
        let before = text.get(..index)?;
        let after = text.get(index.checked_add(version.len())?..)?;
        (!version.is_empty()
            && !before.ends_with(part_of_number)
            && !after.starts_with(part_of_number))
        .then_some(after)
    })
}

enum Shown {
    Nothing,
    Foreign,
    Package(Family, Option<String>),
    Server(Family, String),
}

fn server_mark(text: &str) -> Option<(Family, &str)> {
    text.match_indices(WEB_SERVER_MARK)
        .find_map(|(index, mark)| {
            let rest = text.get(index.checked_add(mark.len())?..)?;
            let end = rest.find(|ch: char| !ch.is_ascii_digit() && ch != '.')?;
            let (version, rest) = rest.split_at_checked(end)?;
            let (name, _) = rest.strip_prefix(" (")?.split_once(')')?;
            let (label, family) = SERVER_MARKS
                .into_iter()
                .find(|(label, _)| label.eq_ignore_ascii_case(name))?;
            let plausible = label != OLD_RED_HAT || version.starts_with(OLD_RED_HAT_SERVERS);
            (plausible && !version.is_empty()).then_some((family, version))
        })
}

fn shown_with_server(signal: &SignalRecord, version: &str) -> Option<Shown> {
    let evidence = signal.evidence.as_str();
    let (family, server) = server_mark(evidence)?;
    if signal.kind == "body" && server != version {
        return Some(Shown::Nothing);
    }
    let tail = package_text(evidence, version)?.get(version.len()..)?;
    Some(if tail.is_empty() || tail == FIPS_BUILD {
        Shown::Server(family, server.to_owned())
    } else {
        Shown::Foreign
    })
}

fn shown_in_response(signal: &SignalRecord, version: &str) -> Shown {
    if let Some(shown) = shown_with_server(signal, version) {
        return shown;
    }
    let evidence = signal.evidence.as_str();
    let Some(word) = package_text(evidence, version) else {
        return Shown::Nothing;
    };
    let revision = word
        .get(version.len()..)
        .and_then(|tail| tail.strip_prefix('-'));
    if revision.is_some_and(|text| !official(text)) {
        return Shown::Foreign;
    }
    let shown = if signal.kind == "body" {
        comment_after(evidence, version).unwrap_or_default()
    } else {
        evidence
    };
    revision
        .and_then(Family::of)
        .or_else(|| Family::of(shown))
        .map_or(Shown::Nothing, |family| {
            Shown::Package(family, revision.map(|_| word.to_owned()))
        })
}

fn shown_in_greeting(evidence: &str, version: &str) -> Shown {
    let Some(rest) = after_version(evidence, version) else {
        return Shown::Nothing;
    };
    let package = |family: Family, revision: &str| {
        if official(revision) {
            Shown::Package(family, Some(format!("{version}-{revision}")))
        } else {
            Shown::Foreign
        }
    };
    if let Some(tail) = rest.strip_prefix('-') {
        let word = tail.split_whitespace().next().unwrap_or_default();
        let revision = word.strip_prefix(MARIADB_MARK).unwrap_or(word);
        if revision.is_empty() || word == MARIADB_MARK.trim_end_matches('-') {
            return Shown::Nothing;
        }
        return match Family::of(revision) {
            Some(family) => package(family, revision),
            None if official(revision) => Shown::Nothing,
            None => Shown::Foreign,
        };
    }
    let mut words = rest.split_whitespace();
    let mut word = words.next().unwrap_or_default();
    if word == "Server" {
        word = words.next().unwrap_or_default();
    }
    let name = word.trim_matches(['(', ')']);
    for family in [Family::Debian, Family::Ubuntu] {
        match name.strip_prefix(family.name()) {
            Some("") => return Shown::Package(family, None),
            Some(tail) if tail.starts_with('/') => return Shown::Package(family, None),
            Some(tail) => {
                return tail
                    .strip_prefix('-')
                    .map_or(Shown::Nothing, |revision| package(family, revision));
            }
            None => {}
        }
    }
    Shown::Nothing
}

pub fn identify(version: &str, signals: &[SignalRecord]) -> Option<Banner> {
    let mut found: Option<Banner> = None;
    for signal in signals {
        let shown = match signal.kind.as_str() {
            "header" | "body" => shown_in_response(signal, version),
            "greeting" => shown_in_greeting(signal.evidence.as_str(), version),
            _ => Shown::Nothing,
        };
        let banner = match shown {
            Shown::Nothing => continue,
            Shown::Foreign => return None,
            Shown::Package(family, installed) => Banner {
                family,
                installed,
                web_server: None,
            },
            Shown::Server(family, server) => Banner {
                family,
                installed: None,
                web_server: Some(server),
            },
        };
        match &mut found {
            None => found = Some(banner),
            Some(known)
                if known.family != banner.family || known.web_server != banner.web_server =>
            {
                return None;
            }
            Some(known) => {
                if known.installed.is_none() {
                    known.installed = banner.installed;
                } else if banner.installed.is_some() && known.installed != banner.installed {
                    return None;
                }
            }
        }
    }
    found
}

#[derive(Debug, Default, Deserialize)]
pub struct FeedRecord {
    pub id: String,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub upstream: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub related: Vec<String>,
    #[serde(default)]
    pub affected: Vec<FeedAffected>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FeedAffected {
    #[serde(default)]
    pub package: Option<OsvPackage>,
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub ecosystem_specific: Option<FeedDetails>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FeedDetails {
    #[serde(default)]
    pub urgency: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fix {
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub paid: bool,
    #[serde(default)]
    pub unimportant: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disputed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub tracked_until: Option<String>,
    #[serde(default)]
    pub versions: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CveRecord {
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub tracked: bool,
    #[serde(default)]
    pub releases: BTreeMap<String, Fix>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unclear: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRecords {
    #[serde(default)]
    pub releases: BTreeMap<String, Release>,
    #[serde(default)]
    pub cves: BTreeMap<String, CveRecord>,
}

struct Channel {
    release: String,
    paid: bool,
    long_term: bool,
}

fn channel(family: Family, ecosystem: &str) -> Option<Channel> {
    let rest = ecosystem.strip_prefix(family.name())?.strip_prefix(':')?;
    let (paid, rest) = match rest.strip_prefix("Pro:") {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let (release, long_term) = match rest.strip_suffix(":LTS") {
        Some(release) => (release, true),
        None => (rest, family == Family::Debian),
    };
    let valid = release.len() <= 8
        && release.starts_with(|ch: char| ch.is_ascii_digit())
        && release
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    valid.then(|| Channel {
        release: release.to_owned(),
        paid,
        long_term,
    })
}

fn newest<'a>(versions: impl Iterator<Item = &'a String>) -> Option<&'a String> {
    versions.max_by(|left, right| deb::compare(left, right))
}

fn fix_of(affected: &FeedAffected, paid: bool) -> Option<Fix> {
    let mut fixed: Option<String> = None;
    let mut open = false;
    for range in affected
        .ranges
        .iter()
        .filter(|range| range.kind == "ECOSYSTEM")
    {
        let mut started = false;
        let mut closed = false;
        for event in &range.events {
            if event
                .introduced
                .as_deref()
                .is_some_and(|value| value != "0")
                || event.last_affected.is_some()
                || event.limit.is_some()
            {
                return None;
            }
            started |= event.introduced.is_some();
            if let Some(version) = &event.fixed {
                if !deb::is_valid(version) {
                    return None;
                }
                closed = true;
                if fixed
                    .as_ref()
                    .is_none_or(|known| deb::compare(version, known) == Ordering::Greater)
                {
                    fixed = Some(version.clone());
                }
            }
        }
        open |= started && !closed;
    }
    if fixed.is_none() && !open {
        return None;
    }
    Some(Fix {
        fixed: if open { None } else { fixed },
        paid,
        unimportant: affected
            .ecosystem_specific
            .as_ref()
            .and_then(|details| details.urgency.as_deref())
            == Some("unimportant"),
        disputed: false,
    })
}

fn day(published: Option<&str>) -> String {
    published
        .and_then(|text| text.get(..DATE_CHARS))
        .filter(|text| {
            text.bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-')
        })
        .unwrap_or_default()
        .to_owned()
}

fn prefer(current: &mut Fix, other: Fix) {
    let replace = match (current.paid, other.paid) {
        (true, false) => true,
        (false, true) => false,
        _ => match (&current.fixed, &other.fixed) {
            (Some(known), Some(new)) => deb::compare(new, known) == Ordering::Greater,
            _ => other.fixed.is_none(),
        },
    };
    if replace {
        *current = other;
    }
}

struct Advisory {
    cves: BTreeSet<String>,
    release: String,
    fix: Fix,
}

#[derive(Default)]
struct RecordBuilder {
    records: PackageRecords,
    first_versions: BTreeMap<String, BTreeMap<String, usize>>,
    listed: BTreeMap<String, (usize, String)>,
    advisories: Vec<Advisory>,
}

impl RecordBuilder {
    fn note_versions(&mut self, name: &str, affected: &FeedAffected) {
        let release = self.records.releases.entry(name.to_owned()).or_default();
        let known = || {
            affected
                .versions
                .iter()
                .filter(|version| deb::is_valid(version))
        };
        if let Some(first) = known().min_by(|left, right| deb::compare(left, right)) {
            let count = self
                .first_versions
                .entry(name.to_owned())
                .or_default()
                .entry(first.clone())
                .or_default();
            *count = count.saturating_add(1);
        }
        for version in known() {
            if release.versions.len() < MAX_VERSIONS_PER_RELEASE {
                release.versions.insert(version.clone());
            }
        }
    }

    fn set_fix(&mut self, id: &str, release: &str, fix: Option<Fix>) -> Option<&mut CveRecord> {
        let cves = &mut self.records.cves;
        if cves.len() >= MAX_CVES_PER_PACKAGE && !cves.contains_key(id) {
            return None;
        }
        let entry = cves.entry(id.to_owned()).or_default();
        let release = release.to_owned();
        match fix {
            None => {
                entry.unclear.insert(release);
            }
            Some(fix) => match entry.releases.entry(release) {
                Entry::Vacant(slot) => {
                    slot.insert(fix);
                }
                Entry::Occupied(mut known) => prefer(known.get_mut(), fix),
            },
        }
        Some(entry)
    }

    fn add(&mut self, family: Family, package: &str, record: &FeedRecord) {
        let published = day(record.published.as_deref());
        let own_id = record
            .id
            .strip_prefix(family.record_prefix())
            .filter(|id| is_valid_cve_id(id));
        let named: BTreeSet<String> = [&record.upstream, &record.aliases, &record.related]
            .into_iter()
            .flatten()
            .map(|id| id.strip_prefix(family.record_prefix()).unwrap_or(id))
            .filter(|id| is_valid_cve_id(id))
            .take(MAX_CVES_PER_ADVISORY)
            .map(str::to_owned)
            .collect();
        let mut long_term = BTreeSet::new();
        for affected in &record.affected {
            let Some(channel) = affected
                .package
                .as_ref()
                .filter(|target| target.name == package)
                .and_then(|target| channel(family, &target.ecosystem))
            else {
                continue;
            };
            let releases = &self.records.releases;
            if releases.len() >= MAX_RELEASES && !releases.contains_key(&channel.release) {
                continue;
            }
            self.note_versions(&channel.release, affected);
            let fix = fix_of(affected, channel.paid);
            if let Some(version) = fix.as_ref().and_then(|fix| fix.fixed.as_ref())
                && let Some(release) = self.records.releases.get_mut(&channel.release)
            {
                release.versions.insert(version.clone());
            }
            if let Some(id) = own_id {
                if let Some(entry) = self.set_fix(id, &channel.release, fix) {
                    entry.published.clone_from(&published);
                    entry.tracked = true;
                }
                if channel.long_term {
                    long_term.insert(channel.release);
                }
                continue;
            }
            let Some(fix) = fix else {
                continue;
            };
            if !named.is_empty() && self.advisories.len() < MAX_ADVISORIES {
                self.advisories.push(Advisory {
                    cves: named.clone(),
                    release: channel.release,
                    fix,
                });
            }
        }
        for release in long_term {
            let entry = self.listed.entry(release).or_default();
            entry.0 = entry.0.saturating_add(1);
            if published > entry.1 {
                entry.1.clone_from(&published);
            }
        }
    }

    fn apply_advisories(&mut self) {
        let own: BTreeMap<String, BTreeMap<String, Option<String>>> = self
            .records
            .cves
            .iter()
            .map(|(id, record)| {
                let fixes = record
                    .releases
                    .iter()
                    .map(|(release, fix)| (release.clone(), fix.fixed.clone()))
                    .chain(record.unclear.iter().map(|release| (release.clone(), None)))
                    .collect();
                (id.clone(), fixes)
            })
            .collect();
        let covered: BTreeSet<&String> = own.values().flat_map(BTreeMap::keys).collect();
        for advisory in std::mem::take(&mut self.advisories) {
            let known = |id: &String| own.get(id).and_then(|fixes| fixes.get(&advisory.release));
            let disputed = covered.contains(&advisory.release);
            if disputed
                && advisory
                    .cves
                    .iter()
                    .any(|id| known(id).is_some_and(|fixed| *fixed == advisory.fix.fixed))
            {
                continue;
            }
            for id in advisory.cves.iter().filter(|id| known(id).is_none()) {
                let fix = Fix {
                    disputed,
                    ..advisory.fix.clone()
                };
                self.set_fix(id, &advisory.release, Some(fix));
            }
        }
    }

    fn finish(mut self) -> PackageRecords {
        let tracked = self.records.cves.len();
        self.apply_advisories();
        for (name, release) in &mut self.records.releases {
            release.base = self.first_versions.remove(name).and_then(|counts| {
                counts
                    .into_iter()
                    .max_by(|left, right| {
                        left.1
                            .cmp(&right.1)
                            .then_with(|| deb::compare(&left.0, &right.0))
                    })
                    .map(|(version, _)| version)
            });
            release.tracked_until = self
                .listed
                .remove(name)
                .filter(|(count, _)| count.saturating_mul(TRACKED_SHARE) >= tracked)
                .map(|(_, until)| until);
        }
        self.records
    }
}

impl PackageRecords {
    pub fn build(family: Family, package: &str, feed: &[FeedRecord]) -> Self {
        let mut builder = RecordBuilder::default();
        for record in feed.iter().filter(|record| record.withdrawn.is_none()) {
            builder.add(family, package, record);
        }
        builder.finish()
    }

    pub fn package_version(&self, shown: &str) -> Option<String> {
        if shown.contains(':') {
            return Some(shown.to_owned());
        }
        let known = || {
            self.releases
                .values()
                .flat_map(|release| release.versions.iter())
        };
        let candidates: BTreeSet<String> = known()
            .filter_map(|version| deb::adopt_prefix(shown, version))
            .collect();
        if let Some(exact) = candidates
            .iter()
            .find(|candidate| candidate.rsplit(':').next() == Some(shown))
        {
            return Some(exact.clone());
        }
        if candidates.len() == 1 {
            return candidates.into_iter().next();
        }
        let epochs: BTreeSet<Option<&str>> = known()
            .map(|version| version.split_once(':').map(|(epoch, _)| epoch))
            .collect();
        match (epochs.len(), epochs.first()) {
            (0, _) | (1, Some(None)) => Some(shown.to_owned()),
            (1, Some(Some(epoch))) => Some(format!("{epoch}:{shown}")),
            _ => None,
        }
    }

    fn tracked_on(&self, release: &str, day: &str) -> bool {
        !day.is_empty()
            && self
                .releases
                .get(release)
                .and_then(|release| release.tracked_until.as_deref())
                .is_some_and(|until| day <= until)
    }

    fn ships(&self, family: Family, name: &str, release: &Release, version: &str) -> bool {
        let same = |package: &String| deb::compare_upstream(version, package) == Ordering::Equal;
        if family == Family::Ubuntu {
            return newest(release.versions.iter()).is_some_and(same);
        }
        release.base.as_ref().is_some_and(same)
            || self
                .releases
                .values()
                .flat_map(|other| other.versions.iter())
                .any(|package| deb_release(package) == Some(name) && same(package))
    }

    pub fn candidates(&self, banner: &Banner, version: &str) -> Vec<&str> {
        if let Some(installed) = &banner.installed {
            let marked = deb_release(installed).filter(|_| banner.family == Family::Debian);
            let exact: Vec<&str> = self
                .releases
                .iter()
                .filter(|(name, release)| match marked {
                    Some(marked) => marked == name.as_str(),
                    None => release.versions.contains(installed),
                })
                .map(|(name, _)| name.as_str())
                .collect();
            if !exact.is_empty() {
                return exact;
            }
        }
        self.releases
            .iter()
            .filter(|(name, release)| self.ships(banner.family, name, release, version))
            .map(|(name, _)| name.as_str())
            .collect()
    }

    fn state(
        &self,
        record: &CveRecord,
        published: &str,
        release: &str,
        version: &str,
        installed: Option<&str>,
    ) -> State {
        if record.unclear.contains(release) {
            return State::NoRecord;
        }
        let Some(fix) = record.releases.get(release) else {
            return if record.tracked && self.tracked_on(release, &record.published) {
                State::NotAffected
            } else if !record.tracked && self.tracked_on(release, published) {
                State::NotListed
            } else {
                State::NoRecord
            };
        };
        let order = match (&fix.fixed, installed) {
            (None, _) => Ordering::Less,
            (Some(fixed), Some(installed)) => deb::compare(installed, fixed),
            (Some(fixed), None) => deb::compare_upstream(version, fixed),
        };
        match (order, installed) {
            (Ordering::Less, _) if !fix.disputed => State::Unfixed(fix.clone()),
            (Ordering::Less, _) | (Ordering::Equal, None) => State::PerhapsFixed(fix.clone()),
            _ => State::Fixed(fix.clone()),
        }
    }

    pub fn judge(
        &self,
        cve: &str,
        published: Option<&str>,
        releases: &[impl AsRef<str>],
        version: &str,
        installed: Option<&str>,
    ) -> Option<Judgement> {
        if releases.is_empty() {
            return None;
        }
        let published = day(published);
        let Some(record) = self.cves.get(cve).filter(|record| {
            record.tracked
                || releases
                    .iter()
                    .any(|release| record.releases.contains_key(release.as_ref()))
        }) else {
            return releases
                .iter()
                .all(|release| self.tracked_on(release.as_ref(), &published))
                .then(|| Judgement {
                    verdict: Verdict::NotListed,
                    releases: Vec::new(),
                });
        };
        let states: Vec<(String, State)> = releases
            .iter()
            .map(AsRef::as_ref)
            .map(|release| {
                (
                    release.to_owned(),
                    self.state(record, &published, release, version, installed),
                )
            })
            .collect();
        Judgement::from_states(states)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Unfixed(Fix),
    PerhapsFixed(Fix),
    Fixed(Fix),
    NotAffected,
    NotAffectedFrom(String),
    NotListed,
    NoRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Unpatched,
    Undetermined,
    NotListed,
    RuledOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    pub verdict: Verdict,
    pub releases: Vec<(String, State)>,
}

impl Judgement {
    pub fn from_states(releases: Vec<(String, State)>) -> Option<Self> {
        let any = |test: fn(&State) -> bool| releases.iter().any(|(_, state)| test(state));
        let unfixed = any(|state| matches!(state, State::Unfixed(_)));
        let cleared = any(|state| matches!(state, State::Fixed(_) | State::NotAffected));
        let perhaps =
            any(|state| matches!(state, State::PerhapsFixed(_) | State::NotAffectedFrom(_)));
        let unlisted = any(|state| matches!(state, State::NotListed));
        let unknown = any(|state| matches!(state, State::NoRecord));
        let verdict = if !(perhaps || unfixed || cleared) {
            return None;
        } else if unfixed && !(perhaps || cleared || unlisted) {
            Verdict::Unpatched
        } else if cleared && !(perhaps || unfixed || unlisted || unknown) {
            Verdict::RuledOut
        } else {
            Verdict::Undetermined
        };
        Some(Self { verdict, releases })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sanitize::SafeText;

    fn signal(kind: &str, evidence: &str) -> SignalRecord {
        SignalRecord {
            kind: kind.to_owned(),
            url: SafeText::from_trusted("http://example.test/"),
            evidence: SafeText::from_untrusted(evidence),
        }
    }

    fn banner(family: Family, installed: Option<&str>) -> Banner {
        Banner {
            family,
            installed: installed.map(str::to_owned),
            web_server: None,
        }
    }

    #[test]
    fn banners_name_the_distribution_and_the_installed_package() {
        let ubuntu = |installed| Some(banner(Family::Ubuntu, installed));
        let debian = |installed| Some(banner(Family::Debian, installed));
        for (version, evidence, expected) in [
            ("2.4.52", "Server: Apache/2.4.52 (Ubuntu)", ubuntu(None)),
            ("2.4.62", "Server: Apache/2.4.62 (Debian)", debian(None)),
            (
                "3.0.2",
                "Server: Apache/2.4.52 (Ubuntu) OpenSSL/3.0.2",
                ubuntu(None),
            ),
            (
                "5.34.0",
                "Server: Apache/2.4.52 (Ubuntu) Perl/v5.34.0",
                ubuntu(None),
            ),
            (
                "8.1.2",
                "X-Powered-By: PHP/8.1.2-1ubuntu2.14",
                ubuntu(Some("8.1.2-1ubuntu2.14")),
            ),
            (
                "7.2.24",
                "X-Powered-By: PHP/7.2.24-0ubuntu0.18.04.17+esm6",
                ubuntu(Some("7.2.24-0ubuntu0.18.04.17+esm6")),
            ),
            (
                "7.3.31",
                "X-Powered-By: PHP/7.3.31-1~deb10u5",
                debian(Some("7.3.31-1~deb10u5")),
            ),
            (
                "8.3.11",
                "X-Powered-By: PHP/8.3.11-1+ubuntu22.04.1+deb.sury.org+1",
                None,
            ),
            (
                "8.2.7",
                "X-Powered-By: PHP/8.2.7-1+0~20230609.42+debian12~1.gbpe1",
                None,
            ),
            (
                "7.4.33",
                "Server: Apache/2.4.52 (Ubuntu) PHP/7.4.33-1~bpo11+1",
                None,
            ),
            ("8.1.2", "X-Powered-By: PHP/8.1.2-1ubuntu2.1…", None),
            ("2.4.5", "Server: Apache/2.4.52 (Ubuntu)", None),
            ("2.4.52", "Server: Apache (Ubuntu)", None),
            ("2.4.58", "Server: Apache/2.4.58 (openSUSE)", None),
            ("1.18.0", "Server: nginx/1.18.0", None),
        ] {
            assert_eq!(
                identify(version, &[signal("header", evidence)]),
                expected,
                "{evidence}"
            );
        }
    }

    #[test]
    fn greetings_name_the_package_and_its_family() {
        let greeting = |version: &str, text: &str| identify(version, &[signal("greeting", text)]);
        let banner = |family: Family, installed: &str| {
            Some(Banner {
                family,
                installed: (!installed.is_empty()).then(|| installed.to_owned()),
                web_server: None,
            })
        };
        for (version, text, expected) in [
            (
                "8.9p1",
                "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
                banner(Family::Ubuntu, "8.9p1-3ubuntu0.10"),
            ),
            (
                "9.2p1",
                "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
                banner(Family::Debian, "9.2p1-2+deb12u3"),
            ),
            (
                "10.0p2",
                "SSH-2.0-OpenSSH_10.0p2 Debian-7",
                banner(Family::Debian, "10.0p2-7"),
            ),
            ("9.2p1", "SSH-2.0-OpenSSH_9.2p1 Debian-1~bpo11+1", None),
            ("8.4p1", "SSH-2.0-OpenSSH_8.4p1 Raspbian-5+deb11u1", None),
            ("9.8", "SSH-2.0-OpenSSH_9.8", None),
            (
                "8.0.36",
                "8.0.36-0ubuntu0.22.04.1",
                banner(Family::Ubuntu, "8.0.36-0ubuntu0.22.04.1"),
            ),
            (
                "10.6.16",
                "5.5.5-10.6.16-MariaDB-0ubuntu0.22.04.1",
                banner(Family::Ubuntu, "10.6.16-0ubuntu0.22.04.1"),
            ),
            (
                "11.8.3",
                "11.8.3-MariaDB-0+deb13u1 from Debian",
                banner(Family::Debian, "11.8.3-0+deb13u1"),
            ),
            ("10.3.39", "5.5.5-10.3.39-MariaDB", None),
            ("10.3.39", "10.3.39-MariaDB-log", None),
            ("10.11.6", "10.11.6-MariaDB-1:10.11.6+maria~ubu2204", None),
            ("5.7.42", "5.7.42-log", None),
            (
                "4.95",
                "220 debian.example.com ESMTP Exim 4.95 Ubuntu Tue, 01 Dec 2026",
                banner(Family::Ubuntu, ""),
            ),
            (
                "4.96",
                "220 ubuntu.example.com ESMTP Exim 4.96 Tue, 01 Dec 2026",
                None,
            ),
            (
                "1.3.5e",
                "220 ProFTPD 1.3.5e Server (Debian) [203.0.113.5]",
                banner(Family::Debian, ""),
            ),
            (
                "3.6.4",
                "220 mail.example.com ESMTP Postfix (3.6.4) (Debian/GNU)",
                None,
            ),
        ] {
            assert_eq!(greeting(version, text), expected, "{text}");
        }
    }

    #[test]
    fn a_banner_version_takes_the_epoch_of_the_package() {
        let records = |versions: &[&str]| PackageRecords {
            releases: BTreeMap::from([(
                "24.04".to_owned(),
                Release {
                    versions: versions.iter().map(|text| (*text).to_owned()).collect(),
                    ..Release::default()
                },
            )]),
            ..PackageRecords::default()
        };
        let epoch = records(&["1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.5"]);
        for (installed, expected) in [
            ("9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.5"),
            ("9.6p1-3ubuntu13.99", "1:9.6p1-3ubuntu13.99"),
            ("2:9.6p1-1", "2:9.6p1-1"),
        ] {
            assert_eq!(epoch.package_version(installed).as_deref(), Some(expected));
        }
        let plain = records(&["8.0.36-0ubuntu0.24.04.1"]);
        assert_eq!(plain.package_version("8.0.1-1").as_deref(), Some("8.0.1-1"));
        let repacked = records(&["1:11.8.6-1", "1:11.8.9+ds-2"]);
        assert_eq!(
            repacked.package_version("11.8.9-0+deb13u1").as_deref(),
            Some("1:11.8.9+ds-0+deb13u1")
        );
        let mixed = records(&["1:2.0-1", "1.0-1"]);
        assert_eq!(mixed.package_version("1.0-1").as_deref(), Some("1.0-1"));
        assert_eq!(mixed.package_version("2.0-1").as_deref(), Some("1:2.0-1"));
        assert_eq!(mixed.package_version("1.5-1"), None);
        assert_eq!(
            records(&[]).package_version("1.5-1").as_deref(),
            Some("1.5-1")
        );
    }

    #[test]
    fn conditions_on_another_system_exclude_a_family() {
        let conditions = |systems: &[&str]| -> Vec<String> {
            systems
                .iter()
                .map(|system| format!("cpe:2.3:{system}:*:*:*:*:*:*:*:*"))
                .collect()
        };
        let alpine = conditions(&["o:alpinelinux:alpine_linux"]);
        assert!(Family::Ubuntu.excluded_by(&alpine) && Family::Debian.excluded_by(&alpine));
        let either = conditions(&["o:microsoft:windows", "o:canonical:ubuntu_linux"]);
        assert!(!Family::Ubuntu.excluded_by(&either));
        assert!(Family::Debian.excluded_by(&either));
        for open in [
            conditions(&["o:linux:linux_kernel"]),
            conditions(&["a:vendor:other_product"]),
            conditions(&["o:microsoft:windows", "a:vendor:other_product"]),
            vec!["and 3 more".to_owned()],
            Vec::new(),
        ] {
            assert!(!Family::Ubuntu.excluded_by(&open), "{open:?}");
        }
    }

    #[test]
    fn the_red_hat_family_is_read_from_the_web_server() {
        let signal = |kind: &str, evidence: &str| SignalRecord {
            kind: kind.to_owned(),
            url: SafeText::from_trusted("https://example.com/"),
            evidence: SafeText::from_untrusted(evidence),
        };
        let centos = "Server: Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16";
        for (version, evidence, expected) in [
            ("2.4.6", centos, Some((Family::CentOs, "2.4.6"))),
            ("1.0.2k", centos, Some((Family::CentOs, "2.4.6"))),
            ("5.4.16", centos, Some((Family::CentOs, "2.4.6"))),
            ("5.4", centos, None),
            (
                "5.16.3",
                "Server: Apache/2.4.6 (CentOS) mod_perl/2.0.11 Perl/v5.16.3",
                Some((Family::CentOs, "2.4.6")),
            ),
            (
                "2.4.37",
                "Server: Apache/2.4.37 (centos)",
                Some((Family::CentOs, "2.4.37")),
            ),
            (
                "2.4.6",
                "Server: Apache/2.4.6 (CentOS) (Release 99.el7.centos.1)",
                Some((Family::CentOs, "2.4.6")),
            ),
            (
                "2.4.62",
                "Server: Apache/2.4.62 (CentOS Stream)",
                Some((Family::CentOsStream, "2.4.62")),
            ),
            (
                "3.5.10",
                "Server: Apache/2.4.62 (Red Hat Enterprise Linux) OpenSSL/3.5.10",
                Some((Family::RedHat, "2.4.62")),
            ),
            (
                "2.2.15",
                "Server: Apache/2.2.15 (Red Hat)",
                Some((Family::RedHat, "2.2.15")),
            ),
            (
                "2.4.57",
                "Server: Apache/2.4.57 (Red Hat) mod_jk/1.2.50",
                None,
            ),
            (
                "2.4.37",
                "Server: Apache/2.4.37 (Rocky Linux) OpenSSL/1.1.1k",
                Some((Family::Rocky, "2.4.37")),
            ),
            (
                "2.4.37",
                "Server: Apache/2.4.37 (rocky)",
                Some((Family::Rocky, "2.4.37")),
            ),
            (
                "2.4.62",
                "Server: Apache/2.4.62 (AlmaLinux)",
                Some((Family::Alma, "2.4.62")),
            ),
            (
                "7.4.33",
                "Server: Apache/2.4.6 (CentOS) PHP/7.4.33-rc1",
                None,
            ),
            ("2.4.6", "Server: Apache/2.4.6 () PHP/5.4.16", None),
            ("2.4.58", "Server: Apache/2.4.58 (Amazon Linux)", None),
            ("2.4.58", "Server: Apache/2.4.58 (Fedora Linux)", None),
            ("2.4.6", "Server: Apache/2.4.6 (CentOS", None),
            ("2.4.6", "Server: Apache/ (CentOS) x/2.4.6", None),
        ] {
            assert_eq!(
                identify(version, &[signal("header", evidence)])
                    .map(|found| (found.family, found.web_server)),
                expected.map(|(family, server)| (family, Some(server.to_owned()))),
                "{version} {evidence}"
            );
        }
        let page = signal(
            "body",
            "Apache/2.4.6 (CentOS) Server at example.com Port 443",
        );
        let powered = signal("header", "X-Powered-By: PHP/5.4.16");
        let found = |version: &str, signals: &[SignalRecord]| {
            identify(version, signals).map(|banner| banner.family)
        };
        assert_eq!(
            found("2.4.6", std::slice::from_ref(&page)),
            Some(Family::CentOs)
        );
        assert_eq!(
            found("2.4.6", &[page.clone(), signal("header", centos)]),
            Some(Family::CentOs)
        );
        assert_eq!(found("5.4.16", std::slice::from_ref(&powered)), None);
        assert_eq!(
            found("5.4.16", &[powered, signal("header", centos)]),
            Some(Family::CentOs)
        );
        assert_eq!(
            found(
                "2.4.6",
                &[
                    page.clone(),
                    signal("header", "Server: Apache/2.4.6 (Rocky Linux)")
                ]
            ),
            None
        );
        assert_eq!(
            found(
                "2.4.6",
                &[page, signal("header", "Server: Apache/2.4.6 (Ubuntu)")]
            ),
            None
        );
        for family in [
            Family::RedHat,
            Family::CentOs,
            Family::CentOsStream,
            Family::Rocky,
            Family::Alma,
        ] {
            assert_eq!(family.publisher(), Family::RedHat);
            assert_eq!(family.is_rebuilt(), family != Family::RedHat);
        }
        assert!(!Family::Debian.is_rebuilt());
        assert_eq!(
            Family::Rocky.compare_versions("2.4.57-11.el9_4", "2.4.57-8.el9"),
            Ordering::Greater
        );
    }

    #[test]
    fn a_host_name_in_a_page_is_not_a_distribution() {
        let page = |comment: &str| {
            format!(
                "<address>Apache/2.4.57{comment} Server at ubuntu.example.test Port 80</address>"
            )
        };
        assert_eq!(
            identify("2.4.57", &[signal("body", &page(" (Debian)"))]),
            Some(banner(Family::Debian, None))
        );
        assert_eq!(identify("2.4.57", &[signal("body", &page(""))]), None);
        assert_eq!(
            identify("2.4.57", &[signal("script_src", "/2.4.57 (Ubuntu)")]),
            None
        );
        assert_eq!(
            comment_after("nginx/1.18.0 (Ubuntu)", "1.18.0"),
            Some("Ubuntu")
        );
        assert_eq!(comment_after("nginx/1.18.0 on (Ubuntu)", "1.18.0"), None);
    }

    #[test]
    fn contradicting_banners_are_not_trusted() {
        let header = |text: &str| signal("header", text);
        let plain = header("Server: PHP/8.1.2 (Ubuntu)");
        let exact = header("X-Powered-By: PHP/8.1.2-1ubuntu2.14");
        let expected = Some(banner(Family::Ubuntu, Some("8.1.2-1ubuntu2.14")));
        assert_eq!(identify("8.1.2", &[plain.clone(), exact.clone()]), expected);
        assert_eq!(identify("8.1.2", &[exact.clone(), plain]), expected);
        for other in [
            "Server: PHP/8.1.2 (Debian)",
            "X-Powered-By: PHP/8.1.2-1ubuntu2.15",
        ] {
            assert_eq!(identify("8.1.2", &[exact.clone(), header(other)]), None);
        }
    }

    const UBUNTU: &str = r#"[
        {"id":"UBUNTU-CVE-2024-0001","published":"2024-01-01T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.0-1ubuntu1.4"}]}],"versions":["1.1.0-1","1.2.0-1ubuntu1","1.2.0-1ubuntu1.3"]},
            {"package":{"name":"demo","ecosystem":"Ubuntu:Pro:18.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.0-1ubuntu1+esm2"}]}],"versions":["1.0.0-1ubuntu1"]},
            {"package":{"name":"demo","ecosystem":"Ubuntu:Pro:FIPS:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["9.9.9-1"]},
            {"package":{"name":"other","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["8.8.8-1"]},
            {"package":{"name":"demo","ecosystem":"Ubuntu:25.10"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["1.5.0-1"]}
        ]},
        {"id":"UBUNTU-CVE-2024-0002","published":"2024-02-01T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Ubuntu:Pro:18.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":[]}
        ]},
        {"id":"UBUNTU-CVE-2024-0003","published":"2024-03-01T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.3.0-1ubuntu0.1"}]}],"versions":[]}
        ]},
        {"id":"UBUNTU-CVE-2024-0009","published":"2024-09-01T00:00:00Z","withdrawn":"2024-09-02T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}
        ]}
    ]"#;

    fn records(family: Family, feed: &str) -> PackageRecords {
        PackageRecords::build(
            family,
            "demo",
            &serde_json::from_str::<Vec<FeedRecord>>(feed).unwrap(),
        )
    }

    fn verdict(
        records: &PackageRecords,
        cve: &str,
        published: &str,
        releases: &[&str],
        version: &str,
        installed: Option<&str>,
    ) -> Option<Verdict> {
        records
            .judge(cve, Some(published), releases, version, installed)
            .map(|judgement| judgement.verdict)
    }

    #[test]
    fn ubuntu_records_are_reduced_to_versions_and_fixes() {
        let records = records(Family::Ubuntu, UBUNTU);
        assert_eq!(
            records.releases.keys().collect::<Vec<_>>(),
            ["18.04", "22.04", "25.10"]
        );
        assert_eq!(records.cves.len(), 3);
        assert_eq!(
            records.releases["22.04"].tracked_until.as_deref(),
            Some("2024-03-01")
        );
        assert_eq!(records.releases["25.10"].tracked_until, None);
        assert!(records.cves["CVE-2024-0001"].releases["18.04"].paid);
        let stored = serde_json::to_vec(&records).unwrap();
        assert_eq!(
            serde_json::from_slice::<PackageRecords>(&stored).unwrap(),
            records
        );
    }

    #[test]
    fn releases_are_found_from_the_version_or_the_installed_package() {
        let records = records(Family::Ubuntu, UBUNTU);
        let candidates = |version: &str, installed: Option<&str>| {
            records
                .candidates(&banner(Family::Ubuntu, installed), version)
                .join(" ")
        };
        assert_eq!(candidates("1.3.0", None), "22.04");
        assert_eq!(candidates("1.1.0", None), "");
        assert_eq!(candidates("1.0.0", None), "18.04");
        assert_eq!(candidates("1.2.0", Some("1.2.0-1ubuntu1.3")), "22.04");
        assert_eq!(candidates("1.0.0", Some("1.0.0-1ubuntu1+esm9")), "18.04");
        assert_eq!(candidates("9.9.9", None), "");
        assert_eq!(candidates("8.8.8", None), "");
    }

    #[test]
    fn ubuntu_fixes_are_compared_with_what_is_known() {
        let records = records(Family::Ubuntu, UBUNTU);
        let judge = |cve: &str, releases: &[&str], version: &str, installed: Option<&str>| {
            verdict(&records, cve, "2024-01-15", releases, version, installed)
        };
        let first = "CVE-2024-0001";
        assert_eq!(
            judge(first, &["22.04"], "1.2.0", None),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge(first, &["22.04"], "1.1.0", None),
            Some(Verdict::Unpatched)
        );
        assert_eq!(
            judge(first, &["22.04"], "1.3.0", None),
            Some(Verdict::RuledOut)
        );
        for (installed, expected) in [
            ("1.2.0-1ubuntu1.3", Verdict::Unpatched),
            ("1.2.0-1ubuntu1.4", Verdict::RuledOut),
            ("1.2.0-1ubuntu1.10", Verdict::RuledOut),
        ] {
            assert_eq!(
                judge(first, &["22.04"], "1.2.0", Some(installed)),
                Some(expected)
            );
        }
        assert_eq!(
            judge(first, &["25.10"], "1.5.0", None),
            Some(Verdict::Unpatched)
        );
        assert_eq!(
            judge(first, &["22.04", "25.10"], "1.5.0", None),
            Some(Verdict::Undetermined)
        );
        assert_eq!(judge(first, &[], "1.2.0", None), None);
        let second = "CVE-2024-0002";
        assert_eq!(
            judge(second, &["22.04"], "1.2.0", None),
            Some(Verdict::RuledOut)
        );
        assert_eq!(
            judge(second, &["18.04"], "1.0.0", None),
            Some(Verdict::Unpatched)
        );
        assert_eq!(judge(second, &["25.10"], "1.5.0", None), None);
        assert_eq!(
            judge(second, &["22.04", "25.10"], "1.5.0", None),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge("CVE-2024-0003", &["18.04"], "1.0.0", None),
            None,
            "18.04 was last seen before this record"
        );
    }

    #[test]
    fn a_missing_record_counts_only_while_the_release_is_tracked() {
        let records = records(Family::Ubuntu, UBUNTU);
        let judge = |published: &str, releases: &[&str]| {
            verdict(
                &records,
                "CVE-2024-7777",
                published,
                releases,
                "1.3.0",
                None,
            )
        };
        assert_eq!(judge("2024-02-20", &["22.04"]), Some(Verdict::NotListed));
        assert_eq!(
            judge("2024-03-01T09:00:00", &["22.04"]),
            Some(Verdict::NotListed)
        );
        assert_eq!(judge("2024-03-02", &["22.04"]), None);
        assert_eq!(judge("2024-02-20", &["22.04", "18.04"]), None);
        assert_eq!(judge("2024-01-20", &["25.10"]), None);
        assert_eq!(judge("", &["22.04"]), None);
        assert_eq!(judge("n/a-unknown", &["22.04"]), None);
    }

    const DEBIAN: &str = r#"[
        {"id":"DEBIAN-CVE-2024-0001","published":"2024-01-01T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.5-1~deb12u1"}]}],"versions":["2.0.1-2","2.0.3-1","2.0.4-1~deb11u1"]},
            {"package":{"name":"demo","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.5-1"}]}],"ecosystem_specific":{"urgency":"unimportant"}}
        ]},
        {"id":"DEBIAN-CVE-2024-0002","published":"2024-05-01T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.5-1~deb12u3"}]}],"versions":["2.0.1-2"]}
        ]},
        {"id":"DEBIAN-CVE-1999-0001","published":"1999-05-01T00:00:00Z","affected":[
            {"package":{"name":"demo","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.3-1"}]}],"versions":["0.1-1"]}
        ]},
        {"id":"DLA-1-1","published":"2024-06-01T00:00:00Z","upstream":["CVE-2024-0001","DEBIAN-CVE-2024-0001"],"affected":[
            {"package":{"name":"demo","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.4-1~deb11u2"}]}],"versions":["1.9.0-1","2.0.4-1~deb11u1"]},
            {"package":{"name":"demo","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.0-1"}]}],"versions":["2.0.1-2"]}
        ]},
        {"id":"DLA-1-3","published":"2024-01-01T00:00:00Z","upstream":["CVE-2023-0003"],"affected":[
            {"package":{"name":"demo","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.4-1~deb11u1"}]}],"versions":["1.9.0-1"]}
        ]},
        {"id":"DLA-1-2","published":"2024-07-01T00:00:00Z","upstream":["CVE-2024-0001"],"affected":[
            {"package":{"name":"demo","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.4-1~deb11u3"}]}],"versions":["1.9.0-1"]}
        ]}
    ]"#;

    #[test]
    fn debian_releases_follow_the_base_version_and_update_marks() {
        let records = records(Family::Debian, DEBIAN);
        assert_eq!(records.releases["12"].base.as_deref(), Some("2.0.1-2"));
        let candidates = |version: &str, installed: Option<&str>| {
            records
                .candidates(&banner(Family::Debian, installed), version)
                .join(" ")
        };
        assert_eq!(candidates("2.0.1", None), "12");
        assert_eq!(candidates("2.0.4", None), "11");
        assert_eq!(candidates("2.0.5", None), "12");
        assert_eq!(candidates("2.0.3", None), "");
        assert_eq!(candidates("0.1", None), "");
        assert_eq!(candidates("2.0.4", Some("2.0.4-1~deb12u9")), "12");
        let fix = &records.cves["CVE-2024-0001"].releases;
        assert_eq!(fix["11"].fixed.as_deref(), Some("2.0.4-1~deb11u3"));
        assert_eq!(fix["12"].fixed.as_deref(), Some("2.0.5-1~deb12u1"));
        assert!(fix["13"].unimportant);
    }

    #[test]
    fn debian_long_term_releases_are_judged_only_with_an_advisory() {
        let records = records(Family::Debian, DEBIAN);
        let judge = |cve: &str, releases: &[&str], version: &str| {
            verdict(&records, cve, "2024-01-01", releases, version, None)
        };
        assert_eq!(
            judge("CVE-2024-0001", &["11"], "2.0.4"),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge("CVE-2024-0001", &["12"], "2.0.1"),
            Some(Verdict::Unpatched)
        );
        assert_eq!(judge("CVE-2024-0002", &["11"], "2.0.4"), None);
        assert_eq!(
            judge("CVE-2024-0002", &["11", "12"], "2.0.4"),
            Some(Verdict::Unpatched)
        );
        assert_eq!(
            judge("CVE-2023-0003", &["12"], "2.0.1"),
            Some(Verdict::NotListed)
        );
        assert_eq!(
            judge("CVE-2023-0003", &["11"], "2.0.4"),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge("CVE-2023-0003", &["11"], "2.0.5"),
            Some(Verdict::RuledOut)
        );
        assert_eq!(
            judge("CVE-2023-0003", &["11", "12"], "2.0.1"),
            Some(Verdict::Undetermined)
        );
        assert_eq!(
            judge("CVE-2023-0003", &["11", "10"], "2.0.1"),
            Some(Verdict::Unpatched)
        );
        assert_eq!(
            judge("CVE-1999-0001", &["11", "12"], "2.0.4"),
            Some(Verdict::Undetermined)
        );
    }

    #[test]
    fn an_advisory_overrules_a_record_that_omits_the_release() {
        let advisory = r#"{"id":"USN-1-1","published":"2024-02-05T00:00:00Z","related":["UBUNTU-CVE-2024-0002","UBUNTU-CVE-2024-0001"],"affected":[
            {"package":{"name":"demo","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.0-1ubuntu1.9"}]}],"versions":[]}
        ]}"#;
        let plain = records(Family::Ubuntu, UBUNTU);
        let feed = UBUNTU.replacen('[', &format!("[{advisory},"), 1);
        let checked = records(Family::Ubuntu, &feed);
        for (cve, installed, without, with) in [
            (
                "CVE-2024-0002",
                None,
                Verdict::RuledOut,
                Verdict::Undetermined,
            ),
            (
                "CVE-2024-0002",
                Some("1.2.0-1ubuntu1.4"),
                Verdict::RuledOut,
                Verdict::Undetermined,
            ),
            (
                "CVE-2024-0002",
                Some("1.2.0-1ubuntu1.9"),
                Verdict::RuledOut,
                Verdict::RuledOut,
            ),
            (
                "CVE-2024-0001",
                Some("1.2.0-1ubuntu1.4"),
                Verdict::RuledOut,
                Verdict::RuledOut,
            ),
        ] {
            for (records, expected) in [(&plain, without), (&checked, with)] {
                assert_eq!(
                    verdict(records, cve, "2024-02-01", &["22.04"], "1.2.0", installed),
                    Some(expected),
                    "{cve} {installed:?}"
                );
            }
        }
        let explained = feed.replace("1.2.0-1ubuntu1.9", "1.2.0-1ubuntu1.4");
        assert_eq!(records(Family::Ubuntu, &explained), plain);
    }

    #[test]
    fn unusable_ranges_are_ignored() {
        for events in [
            r#"[{"introduced":"1.0-1"},{"fixed":"2.0-1"}]"#,
            r#"[{"introduced":"0"},{"last_affected":"2.0-1"}]"#,
            r#"[{"introduced":"0"},{"fixed":"not a version"}]"#,
            r#"[]"#,
        ] {
            let feed = format!(
                r#"[{{"id":"DEBIAN-CVE-2024-0001","published":"2024-01-01","affected":[{{"package":{{"name":"demo","ecosystem":"Debian:12"}},"ranges":[{{"type":"ECOSYSTEM","events":{events}}}]}}]}}]"#
            );
            let records = records(Family::Debian, &feed);
            assert!(
                records.cves["CVE-2024-0001"].releases.is_empty(),
                "{events}"
            );
            for installed in [None, Some("3.0-1")] {
                assert_eq!(
                    verdict(
                        &records,
                        "CVE-2024-0001",
                        "2024-01-01",
                        &["12"],
                        "3.0",
                        installed
                    ),
                    None,
                    "{events}"
                );
            }
        }
        let git = r#"[{"id":"DEBIAN-CVE-2024-0001","affected":[{"package":{"name":"demo","ecosystem":"Debian:12"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]}]"#;
        assert!(
            records(Family::Debian, git).cves["CVE-2024-0001"]
                .unclear
                .contains("12")
        );
    }

    #[test]
    fn a_free_update_is_preferred_over_a_paid_one() {
        let fix = |fixed: Option<&str>, paid| Fix {
            fixed: fixed.map(str::to_owned),
            paid,
            unimportant: false,
            disputed: false,
        };
        for (current, other, expected) in [
            (fix(Some("1-1"), true), fix(None, false), fix(None, false)),
            (
                fix(Some("5-1"), true),
                fix(Some("2-1"), false),
                fix(Some("2-1"), false),
            ),
            (
                fix(Some("1-1"), false),
                fix(Some("2-1"), true),
                fix(Some("1-1"), false),
            ),
            (
                fix(Some("1-2"), false),
                fix(Some("1-10"), false),
                fix(Some("1-10"), false),
            ),
            (
                fix(Some("1-10"), false),
                fix(Some("1-2"), false),
                fix(Some("1-10"), false),
            ),
            (fix(Some("1-2"), false), fix(None, false), fix(None, false)),
            (fix(None, false), fix(Some("1-2"), false), fix(None, false)),
        ] {
            let mut merged = current;
            prefer(&mut merged, other);
            assert_eq!(merged, expected);
        }
    }

    #[test]
    fn debian_update_marks_name_the_release() {
        for (version, release) in [
            ("2.4.62-1~deb12u2", Some("12")),
            ("7.4.33-1+deb11u5", Some("11")),
            ("1.0-1+deb11u1~deb10u2", Some("10")),
            ("8.3.11-1+ubuntu22.04.1+deb.sury.org+1", None),
            ("1.0-1+deb", None),
            ("1.0-1+debu1", None),
            ("1.0-1+deb12", None),
            ("1.0-1+deb12x1", None),
        ] {
            assert_eq!(deb_release(version), release, "{version}");
        }
    }

    #[test]
    fn package_data_is_bounded() {
        let feed: Vec<FeedRecord> = (0..70)
            .map(|index| {
                let release = format!("Debian:{index}");
                serde_json::from_value(serde_json::json!({
                    "id": format!("DEBIAN-CVE-2024-{:04}", index),
                    "published": "2024-01-01",
                    "affected": [{
                        "package": {"name": "demo", "ecosystem": release},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        "versions": (0..5_000).map(|n| format!("1.{n}-1")).collect::<Vec<_>>(),
                    }],
                }))
                .unwrap()
            })
            .collect();
        let records = PackageRecords::build(Family::Debian, "demo", &feed);
        assert_eq!(records.releases.len(), MAX_RELEASES);
        assert_eq!(records.cves.len(), MAX_RELEASES);
        for release in records.releases.values() {
            assert_eq!(release.versions.len(), MAX_VERSIONS_PER_RELEASE);
        }
    }

    #[test]
    fn only_plain_release_channels_are_read() {
        let read = |family: Family, text: &str| {
            channel(family, text).map(|found| (found.release, found.paid, found.long_term))
        };
        let release = |name: &str, paid, long_term| Some((name.to_owned(), paid, long_term));
        assert_eq!(
            read(Family::Ubuntu, "Ubuntu:22.04:LTS"),
            release("22.04", false, true)
        );
        assert_eq!(
            read(Family::Ubuntu, "Ubuntu:Pro:18.04:LTS"),
            release("18.04", true, true)
        );
        assert_eq!(
            read(Family::Ubuntu, "Ubuntu:25.10"),
            release("25.10", false, false)
        );
        assert_eq!(
            read(Family::Debian, "Debian:6.0"),
            release("6.0", false, true)
        );
        for text in [
            "Ubuntu",
            "Ubuntu:Pro:FIPS-updates:22.04:LTS",
            "Debian:12",
            "Ubuntu:x",
            "Ubuntu:.1",
            "Ubuntu:22.04-x",
            "Ubuntu:123456789",
        ] {
            assert_eq!(read(Family::Ubuntu, text), None, "{text}");
        }
    }
}
