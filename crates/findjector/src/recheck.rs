use std::collections::{BTreeMap, BTreeSet};

use crate::cancel::Cancel;
use crate::clock;
use crate::config::{ReportOutputs, Settings};
use crate::fingerprint::rules::RuleSet;
use crate::intel::Source;
use crate::intel::store::{Assessment, IntelStore, sort_findings};
use crate::messages;
use crate::output::Console;
use crate::report::compute_summary;
use crate::report::model::{
    CveFinding, DistributionPackage, Note, SCHEMA_VERSION, ScanReport, Technology,
};
use crate::scan::{assess_technology, refresh_intel, tool_info, write_outputs};

const STAGE: &str = "recheck";
const INTEL_STAGE: &str = "intel";

#[derive(Debug, Clone, Default)]
pub struct RecheckPlan {
    pub offline: bool,
    pub outputs: ReportOutputs,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FindingKey {
    pub origin: String,
    pub product: String,
    pub version: Option<String>,
    pub cve: String,
}

impl FindingKey {
    pub fn new(origin: &str, technology: &Technology, finding: &CveFinding) -> Self {
        Self {
            origin: origin.to_owned(),
            product: technology.product.clone(),
            version: technology
                .version
                .as_ref()
                .map(|version| version.as_str().to_owned()),
            cve: finding.cve.as_str().to_owned(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: BTreeSet<FindingKey>,
    pub removed: BTreeSet<FindingKey>,
    pub exploited: BTreeSet<FindingKey>,
    pub end_of_life: BTreeSet<String>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.exploited.is_empty()
            && self.end_of_life.is_empty()
    }

    pub fn needs_attention(&self) -> bool {
        !self.added.is_empty() || !self.exploited.is_empty()
    }
}

#[derive(Debug)]
pub struct RecheckOutcome {
    pub report: ScanReport,
    pub changes: Changes,
    pub interrupted: bool,
    pub written: bool,
}

struct Feeds {
    kev: bool,
    epss: bool,
    exploitdb: bool,
}

impl Feeds {
    fn of(store: &IntelStore) -> Self {
        let rows = store.source_status();
        let available = |name: &str| {
            rows.iter()
                .any(|row| row.source.as_str() == name && row.available)
        };
        Self {
            kev: available(Source::Kev.name()),
            epss: available(Source::Epss.name()),
            exploitdb: available(Source::ExploitDb.name()),
        }
    }

    fn restore(&self, finding: &mut CveFinding, earlier: &CveFinding) {
        if !self.kev {
            finding.known_exploited.clone_from(&earlier.known_exploited);
        }
        if !self.epss {
            finding.epss.clone_from(&earlier.epss);
        }
        if !self.exploitdb {
            finding
                .exploit_references
                .clone_from(&earlier.exploit_references);
        }
    }
}

fn keep_package_verdicts(
    package: &DistributionPackage,
    earlier: &[CveFinding],
    findings: &mut Vec<CveFinding>,
) {
    findings.retain(|finding| {
        package
            .ruled_out
            .iter()
            .all(|ruled_out| ruled_out.cve != finding.cve)
    });
    for finding in findings {
        if let Some(previous) = earlier
            .iter()
            .find(|old| old.cve == finding.cve && old.package_fix.is_some())
        {
            finding.caveats.clone_from(&previous.caveats);
            finding.package_fix.clone_from(&previous.package_fix);
        }
    }
}

fn merge(technology: &mut Technology, assessment: Assessment, feeds: &Feeds) {
    let earlier = std::mem::take(&mut technology.findings);
    let mut findings = assessment.findings;
    for finding in &mut findings {
        if let Some(previous) = earlier.iter().find(|old| old.cve == finding.cve) {
            feeds.restore(finding, previous);
        }
    }
    match (assessment.package, &technology.package) {
        (None, Some(package)) => keep_package_verdicts(package, &earlier, &mut findings),
        (package, _) => technology.package = package,
    }
    if !assessment.complete {
        let known: BTreeSet<String> = findings
            .iter()
            .map(|finding| &finding.cve)
            .chain(
                technology
                    .package
                    .iter()
                    .flat_map(|package| package.ruled_out.iter().map(|entry| &entry.cve)),
            )
            .map(|cve| cve.as_str().to_owned())
            .collect();
        findings.extend(
            earlier
                .into_iter()
                .filter(|finding| !known.contains(finding.cve.as_str())),
        );
    }
    sort_findings(&mut findings);
    technology.cpe = assessment.cpe.or_else(|| technology.cpe.take());
    technology.lifecycle = assessment.lifecycle.or_else(|| technology.lifecycle.take());
    let checked_before = technology.cves_checked || !findings.is_empty();
    if assessment.cves_checked || !checked_before {
        technology.vulnerability_note = assessment.vulnerability_note;
    }
    technology.cves_checked = checked_before || assessment.cves_checked;
    technology.findings = findings;
}

fn reassess(report: &mut ScanReport, rules: &RuleSet, store: &IntelStore) -> BTreeSet<String> {
    let feeds = Feeds::of(store);
    let mut kept = BTreeSet::new();
    for technology in report.technologies_mut() {
        let checked_before = technology.cves_checked || !technology.findings.is_empty();
        let complete = match assess_technology(technology, rules, store) {
            Some(assessment) => {
                let complete = assessment.complete;
                merge(technology, assessment, &feeds);
                complete
            }
            None => false,
        };
        if checked_before && !complete {
            kept.insert(technology.name.clone());
        }
    }
    kept
}

fn keys(report: &ScanReport) -> BTreeMap<FindingKey, bool> {
    let mut found = BTreeMap::new();
    for component in report.components() {
        for technology in component.technologies {
            for finding in &technology.findings {
                let exploited = found
                    .entry(FindingKey::new(component.location, technology, finding))
                    .or_insert(false);
                *exploited |= finding.known_exploited.is_some();
            }
        }
    }
    found
}

fn end_of_life(report: &ScanReport) -> BTreeSet<String> {
    report
        .technologies()
        .filter(|technology| {
            technology
                .lifecycle
                .as_ref()
                .is_some_and(|lifecycle| lifecycle.end_of_life)
        })
        .map(Technology::release)
        .collect()
}

pub fn changes(before: &ScanReport, after: &ScanReport) -> Changes {
    let old = keys(before);
    let new = keys(after);
    Changes {
        added: new
            .keys()
            .filter(|key| !old.contains_key(*key))
            .cloned()
            .collect(),
        removed: old
            .keys()
            .filter(|key| !new.contains_key(*key))
            .cloned()
            .collect(),
        exploited: new
            .iter()
            .filter(|(key, exploited)| **exploited && old.get(*key) == Some(&false))
            .map(|(key, _)| key.clone())
            .collect(),
        end_of_life: end_of_life(after)
            .difference(&end_of_life(before))
            .cloned()
            .collect(),
    }
}

pub async fn run_recheck(
    settings: &Settings,
    plan: &RecheckPlan,
    rules: &RuleSet,
    before: &ScanReport,
    console: &Console,
    cancel: &Cancel,
) -> RecheckOutcome {
    let mut report = before.clone();
    let mut notes = Vec::new();
    let store = refresh_intel(
        settings,
        plan.offline,
        rules,
        report.technologies(),
        cancel,
        console,
        &mut notes,
    )
    .await;
    if cancel.is_cancelled() {
        return RecheckOutcome {
            report,
            changes: Changes::default(),
            interrupted: true,
            written: false,
        };
    }
    let kept = reassess(&mut report, rules, &store);
    let sources = store.finish(&mut notes);
    notes.push(Note::info(
        STAGE,
        &messages::recheck_versions_note(&before.started_at),
    ));
    if !kept.is_empty() {
        let names: Vec<&str> = kept.iter().map(String::as_str).collect();
        notes.push(Note::warning(
            STAGE,
            &messages::recheck_kept_note(&names.join(", ")),
        ));
    }
    report
        .notes
        .retain(|note| note.stage != INTEL_STAGE && note.stage != STAGE);
    report.notes.append(&mut notes);
    report.schema_version = SCHEMA_VERSION;
    report.tool = tool_info();
    report.rechecked_at = Some(clock::format_rfc3339(clock::unix_now()));
    report.settings.online_intel = !plan.offline;
    report.intel_sources = sources;
    report.summary = compute_summary(&report);
    let written = write_outputs(&plan.outputs, &report, console);
    let changes = changes(before, &report);
    RecheckOutcome {
        report,
        changes,
        interrupted: false,
        written,
    }
}

pub fn output_stem(report: &ScanReport) -> String {
    format!(
        "findjector-{}-recheck",
        crate::sanitize::safe_file_component(report.target.as_str())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::rules;
    use crate::fsio;
    use crate::intel::cache::{self, CacheStore};
    use crate::report::fixtures;
    use crate::report::model::{
        Confidence, EpssScore, ExploitReference, KnownExploited, RuledOutCve,
    };
    use crate::sanitize::SafeText;

    const NEW_CVE: &str = r#"{"totalResults":1,"vulnerabilities":[
        {"cve":{"id":"CVE-2030-0001","vulnStatus":"Analyzed","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"9.0.0"}]}]}]}}
    ]}"#;

    struct Lab {
        root: std::path::PathBuf,
        settings: Settings,
        rules: RuleSet,
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Lab {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "findjector-recheck-{}-{}",
                std::process::id(),
                fastrand::u64(..)
            ));
            fsio::ensure_private_dir(&root).unwrap();
            let mut settings = Settings::load(None).unwrap();
            settings.cache_dir = root.join("cache");
            Self {
                root,
                settings,
                rules: rules::builtin().unwrap(),
            }
        }

        fn cache(&self, source: &str, file: &str, content: &str) {
            let mut store = CacheStore::open(self.settings.cache_dir.clone()).unwrap();
            store.write_file(source, file, content.as_bytes()).unwrap();
            store.record_source(source, 1).unwrap();
        }

        async fn run(&self, before: &ScanReport) -> RecheckOutcome {
            let plan = RecheckPlan {
                offline: true,
                outputs: ReportOutputs::default(),
            };
            run_recheck(
                &self.settings,
                &plan,
                &self.rules,
                before,
                &Console::new(true),
                &Cancel::new(),
            )
            .await
        }
    }

    fn php_report() -> ScanReport {
        let mut report = fixtures::report();
        for technology in &mut report.hosts[0].technologies {
            technology.product = "php".to_owned();
            technology.name = "PHP".to_owned();
            technology.version = Some(SafeText::from_trusted("8.1.5"));
            technology.confidence = Confidence::High;
            technology.lifecycle = None;
        }
        report.hosts[0].technologies.truncate(1);
        report
    }

    fn cves(report: &ScanReport) -> Vec<String> {
        report.hosts[0].technologies[0]
            .findings
            .iter()
            .map(|finding| finding.cve.as_str().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn missing_data_keeps_the_earlier_findings() {
        let lab = Lab::new();
        let before = php_report();
        assert!(!cves(&before).is_empty());
        let outcome = lab.run(&before).await;
        assert!(outcome.changes.is_empty());
        assert_eq!(cves(&outcome.report), cves(&before));
        assert!(outcome.report.hosts[0].technologies[0].cves_checked);
        assert_eq!(
            outcome.report.hosts[0].technologies[0].vulnerability_note,
            before.hosts[0].technologies[0].vulnerability_note
        );
        assert!(outcome.report.notes.iter().any(|note| {
            matches!(note.level, crate::report::model::NoteLevel::Warning)
                && note.stage == STAGE
                && note.message.as_str().ends_with("PHP")
        }));
    }

    #[tokio::test]
    async fn current_data_replaces_the_earlier_findings() {
        let lab = Lab::new();
        lab.cache("nvd", &cache::nvd_file_name("php", "php"), NEW_CVE);
        lab.cache(
            "eol",
            &cache::eol_file_name("php"),
            r#"{"result":{"releases":[{"name":"8.1","isEol":true,"eolFrom":"2025-12-31","latest":{"name":"8.1.34"}}]}}"#,
        );
        let before = php_report();
        let outcome = lab.run(&before).await;
        assert_eq!(cves(&outcome.report), ["CVE-2030-0001"]);
        assert_eq!(outcome.changes.added.len(), 1);
        assert_eq!(outcome.changes.removed.len(), cves(&before).len());
        assert_eq!(
            outcome.changes.end_of_life,
            BTreeSet::from(["PHP 8.1.5".to_owned()])
        );
        assert!(outcome.changes.needs_attention());
        assert_eq!(outcome.report.started_at, before.started_at);
        assert!(outcome.report.rechecked_at.is_some());
        assert_eq!(outcome.report.summary.potential_cves, 1);
        let again = lab.run(&outcome.report).await;
        assert!(again.changes.is_empty());
        assert_eq!(again.report.notes.len(), outcome.report.notes.len());
    }

    fn cache_package(lab: &Lab, fixed: &str) {
        lab.cache(
            cache::DISTRIBUTION,
            &cache::osv_file_name("Ubuntu", "php8.1"),
            &format!(
                r#"{{"releases":{{"22.04":{{"tracked_until":"2030-01-01","versions":["8.1.5-1ubuntu1","{fixed}"]}}}},"cves":{{"CVE-2030-0001":{{"published":"2030-01-01","tracked":true,"releases":{{"22.04":{{"fixed":"{fixed}"}}}}}}}}}}"#
            ),
        );
    }

    fn ubuntu_report() -> ScanReport {
        let mut report = php_report();
        let technology = &mut report.hosts[0].technologies[0];
        technology.package = None;
        technology.signals[0].evidence =
            SafeText::from_trusted("X-Powered-By: PHP/8.1.5-1ubuntu2.3");
        report
    }

    #[tokio::test]
    async fn package_verdicts_survive_a_recheck_without_package_data() {
        for (fixed, reported) in [("8.1.5-1ubuntu2.2", 0), ("8.1.5-1ubuntu2.9", 1)] {
            let lab = Lab::new();
            lab.cache("nvd", &cache::nvd_file_name("php", "php"), NEW_CVE);
            cache_package(&lab, fixed);
            let first = lab.run(&ubuntu_report()).await.report;
            let technology = &first.hosts[0].technologies[0];
            assert_eq!(technology.findings.len(), reported, "{fixed}");
            let package = technology.package.as_ref().unwrap();
            assert_eq!(package.ruled_out.len(), 1 - reported);
            std::fs::remove_dir_all(lab.settings.cache_dir.join(cache::DISTRIBUTION)).unwrap();
            let second = lab.run(&first).await;
            assert!(second.changes.is_empty(), "{fixed}");
            let after = &second.report.hosts[0].technologies[0];
            assert_eq!(after.package, technology.package);
            assert_eq!(after.findings.len(), reported);
            for (left, right) in after.findings.iter().zip(&technology.findings) {
                assert_eq!(left.package_fix, right.package_fix);
                assert_eq!(left.caveats, right.caveats);
            }
        }
    }

    #[test]
    fn incomplete_data_does_not_bring_back_what_was_ruled_out() {
        let mut technology = php_report().hosts[0].technologies[0].clone();
        technology.package = None;
        let mut kept = technology.findings[0].clone();
        kept.cve = SafeText::from_trusted("CVE-2030-0002");
        let mut excluded = kept.clone();
        excluded.cve = SafeText::from_trusted("CVE-2030-0003");
        technology.findings = vec![kept, excluded.clone()];
        let assessment = Assessment {
            cpe: None,
            lifecycle: None,
            vulnerability_note: SafeText::from_trusted("test"),
            cves_checked: true,
            complete: false,
            package: Some(DistributionPackage {
                distribution: SafeText::from_trusted("Rocky Linux"),
                name: SafeText::from_trusted("php"),
                releases: vec![SafeText::from_trusted("9")],
                installed: None,
                ruled_out: vec![RuledOutCve {
                    cve: excluded.cve,
                    reason: SafeText::from_trusted("test"),
                }],
            }),
            findings: Vec::new(),
        };
        merge(
            &mut technology,
            assessment,
            &Feeds::of(&IntelStore::empty()),
        );
        let left: Vec<&str> = technology
            .findings
            .iter()
            .map(|finding| finding.cve.as_str())
            .collect();
        assert_eq!(left, ["CVE-2030-0002"]);
    }

    #[tokio::test]
    async fn exploitation_status_changes_only_with_kev_data() {
        let lab = Lab::new();
        lab.cache("nvd", &cache::nvd_file_name("php", "php"), NEW_CVE);
        let mut before = lab.run(&php_report()).await.report;
        before.hosts[0].technologies[0].findings[0].known_exploited = Some(KnownExploited {
            date_added: SafeText::from_trusted("2030-01-01"),
            ransomware_use: false,
        });
        let without_feed = lab.run(&before).await;
        assert!(
            without_feed.report.hosts[0].technologies[0].findings[0]
                .known_exploited
                .is_some()
        );
        before.hosts[0].technologies[0].findings[0].known_exploited = None;
        lab.cache(
            "kev",
            "catalog.json",
            r#"{"vulnerabilities":[{"cveID":"CVE-2030-0001","dateAdded":"2030-01-02","knownRansomwareCampaignUse":"Unknown"}]}"#,
        );
        let listed = lab.run(&before).await;
        assert_eq!(listed.changes.exploited.len(), 1);
        assert!(listed.changes.added.is_empty());
        assert!(listed.changes.needs_attention());
    }

    #[tokio::test]
    async fn a_product_without_findings_is_named_when_data_is_missing() {
        let lab = Lab::new();
        let mut before = php_report();
        before.hosts[0].technologies[0].findings.clear();
        let warned = |outcome: &RecheckOutcome| {
            outcome
                .report
                .notes
                .iter()
                .any(|note| note.stage == STAGE && note.message.as_str().ends_with("PHP"))
        };
        before.hosts[0].technologies[0].cves_checked = true;
        let known = lab.run(&before).await;
        assert!(warned(&known));
        let technology = &known.report.hosts[0].technologies[0];
        assert!(technology.cves_checked);
        assert_eq!(
            technology.vulnerability_note,
            before.hosts[0].technologies[0].vulnerability_note
        );
        before.hosts[0].technologies[0].cves_checked = false;
        let never = lab.run(&before).await;
        assert!(!warned(&never));
        let technology = &never.report.hosts[0].technologies[0];
        assert!(!technology.cves_checked);
        assert_eq!(
            technology.vulnerability_note.as_str(),
            messages::NVD_CACHE_MISSING_NOTE
        );
        lab.cache(
            "nvd",
            &cache::nvd_file_name("php", "php"),
            r#"{"totalResults":0,"vulnerabilities":[]}"#,
        );
        let checked = lab.run(&before).await;
        assert!(!warned(&checked));
        assert!(checked.report.hosts[0].technologies[0].cves_checked);
    }

    #[tokio::test]
    async fn scores_and_exploits_survive_missing_feeds() {
        let lab = Lab::new();
        lab.cache("nvd", &cache::nvd_file_name("php", "php"), NEW_CVE);
        let mut before = lab.run(&php_report()).await.report;
        let finding = &mut before.hosts[0].technologies[0].findings[0];
        finding.epss = Some(EpssScore {
            score: 0.5,
            percentile: 0.9,
        });
        finding.exploit_references = vec![ExploitReference {
            edb_id: 7,
            title: SafeText::from_trusted("example"),
            url: String::new(),
            verified: false,
        }];
        let current = |report: &ScanReport| {
            let finding = &report.hosts[0].technologies[0].findings[0];
            (finding.epss.is_some(), finding.exploit_references.len())
        };
        assert_eq!(current(&lab.run(&before).await.report), (true, 1));
        lab.cache(
            "exploitdb",
            "files_exploits.csv",
            "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n",
        );
        assert_eq!(current(&lab.run(&before).await.report), (true, 0));
    }

    #[tokio::test]
    async fn only_intel_notes_are_replaced() {
        let lab = Lab::new();
        let mut before = php_report();
        before.settings.online_intel = true;
        before.notes = vec![
            Note::info("intel", "old intel note"),
            Note::info("recheck", "old recheck note"),
            Note::info("scan", "kept note"),
        ];
        let report = lab.run(&before).await.report;
        assert!(!report.settings.online_intel);
        let texts: Vec<&str> = report
            .notes
            .iter()
            .map(|note| note.message.as_str())
            .collect();
        assert!(texts.contains(&"kept note"));
        assert!(!texts.iter().any(|text| text.starts_with("old ")));
    }

    #[tokio::test]
    async fn a_cancelled_recheck_changes_nothing() {
        let lab = Lab::new();
        let cancel = Cancel::new();
        cancel.cancel();
        let plan = RecheckPlan {
            offline: true,
            outputs: ReportOutputs {
                json: Some(lab.root.join("report.json")),
                ..ReportOutputs::default()
            },
        };
        let before = php_report();
        let outcome = run_recheck(
            &lab.settings,
            &plan,
            &lab.rules,
            &before,
            &Console::new(true),
            &cancel,
        )
        .await;
        assert!(outcome.interrupted && !outcome.written);
        assert!(!lab.root.join("report.json").exists());
    }

    #[test]
    fn any_kind_of_change_counts() {
        let key = || {
            BTreeSet::from([FindingKey {
                origin: "https://target.test/".to_owned(),
                product: "php".to_owned(),
                version: None,
                cve: "CVE-2030-0001".to_owned(),
            }])
        };
        let none = Changes::default();
        assert!(none.is_empty() && !none.needs_attention());
        let cases = [
            (
                Changes {
                    added: key(),
                    ..none.clone()
                },
                true,
            ),
            (
                Changes {
                    exploited: key(),
                    ..none.clone()
                },
                true,
            ),
            (
                Changes {
                    removed: key(),
                    ..none.clone()
                },
                false,
            ),
            (
                Changes {
                    end_of_life: BTreeSet::from(["PHP 8.1.5".to_owned()]),
                    ..none
                },
                false,
            ),
        ];
        for (changes, attention) in cases {
            assert!(!changes.is_empty());
            assert_eq!(changes.needs_attention(), attention);
        }
    }

    #[test]
    fn the_output_name_differs_from_the_scan_report() {
        assert_eq!(
            output_stem(&fixtures::report()),
            "findjector-target.test-recheck"
        );
    }
}
