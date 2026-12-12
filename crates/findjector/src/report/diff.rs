use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::Serialize;

use crate::messages;
use crate::sanitize::escape_markdown as md;

use super::model::ScanReport;

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Change {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

impl Change {
    fn between(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Self {
        Self {
            added: after.difference(before).cloned().collect(),
            removed: before.difference(after).cloned().collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VersionChange {
    pub host: String,
    pub product: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReportDiff {
    pub before_target: String,
    pub after_target: String,
    pub subdomains: Change,
    pub live_hosts: Change,
    pub content: Change,
    pub technologies: Change,
    pub version_changes: Vec<VersionChange>,
    pub cves: Change,
    pub exposures: Change,
    pub posture: Change,
    pub takeovers: Change,
}

impl ReportDiff {
    pub fn adds_findings(&self) -> bool {
        !self.cves.added.is_empty()
            || !self.exposures.added.is_empty()
            || !self.posture.added.is_empty()
            || !self.takeovers.added.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.subdomains.is_empty()
            && self.live_hosts.is_empty()
            && self.content.is_empty()
            && self.technologies.is_empty()
            && self.version_changes.is_empty()
            && self.cves.is_empty()
            && self.exposures.is_empty()
            && self.posture.is_empty()
            && self.takeovers.is_empty()
    }
}

struct Facts {
    subdomains: BTreeSet<String>,
    hosts: BTreeSet<String>,
    content: BTreeSet<String>,
    technologies: BTreeSet<String>,
    versions: BTreeMap<(String, String), String>,
    cves: BTreeSet<String>,
    exposures: BTreeSet<String>,
    posture: BTreeSet<String>,
    takeovers: BTreeSet<String>,
}

fn facts(report: &ScanReport) -> Facts {
    let mut facts = Facts {
        subdomains: report
            .subdomains
            .records
            .iter()
            .filter(|record| record.resolved)
            .map(|record| record.name.as_str().to_owned())
            .collect(),
        hosts: BTreeSet::new(),
        content: BTreeSet::new(),
        technologies: BTreeSet::new(),
        versions: BTreeMap::new(),
        cves: BTreeSet::new(),
        exposures: BTreeSet::new(),
        posture: BTreeSet::new(),
        takeovers: report
            .subdomains
            .takeovers
            .iter()
            .map(|takeover| {
                format!(
                    "{} -> {}",
                    takeover.subdomain.as_str(),
                    takeover.cname.as_str()
                )
            })
            .collect(),
    };
    for host in &report.hosts {
        let origin = host.origin.as_str().to_owned();
        facts.hosts.insert(origin.clone());
        for record in &host.content {
            facts
                .content
                .insert(format!("{} {}", record.status, record.url.as_str()));
        }
        for technology in &host.technologies {
            facts
                .technologies
                .insert(format!("{origin} {}", technology.name));
            if let Some(version) = &technology.version {
                facts.versions.insert(
                    (origin.clone(), technology.name.clone()),
                    version.as_str().to_owned(),
                );
            }
            for finding in &technology.findings {
                facts.cves.insert(format!(
                    "{origin} {} {}",
                    technology.name,
                    finding.cve.as_str()
                ));
            }
        }
        for exposure in &host.exposures {
            facts
                .exposures
                .insert(format!("{} {}", exposure.check, exposure.url.as_str()));
        }
        for finding in &host.posture {
            facts
                .posture
                .insert(format!("{} {}", finding.check, finding.url.as_str()));
        }
    }
    facts
}

pub fn compare(before: &ScanReport, after: &ScanReport) -> ReportDiff {
    let old = facts(before);
    let new = facts(after);
    let version_changes = new
        .versions
        .iter()
        .filter_map(|(key, version)| {
            let previous = old.versions.get(key)?;
            (previous != version).then(|| VersionChange {
                host: key.0.clone(),
                product: key.1.clone(),
                before: previous.clone(),
                after: version.clone(),
            })
        })
        .collect();
    ReportDiff {
        before_target: before.target.as_str().to_owned(),
        after_target: after.target.as_str().to_owned(),
        subdomains: Change::between(&old.subdomains, &new.subdomains),
        live_hosts: Change::between(&old.hosts, &new.hosts),
        content: Change::between(&old.content, &new.content),
        technologies: Change::between(&old.technologies, &new.technologies),
        version_changes,
        cves: Change::between(&old.cves, &new.cves),
        exposures: Change::between(&old.exposures, &new.exposures),
        posture: Change::between(&old.posture, &new.posture),
        takeovers: Change::between(&old.takeovers, &new.takeovers),
    }
}

fn section(out: &mut String, title: &str, change: &Change) {
    if change.is_empty() {
        return;
    }
    let _ = write!(out, "\n## {title}\n\n");
    for item in &change.added {
        let _ = writeln!(out, "- \\+ {}", md(item));
    }
    for item in &change.removed {
        let _ = writeln!(out, "- \\- {}", md(item));
    }
}

pub fn render_markdown(diff: &ReportDiff) -> String {
    let mut out = format!(
        "# {}\n",
        messages::report_diff_title(
            messages::PRODUCT_NAME,
            &md(&diff.before_target),
            &md(&diff.after_target)
        )
    );
    if diff.is_empty() {
        let _ = write!(out, "\n{}\n", messages::REPORT_NO_CHANGES);
        return out;
    }
    section(&mut out, messages::REPORT_SUBDOMAINS, &diff.subdomains);
    section(&mut out, messages::REPORT_LIVE_HOSTS, &diff.live_hosts);
    section(&mut out, messages::REPORT_CVE_FINDINGS, &diff.cves);
    section(&mut out, messages::REPORT_EXPOSURES, &diff.exposures);
    section(&mut out, messages::REPORT_POSTURE, &diff.posture);
    section(
        &mut out,
        messages::REPORT_TAKEOVER_CANDIDATES,
        &diff.takeovers,
    );
    section(&mut out, messages::REPORT_TECHNOLOGIES, &diff.technologies);
    if !diff.version_changes.is_empty() {
        let _ = write!(out, "\n## {}\n\n", messages::REPORT_VERSION_CHANGES);
        for change in &diff.version_changes {
            let _ = writeln!(
                out,
                "- {} {}: {} → {}",
                md(&change.host),
                md(&change.product),
                md(&change.before),
                md(&change.after)
            );
        }
    }
    section(&mut out, messages::REPORT_CONTENT, &diff.content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixtures;
    use crate::sanitize::SafeText;

    #[test]
    fn identical_reports_have_no_changes() {
        let report = fixtures::report();
        assert!(compare(&report, &report).is_empty());
    }

    #[test]
    fn version_changes_and_fixed_cves_are_reported() {
        let before = fixtures::report();
        let mut after = fixtures::report();
        let technology = &mut after.hosts[0].technologies[0];
        technology.version = Some(SafeText::from_trusted("8.3.10"));
        technology.findings.clear();
        after.hosts[0].exposures.clear();
        let diff = compare(&before, &after);
        assert_eq!(diff.version_changes.len(), 1);
        assert_eq!(diff.cves.removed.len(), 1);
        assert_eq!(diff.exposures.removed.len(), 1);
        assert!(!diff.adds_findings());
        assert!(compare(&after, &before).adds_findings());
        let text = render_markdown(&diff);
        assert!(text.contains("7.4.3 → 8.3.10"));
    }
}
