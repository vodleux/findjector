use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use crate::fingerprint::rules::Product;
use crate::intel::cache::{self, CacheStore};
use crate::intel::eol::{self, EolResponse, EolResult};
use crate::intel::epss::{self, EpssValue};
use crate::intel::exploitdb::{self, ExploitRow};
use crate::intel::kev::{self, KevCatalog, KevEntry};
use crate::intel::matcher;
use crate::intel::nvd::{self, NvdResponse, NvdVulnerability};
use crate::intel::osv::{self, OsvResponse, OsvVulnerability};
use crate::intel::version::Version;
use crate::messages;
use crate::report::model::{
    Confidence, CveFinding, CvssScore, EpssScore, ExploitReference, IntelSourceStatus,
    KnownExploited, Lifecycle,
};
use crate::sanitize::SafeText;

const SUMMARY_CHARS: usize = 500;
const TITLE_CHARS: usize = 200;
const MAX_FINDINGS_PER_TECHNOLOGY: usize = 200;

pub struct Assessment {
    pub cpe: Option<String>,
    pub lifecycle: Option<Lifecycle>,
    pub vulnerability_note: SafeText,
    pub findings: Vec<CveFinding>,
}

type NvdCache = BTreeMap<String, Option<Arc<Vec<NvdVulnerability>>>>;
type OsvCache = BTreeMap<String, Option<Arc<Vec<OsvVulnerability>>>>;
type EolCache = BTreeMap<String, Option<Arc<EolResult>>>;

pub struct IntelStore {
    cache: Option<CacheStore>,
    kev: BTreeMap<String, KevEntry>,
    epss: BTreeMap<String, EpssValue>,
    exploits: BTreeMap<String, Vec<ExploitRow>>,
    nvd: Mutex<NvdCache>,
    osv: Mutex<OsvCache>,
    eol: Mutex<EolCache>,
    notes: Mutex<Vec<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl IntelStore {
    pub fn open(root: &Path) -> Self {
        let mut notes = Vec::new();
        let cache = match CacheStore::open(root.to_path_buf()) {
            Ok(cache) => Some(cache),
            Err(error) => {
                notes.push(messages::intel_cache_unreadable(&error.to_string()));
                None
            }
        };
        let mut store = Self {
            cache,
            kev: BTreeMap::new(),
            epss: BTreeMap::new(),
            exploits: BTreeMap::new(),
            nvd: Mutex::new(BTreeMap::new()),
            osv: Mutex::new(BTreeMap::new()),
            eol: Mutex::new(BTreeMap::new()),
            notes: Mutex::new(notes),
        };
        store.load_tables();
        store
    }

    pub fn empty() -> Self {
        Self {
            cache: None,
            kev: BTreeMap::new(),
            epss: BTreeMap::new(),
            exploits: BTreeMap::new(),
            nvd: Mutex::new(BTreeMap::new()),
            osv: Mutex::new(BTreeMap::new()),
            eol: Mutex::new(BTreeMap::new()),
            notes: Mutex::new(Vec::new()),
        }
    }

    fn note(&self, message: String) {
        lock(&self.notes).push(message);
    }

    fn load_tables(&mut self) {
        let Some(cache) = &self.cache else {
            return;
        };
        if cache.has_file("kev", "catalog.json") {
            match cache
                .read_source("kev", "catalog.json")
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<KevCatalog>(&bytes).map_err(|error| error.to_string())
                }) {
                Ok(catalog) => self.kev = kev::index(&catalog.vulnerabilities),
                Err(detail) => self.note(messages::intel_source_unreadable("kev", &detail)),
            }
        }
        if cache.has_file("epss", "scores.csv.gz") {
            match cache
                .read_source("epss", "scores.csv.gz")
                .and_then(|bytes| epss::load_gz(&bytes))
            {
                Ok(table) => self.epss = table.scores,
                Err(error) => {
                    self.note(messages::intel_source_unreadable(
                        "epss",
                        &error.to_string(),
                    ));
                }
            }
        }
        if cache.has_file("exploitdb", "files_exploits.csv") {
            match cache
                .read_source("exploitdb", "files_exploits.csv")
                .map_err(|error| error.to_string())
                .and_then(|bytes| exploitdb::load_csv(&bytes))
            {
                Ok(index) => self.exploits = index.by_cve,
                Err(detail) => self.note(messages::intel_source_unreadable("exploitdb", &detail)),
            }
        }
    }

    pub fn notes(&self) -> Vec<String> {
        lock(&self.notes).clone()
    }

    pub fn source_status(&self) -> Vec<IntelSourceStatus> {
        let used = BTreeMap::from([
            ("nvd", lock(&self.nvd).keys().cloned().collect()),
            ("osv", lock(&self.osv).keys().cloned().collect()),
            (
                "eol",
                lock(&self.eol)
                    .keys()
                    .map(|slug| cache::eol_file_name(slug))
                    .collect(),
            ),
        ]);
        self.cache
            .as_ref()
            .map(|cache| cache.status_rows(&used))
            .unwrap_or_default()
    }

    pub fn needs_refresh(&self, source: &str) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.needs_refresh(source))
    }

    pub fn has_fresh_nvd(&self, vendor: &str, product: &str) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.is_fresh("nvd", &cache::nvd_file_name(vendor, product)))
    }

    pub fn has_fresh_osv(&self, ecosystem: &str, package: &str) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.is_fresh("osv", &cache::osv_file_name(ecosystem, package)))
    }

    fn osv_entries(&self, ecosystem: &str, package: &str) -> Option<Arc<Vec<OsvVulnerability>>> {
        let file = cache::osv_file_name(ecosystem, package);
        if let Some(cached) = lock(&self.osv).get(&file) {
            return cached.clone();
        }
        let loaded = self.cache.as_ref().and_then(|cache| {
            if !cache.has_file("osv", &file) {
                return None;
            }
            match cache
                .read_source("osv", &file)
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<OsvResponse>(&bytes).map_err(|error| error.to_string())
                }) {
                Ok(parsed) => Some(Arc::new(parsed.vulns)),
                Err(detail) => {
                    self.note(messages::intel_source_unreadable(
                        &format!("osv/{file}"),
                        &detail,
                    ));
                    None
                }
            }
        });
        lock(&self.osv).insert(file, loaded.clone());
        loaded
    }

    fn osv_finding(
        &self,
        vulnerability: &OsvVulnerability,
        ecosystem: &str,
        package: &str,
        version: &str,
    ) -> CveFinding {
        let id = osv::cve_alias(vulnerability)
            .unwrap_or(&vulnerability.id)
            .to_owned();
        let cvss = osv::cvss_vector(vulnerability).and_then(|vector| {
            let score = osv::cvss3_base_score(vector)?;
            Some(CvssScore {
                version: SafeText::from_trusted(if vector.starts_with("CVSS:3.0") {
                    "3.0"
                } else {
                    "3.1"
                }),
                score,
                severity: SafeText::from_trusted(osv::severity_for_score(score)),
                vector: SafeText::from_untrusted(vector),
            })
        });
        let known_exploited = self.kev.get(&id).map(|entry| KnownExploited {
            date_added: SafeText::from_untrusted(&entry.date_added),
            ransomware_use: kev::ransomware_known(entry),
        });
        let epss = self.epss.get(&id).map(|value| EpssScore {
            score: value.score,
            percentile: value.percentile,
        });
        let exploit_references = self
            .exploits
            .get(&id)
            .map(|rows| {
                rows.iter()
                    .map(|row| ExploitReference {
                        edb_id: row.id,
                        title: SafeText::from_untrusted_with_limit(&row.description, TITLE_CHARS),
                        url: messages::exploit_db_url(row.id),
                        verified: row.verified,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut caveats = Vec::new();
        if osv::cve_alias(vulnerability).is_none() {
            caveats.push(SafeText::from_trusted(messages::CAVEAT_NO_CVE_ALIAS));
        }
        if cvss.is_none()
            && let Some(label) = osv::severity_label(vulnerability)
        {
            caveats.push(SafeText::from_untrusted(
                &messages::caveat_advisory_severity(&label),
            ));
        }
        let summary = vulnerability
            .summary
            .as_deref()
            .or(vulnerability.details.as_deref())
            .unwrap_or_default();
        CveFinding {
            cve: SafeText::from_untrusted(&id),
            statement: messages::OSV_STATEMENT.to_owned(),
            summary: SafeText::from_untrusted_with_limit(summary, SUMMARY_CHARS),
            published: vulnerability
                .published
                .as_deref()
                .map(SafeText::from_untrusted),
            cvss,
            known_exploited,
            epss,
            exploit_references,
            match_evidence: SafeText::from_untrusted(&messages::osv_match_evidence(
                &vulnerability.id,
                ecosystem,
                package,
                version,
            )),
            caveats,
        }
    }

    pub fn has_fresh_eol(&self, slug: &str) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.is_fresh("eol", &cache::eol_file_name(slug)))
    }

    fn nvd_entries(&self, vendor: &str, product: &str) -> Option<Arc<Vec<NvdVulnerability>>> {
        let file = cache::nvd_file_name(vendor, product);
        if let Some(cached) = lock(&self.nvd).get(&file) {
            return cached.clone();
        }
        let loaded = self.cache.as_ref().and_then(|cache| {
            if !cache.has_file("nvd", &file) {
                return None;
            }
            match cache
                .read_source("nvd", &file)
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<NvdResponse>(&bytes).map_err(|error| error.to_string())
                }) {
                Ok(parsed) => Some(Arc::new(parsed.vulnerabilities)),
                Err(detail) => {
                    self.note(messages::intel_source_unreadable(
                        &format!("nvd/{file}"),
                        &detail,
                    ));
                    None
                }
            }
        });
        lock(&self.nvd).insert(file, loaded.clone());
        loaded
    }

    fn eol_result(&self, slug: &str) -> Option<Arc<EolResult>> {
        if let Some(cached) = lock(&self.eol).get(slug) {
            return cached.clone();
        }
        let file = cache::eol_file_name(slug);
        let loaded = self.cache.as_ref().and_then(|cache| {
            if !cache.has_file("eol", &file) {
                return None;
            }
            match cache
                .read_source("eol", &file)
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<EolResponse>(&bytes).map_err(|error| error.to_string())
                }) {
                Ok(parsed) => Some(Arc::new(parsed.result)),
                Err(detail) => {
                    self.note(messages::intel_source_unreadable(
                        &format!("eol/{file}"),
                        &detail,
                    ));
                    None
                }
            }
        });
        lock(&self.eol).insert(slug.to_owned(), loaded.clone());
        loaded
    }

    fn lifecycle(&self, product: &Product, version: &Version) -> Option<Lifecycle> {
        let slug = product.eol.as_deref()?;
        let result = self.eol_result(slug)?;
        let release = eol::match_cycle(&result.releases, version)?;
        Some(Lifecycle {
            cycle: SafeText::from_untrusted(&release.name),
            end_of_life: release.is_eol,
            end_of_life_date: release.eol_from.as_deref().map(SafeText::from_untrusted),
            latest_in_cycle: release
                .latest
                .as_ref()
                .map(|latest| SafeText::from_untrusted(&latest.name)),
            behind_latest: eol::is_behind(release, version, product.scheme),
        })
    }

    fn finding(
        &self,
        vulnerability: &NvdVulnerability,
        detail: &matcher::MatchDetail,
        distro: bool,
    ) -> CveFinding {
        let cve = &vulnerability.cve;
        let id = cve.id.clone();
        let cvss = nvd::best_cvss(cve).and_then(|data| {
            let score = data
                .base_score
                .filter(|score| score.is_finite() && (0.0..=10.0).contains(score))?;
            Some(CvssScore {
                version: SafeText::from_untrusted(&data.version),
                score,
                severity: SafeText::from_untrusted(
                    data.base_severity.as_deref().unwrap_or_default(),
                ),
                vector: SafeText::from_untrusted(data.vector_string.as_deref().unwrap_or_default()),
            })
        });
        let known_exploited = self.kev.get(&id).map(|entry| KnownExploited {
            date_added: SafeText::from_untrusted(&entry.date_added),
            ransomware_use: kev::ransomware_known(entry),
        });
        let epss = self.epss.get(&id).map(|value| EpssScore {
            score: value.score,
            percentile: value.percentile,
        });
        let exploit_references = self
            .exploits
            .get(&id)
            .map(|rows| {
                rows.iter()
                    .map(|row| ExploitReference {
                        edb_id: row.id,
                        title: SafeText::from_untrusted_with_limit(&row.description, TITLE_CHARS),
                        url: messages::exploit_db_url(row.id),
                        verified: row.verified,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut caveats = Vec::new();
        if distro {
            caveats.push(SafeText::from_trusted(messages::CAVEAT_BACKPORT));
        }
        if !detail.conditions.is_empty() {
            caveats.push(SafeText::from_untrusted(&messages::caveat_conditions(
                &detail.conditions.join(", "),
            )));
        }
        if cve.vuln_status.as_deref().is_some_and(|status| {
            matches!(
                status,
                "Awaiting Analysis" | "Received" | "Undergoing Analysis"
            )
        }) {
            caveats.push(SafeText::from_trusted(messages::CAVEAT_UNANALYSED));
        }
        CveFinding {
            cve: SafeText::from_untrusted(&id),
            statement: messages::CVE_STATEMENT.to_owned(),
            summary: SafeText::from_untrusted_with_limit(&nvd::english_summary(cve), SUMMARY_CHARS),
            published: cve.published.as_deref().map(SafeText::from_untrusted),
            cvss,
            known_exploited,
            epss,
            exploit_references,
            match_evidence: SafeText::from_untrusted(&messages::match_evidence(
                &detail.criteria,
                &detail.range,
            )),
            caveats,
        }
    }

    pub fn assess(
        &self,
        product: &Product,
        version: Option<&str>,
        confidence: Confidence,
        distro: bool,
    ) -> Assessment {
        let cpe = product
            .cpes
            .first()
            .map(|(vendor, name)| crate::intel::cpe::format_name(vendor, name, version));
        let unknown = |note: &str| Assessment {
            cpe: cpe.clone(),
            lifecycle: None,
            vulnerability_note: SafeText::from_trusted(note),
            findings: Vec::new(),
        };
        let Some(text) = version else {
            return unknown(messages::VERSION_UNKNOWN_NOTE);
        };
        let Some(parsed) = Version::parse(text, product.scheme) else {
            return unknown(messages::VERSION_UNPARSEABLE_NOTE);
        };
        let lifecycle = self.lifecycle(product, &parsed);
        let partial = |note: &str| Assessment {
            cpe: cpe.clone(),
            lifecycle: lifecycle.clone(),
            vulnerability_note: SafeText::from_trusted(note),
            findings: Vec::new(),
        };
        if confidence == Confidence::Low || !product.is_exact_version(text) {
            return partial(messages::VERSION_INCOMPLETE_NOTE);
        }
        if product.cpes.is_empty() && product.osv.is_empty() {
            return match &product.version_note {
                Some(note) => Assessment {
                    cpe: None,
                    lifecycle,
                    vulnerability_note: SafeText::from_untrusted(note),
                    findings: Vec::new(),
                },
                None => partial(messages::NO_CPE_NOTE),
            };
        }
        let mut findings: Vec<CveFinding> = Vec::new();
        let mut any_cache = false;
        for (vendor, name) in &product.cpes {
            let Some(entries) = self.nvd_entries(vendor, name) else {
                continue;
            };
            any_cache = true;
            for vulnerability in entries.iter() {
                if nvd::is_rejected(&vulnerability.cve)
                    || !nvd::is_valid_cve_id(&vulnerability.cve.id)
                    || findings
                        .iter()
                        .any(|existing| existing.cve.as_str() == vulnerability.cve.id)
                {
                    continue;
                }
                if let Some(detail) =
                    matcher::match_cve(&vulnerability.cve, vendor, name, &parsed, product.scheme)
                {
                    findings.push(self.finding(vulnerability, &detail, distro));
                }
            }
        }
        for (ecosystem, package) in &product.osv {
            let Some(entries) = self.osv_entries(ecosystem, package) else {
                continue;
            };
            any_cache = true;
            for vulnerability in entries.iter() {
                if !osv::affects(vulnerability, ecosystem, package, text) {
                    continue;
                }
                let id = osv::cve_alias(vulnerability).unwrap_or(&vulnerability.id);
                if findings.iter().any(|existing| existing.cve.as_str() == id) {
                    continue;
                }
                findings.push(self.osv_finding(vulnerability, ecosystem, package, text));
            }
        }
        if !any_cache {
            return partial(messages::NVD_CACHE_MISSING_NOTE);
        }
        sort_findings(&mut findings);
        findings.truncate(MAX_FINDINGS_PER_TECHNOLOGY);
        let note = match (findings.is_empty(), distro) {
            (true, _) => messages::NO_MATCHING_CVE_NOTE,
            (false, true) => messages::CVE_DISTRO_NOTE,
            (false, false) => messages::CVE_FOUND_NOTE,
        };
        Assessment {
            cpe,
            lifecycle,
            vulnerability_note: SafeText::from_trusted(note),
            findings,
        }
    }
}

fn score(value: Option<f64>) -> f64 {
    value.unwrap_or(0.0)
}

pub fn finding_priority(left: &CveFinding, right: &CveFinding) -> std::cmp::Ordering {
    right
        .known_exploited
        .is_some()
        .cmp(&left.known_exploited.is_some())
        .then_with(|| {
            score(right.epss.as_ref().map(|value| value.score))
                .total_cmp(&score(left.epss.as_ref().map(|value| value.score)))
        })
        .then_with(|| {
            score(right.cvss.as_ref().map(|value| value.score))
                .total_cmp(&score(left.cvss.as_ref().map(|value| value.score)))
        })
        .then_with(|| left.cve.as_str().cmp(right.cve.as_str()))
}

pub fn sort_findings(findings: &mut [CveFinding]) {
    findings.sort_by(finding_priority);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::rules;
    use crate::fsio;

    const NVD: &str = r#"{"totalResults":3,"vulnerabilities":[
        {"cve":{"id":"CVE-2024-4577","vulnStatus":"Analyzed","published":"2024-06-09T20:15:52.397","descriptions":[{"lang":"en","value":"PHP CGI argument injection"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"7.4.0","versionEndExcluding":"8.1.29"}]}]}]}},
        {"cve":{"id":"CVE-2099-0002","vulnStatus":"Rejected","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"99"}]}]}]}},
        {"cve":{"id":"CVE-2099-0003","vulnStatus":"Analyzed","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"}]}]}]}}
    ]}"#;

    fn store_with_fixture() -> (IntelStore, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "findjector-store-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        fsio::ensure_private_dir(&root).unwrap();
        let mut cache = CacheStore::open(root.clone()).unwrap();
        cache
            .write_file("nvd", &cache::nvd_file_name("php", "php"), NVD.as_bytes())
            .unwrap();
        cache.record_source("nvd", 3).unwrap();
        cache
            .write_file(
                "kev",
                "catalog.json",
                br#"{"vulnerabilities":[{"cveID":"CVE-2024-4577","dateAdded":"2024-06-12","knownRansomwareCampaignUse":"Known"}]}"#,
            )
            .unwrap();
        cache
            .write_file(
                "eol",
                &cache::eol_file_name("php"),
                br#"{"result":{"releases":[{"name":"7.4","isEol":true,"eolFrom":"2022-11-28","latest":{"name":"7.4.33"}}]}}"#,
            )
            .unwrap();
        (IntelStore::open(&root), root)
    }

    fn php() -> Product {
        let rules = rules::builtin().unwrap();
        let index = rules.find("php").unwrap();
        rules.product(index).unwrap().clone()
    }

    #[test]
    fn exact_versions_are_mapped_with_kev_and_lifecycle() {
        let (store, root) = store_with_fixture();
        let assessment = store.assess(&php(), Some("7.4.3"), Confidence::Medium, false);
        let ids: Vec<&str> = assessment
            .findings
            .iter()
            .map(|finding| finding.cve.as_str())
            .collect();
        assert_eq!(ids, vec!["CVE-2024-4577"]);
        let finding = &assessment.findings[0];
        assert_eq!(finding.statement, "potentially affected");
        assert!(finding.known_exploited.as_ref().unwrap().ransomware_use);
        assert_eq!(finding.cvss.as_ref().unwrap().score, 9.8);
        let lifecycle = assessment.lifecycle.unwrap();
        assert!(lifecycle.end_of_life);
        assert!(lifecycle.behind_latest);
        assert_eq!(
            assessment.cpe.as_deref(),
            Some("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unknown_partial_or_low_confidence_versions_get_no_cve_claims() {
        let (store, root) = store_with_fixture();
        for (version, confidence) in [
            (None, Confidence::Low),
            (Some("7.4"), Confidence::Low),
            (Some("7.4.3"), Confidence::Low),
            (Some("not-a-version"), Confidence::Medium),
        ] {
            let assessment = store.assess(&php(), version, confidence, false);
            assert!(assessment.findings.is_empty(), "{version:?}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn distribution_banners_carry_a_backport_caveat() {
        let (store, root) = store_with_fixture();
        let assessment = store.assess(&php(), Some("7.4.3"), Confidence::Medium, true);
        assert_eq!(
            assessment.vulnerability_note.as_str(),
            messages::CVE_DISTRO_NOTE
        );
        assert!(
            assessment.findings[0]
                .caveats
                .iter()
                .any(|caveat| caveat.as_str() == messages::CAVEAT_BACKPORT)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_cache_is_reported_instead_of_claiming_no_cves() {
        let store = IntelStore::empty();
        let assessment = store.assess(&php(), Some("8.3.1"), Confidence::High, false);
        assert!(assessment.findings.is_empty());
        assert_eq!(
            assessment.vulnerability_note.as_str(),
            messages::NVD_CACHE_MISSING_NOTE
        );
    }

    #[test]
    fn corrupt_cache_files_become_notes() {
        let root = std::env::temp_dir().join(format!("findjector-corrupt-{}", fastrand::u64(..)));
        fsio::ensure_private_dir(&root).unwrap();
        let cache = CacheStore::open(root.clone()).unwrap();
        cache
            .write_file("kev", "catalog.json", b"{not json")
            .unwrap();
        cache
            .write_file("nvd", &cache::nvd_file_name("php", "php"), b"[1,2")
            .unwrap();
        let store = IntelStore::open(&root);
        let assessment = store.assess(&php(), Some("8.3.1"), Confidence::High, false);
        assert!(assessment.findings.is_empty());
        assert!(store.notes().len() >= 2);
        let _ = std::fs::remove_dir_all(root);
    }
}
