use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde::de::DeserializeOwned;

use crate::fingerprint::rules::Product;
use crate::fingerprint::wordpress::ExtensionKind;
use crate::intel::cache::{self, CacheStore};
use crate::intel::distro::{Banner, Family, Judgement, PackageRecords, State, Verdict};
use crate::intel::eol::{self, EolResponse, EolResult};
use crate::intel::epss::{self, EpssValue};
use crate::intel::exploitdb::{self, ExploitRow};
use crate::intel::kev::{self, KevCatalog, KevEntry};
use crate::intel::matcher;
use crate::intel::nvd::{self, NvdResponse, NvdVulnerability};
use crate::intel::osv::{self, OsvResponse, OsvVulnerability};
use crate::intel::redhat::{self, Installation, RedHatRecords};
use crate::intel::version::{Version, VersionScheme};
use crate::intel::wpvuln::{self, WpExtension, WpResponse, WpVulnerability};
use crate::messages;
use crate::report::model::{
    Confidence, CveFinding, CvssScore, DistributionPackage, EpssScore, ExploitReference,
    IntelSourceStatus, KnownExploited, Lifecycle, Note, PackageFix, PackageFixStatus, ReleaseFix,
    ReleaseFixState, RuledOutCve,
};
use crate::sanitize::SafeText;

const SUMMARY_CHARS: usize = 500;
const TITLE_CHARS: usize = 200;
const MAX_FINDINGS_PER_TECHNOLOGY: usize = 1_000;

pub struct Assessment {
    pub cpe: Option<String>,
    pub lifecycle: Option<Lifecycle>,
    pub vulnerability_note: SafeText,
    pub cves_checked: bool,
    pub complete: bool,
    pub package: Option<DistributionPackage>,
    pub findings: Vec<CveFinding>,
}

enum PackageEvidence {
    Tracker {
        records: Arc<PackageRecords>,
        releases: Vec<String>,
        installed: Option<String>,
    },
    RedHat {
        records: Arc<RedHatRecords>,
        lines: Vec<String>,
        installation: Installation,
    },
}

impl PackageEvidence {
    fn releases(&self) -> &[String] {
        match self {
            Self::Tracker { releases, .. } => releases,
            Self::RedHat { lines, .. } => lines,
        }
    }

    fn installed(&self) -> Option<&str> {
        match self {
            Self::Tracker { installed, .. } => installed.as_deref(),
            Self::RedHat { .. } => None,
        }
    }

    fn judge(&self, cve: &str, published: Option<&str>, version: &str) -> Option<Judgement> {
        match self {
            Self::Tracker {
                records,
                releases,
                installed,
            } => records.judge(cve, published, releases, version, installed.as_deref()),
            Self::RedHat {
                records,
                lines,
                installation,
            } => records.judge(cve, lines, version, *installation),
        }
    }
}

type Memo<T> = Mutex<BTreeMap<String, Option<Arc<T>>>>;

struct CveContext {
    known_exploited: Option<KnownExploited>,
    epss: Option<EpssScore>,
    exploit_references: Vec<ExploitReference>,
}

pub struct IntelStore {
    cache: Option<CacheStore>,
    kev: BTreeMap<String, KevEntry>,
    epss: BTreeMap<String, EpssValue>,
    exploits: BTreeMap<String, Vec<ExploitRow>>,
    nvd: Memo<Vec<NvdVulnerability>>,
    osv: Memo<Vec<OsvVulnerability>>,
    eol: Memo<EolResult>,
    wordpress: Memo<WpExtension>,
    distribution: Memo<PackageRecords>,
    red_hat: Memo<RedHatRecords>,
    notes: Mutex<Vec<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn used_files<T>(memo: &Memo<T>) -> Vec<String> {
    lock(memo).keys().cloned().collect()
}

impl IntelStore {
    pub fn open(root: &Path) -> Self {
        let mut store = Self::without_tables(root);
        store.load_tables();
        store
    }

    pub fn without_tables(root: &Path) -> Self {
        let mut notes = Vec::new();
        let cache = match CacheStore::open(root.to_path_buf()) {
            Ok(cache) => Some(cache),
            Err(error) => {
                notes.push(messages::intel_cache_unreadable(&error.to_string()));
                None
            }
        };
        Self {
            cache,
            notes: Mutex::new(notes),
            ..Self::empty()
        }
    }

    pub fn empty() -> Self {
        Self {
            cache: None,
            kev: BTreeMap::new(),
            epss: BTreeMap::new(),
            exploits: BTreeMap::new(),
            nvd: Memo::default(),
            osv: Memo::default(),
            eol: Memo::default(),
            wordpress: Memo::default(),
            distribution: Memo::default(),
            red_hat: Memo::default(),
            notes: Mutex::default(),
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

    pub fn finish(&self, notes: &mut Vec<Note>) -> Vec<IntelSourceStatus> {
        for line in self.notes() {
            notes.push(Note::warning("intel", &line));
        }
        let sources = self.source_status();
        if !sources.iter().any(|row| row.available) {
            notes.push(Note::warning("intel", messages::INTEL_CACHE_MISSING));
        }
        sources
    }

    pub fn source_status(&self) -> Vec<IntelSourceStatus> {
        let mut packages = used_files(&self.distribution);
        packages.extend(used_files(&self.red_hat));
        let used = BTreeMap::from([
            ("nvd", used_files(&self.nvd)),
            ("osv", used_files(&self.osv)),
            ("eol", used_files(&self.eol)),
            (cache::WPVULNERABILITY, used_files(&self.wordpress)),
            (cache::DISTRIBUTION, packages),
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

    fn load<T: DeserializeOwned, R>(
        &self,
        memo: &Memo<R>,
        source: &str,
        file: String,
        take: impl FnOnce(T) -> Option<R>,
    ) -> Option<Arc<R>> {
        if let Some(cached) = lock(memo).get(&file) {
            return cached.clone();
        }
        let loaded = self.cache.as_ref().and_then(|cache| {
            if !cache.has_file(source, &file) {
                return None;
            }
            match cache
                .read_source(source, &file)
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<T>(&bytes).map_err(|error| error.to_string())
                }) {
                Ok(parsed) => take(parsed).map(Arc::new),
                Err(detail) => {
                    self.note(messages::intel_source_unreadable(
                        &format!("{source}/{file}"),
                        &detail,
                    ));
                    None
                }
            }
        });
        lock(memo).insert(file, loaded.clone());
        loaded
    }

    fn osv_entries(&self, ecosystem: &str, package: &str) -> Option<Arc<Vec<OsvVulnerability>>> {
        self.load(
            &self.osv,
            "osv",
            cache::osv_file_name(ecosystem, package),
            |parsed: OsvResponse| Some(parsed.vulns),
        )
    }

    fn nvd_entries(&self, vendor: &str, product: &str) -> Option<Arc<Vec<NvdVulnerability>>> {
        self.load(
            &self.nvd,
            "nvd",
            cache::nvd_file_name(vendor, product),
            |parsed: NvdResponse| Some(parsed.vulnerabilities),
        )
    }

    fn eol_result(&self, slug: &str) -> Option<Arc<EolResult>> {
        self.load(
            &self.eol,
            "eol",
            cache::eol_file_name(slug),
            |parsed: EolResponse| Some(parsed.result),
        )
    }

    fn wordpress_entry(&self, kind: ExtensionKind, slug: &str) -> Option<Arc<WpExtension>> {
        self.load(
            &self.wordpress,
            cache::WPVULNERABILITY,
            cache::wordpress_file_name(kind.name(), slug),
            |parsed: WpResponse| parsed.data,
        )
    }

    fn package_records(&self, family: Family, package: &str) -> Option<Arc<PackageRecords>> {
        self.load(
            &self.distribution,
            cache::DISTRIBUTION,
            cache::osv_file_name(family.name(), package),
            |parsed: PackageRecords| (!parsed.releases.is_empty()).then_some(parsed),
        )
    }

    fn red_hat_records(&self, package: &str) -> Option<Arc<RedHatRecords>> {
        self.load(
            &self.red_hat,
            cache::DISTRIBUTION,
            cache::osv_file_name(Family::RedHat.name(), package),
            |parsed: RedHatRecords| (!parsed.lines.is_empty()).then_some(parsed),
        )
    }

    fn has_distribution(&self, family: Family, package: &str) -> bool {
        self.cache.as_ref().is_some_and(|cache| {
            cache.has_file(
                cache::DISTRIBUTION,
                &cache::osv_file_name(family.publisher().name(), package),
            )
        })
    }

    pub fn has_fresh_distribution(&self, family: Family, package: &str) -> bool {
        self.cache.as_ref().is_some_and(|cache| {
            cache.is_fresh(
                cache::DISTRIBUTION,
                &cache::osv_file_name(family.publisher().name(), package),
            )
        })
    }

    fn context(&self, id: &str) -> CveContext {
        CveContext {
            known_exploited: self.kev.get(id).map(|entry| KnownExploited {
                date_added: SafeText::from_untrusted(&entry.date_added),
                ransomware_use: kev::ransomware_known(entry),
            }),
            epss: self.epss.get(id).map(|value| EpssScore {
                score: value.score,
                percentile: value.percentile,
            }),
            exploit_references: self
                .exploits
                .get(id)
                .map(|rows| {
                    rows.iter()
                        .map(|row| ExploitReference {
                            edb_id: row.id,
                            title: SafeText::from_untrusted_with_limit(
                                &row.description,
                                TITLE_CHARS,
                            ),
                            url: messages::exploit_db_url(row.id),
                            verified: row.verified,
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    pub fn has_fresh_wordpress(&self, kind: ExtensionKind, slug: &str) -> bool {
        self.cache.as_ref().is_some_and(|cache| {
            cache.is_fresh(
                cache::WPVULNERABILITY,
                &cache::wordpress_file_name(kind.name(), slug),
            )
        })
    }

    fn wordpress_finding(
        &self,
        id: &str,
        entry: &WpVulnerability,
        slug: &str,
        version: &Version,
    ) -> CveFinding {
        let context = self.context(id);
        let mut caveats = Vec::new();
        if let Some(range) = entry.narrower_range(version) {
            caveats.push(SafeText::from_untrusted(&messages::caveat_narrower_range(
                &range,
            )));
        }
        if entry.cve().is_none() {
            caveats.push(SafeText::from_trusted(messages::CAVEAT_POSSIBLE_DUPLICATE));
        }
        if entry.operator.is_unfixed() {
            caveats.push(SafeText::from_trusted(messages::CAVEAT_UNFIXED));
        }
        CveFinding {
            cve: SafeText::from_untrusted(id),
            statement: messages::WORDPRESS_STATEMENT.to_owned(),
            summary: SafeText::from_untrusted_with_limit(&entry.summary(), SUMMARY_CHARS),
            published: entry.published().map(SafeText::from_untrusted),
            cvss: entry.score().map(|value| CvssScore {
                version: SafeText::from_untrusted(&value.version),
                score: value.score,
                severity: SafeText::from_trusted(osv::severity_for_score(value.score)),
                vector: SafeText::from_untrusted(&value.vector),
            }),
            known_exploited: context.known_exploited,
            epss: context.epss,
            exploit_references: context.exploit_references,
            match_evidence: SafeText::from_untrusted(&messages::wordpress_match_evidence(
                slug,
                version.as_str(),
                &entry.operator.describe(),
                entry.advisory_link().unwrap_or_default(),
            )),
            caveats,
            package_fix: None,
        }
    }

    pub fn assess_wordpress(
        &self,
        kind: ExtensionKind,
        slug: &str,
        version: Option<&str>,
    ) -> Assessment {
        let entry = self.wordpress_entry(kind, slug);
        let mut remarks = Vec::new();
        if let Some(extension) = entry.as_ref().filter(|extension| extension.is_closed()) {
            remarks.push(messages::wordpress_closed_note(
                extension.closed_date.as_deref(),
                extension.closed_reason.as_deref(),
            ));
        }
        let finish =
            |note: &str, mut remarks: Vec<String>, checked, mut findings: Vec<CveFinding>| {
                sort_findings(&mut findings);
                let truncated = findings.len() > MAX_FINDINGS_PER_TECHNOLOGY;
                findings.truncate(MAX_FINDINGS_PER_TECHNOLOGY);
                remarks.insert(0, note.to_owned());
                Assessment {
                    cpe: None,
                    lifecycle: None,
                    vulnerability_note: SafeText::from_untrusted(&remarks.join("; ")),
                    cves_checked: checked,
                    complete: checked && !truncated,
                    package: None,
                    findings,
                }
            };
        let Some(text) = version else {
            return finish(messages::VERSION_UNKNOWN_NOTE, remarks, false, Vec::new());
        };
        let Some(parsed) = Version::parse(text, VersionScheme::Generic) else {
            return finish(
                messages::VERSION_UNPARSEABLE_NOTE,
                remarks,
                false,
                Vec::new(),
            );
        };
        let Some(extension) = entry else {
            return finish(
                messages::WORDPRESS_NOT_CACHED_NOTE,
                remarks,
                false,
                Vec::new(),
            );
        };
        if !extension.is_known() {
            return finish(
                messages::WORDPRESS_UNKNOWN_SLUG_NOTE,
                remarks,
                false,
                Vec::new(),
            );
        }
        let found = wpvuln::matches(&extension, &parsed);
        let mut findings: Vec<CveFinding> = found
            .with_cve
            .iter()
            .map(|(id, entry)| self.wordpress_finding(id, entry, slug, &parsed))
            .collect();
        findings.extend(found.without_cve.iter().filter_map(|entry| {
            entry
                .local_id()
                .map(|id| self.wordpress_finding(&id, entry, slug, &parsed))
        }));
        if found.unusable > 0 {
            remarks.push(messages::wordpress_unusable_records(found.unusable));
        }
        let note = if findings.is_empty() {
            messages::WORDPRESS_NO_MATCH_NOTE
        } else {
            messages::WORDPRESS_FOUND_NOTE
        };
        finish(note, remarks, true, findings)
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
        let context = self.context(&id);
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
            known_exploited: context.known_exploited,
            epss: context.epss,
            exploit_references: context.exploit_references,
            match_evidence: SafeText::from_untrusted(&messages::osv_match_evidence(
                &vulnerability.id,
                ecosystem,
                package,
                version,
            )),
            caveats,
            package_fix: None,
        }
    }

    pub fn has_fresh_eol(&self, slug: &str) -> bool {
        self.cache
            .as_ref()
            .is_some_and(|cache| cache.is_fresh("eol", &cache::eol_file_name(slug)))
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
        let context = self.context(&id);
        let mut caveats = Vec::new();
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
            known_exploited: context.known_exploited,
            epss: context.epss,
            exploit_references: context.exploit_references,
            match_evidence: SafeText::from_untrusted(&messages::match_evidence(
                &detail.criteria,
                &detail.range,
            )),
            caveats,
            package_fix: None,
        }
    }

    fn package_evidence(
        &self,
        banner: &Banner,
        name: &str,
        version: &str,
    ) -> Option<PackageEvidence> {
        if let Some(server) = &banner.web_server {
            let servers = self.red_hat_records(redhat::WEB_SERVER)?;
            let records = self.red_hat_records(name)?;
            let lines = records.candidates(version, &servers.majors(server));
            let vendor_built = [redhat::WEB_SERVER, redhat::CRYPTO_LIBRARY].contains(&name);
            return (!lines.is_empty()).then(|| PackageEvidence::RedHat {
                lines,
                installation: Installation {
                    rebuilt: banner.family.is_rebuilt(),
                    keeps_fixes: vendor_built && banner.family != Family::CentOsStream,
                },
                records,
            });
        }
        let records = self.package_records(banner.family, name)?;
        let banner = Banner {
            installed: banner
                .installed
                .as_deref()
                .and_then(|installed| records.package_version(installed)),
            ..banner.clone()
        };
        let releases: Vec<String> = records
            .candidates(&banner, version)
            .into_iter()
            .map(str::to_owned)
            .collect();
        (!releases.is_empty()).then_some(PackageEvidence::Tracker {
            releases,
            installed: banner.installed,
            records,
        })
    }

    fn judge_package(
        &self,
        banner: &Banner,
        name: &str,
        version: &str,
        elsewhere: &BTreeSet<String>,
        findings: &mut Vec<CveFinding>,
    ) -> Option<DistributionPackage> {
        let evidence = self.package_evidence(banner, name, version)?;
        let releases = evidence.releases();
        let mut ruled_out = Vec::new();
        findings.retain_mut(|finding| {
            let published = finding.published.as_ref().map(SafeText::as_str);
            let judgement = evidence.judge(finding.cve.as_str(), published, version);
            let unrecorded = judgement
                .as_ref()
                .is_none_or(|judgement| judgement.verdict == Verdict::NotListed);
            if unrecorded && elsewhere.contains(finding.cve.as_str()) {
                ruled_out.push(RuledOutCve {
                    cve: finding.cve.clone(),
                    reason: SafeText::from_trusted(messages::RULED_OUT_OTHER_SYSTEM),
                });
                return false;
            }
            let Some(judgement) = judgement else {
                return true;
            };
            let details = release_details(banner.family, &judgement);
            let status = match judgement.verdict {
                Verdict::RuledOut => {
                    ruled_out.push(RuledOutCve {
                        cve: finding.cve.clone(),
                        reason: SafeText::from_untrusted(&details),
                    });
                    return false;
                }
                Verdict::Unpatched => PackageFixStatus::Unpatched,
                Verdict::Undetermined => PackageFixStatus::Undetermined,
                Verdict::NotListed => PackageFixStatus::NotListed,
            };
            finding.caveats.insert(
                0,
                SafeText::from_untrusted(&match status {
                    PackageFixStatus::Unpatched => messages::caveat_unpatched(&details),
                    PackageFixStatus::Undetermined => messages::caveat_undetermined(&details),
                    PackageFixStatus::NotListed => {
                        messages::caveat_not_listed(banner.family.name(), name)
                    }
                }),
            );
            finding.package_fix = Some(PackageFix {
                status,
                releases: judgement.releases.iter().map(release_fix).collect(),
            });
            true
        });
        ruled_out.sort_by(|left, right| left.cve.cmp(&right.cve));
        Some(DistributionPackage {
            distribution: SafeText::from_trusted(banner.family.name()),
            name: SafeText::from_untrusted(name),
            releases: releases
                .iter()
                .map(|release| SafeText::from_untrusted(release))
                .collect(),
            installed: evidence.installed().map(SafeText::from_untrusted),
            ruled_out,
        })
    }

    pub fn assess(
        &self,
        product: &Product,
        version: Option<&str>,
        confidence: Confidence,
        distro: bool,
        banner: Option<&Banner>,
    ) -> Assessment {
        let cpe = product
            .cpes
            .first()
            .map(|(vendor, name)| crate::intel::cpe::format_name(vendor, name, version));
        let unknown = |note: &str| Assessment {
            cpe: cpe.clone(),
            lifecycle: None,
            vulnerability_note: SafeText::from_trusted(note),
            cves_checked: false,
            complete: false,
            package: None,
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
            cves_checked: false,
            complete: false,
            package: None,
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
                    cves_checked: false,
                    complete: true,
                    package: None,
                    findings: Vec::new(),
                },
                None => partial(messages::NO_CPE_NOTE),
            };
        }
        let mut findings: Vec<CveFinding> = Vec::new();
        let mut elsewhere: BTreeSet<String> = BTreeSet::new();
        let mut cached = 0_usize;
        for (vendor, name) in &product.cpes {
            let Some(entries) = self.nvd_entries(vendor, name) else {
                continue;
            };
            cached = cached.saturating_add(1);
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
                    if banner.is_some_and(|banner| banner.family.excluded_by(&detail.conditions)) {
                        elsewhere.insert(vulnerability.cve.id.clone());
                    }
                    findings.push(self.finding(vulnerability, &detail));
                }
            }
        }
        for (ecosystem, package) in &product.osv {
            let Some(entries) = self.osv_entries(ecosystem, package) else {
                continue;
            };
            cached = cached.saturating_add(1);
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
        if cached == 0 {
            return partial(messages::NVD_CACHE_MISSING_NOTE);
        }
        let names = banner.map_or_else(Vec::new, |banner| product.packages(banner.family, text));
        let package = banner.and_then(|banner| {
            names
                .iter()
                .find_map(|name| self.judge_package(banner, name, text, &elsewhere, &mut findings))
        });
        if distro {
            for finding in findings
                .iter_mut()
                .filter(|finding| finding.package_fix.is_none())
            {
                finding
                    .caveats
                    .insert(0, SafeText::from_trusted(messages::CAVEAT_BACKPORT));
            }
        }
        sort_findings(&mut findings);
        let all_cached = cached == product.cpes.len().saturating_add(product.osv.len());
        let truncated = findings.len() > MAX_FINDINGS_PER_TECHNOLOGY;
        findings.truncate(MAX_FINDINGS_PER_TECHNOLOGY);
        let mut remarks = match (&package, findings.is_empty(), distro) {
            (Some(package), _, _) => vec![package_remark(
                banner.map_or(Family::Debian, |banner| banner.family),
                package,
                &findings,
            )],
            (None, true, _) => vec![messages::NO_MATCHING_CVE_NOTE.to_owned()],
            (None, false, true) => vec![messages::CVE_DISTRO_NOTE.to_owned()],
            (None, false, false) => vec![messages::CVE_FOUND_NOTE.to_owned()],
        };
        if !all_cached {
            remarks.push(messages::PARTIAL_DATA_NOTE.to_owned());
        }
        if package.is_none()
            && let Some(banner) = banner
            && let Some(name) = names
                .iter()
                .map(String::as_str)
                .chain(
                    banner
                        .web_server
                        .as_ref()
                        .filter(|_| !names.is_empty())
                        .map(|_| redhat::WEB_SERVER),
                )
                .find(|name| !self.has_distribution(banner.family, name))
        {
            remarks.push(messages::package_records_missing(
                banner.family.publisher().name(),
                name,
            ));
        }
        Assessment {
            cpe,
            lifecycle,
            vulnerability_note: SafeText::from_untrusted(&remarks.join("; ")),
            cves_checked: true,
            complete: all_cached && !truncated,
            package,
            findings,
        }
    }
}

fn release_fix((release, state): &(String, State)) -> ReleaseFix {
    let (kind, fix) = match state {
        State::Unfixed(fix) => (ReleaseFixState::Unfixed, Some(fix)),
        State::PerhapsFixed(fix) => (ReleaseFixState::PerhapsFixed, Some(fix)),
        State::Fixed(fix) => (ReleaseFixState::Fixed, Some(fix)),
        State::NotAffected => (ReleaseFixState::NotAffected, None),
        State::NotAffectedFrom(version) => {
            return ReleaseFix {
                release: SafeText::from_untrusted(release),
                state: ReleaseFixState::PerhapsFixed,
                fixed_in: Some(SafeText::from_untrusted(version)),
                paid: false,
            };
        }
        State::NotListed | State::NoRecord => (ReleaseFixState::NoRecord, None),
    };
    ReleaseFix {
        release: SafeText::from_untrusted(release),
        state: kind,
        fixed_in: fix
            .and_then(|fix| fix.fixed.as_deref())
            .map(SafeText::from_untrusted),
        paid: fix.is_some_and(|fix| fix.paid),
    }
}

fn release_details(family: Family, judgement: &Judgement) -> String {
    let parts: Vec<String> = judgement
        .releases
        .iter()
        .map(|(release, state)| {
            let text = match state {
                State::Unfixed(fix) | State::PerhapsFixed(fix) | State::Fixed(fix) => {
                    fix.fixed.as_ref().map_or_else(
                        || messages::release_without_fix(fix.unimportant),
                        |version| {
                            let channel = if fix.paid { family.paid_channel() } else { "" };
                            messages::release_fixed_in(version, channel)
                        },
                    )
                }
                State::NotAffected => messages::RELEASE_NOT_AFFECTED.to_owned(),
                State::NotAffectedFrom(version) => messages::release_not_affected_from(version),
                State::NotListed | State::NoRecord => messages::RELEASE_WITHOUT_RECORD.to_owned(),
            };
            format!("{} {release}: {text}", family.publisher().name())
        })
        .collect();
    parts.join(", ")
}

fn package_remark(
    family: Family,
    package: &DistributionPackage,
    findings: &[CveFinding],
) -> String {
    let count = |status: PackageFixStatus| {
        findings
            .iter()
            .filter(|finding| {
                finding
                    .package_fix
                    .as_ref()
                    .is_some_and(|fix| fix.status == status)
            })
            .count()
    };
    let mut newest: BTreeMap<&str, &str> = BTreeMap::new();
    for fix in findings
        .iter()
        .filter_map(|finding| finding.package_fix.as_ref())
        .flat_map(|fix| fix.releases.iter())
        .filter(|fix| !(fix.paid && family.is_rebuilt()))
    {
        if let Some(version) = &fix.fixed_in {
            let known = newest
                .entry(fix.release.as_str())
                .or_insert_with(|| version.as_str());
            if family.compare_versions(version.as_str(), known) == std::cmp::Ordering::Greater {
                *known = version.as_str();
            }
        }
    }
    let releases: Vec<&str> = package.releases.iter().map(SafeText::as_str).collect();
    messages::package_assessment(
        &messages::package_label(
            package.name.as_str(),
            package.installed.as_ref().map(SafeText::as_str),
            package.distribution.as_str(),
            &releases,
        ),
        &[
            (
                count(PackageFixStatus::Unpatched),
                messages::PACKAGE_UNPATCHED,
            ),
            (
                count(PackageFixStatus::Undetermined),
                messages::PACKAGE_UNDETERMINED,
            ),
            (
                count(PackageFixStatus::NotListed),
                messages::PACKAGE_NOT_LISTED,
            ),
            (package.ruled_out.len(), messages::PACKAGE_RULED_OUT),
        ],
        &newest.into_iter().collect::<Vec<_>>(),
    )
}

fn score(value: Option<f64>) -> f64 {
    value.unwrap_or(0.0)
}

pub fn finding_priority(left: &CveFinding, right: &CveFinding) -> std::cmp::Ordering {
    left.is_unlisted()
        .cmp(&right.is_unlisted())
        .then_with(|| {
            right
                .known_exploited
                .is_some()
                .cmp(&left.known_exploited.is_some())
        })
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
    use crate::intel::distro::FeedRecord;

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
    fn wordpress_extensions_are_matched_or_marked_unchecked() {
        let (_, root) = store_with_fixture();
        let cache = CacheStore::open(root.clone()).unwrap();
        let write = |slug: &str, body: &str| {
            cache
                .write_file(
                    cache::WPVULNERABILITY,
                    &cache::wordpress_file_name("plugin", slug),
                    body.as_bytes(),
                )
                .unwrap();
        };
        write(
            "demo",
            r#"{"error":0,"data":{"name":"Demo","plugin":"demo","closed":1,"closed_reason":"security-issue","closed_date":"2026-01-02","vulnerability":[
                {"uuid":"0123456789abcdef","operator":{"max_version":"2.0","max_operator":"le","unfixed":"1"},"source":[{"id":"CVE-2024-4577","description":"Flaw","link":"https://www.cve.org/x"}],"impact":{"cvss3":{"version":"3.1","vector":"CVSS:3.1/AV:N","score":"9.8"}}}
            ]}}"#,
        );
        write(
            "premium",
            r#"{"error":0,"data":{"name":null,"plugin":"premium","vulnerability":null}}"#,
        );
        let store = IntelStore::open(&root);
        let assess = |slug: &str, version: Option<&str>| {
            store.assess_wordpress(ExtensionKind::Plugin, slug, version)
        };
        let affected = assess("demo", Some("1.4"));
        assert!(affected.cves_checked);
        assert_eq!(affected.findings.len(), 1);
        let finding = &affected.findings[0];
        assert_eq!(finding.cve.as_str(), "CVE-2024-4577");
        assert!(finding.known_exploited.is_some());
        assert_eq!(finding.cvss.as_ref().unwrap().severity.as_str(), "CRITICAL");
        assert_eq!(finding.caveats[0].as_str(), messages::CAVEAT_UNFIXED);
        assert!(
            affected.vulnerability_note.as_str().contains(
                "removed from the WordPress.org directory on 2026-01-02 (security-issue)"
            )
        );
        let clean = assess("demo", Some("2.1"));
        assert!(clean.cves_checked && clean.findings.is_empty());
        for (slug, version) in [
            ("premium", Some("1.0")),
            ("missing", Some("1.0")),
            ("demo", None),
        ] {
            let unchecked = assess(slug, version);
            assert!(!unchecked.cves_checked && unchecked.findings.is_empty());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn exact_versions_are_mapped_with_kev_and_lifecycle() {
        let (store, root) = store_with_fixture();
        let assessment = store.assess(&php(), Some("7.4.3"), Confidence::Medium, false, None);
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
            let assessment = store.assess(&php(), version, confidence, false, None);
            assert!(assessment.findings.is_empty(), "{version:?}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    fn ubuntu_records(root: &Path) {
        let feed: Vec<FeedRecord> = serde_json::from_str(
            r#"[
                {"id":"UBUNTU-CVE-2024-4577","published":"2024-06-09T00:00:00Z","affected":[
                    {"package":{"name":"php7.4","ecosystem":"Ubuntu:20.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.4.3-4ubuntu2.22"}]}],"versions":["7.4.3-4ubuntu1","7.4.3-4ubuntu2.18"]}
                ]}
            ]"#,
        )
        .unwrap();
        let records = PackageRecords::build(Family::Ubuntu, "php7.4", &feed);
        CacheStore::open(root.to_path_buf())
            .unwrap()
            .write_file(
                cache::DISTRIBUTION,
                &cache::osv_file_name("Ubuntu", "php7.4"),
                &serde_json::to_vec(&records).unwrap(),
            )
            .unwrap();
    }

    fn ubuntu(installed: Option<&str>) -> Banner {
        Banner {
            family: Family::Ubuntu,
            installed: installed.map(str::to_owned),
            web_server: None,
        }
    }

    #[test]
    fn package_records_decide_what_is_reported() {
        let (_, root) = store_with_fixture();
        ubuntu_records(&root);
        let store = IntelStore::open(&root);
        let assess = |installed: Option<&str>| {
            store.assess(
                &php(),
                Some("7.4.3"),
                Confidence::Medium,
                true,
                Some(&ubuntu(installed)),
            )
        };
        let unknown = assess(None);
        assert!(unknown.complete);
        let fix = unknown.findings[0].package_fix.as_ref().unwrap();
        assert_eq!(fix.status, PackageFixStatus::Undetermined);
        assert_eq!(fix.releases[0].state, ReleaseFixState::PerhapsFixed);
        assert_eq!(
            unknown.findings[0].caveats[0].as_str(),
            "a package update may already have fixed this (Ubuntu 20.04: fixed in 7.4.3-4ubuntu2.22)"
        );
        assert_eq!(
            unknown.vulnerability_note.as_str(),
            "package php7.4 on Ubuntu 20.04: 1 possibly fixed by an update; all available fixes are in 7.4.3-4ubuntu2.22 or later"
        );
        let old = assess(Some("7.4.3-4ubuntu2.18"));
        assert_eq!(
            old.findings[0].package_fix.as_ref().unwrap().status,
            PackageFixStatus::Unpatched
        );
        assert!(
            old.findings[0]
                .caveats
                .iter()
                .all(|caveat| caveat.as_str() != messages::CAVEAT_BACKPORT)
        );
        let patched = assess(Some("7.4.3-4ubuntu2.22"));
        assert!(patched.findings.is_empty() && patched.cves_checked);
        let package = patched.package.unwrap();
        assert_eq!(package.ruled_out.len(), 1);
        assert_eq!(package.ruled_out[0].cve.as_str(), "CVE-2024-4577");
        assert_eq!(
            patched.vulnerability_note.as_str(),
            "package php7.4 7.4.3-4ubuntu2.22 on Ubuntu 20.04: 1 ruled out"
        );
        assert!(
            store
                .source_status()
                .iter()
                .all(|row| row.source.as_str() != cache::DISTRIBUTION || !row.available)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn red_hat_records_need_the_release_of_the_web_server() {
        let (store, root) = store_with_fixture();
        let cache = CacheStore::open(root.clone()).unwrap();
        let write = |package: &str, text: &str| {
            cache
                .write_file(
                    cache::DISTRIBUTION,
                    &cache::osv_file_name(Family::RedHat.name(), package),
                    text.as_bytes(),
                )
                .unwrap();
        };
        let assess = |store: &IntelStore, family: Family, server: &str, version: &str| {
            store.assess(
                &php(),
                Some(version),
                Confidence::Medium,
                true,
                Some(&Banner {
                    family,
                    installed: None,
                    web_server: Some(server.to_owned()),
                }),
            )
        };
        let missing = assess(&store, Family::CentOs, "2.4.6", "7.4.3");
        assert!(missing.package.is_none());
        assert!(
            missing
                .vulnerability_note
                .as_str()
                .ends_with("Red Hat Enterprise Linux package records for php are not cached")
        );
        write(
            "php",
            r#"{"lines":{"7":["5.4.16"],"8 php:7.4":["7.4.3","7.4.33"]},"cves":{
                "CVE-2024-4577":{"8 php:7.4":{"fixes":["7.4.3-9.module+el8.1.0+1+a"]}}}}"#,
        );
        let store = IntelStore::open(&root);
        assert!(
            assess(&store, Family::Rocky, "2.4.37", "7.4.3")
                .vulnerability_note
                .as_str()
                .ends_with("Red Hat Enterprise Linux package records for httpd are not cached")
        );
        write(
            "httpd",
            r#"{"lines":{"7":["2.4.6"],"8 httpd:2.4":["2.4.37"]}}"#,
        );
        let store = IntelStore::open(&root);
        let found = assess(&store, Family::Rocky, "2.4.37", "7.4.3");
        assert_eq!(
            found.findings[0].caveats[0].as_str(),
            "a package update may already have fixed this (Red Hat Enterprise Linux 8 php:7.4: fixed in 7.4.3-9.module+el8.1.0+1+a)"
        );
        assert_eq!(
            found.vulnerability_note.as_str(),
            "package php on Rocky Linux 8 php:7.4: 1 possibly fixed by an update; all available fixes are in 7.4.3-9.module+el8.1.0+1+a or later"
        );
        let newer = assess(&store, Family::Rocky, "2.4.37", "7.4.33");
        assert_eq!(
            newer.findings[0].package_fix.as_ref().unwrap().status,
            PackageFixStatus::Undetermined
        );
        write(
            "php",
            r#"{"lines":{"7":["7.4.3"]},"cves":{
                "CVE-2024-4577":{"7":{"extended":["7.4.3-9.el7_9.1"]}}}}"#,
        );
        let extended = IntelStore::open(&root);
        let note = |family: Family| {
            let found = assess(&extended, family, "2.4.6", "7.4.3");
            (
                found.findings[0].package_fix.as_ref().unwrap().status,
                found.vulnerability_note.as_str().to_owned(),
            )
        };
        assert_eq!(
            note(Family::CentOs),
            (
                PackageFixStatus::Unpatched,
                "package php on CentOS 7: 1 without the fix".to_owned()
            )
        );
        assert_eq!(
            note(Family::RedHat),
            (
                PackageFixStatus::Undetermined,
                "package php on Red Hat Enterprise Linux 7: 1 possibly fixed by an update; all available fixes are in 7.4.3-9.el7_9.1 or later".to_owned()
            )
        );
        for (family, server) in [(Family::CentOs, "2.4.6"), (Family::Alma, "2.4.62")] {
            let elsewhere = assess(&store, family, server, "7.4.3");
            assert!(elsewhere.package.is_none(), "{server}");
            assert_eq!(
                elsewhere.findings[0].caveats[0].as_str(),
                messages::CAVEAT_BACKPORT
            );
        }
        assert!(store.has_fresh_distribution(Family::Alma, "httpd"));
        assert!(!store.has_fresh_distribution(Family::Debian, "httpd"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_package_records_are_mentioned() {
        let (store, root) = store_with_fixture();
        let assessment = store.assess(
            &php(),
            Some("7.4.3"),
            Confidence::Medium,
            true,
            Some(&ubuntu(None)),
        );
        assert!(assessment.package.is_none());
        assert_eq!(assessment.findings.len(), 1);
        assert_eq!(
            assessment.findings[0].caveats[0].as_str(),
            messages::CAVEAT_BACKPORT
        );
        assert!(
            assessment
                .vulnerability_note
                .as_str()
                .ends_with("Ubuntu package records for php7.4 are not cached")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn distribution_banners_carry_a_backport_caveat() {
        let (store, root) = store_with_fixture();
        let assessment = store.assess(&php(), Some("7.4.3"), Confidence::Medium, true, None);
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
        let assessment = store.assess(&php(), Some("8.3.1"), Confidence::High, false, None);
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
        let assessment = store.assess(&php(), Some("8.3.1"), Confidence::High, false, None);
        assert!(assessment.findings.is_empty());
        assert!(store.notes().len() >= 2);
        let _ = std::fs::remove_dir_all(root);
    }
}
