#![no_main]

use findjector::intel::distro::{Banner, Family, FeedRecord, PackageRecords};
use findjector::intel::version::{Version, VersionScheme};
use findjector::intel::redhat::{Installation, RedHatRecords, StateRecord};
use findjector::intel::{deb, epss, exploitdb, nvd, osv, rpm, wpvuln};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<nvd::NvdResponse>(data);
    let _ = exploitdb::load_csv(data);
    let _ = epss::load_gz(data);
    let _ = epss::parse_csv(&String::from_utf8_lossy(data));
    if let Ok(response) = serde_json::from_slice::<osv::OsvResponse>(data) {
        for vulnerability in &response.vulns {
            for version in ["0.0.1", "1.2.3", "3.5.0-rc.1", "10.0"] {
                let _ = osv::affects(vulnerability, "npm", "jquery", version);
            }
            if let Some(vector) = osv::cvss_vector(vulnerability)
                && let Some(score) = osv::cvss3_base_score(vector)
            {
                assert!((0.0..=10.0).contains(&score));
            }
        }
    }
    if let Ok(response) = serde_json::from_slice::<wpvuln::WpResponse>(data)
        && let Some(extension) = &response.data
    {
        for text in ["0.0.1", "5.8.4", "10"] {
            let Some(version) = Version::parse(text, VersionScheme::Generic) else {
                continue;
            };
            let found = wpvuln::matches(extension, &version);
            for (id, entry) in &found.with_cve {
                assert!(nvd::is_valid_cve_id(id));
                let _ = (entry.summary(), entry.score(), entry.advisory_link());
            }
            for entry in &found.without_cve {
                assert!(
                    entry
                        .local_id()
                        .is_none_or(|id| id.starts_with(wpvuln::ID_PREFIX))
                );
            }
        }
    }
    if let Ok(page) = serde_json::from_slice::<osv::OsvPage<FeedRecord>>(data) {
        for family in [Family::Debian, Family::Ubuntu] {
            let records = PackageRecords::build(family, "apache2", &page.vulns);
            for installed in [None, Some("2.4.52-1ubuntu4.9".to_owned())] {
                let banner = Banner {
                    family,
                    installed,
                    web_server: None,
                };
                let releases = records.candidates(&banner, "2.4.52");
                for (cve, record) in &records.cves {
                    assert!(nvd::is_valid_cve_id(cve));
                    let _ = records.judge(
                        cve,
                        Some(&record.published),
                        &releases,
                        "2.4.52",
                        banner.installed.as_deref(),
                    );
                }
            }
        }
    }
    let _ = serde_json::from_slice::<PackageRecords>(data);
    let text = String::from_utf8_lossy(data);
    if let Some((states, advisories)) = text.split_once('\n')
        && let Ok(states) = serde_json::from_str::<Vec<StateRecord>>(states)
        && let Ok(page) = serde_json::from_str::<osv::OsvPage<FeedRecord>>(advisories)
    {
        let records = RedHatRecords::build("httpd", &states, &page.vulns);
        for version in ["2.4.6", "2.4.37", "2.4.57"] {
            let lines = records.candidates(version, &records.majors(version));
            for cve in records.cves.keys() {
                assert!(nvd::is_valid_cve_id(cve));
                for rebuilt in [false, true] {
                    let installation = Installation {
                        rebuilt,
                        keeps_fixes: true,
                    };
                    let _ = records.judge(cve, &lines, version, installation);
                }
            }
        }
        let stored = serde_json::to_string(&records).expect("serialisable");
        let read: RedHatRecords = serde_json::from_str(&stored).expect("readable");
        assert_eq!(read, records);
    }
    if let Some((left, right)) = text.split_once('\n') {
        assert_eq!(
            deb::compare(left, right),
            deb::compare(right, left).reverse()
        );
        assert!(deb::compare(left, left).is_eq());
        let _ = (deb::upstream(left), deb::compare_upstream(left, right));
        assert_eq!(
            rpm::compare(left, right),
            rpm::compare(right, left).reverse()
        );
        assert!(rpm::compare(left, left).is_eq());
        let _ = rpm::is_valid(left);
    }
    if let Some(score) = osv::cvss3_base_score(&text) {
        assert!((0.0..=10.0).contains(&score));
    }
});
