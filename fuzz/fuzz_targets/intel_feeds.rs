#![no_main]

use findjector::intel::version::{Version, VersionScheme};
use findjector::intel::{epss, exploitdb, nvd, osv, wpvuln};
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
    let text = String::from_utf8_lossy(data);
    if let Some(score) = osv::cvss3_base_score(&text) {
        assert!((0.0..=10.0).contains(&score));
    }
});
