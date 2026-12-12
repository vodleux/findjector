use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdResponse {
    #[serde(default)]
    pub vulnerabilities: Vec<NvdVulnerability>,
    #[serde(default)]
    pub total_results: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NvdVulnerability {
    pub cve: NvdCve,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdCve {
    pub id: String,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub vuln_status: Option<String>,
    #[serde(default)]
    pub descriptions: Vec<NvdDescription>,
    #[serde(default)]
    pub metrics: NvdMetrics,
    #[serde(default)]
    pub configurations: Vec<NvdConfiguration>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NvdDescription {
    pub lang: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct NvdMetrics {
    #[serde(default, rename = "cvssMetricV40")]
    pub cvss_v40: Vec<NvdMetric>,
    #[serde(default, rename = "cvssMetricV31")]
    pub cvss_v31: Vec<NvdMetric>,
    #[serde(default, rename = "cvssMetricV30")]
    pub cvss_v30: Vec<NvdMetric>,
    #[serde(default, rename = "cvssMetricV2")]
    pub cvss_v2: Vec<NvdMetric>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdMetric {
    #[serde(default)]
    pub cvss_data: NvdCvssData,
    #[serde(default)]
    pub base_severity: Option<String>,
    #[serde(default, rename = "type")]
    pub source_type: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdCvssData {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub base_score: Option<f64>,
    #[serde(default)]
    pub base_severity: Option<String>,
    #[serde(default)]
    pub vector_string: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NvdConfiguration {
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub nodes: Vec<NvdNode>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NvdNode {
    #[serde(default)]
    pub negate: bool,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default, rename = "cpeMatch")]
    pub cpe_match: Vec<NvdCpeMatch>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NvdCpeMatch {
    pub vulnerable: bool,
    pub criteria: String,
    #[serde(default, rename = "versionStartIncluding")]
    pub version_start_including: Option<String>,
    #[serde(default, rename = "versionStartExcluding")]
    pub version_start_excluding: Option<String>,
    #[serde(default, rename = "versionEndIncluding")]
    pub version_end_including: Option<String>,
    #[serde(default, rename = "versionEndExcluding")]
    pub version_end_excluding: Option<String>,
}

pub fn english_summary(cve: &NvdCve) -> String {
    cve.descriptions
        .iter()
        .find(|item| item.lang == "en")
        .map(|item| item.value.clone())
        .unwrap_or_default()
}

pub fn best_cvss(cve: &NvdCve) -> Option<NvdCvssData> {
    for bucket in [
        &cve.metrics.cvss_v40,
        &cve.metrics.cvss_v31,
        &cve.metrics.cvss_v30,
        &cve.metrics.cvss_v2,
    ] {
        let primary = bucket
            .iter()
            .find(|metric| metric.source_type.as_deref() == Some("Primary"))
            .or_else(|| bucket.first());
        if let Some(metric) = primary
            && metric.cvss_data.base_score.is_some()
        {
            let mut data = metric.cvss_data.clone();
            if data.base_severity.is_none() {
                data.base_severity.clone_from(&metric.base_severity);
            }
            return Some(data);
        }
    }
    None
}

pub fn is_valid_cve_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|byte| byte.is_ascii_digit())
        && (4..=8).contains(&number.len())
        && number.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn is_rejected(cve: &NvdCve) -> bool {
    cve.vuln_status
        .as_deref()
        .is_some_and(|status| status.eq_ignore_ascii_case("Rejected"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_field_names() {
        let body = br#"{"resultsPerPage":1,"startIndex":0,"totalResults":7,"vulnerabilities":[{"cve":{"id":"CVE-2024-4577","published":"2024-06-09T20:15:52.397","vulnStatus":"Analyzed","descriptions":[{"lang":"es","value":"x"},{"lang":"en","value":"argument injection"}],"metrics":{"cvssMetricV31":[{"source":"secondary@example","type":"Secondary","cvssData":{"version":"3.1","baseScore":5.0,"baseSeverity":"MEDIUM","vectorString":"v2"}},{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}],"cvssMetricV2":[{"type":"Primary","baseSeverity":"HIGH","cvssData":{"version":"2.0","baseScore":7.5}}]},"configurations":[]}}]}"#;
        let parsed: NvdResponse = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed.total_results, 7);
        let cve = &parsed.vulnerabilities[0].cve;
        assert_eq!(cve.vuln_status.as_deref(), Some("Analyzed"));
        assert_eq!(english_summary(cve), "argument injection");
        let cvss = best_cvss(cve).unwrap();
        assert_eq!(cvss.base_score, Some(9.8));
        assert_eq!(cvss.base_severity.as_deref(), Some("CRITICAL"));
        assert_eq!(cvss.vector_string.as_deref(), Some("CVSS:3.1/AV:N"));
    }

    #[test]
    fn severity_falls_back_to_the_metric_level_for_cvss_v2() {
        let body = br#"{"vulnerabilities":[{"cve":{"id":"CVE-2010-0001","metrics":{"cvssMetricV2":[{"type":"Primary","baseSeverity":"HIGH","cvssData":{"version":"2.0","baseScore":7.5}}]}}}]}"#;
        let parsed: NvdResponse = serde_json::from_slice(body).unwrap();
        let cvss = best_cvss(&parsed.vulnerabilities[0].cve).unwrap();
        assert_eq!(cvss.base_severity.as_deref(), Some("HIGH"));
    }

    #[test]
    fn cve_identifiers_are_validated() {
        assert!(is_valid_cve_id("CVE-2024-4577"));
        assert!(is_valid_cve_id("CVE-2021-44228"));
        assert!(!is_valid_cve_id("CVE-24-1"));
        assert!(!is_valid_cve_id("CVE-2024-1\u{1b}"));
        assert!(!is_valid_cve_id("cve-2024-4577"));
    }

    #[test]
    fn parses_minimal_nvd_payload() {
        let body = br#"{"vulnerabilities":[{"cve":{"id":"CVE-2020-0001","descriptions":[{"lang":"en","value":"test"}]}}]}"#;
        let parsed: NvdResponse = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed.vulnerabilities.len(), 1);
        assert_eq!(english_summary(&parsed.vulnerabilities[0].cve), "test");
    }
}
