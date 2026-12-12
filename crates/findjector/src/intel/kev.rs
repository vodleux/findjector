use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct KevCatalog {
    #[serde(default)]
    pub vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(rename = "dateAdded", default)]
    pub date_added: String,
    #[serde(rename = "knownRansomwareCampaignUse", default)]
    pub ransomware_use: String,
}

pub fn index(entries: &[KevEntry]) -> BTreeMap<String, KevEntry> {
    entries
        .iter()
        .cloned()
        .map(|entry| (entry.cve_id.clone(), entry))
        .collect()
}

pub fn ransomware_known(entry: &KevEntry) -> bool {
    entry.ransomware_use.eq_ignore_ascii_case("Known")
}
