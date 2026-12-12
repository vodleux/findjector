use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::clock;
use crate::fsio;
use crate::report::model::IntelSourceStatus;
use crate::sanitize::SafeText;

const META_FILE: &str = "meta.json";
const READ_LIMIT: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMeta {
    pub fetched_at: u64,
    pub entries: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheMeta {
    pub sources: BTreeMap<String, SourceMeta>,
}

#[derive(Debug, Clone)]
pub struct SourceSnapshot {
    pub age_days: Option<u64>,
    pub stale: bool,
    pub entries: usize,
    pub available: bool,
}

pub struct CacheStore {
    root: PathBuf,
    meta: CacheMeta,
}

impl CacheStore {
    pub fn open(root: PathBuf) -> io::Result<Self> {
        fsio::ensure_private_dir(&root)?;
        let meta_path = root.join(META_FILE);
        let meta = if meta_path.is_file() {
            let bytes = fsio::read_bounded(&meta_path, 1_048_576)?;
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            CacheMeta::default()
        };
        Ok(Self { root, meta })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn meta(&self) -> &CacheMeta {
        &self.meta
    }

    pub fn source_path(&self, name: &str, file: &str) -> PathBuf {
        self.root.join(name).join(file)
    }

    pub fn read_source(&self, name: &str, file: &str) -> io::Result<Vec<u8>> {
        fsio::read_bounded(&self.source_path(name, file), READ_LIMIT)
    }

    pub fn flush_meta(&mut self) -> io::Result<()> {
        let text = serde_json::to_vec_pretty(&self.meta)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        fsio::write_atomic(&self.root.join(META_FILE), &text)
    }

    pub fn snapshot(&self, source: &str, stale_after_days: u64) -> SourceSnapshot {
        let Some(meta) = self.meta.sources.get(source) else {
            return SourceSnapshot {
                age_days: None,
                stale: true,
                entries: 0,
                available: false,
            };
        };
        let age_days = clock::age_in_days(clock::unix_now(), meta.fetched_at);
        SourceSnapshot {
            age_days: Some(age_days),
            stale: age_days > stale_after_days,
            entries: meta.entries,
            available: true,
        }
    }

    pub fn record_source(&mut self, name: &str, entries: usize) -> io::Result<()> {
        self.meta.sources.insert(
            name.to_owned(),
            SourceMeta {
                fetched_at: clock::unix_now(),
                entries,
            },
        );
        self.flush_meta()
    }

    pub fn write_file(&self, name: &str, file: &str, data: &[u8]) -> io::Result<()> {
        let dir = self.root.join(name);
        fsio::ensure_private_dir(&dir)?;
        fsio::write_atomic(&dir.join(file), data)
    }

    pub fn has_file(&self, name: &str, file: &str) -> bool {
        self.source_path(name, file).is_file()
    }

    pub fn file_age_days(&self, name: &str, file: &str) -> Option<u64> {
        let seconds = modified_seconds(&self.source_path(name, file))?;
        Some(clock::age_in_days(clock::unix_now(), seconds))
    }

    fn oldest_file_time(&self, name: &str) -> Option<u64> {
        std::fs::read_dir(self.root.join(name))
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .filter_map(|entry| modified_seconds(&entry.path()))
            .min()
    }

    pub fn is_fresh(&self, name: &str, file: &str) -> bool {
        self.file_age_days(name, file)
            .is_some_and(|age| age <= stale_threshold(name))
    }

    pub fn file_count(&self, name: &str) -> usize {
        std::fs::read_dir(self.root.join(name)).map_or(0, |entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                .count()
        })
    }

    pub fn status_rows(&self) -> Vec<IntelSourceStatus> {
        let now = clock::unix_now();
        SOURCES
            .iter()
            .map(|source| match self.meta.sources.get(*source) {
                Some(meta) => {
                    let fetched_at = if PER_FILE_SOURCES.contains(source) {
                        self.oldest_file_time(source).unwrap_or(meta.fetched_at)
                    } else {
                        meta.fetched_at
                    };
                    let age_days = clock::age_in_days(now, fetched_at);
                    IntelSourceStatus {
                        source: SafeText::from_trusted(source),
                        available: true,
                        fetched_at: Some(clock::format_rfc3339(fetched_at)),
                        age_days: Some(age_days),
                        stale: age_days > stale_threshold(source),
                        entries: meta.entries,
                    }
                }
                None => IntelSourceStatus {
                    source: SafeText::from_trusted(source),
                    available: false,
                    fetched_at: None,
                    age_days: None,
                    stale: false,
                    entries: 0,
                },
            })
            .collect()
    }
}

pub const SOURCES: [&str; 6] = ["nvd", "osv", "kev", "epss", "exploitdb", "eol"];
const PER_FILE_SOURCES: [&str; 3] = ["nvd", "eol", "osv"];

fn modified_seconds(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()?;
    Some(
        modified
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    )
}

fn encode_component(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        {
            output.push(char::from(byte));
        } else {
            let _ = write!(output, "~{byte:02x}");
        }
    }
    output
}

pub fn nvd_file_name(vendor: &str, product: &str) -> String {
    format!(
        "{}__{}.json",
        encode_component(vendor),
        encode_component(product)
    )
}

pub fn osv_file_name(ecosystem: &str, package: &str) -> String {
    format!(
        "{}__{}.json",
        encode_component(ecosystem),
        encode_component(package)
    )
}

pub fn eol_file_name(slug: &str) -> String {
    format!("{}.json", encode_component(slug))
}

pub fn stale_threshold(source: &str) -> u64 {
    match source {
        "nvd" => 14,
        "kev" | "epss" | "osv" => 7,
        _ => 30,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_file_names_cannot_escape_the_directory() {
        assert_eq!(nvd_file_name("php", "php"), "php__php.json");
        assert_eq!(nvd_file_name("joomla", "joomla!"), "joomla__joomla~21.json");
        let hostile = nvd_file_name("../..", "a/b");
        assert!(!hostile.contains('/'));
        assert_eq!(
            eol_file_name("apache-http-server"),
            "apache-http-server.json"
        );
    }

    #[test]
    fn freshness_is_tracked_per_file() {
        let root = std::env::temp_dir().join(format!("findjector-fresh-{}", fastrand::u64(..)));
        let store = CacheStore::open(root.clone()).unwrap();
        assert!(!store.is_fresh("nvd", "php__php.json"));
        store.write_file("nvd", "php__php.json", b"{}").unwrap();
        assert!(store.is_fresh("nvd", "php__php.json"));
        assert_eq!(store.file_age_days("nvd", "php__php.json"), Some(0));
        assert_eq!(store.file_count("nvd"), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn every_source_has_a_status_row() {
        let root = std::env::temp_dir().join(format!("findjector-rows-{}", fastrand::u64(..)));
        let mut store = CacheStore::open(root.clone()).unwrap();
        store.write_file("osv", "npm__jquery.json", b"[]").unwrap();
        store.record_source("osv", 1).unwrap();
        let rows = store.status_rows();
        let names: Vec<&str> = rows.iter().map(|row| row.source.as_str()).collect();
        assert_eq!(names, vec!["nvd", "osv", "kev", "epss", "exploitdb", "eol"]);
        let osv = rows
            .iter()
            .find(|row| row.source.as_str() == "osv")
            .unwrap();
        assert!(osv.available);
        assert_eq!(osv.entries, 1);
        assert_eq!(osv.age_days, Some(0));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stale_thresholds_follow_policy() {
        assert_eq!(stale_threshold("nvd"), 14);
        assert_eq!(stale_threshold("kev"), 7);
    }
}
