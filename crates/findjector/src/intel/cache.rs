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
const REFRESH_AFTER_SECONDS: u64 = 20 * 60 * 60;
const CLOCK_SKEW_SECONDS: u64 = 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMeta {
    pub fetched_at: u64,
    pub entries: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheMeta {
    pub sources: BTreeMap<String, SourceMeta>,
}

pub struct CacheStore {
    root: PathBuf,
    meta: CacheMeta,
}

fn is_shared_dir(root: &Path) -> bool {
    let Ok(mut entries) = std::fs::read_dir(root) else {
        return false;
    };
    fsio::is_sticky_dir(root) || (!root.join(META_FILE).is_file() && entries.next().is_some())
}

impl CacheStore {
    pub fn open(root: PathBuf) -> io::Result<Self> {
        if is_shared_dir(&root) {
            fsio::ensure_dir(&root)?;
        } else {
            fsio::ensure_private_dir(&root)?;
        }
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

    pub fn needs_refresh(&self, source: &str) -> bool {
        self.meta
            .sources
            .get(source)
            .is_none_or(|meta| !is_recent(clock::unix_now(), meta.fetched_at))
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

    fn oldest_file_time(&self, name: &str) -> Option<u64> {
        std::fs::read_dir(self.root.join(name))
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .filter_map(|entry| modified_seconds(&entry.path()))
            .min()
    }

    fn oldest_used_time(&self, name: &str, files: &[String]) -> Option<u64> {
        files
            .iter()
            .filter_map(|file| modified_seconds(&self.source_path(name, file)))
            .min()
    }

    pub fn is_fresh(&self, name: &str, file: &str) -> bool {
        modified_seconds(&self.source_path(name, file))
            .is_some_and(|modified| is_recent(clock::unix_now(), modified))
    }

    pub fn file_count(&self, name: &str) -> usize {
        std::fs::read_dir(self.root.join(name)).map_or(0, |entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                .count()
        })
    }

    pub fn status_rows(&self, used: &BTreeMap<&str, Vec<String>>) -> Vec<IntelSourceStatus> {
        let now = clock::unix_now();
        SOURCES
            .iter()
            .map(|source| match self.meta.sources.get(*source) {
                Some(meta) => {
                    let fetched_at = if PER_FILE_SOURCES.contains(source) {
                        used.get(source)
                            .and_then(|files| self.oldest_used_time(source, files))
                            .or_else(|| self.oldest_file_time(source))
                            .unwrap_or(meta.fetched_at)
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

pub const SOURCES: [&str; 8] = [
    "nvd",
    "osv",
    "kev",
    "epss",
    "exploitdb",
    "eol",
    WPVULNERABILITY,
    DISTRIBUTION,
];
pub const WPVULNERABILITY: &str = "wpvulnerability";
pub const DISTRIBUTION: &str = "distribution";
const PER_FILE_SOURCES: [&str; 5] = ["nvd", "eol", "osv", WPVULNERABILITY, DISTRIBUTION];

fn is_recent(now: u64, fetched_at: u64) -> bool {
    fetched_at <= now.saturating_add(CLOCK_SKEW_SECONDS)
        && now.saturating_sub(fetched_at) < REFRESH_AFTER_SECONDS
}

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

pub fn wordpress_file_name(kind: &str, slug: &str) -> String {
    format!(
        "{}__{}.json",
        encode_component(kind),
        encode_component(slug)
    )
}

pub fn eol_file_name(slug: &str) -> String {
    format!("{}.json", encode_component(slug))
}

pub fn stale_threshold(source: &str) -> u64 {
    match source {
        "nvd" => 14,
        "kev" | "epss" | "osv" | WPVULNERABILITY | DISTRIBUTION => 7,
        _ => 30,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_a_cache_directory_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "findjector-shared-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        fsio::ensure_private_dir(&base).unwrap();
        let prepare = |name: &str, mode: u32, file: Option<&str>| {
            let path = base.join(name);
            std::fs::create_dir(&path).unwrap();
            if let Some(file) = file {
                std::fs::write(path.join(file), b"{}").unwrap();
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        };
        let mode_after_open = |path: &Path| {
            CacheStore::open(path.to_path_buf()).unwrap();
            std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
        };
        let sticky = prepare("sticky", 0o1777, None);
        assert_eq!(mode_after_open(&sticky), 0o1777);
        let documents = prepare("documents", 0o755, Some("notes.txt"));
        assert_eq!(mode_after_open(&documents), 0o755);
        let store = CacheStore::open(documents.clone()).unwrap();
        store.write_file("nvd", "a.json", b"{}").unwrap();
        assert_eq!(
            std::fs::metadata(documents.join("nvd"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let empty = prepare("empty", 0o755, None);
        assert_eq!(mode_after_open(&empty), 0o700);
        let cache = prepare("cache", 0o755, Some(META_FILE));
        assert_eq!(mode_after_open(&cache), 0o700);
        assert_eq!(mode_after_open(&base.join("new")), 0o700);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_date_in_the_future_does_not_count_as_recent() {
        assert!(is_recent(1_000_000, 1_000_000));
        assert!(is_recent(1_000_000, 1_003_600));
        assert!(!is_recent(1_000_000, 1_003_601));
        assert!(!is_recent(1_000_000, 1_000_000 - REFRESH_AFTER_SECONDS));
    }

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
        assert_eq!(store.file_count("nvd"), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn every_source_has_a_status_row() {
        let root = std::env::temp_dir().join(format!("findjector-rows-{}", fastrand::u64(..)));
        let mut store = CacheStore::open(root.clone()).unwrap();
        store.write_file("osv", "npm__jquery.json", b"[]").unwrap();
        store.record_source("osv", 1).unwrap();
        let rows = store.status_rows(&BTreeMap::new());
        let names: Vec<&str> = rows.iter().map(|row| row.source.as_str()).collect();
        assert_eq!(names, SOURCES.to_vec());
        let osv = rows
            .iter()
            .find(|row| row.source.as_str() == "osv")
            .unwrap();
        assert!(osv.available);
        assert_eq!(osv.entries, 1);
        assert_eq!(osv.age_days, Some(0));
        let _ = std::fs::remove_dir_all(root);
    }

    fn age_file(store: &CacheStore, name: &str, file: &str, seconds: u64) {
        let modified = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(seconds))
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(store.source_path(name, file))
            .unwrap()
            .set_modified(modified)
            .unwrap();
    }

    #[test]
    fn data_from_yesterday_is_refreshed() {
        let root = std::env::temp_dir().join(format!("findjector-daily-{}", fastrand::u64(..)));
        let mut store = CacheStore::open(root.clone()).unwrap();
        assert!(store.needs_refresh("kev"));
        store.record_source("kev", 1).unwrap();
        assert!(!store.needs_refresh("kev"));
        let day = 24 * 60 * 60;
        store.meta.sources.get_mut("kev").unwrap().fetched_at -= day - 600;
        assert!(store.needs_refresh("kev"));
        store.write_file("nvd", "php__php.json", b"{}").unwrap();
        age_file(&store, "nvd", "php__php.json", day - 600);
        assert!(!store.is_fresh("nvd", "php__php.json"));
        age_file(&store, "nvd", "php__php.json", 3_600);
        assert!(store.is_fresh("nvd", "php__php.json"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn status_age_follows_the_files_a_scan_used() {
        let root = std::env::temp_dir().join(format!("findjector-used-{}", fastrand::u64(..)));
        let mut store = CacheStore::open(root.clone()).unwrap();
        store.write_file("nvd", "php__php.json", b"{}").unwrap();
        store.write_file("nvd", "f5__nginx.json", b"{}").unwrap();
        store.record_source("nvd", 2).unwrap();
        age_file(&store, "nvd", "f5__nginx.json", 30 * 24 * 60 * 60);
        let stale = |used: &BTreeMap<&str, Vec<String>>| {
            store
                .status_rows(used)
                .iter()
                .any(|row| row.source.as_str() == "nvd" && row.stale)
        };
        assert!(stale(&BTreeMap::new()));
        let used = BTreeMap::from([("nvd", vec!["php__php.json".to_owned()])]);
        assert!(!stale(&used));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stale_thresholds_follow_policy() {
        assert_eq!(stale_threshold("nvd"), 14);
        assert_eq!(stale_threshold("kev"), 7);
    }
}
