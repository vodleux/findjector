use std::collections::HashSet;
use std::fmt;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use crate::fsio::{self, BoundedLines, LineLimits};
use crate::messages;
use crate::scope;

const EMBEDDED_CONTENT: &str = include_str!("../../assets/wordlists/content.txt");
const EMBEDDED_SUBDOMAINS: &str = include_str!("../../assets/wordlists/subdomains.txt");

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 256;
const MAX_CONTENT_ENTRIES: usize = 1_000_000;
const MAX_SUBDOMAIN_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordlistKind {
    Content,
    Subdomain,
}

#[derive(Debug)]
pub enum WordlistError {
    Read { path: PathBuf, detail: String },
    Empty { path: PathBuf },
}

impl fmt::Display for WordlistError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Read { path, detail } => messages::wordlist_read_failed(path, detail),
            Self::Empty { path } => messages::wordlist_empty(path),
        };
        formatter.write_str(&text)
    }
}

impl std::error::Error for WordlistError {}

#[derive(Debug, Clone, Default)]
pub struct Wordlist {
    pub entries: Vec<String>,
    pub warnings: Vec<String>,
}

fn limits(kind: WordlistKind) -> LineLimits {
    LineLimits {
        max_file_bytes: MAX_FILE_BYTES,
        max_line_bytes: MAX_LINE_BYTES,
        max_lines: match kind {
            WordlistKind::Content => MAX_CONTENT_ENTRIES,
            WordlistKind::Subdomain => MAX_SUBDOMAIN_ENTRIES,
        },
    }
}

fn clean_content_entry(line: &str) -> Option<String> {
    let entry = line.trim_start_matches('/');
    let forbidden = entry.is_empty()
        || entry.contains("://")
        || entry.contains('\\')
        || entry.contains('?')
        || entry.contains('#')
        || entry
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        || entry
            .split('/')
            .any(|segment| segment == ".." || segment == ".");
    (!forbidden).then(|| entry.to_owned())
}

fn clean_subdomain_entry(line: &str) -> Option<String> {
    scope::validate_hostname(line).ok()
}

fn build(kind: WordlistKind, lines: BoundedLines) -> (Vec<String>, usize) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut entries = Vec::new();
    let mut rejected: usize = 0;
    for line in lines.lines {
        let cleaned = match kind {
            WordlistKind::Content => clean_content_entry(&line),
            WordlistKind::Subdomain => clean_subdomain_entry(&line),
        };
        match cleaned {
            Some(entry) => {
                if seen.insert(entry.clone()) {
                    entries.push(entry);
                }
            }
            None => rejected = rejected.saturating_add(1),
        }
    }
    (entries, rejected)
}

fn embedded(kind: WordlistKind) -> Wordlist {
    let text = match kind {
        WordlistKind::Content => EMBEDDED_CONTENT,
        WordlistKind::Subdomain => EMBEDDED_SUBDOMAINS,
    };
    let lines = fsio::collect_lines(Cursor::new(text.as_bytes()), &limits(kind));
    let (entries, _) = build(kind, lines);
    Wordlist {
        entries,
        warnings: Vec::new(),
    }
}

pub fn load(kind: WordlistKind, external: Option<&Path>) -> Result<Wordlist, WordlistError> {
    let Some(path) = external else {
        return Ok(embedded(kind));
    };
    let lines =
        fsio::read_lines_bounded(path, &limits(kind)).map_err(|error| WordlistError::Read {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
    let mut warnings = Vec::new();
    if lines.skipped_long_lines > 0 {
        warnings.push(messages::wordlist_long_lines_skipped(
            path,
            lines.skipped_long_lines,
            MAX_LINE_BYTES,
        ));
    }
    if lines.truncated {
        warnings.push(messages::wordlist_truncated(path));
    }
    let (entries, rejected) = build(kind, lines);
    if rejected > 0 {
        warnings.push(messages::wordlist_entries_rejected(path, rejected));
    }
    if entries.is_empty() {
        return Err(WordlistError::Empty {
            path: path.to_path_buf(),
        });
    }
    Ok(Wordlist { entries, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn embedded_lists_are_clean_and_not_empty() {
        let content = load(WordlistKind::Content, None).unwrap();
        assert!(content.entries.len() > 200);
        assert!(content.entries.iter().all(|entry| !entry.starts_with('/')));
        let unique: HashSet<&String> = content.entries.iter().collect();
        assert_eq!(unique.len(), content.entries.len());

        let subdomains = load(WordlistKind::Subdomain, None).unwrap();
        assert!(subdomains.entries.len() > 100);
        assert!(subdomains.entries.contains(&"www".to_owned()));
    }

    #[test]
    fn dangerous_content_entries_are_rejected() {
        assert_eq!(clean_content_entry("/admin"), Some("admin".to_owned()));
        assert_eq!(clean_content_entry("a/b.php"), Some("a/b.php".to_owned()));
        assert_eq!(clean_content_entry("http://evil.test/x"), None);
        assert_eq!(clean_content_entry("..\\windows"), None);
        assert_eq!(clean_content_entry("../etc/passwd"), None);
        assert_eq!(clean_content_entry("a/../../b"), None);
        assert_eq!(clean_content_entry("ara?q=1"), None);
        assert_eq!(clean_content_entry("iki kelime"), None);
        assert_eq!(clean_content_entry("//"), None);
    }

    #[test]
    fn subdomain_entries_must_be_valid_labels() {
        assert_eq!(clean_subdomain_entry("WWW"), Some("www".to_owned()));
        assert_eq!(clean_subdomain_entry("dev.api"), Some("dev.api".to_owned()));
        assert_eq!(clean_subdomain_entry("-evil"), None);
        assert_eq!(clean_subdomain_entry("a/b"), None);
        assert_eq!(clean_subdomain_entry("a b"), None);
    }

    #[test]
    fn external_list_reports_rejected_and_oversized_lines() {
        let dir = std::env::temp_dir().join(format!("findjector-wl-{}", fastrand::u64(..)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list.txt");
        let long_line = "a".repeat(MAX_LINE_BYTES + 50);
        fs::write(
            &path,
            format!("# comment\nadmin\n\nadmin\nhttp://x.test/\n{long_line}\npanel\n"),
        )
        .unwrap();
        let list = load(WordlistKind::Content, Some(&path)).unwrap();
        assert_eq!(list.entries, vec!["admin", "panel"]);
        assert_eq!(list.warnings.len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_or_empty_external_list_is_an_error() {
        let dir = std::env::temp_dir().join(format!("findjector-wl-{}", fastrand::u64(..)));
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(
            load(WordlistKind::Content, Some(&dir.join("missing.txt"))),
            Err(WordlistError::Read { .. })
        ));
        let empty = dir.join("empty.txt");
        fs::write(&empty, "# only comments\n").unwrap();
        assert!(matches!(
            load(WordlistKind::Content, Some(&empty)),
            Err(WordlistError::Empty { .. })
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
