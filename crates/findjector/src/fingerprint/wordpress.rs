use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

use crate::intel::version::{Version, VersionScheme};
use crate::messages;
use crate::net::{HttpClient, HttpResponse};
use crate::report::model::{Confidence, SignalRecord, Technology};
use crate::sanitize::SafeText;

const MAX_SLUG_CHARS: usize = 80;
const MAX_ENUMERATED: usize = 30;
const README_SCAN_BYTES: usize = 128 * 1024;
const MAX_PLAUSIBLE_MAJOR: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExtensionKind {
    Plugin,
    Theme,
}

impl ExtensionKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Plugin => "plugin",
            Self::Theme => "theme",
        }
    }

    fn directory(self) -> &'static str {
        match self {
            Self::Plugin => "plugins",
            Self::Theme => "themes",
        }
    }

    fn metadata_files(self) -> &'static [&'static str] {
        match self {
            Self::Plugin => &["readme.txt", "README.txt"],
            Self::Theme => &["style.css"],
        }
    }

    fn category(self) -> &'static str {
        match self {
            Self::Plugin => "wordpress_plugin",
            Self::Theme => "wordpress_theme",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Plugin => messages::WORDPRESS_PLUGIN_LABEL,
            Self::Theme => messages::WORDPRESS_THEME_LABEL,
        }
    }
}

pub fn parse_product(product: &str) -> Option<(ExtensionKind, &str)> {
    let (prefix, slug) = product.split_once(':')?;
    let kind = match prefix {
        "wordpress-plugins" => ExtensionKind::Plugin,
        "wordpress-themes" => ExtensionKind::Theme,
        _ => return None,
    };
    valid_slug(slug).then_some((kind, slug))
}

#[derive(Debug, Clone)]
pub struct SlugTracker {
    limit: usize,
    found: BTreeSet<(ExtensionKind, String)>,
}

fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_SLUG_CHARS
        && slug
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_'))
        && !slug.starts_with('-')
}

impl SlugTracker {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            found: BTreeSet::new(),
        }
    }

    pub fn observe_path(&mut self, path: &str) {
        if self.found.len() >= self.limit {
            return;
        }
        let Some(rest) = path.split("/wp-content/").nth(1) else {
            return;
        };
        let mut parts = rest.split('/');
        let kind = match parts.next() {
            Some("plugins") => ExtensionKind::Plugin,
            Some("themes") => ExtensionKind::Theme,
            _ => return,
        };
        let Some(slug) = parts.next() else {
            return;
        };
        if parts.next().is_none_or(str::is_empty) {
            return;
        }
        let lowered = slug.to_ascii_lowercase();
        if valid_slug(&lowered) {
            self.found.insert((kind, lowered));
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = &(ExtensionKind, String)> {
        self.found.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.found.is_empty()
    }
}

fn plugin_version_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?mi)^\s*Stable tag:\s*v?(\d+(?:\.\d+){0,5})\s*$").ok())
        .as_ref()
}

fn theme_version_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?mi)^\s*\*?\s*Version:\s*v?(\d+(?:\.\d+){0,5})\s*$").ok())
        .as_ref()
}

fn looks_like_metadata(kind: ExtensionKind, text: &str) -> bool {
    match kind {
        ExtensionKind::Plugin => {
            text.contains("Stable tag:") || text.contains("Requires at least:")
        }
        ExtensionKind::Theme => text.contains("Theme Name:"),
    }
}

fn changelog_section_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?mi)^\s*={2,3}\s*change\s?log\s*={2,3}\s*$").ok())
        .as_ref()
}

fn changelog_version_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| {
            Regex::new(r"(?m)^[ \t]*(?:=|#{2,4})[ \t]*(?:[A-Za-z][A-Za-z ]{0,60}:?[ \t]+)?\[?[vV]?(\d+(?:\.\d+){1,5})\]?(?:[\s:=(,-]|$)")
                .ok()
        })
        .as_ref()
}

fn changelog_version(text: &str) -> Option<Version> {
    let section = changelog_section_pattern()?.find(text)?;
    let captures = changelog_version_pattern()?.captures(text.get(section.end()..)?)?;
    Version::parse(captures.get(1)?.as_str(), VersionScheme::Generic)
}

fn major(version: &Version) -> u64 {
    version.numbers().first().copied().unwrap_or(0)
}

fn newer_changelog_version(stable: Option<&str>, text: &str) -> Option<String> {
    let changelog = changelog_version(text)?;
    let plausible = match stable.and_then(|tag| Version::parse(tag, VersionScheme::Generic)) {
        Some(tag) => changelog > tag && major(&changelog) <= major(&tag).saturating_add(1),
        None => major(&changelog) < MAX_PLAUSIBLE_MAJOR,
    };
    plausible.then(|| changelog.as_str().to_owned())
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub version: Option<String>,
    pub from_changelog: bool,
}

pub fn parse_metadata(kind: ExtensionKind, text: &str) -> Option<Metadata> {
    if !looks_like_metadata(kind, text) {
        return None;
    }
    let version_pattern = match kind {
        ExtensionKind::Plugin => plugin_version_pattern(),
        ExtensionKind::Theme => theme_version_pattern(),
    };
    let declared = version_pattern
        .and_then(|pattern| pattern.captures(text))
        .and_then(|captures| captures.get(1))
        .map(|found| found.as_str().to_owned());
    let newer = match kind {
        ExtensionKind::Plugin => newer_changelog_version(declared.as_deref(), text),
        ExtensionKind::Theme => None,
    };
    Some(Metadata {
        from_changelog: newer.is_some(),
        version: newer.or(declared),
    })
}

fn metadata_text(response: &HttpResponse) -> Option<String> {
    if response.status != 200 || response.undecoded {
        return None;
    }
    let end = response.body.len().min(README_SCAN_BYTES);
    let text = String::from_utf8_lossy(response.body.get(..end)?).into_owned();
    (!text.trim_start().starts_with('<')).then_some(text)
}

fn technology(
    kind: ExtensionKind,
    slug: &str,
    version: Option<&str>,
    file: &str,
    signals: Vec<SignalRecord>,
) -> Technology {
    let (confidence, reason) = match version {
        Some(_) => (
            Confidence::Medium,
            messages::wordpress_extension_version_reason(file),
        ),
        None => (
            Confidence::Low,
            messages::fingerprint_confidence_low(messages::CONFIDENCE_NO_VERSION),
        ),
    };
    Technology {
        product: format!("wordpress-{}:{slug}", kind.directory()),
        name: format!("{} {slug}", kind.label()),
        category: kind.category().to_owned(),
        version: version.map(SafeText::from_untrusted),
        confidence,
        confidence_reason: SafeText::from_trusted(&reason),
        distribution_hint: None,
        signals,
        cpe: None,
        lifecycle: None,
        vulnerability_note: SafeText::from_trusted(messages::VERSION_UNKNOWN_NOTE),
        cves_checked: false,
        findings: Vec::new(),
    }
}

pub async fn enumerate(
    client: &HttpClient,
    origin: &Url,
    slugs: &SlugTracker,
    cancel: &crate::cancel::Cancel,
) -> (Vec<Technology>, usize) {
    let mut output = Vec::new();
    let mut requests = 0_usize;
    for (kind, slug) in slugs.entries().take(MAX_ENUMERATED) {
        if cancel.is_cancelled() {
            break;
        }
        let seen_at = origin
            .join(&format!("wp-content/{}/{slug}/", kind.directory()))
            .ok();
        let mut signals = Vec::new();
        if let Some(url) = &seen_at {
            signals.push(SignalRecord {
                kind: "url".to_owned(),
                url: SafeText::from_url(url),
                evidence: SafeText::from_trusted(messages::WORDPRESS_PATH_EVIDENCE),
            });
        }
        let mut metadata = Metadata::default();
        let mut source_file = "";
        for file in kind.metadata_files() {
            let Ok(url) = origin.join(&format!("wp-content/{}/{slug}/{file}", kind.directory()))
            else {
                break;
            };
            if !client.scope().contains_url(&url) {
                break;
            }
            requests = requests.saturating_add(1);
            let Ok(response) = client.get(&url).await else {
                break;
            };
            let Some(found) =
                metadata_text(&response).and_then(|text| parse_metadata(*kind, &text))
            else {
                if response.status == 404 {
                    continue;
                }
                break;
            };
            if let Some(version) = &found.version {
                signals.push(SignalRecord {
                    kind: "probe".to_owned(),
                    url: SafeText::from_url(&url),
                    evidence: SafeText::from_untrusted(&messages::wordpress_metadata_evidence(
                        file,
                        version,
                        found.from_changelog,
                    )),
                });
            }
            metadata = found;
            source_file = file;
            break;
        }
        output.push(technology(
            *kind,
            slug,
            metadata.version.as_deref(),
            source_file,
            signals,
        ));
    }
    (output, requests)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_extracted_from_content_paths() {
        let mut tracker = SlugTracker::new(10);
        tracker.observe_path("/wp-content/plugins/contact-form-7/includes/js/index.js");
        tracker.observe_path("/blog/wp-content/themes/twentytwentyfour/style.css");
        tracker.observe_path("/wp-content/plugins/");
        tracker.observe_path("/wp-content/plugins/calibrationtoken/");
        tracker.observe_path("/wp-content/plugins/Bad Slug/x.js");
        tracker.observe_path("/wp-content/uploads/2024/01/a.png");
        tracker.observe_path("/wp-content/plugins/../../etc/x");
        let entries: Vec<_> = tracker.entries().cloned().collect();
        assert_eq!(
            entries,
            vec![
                (ExtensionKind::Plugin, "contact-form-7".to_owned()),
                (ExtensionKind::Theme, "twentytwentyfour".to_owned()),
            ]
        );
    }

    #[test]
    fn tracker_respects_its_limit() {
        let mut tracker = SlugTracker::new(2);
        for index in 0..10 {
            tracker.observe_path(&format!("/wp-content/plugins/p{index}/a.js"));
        }
        assert_eq!(tracker.entries().count(), 2);
    }

    #[test]
    fn plugin_readme_metadata_is_parsed() {
        let text = "=== Contact Form 7 ===\nContributors: x\nRequires at least: 6.2\nStable tag: 5.8.4\nLicense: GPLv2\n";
        let found = parse_metadata(ExtensionKind::Plugin, text).unwrap();
        assert_eq!(found.version.as_deref(), Some("5.8.4"));
        assert!(!found.from_changelog);
    }

    #[test]
    fn a_newer_changelog_entry_corrects_an_outdated_stable_tag() {
        let version = |tag: &str, heading: &str| {
            let text = format!(
                "=== Demo ===\nRequires at least: 6.0\n{tag}\n\n== Description ==\n= 99.0 =\n\n== Changelog ==\n\n{heading}\n\n= 1.0 =\n"
            );
            let found = parse_metadata(ExtensionKind::Plugin, &text).unwrap();
            (found.version, found.from_changelog)
        };
        let corrected = |text: &str| (Some(text.to_owned()), true);
        let declared = |text: &str| (Some(text.to_owned()), false);
        assert_eq!(
            version("Stable tag: 11.3.2", "= 11.4.1 2026-12-17 ="),
            corrected("11.4.1")
        );
        assert_eq!(
            version("Stable tag: trunk", "= 1.4.6 - April 17, 2024 ="),
            corrected("1.4.6")
        );
        assert_eq!(
            version("Stable tag: 3.2.0", "= Version 3.2.1 (August 28, 2025) ="),
            corrected("3.2.1")
        );
        assert_eq!(
            version("Stable tag: 4.21.1", "= [4.21.1.1] 2026-12-21 ="),
            corrected("4.21.1.1")
        );
        assert_eq!(
            version("Stable tag: 9.4", "### v9.5 - 2021-03-02"),
            corrected("9.5")
        );
        assert_eq!(version("Stable tag: 14.5", "= 14.5 ="), declared("14.5"));
        assert_eq!(
            version("Stable tag: 2.0", "= 12.22.2026 ="),
            declared("2.0")
        );
        assert_eq!(
            version("Stable tag: 5.0", "= Important: UM2.0+ is an update ="),
            declared("5.0")
        );
    }

    #[test]
    fn theme_stylesheet_metadata_is_parsed() {
        let text = "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.0\n*/";
        let found = parse_metadata(ExtensionKind::Theme, text).unwrap();
        assert_eq!(found.version.as_deref(), Some("1.0"));
    }

    #[test]
    fn product_names_round_trip_and_reject_hostile_slugs() {
        assert_eq!(
            parse_product("wordpress-plugins:contact-form-7"),
            Some((ExtensionKind::Plugin, "contact-form-7"))
        );
        assert_eq!(
            parse_product("wordpress-themes:astra"),
            Some((ExtensionKind::Theme, "astra"))
        );
        for hostile in [
            "wordpress-plugins:../x",
            "wordpress-plugins:",
            "php",
            "wordpress-plugins:a?b",
        ] {
            assert_eq!(parse_product(hostile), None);
        }
    }

    #[test]
    fn soft_404_pages_are_not_metadata() {
        assert!(parse_metadata(ExtensionKind::Plugin, "<html>Not found</html>").is_none());
        assert!(parse_metadata(ExtensionKind::Theme, "Version: 1.0").is_none());
    }
}
