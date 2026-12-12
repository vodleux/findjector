use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

use crate::messages;
use crate::net::{HttpClient, HttpResponse};
use crate::report::model::{Confidence, SignalRecord, Technology};
use crate::sanitize::SafeText;

const MAX_SLUG_CHARS: usize = 80;
const MAX_ENUMERATED: usize = 30;
const README_SCAN_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExtensionKind {
    Plugin,
    Theme,
}

impl ExtensionKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Plugin => "plugins",
            Self::Theme => "themes",
        }
    }

    fn metadata_file(self) -> &'static str {
        match self {
            Self::Plugin => "readme.txt",
            Self::Theme => "style.css",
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
        .get_or_init(|| Regex::new(r"(?mi)^\s*Stable tag:\s*v?(\d+(?:\.\d+){1,3})\s*$").ok())
        .as_ref()
}

fn theme_version_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?mi)^\s*\*?\s*Version:\s*v?(\d+(?:\.\d+){1,3})\s*$").ok())
        .as_ref()
}

fn name_pattern(kind: ExtensionKind) -> Option<&'static Regex> {
    static PLUGIN: OnceLock<Option<Regex>> = OnceLock::new();
    static THEME: OnceLock<Option<Regex>> = OnceLock::new();
    match kind {
        ExtensionKind::Plugin => PLUGIN
            .get_or_init(|| Regex::new(r"^\s*===\s*([^=\r\n]{1,80}?)\s*===").ok())
            .as_ref(),
        ExtensionKind::Theme => THEME
            .get_or_init(|| Regex::new(r"(?mi)^\s*\*?\s*Theme Name:\s*([^\r\n]{1,80})$").ok())
            .as_ref(),
    }
}

fn looks_like_metadata(kind: ExtensionKind, text: &str) -> bool {
    match kind {
        ExtensionKind::Plugin => {
            text.contains("Stable tag:") || text.contains("Requires at least:")
        }
        ExtensionKind::Theme => text.contains("Theme Name:"),
    }
}

pub fn parse_metadata(kind: ExtensionKind, text: &str) -> Option<(Option<String>, Option<String>)> {
    if !looks_like_metadata(kind, text) {
        return None;
    }
    let version_pattern = match kind {
        ExtensionKind::Plugin => plugin_version_pattern(),
        ExtensionKind::Theme => theme_version_pattern(),
    };
    let version = version_pattern
        .and_then(|pattern| pattern.captures(text))
        .and_then(|captures| captures.get(1))
        .map(|found| found.as_str().to_owned());
    let name = name_pattern(kind)
        .and_then(|pattern| pattern.captures(text))
        .and_then(|captures| captures.get(1))
        .map(|found| found.as_str().trim().to_owned());
    Some((version, name))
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
    display_name: Option<&str>,
    version: Option<&str>,
    signals: Vec<SignalRecord>,
) -> Technology {
    let name = display_name.map_or_else(
        || format!("{} {slug}", kind.label()),
        |name| format!("{} {name} ({slug})", kind.label()),
    );
    let (confidence, reason) = match version {
        Some(_) => (
            Confidence::Medium,
            messages::wordpress_extension_version_reason(kind.metadata_file()),
        ),
        None => (
            Confidence::Low,
            messages::fingerprint_confidence_low(messages::CONFIDENCE_NO_VERSION),
        ),
    };
    Technology {
        product: format!("wordpress-{}:{slug}", kind.directory()),
        name: SafeText::from_untrusted(&name).as_str().to_owned(),
        category: kind.category().to_owned(),
        version: version.map(SafeText::from_untrusted),
        confidence,
        confidence_reason: SafeText::from_trusted(&reason),
        distribution_hint: None,
        signals,
        cpe: None,
        lifecycle: None,
        vulnerability_note: SafeText::from_trusted(messages::WORDPRESS_EXTENSION_NOTE),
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
        let mut version = None;
        let mut display_name = None;
        if let Ok(url) = origin.join(&format!(
            "wp-content/{}/{slug}/{}",
            kind.directory(),
            kind.metadata_file()
        )) && client.scope().contains_url(&url)
        {
            requests = requests.saturating_add(1);
            if let Ok(response) = client.get(&url).await
                && let Some(text) = metadata_text(&response)
                && let Some((found_version, found_name)) = parse_metadata(*kind, &text)
            {
                if let Some(found) = &found_version {
                    signals.push(SignalRecord {
                        kind: "probe".to_owned(),
                        url: SafeText::from_url(&url),
                        evidence: SafeText::from_untrusted(&messages::wordpress_metadata_evidence(
                            kind.metadata_file(),
                            found,
                        )),
                    });
                }
                version = found_version;
                display_name = found_name;
            }
        }
        output.push(technology(
            *kind,
            slug,
            display_name.as_deref(),
            version.as_deref(),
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
        let (version, name) = parse_metadata(ExtensionKind::Plugin, text).unwrap();
        assert_eq!(version.as_deref(), Some("5.8.4"));
        assert_eq!(name.as_deref(), Some("Contact Form 7"));
    }

    #[test]
    fn theme_stylesheet_metadata_is_parsed() {
        let text = "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.0\n*/";
        let (version, name) = parse_metadata(ExtensionKind::Theme, text).unwrap();
        assert_eq!(version.as_deref(), Some("1.0"));
        assert_eq!(name.as_deref(), Some("Twenty Twenty-Four"));
    }

    #[test]
    fn soft_404_pages_are_not_metadata() {
        assert!(parse_metadata(ExtensionKind::Plugin, "<html>Not found</html>").is_none());
        assert!(parse_metadata(ExtensionKind::Theme, "Version: 1.0").is_none());
    }
}
