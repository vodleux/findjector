use std::sync::OnceLock;

use regex::Regex;
use url::Url;

const MAX_ENTRIES: usize = 500;
const MAX_LOC_BYTES: usize = 2_048;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SitemapFacts {
    pub pages: Vec<Url>,
    pub nested: Vec<Url>,
}

fn loc_pattern() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?is)<loc>\s*([^<\s]{1,2048})\s*</loc>").ok())
        .as_ref()
}

fn unescape_xml(text: &str) -> String {
    text.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

pub fn parse(text: &str, base: &Url) -> SitemapFacts {
    let mut facts = SitemapFacts::default();
    let Some(pattern) = loc_pattern() else {
        return facts;
    };
    let is_index = text.contains("<sitemapindex");
    for captures in pattern.captures_iter(text) {
        if facts.pages.len().saturating_add(facts.nested.len()) >= MAX_ENTRIES {
            break;
        }
        let Some(raw) = captures.get(1).map(|found| found.as_str()) else {
            continue;
        };
        if raw.len() > MAX_LOC_BYTES {
            continue;
        }
        let Ok(url) = base.join(&unescape_xml(raw)) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        let nested = is_index
            || url
                .path()
                .to_ascii_lowercase()
                .rsplit('/')
                .next()
                .is_some_and(|name| name.contains("sitemap") && name.ends_with(".xml"));
        let list = if nested {
            &mut facts.nested
        } else {
            &mut facts.pages
        };
        if !list.contains(&url) {
            list.push(url);
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_sets_and_indexes_are_distinguished() {
        let base = Url::parse("https://example.test/sitemap.xml").unwrap();
        let pages = parse(
            "<urlset><url><loc>https://example.test/a?x=1&amp;y=2</loc></url><url><loc> /b </loc></url></urlset>",
            &base,
        );
        assert_eq!(pages.pages.len(), 2);
        assert_eq!(pages.pages[0].as_str(), "https://example.test/a?x=1&y=2");
        let index = parse(
            "<sitemapindex><sitemap><loc>https://example.test/post-sitemap.xml</loc></sitemap></sitemapindex>",
            &base,
        );
        assert!(index.pages.is_empty());
        assert_eq!(index.nested.len(), 1);
    }

    #[test]
    fn non_http_entries_are_dropped() {
        let base = Url::parse("https://example.test/sitemap.xml").unwrap();
        let facts = parse(
            "<urlset><loc>javascript:alert(1)</loc><loc>file:///etc/passwd</loc></urlset>",
            &base,
        );
        assert!(facts.pages.is_empty());
    }

    #[test]
    fn nested_sitemaps_are_recognised_in_any_case() {
        let base = Url::parse("https://example.test/sitemap.xml").unwrap();
        let facts = parse(
            "<urlset><url><loc>https://example.test/Post-Sitemap.XML</loc></url><url><loc>https://example.test/page.xml</loc></url></urlset>",
            &base,
        );
        assert_eq!(facts.nested.len(), 1);
        assert_eq!(facts.pages.len(), 1);
    }
}
