use std::borrow::Cow;
use std::cell::RefCell;

use lol_html::html_content::{Comment, Element, TextChunk};
use lol_html::{
    DocumentContentHandlers, ElementContentHandlers, HtmlRewriter, MemorySettings, Selector,
    Settings,
};

use crate::hash::Fnv64;

const PARSER_MEMORY_LIMIT: usize = 8 * 1024 * 1024;
const MAX_ATTRIBUTE_BYTES: usize = 2_048;
const MAX_TITLE_BYTES: usize = 512;
const MAX_GENERATORS: usize = 4;
const MAX_HASHED_TAGS: usize = 5_000;
const MAX_COMMENT_BYTES: usize = 16 * 1024;
const MAX_COMMENT_LINKS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Anchor,
    Script,
    Stylesheet,
    Media,
    Frame,
    Form,
    Comment,
    Icon,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub kind: LinkKind,
    pub target: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtmlFacts {
    pub title: Option<String>,
    pub generators: Vec<String>,
    pub policies: Vec<String>,
    pub links: Vec<Link>,
    pub base_href: Option<String>,
    pub tag_hash: u64,
    pub tag_count: usize,
    pub complete: bool,
}

const MAX_ENTITY_CHARS: usize = 10;

fn named_entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{a0}'),
        "sol" => Some('/'),
        "colon" => Some(':'),
        "quest" => Some('?'),
        "equals" => Some('='),
        "num" => Some('#'),
        "percnt" => Some('%'),
        "hellip" => Some('…'),
        "mdash" => Some('—'),
        "ndash" => Some('–'),
        "middot" => Some('·'),
        "bull" => Some('•'),
        "copy" => Some('©'),
        "reg" => Some('®'),
        "trade" => Some('™'),
        "laquo" => Some('«'),
        "raquo" => Some('»'),
        "lsaquo" => Some('‹'),
        "rsaquo" => Some('›'),
        "lsquo" => Some('‘'),
        "rsquo" => Some('’'),
        "ldquo" => Some('“'),
        "rdquo" => Some('”'),
        _ => None,
    }
}

fn numeric_entity(body: &str) -> Option<char> {
    let value = match body.strip_prefix(['x', 'X']) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => body.parse::<u32>().ok()?,
    };
    char::from_u32(value).filter(|ch| *ch != '\0')
}

pub fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(position) = rest.find('&') {
        output.push_str(rest.get(..position).unwrap_or_default());
        let after = rest.get(position.saturating_add(1)..).unwrap_or_default();
        let candidate: String = after.chars().take(MAX_ENTITY_CHARS).collect();
        let decoded = candidate.find(';').and_then(|end| {
            let body = candidate.get(..end)?;
            let ch = match body.strip_prefix('#') {
                Some(number) => numeric_entity(number),
                None => named_entity(body),
            }?;
            Some((ch, end.saturating_add(1)))
        });
        match decoded {
            Some((ch, consumed)) => {
                output.push(ch);
                rest = after.get(consumed..).unwrap_or_default();
            }
            None => {
                output.push('&');
                rest = after;
            }
        }
    }
    output.push_str(rest);
    output
}

struct Collector {
    max_links: usize,
    title: String,
    title_started: bool,
    title_finished: bool,
    generators: Vec<String>,
    policies: Vec<String>,
    links: Vec<Link>,
    base_href: Option<String>,
    tag_hasher: Fnv64,
    tag_count: usize,
}

impl Collector {
    fn new(max_links: usize) -> Self {
        Self {
            max_links,
            title: String::new(),
            title_started: false,
            title_finished: false,
            generators: Vec::new(),
            policies: Vec::new(),
            links: Vec::new(),
            base_href: None,
            tag_hasher: Fnv64::default(),
            tag_count: 0,
        }
    }

    fn push_link(&mut self, kind: LinkKind, target: Option<String>) {
        let Some(target) = target else { return };
        let target = decode_entities(&target);
        let trimmed = target.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_ATTRIBUTE_BYTES
            || self.links.len() >= self.max_links
        {
            return;
        }
        self.links.push(Link {
            kind,
            target: trimmed.to_owned(),
        });
    }

    fn on_element(&mut self, element: &Element<'_, '_>) {
        let name = element.tag_name().to_ascii_lowercase();
        if self.tag_count < MAX_HASHED_TAGS {
            self.tag_hasher.write(name.as_bytes());
            self.tag_hasher.write(b">");
        }
        self.tag_count = self.tag_count.saturating_add(1);

        match name.as_str() {
            "a" | "area" => self.push_link(LinkKind::Anchor, element.get_attribute("href")),
            "script" => self.push_link(LinkKind::Script, element.get_attribute("src")),
            "img" | "source" | "video" | "audio" | "embed" | "track" => {
                self.push_link(LinkKind::Media, element.get_attribute("src"));
            }
            "iframe" | "frame" => self.push_link(LinkKind::Frame, element.get_attribute("src")),
            "form" => self.push_link(LinkKind::Form, element.get_attribute("action")),
            "link" => self.on_link_element(element),
            "meta" => self.on_meta_element(element),
            "base" if self.base_href.is_none() => {
                self.base_href = element
                    .get_attribute("href")
                    .filter(|href| href.len() <= MAX_ATTRIBUTE_BYTES)
                    .map(|href| decode_entities(&href));
            }
            _ => {}
        }
    }

    fn on_link_element(&mut self, element: &Element<'_, '_>) {
        let rel = element
            .get_attribute("rel")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let kind = if rel
            .split_ascii_whitespace()
            .any(|token| token == "stylesheet")
        {
            LinkKind::Stylesheet
        } else if rel.split_ascii_whitespace().any(|token| token == "icon") {
            LinkKind::Icon
        } else {
            LinkKind::Other
        };
        self.push_link(kind, element.get_attribute("href"));
    }

    fn on_meta_element(&mut self, element: &Element<'_, '_>) {
        let name = element
            .get_attribute("name")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let content = decode_entities(&element.get_attribute("content").unwrap_or_default());
        if name == "generator"
            && !content.trim().is_empty()
            && content.len() <= MAX_ATTRIBUTE_BYTES
            && self.generators.len() < MAX_GENERATORS
        {
            self.generators.push(content.trim().to_owned());
            return;
        }
        let http_equiv = element
            .get_attribute("http-equiv")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if http_equiv == "refresh" {
            self.push_link(LinkKind::Anchor, refresh_target(&content));
        } else if http_equiv == "content-security-policy"
            && !content.trim().is_empty()
            && content.len() <= MAX_ATTRIBUTE_BYTES
            && self.policies.len() < MAX_GENERATORS
        {
            self.policies.push(content.trim().to_owned());
        }
    }

    fn on_comment(&mut self, comment: &Comment<'_>) {
        let text = comment.text();
        let mut end = text.len().min(MAX_COMMENT_BYTES);
        while !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        let bounded = text.get(..end).unwrap_or_default();
        let existing = self
            .links
            .iter()
            .filter(|link| link.kind == LinkKind::Comment)
            .count();
        for target in comment_targets(bounded)
            .into_iter()
            .take(MAX_COMMENT_LINKS.saturating_sub(existing))
        {
            self.push_link(LinkKind::Comment, Some(target));
        }
    }

    fn on_title_text(&mut self, chunk: &TextChunk<'_>) {
        if self.title_finished {
            return;
        }
        self.title_started = true;
        for ch in chunk.as_str().chars() {
            if self.title.len() >= MAX_TITLE_BYTES {
                break;
            }
            self.title.push(ch);
        }
        if chunk.last_in_text_node() {
            self.title_finished = true;
        }
    }

    fn finish(self, complete: bool) -> HtmlFacts {
        let decoded = decode_entities(&self.title);
        let title = decoded.trim();
        HtmlFacts {
            title: (self.title_started && !title.is_empty()).then(|| title.to_owned()),
            generators: self.generators,
            policies: self.policies,
            links: self.links,
            base_href: self.base_href,
            tag_hash: self.tag_hasher.finish(),
            tag_count: self.tag_count,
            complete,
        }
    }
}

pub fn comment_targets(text: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let lowered = text.to_ascii_lowercase();
    for attribute in ["href", "src", "action"] {
        let mut offset = 0;
        while let Some(found) = lowered.get(offset..).and_then(|rest| rest.find(attribute)) {
            let start = offset.saturating_add(found).saturating_add(attribute.len());
            offset = start;
            let Some(rest) = text.get(start..) else { break };
            let rest = rest.trim_start();
            let Some(rest) = rest.strip_prefix('=') else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(quote) = rest.chars().next().filter(|ch| *ch == '"' || *ch == '\'') else {
                continue;
            };
            let Some(inner) = rest.get(1..) else { continue };
            let Some(end) = inner.find(quote) else {
                continue;
            };
            if let Some(value) = inner.get(..end)
                && !value.trim().is_empty()
                && value.len() <= MAX_ATTRIBUTE_BYTES
            {
                targets.push(value.trim().to_owned());
            }
        }
    }
    targets
}

fn refresh_target(content: &str) -> Option<String> {
    let lowered = content.to_ascii_lowercase();
    let position = lowered.find("url=")?;
    let target = content.get(position.saturating_add(4)..)?;
    let cleaned = target.trim().trim_matches(|ch| ch == '"' || ch == '\'');
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

fn run_parser(body: &[u8], collector: &RefCell<Collector>) -> bool {
    let Ok(any_element) = "*".parse::<Selector>() else {
        return false;
    };
    let Ok(title_element) = "title".parse::<Selector>() else {
        return false;
    };
    let element_handlers =
        ElementContentHandlers::default().element(|element: &mut Element<'_, '_>| {
            if let Ok(mut state) = collector.try_borrow_mut() {
                state.on_element(element);
            }
            Ok(())
        });
    let title_handlers = ElementContentHandlers::default().text(|chunk: &mut TextChunk<'_>| {
        if let Ok(mut state) = collector.try_borrow_mut() {
            state.on_title_text(chunk);
        }
        Ok(())
    });
    let document_handlers =
        DocumentContentHandlers::default().comments(|comment: &mut Comment<'_>| {
            if let Ok(mut state) = collector.try_borrow_mut() {
                state.on_comment(comment);
            }
            Ok(())
        });
    let settings = Settings::new()
        .append_document_content_handler(document_handlers)
        .append_element_content_handler((Cow::Owned(any_element), element_handlers))
        .append_element_content_handler((Cow::Owned(title_element), title_handlers))
        .with_memory_settings(
            MemorySettings::new().with_max_allowed_memory_usage(PARSER_MEMORY_LIMIT),
        )
        .with_strict(false);
    let mut rewriter = HtmlRewriter::new(settings, |_: &[u8]| {});
    if rewriter.write(body).is_err() {
        return false;
    }
    rewriter.end().is_ok()
}

pub fn analyze(body: &[u8], max_links: usize) -> HtmlFacts {
    let collector = RefCell::new(Collector::new(max_links));
    let complete = run_parser(body, &collector);
    collector.into_inner().finish(complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(facts: &HtmlFacts, kind: LinkKind) -> Vec<&str> {
        facts
            .links
            .iter()
            .filter(|link| link.kind == kind)
            .map(|link| link.target.as_str())
            .collect()
    }

    #[test]
    fn extracts_title_generator_and_links() {
        let html = br#"<!doctype html><html><head><title> Home  Page </title>
            <meta name="Generator" content="WordPress 6.4.2">
            <base href="/root/">
            <link rel="stylesheet" href="/a.css"><script src="/a.js"></script></head>
            <body><a href="/one">1</a><A HREF='two?x=1'>2</A><img src=/r.png>
            <form action="/search"></form><iframe src="/frame"></iframe></body></html>"#;
        let facts = analyze(html, 100);
        assert!(facts.complete);
        assert_eq!(facts.title.as_deref(), Some("Home  Page"));
        let encoded = analyze(
            b"<title>Interface Designer &amp; Developer &mdash; Vodleux&hellip;</title>",
            10,
        );
        assert_eq!(
            encoded.title.as_deref(),
            Some("Interface Designer & Developer — Vodleux…")
        );
        assert_eq!(facts.generators, vec!["WordPress 6.4.2"]);
        assert_eq!(facts.base_href.as_deref(), Some("/root/"));
        assert_eq!(targets(&facts, LinkKind::Anchor), vec!["/one", "two?x=1"]);
        assert_eq!(targets(&facts, LinkKind::Script), vec!["/a.js"]);
        assert_eq!(targets(&facts, LinkKind::Stylesheet), vec!["/a.css"]);
        assert_eq!(targets(&facts, LinkKind::Media), vec!["/r.png"]);
        assert_eq!(targets(&facts, LinkKind::Form), vec!["/search"]);
        assert_eq!(targets(&facts, LinkKind::Frame), vec!["/frame"]);
    }

    #[test]
    fn links_inside_comments_are_separate_and_scripts_are_ignored() {
        let html = br#"<!-- <a href="/comment"> <img src='/old.png'> --><script>var x = '<a href="/script">';</script><a href="/real">x</a>"#;
        let facts = analyze(html, 100);
        assert_eq!(targets(&facts, LinkKind::Anchor), vec!["/real"]);
        assert_eq!(
            targets(&facts, LinkKind::Comment),
            vec!["/comment", "/old.png"]
        );
        assert!(comment_targets("href=/bare src= \"\" action='x").is_empty());
        assert_eq!(comment_targets("HREF = \"/up\""), vec!["/up"]);
    }

    #[test]
    fn meta_refresh_is_treated_as_a_link() {
        let facts = analyze(
            br#"<meta http-equiv="refresh" content="0; URL='/new'">"#,
            100,
        );
        assert_eq!(targets(&facts, LinkKind::Anchor), vec!["/new"]);
    }

    #[test]
    fn same_structure_yields_same_tag_hash_regardless_of_text() {
        let first = analyze(b"<html><body><div><p>one</p></div></body></html>", 10);
        let second = analyze(
            b"<html><body><div><p>two long text</p></div></body></html>",
            10,
        );
        let different = analyze(b"<html><body><ul><li>x</li></ul></body></html>", 10);
        assert_eq!(first.tag_hash, second.tag_hash);
        assert_ne!(first.tag_hash, different.tag_hash);
    }

    #[test]
    fn attribute_entities_are_decoded() {
        let facts = analyze(
            br#"<a href="/a?x=1&amp;y=2">1</a><a href="/b&#47;c&#x3F;d=&quot;">2</a><a href="/c&unknown;&amp">3</a><meta name="generator" content="A &amp; B 1.0">"#,
            10,
        );
        assert_eq!(
            targets(&facts, LinkKind::Anchor),
            vec!["/a?x=1&y=2", "/b/c?d=\"", "/c&unknown;&amp"]
        );
        assert_eq!(facts.generators, vec!["A & B 1.0"]);
        let policy = analyze(
            br#"<meta http-equiv="Content-Security-Policy" content="script-src 'self'">"#,
            10,
        );
        assert_eq!(policy.policies, vec!["script-src 'self'"]);
        assert_eq!(
            decode_entities("&#0;&#x110000;&#99999999999;"),
            "&#0;&#x110000;&#99999999999;"
        );
    }

    #[test]
    fn link_count_is_capped() {
        let html = "<a href=/x>".repeat(50);
        assert_eq!(analyze(html.as_bytes(), 7).links.len(), 7);
    }

    #[test]
    fn malformed_input_never_panics() {
        let deep = "<div>".repeat(60_000);
        let _ = analyze(deep.as_bytes(), 10);
        let _ = analyze(b"<a href=\"/open", 10);
        let _ = analyze(b"\x00\xff\xfe<<<>>><title><title></a></b>", 10);
        let _ = analyze(b"<title>one<title>two</title>", 10);
        let _ = analyze(&[b'<'; 100_000], 10);
    }

    #[test]
    fn oversized_attributes_are_dropped() {
        let html = format!(
            "<a href=\"/{}\">x</a><a href=\"/short\">y</a>",
            "a".repeat(5_000)
        );
        let facts = analyze(html.as_bytes(), 10);
        assert_eq!(targets(&facts, LinkKind::Anchor), vec!["/short"]);
    }
}
