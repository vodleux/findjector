#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use findjector::discovery::{javascript, robots, sitemap, subdomain, urls};
use findjector::fingerprint::wordpress::{ExtensionKind, parse_metadata, parse_product};
use findjector::net::{cert, dns};
use findjector::scope::{Scope, Target};
use libfuzzer_sys::fuzz_target;
use regex::Regex;
use url::Url;

static HOST_PATTERN: OnceLock<Option<Regex>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let Ok(base) = Url::parse("https://example.test/dir/file") else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    let robots = robots::parse(&text, &base);
    assert!(
        robots
            .paths
            .iter()
            .all(|path| path.starts_with('/') && !path.contains(".."))
    );
    for url in robots
        .sitemaps
        .iter()
        .chain(sitemap::parse(&text, &base).pages.iter())
    {
        assert!(matches!(url.scheme(), "http" | "https"));
    }
    let script = javascript::analyze(data, &base);
    for (_, masked) in &script.secrets {
        assert!(masked.starts_with("[masked"));
    }
    let Ok(target) = Target::parse("example.test") else {
        return;
    };
    let scope = Scope::for_target(&target);
    if let Ok(archived) = subdomain::parse_archive(data, &scope, 100) {
        assert!(archived.len() <= 100);
        assert!(archived.iter().all(|url| scope.contains_url(url)));
    }
    for name in dns::names_in_txt(&text) {
        assert!(name.contains('.') && !name.ends_with('.'));
    }
    if let Some(pattern) = HOST_PATTERN.get_or_init(|| urls::host_pattern("example.test")) {
        let mut found = BTreeSet::new();
        urls::hosts_in_text(&text, pattern, &mut found, 50);
        assert!(found.len() <= 50);
        assert!(found.iter().all(|host| host.ends_with(".example.test")));
    }
    for variant in subdomain::permutations(&text, "example.test", 20) {
        assert!(variant.ends_with(".example.test"));
    }
    for kind in [ExtensionKind::Plugin, ExtensionKind::Theme] {
        if let Some(version) = parse_metadata(kind, &text).and_then(|metadata| metadata.version) {
            assert!(
                version
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+' | '_'))
            );
        }
    }
    if let Some((_, slug)) = parse_product(&text) {
        assert!(!slug.contains(['/', '.', '\\', '%', '?', '#']));
    }
    if let Some(facts) = cert::parse(data) {
        assert!(facts.dns_names.len() <= 500);
    }
});
