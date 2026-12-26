use url::Url;

const MAX_PATH_BYTES: usize = 512;
const MAX_SEGMENT_REPEATS: usize = 3;
const MAX_LEARNABLE_SEGMENT_BYTES: usize = 32;
const HASH_LIKE_MIN_BYTES: usize = 16;

const MAX_ROUTE_VALUE_BYTES: usize = 64;

const ROUTE_KEYS: &[&str] = &[
    "action",
    "controller",
    "do",
    "mod",
    "module",
    "op",
    "option",
    "page",
    "panel",
    "post_type",
    "r",
    "route",
    "screen",
    "section",
    "tab",
    "task",
    "taxonomy",
    "view",
];

const MEDIA_EXTENSIONS: &[&str] = &[
    "7z", "avi", "bmp", "bz2", "doc", "docx", "eot", "exe", "gif", "gz", "ico", "jpeg", "jpg",
    "mov", "mp3", "mp4", "ogg", "otf", "pdf", "png", "ppt", "pptx", "rar", "svg", "tar", "tgz",
    "tif", "tiff", "ttf", "wav", "webm", "webp", "woff", "woff2", "xls", "xlsx", "zip",
];

const ASSET_EXTENSIONS: &[&str] = &["css", "js", "map", "mjs"];

const STATIC_MEDIA_EXTENSIONS: &[&str] = &[
    "avi", "avif", "bmp", "eot", "gif", "ico", "jpeg", "jpg", "mov", "mp3", "mp4", "ogg", "otf",
    "png", "svg", "tif", "tiff", "ttf", "wav", "webm", "webp", "woff", "woff2",
];

const LEARNABLE_EXTENSIONS: &[&str] = &[
    "action", "asp", "aspx", "cgi", "do", "htm", "html", "jsp", "php", "pl", "py", "txt", "xml",
];

pub fn canonical(url: &Url) -> Url {
    let mut cleaned = url.clone();
    cleaned.set_fragment(None);
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    if pairs.is_empty() {
        cleaned.set_query(None);
    } else {
        pairs.sort();
        cleaned.query_pairs_mut().clear().extend_pairs(pairs);
    }
    cleaned
}

pub fn fetch_key(url: &Url) -> String {
    let mut names: Vec<String> = url.query_pairs().map(|(key, _)| key.into_owned()).collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        url.path().to_owned()
    } else {
        format!("{}?{}", url.path(), names.join("&"))
    }
}

fn is_route_value(value: &str) -> bool {
    (1..=MAX_ROUTE_VALUE_BYTES).contains(&value.len())
        && value.chars().any(|ch| ch.is_ascii_alphabetic())
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':'))
}

pub fn route_key(url: &Url) -> String {
    let mut names: Vec<String> = url
        .query_pairs()
        .map(|(key, value)| {
            if ROUTE_KEYS.contains(&key.as_ref()) && is_route_value(&value) {
                format!("{key}={value}")
            } else {
                key.into_owned()
            }
        })
        .collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        url.path().to_owned()
    } else {
        format!("{}?{}", url.path(), names.join("&"))
    }
}

pub fn route_of(url: &Url) -> String {
    let mut routes: Vec<String> = url
        .query_pairs()
        .filter(|(key, value)| ROUTE_KEYS.contains(&key.as_ref()) && is_route_value(value))
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    routes.sort();
    routes.dedup();
    format!("{}?{}", url.path(), routes.join("&"))
}

pub fn same_origin(first: &Url, second: &Url) -> bool {
    first.scheme() == second.scheme()
        && first.host_str() == second.host_str()
        && first.port_or_known_default() == second.port_or_known_default()
}

pub fn segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

pub fn parent_directory(path: &str) -> String {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    match trimmed.rfind('/') {
        Some(position) => trimmed
            .get(..=position)
            .map_or_else(|| "/".to_owned(), str::to_owned),
        None => "/".to_owned(),
    }
}

pub fn ancestor_directories(path: &str) -> Vec<String> {
    let mut directories = vec!["/".to_owned()];
    let parts = segments(path);
    let directory_parts = if path.ends_with('/') {
        parts.len()
    } else {
        parts.len().saturating_sub(1)
    };
    let mut current = String::from("/");
    for part in parts.iter().take(directory_parts) {
        current.push_str(part);
        current.push('/');
        directories.push(current.clone());
    }
    directories
}

pub fn directory_depth(directory: &str) -> usize {
    segments(directory).len()
}

pub fn last_segment(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
}

pub fn extension_of(path: &str) -> Option<String> {
    let name = last_segment(path);
    let (stem, extension) = name.rsplit_once('.')?;
    if stem.is_empty() || extension.is_empty() || extension.len() > 8 {
        return None;
    }
    Some(extension.to_ascii_lowercase())
}

pub fn is_media(path: &str) -> bool {
    extension_of(path).is_some_and(|extension| MEDIA_EXTENSIONS.contains(&extension.as_str()))
}

pub fn is_asset(path: &str) -> bool {
    extension_of(path).is_some_and(|extension| ASSET_EXTENSIONS.contains(&extension.as_str()))
}

pub fn is_static_media(path: &str) -> bool {
    extension_of(path)
        .is_some_and(|extension| STATIC_MEDIA_EXTENSIONS.contains(&extension.as_str()))
}

pub fn learnable_extension(path: &str) -> Option<String> {
    extension_of(path).filter(|extension| LEARNABLE_EXTENSIONS.contains(&extension.as_str()))
}

fn is_numeric_like(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .all(|ch| ch.is_ascii_digit() || ch == '-' || ch == '_' || ch == '.')
        && segment.chars().any(|ch| ch.is_ascii_digit())
}

pub fn numeric_pattern(path: &str) -> Option<String> {
    let parts = segments(path);
    if !parts.iter().any(|part| is_numeric_like(part)) {
        return None;
    }
    let generalized: Vec<&str> = parts
        .iter()
        .map(|part| if is_numeric_like(part) { "#" } else { part })
        .collect();
    Some(format!("/{}", generalized.join("/")))
}

const REVISION_DIGITS: usize = 8;

fn collapse_long_digit_runs(segment: &str) -> Option<String> {
    let mut output = String::with_capacity(segment.len());
    let mut run = String::new();
    let mut collapsed = false;
    let mut flush = |run: &mut String, output: &mut String| {
        if run.len() >= REVISION_DIGITS {
            output.push('#');
            collapsed = true;
        } else {
            output.push_str(run);
        }
        run.clear();
    };
    for ch in segment.chars() {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            flush(&mut run, &mut output);
            output.push(ch);
        }
    }
    flush(&mut run, &mut output);
    collapsed.then_some(output)
}

pub fn revision_segments(path: &str) -> Vec<(String, String)> {
    segments(path)
        .into_iter()
        .filter(|part| !is_numeric_like(part))
        .filter_map(|part| collapse_long_digit_runs(part).map(|pattern| (pattern, part.to_owned())))
        .collect()
}

pub fn has_repeating_segments(path: &str) -> bool {
    let parts = segments(path);
    parts
        .iter()
        .any(|part| parts.iter().filter(|other| other == &part).count() >= MAX_SEGMENT_REPEATS)
}

pub fn is_path_too_long(path: &str) -> bool {
    path.len() > MAX_PATH_BYTES
}

fn looks_like_hash(segment: &str) -> bool {
    segment.len() >= HASH_LIKE_MIN_BYTES
        && segment
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

pub fn is_learnable_word(segment: &str) -> bool {
    let length_ok = (2..=MAX_LEARNABLE_SEGMENT_BYTES).contains(&segment.len());
    let chars_ok = segment
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.');
    length_ok
        && chars_ok
        && !segment.starts_with('.')
        && !is_numeric_like(segment)
        && !looks_like_hash(segment)
        && !is_media(segment)
}

pub fn join_under(directory: &Url, word: &str) -> Option<Url> {
    let relative = word.trim_start_matches('/');
    if relative.is_empty() {
        return None;
    }
    let joined = directory.join(relative).ok()?;
    let stays_inside = same_origin(directory, &joined)
        && joined.path().starts_with(directory.path())
        && joined.path() != directory.path();
    stays_inside.then_some(joined)
}

pub fn host_pattern(root: &str) -> Option<regex::Regex> {
    let pattern = format!(
        r"(?i-u)(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{}\b",
        regex::escape(root)
    );
    regex::RegexBuilder::new(&pattern)
        .size_limit(1 << 20)
        .build()
        .ok()
}

pub fn hosts_in_text(
    text: &str,
    pattern: &regex::Regex,
    out: &mut std::collections::BTreeSet<String>,
    limit: usize,
) {
    for found in pattern.find_iter(text) {
        if out.len() >= limit {
            return;
        }
        let host = found.as_str().to_ascii_lowercase();
        let trimmed = host.trim_start_matches(['-', '.']);
        if !trimmed.is_empty() {
            out.insert(trimmed.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn route_keys_tell_pages_behind_one_script_apart() {
        let key =
            |path: &str| route_key(&Url::parse(&format!("https://example.com{path}")).unwrap());
        assert_eq!(key("/admin.php?page=users"), "/admin.php?page=users");
        assert_ne!(key("/admin.php?page=users"), key("/admin.php?page=mail"));
        assert_eq!(key("/list?page=2&q=a"), key("/list?page=3&q=b"));
        assert_eq!(key("/x?id=5&tab=log"), "/x?id&tab=log");
        assert_eq!(key("/x?page=<script>"), "/x?page");
        assert_eq!(key("/plain"), "/plain");
        let route = Url::parse("https://example.com/a.php?z=1&tab=log&page=mail").unwrap();
        assert_eq!(route_of(&route), "/a.php?page=mail&tab=log");
    }

    #[test]
    fn revision_segments_collapse_long_digit_runs_inside_segments() {
        assert_eq!(
            revision_segments("/cPanel_magic_revision_1735689600/unprotected/style.css"),
            vec![(
                "cPanel_magic_revision_#".to_owned(),
                "cPanel_magic_revision_1735689600".to_owned()
            )]
        );
        assert_eq!(
            revision_segments("/build-20240101/"),
            vec![("build-#".to_owned(), "build-20240101".to_owned())]
        );
        assert!(revision_segments("/assets/app.js").is_empty());
        assert!(revision_segments("/v2/item-1234").is_empty());
        assert!(revision_segments("/12345678/").is_empty());
    }

    #[test]
    fn static_media_excludes_archives_and_documents() {
        for path in [
            "/favicon.svg",
            "/fonts/inter.woff2",
            "/img/a.WEBP",
            "/v.mp4",
        ] {
            assert!(is_static_media(path), "{path}");
        }
        for path in [
            "/backup.zip",
            "/report.pdf",
            "/app.js",
            "/dir/",
            "/setup.exe",
        ] {
            assert!(!is_static_media(path), "{path}");
        }
    }

    #[test]
    fn canonical_form_sorts_query_and_drops_fragment() {
        let cleaned = canonical(&url("http://h.test/a?b=2&a=1#frag"));
        assert_eq!(cleaned.as_str(), "http://h.test/a?a=1&b=2");
        assert_eq!(
            canonical(&url("http://h.test/a?")).as_str(),
            "http://h.test/a"
        );
        assert_eq!(
            canonical(&url("http://h.test/a/../b/./c")).as_str(),
            "http://h.test/b/c"
        );
    }

    #[test]
    fn fetch_key_ignores_parameter_values_and_order() {
        assert_eq!(
            fetch_key(&url("http://h.test/list?page=1&sort=a")),
            "/list?page&sort"
        );
        assert_eq!(
            fetch_key(&url("http://h.test/list?sort=b&page=9")),
            "/list?page&sort"
        );
        assert_eq!(fetch_key(&url("http://h.test/list")), "/list");
    }

    #[test]
    fn directories_are_derived_from_paths() {
        assert_eq!(parent_directory("/a/b/c.php"), "/a/b/");
        assert_eq!(parent_directory("/a/b/"), "/a/");
        assert_eq!(parent_directory("/a"), "/");
        assert_eq!(parent_directory("/"), "/");
        assert_eq!(
            ancestor_directories("/a/b/c.php"),
            vec!["/", "/a/", "/a/b/"]
        );
        assert_eq!(ancestor_directories("/a/b/"), vec!["/", "/a/", "/a/b/"]);
        assert_eq!(ancestor_directories("/"), vec!["/"]);
        assert_eq!(directory_depth("/a/b/"), 2);
        assert_eq!(directory_depth("/"), 0);
    }

    #[test]
    fn extensions_classify_paths() {
        assert_eq!(extension_of("/a/b.PHP"), Some("php".to_owned()));
        assert_eq!(extension_of("/a/.hidden"), None);
        assert_eq!(extension_of("/a/b"), None);
        assert!(is_media("/img/logo.PNG"));
        assert!(is_asset("/js/app.min.js"));
        assert!(!is_asset("/index.php"));
        assert_eq!(learnable_extension("/x/y.php"), Some("php".to_owned()));
        assert_eq!(learnable_extension("/x/y.png"), None);
    }

    #[test]
    fn numeric_segments_collapse_into_one_pattern() {
        assert_eq!(
            numeric_pattern("/calendar/2026/12/06"),
            Some("/calendar/#/#/#".to_owned())
        );
        assert_eq!(
            numeric_pattern("/calendar/2026-12"),
            Some("/calendar/#".to_owned())
        );
        assert_eq!(numeric_pattern("/blog/post-1"), None);
    }

    #[test]
    fn repeating_segments_are_detected() {
        assert!(has_repeating_segments("/a/b/a/b/a/b"));
        assert!(!has_repeating_segments("/a/b/a/c"));
    }

    #[test]
    fn learnable_words_exclude_noise() {
        assert!(is_learnable_word("admin"));
        assert!(is_learnable_word("config.php"));
        assert!(!is_learnable_word("2026"));
        assert!(!is_learnable_word("a"));
        assert!(!is_learnable_word("3f2a9c1b7d4e5f60aa11"));
        assert!(!is_learnable_word("logo.png"));
        assert!(!is_learnable_word(".git"));
        assert!(!is_learnable_word("has space"));
    }

    #[test]
    fn joined_words_cannot_escape_directory_or_origin() {
        let directory = url("http://h.test/a/");
        assert_eq!(
            join_under(&directory, "admin").unwrap().as_str(),
            "http://h.test/a/admin"
        );
        assert_eq!(
            join_under(&directory, "/x/y.php").unwrap().as_str(),
            "http://h.test/a/x/y.php"
        );
        assert!(join_under(&directory, "../etc").is_none());
        assert_eq!(
            join_under(&directory, "//evil.test/x").unwrap().as_str(),
            "http://h.test/a/evil.test/x"
        );
        assert!(join_under(&directory, "http://evil.test/").is_none());
        assert!(join_under(&directory, "").is_none());
        assert!(join_under(&directory, ".").is_none());
    }

    #[test]
    fn host_names_are_found_in_free_text() {
        let pattern = host_pattern("target.test").unwrap();
        let mut found = std::collections::BTreeSet::new();
        hosts_in_text(
            "cdn: \"https://static.target.test/a.js\", api.v2.target.test; mail me@corp.target.test -- target.test.evil.example x-target.test",
            &pattern,
            &mut found,
            10,
        );
        let names: Vec<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(
            names,
            vec![
                "api.v2.target.test",
                "corp.target.test",
                "static.target.test"
            ]
        );
        let mut capped = std::collections::BTreeSet::new();
        hosts_in_text(
            "a.target.test b.target.test c.target.test",
            &pattern,
            &mut capped,
            2,
        );
        assert_eq!(capped.len(), 2);
    }

    #[test]
    fn origin_extension_and_numeric_helpers() {
        let base = url("https://h.test/a");
        assert!(same_origin(&base, &url("https://h.test:443/b")));
        assert!(!same_origin(&base, &url("http://h.test/a")));
        assert!(!same_origin(&base, &url("https://g.test/a")));
        assert!(!same_origin(&base, &url("https://h.test:8443/a")));
        assert_eq!(
            extension_of("/x/file.abcdefgh").as_deref(),
            Some("abcdefgh")
        );
        assert_eq!(extension_of("/x/file.abcdefghi"), None);
        assert_eq!(extension_of("/x/.hidden"), None);
        assert_eq!(extension_of("/x/file."), None);
        assert_eq!(extension_of("/x/File.PHP").as_deref(), Some("php"));
        for segment in ["2024", "2024-01", "10_2", "1.5"] {
            assert!(is_numeric_like(segment), "{segment}");
        }
        for segment in ["", "-", "v2", "1a"] {
            assert!(!is_numeric_like(segment), "{segment}");
        }
    }

    #[test]
    fn length_hash_and_word_rules() {
        assert!(!is_path_too_long(&"a".repeat(MAX_PATH_BYTES)));
        assert!(is_path_too_long(&"a".repeat(MAX_PATH_BYTES + 1)));
        assert!(looks_like_hash(&"ab12".repeat(HASH_LIKE_MIN_BYTES)));
        assert!(looks_like_hash(&format!(
            "{}-{}",
            "a".repeat(HASH_LIKE_MIN_BYTES),
            "f"
        )));
        assert!(!looks_like_hash(&"z".repeat(HASH_LIKE_MIN_BYTES)));
        assert!(!looks_like_hash("abc"));
        for word in ["admin", "old-site", "wp_admin", "v1.2a"] {
            assert!(is_learnable_word(word), "{word}");
        }
        for word in ["a", ".git", "x/y", "2024", "photo.jpg"] {
            assert!(!is_learnable_word(word), "{word}");
        }
    }
}
