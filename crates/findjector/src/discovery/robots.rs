use url::Url;

const MAX_LINES: usize = 5_000;
const MAX_PATHS: usize = 200;
const MAX_SITEMAPS: usize = 10;
const MAX_LINE_BYTES: usize = 2_048;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RobotsFacts {
    pub paths: Vec<String>,
    pub sitemaps: Vec<Url>,
}

fn clean_path(raw: &str) -> Option<String> {
    let value = raw.split('#').next().unwrap_or_default().trim();
    if !value.starts_with('/') || value.len() > MAX_LINE_BYTES {
        return None;
    }
    let cut = value
        .find(['*', '$'])
        .map_or(value, |index| value.get(..index).unwrap_or_default());
    (cut.len() > 1 && !cut.contains("..")).then(|| cut.to_owned())
}

pub fn parse(text: &str, base: &Url) -> RobotsFacts {
    let mut facts = RobotsFacts::default();
    for line in text.lines().take(MAX_LINES) {
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let field = field.trim().to_ascii_lowercase();
        match field.as_str() {
            "allow" | "disallow" if facts.paths.len() < MAX_PATHS => {
                if let Some(path) = clean_path(value)
                    && !facts.paths.contains(&path)
                {
                    facts.paths.push(path);
                }
            }
            "sitemap" if facts.sitemaps.len() < MAX_SITEMAPS => {
                if let Ok(url) = base.join(value.trim())
                    && matches!(url.scheme(), "http" | "https")
                    && !facts.sitemaps.contains(&url)
                {
                    facts.sitemaps.push(url);
                }
            }
            _ => {}
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_sitemaps_are_extracted() {
        let base = Url::parse("https://example.test/robots.txt").unwrap();
        let text = "User-agent: *\nDisallow: /admin/\nDisallow: /private*.php$\nAllow: /public/page.html\nDisallow: /\nDisallow:\nDisallow: /a/../../etc\nSitemap: https://example.test/sitemap.xml\nSitemap: /other-sitemap.xml\n# Disallow: /commented\n";
        let facts = parse(text, &base);
        assert_eq!(
            facts.paths,
            vec![
                "/admin/".to_owned(),
                "/private".to_owned(),
                "/public/page.html".to_owned()
            ]
        );
        assert_eq!(facts.sitemaps.len(), 2);
        assert_eq!(
            facts.sitemaps[1].as_str(),
            "https://example.test/other-sitemap.xml"
        );
    }

    #[test]
    fn hostile_input_is_bounded() {
        let base = Url::parse("https://example.test/robots.txt").unwrap();
        let mut text = String::new();
        for index in 0..10_000 {
            text.push_str(&format!("Disallow: /p{index}/\nSitemap: /s{index}.xml\n"));
        }
        text.push_str(&format!("Disallow: /{}\n", "a".repeat(10_000)));
        let facts = parse(&text, &base);
        assert_eq!(facts.paths.len(), MAX_PATHS);
        assert_eq!(facts.sitemaps.len(), MAX_SITEMAPS);
    }
}
