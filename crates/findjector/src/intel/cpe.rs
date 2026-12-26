const MAX_CPE_BYTES: usize = 512;
const PREFIX: &str = "cpe:2.3:";
const MIN_FIELDS: usize = 4;
const MAX_FIELDS: usize = 11;
const EDITION_FIELD: usize = 5;
const LANGUAGE_FIELD: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    Any,
    NotApplicable,
    Value(String),
}

impl Field {
    fn from_raw(raw: &str) -> Self {
        match raw {
            "*" | "" => Self::Any,
            "-" => Self::NotApplicable,
            other => Self::Value(unescape(other)),
        }
    }

    pub fn value(&self) -> Option<&str> {
        match self {
            Self::Value(text) => Some(text),
            Self::Any | Self::NotApplicable => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpe {
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub version: Field,
    pub update: Field,
    pub build: Option<String>,
}

fn build_of(fields: &[String]) -> Option<String> {
    let parts: Vec<String> = fields
        .iter()
        .enumerate()
        .skip(EDITION_FIELD)
        .filter(|(index, _)| *index != LANGUAGE_FIELD)
        .filter_map(|(_, raw)| Field::from_raw(raw).value().map(str::to_owned))
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn split_fields(body: &str) -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in body.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

fn unescape(raw: &str) -> String {
    let mut output = String::with_capacity(raw.len());
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            output.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            output.push(ch);
        }
    }
    output.to_ascii_lowercase()
}

pub fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for ch in value.chars() {
        let plain = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.');
        if !plain {
            output.push('\\');
        }
        output.push(ch);
    }
    output
}

pub fn parse(text: &str) -> Option<Cpe> {
    if text.len() > MAX_CPE_BYTES || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let body = text.strip_prefix(PREFIX)?;
    let fields = split_fields(body);
    if fields.len() < MIN_FIELDS || fields.len() > MAX_FIELDS {
        return None;
    }
    let mut iterator = fields.iter();
    let part = iterator.next()?.to_ascii_lowercase();
    let vendor = unescape(iterator.next()?);
    let product = unescape(iterator.next()?);
    let version = Field::from_raw(iterator.next()?);
    let update = iterator
        .next()
        .map_or(Field::Any, |raw| Field::from_raw(raw));
    if part.len() != 1 || vendor.is_empty() || product.is_empty() {
        return None;
    }
    Some(Cpe {
        part,
        vendor,
        product,
        version,
        update,
        build: build_of(&fields),
    })
}

pub fn product_match_string(vendor: &str, product: &str) -> String {
    format!("{PREFIX}a:{}:{}", escape(vendor), escape(product))
}

pub fn format_name(vendor: &str, product: &str, version: Option<&str>) -> String {
    let version_field = version.map_or_else(|| "*".to_owned(), escape);
    format!(
        "{PREFIX}a:{}:{}:{version_field}:*:*:*:*:*:*:*",
        escape(vendor),
        escape(product)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_are_read_from_edition_and_target_fields() {
        let build = |text: &str| parse(text).unwrap().build;
        assert_eq!(build("cpe:2.3:a:php:php:8.1.0:rc1:*:*:*:*:*:*"), None);
        assert_eq!(build("cpe:2.3:a:php:php:8.1.0:-:-:-:-:-:-:-"), None);
        assert_eq!(build("cpe:2.3:a:php:php:8.1.0:*:*:de:*:*:*:*"), None);
        assert_eq!(build("cpe:2.3:a:php:php:8.1.0"), None);
        assert_eq!(
            build("cpe:2.3:a:apache:http_server:2.0.58:*:win32:*:*:*:*:*").as_deref(),
            Some("win32")
        );
        assert_eq!(
            build("cpe:2.3:a:jenkins:jenkins:*:*:*:*:LTS:node\\.js:x64:*").as_deref(),
            Some("lts node.js x64")
        );
    }

    #[test]
    fn full_name_is_split_into_fields() {
        let cpe = parse("cpe:2.3:a:php:php:8.1.0:rc1:*:*:*:*:*:*").unwrap();
        assert_eq!(cpe.part, "a");
        assert_eq!(cpe.vendor, "php");
        assert_eq!(cpe.product, "php");
        assert_eq!(cpe.version, Field::Value("8.1.0".to_owned()));
        assert_eq!(cpe.update, Field::Value("rc1".to_owned()));
    }

    #[test]
    fn wildcard_and_not_applicable_are_distinguished() {
        let any = parse("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*").unwrap();
        assert_eq!(any.version, Field::Any);
        assert_eq!(any.update, Field::Any);
        let unspecified = parse("cpe:2.3:a:jquery:jquery:-:*:*:*:*:*:*:*").unwrap();
        assert_eq!(unspecified.version, Field::NotApplicable);
        assert!(unspecified.version.value().is_none());
    }

    #[test]
    fn escaped_characters_do_not_split_fields() {
        let cpe = parse("cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*").unwrap();
        assert_eq!(cpe.product, "joomla!");
        let colon = parse("cpe:2.3:a:vendor:pro\\:duct:1.0:*:*:*:*:*:*:*").unwrap();
        assert_eq!(colon.product, "pro:duct");
        assert_eq!(colon.version, Field::Value("1.0".to_owned()));
    }

    #[test]
    fn names_are_case_insensitive() {
        let cpe = parse("cpe:2.3:A:Apache:HTTP_Server:2.4.58:*:*:*:*:*:*:*").unwrap();
        assert_eq!(cpe.part, "a");
        assert_eq!(cpe.vendor, "apache");
        assert_eq!(cpe.product, "http_server");
    }

    #[test]
    fn malformed_names_are_rejected() {
        let rejected = [
            "",
            "cpe:2.3:",
            "cpe:2.3:a:php",
            "cpe:2.3:a::php:1.0",
            "cpe:2.3:app:php:php:1.0",
            "cpe:/a:php:php:8.1.0",
            "php:php:8.1.0",
            "cpe:2.3:a:b:c:d:e:f:g:h:i:j:k:l:m",
        ];
        for text in rejected {
            assert!(parse(text).is_none(), "{text:?}");
        }
        assert!(parse("cpe:2.3:a:php:p\u{0}hp:1.0").is_none());
        assert!(parse("cpe:2.3:a:php:p hp:1.0").is_none());
        let oversized = format!("cpe:2.3:a:php:{}:1.0", "p".repeat(600));
        assert!(parse(&oversized).is_none());
    }

    #[test]
    fn special_characters_are_escaped_when_formatting() {
        assert_eq!(
            product_match_string("joomla", "joomla!"),
            "cpe:2.3:a:joomla:joomla\\!"
        );
        assert_eq!(
            product_match_string("microsoft", "asp.net"),
            "cpe:2.3:a:microsoft:asp.net"
        );
        assert_eq!(
            format_name("apache", "http_server", Some("2.4.58")),
            "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
        );
        assert_eq!(
            format_name("f5", "nginx", None),
            "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
        );
    }

    #[test]
    fn formatted_names_parse_back_to_the_same_product() {
        let text = format_name("joomla", "joomla!", Some("3.9.0"));
        let cpe = parse(&text).unwrap();
        assert_eq!(cpe.vendor, "joomla");
        assert_eq!(cpe.product, "joomla!");
        assert_eq!(cpe.version, Field::Value("3.9.0".to_owned()));
    }
}
