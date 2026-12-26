pub mod guard;
pub mod pass;
mod secrets;

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

use reqwest::header::{COOKIE, HeaderMap, HeaderName, HeaderValue};
use url::Url;

use crate::fsio;
use crate::messages;
use crate::net::Headers;
use crate::sanitize::strip_unsafe;
use crate::scope::{Scheme, Scope, Target};

use self::secrets::Secrets;

const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_HEADERS: usize = 20;
const MAX_COOKIES: usize = 100;
const MAX_VALUE_BYTES: usize = 16 * 1024;
const MAX_NAME_CHARS: usize = 64;
const WWW: &str = "www.";

const FIXED_HEADERS: &[&str] = &[
    "accept-encoding",
    "connection",
    "content-length",
    "content-type",
    "expect",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "range",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
];

type Field = &'static str;
type Rejected = (Field, String);

const HEADER_FIELD: Field = "--header";
const COOKIE_FIELD: Field = "--cookie";
const HOST_FIELD: Field = "--session-host";

#[derive(Clone)]
pub struct Credentials {
    headers: Vec<(HeaderName, HeaderValue)>,
    cookies: Vec<(String, String)>,
    hosts: Vec<Target>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("names", &self.names())
            .finish_non_exhaustive()
    }
}

fn from_file(field: Field, path: &str) -> Result<String, Rejected> {
    let bytes = fsio::read_bounded(Path::new(path), MAX_FILE_BYTES).map_err(|error| {
        (
            field,
            messages::session_file_failed(path, &error.to_string()),
        )
    })?;
    String::from_utf8(bytes).map_err(|_| {
        (
            field,
            messages::session_file_failed(path, messages::SESSION_FILE_NOT_TEXT),
        )
    })
}

fn lines(field: Field, input: &str) -> Result<Vec<String>, Rejected> {
    let text = match input.strip_prefix('@') {
        Some(path) => from_file(field, path)?,
        None => return Ok(vec![input.trim().to_owned()]),
    };
    Ok(text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

fn is_plain_value(value: &str) -> bool {
    value.len() <= MAX_VALUE_BYTES && value.bytes().all(|byte| matches!(byte, 0x20..=0x7e))
}

fn is_cookie_name(name: &str) -> bool {
    !name.is_empty() && HeaderName::from_bytes(name.as_bytes()).is_ok()
}

impl Credentials {
    pub fn parse(
        headers: &[String],
        cookies: &[String],
        hosts: &[String],
    ) -> Result<Option<Self>, Rejected> {
        if headers.is_empty() && cookies.is_empty() {
            return if hosts.is_empty() {
                Ok(None)
            } else {
                Err((HOST_FIELD, messages::SESSION_HOST_ALONE.to_owned()))
            };
        }
        let mut parsed = Self {
            headers: Vec::new(),
            cookies: Vec::new(),
            hosts: Vec::new(),
        };
        for input in headers {
            for line in lines(HEADER_FIELD, input)? {
                parsed.add_header(&line)?;
            }
        }
        for input in cookies {
            for line in lines(COOKIE_FIELD, input)? {
                parsed.add_cookies(COOKIE_FIELD, &line)?;
            }
        }
        for input in hosts {
            let target = Target::parse(input).map_err(|error| (HOST_FIELD, error.to_string()))?;
            parsed.hosts.push(target);
        }
        if parsed.headers.is_empty() && parsed.cookies.is_empty() {
            return Err((HEADER_FIELD, messages::SESSION_EMPTY.to_owned()));
        }
        Ok(Some(parsed))
    }

    fn add_header(&mut self, line: &str) -> Result<(), Rejected> {
        let malformed = || (HEADER_FIELD, messages::SESSION_HEADER_FORMAT.to_owned());
        let (name, value) = line.split_once(':').ok_or_else(malformed)?;
        let (name, value) = (name.trim(), value.trim());
        if value.is_empty() || !is_plain_value(value) {
            return Err(malformed());
        }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| malformed())?;
        if name == COOKIE {
            return self.add_cookies(HEADER_FIELD, value);
        }
        if FIXED_HEADERS.contains(&name.as_str()) {
            return Err((HEADER_FIELD, messages::session_header_fixed(name.as_str())));
        }
        let mut value = HeaderValue::from_str(value).map_err(|_| malformed())?;
        value.set_sensitive(true);
        self.headers.retain(|(known, _)| *known != name);
        if self.headers.len() >= MAX_HEADERS {
            return Err((HEADER_FIELD, messages::session_too_many(MAX_HEADERS)));
        }
        self.headers.push((name, value));
        Ok(())
    }

    fn add_cookies(&mut self, field: Field, line: &str) -> Result<(), Rejected> {
        let malformed = || (field, messages::SESSION_COOKIE_FORMAT.to_owned());
        let line = match line.split_once(':') {
            Some((name, rest)) if name.trim().eq_ignore_ascii_case("cookie") => rest,
            _ => line,
        };
        for part in line
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            let (name, value) = part.split_once('=').ok_or_else(malformed)?;
            let (name, value) = (name.trim(), value.trim());
            if !is_cookie_name(name) || !is_plain_value(value) {
                return Err(malformed());
            }
            self.cookies.retain(|(known, _)| known != name);
            if self.cookies.len() >= MAX_COOKIES {
                return Err((field, messages::session_too_many(MAX_COOKIES)));
            }
            self.cookies.push((name.to_owned(), value.to_owned()));
        }
        Ok(())
    }

    pub fn names(&self) -> Vec<String> {
        let shown = |name: &str| strip_unsafe(name, MAX_NAME_CHARS);
        let cookies = self
            .cookies
            .iter()
            .map(|(name, _)| messages::session_cookie_name(&shown(name)));
        let headers = self.headers.iter().map(|(name, _)| shown(name.as_str()));
        cookies.chain(headers).collect()
    }
}

struct Live {
    cookies: Vec<(String, String)>,
    secrets: Secrets,
}

pub struct LoginSession {
    origins: Vec<Url>,
    headers: Vec<(HeaderName, HeaderValue)>,
    names: Vec<String>,
    live: RwLock<Live>,
    used: AtomicBool,
    worked: AtomicBool,
}

impl fmt::Debug for LoginSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginSession")
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

fn origin_for(target: &Target, host: &str) -> Option<Url> {
    let scheme = target.scheme.unwrap_or(Scheme::Https);
    scheme.origin(host, target.port.unwrap_or_else(|| scheme.default_port()))
}

fn twin(host: &str) -> String {
    host.strip_prefix(WWW)
        .map_or_else(|| format!("{WWW}{host}"), str::to_owned)
}

impl LoginSession {
    pub fn new(credentials: &Credentials, target: &Target, scope: &Scope) -> Result<Self, String> {
        let host = target.scan_seed_host();
        let mut hosts = vec![(target, host.clone())];
        if target.domain().is_some() {
            hosts.push((target, twin(&host)));
        }
        for extra in &credentials.hosts {
            hosts.push((extra, extra.scan_seed_host()));
        }
        let mut origins: Vec<Url> = Vec::new();
        for (source, host) in hosts {
            if !scope.contains_host(&host) {
                if std::ptr::eq(source, target) {
                    continue;
                }
                return Err(messages::session_host_out_of_scope(&host));
            }
            if let Some(origin) = origin_for(source, &host)
                && !origins.contains(&origin)
            {
                origins.push(origin);
            }
        }
        let mut secrets = Secrets::default();
        for (_, value) in &credentials.cookies {
            secrets.keep(value);
        }
        for (_, value) in &credentials.headers {
            let text = value.to_str().unwrap_or_default();
            for part in text.split_ascii_whitespace() {
                secrets.keep(part);
            }
        }
        Ok(Self {
            origins,
            headers: credentials.headers.clone(),
            names: credentials.names(),
            live: RwLock::new(Live {
                cookies: credentials.cookies.clone(),
                secrets,
            }),
            used: AtomicBool::new(false),
            worked: AtomicBool::new(false),
        })
    }

    pub fn covers(&self, url: &Url) -> bool {
        self.origins
            .iter()
            .any(|origin| crate::discovery::urls::same_origin(origin, url))
    }

    pub fn describe(&self) -> String {
        let origins: Vec<&str> = self
            .origins
            .iter()
            .map(|origin| origin.as_str().trim_end_matches('/'))
            .collect();
        messages::session_described(&self.names.join(", "), &origins.join(", "))
    }

    pub fn request_headers(&self) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in &self.headers {
            map.insert(name.clone(), value.clone());
        }
        let live = self.live.read().unwrap_or_else(PoisonError::into_inner);
        let cookies: Vec<String> = live
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        if !cookies.is_empty()
            && let Ok(mut value) = HeaderValue::from_str(&cookies.join("; "))
        {
            value.set_sensitive(true);
            map.insert(COOKIE, value);
        }
        map
    }

    pub fn follow_renewals(&self, headers: &Headers) {
        let renewed: Vec<(String, String)> = headers
            .all("set-cookie")
            .filter_map(renewed_cookie)
            .collect();
        if renewed.is_empty() {
            return;
        }
        let mut live = self.live.write().unwrap_or_else(PoisonError::into_inner);
        for (name, value) in renewed {
            live.secrets.renew(&value);
            if let Some((_, current)) = live.cookies.iter_mut().find(|(known, _)| *known == name) {
                *current = value;
            }
        }
    }

    pub fn redact(&self, headers: &mut Headers, body: &mut Vec<u8>) {
        let live = self.live.read().unwrap_or_else(PoisonError::into_inner);
        headers.rewrite(|value| {
            live.secrets
                .hide(value.as_bytes())
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        });
        if let Some(hidden) = live.secrets.hide(body) {
            *body = hidden;
        }
    }

    pub fn mark_used(&self) {
        self.used.store(true, Ordering::Relaxed);
    }

    pub fn mark_working(&self) {
        self.worked.store(true, Ordering::Relaxed);
    }

    pub fn verdict(&self) -> Option<&'static str> {
        if !self.used.load(Ordering::Relaxed) {
            Some(messages::SESSION_NEVER_USED)
        } else if !self.worked.load(Ordering::Relaxed) {
            Some(messages::SESSION_NO_DIFFERENCE)
        } else {
            None
        }
    }
}

fn renewed_cookie(header: &str) -> Option<(String, String)> {
    let mut parts = header.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let (name, value) = (name.trim(), value.trim());
    let ended = parts.any(|attribute| {
        let (key, setting) = attribute.split_once('=').unwrap_or((attribute, ""));
        let (key, setting) = (key.trim(), setting.trim());
        (key.eq_ignore_ascii_case("max-age")
            && setting.parse::<i64>().is_ok_and(|seconds| seconds <= 0))
            || (key.eq_ignore_ascii_case("expires")
                && (setting.contains("1970") || setting.contains("-70 ")))
    });
    let emptied = value.trim_matches('"').is_empty() || value.eq_ignore_ascii_case("deleted");
    (!ended && !emptied && is_cookie_name(name) && is_plain_value(value))
        .then(|| (name.to_owned(), value.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn credentials(headers: &[&str], cookies: &[&str], hosts: &[&str]) -> Credentials {
        Credentials::parse(&owned(headers), &owned(cookies), &owned(hosts))
            .unwrap()
            .unwrap()
    }

    fn session(target: &str, hosts: &[&str]) -> Result<LoginSession, String> {
        let target = Target::parse(target).unwrap();
        let scope = Scope::for_target(&target);
        LoginSession::new(
            &credentials(&[], &["sid=0123456789"], hosts),
            &target,
            &scope,
        )
    }

    fn covers(session: &LoginSession, url: &str) -> bool {
        session.covers(&Url::parse(url).unwrap())
    }

    #[test]
    fn cookies_and_headers_are_read_in_the_usual_spellings() {
        let parsed = credentials(
            &[
                "Authorization: Bearer abc.def",
                "Cookie: a=1; b=x=y",
                "X-Key: 5",
            ],
            &["b=2;c=\"q\" ;", "Cookie: d=4"],
            &[],
        );
        assert_eq!(
            parsed.names(),
            [
                "cookie a",
                "cookie b",
                "cookie c",
                "cookie d",
                "authorization",
                "x-key"
            ]
        );
        assert_eq!(parsed.cookies[1], ("b".to_owned(), "2".to_owned()));
        assert!(Credentials::parse(&[], &[], &[]).unwrap().is_none());
    }

    #[test]
    fn unusable_input_is_refused_without_repeating_it() {
        let secret = "hunter2hunter2";
        for (headers, cookies, hosts) in [
            (vec![format!("no colon {secret}")], vec![], vec![]),
            (vec![format!("Bad Name: {secret}")], vec![], vec![]),
            (
                vec![format!("X-Key: {secret}\r\nHost: evil")],
                vec![],
                vec![],
            ),
            (vec![format!("X-Key: {secret}\u{e9}")], vec![], vec![]),
            (vec!["X-Key:".to_owned()], vec![], vec![]),
            (vec![format!("Host: {secret}")], vec![], vec![]),
            (vec![format!("Content-Length: {secret}")], vec![], vec![]),
            (vec![format!("Transfer-Encoding: {secret}")], vec![], vec![]),
            (vec![], vec![format!("just-a-value-{secret}")], vec![]),
            (vec![], vec![format!("a b={secret}")], vec![]),
            (vec![], vec![format!("a={secret}\nb=2")], vec![]),
            (vec![], vec![String::new()], vec![]),
            (vec![], vec![format!("@/does/not/exist/{}", 1)], vec![]),
            (vec![], vec![], vec!["app.example.com".to_owned()]),
        ] {
            let (_, detail) = Credentials::parse(&headers, &cookies, &hosts).unwrap_err();
            assert!(!detail.contains(secret), "{detail}");
        }
    }

    #[test]
    fn values_never_show_in_debug_output() {
        let secret = "0123456789abcdef";
        let parsed = credentials(
            &[&format!("X-Key: {secret}")],
            &[&format!("sid={secret}")],
            &[],
        );
        assert!(!format!("{parsed:?}").contains(secret));
        let target = Target::parse("example.com").unwrap();
        let session = LoginSession::new(&parsed, &target, &Scope::for_target(&target)).unwrap();
        assert!(!format!("{session:?}").contains(secret));
        assert!(!format!("{:?}", session.request_headers()).contains(secret));
        assert!(!session.describe().contains(secret));
    }

    #[test]
    fn a_session_goes_to_the_target_site_and_nowhere_else() {
        let plain = session("example.com", &[]).unwrap();
        for url in [
            "https://example.com/",
            "https://example.com:443/a?b",
            "https://www.example.com/",
        ] {
            assert!(covers(&plain, url), "{url}");
        }
        for url in [
            "http://example.com/",
            "https://example.com:8443/",
            "https://api.example.com/",
            "https://www.www.example.com/",
            "https://example.com.evil.test/",
            "https://evilexample.com/",
        ] {
            assert!(!covers(&plain, url), "{url}");
        }
        let explicit = session("http://www.example.com:8080/panel", &[]).unwrap();
        assert!(covers(&explicit, "http://www.example.com:8080/x"));
        assert!(!covers(&explicit, "http://example.com:8080/x"));
        assert!(!covers(&explicit, "https://www.example.com/"));
        let address = session("https://192.0.2.7", &[]).unwrap();
        assert!(covers(&address, "https://192.0.2.7/"));
        assert_eq!(address.origins.len(), 1);
    }

    #[test]
    fn further_hosts_have_to_belong_to_the_target() {
        let wider = session(
            "example.com",
            &["app.example.com", "http://dev.example.com:3000"],
        );
        let wider = wider.unwrap();
        assert!(covers(&wider, "https://app.example.com/"));
        assert!(covers(&wider, "http://dev.example.com:3000/"));
        assert!(!covers(&wider, "https://dev.example.com:3000/"));
        assert!(!covers(&wider, "https://www.app.example.com/"));
        for foreign in ["other.test", "example.com.evil.test", "192.0.2.1"] {
            assert!(session("example.com", &[foreign]).is_err(), "{foreign}");
        }
    }

    #[test]
    fn renewed_cookies_replace_the_given_ones_and_stay_hidden() {
        let login = session("example.com", &[]).unwrap();
        let sent = |login: &LoginSession| {
            login
                .request_headers()
                .get(COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        };
        let answer = |cookies: &[&str]| {
            let pairs: Vec<(&str, &str)> = cookies
                .iter()
                .map(|cookie| ("set-cookie", *cookie))
                .collect();
            Headers::from_pairs(&pairs)
        };
        login.follow_renewals(&answer(&["other=abcdefghij; Path=/"]));
        assert_eq!(sent(&login), "sid=0123456789");
        for ended in [
            "sid=; Path=/",
            "sid=deleted; Path=/",
            "sid=gone-gone-gone; Max-Age=0",
            "sid=gone-gone-gone; Max-Age=-1",
            "sid=gone-gone-gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        ] {
            login.follow_renewals(&answer(&[ended]));
            assert_eq!(sent(&login), "sid=0123456789", "{ended}");
        }
        login.follow_renewals(&answer(&["sid=9876543210; Path=/; Max-Age=600"]));
        assert_eq!(sent(&login), "sid=9876543210");

        let mut headers = answer(&["sid=9876543210; Path=/"]);
        let mut body = b"0123456789 9876543210 abcdefghij visible".to_vec();
        login.redact(&mut headers, &mut body);
        let hidden = messages::SESSION_HIDDEN;
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!("{hidden} {hidden} {hidden} visible")
        );
        assert_eq!(
            headers.get("set-cookie").unwrap(),
            format!("sid={hidden}; Path=/")
        );
    }

    #[test]
    fn the_verdict_follows_what_happened() {
        let login = session("example.com", &[]).unwrap();
        assert_eq!(login.verdict(), Some(messages::SESSION_NEVER_USED));
        login.mark_used();
        assert_eq!(login.verdict(), Some(messages::SESSION_NO_DIFFERENCE));
        login.mark_working();
        assert_eq!(login.verdict(), None);
    }
}
