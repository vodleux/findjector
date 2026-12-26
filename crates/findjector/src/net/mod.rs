pub mod cert;
pub mod decode;
pub mod dns;
pub mod throttle;
pub mod tls;

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, HeaderMap};
use url::{Host, Url};

use crate::cancel::Cancel;
use crate::config::{NetLimits, ThrottleSettings};
use crate::messages;
use crate::sanitize;
use crate::scope::{AddressDenied, AddressPolicy, Scope};
use crate::session::LoginSession;
use crate::session::guard;

use self::decode::{decode_body, parse_content_coding};
use self::dns::{ConnectionCache, DnsError, DnsResolver};
use self::throttle::{Outcome, Throttle};

const ERROR_DETAIL_LIMIT: usize = 200;
const IDLE_POOL_TIMEOUT: Duration = Duration::from_secs(30);
const ADVERTISED_ENCODINGS: &str = "gzip, deflate";
const HOST_FAILURE_LIMIT: u32 = 15;
const HOST_OVERLOAD_LIMIT: u32 = 60;
const MAX_WRAPPED_ERRORS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    OutOfScope(String),
    PlainHttpRefused,
    ActionRefused,
    AddressDenied(AddressDenied),
    Dns(String),
    Connect(String),
    Tls(String),
    Certificate(String),
    Timeout,
    HeadersTooLarge,
    Protocol(String),
    Setup(String),
    Cancelled,
}

impl fmt::Display for NetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::OutOfScope(url) => messages::net_out_of_scope(url),
            Self::PlainHttpRefused => messages::NET_PLAIN_HTTP_REFUSED.to_owned(),
            Self::ActionRefused => messages::NET_ACTION_REFUSED.to_owned(),
            Self::AddressDenied(denied) => denied.to_string(),
            Self::Dns(detail) => messages::net_dns_failed(detail),
            Self::Connect(detail) => messages::net_connect_failed(detail),
            Self::Tls(detail) | Self::Certificate(detail) => messages::net_tls_failed(detail),
            Self::Timeout => messages::NET_TIMEOUT.to_owned(),
            Self::HeadersTooLarge => messages::NET_HEADERS_TOO_LARGE.to_owned(),
            Self::Protocol(detail) => messages::net_protocol_failed(detail),
            Self::Setup(detail) => messages::net_setup_failed(detail),
            Self::Cancelled => messages::NET_CANCELLED.to_owned(),
        };
        formatter.write_str(&text)
    }
}

impl Error for NetError {}

impl NetError {
    fn is_retryable(&self) -> bool {
        matches!(self, Self::Timeout | Self::Connect(_))
    }

    fn counts_against_host(&self) -> bool {
        matches!(
            self,
            Self::Timeout
                | Self::Connect(_)
                | Self::Protocol(_)
                | Self::HeadersTooLarge
                | Self::Tls(_)
                | Self::Certificate(_)
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct Headers {
    entries: Vec<(String, String)>,
}

impl Headers {
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        Self {
            entries: pairs
                .iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_owned()))
                .collect(),
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(entry_name, _)| entry_name.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.entries
            .iter()
            .filter(move |(entry_name, _)| entry_name.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn rewrite(&mut self, change: impl Fn(&str) -> Option<String>) {
        for (_, value) in &mut self.entries {
            if let Some(changed) = change(value) {
                *value = changed;
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub url: Url,
    pub status: u16,
    pub headers: Headers,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub undecoded: bool,
    pub remote_address: Option<IpAddr>,
    pub certificate: Option<Arc<Vec<u8>>>,
    pub elapsed: Duration,
}

impl HttpResponse {
    pub fn content_type(&self) -> String {
        self.headers
            .get("content-type")
            .and_then(|value| value.split(';').next())
            .map(|essence| essence.trim().to_ascii_lowercase())
            .unwrap_or_default()
    }

    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
    }

    pub fn location(&self) -> Option<Url> {
        if !self.is_redirect() {
            return None;
        }
        let raw = self.headers.get("location")?;
        self.url.join(raw.trim()).ok()
    }

    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    pub fn looks_like_html(&self) -> bool {
        if self.undecoded {
            return false;
        }
        let content_type = self.content_type();
        if content_type.contains("html") {
            return true;
        }
        if !content_type.is_empty() && content_type != "text/plain" {
            return false;
        }
        let head = self
            .body
            .get(..self.body.len().min(256))
            .unwrap_or_default();
        let lowered = String::from_utf8_lossy(head).to_ascii_lowercase();
        lowered.contains("<!doctype html") || lowered.contains("<html")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectStop {
    OutOfScope(String),
    Loop,
    TooMany,
    Refused(String),
}

#[derive(Debug, Clone)]
pub struct RedirectTrail {
    pub response: HttpResponse,
    pub hops: Vec<Url>,
    pub passed: Vec<(Url, Headers)>,
    pub stopped: Option<RedirectStop>,
}

pub struct ClientProfile {
    pub scope: Scope,
    pub policy: AddressPolicy,
    pub limits: NetLimits,
    pub throttle: ThrottleSettings,
    pub user_agent: String,
    pub insecure_tls: bool,
    pub require_https: bool,
    pub allow_post: bool,
}

struct GuardedResolver {
    resolver: Arc<DnsResolver>,
    policy: Arc<AddressPolicy>,
    cache: Arc<ConnectionCache>,
}

type BoxedError = Box<dyn Error + Send + Sync>;

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = Arc::clone(&self.resolver);
        let policy = Arc::clone(&self.policy);
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            let host = name.as_str();
            let addresses = match cache.get(host, Instant::now()) {
                Some(addresses) => addresses,
                None => {
                    let resolution = resolver
                        .resolve(host)
                        .await
                        .map_err(|error| Box::new(error) as BoxedError)?;
                    cache.store(host, &resolution.addresses, Instant::now());
                    resolution.addresses
                }
            };
            let mut allowed: Vec<SocketAddr> = Vec::new();
            let mut last_denied: Option<AddressDenied> = None;
            for address in addresses {
                match policy.check(address) {
                    Ok(()) => allowed.push(SocketAddr::new(address, 0)),
                    Err(denied) => last_denied = Some(denied),
                }
            }
            if allowed.is_empty() {
                return Err(match last_denied {
                    Some(denied) => Box::new(denied) as BoxedError,
                    None => Box::new(DnsError::NotFound) as BoxedError,
                });
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

#[derive(Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    scope: Scope,
    policy: Arc<AddressPolicy>,
    limits: NetLimits,
    throttle: Arc<Throttle>,
    require_https: bool,
    allow_post: bool,
    cancel: Cancel,
    sent: Arc<AtomicU64>,
    session: Option<Arc<LoginSession>>,
}

impl HttpClient {
    pub fn new(profile: ClientProfile, resolver: Arc<DnsResolver>) -> Result<Self, NetError> {
        let policy = Arc::new(profile.policy);
        let guarded = GuardedResolver {
            resolver,
            policy: Arc::clone(&policy),
            cache: Arc::new(ConnectionCache::default()),
        };
        let inner = reqwest::Client::builder()
            .user_agent(profile.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .referer(false)
            .tls_info(true)
            .http1_only()
            .http1_max_headers(profile.limits.max_header_count)
            .connect_timeout(profile.limits.connect_timeout)
            .read_timeout(profile.limits.read_timeout)
            .timeout(profile.limits.total_timeout)
            .pool_max_idle_per_host(profile.throttle.max_concurrency)
            .pool_idle_timeout(IDLE_POOL_TIMEOUT)
            .https_only(profile.require_https)
            .tls_danger_accept_invalid_certs(profile.insecure_tls)
            .dns_resolver(Arc::new(guarded))
            .build()
            .map_err(|error| NetError::Setup(describe(&error)))?;
        Ok(Self {
            inner,
            scope: profile.scope,
            policy,
            limits: profile.limits,
            throttle: Arc::new(Throttle::new(&profile.throttle)),
            require_https: profile.require_https,
            allow_post: profile.allow_post,
            cancel: Cancel::new(),
            sent: Arc::new(AtomicU64::new(0)),
            session: None,
        })
    }

    pub fn request_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.sent)
    }

    #[must_use]
    pub fn with_cancel(mut self, cancel: Cancel) -> Self {
        self.cancel = cancel;
        self
    }

    #[must_use]
    pub fn admitting(&self, endpoints: impl IntoIterator<Item = (String, u16)>) -> Self {
        Self {
            scope: self.scope.admitting(endpoints),
            ..self.clone()
        }
    }

    #[must_use]
    pub fn hurried(&self, total: Duration) -> Self {
        let mut client = self.clone();
        client.limits.total_timeout = total;
        client.limits.max_attempts = 1;
        client
    }

    #[must_use]
    pub fn signed_in(&self, session: Arc<LoginSession>) -> Self {
        Self {
            session: Some(session),
            ..self.clone()
        }
    }

    fn session_for(&self, url: &Url) -> Option<&LoginSession> {
        self.session
            .as_deref()
            .filter(|session| session.covers(url))
    }

    pub fn is_signed_in(&self) -> bool {
        self.session.is_some()
    }

    pub fn would_act(&self, url: &Url) -> bool {
        self.session_for(url).is_some() && guard::may_change_something(url)
    }

    pub async fn pause(&self, duration: Duration) -> Result<(), NetError> {
        if self.cancel.sleep(duration).await {
            Ok(())
        } else {
            Err(NetError::Cancelled)
        }
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn limits(&self) -> &NetLimits {
        &self.limits
    }

    pub fn failure_streak(&self, url: &Url) -> u32 {
        self.throttle.failure_streak(&throttle_key(url))
    }

    pub fn overload_streak(&self, url: &Url) -> u32 {
        self.throttle.overload_streak(&throttle_key(url))
    }

    pub fn is_unhealthy(&self, url: &Url) -> bool {
        self.failure_streak(url) >= HOST_FAILURE_LIMIT
            || self.overload_streak(url) >= HOST_OVERLOAD_LIMIT
    }

    fn authorize(&self, url: &Url) -> Result<(), NetError> {
        if !self.scope.contains_url(url) {
            return Err(NetError::OutOfScope(sanitize::redact_url(url)));
        }
        if self.require_https && url.scheme() != "https" {
            return Err(NetError::PlainHttpRefused);
        }
        if self.would_act(url) {
            return Err(NetError::ActionRefused);
        }
        let literal = match url.host() {
            Some(Host::Ipv4(address)) => Some(IpAddr::V4(address)),
            Some(Host::Ipv6(address)) => Some(IpAddr::V6(address)),
            Some(Host::Domain(_)) | None => None,
        };
        if let Some(address) = literal {
            self.policy
                .check(address)
                .map_err(NetError::AddressDenied)?;
        }
        Ok(())
    }

    pub async fn get(&self, url: &Url) -> Result<HttpResponse, NetError> {
        self.get_with_headers(url, &[]).await
    }

    pub async fn get_with_headers(
        &self,
        url: &Url,
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpResponse, NetError> {
        self.send(url, extra_headers, None).await
    }

    pub async fn post_json(&self, url: &Url, body: Vec<u8>) -> Result<HttpResponse, NetError> {
        if !self.allow_post {
            return Err(NetError::Setup(messages::NET_POST_REFUSED.to_owned()));
        }
        self.send(url, &[], Some(body)).await
    }

    async fn send(
        &self,
        url: &Url,
        extra_headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<HttpResponse, NetError> {
        self.authorize(url)?;
        let key = throttle_key(url);
        let attempts = self.limits.max_attempts.max(1);
        let mut attempt: usize = 0;
        loop {
            attempt = attempt.saturating_add(1);
            if self.cancel.is_cancelled() {
                return Err(NetError::Cancelled);
            }
            let request = async {
                let permit = self.throttle.acquire(&key).await;
                self.sent.fetch_add(1, Ordering::Relaxed);
                let result = tokio::time::timeout(
                    self.limits.total_timeout,
                    self.exchange(url, extra_headers, body.clone()),
                )
                .await
                .unwrap_or(Err(NetError::Timeout));
                drop(permit);
                result
            };
            let result = tokio::select! {
                result = request => result,
                () = self.cancel.cancelled() => return Err(NetError::Cancelled),
            };

            let (outcome, retryable) = match &result {
                Ok(response) => match overload_signal(response) {
                    Some(retry_after) => (Some(Outcome::Overloaded { retry_after }), true),
                    None => (Some(Outcome::Success), false),
                },
                Err(error) if error.counts_against_host() => {
                    (Some(Outcome::TransportFailure), error.is_retryable())
                }
                Err(_) => (None, false),
            };
            if let Some(outcome) = outcome {
                self.throttle.record(&key, outcome);
            }
            if !retryable || attempt >= attempts {
                return result;
            }
        }
    }

    pub async fn get_following(&self, start: &Url) -> Result<RedirectTrail, NetError> {
        let mut hops: Vec<Url> = vec![start.clone()];
        let mut passed: Vec<(Url, Headers)> = Vec::new();
        let mut current = start.clone();
        loop {
            let response = self.get(&current).await?;
            let Some(next) = response.location() else {
                return Ok(RedirectTrail {
                    response,
                    hops,
                    passed,
                    stopped: None,
                });
            };
            let stop = if !self.scope.contains_url(&next) {
                Some(RedirectStop::OutOfScope(sanitize::redact_url(&next)))
            } else if let Err(error) = self.authorize(&next) {
                Some(RedirectStop::Refused(error.to_string()))
            } else if hops.contains(&next) {
                Some(RedirectStop::Loop)
            } else if hops.len() > self.limits.max_redirects {
                Some(RedirectStop::TooMany)
            } else {
                None
            };
            if stop.is_some() {
                return Ok(RedirectTrail {
                    response,
                    hops,
                    passed,
                    stopped: stop,
                });
            }
            hops.push(next.clone());
            passed.push((current, response.headers));
            current = next;
        }
    }

    async fn exchange(
        &self,
        url: &Url,
        extra_headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<HttpResponse, NetError> {
        let started = Instant::now();
        let builder = match body {
            Some(payload) => self
                .inner
                .post(url.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(payload),
            None => self.inner.get(url.clone()),
        };
        let mut request = builder
            .header(ACCEPT, "*/*")
            .header(ACCEPT_ENCODING, ADVERTISED_ENCODINGS);
        for (name, value) in extra_headers {
            request = request.header(*name, *value);
        }
        let session = self.session_for(url);
        if let Some(session) = session {
            request = request.headers(session.request_headers());
        }
        let mut response = request.send().await.map_err(|error| classify(&error))?;
        let status = response.status().as_u16();
        let remote_address = response.remote_addr().map(|address| address.ip());
        let certificate = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .map(|der| Arc::new(der.to_vec()));
        let mut headers = collect_headers(response.headers(), &self.limits)?;

        let mut raw: Vec<u8> = Vec::new();
        let mut truncated = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let room = self.limits.max_body_bytes.saturating_sub(raw.len());
                    if chunk.len() > room {
                        raw.extend_from_slice(chunk.get(..room).unwrap_or_default());
                        truncated = true;
                        break;
                    }
                    raw.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) if error.is_timeout() => return Err(NetError::Timeout),
                Err(_) => {
                    truncated = true;
                    break;
                }
            }
        }
        drop(response);

        let coding = parse_content_coding(headers.get("content-encoding"));
        let mut decoded = decode_body(&raw, coding, self.limits.max_decoded_bytes);
        let undecoded = decoded.is_unreadable(coding, truncated || status == 206);
        if let Some(session) = session {
            session.follow_renewals(&headers);
            session.redact(&mut headers, &mut decoded.body);
        }
        Ok(HttpResponse {
            url: url.clone(),
            status,
            headers,
            body: decoded.body,
            truncated: truncated || decoded.truncated || decoded.corrupt,
            undecoded,
            remote_address,
            certificate,
            elapsed: started.elapsed(),
        })
    }
}

fn throttle_key(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(0);
    format!("{host}:{port}")
}

fn overload_signal(response: &HttpResponse) -> Option<Option<Duration>> {
    match response.status {
        429 | 503 => {
            let retry_after = response
                .headers
                .get("retry-after")
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            Some(retry_after)
        }
        502 | 504 => Some(None),
        _ => None,
    }
}

fn collect_headers(map: &HeaderMap, limits: &NetLimits) -> Result<Headers, NetError> {
    let mut entries = Vec::new();
    let mut total_bytes: usize = 0;
    for (name, value) in map {
        total_bytes = total_bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len());
        if total_bytes > limits.max_header_bytes || entries.len() >= limits.max_header_count {
            return Err(NetError::HeadersTooLarge);
        }
        entries.push((
            name.as_str().to_ascii_lowercase(),
            String::from_utf8_lossy(value.as_bytes()).into_owned(),
        ));
    }
    Ok(Headers { entries })
}

fn describe(error: &(dyn Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(layer) = current {
        let text = layer.to_string();
        if !parts.iter().any(|existing| existing.contains(&text)) {
            parts.push(text);
        }
        current = layer.source();
    }
    sanitize::strip_unsafe(&parts.join(": "), ERROR_DETAIL_LIMIT)
}

fn tls_error<'a>(layer: &'a (dyn Error + 'static)) -> Option<&'a rustls::Error> {
    let mut current = layer;
    for _ in 0..MAX_WRAPPED_ERRORS {
        if let Some(found) = current.downcast_ref::<rustls::Error>() {
            return Some(found);
        }
        current = current.downcast_ref::<std::io::Error>()?.get_ref()?;
    }
    None
}

fn classify(error: &reqwest::Error) -> NetError {
    let mut current: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(layer) = current {
        if let Some(denied) = layer.downcast_ref::<AddressDenied>() {
            return NetError::AddressDenied(denied.clone());
        }
        if let Some(dns) = layer.downcast_ref::<DnsError>() {
            return NetError::Dns(dns.to_string());
        }
        if let Some(tls) = tls_error(layer) {
            let detail = sanitize::strip_unsafe(&tls.to_string(), ERROR_DETAIL_LIMIT);
            return match tls {
                rustls::Error::InvalidCertificate(_) => NetError::Certificate(detail),
                _ => NetError::Tls(detail),
            };
        }
        current = layer.source();
    }
    if error.is_timeout() {
        NetError::Timeout
    } else if error.is_connect() {
        NetError::Connect(describe(error))
    } else if is_oversized_head(error) {
        NetError::HeadersTooLarge
    } else {
        NetError::Protocol(describe(error))
    }
}

fn is_oversized_head(error: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(layer) = current {
        let text = layer.to_string();
        if text.contains("message head is too large") || text.contains("too many headers") {
            return true;
        }
        current = layer.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
        HttpResponse {
            url: Url::parse("http://example.test/a/b").unwrap(),
            status,
            headers: Headers::from_pairs(headers),
            body: body.to_vec(),
            truncated: false,
            undecoded: false,
            remote_address: None,
            certificate: None,
            elapsed: Duration::ZERO,
        }
    }

    #[test]
    fn tls_errors_are_found_inside_io_errors() {
        let expired = || rustls::Error::InvalidCertificate(rustls::CertificateError::Expired);
        let wrapped = std::io::Error::other(expired());
        assert!(tls_error(&wrapped).is_some_and(|found| *found == expired()));
        let twice = std::io::Error::other(std::io::Error::other(expired()));
        assert!(tls_error(&twice).is_some());
        assert!(tls_error(&expired()).is_some());
        assert!(tls_error(&std::io::Error::other("plain")).is_none());
        assert!(tls_error(&std::io::Error::from_raw_os_error(111)).is_none());
    }

    #[test]
    fn header_lookup_is_case_insensitive_and_keeps_duplicates() {
        let headers = Headers::from_pairs(&[("Set-Cookie", "a=1"), ("set-cookie", "b=2")]);
        assert_eq!(headers.get("SET-COOKIE"), Some("a=1"));
        assert_eq!(headers.all("set-cookie").count(), 2);
    }

    #[test]
    fn location_is_resolved_against_request_url() {
        let redirect = response(302, &[("Location", "../c?x=1")], b"");
        assert_eq!(
            redirect.location().unwrap().as_str(),
            "http://example.test/c?x=1"
        );
        let not_redirect = response(200, &[("Location", "/c")], b"");
        assert!(not_redirect.location().is_none());
    }

    #[test]
    fn content_type_is_normalised() {
        let page = response(200, &[("Content-Type", "Text/HTML; charset=UTF-8")], b"");
        assert_eq!(page.content_type(), "text/html");
        assert!(page.looks_like_html());
    }

    #[test]
    fn html_is_sniffed_only_without_a_specific_content_type() {
        assert!(response(200, &[], b"<!DOCTYPE html><html>").looks_like_html());
        assert!(
            !response(200, &[("Content-Type", "application/json")], b"<html>").looks_like_html()
        );
    }

    #[test]
    fn overload_statuses_are_detected_with_retry_after() {
        let throttled = response(429, &[("Retry-After", "7")], b"");
        assert_eq!(
            overload_signal(&throttled),
            Some(Some(Duration::from_secs(7)))
        );
        assert_eq!(overload_signal(&response(503, &[], b"")), Some(None));
        assert_eq!(overload_signal(&response(500, &[], b"")), None);
        assert_eq!(overload_signal(&response(200, &[], b"")), None);
    }
}
