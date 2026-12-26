use std::collections::BTreeSet;

use url::{Host, Url};

use crate::discovery::urls;
use crate::messages;
use crate::net::{Headers, HttpClient, HttpResponse, NetError, RedirectStop, RedirectTrail};
use crate::sanitize;
use crate::scope::{Scheme, Target};

const WRONG_SCHEME_STATUSES: [u16; 3] = [400, 497, 426];
const WRONG_SCHEME_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub struct LiveOrigin {
    pub origin: Url,
    pub host: String,
    pub landing: HttpResponse,
    pub redirect_note: Option<String>,
}

#[derive(Debug, Default)]
pub struct ProbeOutcome {
    pub live: Vec<LiveOrigin>,
    pub errors: Vec<String>,
    pub referenced: BTreeSet<String>,
    pub answered: Vec<(String, Headers)>,
}

#[derive(Debug, Clone)]
pub enum PortAnswer {
    Site(Box<LiveOrigin>),
    Untrusted,
    TlsOnly,
    Nothing,
}

fn origin_of(url: &Url) -> Option<Url> {
    let mut origin = url.clone();
    origin.set_path("/");
    origin.set_query(None);
    origin.set_fragment(None);
    origin.host_str().is_some().then_some(origin)
}

fn describe_stop(stop: &RedirectStop) -> String {
    match stop {
        RedirectStop::OutOfScope(url) => messages::redirect_out_of_scope(url),
        RedirectStop::Loop => messages::REDIRECT_LOOP.to_owned(),
        RedirectStop::TooMany => messages::REDIRECT_TOO_MANY.to_owned(),
        RedirectStop::Refused(detail) => messages::redirect_refused(detail),
    }
}

fn redirect_note(trail: &RedirectTrail) -> Option<String> {
    if let Some(stop) = &trail.stopped {
        return Some(describe_stop(stop));
    }
    (trail.hops.len() > 1).then(|| {
        messages::redirect_followed(
            trail.hops.len().saturating_sub(1),
            &sanitize::redact_url(&trail.response.url),
        )
    })
}

pub async fn probe_host(client: &HttpClient, target: &Target, host: &str) -> ProbeOutcome {
    let mut outcome = ProbeOutcome::default();
    for origin in target.candidate_origins(host) {
        if !client.scope().contains_url(&origin) {
            continue;
        }
        let trail = match client.get_following(&origin).await {
            Ok(trail) => trail,
            Err(error) => {
                outcome.errors.push(messages::probe_failed(
                    &sanitize::redact_url(&origin),
                    &error.to_string(),
                ));
                continue;
            }
        };
        outcome.answered.extend(
            trail
                .passed
                .iter()
                .map(|(url, headers)| (url, headers))
                .chain([(&trail.response.url, &trail.response.headers)])
                .filter_map(|(url, headers)| {
                    url.host_str()
                        .map(|name| (name.to_ascii_lowercase(), headers.clone()))
                }),
        );
        for hop in &trail.hops {
            if let Some(Host::Domain(name)) = hop.host() {
                let lowered = name.to_ascii_lowercase();
                if lowered != host {
                    outcome.referenced.insert(lowered);
                }
            }
        }
        let landing_origin = origin_of(&trail.response.url);
        let lands_on_known_origin = landing_origin.as_ref().is_some_and(|landing| {
            !urls::same_origin(landing, &origin)
                && outcome
                    .live
                    .iter()
                    .any(|known| urls::same_origin(&known.origin, landing))
        });
        if lands_on_known_origin {
            continue;
        }
        outcome.live.push(LiveOrigin {
            origin,
            host: host.to_owned(),
            redirect_note: redirect_note(&trail),
            landing: trail.response,
        });
    }
    outcome
}

fn wants_tls(response: &HttpResponse) -> bool {
    if !WRONG_SCHEME_STATUSES.contains(&response.status) {
        return false;
    }
    let end = response.body.len().min(WRONG_SCHEME_BYTES);
    let text = String::from_utf8_lossy(response.body.get(..end).unwrap_or_default());
    let text = text.to_ascii_lowercase();
    text.contains("https") || text.contains("ssl-enabled") || text.contains("tls")
}

pub async fn probe_port(client: &HttpClient, host: &str, port: u16, tls_first: bool) -> PortAnswer {
    let order = if tls_first {
        [Scheme::Https, Scheme::Http]
    } else {
        [Scheme::Http, Scheme::Https]
    };
    let mut fallback = None;
    let mut needs_tls = false;
    for scheme in order {
        let Some(origin) = scheme.origin(host, port) else {
            continue;
        };
        let trail = match client.get_following(&origin).await {
            Ok(trail) => trail,
            Err(NetError::Certificate(_)) => return PortAnswer::Untrusted,
            Err(NetError::Cancelled | NetError::Timeout) => break,
            Err(_) => continue,
        };
        let refused =
            scheme == Scheme::Http && trail.passed.is_empty() && wants_tls(&trail.response);
        let same_endpoint = |url: &Url| {
            url.host_str() == origin.host_str() && url.port_or_known_default() == Some(port)
        };
        let landing_origin = origin_of(&trail.response.url).filter(same_endpoint);
        let site = PortAnswer::Site(Box::new(LiveOrigin {
            origin: landing_origin.unwrap_or(origin),
            host: host.to_owned(),
            redirect_note: redirect_note(&trail),
            landing: trail.response,
        }));
        if !refused {
            return site;
        }
        needs_tls = tls_first;
        fallback = Some(site);
    }
    match fallback {
        Some(_) if needs_tls => PortAnswer::TlsOnly,
        Some(site) => site,
        None => PortAnswer::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_is_reduced_to_scheme_host_and_port() {
        let url = Url::parse("https://a.target.test:8443/x/y?z=1#f").unwrap();
        assert_eq!(
            origin_of(&url).unwrap().as_str(),
            "https://a.target.test:8443/"
        );
    }

    #[test]
    fn stop_reasons_have_distinct_descriptions() {
        let texts = [
            describe_stop(&RedirectStop::OutOfScope("http://x.example/".to_owned())),
            describe_stop(&RedirectStop::Loop),
            describe_stop(&RedirectStop::TooMany),
            describe_stop(&RedirectStop::Refused("x".to_owned())),
        ];
        let unique: std::collections::BTreeSet<&String> = texts.iter().collect();
        assert_eq!(unique.len(), texts.len());
    }
}
