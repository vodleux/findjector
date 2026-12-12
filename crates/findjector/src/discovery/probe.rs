use std::collections::BTreeSet;

use url::{Host, Url};

use crate::discovery::urls;
use crate::messages;
use crate::net::{HttpClient, HttpResponse, RedirectStop, RedirectTrail};
use crate::sanitize;
use crate::scope::Target;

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
