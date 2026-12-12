use std::collections::BTreeMap;

use crate::messages;
use crate::net::dns::DnsResolver;
use crate::report::model::{SubdomainRecord, TakeoverFinding, TakeoverStatus};
use crate::sanitize::SafeText;
use crate::scope;

const MAX_LOOKUPS: usize = 500;
const MAX_CHAIN: usize = 8;

struct Service {
    name: &'static str,
    suffixes: &'static [&'static str],
    fingerprints: &'static [&'static str],
    dangling_is_claimable: bool,
}

const SERVICES: &[Service] = &[
    Service {
        name: "GitHub Pages",
        suffixes: &["github.io"],
        fingerprints: &["There isn't a GitHub Pages site here."],
        dangling_is_claimable: false,
    },
    Service {
        name: "Heroku",
        suffixes: &["herokuapp.com", "herokudns.com", "herokussl.com"],
        fingerprints: &[
            "<title>No such app</title>",
            "herokucdn.com/error-pages/no-such-app.html",
        ],
        dangling_is_claimable: false,
    },
    Service {
        name: "Amazon S3",
        suffixes: &["amazonaws.com"],
        fingerprints: &[
            "<Code>NoSuchBucket</Code>",
            "The specified bucket does not exist",
        ],
        dangling_is_claimable: false,
    },
    Service {
        name: "Microsoft Azure",
        suffixes: &[
            "azurewebsites.net",
            "cloudapp.net",
            "cloudapp.azure.com",
            "trafficmanager.net",
            "blob.core.windows.net",
            "azureedge.net",
            "azure-api.net",
            "azurecontainer.io",
            "azurefd.net",
        ],
        fingerprints: &[],
        dangling_is_claimable: true,
    },
    Service {
        name: "Shopify",
        suffixes: &["myshopify.com"],
        fingerprints: &["Sorry, this shop is currently unavailable."],
        dangling_is_claimable: false,
    },
    Service {
        name: "Pantheon",
        suffixes: &["pantheonsite.io"],
        fingerprints: &["The gods are wise, but do not know of the site which you seek."],
        dangling_is_claimable: false,
    },
    Service {
        name: "Tumblr",
        suffixes: &["domains.tumblr.com"],
        fingerprints: &["Whatever you were looking for doesn't currently exist at this address."],
        dangling_is_claimable: false,
    },
    Service {
        name: "Surge.sh",
        suffixes: &["surge.sh"],
        fingerprints: &["project not found"],
        dangling_is_claimable: false,
    },
    Service {
        name: "Bitbucket",
        suffixes: &["bitbucket.io"],
        fingerprints: &["Repository not found"],
        dangling_is_claimable: false,
    },
    Service {
        name: "Ghost",
        suffixes: &["ghost.io"],
        fingerprints: &["Failed to resolve DNS path for this host"],
        dangling_is_claimable: false,
    },
    Service {
        name: "Zendesk",
        suffixes: &["zendesk.com"],
        fingerprints: &["Help Center Closed"],
        dangling_is_claimable: false,
    },
    Service {
        name: "Webflow",
        suffixes: &["proxy.webflow.com", "proxy-ssl.webflow.com"],
        fingerprints: &["The page you are looking for doesn't exist or has been moved."],
        dangling_is_claimable: false,
    },
    Service {
        name: "ReadMe",
        suffixes: &["readme.io"],
        fingerprints: &["Project doesnt exist... yet!"],
        dangling_is_claimable: false,
    },
    Service {
        name: "Fly.io",
        suffixes: &["fly.dev"],
        fingerprints: &[],
        dangling_is_claimable: true,
    },
    Service {
        name: "Netlify",
        suffixes: &["netlify.app", "netlify.com"],
        fingerprints: &[],
        dangling_is_claimable: false,
    },
];

fn ends_with_domain(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn service_for(chain: &[String]) -> Option<&'static Service> {
    SERVICES.iter().find(|service| {
        chain.iter().any(|alias| {
            service
                .suffixes
                .iter()
                .any(|suffix| ends_with_domain(alias, suffix))
        })
    })
}

pub fn assess_body(chain: &[String], body: &str) -> Option<(&'static str, String)> {
    let service = service_for(chain)?;
    service
        .fingerprints
        .iter()
        .find(|fingerprint| body.contains(**fingerprint))
        .map(|fingerprint| (service.name, (*fingerprint).to_owned()))
}

pub fn assess_dangling(
    subdomain: &str,
    chain: &[String],
    root: &str,
) -> Option<(String, TakeoverStatus, String)> {
    let target = chain.last()?.as_str();
    match service_for(chain) {
        Some(service) => {
            let status = if service.dangling_is_claimable {
                TakeoverStatus::Likely
            } else {
                TakeoverStatus::Possible
            };
            Some((
                service.name.to_owned(),
                status,
                messages::takeover_dangling(subdomain, target),
            ))
        }
        None if scope::registrable_domain(target) != scope::registrable_domain(root) => Some((
            messages::TAKEOVER_UNKNOWN_SERVICE.to_owned(),
            TakeoverStatus::Possible,
            messages::takeover_dangling(subdomain, target),
        )),
        None => None,
    }
}

pub async fn check(
    resolver: &DnsResolver,
    root: &str,
    records: &mut [SubdomainRecord],
    landing_bodies: &BTreeMap<String, String>,
) -> Vec<TakeoverFinding> {
    let mut findings = Vec::new();
    let mut lookups = 0_usize;
    for record in records.iter_mut() {
        let name = record.name.as_str().to_owned();
        if !record.resolved {
            if lookups >= MAX_LOOKUPS {
                continue;
            }
            let mut chain: Vec<String> = Vec::new();
            let mut current = name.clone();
            while chain.len() < MAX_CHAIN && lookups < MAX_LOOKUPS {
                lookups = lookups.saturating_add(1);
                let Ok(Some(next)) = resolver.cname_target(&current).await else {
                    break;
                };
                if next == name || chain.contains(&next) {
                    break;
                }
                chain.push(next.clone());
                current = next;
            }
            let Some(target) = chain.last().cloned() else {
                continue;
            };
            record.cname_chain = chain
                .iter()
                .map(|alias| SafeText::from_untrusted(alias))
                .collect();
            lookups = lookups.saturating_add(1);
            if !matches!(resolver.exists(&target).await, Ok(false)) {
                continue;
            }
            if let Some((service, status, evidence)) = assess_dangling(&name, &chain, root) {
                findings.push(TakeoverFinding {
                    subdomain: SafeText::from_untrusted(&name),
                    cname: SafeText::from_untrusted(&target),
                    service: SafeText::from_untrusted(&service),
                    status,
                    evidence: vec![SafeText::from_untrusted(&evidence)],
                    statement: messages::TAKEOVER_STATEMENT.to_owned(),
                });
            }
            continue;
        }
        let chain: Vec<String> = record
            .cname_chain
            .iter()
            .map(|alias| alias.as_str().to_owned())
            .collect();
        if chain.is_empty() {
            continue;
        }
        if let Some(body) = landing_bodies.get(&name)
            && let Some((service, fingerprint)) = assess_body(&chain, body)
        {
            findings.push(TakeoverFinding {
                subdomain: SafeText::from_untrusted(&name),
                cname: SafeText::from_untrusted(chain.last().map_or("", String::as_str)),
                service: SafeText::from_trusted(service),
                status: TakeoverStatus::Likely,
                evidence: vec![SafeText::from_untrusted(&messages::takeover_fingerprint(
                    &fingerprint,
                ))],
                statement: messages::TAKEOVER_STATEMENT.to_owned(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_suffixes_match_whole_labels() {
        assert!(service_for(&["victim.github.io".to_owned()]).is_some());
        assert!(service_for(&["github.io.attacker.test".to_owned()]).is_none());
        assert!(service_for(&["notgithub.io".to_owned()]).is_none());
    }

    #[test]
    fn body_fingerprints_require_a_matching_cname() {
        let body = "<h1>There isn't a GitHub Pages site here.</h1>";
        assert!(assess_body(&["x.github.io".to_owned()], body).is_some());
        assert!(assess_body(&["x.example.net".to_owned()], body).is_none());
        assert!(assess_body(&["x.github.io".to_owned()], "<h1>Welcome</h1>").is_none());
    }

    #[test]
    fn dangling_cnames_are_classified() {
        let chain = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| (*name).to_owned()).collect()
        };
        let (service, status, _) = assess_dangling(
            "app.target.test",
            &chain(&["old-app.azurewebsites.net"]),
            "target.test",
        )
        .unwrap();
        assert_eq!(service, "Microsoft Azure");
        assert_eq!(status, TakeoverStatus::Likely);
        let (service, _, evidence) = assess_dangling(
            "cdn.target.test",
            &chain(&["edge.target.test", "gone.azurewebsites.net"]),
            "target.test",
        )
        .unwrap();
        assert_eq!(service, "Microsoft Azure");
        assert!(evidence.contains("gone.azurewebsites.net"));
        let (_, status, _) = assess_dangling(
            "blog.target.test",
            &chain(&["gone.example.net"]),
            "target.test",
        )
        .unwrap();
        assert_eq!(status, TakeoverStatus::Possible);
        assert!(
            assess_dangling("a.target.test", &chain(&["b.target.test"]), "target.test").is_none()
        );
        assert!(assess_dangling("a.target.test", &[], "target.test").is_none());
        let (_, status, _) = assess_dangling(
            "shop.example.com.tr",
            &chain(&["gone.other.com.tr"]),
            "example.com.tr",
        )
        .unwrap();
        assert_eq!(status, TakeoverStatus::Possible);
        assert!(
            assess_dangling(
                "a.example.co.uk",
                &chain(&["b.example.co.uk"]),
                "example.co.uk"
            )
            .is_none()
        );
    }
}
