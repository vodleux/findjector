use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::fingerprint::cookie_names;
use crate::fingerprint::rules::{Rule, RuleSet};
use crate::net::Headers;
use crate::scope::{Scope, registrable_domain};

const CLOUDFLARE: &str = "Cloudflare";
const FASTLY: &str = "Fastly";
const V4_RANGES: [(Ipv4Addr, u32, &str); 36] = [
    (Ipv4Addr::new(103, 21, 244, 0), 22, CLOUDFLARE),
    (Ipv4Addr::new(103, 22, 200, 0), 22, CLOUDFLARE),
    (Ipv4Addr::new(103, 31, 4, 0), 22, CLOUDFLARE),
    (Ipv4Addr::new(104, 16, 0, 0), 13, CLOUDFLARE),
    (Ipv4Addr::new(104, 24, 0, 0), 14, CLOUDFLARE),
    (Ipv4Addr::new(108, 162, 192, 0), 18, CLOUDFLARE),
    (Ipv4Addr::new(131, 0, 72, 0), 22, CLOUDFLARE),
    (Ipv4Addr::new(141, 101, 64, 0), 18, CLOUDFLARE),
    (Ipv4Addr::new(162, 158, 0, 0), 15, CLOUDFLARE),
    (Ipv4Addr::new(172, 64, 0, 0), 13, CLOUDFLARE),
    (Ipv4Addr::new(173, 245, 48, 0), 20, CLOUDFLARE),
    (Ipv4Addr::new(188, 114, 96, 0), 20, CLOUDFLARE),
    (Ipv4Addr::new(190, 93, 240, 0), 20, CLOUDFLARE),
    (Ipv4Addr::new(197, 234, 240, 0), 22, CLOUDFLARE),
    (Ipv4Addr::new(198, 41, 128, 0), 17, CLOUDFLARE),
    (Ipv4Addr::new(23, 235, 32, 0), 20, FASTLY),
    (Ipv4Addr::new(43, 249, 72, 0), 22, FASTLY),
    (Ipv4Addr::new(90, 98, 0, 0), 17, FASTLY),
    (Ipv4Addr::new(90, 98, 128, 0), 18, FASTLY),
    (Ipv4Addr::new(103, 244, 50, 0), 24, FASTLY),
    (Ipv4Addr::new(103, 245, 222, 0), 23, FASTLY),
    (Ipv4Addr::new(103, 245, 224, 0), 24, FASTLY),
    (Ipv4Addr::new(104, 156, 80, 0), 20, FASTLY),
    (Ipv4Addr::new(140, 248, 64, 0), 18, FASTLY),
    (Ipv4Addr::new(140, 248, 128, 0), 17, FASTLY),
    (Ipv4Addr::new(146, 75, 0, 0), 17, FASTLY),
    (Ipv4Addr::new(151, 101, 0, 0), 16, FASTLY),
    (Ipv4Addr::new(157, 52, 64, 0), 18, FASTLY),
    (Ipv4Addr::new(167, 82, 0, 0), 17, FASTLY),
    (Ipv4Addr::new(167, 82, 128, 0), 20, FASTLY),
    (Ipv4Addr::new(167, 82, 160, 0), 20, FASTLY),
    (Ipv4Addr::new(167, 82, 224, 0), 20, FASTLY),
    (Ipv4Addr::new(172, 111, 64, 0), 18, FASTLY),
    (Ipv4Addr::new(185, 31, 16, 0), 22, FASTLY),
    (Ipv4Addr::new(199, 27, 72, 0), 21, FASTLY),
    (Ipv4Addr::new(199, 232, 0, 0), 16, FASTLY),
];
const V6_RANGES: [(Ipv6Addr, u32, &str); 10] = [
    (
        Ipv6Addr::new(0x2400, 0xcb00, 0, 0, 0, 0, 0, 0),
        32,
        CLOUDFLARE,
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0),
        32,
        CLOUDFLARE,
    ),
    (
        Ipv6Addr::new(0x2803, 0xf800, 0, 0, 0, 0, 0, 0),
        32,
        CLOUDFLARE,
    ),
    (
        Ipv6Addr::new(0x2405, 0xb500, 0, 0, 0, 0, 0, 0),
        32,
        CLOUDFLARE,
    ),
    (
        Ipv6Addr::new(0x2405, 0x8100, 0, 0, 0, 0, 0, 0),
        32,
        CLOUDFLARE,
    ),
    (
        Ipv6Addr::new(0x2a06, 0x98c0, 0, 0, 0, 0, 0, 0),
        29,
        CLOUDFLARE,
    ),
    (
        Ipv6Addr::new(0x2c0f, 0xf248, 0, 0, 0, 0, 0, 0),
        32,
        CLOUDFLARE,
    ),
    (Ipv6Addr::new(0x2a04, 0x4e40, 0, 0, 0, 0, 0, 0), 32, FASTLY),
    (Ipv6Addr::new(0x2a04, 0x4e42, 0, 0, 0, 0, 0, 0), 31, FASTLY),
    (Ipv6Addr::new(0x2a04, 0x4e44, 0, 0, 0, 0, 0, 0), 32, FASTLY),
];
const SINGLE_MACHINE_NAMES: [&str; 6] = [
    ".compute.amazonaws.com",
    ".compute-1.amazonaws.com",
    ".cloudapp.azure.com",
    ".bc.googleusercontent.com",
    ".ip.linodeusercontent.com",
    ".your-server.de",
];

pub fn published_range(address: IpAddr) -> Option<&'static str> {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let value = u32::from(address);
            V4_RANGES
                .iter()
                .find(|(base, bits, _)| {
                    let shift = 32_u32.saturating_sub(*bits);
                    value.checked_shr(shift) == u32::from(*base).checked_shr(shift)
                })
                .map(|(_, _, owner)| *owner)
        }
        IpAddr::V6(address) => {
            let value = u128::from(address);
            V6_RANGES
                .iter()
                .find(|(base, bits, _)| {
                    let shift = 128_u32.saturating_sub(*bits);
                    value.checked_shr(shift) == u128::from(*base).checked_shr(shift)
                })
                .map(|(_, _, owner)| *owner)
        }
    }
}

pub fn foreign_alias<'a>(chain: &'a [String], domain: &str, scope: &Scope) -> Option<&'a str> {
    let last = chain.last()?.trim_end_matches('.');
    let own = scope.contains_host(last)
        || registrable_domain(last) == registrable_domain(domain)
        || SINGLE_MACHINE_NAMES
            .iter()
            .any(|suffix| last.ends_with(suffix));
    (!own).then_some(last)
}

pub fn hosted_edge(rules: &RuleSet, headers: &Headers) -> Option<String> {
    let owner = |candidates: &[Rule], text: &str| {
        candidates
            .iter()
            .filter(|rule| rule.regex.is_match(text))
            .filter_map(|rule| rules.product(rule.product))
            .find(|product| product.hosted)
            .map(|product| product.name.clone())
    };
    headers
        .iter()
        .find_map(|(name, value)| owner(rules.header_rules(name), value))
        .or_else(|| {
            cookie_names(headers)
                .iter()
                .find_map(|name| owner(&rules.cookie.rules, name))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::Target;

    #[test]
    fn published_ranges_end_where_the_providers_say() {
        for (address, owner) in [
            ("104.16.0.0", Some(CLOUDFLARE)),
            ("104.27.255.255", Some(CLOUDFLARE)),
            ("104.28.0.1", None),
            ("104.15.255.255", None),
            ("172.71.255.255", Some(CLOUDFLARE)),
            ("172.72.0.0", None),
            ("151.101.1.1", Some(FASTLY)),
            ("199.27.79.255", Some(FASTLY)),
            ("199.27.80.0", None),
            ("::ffff:104.16.0.1", Some(CLOUDFLARE)),
            ("2606:4700::1", Some(CLOUDFLARE)),
            ("2606:4701::1", None),
            ("2a06:98c7::1", Some(CLOUDFLARE)),
            ("2a06:98c8::1", None),
            ("2a04:4e43::1", Some(FASTLY)),
            ("8.8.8.8", None),
        ] {
            assert_eq!(
                published_range(address.parse().unwrap()),
                owner,
                "{address}"
            );
        }
    }

    #[test]
    fn range_tables_start_on_their_own_boundary() {
        for (base, bits, _) in V4_RANGES {
            assert_eq!(u32::from(base) & u32::MAX.checked_shr(bits).unwrap(), 0);
        }
        for (base, bits, _) in V6_RANGES {
            assert_eq!(u128::from(base) & u128::MAX.checked_shr(bits).unwrap(), 0);
        }
    }

    #[test]
    fn aliases_of_other_parties_are_told_from_own_machines() {
        let target = Target::parse("example.com").unwrap();
        let scope = Scope::for_target(&target);
        let alias = |names: &[&str]| {
            let chain: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            foreign_alias(&chain, "example.com", &scope).map(str::to_owned)
        };
        assert_eq!(alias(&[]), None);
        assert_eq!(alias(&["origin.example.com"]), None);
        assert_eq!(
            alias(&["ec2-1-2-3-4.eu-west-1.compute.amazonaws.com"]),
            None
        );
        assert_eq!(
            alias(&["www.example.com", "example.map.fastly.net."]),
            Some("example.map.fastly.net".to_owned())
        );
        assert_eq!(
            alias(&["shops.myshopify.com"]),
            Some("shops.myshopify.com".to_owned())
        );
        let narrow = Scope::for_target(&Target::parse("www.example.com").unwrap());
        assert_eq!(
            foreign_alias(&["example.com".to_owned()], "www.example.com", &narrow),
            None
        );
    }

    #[test]
    fn only_hosted_edges_count_as_someone_elses_machine() {
        let rules = crate::fingerprint::rules::load(&[]).unwrap();
        let edge = |pairs: &[(&str, &str)]| hosted_edge(&rules, &Headers::from_pairs(pairs));
        assert_eq!(
            edge(&[("server", "cloudflare")]),
            Some("Cloudflare".to_owned())
        );
        for own in [
            ("server", "nginx/1.24.0"),
            ("server", "Apache"),
            ("via", "1.1 varnish"),
            ("host-header", "a9130478a60e5f91"),
            ("set-cookie", "PHPSESSID=1; path=/"),
            ("set-cookie", "BIGipServerpool=1.2.3; path=/"),
        ] {
            assert_eq!(edge(&[own]), None, "{own:?}");
        }
        for (header, value, owner) in [
            ("x-served-by", "cache-fra-1", "Fastly"),
            ("server", "Squarespace", "Squarespace"),
            ("x-shopid", "12345", "Shopify"),
            ("x-wix-request-id", "1798213160.1", "Wix"),
            ("via", "2.0 heroku-router", "Heroku"),
            ("via", "1.1 vegur", "Heroku"),
            ("server", "Fly/4477299af (2026-12-18)", "Fly.io"),
            ("host-header", "WordPress.com", "WordPress.com"),
            ("x-tilda-server", "18", "Tilda"),
            (
                "set-cookie",
                "ARRAffinity=1f; Path=/; HttpOnly",
                "Azure App Service",
            ),
            (
                "set-cookie",
                "AWSALB=abc; Path=/",
                "AWS Elastic Load Balancing",
            ),
        ] {
            assert_eq!(
                edge(&[("content-type", "text/html"), (header, value)]),
                Some(owner.to_owned()),
                "{header}: {value}"
            );
        }
    }
}
