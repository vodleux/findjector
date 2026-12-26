use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};

use crate::messages;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_ATTEMPTS: usize = 2;
const CONNECTION_CACHE_LIFETIME: Duration = Duration::from_secs(60);
const MAX_CACHED_CONNECTION_HOSTS: usize = 4_096;
const MAX_ADDRESSES: usize = 16;
const MAX_CNAME_CHAIN: usize = 8;
const MAX_RELATED_NAMES: usize = 256;
const MAX_TXT_BYTES: usize = 4_096;
const SERVICE_LABELS: [&str; 14] = [
    "_autodiscover._tcp",
    "_sip._tcp",
    "_sip._tls",
    "_sipfederationtls._tcp",
    "_xmpp-client._tcp",
    "_xmpp-server._tcp",
    "_caldav._tcp",
    "_caldavs._tcp",
    "_carddav._tcp",
    "_carddavs._tcp",
    "_imaps._tcp",
    "_submission._tcp",
    "_ldap._tcp",
    "_kerberos._tcp",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    NotFound,
    Setup(String),
    Failed(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NotFound => messages::DNS_NOT_FOUND.to_owned(),
            Self::Setup(detail) => messages::dns_setup_failed(detail),
            Self::Failed(detail) => messages::dns_query_failed(detail),
        };
        formatter.write_str(&text)
    }
}

impl std::error::Error for DnsError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolution {
    pub addresses: Vec<IpAddr>,
    pub cname_chain: Vec<String>,
}

pub struct ConnectionCache {
    lifetime: Duration,
    capacity: usize,
    entries: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
}

impl Default for ConnectionCache {
    fn default() -> Self {
        Self::new(CONNECTION_CACHE_LIFETIME, MAX_CACHED_CONNECTION_HOSTS)
    }
}

impl ConnectionCache {
    fn new(lifetime: Duration, capacity: usize) -> Self {
        Self {
            lifetime,
            capacity,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(host)
            .filter(|(stored, _)| now.saturating_duration_since(*stored) < self.lifetime)
            .map(|(_, addresses)| addresses.clone())
    }

    pub fn store(&self, host: &str, addresses: &[IpAddr], now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= self.capacity && !entries.contains_key(host) {
            entries.retain(|_, (stored, _)| now.saturating_duration_since(*stored) < self.lifetime);
            if entries.len() >= self.capacity {
                return;
            }
        }
        entries.insert(host.to_owned(), (now, addresses.to_vec()));
    }
}

pub struct DnsResolver {
    inner: TokioResolver,
}

impl DnsResolver {
    pub fn new(server: Option<SocketAddr>) -> Result<Self, DnsError> {
        let mut builder = match server {
            Some(address) => {
                let mut udp = ConnectionConfig::udp();
                udp.port = address.port();
                let mut tcp = ConnectionConfig::tcp();
                tcp.port = address.port();
                let name_server = NameServerConfig::new(address.ip(), true, vec![udp, tcp]);
                Resolver::builder_with_config(
                    ResolverConfig::from_parts(None, Vec::new(), vec![name_server]),
                    TokioRuntimeProvider::default(),
                )
            }
            None => {
                Resolver::builder_tokio().map_err(|error| DnsError::Setup(error.to_string()))?
            }
        };
        let options = builder.options_mut();
        options.timeout = QUERY_TIMEOUT;
        options.attempts = QUERY_ATTEMPTS;
        let inner = builder
            .build()
            .map_err(|error| DnsError::Setup(error.to_string()))?;
        Ok(Self { inner })
    }

    pub async fn resolve(&self, host: &str) -> Result<Resolution, DnsError> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(Resolution {
                addresses: vec![address],
                cname_chain: Vec::new(),
            });
        }
        let fqdn = format!("{}.", host.trim_end_matches('.'));
        let lookup = self.inner.lookup_ip(fqdn).await.map_err(|error| {
            if error.is_no_records_found() {
                DnsError::NotFound
            } else {
                DnsError::Failed(error.to_string())
            }
        })?;

        let mut resolution = Resolution::default();
        for record in lookup.as_lookup().answers() {
            match &record.data {
                RData::A(address) => push_address(&mut resolution, IpAddr::V4(address.0)),
                RData::AAAA(address) => push_address(&mut resolution, IpAddr::V6(address.0)),
                RData::CNAME(alias) => push_alias(&mut resolution, &alias.0.to_ascii()),
                _ => {}
            }
        }
        if resolution.addresses.is_empty() {
            return Err(DnsError::NotFound);
        }
        resolution.addresses.sort_unstable();
        Ok(resolution)
    }
}

impl DnsResolver {
    pub async fn cname_target(&self, host: &str) -> Result<Option<String>, DnsError> {
        if host.parse::<IpAddr>().is_ok() {
            return Ok(None);
        }
        let fqdn = format!("{}.", host.trim_end_matches('.'));
        match self.inner.lookup(fqdn, RecordType::CNAME).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .find_map(|record| match &record.data {
                    RData::CNAME(alias) => Some(
                        alias
                            .0
                            .to_ascii()
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    ),
                    _ => None,
                })),
            Err(error) if error.is_no_records_found() || error.is_nx_domain() => Ok(None),
            Err(error) => Err(DnsError::Failed(error.to_string())),
        }
    }

    pub async fn related_names(&self, domain: &str) -> BTreeSet<String> {
        let apex = domain.trim_end_matches('.');
        let mut names = BTreeSet::new();
        for record_type in [
            RecordType::NS,
            RecordType::MX,
            RecordType::SOA,
            RecordType::TXT,
        ] {
            self.collect_names(apex, record_type, &mut names).await;
        }
        self.collect_names(&format!("_dmarc.{apex}"), RecordType::TXT, &mut names)
            .await;
        for service in SERVICE_LABELS {
            self.collect_names(&format!("{service}.{apex}"), RecordType::SRV, &mut names)
                .await;
        }
        names
    }

    async fn collect_names(
        &self,
        owner: &str,
        record_type: RecordType,
        names: &mut BTreeSet<String>,
    ) {
        let fqdn = format!("{}.", owner.trim_end_matches('.'));
        let Ok(lookup) = self.inner.lookup(fqdn, record_type).await else {
            return;
        };
        for record in lookup.answers() {
            for name in names_in_rdata(&record.data) {
                if names.len() >= MAX_RELATED_NAMES {
                    return;
                }
                names.insert(name);
            }
        }
    }

    pub async fn exists(&self, host: &str) -> Result<bool, DnsError> {
        if host.parse::<IpAddr>().is_ok() {
            return Ok(true);
        }
        let fqdn = format!("{}.", host.trim_end_matches('.'));
        match self.inner.lookup_ip(fqdn).await {
            Ok(_) => Ok(true),
            Err(error) if error.is_nx_domain() => Ok(false),
            Err(error) if error.is_no_records_found() => Ok(true),
            Err(error) => Err(DnsError::Failed(error.to_string())),
        }
    }
}

fn normalize(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    (!trimmed.is_empty() && trimmed.contains('.')).then_some(trimmed)
}

fn names_in_rdata(data: &RData) -> Vec<String> {
    match data {
        RData::NS(name) => normalize(&name.0.to_ascii()).into_iter().collect(),
        RData::CNAME(name) => normalize(&name.0.to_ascii()).into_iter().collect(),
        RData::MX(mx) => normalize(&mx.exchange.to_ascii()).into_iter().collect(),
        RData::SRV(srv) => normalize(&srv.target.to_ascii()).into_iter().collect(),
        RData::SOA(soa) => normalize(&soa.mname.to_ascii()).into_iter().collect(),
        RData::TXT(txt) => {
            let mut text = String::new();
            for part in &txt.txt_data {
                if text.len() >= MAX_TXT_BYTES {
                    break;
                }
                text.push_str(&String::from_utf8_lossy(part));
            }
            names_in_txt(&text)
        }
        _ => Vec::new(),
    }
}

pub fn names_in_txt(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for token in text.split(|ch: char| ch.is_ascii_whitespace() || ch == ';' || ch == ',') {
        let token = token.trim_start_matches(['+', '-', '~', '?']);
        let lowered = token.to_ascii_lowercase();
        let value = [
            "include:",
            "a:",
            "mx:",
            "ptr:",
            "exists:",
            "redirect=",
            "rua=mailto:",
            "ruf=mailto:",
        ]
        .iter()
        .find_map(|prefix| lowered.strip_prefix(prefix));
        let Some(value) = value else {
            continue;
        };
        let host = value
            .rsplit('@')
            .next()
            .unwrap_or(value)
            .split(['/', '!'])
            .next()
            .unwrap_or_default();
        if host.contains('%') {
            continue;
        }
        if let Some(name) = normalize(host) {
            names.push(name);
        }
    }
    names
}

fn push_address(resolution: &mut Resolution, address: IpAddr) {
    if resolution.addresses.len() < MAX_ADDRESSES && !resolution.addresses.contains(&address) {
        resolution.addresses.push(address);
    }
}

fn push_alias(resolution: &mut Resolution, alias: &str) {
    let normalized = alias.trim_end_matches('.').to_ascii_lowercase();
    if resolution.cname_chain.len() < MAX_CNAME_CHAIN
        && !resolution.cname_chain.contains(&normalized)
    {
        resolution.cname_chain.push(normalized);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_cache_expires_and_stays_bounded() {
        let cache = ConnectionCache::new(Duration::from_secs(60), 2);
        let start = Instant::now();
        let later = start + Duration::from_secs(59);
        let expired = start + Duration::from_secs(60);
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        cache.store("a.test", &[address], start);
        assert_eq!(cache.get("a.test", later), Some(vec![address]));
        assert_eq!(cache.get("b.test", later), None);
        assert_eq!(cache.get("a.test", expired), None);
        cache.store("b.test", &[address], later);
        cache.store("c.test", &[address], later);
        assert_eq!(cache.get("c.test", later), None);
        cache.store("c.test", &[address], expired);
        assert_eq!(cache.get("c.test", expired), Some(vec![address]));
        assert_eq!(cache.get("b.test", expired), Some(vec![address]));
    }

    #[test]
    fn spf_and_dmarc_records_yield_host_names() {
        let names = names_in_txt(
            "v=spf1 ip4:192.0.2.1 include:_spf.mail.target.test a:web.target.test mx:MX.target.test ~all redirect=spf.other.test",
        );
        assert_eq!(
            names,
            vec![
                "_spf.mail.target.test",
                "web.target.test",
                "mx.target.test",
                "spf.other.test"
            ]
        );
        assert_eq!(
            names_in_txt("v=DMARC1; p=none; rua=mailto:dmarc@reports.target.test!10m"),
            vec!["reports.target.test"]
        );
        assert!(names_in_txt("google-site-verification=abc").is_empty());
        assert!(names_in_txt("v=spf1 exists:%{i}.spf.target.test -all").is_empty());
        assert!(names_in_txt("v=spf1 include:localhost -all").is_empty());
    }
}
