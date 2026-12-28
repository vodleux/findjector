use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use crate::messages;

const MAX_HOSTNAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    EmptyTarget,
    InvalidTarget(String),
    UnsupportedScheme(String),
}

impl fmt::Display for ScopeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::EmptyTarget => messages::TARGET_EMPTY.to_owned(),
            Self::InvalidTarget(detail) => messages::target_invalid(detail),
            Self::UnsupportedScheme(scheme) => messages::target_scheme_unsupported(scheme),
        };
        formatter.write_str(&text)
    }
}

impl std::error::Error for ScopeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetHost {
    Domain(String),
    Address(IpAddr),
}

impl fmt::Display for TargetHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(name) => formatter.write_str(name),
            Self::Address(IpAddr::V4(address)) => write!(formatter, "{address}"),
            Self::Address(IpAddr::V6(address)) => write!(formatter, "[{address}]"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scheme {
    Https,
    Http,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Https => HTTPS_PORT,
            Self::Http => HTTP_PORT,
        }
    }

    pub fn origin(self, host: &str, port: u16) -> Option<Url> {
        Url::parse(&format!("{}://{}:{port}/", self.as_str(), bracketed(host))).ok()
    }
}

pub fn bracketed(host: &str) -> String {
    host.parse::<Ipv6Addr>()
        .map_or_else(|_| host.to_owned(), |address| format!("[{address}]"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: TargetHost,
    pub scheme: Option<Scheme>,
    pub port: Option<u16>,
    pub entry: Option<Url>,
}

impl Target {
    pub fn parse(input: &str) -> Result<Self, ScopeError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ScopeError::EmptyTarget);
        }
        let has_scheme = trimmed.contains("://");
        let candidate = if has_scheme {
            trimmed.to_owned()
        } else {
            format!("https://{trimmed}")
        };
        let parsed =
            Url::parse(&candidate).map_err(|error| ScopeError::InvalidTarget(error.to_string()))?;
        let parsed_scheme = match parsed.scheme() {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            other => return Err(ScopeError::UnsupportedScheme(other.to_owned())),
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ScopeError::InvalidTarget(
                messages::TARGET_HAS_CREDENTIALS.to_owned(),
            ));
        }
        let host = match parsed.host() {
            Some(Host::Domain(name)) => TargetHost::Domain(validate_hostname(name)?),
            Some(Host::Ipv4(address)) => TargetHost::Address(IpAddr::V4(address)),
            Some(Host::Ipv6(address)) => TargetHost::Address(IpAddr::V6(address)),
            None => {
                return Err(ScopeError::InvalidTarget(
                    messages::TARGET_HAS_NO_HOST.to_owned(),
                ));
            }
        };
        Ok(Self {
            host,
            scheme: has_scheme.then_some(parsed_scheme),
            port: parsed.port(),
            entry: (parsed.path() != "/" || parsed.query().is_some()).then_some(parsed),
        })
    }

    pub fn is_address(&self) -> bool {
        matches!(self.host, TargetHost::Address(_))
    }

    pub fn domain(&self) -> Option<&str> {
        match &self.host {
            TargetHost::Domain(name) => Some(name),
            TargetHost::Address(_) => None,
        }
    }

    pub fn scan_seed_host(&self) -> String {
        match &self.host {
            TargetHost::Domain(name) => name.clone(),
            TargetHost::Address(address) => address.to_string(),
        }
    }

    pub fn is_candidate_port(&self, port: u16) -> bool {
        matches!(port, HTTP_PORT | HTTPS_PORT) || self.port == Some(port)
    }

    pub fn candidate_origins(&self, host: &str) -> Vec<Url> {
        let mut pairs: Vec<(Scheme, u16)> = Vec::new();
        match (self.scheme, self.port) {
            (Some(scheme), Some(port)) => pairs.push((scheme, port)),
            (Some(scheme), None) => pairs.push((scheme, scheme.default_port())),
            (None, Some(port)) => {
                pairs.push((Scheme::Https, port));
                pairs.push((Scheme::Http, port));
            }
            (None, None) => {}
        }
        pairs.push((Scheme::Https, HTTPS_PORT));
        pairs.push((Scheme::Http, HTTP_PORT));

        let mut origins: Vec<Url> = Vec::new();
        for (scheme, port) in pairs {
            if let Some(origin) = scheme.origin(host, port)
                && !origins.contains(&origin)
            {
                origins.push(origin);
            }
        }
        origins
    }

    fn effective_port(&self) -> Option<u16> {
        self.port.or_else(|| self.scheme.map(Scheme::default_port))
    }
}

pub fn registrable_domain(name: &str) -> &str {
    psl::domain_str(name).unwrap_or(name)
}

pub fn is_public_suffix(name: &str) -> bool {
    psl::domain_str(name).is_none()
}

pub fn validate_hostname(name: &str) -> Result<String, ScopeError> {
    let lowered = name.trim_end_matches('.').to_ascii_lowercase();
    if lowered.is_empty() || lowered.len() > MAX_HOSTNAME_LEN {
        return Err(ScopeError::InvalidTarget(
            messages::HOSTNAME_LENGTH_INVALID.to_owned(),
        ));
    }
    for label in lowered.split('.') {
        let valid_chars = label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_');
        if label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || !valid_chars
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(ScopeError::InvalidTarget(messages::hostname_label_invalid(
                &lowered,
            )));
        }
    }
    Ok(lowered)
}

#[derive(Debug, Clone)]
enum HostRule {
    DomainTree(String),
    ExactAddress(IpAddr),
    Allowlist(BTreeSet<String>),
}

#[derive(Debug, Clone)]
pub struct Scope {
    rule: HostRule,
    ports: BTreeSet<u16>,
    endpoints: BTreeSet<(String, u16)>,
}

impl Scope {
    pub fn for_target(target: &Target) -> Self {
        let rule = match &target.host {
            TargetHost::Domain(name) => HostRule::DomainTree(name.clone()),
            TargetHost::Address(address) => HostRule::ExactAddress(*address),
        };
        let mut ports = BTreeSet::from([HTTP_PORT, HTTPS_PORT]);
        if let Some(port) = target.effective_port() {
            ports.insert(port);
        }
        Self {
            rule,
            ports,
            endpoints: BTreeSet::new(),
        }
    }

    pub fn for_endpoints(endpoints: &[Url]) -> Self {
        let mut hosts = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for endpoint in endpoints {
            if let Some(host) = endpoint.host_str() {
                hosts.insert(host.to_ascii_lowercase());
            }
            if let Some(port) = endpoint.port_or_known_default() {
                ports.insert(port);
            }
        }
        Self {
            rule: HostRule::Allowlist(hosts),
            ports,
            endpoints: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn admitting(&self, endpoints: impl IntoIterator<Item = (String, u16)>) -> Self {
        let mut wider = self.clone();
        wider.endpoints.extend(
            endpoints
                .into_iter()
                .filter(|(host, _)| self.contains_host(host))
                .map(|(host, port)| (host.to_ascii_lowercase(), port)),
        );
        wider
    }

    pub fn root_domain(&self) -> Option<&str> {
        match &self.rule {
            HostRule::DomainTree(root) => Some(root.as_str()),
            HostRule::ExactAddress(_) | HostRule::Allowlist(_) => None,
        }
    }

    pub fn contains_host(&self, host: &str) -> bool {
        let lowered = host.trim_end_matches('.').to_ascii_lowercase();
        match &self.rule {
            HostRule::DomainTree(root) => {
                lowered == *root
                    || lowered
                        .strip_suffix(root.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            HostRule::ExactAddress(address) => parse_host_address(&lowered) == Some(*address),
            HostRule::Allowlist(hosts) => hosts.contains(&lowered),
        }
    }

    fn contains_endpoint(&self, host: &str, port: u16) -> bool {
        !self.endpoints.is_empty()
            && self.endpoints.contains(&(
                host.trim_end_matches('.')
                    .trim_matches(['[', ']'])
                    .to_ascii_lowercase(),
                port,
            ))
    }

    pub fn contains_url(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        let Some(port) = url.port_or_known_default() else {
            return false;
        };
        url.host_str().is_some_and(|host| {
            self.contains_host(host)
                && (self.ports.contains(&port) || self.contains_endpoint(host, port))
        })
    }
}

fn parse_host_address(host: &str) -> Option<IpAddr> {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed.parse().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    Public,
    Loopback,
    Private,
    LinkLocal,
    Metadata,
    Reserved,
    Unroutable,
}

const METADATA_V4: [Ipv4Addr; 7] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(169, 254, 42, 42),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(192, 0, 0, 192),
    Ipv4Addr::new(168, 63, 129, 16),
];

const METADATA_V6: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x0042),
];

pub fn classify(address: IpAddr) -> AddressClass {
    match address {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(address: Ipv4Addr) -> AddressClass {
    let [first, second, third, _] = address.octets();
    if METADATA_V4.contains(&address) {
        return AddressClass::Metadata;
    }
    if address.is_unspecified() || address.is_broadcast() || address.is_multicast() || first == 0 {
        return AddressClass::Unroutable;
    }
    if address.is_loopback() {
        return AddressClass::Loopback;
    }
    if address.is_link_local() {
        return AddressClass::LinkLocal;
    }
    if address.is_private() || (first == 100 && (64..=127).contains(&second)) {
        return AddressClass::Private;
    }
    let is_documentation = address.is_documentation();
    let is_benchmark = first == 198 && (18..=19).contains(&second);
    let is_protocol_assignment = first == 192 && second == 0 && third == 0;
    let is_relay_anycast = first == 192 && second == 88 && third == 99;
    let is_future_use = first >= 240;
    if is_documentation
        || is_benchmark
        || is_protocol_assignment
        || is_relay_anycast
        || is_future_use
    {
        return AddressClass::Reserved;
    }
    AddressClass::Public
}

fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = address.segments();
    let [s0, s1, s2, s3, s4, s5, s6, s7] = segments;
    let from_tail = || {
        let [a, b] = s6.to_be_bytes();
        let [c, d] = s7.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    let is_mapped = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff;
    let is_compatible =
        s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && (s6 != 0 || s7 > 1);
    let is_nat64 = s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let is_translated = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0;
    if is_mapped || is_translated || is_compatible || is_nat64 {
        return Some(from_tail());
    }
    if s0 == 0x2001 && s1 == 0 {
        let [a, b] = (!s6).to_be_bytes();
        let [c, d] = (!s7).to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    if s0 == 0x2002 {
        let [a, b] = s1.to_be_bytes();
        let [c, d] = s2.to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    None
}

fn is_local_nat64(address: Ipv6Addr) -> bool {
    matches!(address.segments(), [0x0064, 0xff9b, 0x0001, ..])
}

fn hides_metadata(address: Ipv6Addr) -> bool {
    let bytes = address.octets();
    [
        [6, 7, 9, 10],
        [7, 9, 10, 11],
        [9, 10, 11, 12],
        [12, 13, 14, 15],
    ]
    .iter()
    .any(|places| {
        let embedded = places.map(|place: usize| bytes.get(place).copied().unwrap_or(0));
        METADATA_V4.contains(&Ipv4Addr::from(embedded))
    })
}

fn classify_v6(address: Ipv6Addr) -> AddressClass {
    if METADATA_V6.contains(&address) {
        return AddressClass::Metadata;
    }
    if is_local_nat64(address) {
        return if hides_metadata(address) {
            AddressClass::Metadata
        } else {
            AddressClass::Private
        };
    }
    if let Some(v4) = embedded_v4(address) {
        return classify_v4(v4);
    }
    if address.is_unspecified() || address.is_multicast() {
        return AddressClass::Unroutable;
    }
    if address.is_loopback() {
        return AddressClass::Loopback;
    }
    let first = address.segments().first().copied().unwrap_or(0);
    if first & 0xffc0 == 0xfe80 {
        return AddressClass::LinkLocal;
    }
    if first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfec0 {
        return AddressClass::Private;
    }
    let second = address.segments().get(1).copied().unwrap_or(0);
    let is_global_unicast = first & 0xe000 == 0x2000;
    let is_documentation =
        (first == 0x2001 && second == 0x0db8) || (first == 0x3fff && second <= 0x0fff);
    let is_protocol_assignment = first == 0x2001 && second < 0x0200;
    if !is_global_unicast || is_documentation || is_protocol_assignment {
        return AddressClass::Reserved;
    }
    AddressClass::Public
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressDenied {
    pub address: IpAddr,
    pub class: AddressClass,
}

impl fmt::Display for AddressDenied {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&messages::address_denied(self.address, self.class))
    }
}

impl std::error::Error for AddressDenied {}

#[derive(Debug, Clone, Default)]
pub struct AddressPolicy {
    allow_private: bool,
    pinned: BTreeSet<IpAddr>,
}

impl AddressPolicy {
    pub fn new(allow_private: bool) -> Self {
        Self {
            allow_private,
            pinned: BTreeSet::new(),
        }
    }

    pub fn for_target(target: &Target, allow_private: bool) -> Self {
        let mut policy = Self::new(allow_private);
        if let TargetHost::Address(address) = target.host {
            policy.pinned.insert(address);
        }
        policy
    }

    pub fn check(&self, address: IpAddr) -> Result<(), AddressDenied> {
        let class = classify(address);
        let allowed = match class {
            AddressClass::Public => true,
            AddressClass::Unroutable => false,
            AddressClass::Metadata => self.pinned.contains(&address),
            AddressClass::Loopback
            | AddressClass::Private
            | AddressClass::LinkLocal
            | AddressClass::Reserved => self.allow_private || self.pinned.contains(&address),
        };
        if allowed {
            Ok(())
        } else {
            Err(AddressDenied { address, class })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class_of(text: &str) -> AddressClass {
        classify(text.parse().unwrap())
    }

    fn origin_texts(target: &Target, host: &str) -> Vec<String> {
        target
            .candidate_origins(host)
            .iter()
            .map(Url::to_string)
            .collect()
    }

    #[test]
    fn parses_bare_domain_with_default_origins() {
        let target = Target::parse("Example.COM.").unwrap();
        assert_eq!(target.host, TargetHost::Domain("example.com".to_owned()));
        assert_eq!(
            origin_texts(&target, "example.com"),
            vec!["https://example.com/", "http://example.com/"]
        );
    }

    #[test]
    fn a_path_in_the_target_is_kept_as_the_entry_point() {
        let entry = |text: &str| {
            Target::parse(text)
                .unwrap()
                .entry
                .map(|url| url.path().to_owned())
        };
        assert_eq!(
            entry("https://target.test/app/?x=1").as_deref(),
            Some("/app/")
        );
        assert_eq!(entry("target.test/app").as_deref(), Some("/app"));
        assert_eq!(entry("https://target.test/?x=1").as_deref(), Some("/"));
        assert_eq!(entry("https://target.test/"), None);
        assert_eq!(entry("target.test"), None);
    }

    #[test]
    fn explicit_scheme_and_port_come_first() {
        let target = Target::parse("http://target.test:8080/path?x=1").unwrap();
        assert_eq!(
            origin_texts(&target, "www.target.test"),
            vec![
                "http://www.target.test:8080/",
                "https://www.target.test/",
                "http://www.target.test/"
            ]
        );
    }

    #[test]
    fn bare_port_is_tried_with_both_schemes() {
        let target = Target::parse("target.test:8443").unwrap();
        assert_eq!(
            origin_texts(&target, "target.test"),
            vec![
                "https://target.test:8443/",
                "http://target.test:8443/",
                "https://target.test/",
                "http://target.test/"
            ]
        );
    }

    #[test]
    fn parses_ip_literals() {
        assert!(Target::parse("127.0.0.1:9000").unwrap().is_address());
        assert!(Target::parse("http://[::1]:9000").unwrap().is_address());
    }

    #[test]
    fn rejects_bad_targets() {
        assert!(Target::parse("").is_err());
        assert!(Target::parse("ftp://example.com").is_err());
        assert!(Target::parse("https://user:pass@example.com").is_err());
        assert!(Target::parse("https://user@example.com").is_err());
        assert!(Target::parse("https://:pass@example.com").is_err());
        assert!(Target::parse("-evil.com").is_err());
        assert!(Target::parse("a b.com").is_err());
    }

    #[test]
    fn domain_scope_accepts_subdomains_only() {
        let scope = Scope::for_target(&Target::parse("example.com").unwrap());
        assert!(scope.contains_host("example.com"));
        assert!(scope.contains_host("a.b.example.com"));
        assert!(scope.contains_host("WWW.example.com."));
        assert!(!scope.contains_host("evilexample.com"));
        assert!(!scope.contains_host("example.com.evil.net"));
        assert!(!scope.contains_host("com"));
    }

    #[test]
    fn url_scope_enforces_scheme_port_and_credentials() {
        let scope = Scope::for_target(&Target::parse("http://example.com:8080").unwrap());
        let allowed = |text: &str| scope.contains_url(&Url::parse(text).unwrap());
        assert!(allowed("http://example.com:8080/a"));
        assert!(allowed("https://www.example.com/"));
        assert!(!allowed("http://example.com:22/"));
        assert!(!allowed("ftp://example.com/"));
        assert!(!allowed("http://u:p@example.com/"));
        assert!(!allowed("http://other.net/"));
    }

    #[test]
    fn address_scope_matches_only_the_same_address() {
        let scope = Scope::for_target(&Target::parse("127.0.0.1:9000").unwrap());
        assert!(scope.contains_url(&Url::parse("http://127.0.0.1:9000/").unwrap()));
        assert!(!scope.contains_url(&Url::parse("http://127.0.0.2:9000/").unwrap()));
    }

    #[test]
    fn classifies_ipv4_ranges() {
        assert_eq!(class_of("8.8.8.8"), AddressClass::Public);
        assert_eq!(class_of("127.0.0.1"), AddressClass::Loopback);
        assert_eq!(class_of("10.1.2.3"), AddressClass::Private);
        assert_eq!(class_of("172.16.0.1"), AddressClass::Private);
        assert_eq!(class_of("192.168.1.1"), AddressClass::Private);
        assert_eq!(class_of("100.64.0.1"), AddressClass::Private);
        assert_eq!(class_of("169.254.1.1"), AddressClass::LinkLocal);
        assert_eq!(class_of("169.254.169.254"), AddressClass::Metadata);
        assert_eq!(class_of("100.100.100.200"), AddressClass::Metadata);
        assert_eq!(class_of("0.0.0.0"), AddressClass::Unroutable);
        assert_eq!(class_of("224.0.0.1"), AddressClass::Unroutable);
        assert_eq!(class_of("255.255.255.255"), AddressClass::Unroutable);
        assert_eq!(class_of("192.0.2.1"), AddressClass::Reserved);
        assert_eq!(class_of("198.18.0.1"), AddressClass::Reserved);
        assert_eq!(class_of("240.0.0.1"), AddressClass::Reserved);
    }

    #[test]
    fn classifies_ipv6_ranges_and_embedded_ipv4() {
        assert_eq!(class_of("2606:4700::1"), AddressClass::Public);
        assert_eq!(class_of("::1"), AddressClass::Loopback);
        assert_eq!(class_of("::"), AddressClass::Unroutable);
        assert_eq!(class_of("fe80::1"), AddressClass::LinkLocal);
        assert_eq!(class_of("fd12::1"), AddressClass::Private);
        assert_eq!(class_of("fd00:ec2::254"), AddressClass::Metadata);
        assert_eq!(class_of("::ffff:127.0.0.1"), AddressClass::Loopback);
        assert_eq!(class_of("::ffff:169.254.169.254"), AddressClass::Metadata);
        assert_eq!(class_of("64:ff9b::10.0.0.1"), AddressClass::Private);
        assert_eq!(class_of("2002:7f00:0001::1"), AddressClass::Loopback);
        assert_eq!(class_of("2001:db8::1"), AddressClass::Reserved);
        assert_eq!(class_of("fec0::1"), AddressClass::Private);
        assert_eq!(class_of("100::1"), AddressClass::Reserved);
        assert_eq!(class_of("64:ff9b:1::7f00:1"), AddressClass::Private);
        for metadata in [
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:a9fe:a9:fe00:808:808",
            "64:ff9b:1:a9:fe:a9fe:808:808",
            "64:ff9b:1:0:a9:fea9:fe08:808",
        ] {
            assert_eq!(class_of(metadata), AddressClass::Metadata, "{metadata}");
        }
        assert_eq!(
            class_of("64:ff9b:1:a00:0:100:808:808"),
            AddressClass::Private
        );
    }

    #[test]
    fn default_policy_denies_everything_non_public() {
        let policy = AddressPolicy::new(false);
        assert!(policy.check("93.184.216.34".parse().unwrap()).is_ok());
        for denied in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "0.0.0.0"] {
            assert!(policy.check(denied.parse().unwrap()).is_err(), "{denied}");
        }
    }

    #[test]
    fn address_target_pins_only_itself() {
        let target = Target::parse("127.0.0.1:9000").unwrap();
        let policy = AddressPolicy::for_target(&target, false);
        assert!(policy.check("127.0.0.1".parse().unwrap()).is_ok());
        assert!(policy.check("127.0.0.2".parse().unwrap()).is_err());
        assert!(policy.check("10.0.0.1".parse().unwrap()).is_err());
    }

    #[test]
    fn allow_private_never_opens_metadata_or_unroutable() {
        let policy = AddressPolicy::new(true);
        assert!(policy.check("10.0.0.1".parse().unwrap()).is_ok());
        assert!(policy.check("127.0.0.1".parse().unwrap()).is_ok());
        assert!(policy.check("169.254.169.254".parse().unwrap()).is_err());
        assert!(policy.check("0.0.0.0".parse().unwrap()).is_err());
    }

    #[test]
    fn default_ports_follow_the_scheme() {
        assert_eq!(Scheme::Https.default_port(), 443);
        assert_eq!(Scheme::Http.default_port(), 80);
    }

    #[test]
    fn target_accessors_describe_the_host() {
        let domain = Target::parse("https://Example.com").unwrap();
        assert!(!domain.is_address());
        assert_eq!(domain.domain(), Some("example.com"));
        assert_eq!(domain.scan_seed_host(), "example.com");
        assert_eq!(domain.scheme, Some(Scheme::Https));
        let address = Target::parse("[::1]:8080").unwrap();
        assert_eq!(address.domain(), None);
        assert_eq!(address.scan_seed_host(), "::1");
        assert_eq!(address.host.to_string(), "[::1]");
        assert_eq!(
            Target::parse("10.0.0.1").unwrap().host.to_string(),
            "10.0.0.1"
        );
        assert_eq!(domain.host.to_string(), "example.com");
        assert_eq!(Target::parse("example.com").unwrap().scheme, None);
    }

    #[test]
    fn hostname_length_limits_are_exact() {
        let label = "a".repeat(63);
        assert!(validate_hostname(&format!("{label}.test")).is_ok());
        assert!(validate_hostname(&format!("{label}a.test")).is_err());
        let long = format!("{}.{}.{}.{}", label, label, label, "a".repeat(61));
        assert_eq!(long.len(), 253);
        assert!(validate_hostname(&long).is_ok());
        let too_long = format!("{}.{}.{}.{}", label, label, label, "a".repeat(62));
        assert_eq!(too_long.len(), 254);
        assert_eq!(
            validate_hostname(&too_long),
            Err(ScopeError::InvalidTarget(
                messages::HOSTNAME_LENGTH_INVALID.to_owned()
            ))
        );
        assert_eq!(
            validate_hostname("..."),
            Err(ScopeError::InvalidTarget(
                messages::HOSTNAME_LENGTH_INVALID.to_owned()
            ))
        );
        assert!(validate_hostname("a..b").is_err());
        assert!(validate_hostname("a-.b").is_err());
        assert!(validate_hostname("_dmarc.example.com").is_ok());
        assert!(validate_hostname(".").is_err());
    }

    #[test]
    fn scope_errors_and_denials_have_messages() {
        assert!(!ScopeError::EmptyTarget.to_string().is_empty());
        assert!(
            ScopeError::InvalidTarget("x".to_owned())
                .to_string()
                .contains('x')
        );
        assert!(
            ScopeError::UnsupportedScheme("ftp".to_owned())
                .to_string()
                .contains("ftp")
        );
        let denied = AddressDenied {
            address: "10.0.0.1".parse().unwrap(),
            class: AddressClass::Private,
        };
        assert!(denied.to_string().contains("10.0.0.1"));
    }

    #[test]
    fn urls_with_only_a_username_or_password_are_rejected() {
        let scope = Scope::for_target(&Target::parse("example.com").unwrap());
        assert!(!scope.contains_url(&Url::parse("https://u@example.com/").unwrap()));
        assert!(!scope.contains_url(&Url::parse("https://:p@example.com/").unwrap()));
        assert!(scope.contains_url(&Url::parse("https://example.com/").unwrap()));
    }

    #[test]
    fn ipv4_range_edges_are_exact() {
        assert_eq!(class_of("100.63.255.255"), AddressClass::Public);
        assert_eq!(class_of("100.128.0.1"), AddressClass::Public);
        assert_eq!(class_of("101.64.0.1"), AddressClass::Public);
        assert_eq!(class_of("198.17.255.255"), AddressClass::Public);
        assert_eq!(class_of("198.20.0.1"), AddressClass::Public);
        assert_eq!(class_of("199.18.0.1"), AddressClass::Public);
        assert_eq!(class_of("192.0.0.8"), AddressClass::Reserved);
        assert_eq!(class_of("192.0.1.1"), AddressClass::Public);
        assert_eq!(class_of("192.1.0.1"), AddressClass::Public);
        assert_eq!(class_of("193.0.0.1"), AddressClass::Public);
        assert_eq!(class_of("192.88.99.1"), AddressClass::Reserved);
        assert_eq!(class_of("192.88.98.1"), AddressClass::Public);
        assert_eq!(class_of("239.255.255.255"), AddressClass::Unroutable);
        assert_eq!(class_of("0.1.2.3"), AddressClass::Unroutable);
    }

    #[test]
    fn every_embedded_ipv4_form_is_classified_by_its_ipv4() {
        assert_eq!(class_of("::ffff:0:169.254.169.254"), AddressClass::Metadata);
        assert_eq!(class_of("::ffff:0:127.0.0.1"), AddressClass::Loopback);
        assert_eq!(class_of("::10.0.0.1"), AddressClass::Private);
        assert_eq!(class_of("::2"), AddressClass::Unroutable);
        assert_eq!(class_of("1::10.0.0.1"), AddressClass::Reserved);
        assert_eq!(class_of("0:1::a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("0:0:1::a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("0:0:0:1::a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("::1:0:a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("::1:ffff:a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("64:ff9b::1:0:a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("64:ff9b:0:1::a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("65:ff9b::a00:1"), AddressClass::Reserved);
        assert_eq!(class_of("64:ff9c::a00:1"), AddressClass::Reserved);
        assert_eq!(
            class_of("2001:0:4136:e378:8000:63bf:f5ff:fffe"),
            AddressClass::Private
        );
        assert_eq!(
            class_of("2001:0:4136:e378:8000:63bf:3fff:fff7"),
            AddressClass::Reserved
        );
        assert_eq!(class_of("2001:1::1"), AddressClass::Reserved);
        assert_eq!(class_of("2002:a9fe:a9fe::"), AddressClass::Metadata);
        assert_eq!(class_of("100:0:0:1::1"), AddressClass::Reserved);
        assert_eq!(class_of("100:1::1"), AddressClass::Reserved);
        assert_eq!(class_of("101::1"), AddressClass::Reserved);
        assert_eq!(class_of("2001:db9::1"), AddressClass::Public);
        assert_eq!(class_of("fe7f::1"), AddressClass::Reserved);
        assert_eq!(class_of("ff02::1"), AddressClass::Unroutable);
    }

    #[test]
    fn only_global_unicast_ipv6_is_public() {
        for public in [
            "2000::1",
            "2001:200::1",
            "2001:4860:4860::8888",
            "2a00:1450::1",
            "3fff:1000::1",
            "3ffe::1",
        ] {
            assert_eq!(class_of(public), AddressClass::Public, "{public}");
        }
        for reserved in [
            "1fff::1",
            "4000::1",
            "5f00::1",
            "2001:2::1",
            "2001:1ff::1",
            "3fff::1",
            "3fff:fff::1",
        ] {
            assert_eq!(class_of(reserved), AddressClass::Reserved, "{reserved}");
        }
    }

    #[test]
    fn cloud_metadata_services_are_refused_even_for_private_targets() {
        let policy = AddressPolicy::new(true);
        for address in [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.170.23",
            "169.254.42.42",
            "100.100.100.200",
            "192.0.0.192",
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "fd00:42::42",
        ] {
            let parsed: IpAddr = address.parse().unwrap();
            assert_eq!(classify(parsed), AddressClass::Metadata, "{address}");
            assert!(policy.check(parsed).is_err(), "{address}");
        }
        assert_eq!(class_of("168.63.129.17"), AddressClass::Public);
    }

    #[test]
    fn ipv6_targets_get_bracketed_origins() {
        let target = Target::parse("http://[2001:db8::1]:8080/").unwrap();
        let origins: Vec<String> = target
            .candidate_origins(&target.scan_seed_host())
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            origins,
            [
                "http://[2001:db8::1]:8080/",
                "https://[2001:db8::1]/",
                "http://[2001:db8::1]/"
            ]
        );
        let scope = Scope::for_target(&target);
        assert!(
            target
                .candidate_origins(&target.scan_seed_host())
                .iter()
                .all(|origin| scope.contains_url(origin))
        );
    }

    #[test]
    fn public_suffixes_and_single_labels_are_detected() {
        for suffix in [
            "com",
            "co.uk",
            "com.tr",
            "github.io",
            "localhost",
            "intranet",
        ] {
            assert!(is_public_suffix(suffix), "{suffix}");
        }
        for owned in ["example.com", "bbc.co.uk", "user.github.io", "app.internal"] {
            assert!(!is_public_suffix(owned), "{owned}");
        }
        assert_eq!(registrable_domain("a.b.example.com.tr"), "example.com.tr");
        assert_eq!(registrable_domain("x.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("com"), "com");
    }
}
