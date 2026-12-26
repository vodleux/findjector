use std::env;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::cli::{OutputArgs, Profile, ScanArgs};
use crate::fsio;
use crate::messages;
use crate::ports::list as ports;
use crate::session::Credentials;

const CONFIG_FILE_LIMIT: u64 = 64 * 1024;
const DNS_PORT: u16 = 53;

pub const ENV_NVD_API_KEY: &str = "FINDJECTOR_NVD_API_KEY";
pub const ENV_CACHE_DIR: &str = "FINDJECTOR_CACHE_DIR";
pub const ENV_NO_COLOR: &str = "NO_COLOR";

pub const DEFAULT_REQUESTS_PER_SECOND: u32 = 10;
pub const DEFAULT_HOST_CONCURRENCY: usize = 4;
pub const DEFAULT_PARALLEL_HOSTS: usize = 2;
pub const DEFAULT_MAX_HOSTS: usize = 25;
pub const DEFAULT_MAX_DEPTH: usize = 2;
pub const DEFAULT_MAX_REQUESTS_PER_HOST: usize = 2_000;
pub const DEFAULT_MAX_MINUTES_PER_HOST: u64 = 10;

const MAX_REQUESTS_PER_SECOND: u32 = 1_000;
const PORT_CONNECTIONS_PER_REQUEST: u32 = 10;
const MAX_HOST_CONCURRENCY: usize = 64;
const MAX_DEPTH_LIMIT: usize = 8;
const MAX_PARALLEL_HOSTS: usize = 16;

#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(Self(trimmed.to_owned()))
        }
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(messages::SECRET_PLACEHOLDER)
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Read { path: PathBuf, detail: String },
    Parse { path: PathBuf, detail: String },
    InvalidValue { field: &'static str, detail: String },
    NoHomeDirectory,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Read { path, detail } => messages::config_read_failed(path, detail),
            Self::Parse { path, detail } => messages::config_parse_failed(path, detail),
            Self::InvalidValue { field, detail } => messages::config_value_invalid(field, detail),
            Self::NoHomeDirectory => messages::CONFIG_NO_HOME.to_owned(),
        };
        formatter.write_str(&text)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    nvd_api_key: Option<String>,
    cache_dir: Option<PathBuf>,
    user_agent: Option<String>,
    #[serde(default)]
    scan: FileScan,
    #[serde(default)]
    sources: FileSources,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileScan {
    rate: Option<u32>,
    port_rate: Option<u32>,
    concurrency: Option<usize>,
    parallel_hosts: Option<usize>,
    max_hosts: Option<usize>,
    max_depth: Option<usize>,
    max_requests_per_host: Option<usize>,
    max_minutes_per_host: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSources {
    crtsh: Option<String>,
    certspotter: Option<String>,
    archive: Option<String>,
    nvd: Option<String>,
    osv: Option<String>,
    kev: Option<String>,
    epss: Option<String>,
    exploitdb: Option<String>,
    eol: Option<String>,
    wpvulnerability: Option<String>,
    redhat: Option<String>,
    allow_local: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct NetLimits {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub total_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_header_count: usize,
    pub max_body_bytes: usize,
    pub max_decoded_bytes: usize,
    pub max_redirects: usize,
    pub max_attempts: usize,
}

impl NetLimits {
    pub fn for_targets() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(10),
            total_timeout: Duration::from_secs(20),
            max_header_bytes: 64 * 1024,
            max_header_count: 100,
            max_body_bytes: 2 * 1024 * 1024,
            max_decoded_bytes: 4 * 1024 * 1024,
            max_redirects: 5,
            max_attempts: 2,
        }
    }

    pub fn for_sources() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(30),
            total_timeout: Duration::from_secs(180),
            max_header_bytes: 64 * 1024,
            max_header_count: 100,
            max_body_bytes: 96 * 1024 * 1024,
            max_decoded_bytes: 96 * 1024 * 1024,
            max_redirects: 3,
            max_attempts: 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ThrottleSettings {
    pub requests_per_second: u32,
    pub max_concurrency: usize,
}

#[derive(Debug, Clone)]
pub struct ContentSettings {
    pub max_depth: usize,
    pub max_requests: usize,
    pub max_duration: Duration,
    pub max_urls: usize,
    pub max_directories: usize,
    pub max_crawl_segments: usize,
    pub max_links_per_page: usize,
    pub max_learned_words: usize,
    pub max_query_shapes_per_path: usize,
    pub max_numeric_siblings: usize,
    pub max_asset_fetches: usize,
    pub max_media_fetches: usize,
    pub max_sitemap_fetches: usize,
    pub max_script_endpoints: usize,
    pub max_archive_seeds: usize,
}

impl ContentSettings {
    fn defaults() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_requests: DEFAULT_MAX_REQUESTS_PER_HOST,
            max_duration: Duration::from_secs(DEFAULT_MAX_MINUTES_PER_HOST.saturating_mul(60)),
            max_urls: 5_000,
            max_directories: 40,
            max_crawl_segments: 8,
            max_links_per_page: 500,
            max_learned_words: 120,
            max_query_shapes_per_path: 3,
            max_numeric_siblings: 5,
            max_asset_fetches: 30,
            max_media_fetches: 40,
            max_sitemap_fetches: 5,
            max_archive_seeds: 300,
            max_script_endpoints: 100,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SubdomainSettings {
    pub dns_concurrency: usize,
    pub max_candidates: usize,
    pub certspotter_max_pages: usize,
    pub wildcard_probes: usize,
    pub max_archive_urls: usize,
    pub cname_rounds: usize,
    pub max_permutations: usize,
    pub recursive_parents: usize,
    pub recursive_words: usize,
    pub discovery_rounds: usize,
}

impl SubdomainSettings {
    pub(crate) fn defaults() -> Self {
        Self {
            dns_concurrency: 20,
            max_candidates: 8_000,
            certspotter_max_pages: 3,
            wildcard_probes: 3,
            max_archive_urls: 5_000,
            cname_rounds: 4,
            max_permutations: 1_500,
            recursive_parents: 10,
            recursive_words: 60,
            discovery_rounds: 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SourceEndpoints {
    pub crtsh: Url,
    pub certspotter: Url,
    pub archive: Url,
    pub nvd: Url,
    pub osv: Url,
    pub kev: Url,
    pub epss: Url,
    pub exploitdb: Url,
    pub eol: Url,
    pub wpvulnerability: Url,
    pub redhat: Url,
    pub allow_local: bool,
}

pub const DEFAULT_CRTSH: &str = "https://crt.sh/";
pub const DEFAULT_CERTSPOTTER: &str = "https://api.certspotter.com/v1/issuances";
pub const DEFAULT_ARCHIVE: &str = "https://web.archive.org/cdx/search/cdx";
pub const DEFAULT_OSV: &str = "https://api.osv.dev/v1/query";
pub const DEFAULT_NVD: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const DEFAULT_KEV: &str =
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
pub const DEFAULT_EPSS: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
pub const DEFAULT_EXPLOITDB: &str =
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv";
pub const DEFAULT_EOL: &str = "https://endoflife.date/api/v1/products/";
pub const DEFAULT_WPVULNERABILITY: &str = "https://www.wpvulnerability.net/";
pub const DEFAULT_REDHAT: &str = "https://access.redhat.com/hydra/rest/securitydata/cve.json";

impl SourceEndpoints {
    pub fn all(&self) -> Vec<Url> {
        vec![
            self.crtsh.clone(),
            self.certspotter.clone(),
            self.archive.clone(),
            self.nvd.clone(),
            self.osv.clone(),
            self.kev.clone(),
            self.epss.clone(),
            self.exploitdb.clone(),
            self.eol.clone(),
            self.wpvulnerability.clone(),
            self.redhat.clone(),
        ]
    }

    fn from_file(file: &FileSources) -> Result<Self, ConfigError> {
        let allow_local = file.allow_local.unwrap_or(false);
        let resolve = |field: &'static str, value: &Option<String>, default: &str| {
            parse_source_url(field, value.as_deref().unwrap_or(default), allow_local)
        };
        Ok(Self {
            crtsh: resolve("sources.crtsh", &file.crtsh, DEFAULT_CRTSH)?,
            certspotter: resolve(
                "sources.certspotter",
                &file.certspotter,
                DEFAULT_CERTSPOTTER,
            )?,
            archive: resolve("sources.archive", &file.archive, DEFAULT_ARCHIVE)?,
            nvd: resolve("sources.nvd", &file.nvd, DEFAULT_NVD)?,
            osv: resolve("sources.osv", &file.osv, DEFAULT_OSV)?,
            kev: resolve("sources.kev", &file.kev, DEFAULT_KEV)?,
            epss: resolve("sources.epss", &file.epss, DEFAULT_EPSS)?,
            exploitdb: resolve("sources.exploitdb", &file.exploitdb, DEFAULT_EXPLOITDB)?,
            eol: resolve("sources.eol", &file.eol, DEFAULT_EOL)?,
            wpvulnerability: resolve(
                "sources.wpvulnerability",
                &file.wpvulnerability,
                DEFAULT_WPVULNERABILITY,
            )?,
            redhat: resolve("sources.redhat", &file.redhat, DEFAULT_REDHAT)?,
            allow_local,
        })
    }
}

fn parse_source_url(
    field: &'static str,
    value: &str,
    allow_local: bool,
) -> Result<Url, ConfigError> {
    let url = Url::parse(value).map_err(|error| ConfigError::InvalidValue {
        field,
        detail: error.to_string(),
    })?;
    let scheme_ok = url.scheme() == "https" || (allow_local && url.scheme() == "http");
    if !scheme_ok || url.host_str().is_none() {
        return Err(ConfigError::InvalidValue {
            field,
            detail: messages::SOURCE_URL_MUST_BE_HTTPS.to_owned(),
        });
    }
    Ok(url)
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub user_agent: String,
    pub cache_dir: PathBuf,
    pub nvd_api_key: Option<Secret>,
    pub allow_private: bool,
    pub insecure: bool,
    pub resolver: Option<SocketAddr>,
    pub target_limits: NetLimits,
    pub source_limits: NetLimits,
    pub throttle: ThrottleSettings,
    pub port_rate: Option<u32>,
    pub content: ContentSettings,
    pub subdomains: SubdomainSettings,
    pub sources: SourceEndpoints,
    pub parallel_hosts: usize,
    pub max_hosts: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanPlan {
    pub skip_subdomains: bool,
    pub skip_passive: bool,
    pub ports: Vec<u16>,
    pub skip_content: bool,
    pub skip_exposure: bool,
    pub skip_takeover: bool,
    pub offline: bool,
    pub allow_public_suffix: bool,
    pub wordlist: Option<PathBuf>,
    pub subdomain_wordlist: Option<PathBuf>,
    pub rules: Vec<PathBuf>,
    pub resume: Option<PathBuf>,
    pub session: Option<Credentials>,
    pub outputs: ReportOutputs,
    pub events: Option<crate::output::EventSink>,
}

impl ScanPlan {
    pub fn include_port(&mut self, port: Option<u16>) {
        if let Some(port) = port.filter(|_| !self.ports.is_empty())
            && let Err(index) = self.ports.binary_search(&port)
        {
            self.ports.insert(index, port);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReportOutputs {
    pub json: Option<PathBuf>,
    pub markdown: Option<PathBuf>,
    pub html: Option<PathBuf>,
    pub sarif: Option<PathBuf>,
    pub csv: Option<PathBuf>,
}

impl ReportOutputs {
    pub fn from_args(args: &OutputArgs, stem: &str) -> Result<Self, ConfigError> {
        let mut outputs = Self {
            json: args.json.clone(),
            markdown: args.markdown.clone(),
            html: args.html.clone(),
            sarif: args.sarif.clone(),
            csv: args.csv.clone(),
        };
        if let Some(directory) = &args.output_dir {
            fsio::ensure_dir(directory).map_err(|error| ConfigError::InvalidValue {
                field: "--output-dir",
                detail: error.to_string(),
            })?;
            outputs.fill_from_directory(directory, stem);
        }
        outputs.check()?;
        Ok(outputs)
    }

    fn named(&self) -> impl Iterator<Item = (&'static str, &Path)> {
        [
            ("--json", &self.json),
            ("--markdown", &self.markdown),
            ("--html", &self.html),
            ("--sarif", &self.sarif),
            ("--csv", &self.csv),
        ]
        .into_iter()
        .filter_map(|(field, path)| path.as_deref().map(|path| (field, path)))
    }

    fn check(&self) -> Result<(), ConfigError> {
        let mut seen: Vec<(&str, &Path)> = Vec::new();
        for (field, path) in self.named() {
            distinct(&seen, field, path)?;
            fsio::check_writable(path).map_err(|error| ConfigError::InvalidValue {
                field,
                detail: messages::output_unwritable(path, &error.to_string()),
            })?;
            seen.push((field, path));
        }
        Ok(())
    }

    pub fn fill_from_directory(&mut self, directory: &Path, stem: &str) {
        let path = |extension: &str| directory.join(format!("{stem}.{extension}"));
        self.json.get_or_insert_with(|| path("json"));
        self.markdown.get_or_insert_with(|| path("md"));
        self.html.get_or_insert_with(|| path("html"));
        self.sarif.get_or_insert_with(|| path("sarif"));
        self.csv.get_or_insert_with(|| path("csv"));
    }
}

fn distinct(seen: &[(&str, &Path)], field: &'static str, path: &Path) -> Result<(), ConfigError> {
    match seen
        .iter()
        .find(|(_, other)| fsio::same_file_target(other, path))
    {
        Some((other, _)) => Err(ConfigError::InvalidValue {
            field,
            detail: messages::output_same_file(path, other),
        }),
        None => Ok(()),
    }
}

pub fn default_user_agent() -> String {
    format!(
        "findjector/{} (+https://findjector.com)",
        env!("CARGO_PKG_VERSION")
    )
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn xdg_dir(variable: &str, fallback: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home_dir().map(|home| home.join(fallback)))
}

fn default_config_path() -> Option<PathBuf> {
    xdg_dir("XDG_CONFIG_HOME", ".config").map(|dir| dir.join("findjector").join("config.toml"))
}

fn default_cache_dir() -> Option<PathBuf> {
    xdg_dir("XDG_CACHE_HOME", ".cache").map(|dir| dir.join("findjector"))
}

fn load_file(explicit: Option<&Path>) -> Result<(FileConfig, Option<PathBuf>), ConfigError> {
    let path = match explicit {
        Some(path) => path.to_path_buf(),
        None => match default_config_path() {
            Some(path) if path.is_file() => path,
            _ => return Ok((FileConfig::default(), None)),
        },
    };
    let bytes =
        fsio::read_bounded(&path, CONFIG_FILE_LIMIT).map_err(|error| ConfigError::Read {
            path: path.clone(),
            detail: error.to_string(),
        })?;
    let text = String::from_utf8(bytes).map_err(|error| ConfigError::Parse {
        path: path.clone(),
        detail: error.to_string(),
    })?;
    let parsed: FileConfig = toml::from_str(&text).map_err(|error| ConfigError::Parse {
        path: path.clone(),
        detail: error.message().to_owned(),
    })?;
    Ok((parsed, Some(path)))
}

fn bounded<T: PartialOrd + Copy + fmt::Display>(
    field: &'static str,
    value: T,
    min: T,
    max: T,
) -> Result<T, ConfigError> {
    if value < min || value > max {
        return Err(ConfigError::InvalidValue {
            field,
            detail: messages::value_out_of_range(&min.to_string(), &max.to_string()),
        });
    }
    Ok(value)
}

pub fn parse_resolver(value: &str) -> Result<SocketAddr, ConfigError> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    value
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, DNS_PORT))
        .map_err(|_| ConfigError::InvalidValue {
            field: "resolver",
            detail: messages::RESOLVER_FORMAT.to_owned(),
        })
}

impl Settings {
    pub fn load(config_path: Option<&Path>) -> Result<Self, ConfigError> {
        let (file, loaded_path) = load_file(config_path)?;
        let mut warnings = Vec::new();

        let file_key = file.nvd_api_key.as_deref().and_then(Secret::new);
        if let Some(path) = &loaded_path
            && file_key.is_some()
            && fsio::is_readable_by_others(path)
        {
            warnings.push(messages::config_permissions_too_open(path));
        }
        let env_key = env::var(ENV_NVD_API_KEY)
            .ok()
            .and_then(|value| Secret::new(&value));

        let cache_dir = env::var_os(ENV_CACHE_DIR)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| file.cache_dir.clone())
            .or_else(default_cache_dir)
            .ok_or(ConfigError::NoHomeDirectory)?;

        let user_agent = match file.user_agent.as_deref().map(str::trim) {
            Some(agent)
                if !agent.is_empty() && agent.chars().all(|ch| (' '..='~').contains(&ch)) =>
            {
                agent.to_owned()
            }
            Some(_) => {
                return Err(ConfigError::InvalidValue {
                    field: "user_agent",
                    detail: messages::USER_AGENT_INVALID.to_owned(),
                });
            }
            None => default_user_agent(),
        };

        let mut content = ContentSettings::defaults();
        if let Some(depth) = file.scan.max_depth {
            content.max_depth = bounded("scan.max_depth", depth, 0, MAX_DEPTH_LIMIT)?;
        }
        if let Some(requests) = file.scan.max_requests_per_host {
            content.max_requests = bounded("scan.max_requests_per_host", requests, 1, 1_000_000)?;
        }
        if let Some(minutes) = file.scan.max_minutes_per_host {
            let minutes = bounded("scan.max_minutes_per_host", minutes, 1, 1_440)?;
            content.max_duration = Duration::from_secs(minutes.saturating_mul(60));
        }

        let throttle = ThrottleSettings {
            requests_per_second: bounded(
                "scan.rate",
                file.scan.rate.unwrap_or(DEFAULT_REQUESTS_PER_SECOND),
                1,
                MAX_REQUESTS_PER_SECOND,
            )?,
            max_concurrency: bounded(
                "scan.concurrency",
                file.scan.concurrency.unwrap_or(DEFAULT_HOST_CONCURRENCY),
                1,
                MAX_HOST_CONCURRENCY,
            )?,
        };

        Ok(Self {
            user_agent,
            cache_dir,
            nvd_api_key: env_key.or(file_key),
            allow_private: false,
            insecure: false,
            resolver: None,
            target_limits: NetLimits::for_targets(),
            source_limits: NetLimits::for_sources(),
            throttle,
            port_rate: file
                .scan
                .port_rate
                .map(|rate| bounded("scan.port_rate", rate, 1, MAX_REQUESTS_PER_SECOND))
                .transpose()?,
            content,
            subdomains: SubdomainSettings::defaults(),
            sources: SourceEndpoints::from_file(&file.sources)?,
            parallel_hosts: bounded(
                "scan.parallel_hosts",
                file.scan.parallel_hosts.unwrap_or(DEFAULT_PARALLEL_HOSTS),
                1,
                MAX_PARALLEL_HOSTS,
            )?,
            max_hosts: bounded(
                "scan.max_hosts",
                file.scan.max_hosts.unwrap_or(DEFAULT_MAX_HOSTS),
                1,
                10_000,
            )?,
            warnings,
        })
    }

    fn apply_profile(&mut self, profile: Profile) {
        let defaults = ContentSettings::defaults();
        let subdomain_defaults = SubdomainSettings::defaults();
        match profile {
            Profile::Standard => {
                self.content.max_requests = defaults.max_requests;
                self.content.max_duration = defaults.max_duration;
                self.content.max_archive_seeds = defaults.max_archive_seeds;
                self.subdomains = subdomain_defaults;
            }
            Profile::Quick => {
                self.content.max_requests = 150;
                self.content.max_duration = Duration::from_secs(120);
                self.content.max_archive_seeds = 50;
                self.subdomains = SubdomainSettings {
                    max_archive_urls: 500,
                    max_permutations: 0,
                    recursive_parents: 0,
                    discovery_rounds: 0,
                    ..subdomain_defaults
                };
            }
            Profile::Deep => {
                self.content.max_requests = 6_000;
                self.content.max_duration = Duration::from_secs(1_800);
                self.content.max_archive_seeds = 1_000;
                self.subdomains = SubdomainSettings {
                    max_candidates: 25_000,
                    certspotter_max_pages: 10,
                    max_archive_urls: 20_000,
                    max_permutations: 5_000,
                    recursive_parents: 25,
                    recursive_words: 200,
                    discovery_rounds: 5,
                    ..subdomain_defaults
                };
            }
        }
    }

    pub fn port_connections_per_second(&self) -> u32 {
        self.port_rate.unwrap_or_else(|| {
            self.throttle
                .requests_per_second
                .saturating_mul(PORT_CONNECTIONS_PER_REQUEST)
                .min(MAX_REQUESTS_PER_SECOND)
        })
    }

    pub fn apply_scan_args(&mut self, args: &ScanArgs) -> Result<ScanPlan, ConfigError> {
        if let Some(profile) = args.profile {
            self.apply_profile(profile);
        }
        self.allow_private = args.allow_private;
        self.insecure = args.insecure;
        if let Some(resolver) = &args.resolver {
            self.resolver = Some(parse_resolver(resolver)?);
        }
        if let Some(rate) = args.rate {
            self.throttle.requests_per_second =
                bounded("--rate", rate, 1, MAX_REQUESTS_PER_SECOND)?;
        }
        if let Some(rate) = args.port_rate {
            self.port_rate = Some(bounded("--port-rate", rate, 1, MAX_REQUESTS_PER_SECOND)?);
        }
        if let Some(concurrency) = args.concurrency {
            self.throttle.max_concurrency =
                bounded("--concurrency", concurrency, 1, MAX_HOST_CONCURRENCY)?;
        }
        if let Some(depth) = args.max_depth {
            self.content.max_depth = bounded("--max-depth", depth, 0, MAX_DEPTH_LIMIT)?;
        }
        if let Some(requests) = args.max_requests {
            self.content.max_requests = bounded("--max-requests", requests, 1, 1_000_000)?;
        }
        if let Some(minutes) = args.max_minutes {
            let minutes = bounded("--max-minutes", minutes, 1, 1_440)?;
            self.content.max_duration = Duration::from_secs(minutes.saturating_mul(60));
        }
        if let Some(hosts) = args.max_hosts {
            self.max_hosts = bounded("--max-hosts", hosts, 1, 10_000)?;
        }
        if let Some(parallel) = args.parallel_hosts {
            self.parallel_hosts = bounded("--parallel-hosts", parallel, 1, MAX_PARALLEL_HOSTS)?;
        }
        self.content.max_urls = self.content.max_urls.max(self.content.max_requests);
        let ports = match &args.ports {
            _ if args.no_ports => Vec::new(),
            Some(spec) => ports::parse(spec).map_err(|detail| ConfigError::InvalidValue {
                field: "--ports",
                detail,
            })?,
            None if args.profile == Some(Profile::Deep) => ports::extended(),
            None => ports::common(),
        };
        let session = Credentials::parse(&args.header, &args.cookie, &args.session_host)
            .map_err(|(field, detail)| ConfigError::InvalidValue { field, detail })?;
        let stem = format!(
            "findjector-{}",
            crate::sanitize::safe_file_component(args.target.as_deref().unwrap_or_default())
        );
        let outputs = ReportOutputs::from_args(&args.output, &stem)?;
        let mut files: Vec<(&str, &Path)> = outputs.named().collect();
        for (field, path) in [("--jsonl", &args.jsonl), ("--resume", &args.resume)] {
            if let Some(path) = path {
                distinct(&files, field, path)?;
                files.push((field, path));
            }
        }
        Ok(ScanPlan {
            skip_subdomains: args.no_subdomains,
            skip_passive: args.no_passive,
            ports,
            skip_content: args.no_content,
            skip_exposure: args.no_exposure,
            skip_takeover: args.no_takeover,
            offline: args.offline,
            allow_public_suffix: args.allow_public_suffix,
            wordlist: args.wordlist.clone(),
            subdomain_wordlist: args.subdomain_wordlist.clone(),
            rules: args.rules.clone(),
            resume: args.resume.clone(),
            session,
            outputs,
            events: None,
        })
    }

    pub fn apply_resolver(&mut self, resolver: Option<&str>) -> Result<(), ConfigError> {
        if let Some(resolver) = resolver {
            self.resolver = Some(parse_resolver(resolver)?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_output_never_contains_value() {
        let secret = Secret::new("very-secret-key").unwrap();
        assert!(!format!("{secret:?}").contains("very-secret-key"));
        assert_eq!(secret.expose(), "very-secret-key");
    }

    #[test]
    fn empty_secret_is_absent() {
        assert!(Secret::new("   ").is_none());
    }

    #[test]
    fn resolver_accepts_ip_with_or_without_port() {
        assert_eq!(parse_resolver("1.1.1.1").unwrap().port(), 53);
        assert_eq!(parse_resolver("127.0.0.1:5353").unwrap().port(), 5353);
        assert!(parse_resolver("dns.example.com").is_err());
    }

    #[test]
    fn the_port_rate_follows_the_request_rate_unless_it_is_set() {
        let rate = |request: Option<u32>, port: Option<u32>| {
            let mut args = ScanArgs::new("example.com");
            (args.rate, args.port_rate) = (request, port);
            let mut settings = Settings::load(None).unwrap();
            settings.port_rate = None;
            settings.throttle.requests_per_second = DEFAULT_REQUESTS_PER_SECOND;
            settings
                .apply_scan_args(&args)
                .map(|_| settings.port_connections_per_second())
        };
        assert_eq!(rate(None, None).unwrap(), 100);
        assert_eq!(rate(Some(2), None).unwrap(), 20);
        assert_eq!(rate(Some(900), None).unwrap(), 1_000);
        assert_eq!(rate(Some(2), Some(500)).unwrap(), 500);
        assert!(rate(None, Some(0)).is_err());
        assert!(rate(None, Some(1_001)).is_err());
    }

    #[test]
    fn the_port_list_follows_the_arguments_and_the_target() {
        let plan = |change: fn(&mut ScanArgs)| {
            let mut args = ScanArgs::new("example.com");
            change(&mut args);
            Settings::load(None).unwrap().apply_scan_args(&args)
        };
        let common = plan(|_| {}).unwrap().ports;
        assert!(common.contains(&22) && !common.contains(&7));
        let deep = plan(|args| args.profile = Some(Profile::Deep)).unwrap();
        assert!(deep.ports.contains(&7) && deep.ports.len() > common.len());
        let mut listed = plan(|args| args.ports = Some("22,80".to_owned())).unwrap();
        listed.include_port(Some(80));
        listed.include_port(None);
        assert_eq!(listed.ports, [22, 80]);
        listed.include_port(Some(8080));
        listed.include_port(Some(25));
        assert_eq!(listed.ports, [22, 25, 80, 8080]);
        let mut none = plan(|args| args.no_ports = true).unwrap();
        none.include_port(Some(8080));
        assert!(none.ports.is_empty());
        assert!(plan(|args| args.ports = Some("x".to_owned())).is_err());
    }

    #[test]
    fn unknown_config_keys_are_rejected() {
        let parsed: Result<FileConfig, _> = toml::from_str("unknown = 1");
        assert!(parsed.is_err());
    }

    #[test]
    fn source_urls_must_be_https_unless_local_sources_are_allowed() {
        assert!(parse_source_url("x", "http://127.0.0.1:1/", false).is_err());
        assert!(parse_source_url("x", "http://127.0.0.1:1/", true).is_ok());
        assert!(parse_source_url("x", "https://example.com/", false).is_ok());
        assert!(parse_source_url("x", "file:///etc/passwd", true).is_err());
    }

    #[test]
    fn output_directory_fills_only_missing_paths() {
        let mut outputs = ReportOutputs {
            json: Some(PathBuf::from("/tmp/custom.json")),
            ..ReportOutputs::default()
        };
        outputs.fill_from_directory(Path::new("/tmp/out"), "findjector-example.com");
        assert_eq!(outputs.json, Some(PathBuf::from("/tmp/custom.json")));
        assert_eq!(
            outputs.html,
            Some(PathBuf::from("/tmp/out/findjector-example.com.html"))
        );
    }

    #[test]
    fn default_source_urls_are_valid() {
        let sources = SourceEndpoints::from_file(&FileSources::default()).unwrap();
        assert_eq!(sources.all().len(), 11);
    }

    #[test]
    fn profiles_set_budgets_and_explicit_limits_win() {
        let mut settings = Settings::load(None).unwrap();
        let mut args = ScanArgs::new("example.com");
        args.profile = Some(Profile::Quick);
        settings.apply_scan_args(&args).unwrap();
        assert_eq!(settings.content.max_requests, 150);
        assert_eq!(settings.subdomains.discovery_rounds, 0);
        assert_eq!(settings.subdomains.max_permutations, 0);
        args.profile = Some(Profile::Deep);
        args.max_requests = Some(42);
        settings.apply_scan_args(&args).unwrap();
        assert_eq!(settings.content.max_requests, 42);
        assert_eq!(settings.subdomains.recursive_parents, 25);
        args.profile = Some(Profile::Standard);
        args.max_requests = None;
        settings.apply_scan_args(&args).unwrap();
        assert_eq!(settings.content.max_requests, DEFAULT_MAX_REQUESTS_PER_HOST);
        assert_eq!(
            settings.subdomains.discovery_rounds,
            SubdomainSettings::defaults().discovery_rounds
        );
    }
}
