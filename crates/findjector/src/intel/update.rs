use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use url::Url;

use crate::cancel::Cancel;
use crate::config::{Secret, Settings};
use crate::fingerprint::rules::RuleSet;
use crate::fingerprint::wordpress::ExtensionKind;
use crate::intel::cache::{self, CacheStore};
use crate::intel::cpe;
use crate::intel::distro::{Family, FeedRecord, PackageRecords};
use crate::intel::eol::EolResponse;
use crate::intel::epss;
use crate::intel::exploitdb;
use crate::intel::kev::KevCatalog;
use crate::intel::nvd::{NvdResponse, is_valid_cve_id};
use crate::intel::osv::{self, OsvPage, OsvResponse};
use crate::intel::redhat::{RedHatRecords, StateRecord};
use crate::intel::wpvuln::WpResponse;
use crate::messages;
use crate::net::dns::DnsResolver;
use crate::net::{ClientProfile, HttpClient, NetError};
use crate::report::model::Note;
use crate::scope::{AddressPolicy, Scope};

const NVD_PAGE: usize = 2000;
const NVD_MAX_PAGES: usize = 20;
const NVD_PAUSE_WITHOUT_KEY: Duration = Duration::from_millis(6_500);
const NVD_PAUSE_WITH_KEY: Duration = Duration::from_millis(700);
const NVD_BACKOFF: Duration = Duration::from_secs(35);
const NVD_RETRIES: usize = 2;
const OSV_MAX_PAGES: usize = 10;
const RED_HAT_ECOSYSTEM: &str = "Red Hat";
const RED_HAT_PAGE: usize = 1_000;
const RED_HAT_MAX_PAGES: usize = 10;
const RED_HAT_PAUSE: Duration = Duration::from_millis(500);
const MAX_WORDPRESS_LOOKUPS: usize = 1_000;
const MAX_WORDPRESS_FAILURES: usize = 3;
const OSV_PAUSE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Kev,
    Epss,
    ExploitDb,
    Eol,
    Nvd,
    Osv,
}

impl Source {
    pub const ALL: [Self; 6] = [
        Self::Kev,
        Self::Epss,
        Self::ExploitDb,
        Self::Eol,
        Self::Nvd,
        Self::Osv,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Kev => "kev",
            Self::Epss => "epss",
            Self::ExploitDb => "exploitdb",
            Self::Eol => "eol",
            Self::Nvd => "nvd",
            Self::Osv => "osv",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|source| source.name().eq_ignore_ascii_case(text.trim()))
    }
}

pub struct UpdateOptions {
    pub force: bool,
    pub sources: BTreeSet<Source>,
    pub nvd_products: Vec<(String, String)>,
    pub osv_packages: Vec<(String, String)>,
    pub eol_slugs: Vec<String>,
}

impl UpdateOptions {
    pub fn everything(rules: &RuleSet, force: bool) -> Self {
        Self {
            force,
            sources: Source::ALL.into_iter().collect(),
            nvd_products: catalog_cpes(rules),
            osv_packages: catalog_osv(rules),
            eol_slugs: catalog_eol_slugs(rules),
        }
    }
}

pub struct UpdateReport {
    pub messages: Vec<String>,
    pub failures: usize,
}

pub fn catalog_cpes(rules: &RuleSet) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    rules
        .products
        .iter()
        .flat_map(|product| product.cpes.iter().cloned())
        .filter(|pair| seen.insert(pair.clone()))
        .collect()
}

pub fn catalog_osv(rules: &RuleSet) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    rules
        .products
        .iter()
        .flat_map(|product| product.osv.iter().cloned())
        .filter(|pair| seen.insert(pair.clone()))
        .collect()
}

pub fn catalog_eol_slugs(rules: &RuleSet) -> Vec<String> {
    let mut seen = BTreeSet::new();
    rules
        .products
        .iter()
        .filter_map(|product| product.eol.clone())
        .filter(|slug| seen.insert(slug.clone()))
        .collect()
}

pub fn source_client(settings: &Settings) -> Result<HttpClient, NetError> {
    let scope = Scope::for_endpoints(&settings.sources.all());
    let policy = AddressPolicy::new(settings.sources.allow_local);
    let resolver = Arc::new(
        DnsResolver::new(settings.resolver).map_err(|error| NetError::Setup(error.to_string()))?,
    );
    HttpClient::new(
        ClientProfile {
            scope,
            policy,
            limits: settings.source_limits.clone(),
            throttle: settings.throttle.clone(),
            user_agent: settings.user_agent.clone(),
            insecure_tls: false,
            require_https: !settings.sources.allow_local,
            allow_post: true,
        },
        resolver,
    )
}

async fn fetch(client: &HttpClient, url: &Url) -> Result<Vec<u8>, NetError> {
    let trail = client.get_following(url).await?;
    if let Some(stop) = trail.stopped {
        return Err(NetError::Protocol(messages::source_redirect_stopped(
            &format!("{stop:?}"),
        )));
    }
    if trail.response.truncated {
        return Err(NetError::Protocol(
            messages::SOURCE_RESPONSE_TOO_LARGE.to_owned(),
        ));
    }
    if trail.response.status != 200 {
        return Err(NetError::Protocol(messages::source_http_status(
            trail.response.status,
        )));
    }
    Ok(trail.response.body)
}

fn parse_error(error: &impl std::fmt::Display) -> NetError {
    NetError::Protocol(error.to_string())
}

fn io_error(error: &std::io::Error) -> NetError {
    NetError::Setup(error.to_string())
}

async fn update_kev(
    client: &HttpClient,
    settings: &Settings,
    store: &mut CacheStore,
) -> Result<usize, NetError> {
    let bytes = fetch(client, &settings.sources.kev).await?;
    let catalog: KevCatalog =
        serde_json::from_slice(&bytes).map_err(|error| parse_error(&error))?;
    let count = catalog
        .vulnerabilities
        .iter()
        .filter(|entry| is_valid_cve_id(&entry.cve_id))
        .count();
    if count == 0 {
        return Err(NetError::Protocol(messages::SOURCE_EMPTY.to_owned()));
    }
    store
        .write_file("kev", "catalog.json", &bytes)
        .map_err(|error| io_error(&error))?;
    store
        .record_source("kev", count)
        .map_err(|error| io_error(&error))?;
    Ok(count)
}

async fn update_epss(
    client: &HttpClient,
    settings: &Settings,
    store: &mut CacheStore,
) -> Result<usize, NetError> {
    let bytes = fetch(client, &settings.sources.epss).await?;
    let table = epss::load_gz(&bytes).map_err(|error| parse_error(&error))?;
    let count = table.scores.len();
    if count == 0 {
        return Err(NetError::Protocol(messages::SOURCE_EMPTY.to_owned()));
    }
    store
        .write_file("epss", "scores.csv.gz", &bytes)
        .map_err(|error| io_error(&error))?;
    store
        .record_source("epss", count)
        .map_err(|error| io_error(&error))?;
    Ok(count)
}

async fn update_exploitdb(
    client: &HttpClient,
    settings: &Settings,
    store: &mut CacheStore,
) -> Result<usize, NetError> {
    let bytes = fetch(client, &settings.sources.exploitdb).await?;
    let index = exploitdb::load_csv(&bytes).map_err(NetError::Protocol)?;
    let count = index.by_cve.len();
    if count == 0 {
        return Err(NetError::Protocol(messages::SOURCE_EMPTY.to_owned()));
    }
    store
        .write_file("exploitdb", "files_exploits.csv", &bytes)
        .map_err(|error| io_error(&error))?;
    store
        .record_source("exploitdb", count)
        .map_err(|error| io_error(&error))?;
    Ok(count)
}

pub async fn update_eol_slug(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    slug: &str,
) -> Result<usize, NetError> {
    let url = settings
        .sources
        .eol
        .join(slug)
        .map_err(|error| NetError::Setup(error.to_string()))?;
    let bytes = fetch(client, &url).await?;
    let parsed: EolResponse =
        serde_json::from_slice(&bytes).map_err(|error| parse_error(&error))?;
    store
        .write_file("eol", &cache::eol_file_name(slug), &bytes)
        .map_err(|error| io_error(&error))?;
    Ok(parsed.result.releases.len())
}

fn nvd_page_url(base: &Url, vendor: &str, product: &str, start: usize) -> Url {
    let mut url = base.clone();
    url.query_pairs_mut()
        .clear()
        .append_pair(
            "virtualMatchString",
            &cpe::product_match_string(vendor, product),
        )
        .append_pair("resultsPerPage", &NVD_PAGE.to_string())
        .append_pair("startIndex", &start.to_string());
    url
}

async fn nvd_page(
    client: &HttpClient,
    url: &Url,
    api_key: Option<&Secret>,
    retries: usize,
) -> Result<NvdResponse, NetError> {
    let mut attempt = 0_usize;
    loop {
        let response = match api_key {
            Some(key) => {
                client
                    .get_with_headers(url, &[("apiKey", key.expose())])
                    .await?
            }
            None => client.get(url).await?,
        };
        match response.status {
            200 => {
                if response.truncated {
                    return Err(NetError::Protocol(
                        messages::SOURCE_RESPONSE_TOO_LARGE.to_owned(),
                    ));
                }
                return serde_json::from_slice(&response.body).map_err(|error| parse_error(&error));
            }
            403 | 429 | 503 if attempt < retries => {
                attempt = attempt.saturating_add(1);
                client.pause(NVD_BACKOFF).await?;
            }
            status => return Err(NetError::Protocol(messages::source_http_status(status))),
        }
    }
}

pub async fn update_nvd_product(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    vendor: &str,
    product: &str,
    retries: usize,
) -> Result<usize, NetError> {
    let pause = if settings.nvd_api_key.is_some() {
        NVD_PAUSE_WITH_KEY
    } else {
        NVD_PAUSE_WITHOUT_KEY
    };
    let mut collected = Vec::new();
    let mut start = 0_usize;
    let mut expected = 0_usize;
    for _ in 0..NVD_MAX_PAGES {
        let url = nvd_page_url(&settings.sources.nvd, vendor, product, start);
        let page = nvd_page(client, &url, settings.nvd_api_key.as_ref(), retries).await?;
        let received = page.vulnerabilities.len();
        expected = page.total_results;
        collected.extend(page.vulnerabilities);
        start = start.saturating_add(received);
        client.pause(pause).await?;
        if received == 0 || start >= expected {
            break;
        }
    }
    if start < expected {
        return Err(NetError::Protocol(messages::nvd_incomplete(
            start, expected,
        )));
    }
    let count = collected.len();
    let payload = NvdResponse {
        vulnerabilities: collected,
        total_results: count,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|error| parse_error(&error))?;
    store
        .write_file("nvd", &cache::nvd_file_name(vendor, product), &bytes)
        .map_err(|error| io_error(&error))?;
    Ok(count)
}

async fn osv_records<T: DeserializeOwned>(
    client: &HttpClient,
    settings: &Settings,
    ecosystem: &str,
    package: &str,
) -> Result<Vec<T>, NetError> {
    let mut collected = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..OSV_MAX_PAGES {
        let body = osv::query_body(ecosystem, package, token.as_deref());
        let response = client.post_json(&settings.sources.osv, body).await?;
        if response.status != 200 {
            return Err(NetError::Protocol(messages::source_http_status(
                response.status,
            )));
        }
        if response.truncated {
            return Err(NetError::Protocol(
                messages::SOURCE_RESPONSE_TOO_LARGE.to_owned(),
            ));
        }
        let page: OsvPage<T> =
            serde_json::from_slice(&response.body).map_err(|error| parse_error(&error))?;
        collected.extend(page.vulns);
        match page
            .next_page_token
            .filter(|next| !next.is_empty() && next.len() <= 512)
        {
            Some(next) => token = Some(next),
            None => return Ok(collected),
        }
        client.pause(OSV_PAUSE).await?;
    }
    Err(NetError::Protocol(messages::osv_incomplete(OSV_MAX_PAGES)))
}

pub async fn update_osv_package(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    ecosystem: &str,
    package: &str,
) -> Result<usize, NetError> {
    let payload = OsvResponse {
        vulns: osv_records(client, settings, ecosystem, package).await?,
        next_page_token: None,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|error| parse_error(&error))?;
    store
        .write_file("osv", &cache::osv_file_name(ecosystem, package), &bytes)
        .map_err(|error| io_error(&error))?;
    Ok(payload.vulns.len())
}

fn red_hat_page_url(base: &Url, package: &str, page: usize) -> Url {
    let mut url = base.clone();
    url.query_pairs_mut()
        .append_pair("package", package)
        .append_pair("include_package_state", "true")
        .append_pair("per_page", &RED_HAT_PAGE.to_string())
        .append_pair("page", &page.to_string());
    url
}

async fn red_hat_states(
    client: &HttpClient,
    settings: &Settings,
    package: &str,
) -> Result<Vec<StateRecord>, NetError> {
    let mut collected = Vec::new();
    for page in 1..=RED_HAT_MAX_PAGES {
        let url = red_hat_page_url(&settings.sources.redhat, package, page);
        let records: Vec<StateRecord> = serde_json::from_slice(&fetch(client, &url).await?)
            .map_err(|error| parse_error(&error))?;
        let received = records.len();
        collected.extend(records);
        if received < RED_HAT_PAGE {
            return Ok(collected);
        }
        client.pause(RED_HAT_PAUSE).await?;
    }
    Err(NetError::Protocol(messages::red_hat_incomplete(
        RED_HAT_MAX_PAGES,
    )))
}

pub async fn update_distribution_package(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    family: Family,
    package: &str,
) -> Result<usize, NetError> {
    let encoded = if family == Family::RedHat {
        let states = red_hat_states(client, settings, package).await?;
        let advisories: Vec<FeedRecord> =
            osv_records(client, settings, RED_HAT_ECOSYSTEM, package).await?;
        let records = RedHatRecords::build(package, &states, &advisories);
        serde_json::to_vec(&records).map(|bytes| (bytes, records.cves.len()))
    } else {
        let feed: Vec<FeedRecord> = osv_records(client, settings, family.name(), package).await?;
        let records = PackageRecords::build(family, package, &feed);
        serde_json::to_vec(&records).map(|bytes| (bytes, records.cves.len()))
    };
    let (bytes, count) = encoded.map_err(|error| parse_error(&error))?;
    store
        .write_file(
            cache::DISTRIBUTION,
            &cache::osv_file_name(family.name(), package),
            &bytes,
        )
        .map_err(|error| io_error(&error))?;
    Ok(count)
}

pub async fn update_wordpress_extension(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    kind: ExtensionKind,
    slug: &str,
) -> Result<usize, NetError> {
    let mut url = settings.sources.wpvulnerability.clone();
    url.path_segments_mut()
        .map_err(|()| NetError::Protocol(messages::SOURCE_URL_MUST_BE_HTTPS.to_owned()))?
        .pop_if_empty()
        .extend([kind.name(), slug, ""]);
    let bytes = fetch(client, &url).await?;
    let parsed: WpResponse = serde_json::from_slice(&bytes).map_err(|error| parse_error(&error))?;
    let extension = parsed
        .data
        .as_ref()
        .filter(|data| parsed.error.as_deref() == Some("0") && data.slug() == Some(slug))
        .ok_or_else(|| NetError::Protocol(messages::SOURCE_UNEXPECTED_RESPONSE.to_owned()))?;
    let count = extension.vulnerability.as_ref().map_or(0, Vec::len);
    let stored = serde_json::to_vec(&parsed).map_err(|error| parse_error(&error))?;
    store
        .write_file(
            cache::WPVULNERABILITY,
            &cache::wordpress_file_name(kind.name(), slug),
            &stored,
        )
        .map_err(|error| io_error(&error))?;
    Ok(count)
}

pub async fn run_update(
    settings: &Settings,
    options: &UpdateOptions,
    progress: &(dyn Fn(&str) + Sync),
) -> Result<UpdateReport, NetError> {
    let mut store =
        CacheStore::open(settings.cache_dir.clone()).map_err(|error| io_error(&error))?;
    let client = source_client(settings)?;
    let mut lines = Vec::new();
    let mut failures = 0_usize;
    let mut report = |line: String, failed: bool, lines: &mut Vec<String>| {
        progress(&line);
        if failed {
            failures = failures.saturating_add(1);
        }
        lines.push(line);
    };
    for source in &options.sources {
        let name = source.name();
        match source {
            Source::Kev | Source::Epss | Source::ExploitDb => {
                if !options.force && !store.needs_refresh(name) {
                    report(messages::update_source_fresh(name), false, &mut lines);
                    continue;
                }
                let result = match source {
                    Source::Kev => update_kev(&client, settings, &mut store).await,
                    Source::Epss => update_epss(&client, settings, &mut store).await,
                    _ => update_exploitdb(&client, settings, &mut store).await,
                };
                match result {
                    Ok(count) => report(messages::update_source_ok(name, count), false, &mut lines),
                    Err(error) => report(
                        messages::update_source_failed(name, &error.to_string()),
                        true,
                        &mut lines,
                    ),
                }
            }
            Source::Eol => {
                let mut total = 0_usize;
                for slug in &options.eol_slugs {
                    if !options.force && store.is_fresh("eol", &cache::eol_file_name(slug)) {
                        continue;
                    }
                    match update_eol_slug(&client, settings, &store, slug).await {
                        Ok(count) => total = total.saturating_add(count),
                        Err(error) => report(
                            messages::update_source_failed(
                                &format!("eol/{slug}"),
                                &error.to_string(),
                            ),
                            true,
                            &mut lines,
                        ),
                    }
                }
                let files = store.file_count("eol");
                store
                    .record_source("eol", files)
                    .map_err(|error| io_error(&error))?;
                report(messages::update_source_ok("eol", total), false, &mut lines);
            }
            Source::Nvd => {
                let mut total = 0_usize;
                let count = options.nvd_products.len();
                for (position, (vendor, product)) in options.nvd_products.iter().enumerate() {
                    let file = cache::nvd_file_name(vendor, product);
                    if !options.force && store.is_fresh("nvd", &file) {
                        continue;
                    }
                    progress(&messages::update_nvd_progress(
                        position.saturating_add(1),
                        count,
                        vendor,
                        product,
                    ));
                    match update_nvd_product(
                        &client,
                        settings,
                        &store,
                        vendor,
                        product,
                        NVD_RETRIES,
                    )
                    .await
                    {
                        Ok(found) => total = total.saturating_add(found),
                        Err(error) => report(
                            messages::update_source_failed(
                                &format!("nvd/{vendor}:{product}"),
                                &error.to_string(),
                            ),
                            true,
                            &mut lines,
                        ),
                    }
                }
                let files = store.file_count("nvd");
                store
                    .record_source("nvd", files)
                    .map_err(|error| io_error(&error))?;
                report(messages::update_source_ok("nvd", total), false, &mut lines);
            }
            Source::Osv => {
                let mut total = 0_usize;
                for (ecosystem, package) in &options.osv_packages {
                    let file = cache::osv_file_name(ecosystem, package);
                    if !options.force && store.is_fresh("osv", &file) {
                        continue;
                    }
                    match update_osv_package(&client, settings, &store, ecosystem, package).await {
                        Ok(found) => total = total.saturating_add(found),
                        Err(error) => report(
                            messages::update_source_failed(
                                &format!("osv/{ecosystem}:{package}"),
                                &error.to_string(),
                            ),
                            true,
                            &mut lines,
                        ),
                    }
                }
                let files = store.file_count("osv");
                store
                    .record_source("osv", files)
                    .map_err(|error| io_error(&error))?;
                report(messages::update_source_ok("osv", total), false, &mut lines);
            }
        }
    }
    Ok(UpdateReport {
        messages: lines,
        failures,
    })
}

#[derive(Debug, Default)]
pub struct RefreshPlan {
    pub feeds: Vec<Source>,
    pub nvd_products: Vec<(String, String)>,
    pub osv_packages: Vec<(String, String)>,
    pub eol_slugs: Vec<String>,
    pub wordpress: Vec<(ExtensionKind, String)>,
    pub distribution: Vec<(Family, String)>,
}

impl RefreshPlan {
    pub fn is_empty(&self) -> bool {
        self.feeds.is_empty()
            && self.nvd_products.is_empty()
            && self.osv_packages.is_empty()
            && self.eol_slugs.is_empty()
            && self.wordpress.is_empty()
            && self.distribution.is_empty()
    }
}

fn refresh_failed(source: &str, error: &NetError) -> Note {
    Note::warning(
        "intel",
        &messages::update_source_failed(source, &error.to_string()),
    )
}

async fn refresh_feeds(
    client: &HttpClient,
    settings: &Settings,
    store: &mut CacheStore,
    feeds: &[Source],
    cancel: &Cancel,
) -> Vec<Note> {
    let mut notes = Vec::new();
    for feed in feeds {
        if cancel.is_cancelled() {
            break;
        }
        let result = match feed {
            Source::Kev => update_kev(client, settings, store).await,
            Source::Epss => update_epss(client, settings, store).await,
            Source::ExploitDb => update_exploitdb(client, settings, store).await,
            Source::Eol | Source::Nvd | Source::Osv => continue,
        };
        notes.push(match result {
            Ok(count) => Note::info("intel", &messages::update_source_ok(feed.name(), count)),
            Err(error) => refresh_failed(feed.name(), &error),
        });
    }
    notes
}

async fn refresh_nvd(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    products: &[(String, String)],
    cancel: &Cancel,
) -> Vec<Note> {
    let mut notes = Vec::new();
    let mut source_failed = false;
    for (vendor, product) in products {
        if cancel.is_cancelled() {
            break;
        }
        let cached = store.has_file("nvd", &cache::nvd_file_name(vendor, product));
        if cached && source_failed {
            continue;
        }
        let retries = if cached { 0 } else { NVD_RETRIES };
        match update_nvd_product(client, settings, store, vendor, product, retries).await {
            Ok(_) => notes.push(Note::info(
                "intel",
                &messages::nvd_fetched_on_demand(vendor, product),
            )),
            Err(error) => {
                source_failed = true;
                notes.push(refresh_failed(&format!("nvd/{vendor}:{product}"), &error));
            }
        }
    }
    notes
}

async fn refresh_wordpress(
    client: &HttpClient,
    settings: &Settings,
    store: &CacheStore,
    extensions: &[(ExtensionKind, String)],
    cancel: &Cancel,
) -> Vec<Note> {
    let mut notes = Vec::new();
    let mut failures = 0_usize;
    if extensions.len() > MAX_WORDPRESS_LOOKUPS {
        notes.push(Note::warning(
            "intel",
            &messages::wordpress_lookups_capped(MAX_WORDPRESS_LOOKUPS, extensions.len()),
        ));
    }
    for (kind, slug) in extensions.iter().take(MAX_WORDPRESS_LOOKUPS) {
        if cancel.is_cancelled() || failures >= MAX_WORDPRESS_FAILURES {
            break;
        }
        match update_wordpress_extension(client, settings, store, *kind, slug).await {
            Ok(_) => notes.push(Note::info(
                "intel",
                &messages::wordpress_fetched_on_demand(kind.name(), slug),
            )),
            Err(error) => {
                notes.push(refresh_failed(
                    &format!("{}/{}:{slug}", cache::WPVULNERABILITY, kind.name()),
                    &error,
                ));
                failures = failures.saturating_add(1);
            }
        }
    }
    notes
}

pub async fn refresh_for_scan(
    settings: &Settings,
    plan: &RefreshPlan,
    cancel: &Cancel,
) -> Vec<Note> {
    let mut store = match CacheStore::open(settings.cache_dir.clone()) {
        Ok(store) => store,
        Err(error) => {
            return vec![Note::warning(
                "intel",
                &messages::intel_cache_unreadable(&error.to_string()),
            )];
        }
    };
    let client = match source_client(settings) {
        Ok(client) => client.with_cancel(cancel.clone()),
        Err(error) => return vec![Note::warning("intel", &error.to_string())],
    };
    let mut notes = refresh_feeds(&client, settings, &mut store, &plan.feeds, cancel).await;
    for slug in &plan.eol_slugs {
        if cancel.is_cancelled() {
            return notes;
        }
        if let Err(error) = update_eol_slug(&client, settings, &store, slug).await {
            notes.push(refresh_failed(&format!("eol/{slug}"), &error));
        }
    }
    notes.extend(refresh_nvd(&client, settings, &store, &plan.nvd_products, cancel).await);
    for (ecosystem, package) in &plan.osv_packages {
        if cancel.is_cancelled() {
            return notes;
        }
        notes.push(
            match update_osv_package(&client, settings, &store, ecosystem, package).await {
                Ok(_) => Note::info(
                    "intel",
                    &messages::osv_fetched_on_demand(ecosystem, package),
                ),
                Err(error) => refresh_failed(&format!("osv/{ecosystem}:{package}"), &error),
            },
        );
    }
    for (family, package) in &plan.distribution {
        if cancel.is_cancelled() {
            return notes;
        }
        notes.push(
            match update_distribution_package(&client, settings, &store, *family, package).await {
                Ok(_) => Note::info(
                    "intel",
                    &messages::distribution_fetched_on_demand(family.name(), package),
                ),
                Err(error) => refresh_failed(
                    &format!("{}/{}:{package}", cache::DISTRIBUTION, family.name()),
                    &error,
                ),
            },
        );
    }
    notes.extend(refresh_wordpress(&client, settings, &store, &plan.wordpress, cancel).await);
    for (name, requested) in [
        (cache::WPVULNERABILITY, !plan.wordpress.is_empty()),
        (cache::DISTRIBUTION, !plan.distribution.is_empty()),
        ("eol", !plan.eol_slugs.is_empty()),
        ("nvd", !plan.nvd_products.is_empty()),
        ("osv", !plan.osv_packages.is_empty()),
    ] {
        let files = store.file_count(name);
        if requested
            && files > 0
            && let Err(error) = store.record_source(name, files)
        {
            notes.push(refresh_failed(name, &io_error(&error)));
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::rules;
    use crate::report::model::NoteLevel;

    #[test]
    fn nvd_query_escapes_cpe_characters() {
        let base = Url::parse("https://services.nvd.nist.gov/rest/json/cves/2.0").unwrap();
        let url = nvd_page_url(&base, "joomla", "joomla!", 2000);
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        assert!(pairs.contains(&(
            "virtualMatchString".to_owned(),
            "cpe:2.3:a:joomla:joomla\\!".to_owned()
        )));
        assert!(pairs.contains(&("startIndex".to_owned(), "2000".to_owned())));
    }

    #[test]
    fn catalog_lists_are_deduplicated() {
        let rules = rules::builtin().unwrap();
        let cpes = catalog_cpes(&rules);
        let unique: BTreeSet<_> = cpes.iter().collect();
        assert_eq!(unique.len(), cpes.len());
        assert!(cpes.contains(&("php".to_owned(), "php".to_owned())));
        assert!(catalog_eol_slugs(&rules).contains(&"php".to_owned()));
    }

    #[test]
    fn source_names_round_trip() {
        for source in Source::ALL {
            assert_eq!(Source::parse(source.name()), Some(source));
        }
        assert_eq!(Source::parse("NVD"), Some(Source::Nvd));
        assert!(Source::parse("other").is_none());
    }

    async fn serve(
        routes: Vec<(&'static str, u16, Vec<u8>)>,
    ) -> (Url, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 8_192];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                log.lock().unwrap().push(path.clone());
                let (status, body) = routes
                    .iter()
                    .find(|(prefix, _, _)| path.starts_with(prefix))
                    .map_or((404, Vec::new()), |(_, status, body)| {
                        (*status, body.clone())
                    });
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });
        (base, seen)
    }

    fn local_settings(base: &Url) -> Settings {
        let mut settings = Settings::load(None).unwrap();
        settings.cache_dir =
            std::env::temp_dir().join(format!("findjector-refresh-{}", fastrand::u64(..)));
        settings.nvd_api_key = Secret::new("test");
        settings.sources.allow_local = true;
        settings.sources.kev = base.join("kev").unwrap();
        settings.sources.nvd = base.join("nvd").unwrap();
        settings
    }

    #[tokio::test]
    async fn a_scan_downloads_the_feeds_it_needs() {
        let kev = br#"{"vulnerabilities":[{"cveID":"CVE-2024-4577","dateAdded":"2024-06-12"}]}"#;
        let nvd = br#"{"totalResults":0,"vulnerabilities":[]}"#;
        let (base, _) = serve(vec![
            ("/kev", 200, kev.to_vec()),
            ("/nvd", 200, nvd.to_vec()),
        ])
        .await;
        let settings = local_settings(&base);
        let plan = RefreshPlan {
            feeds: vec![Source::Kev],
            nvd_products: vec![("php".to_owned(), "php".to_owned())],
            ..RefreshPlan::default()
        };
        let notes = refresh_for_scan(&settings, &plan, &Cancel::new()).await;
        assert!(
            notes.iter().all(|note| note.level == NoteLevel::Info),
            "{notes:?}"
        );
        let store = CacheStore::open(settings.cache_dir.clone()).unwrap();
        assert!(!store.needs_refresh("kev"));
        assert!(!store.needs_refresh("nvd"));
        assert!(store.is_fresh("nvd", &cache::nvd_file_name("php", "php")));
        let _ = std::fs::remove_dir_all(settings.cache_dir);
    }

    #[tokio::test]
    async fn package_records_are_stored_in_reduced_form() {
        let page = br#"{"vulns":[{"id":"UBUNTU-CVE-2024-0001","published":"2024-01-01T00:00:00Z","details":"long text","affected":[
            {"package":{"name":"apache2","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.4.52-1ubuntu4.9"}]}],"versions":["2.4.52-1ubuntu4"]}
        ]}]}"#;
        let (base, seen) = serve(vec![("/osv", 200, page.to_vec())]).await;
        let mut settings = local_settings(&base);
        settings.sources.osv = base.join("osv").unwrap();
        let plan = RefreshPlan {
            distribution: vec![
                (Family::Ubuntu, "apache2".to_owned()),
                (Family::Ubuntu, "nginx".to_owned()),
            ],
            ..RefreshPlan::default()
        };
        assert!(!plan.is_empty());
        let notes = refresh_for_scan(&settings, &plan, &Cancel::new()).await;
        assert!(
            notes.iter().all(|note| note.level == NoteLevel::Info),
            "{notes:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
        let store = CacheStore::open(settings.cache_dir.clone()).unwrap();
        assert!(!store.needs_refresh(cache::DISTRIBUTION));
        let read = |package: &str| {
            let bytes = store
                .read_source(
                    cache::DISTRIBUTION,
                    &cache::osv_file_name("Ubuntu", package),
                )
                .unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("long text"));
            serde_json::from_slice::<PackageRecords>(&bytes).unwrap()
        };
        assert_eq!(read("apache2").cves.len(), 1);
        assert!(read("nginx").releases.is_empty());
        let _ = std::fs::remove_dir_all(settings.cache_dir);
    }

    #[tokio::test]
    async fn wordpress_records_are_cached_only_for_the_requested_slug() {
        let good = br#"{"error":0,"data":{"name":"Demo","plugin":"demo","vulnerability":null}}"#;
        let other = br#"{"error":0,"data":{"name":"Demo","plugin":"other","vulnerability":null}}"#;
        let (base, seen) = serve(vec![
            ("/plugin/demo/", 200, good.to_vec()),
            ("/plugin/", 200, other.to_vec()),
        ])
        .await;
        let mut settings = local_settings(&base);
        settings.sources.wpvulnerability = base.clone();
        let slugs = ["a", "b", "demo", "c", "d"];
        let plan = RefreshPlan {
            wordpress: slugs
                .iter()
                .map(|slug| (ExtensionKind::Plugin, (*slug).to_owned()))
                .collect(),
            ..RefreshPlan::default()
        };
        let notes = refresh_for_scan(&settings, &plan, &Cancel::new()).await;
        let warnings = notes
            .iter()
            .filter(|note| note.level == NoteLevel::Warning)
            .count();
        assert_eq!(warnings, MAX_WORDPRESS_FAILURES);
        assert_eq!(seen.lock().unwrap().len(), 4);
        let store = CacheStore::open(settings.cache_dir.clone()).unwrap();
        let cached = |slug: &str| {
            store.has_file(
                cache::WPVULNERABILITY,
                &cache::wordpress_file_name("plugin", slug),
            )
        };
        assert!(cached("demo"));
        assert!(!cached("a"));
        let _ = std::fs::remove_dir_all(settings.cache_dir);
    }

    #[tokio::test]
    async fn a_failing_source_keeps_the_cache_and_is_reported_once() {
        let (base, seen) = serve(vec![("/nvd", 503, Vec::new())]).await;
        let settings = local_settings(&base);
        let store = CacheStore::open(settings.cache_dir.clone()).unwrap();
        let products = vec![
            ("php".to_owned(), "php".to_owned()),
            ("f5".to_owned(), "nginx".to_owned()),
        ];
        for (vendor, product) in &products {
            store
                .write_file("nvd", &cache::nvd_file_name(vendor, product), b"cached")
                .unwrap();
        }
        let plan = RefreshPlan {
            nvd_products: products,
            ..RefreshPlan::default()
        };
        let notes = refresh_for_scan(&settings, &plan, &Cancel::new()).await;
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].level, NoteLevel::Warning);
        let requests = seen.lock().unwrap().clone();
        assert!(!requests.is_empty());
        assert!(
            requests.iter().all(|path| !path.contains("nginx")),
            "{requests:?}"
        );
        assert_eq!(
            store.read_source("nvd", "php__php.json").unwrap(),
            b"cached"
        );
        let _ = std::fs::remove_dir_all(settings.cache_dir);
    }
}
