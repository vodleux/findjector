use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::task::JoinSet;
use url::Url;

use crate::cancel::Cancel;
use crate::clock;
use crate::config::{ContentSettings, ReportOutputs, ScanPlan, Settings};
use crate::discovery::content;
use crate::discovery::content::{ExploreOutcome, ExploreRequest};
use crate::discovery::probe::{self, LiveOrigin};
use crate::discovery::subdomain::{self, PassiveSources, SubdomainRequest};
use crate::discovery::wordlist::{Wordlist, WordlistKind, load as load_wordlist};
use crate::exposure;
use crate::fingerprint::rules::{self, RuleSet};
use crate::fingerprint::{self, Collector, wordpress};
use crate::intel::Assessment;
use crate::intel::IntelStore;
use crate::intel::cache;
use crate::intel::distro;
use crate::intel::update::{self, RefreshPlan, Source, refresh_for_scan};
use crate::messages;
use crate::net::dns::DnsResolver;
use crate::net::{ClientProfile, HttpClient, HttpResponse, NetError};
use crate::output::Console;
use crate::report::model::{
    Confidence, HostReport, IntelSourceStatus, Note, ScanReport, SettingsSummary, SubdomainSection,
    SubdomainSource, Summary, Technology, ToolInfo,
};
use crate::report::{self, compute_summary};
use crate::sanitize::SafeText;
use crate::scope::{self, AddressPolicy, Scope, Target};
use crate::state::{self, Checkpoint, Loaded};
use crate::takeover;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_INTERRUPTED: i32 = 130;
const MAX_PROBE_NOTES: usize = 20;
const MAX_LANDING_BYTES: usize = 64 * 1024;

type ReportWriter = fn(&std::path::Path, &ScanReport) -> std::io::Result<()>;

pub struct ScanOutcome {
    pub report: ScanReport,
    pub exit_code: i32,
}

struct HostJob {
    client: Arc<HttpClient>,
    live: LiveOrigin,
    addresses: Vec<IpAddr>,
    settings: ContentSettings,
    concurrency: usize,
    words: Arc<Vec<String>>,
    rules: Arc<RuleSet>,
    skip_content: bool,
    skip_exposure: bool,
    entry: Option<Url>,
    seeds: Vec<Url>,
    cancel: Cancel,
}

pub(crate) fn tool_info() -> ToolInfo {
    ToolInfo {
        name: messages::PRODUCT_NAME.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

fn empty_report(target: &str, started: u64, notes: Vec<Note>) -> ScanReport {
    let finished = clock::unix_now();
    ScanReport {
        schema_version: report::model::SCHEMA_VERSION,
        tool: tool_info(),
        target: SafeText::from_untrusted(target),
        started_at: clock::format_rfc3339(started),
        finished_at: clock::format_rfc3339(finished),
        duration_seconds: finished.saturating_sub(started),
        rechecked_at: None,
        interrupted: false,
        settings: SettingsSummary::default(),
        intel_sources: Vec::new(),
        subdomains: SubdomainSection::default(),
        hosts: Vec::new(),
        notes,
        summary: Summary::default(),
    }
}

fn failed(
    console: &Console,
    target: &str,
    started: u64,
    notes: Vec<Note>,
    message: &str,
) -> ScanOutcome {
    console.error(message);
    let mut all = notes;
    all.push(Note::warning("scan", message));
    ScanOutcome {
        report: empty_report(target, started, all),
        exit_code: EXIT_ERROR,
    }
}

pub fn build_target_client(
    settings: &Settings,
    scope: Scope,
    policy: AddressPolicy,
    resolver: Arc<DnsResolver>,
) -> Result<HttpClient, NetError> {
    HttpClient::new(
        ClientProfile {
            scope,
            policy,
            limits: settings.target_limits.clone(),
            throttle: settings.throttle.clone(),
            user_agent: settings.user_agent.clone(),
            insecure_tls: settings.insecure,
            require_https: false,
            allow_post: false,
        },
        resolver,
    )
}

struct Watched {
    collector: Collector,
    pages: crate::posture::PageWatch,
}

impl content::ResponseObserver for Watched {
    fn observe(&mut self, response: &HttpResponse, facts: Option<&crate::markup::HtmlFacts>) {
        self.collector.observe(response, facts);
    }

    fn confirmed(&mut self, response: &HttpResponse) {
        content::ResponseObserver::confirmed(&mut self.collector, response);
        self.pages.confirmed(response);
    }
}

async fn run_host(job: HostJob) -> (HostReport, BTreeSet<String>) {
    let HostJob {
        client,
        live,
        addresses,
        settings,
        concurrency,
        words,
        rules,
        skip_content,
        skip_exposure,
        entry,
        seeds,
        cancel,
    } = job;
    let mut watched = Watched {
        collector: Collector::new(Arc::clone(&rules)),
        pages: crate::posture::PageWatch::default(),
    };
    let landing_facts = live
        .landing
        .looks_like_html()
        .then(|| crate::markup::analyze(&live.landing.body, settings.max_links_per_page));
    content::ResponseObserver::observe(&mut watched, &live.landing, landing_facts.as_ref());
    content::ResponseObserver::confirmed(&mut watched, &live.landing);
    let mut notes = Vec::new();
    let mut outcome = if skip_content {
        ExploreOutcome::empty()
    } else {
        content::explore(
            ExploreRequest {
                client: Arc::clone(&client),
                origin: live.origin.clone(),
                settings: settings.clone(),
                concurrency,
                words,
                wordlist_enabled: true,
                entry,
                seeds,
                cancel: cancel.clone(),
            },
            &mut watched,
        )
        .await
    };
    let Watched {
        mut collector,
        pages,
    } = watched;
    let mut extra_requests = 0_usize;
    let healthy =
        |client: &HttpClient| !cancel.is_cancelled() && !client.is_unhealthy(&live.origin);
    if healthy(&client) {
        extra_requests = extra_requests.saturating_add(
            fingerprint::run_probes(&client, &live.origin, &mut collector, &cancel).await,
        );
    }
    let wordpress_slugs = collector.wordpress_slugs().clone();
    let wordpress_detected = collector.is_detected("wordpress");
    let mut technologies = collector.finish();
    if wordpress_detected && !wordpress_slugs.is_empty() && healthy(&client) {
        if wordpress_slugs.is_full() {
            notes.push(Note::warning(
                "wordpress",
                &messages::wordpress_extensions_capped(wordpress_slugs.len()),
            ));
        }
        let (extensions, requests) =
            wordpress::enumerate(&client, &live.origin, &wordpress_slugs, &cancel).await;
        extra_requests = extra_requests.saturating_add(requests);
        technologies.extend(extensions);
    }
    let mut exposures = exposure::from_content(&outcome.records);
    if !skip_exposure && healthy(&client) {
        let (found, requests) = exposure::run(&client, &live.origin, &cancel).await;
        extra_requests = extra_requests.saturating_add(requests);
        exposures.extend(found);
    }
    let mut posture = crate::posture::assess_response(&live.landing);
    pages.merge_into(&mut posture);
    let tls = crate::posture::tls_for(&live.landing).map(|(summary, findings)| {
        posture.extend(findings);
        summary
    });
    let (favicon_hash, favicon_requests) = if healthy(&client) {
        crate::posture::favicon(&client, &live.origin, landing_facts.as_ref(), &cancel).await
    } else {
        (None, 0)
    };
    extra_requests = extra_requests.saturating_add(favicon_requests);
    posture.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.check.cmp(&right.check))
    });
    outcome.stats.requests = outcome.stats.requests.saturating_add(extra_requests);
    notes.append(&mut outcome.notes);
    let title = landing_facts
        .as_ref()
        .and_then(|facts| facts.title.as_deref())
        .map(SafeText::from_untrusted);
    let mut address_list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    if let Some(remote) = live.landing.remote_address
        && !addresses.contains(&remote)
    {
        address_list.push(remote.to_string());
    }
    let referenced = std::mem::take(&mut outcome.referenced_hosts);
    let report = HostReport {
        origin: SafeText::from_url(&live.origin),
        host: SafeText::from_untrusted(&live.host),
        addresses: address_list,
        status: live.landing.status,
        final_url: SafeText::from_url(&live.landing.url),
        title,
        server_banner: live
            .landing
            .headers
            .get("server")
            .map(SafeText::from_untrusted),
        redirect_note: live.redirect_note.as_deref().map(SafeText::from_untrusted),
        content: outcome.records,
        technologies,
        exposures,
        javascript: outcome.javascript,
        posture,
        tls,
        favicon_hash,
        stats: outcome.stats,
        notes,
    };
    (report, referenced)
}

fn needs_mapping(technology: &Technology) -> bool {
    technology.version.is_some() && technology.confidence >= Confidence::Medium
}

fn outdated_intel(hosts: &[HostReport], rules: &RuleSet, store: &IntelStore) -> RefreshPlan {
    let mut matchable = false;
    let mut cpes = BTreeSet::new();
    let mut osv = BTreeSet::new();
    let mut slugs = BTreeSet::new();
    let mut extensions = BTreeSet::new();
    let mut packages = BTreeSet::new();
    for technology in hosts.iter().flat_map(|host| host.technologies.iter()) {
        if let Some((kind, slug)) = wordpress::parse_product(&technology.product) {
            if technology.version.is_some() {
                matchable = true;
                if !store.has_fresh_wordpress(kind, slug) {
                    extensions.insert((kind, slug.to_owned()));
                }
            }
            continue;
        }
        let Some(product) = rules
            .find(&technology.product)
            .and_then(|index| rules.product(index))
        else {
            continue;
        };
        let Some(version) = technology.version.as_ref().map(SafeText::as_str) else {
            continue;
        };
        if let Some(slug) = &product.eol
            && !store.has_fresh_eol(slug)
        {
            slugs.insert(slug.clone());
        }
        if needs_mapping(technology) {
            matchable |= !product.cpes.is_empty() || !product.osv.is_empty();
            for (vendor, name) in &product.cpes {
                if !store.has_fresh_nvd(vendor, name) {
                    cpes.insert((vendor.clone(), name.clone()));
                }
            }
            for (ecosystem, package) in &product.osv {
                if !store.has_fresh_osv(ecosystem, package) {
                    osv.insert((ecosystem.clone(), package.clone()));
                }
            }
            if let Some(banner) = distro::identify(version, &technology.signals)
                && let Some(package) = product.source_package(version)
                && !store.has_fresh_distribution(banner.family, &package)
            {
                packages.insert((banner.family, package));
            }
        }
    }
    let feeds = [Source::Kev, Source::Epss, Source::ExploitDb]
        .into_iter()
        .filter(|feed| matchable && store.needs_refresh(feed.name()))
        .collect();
    RefreshPlan {
        feeds,
        nvd_products: cpes.into_iter().collect(),
        osv_packages: osv.into_iter().collect(),
        eol_slugs: slugs.into_iter().collect(),
        wordpress: extensions.into_iter().collect(),
        distribution: packages.into_iter().collect(),
    }
}

pub(crate) fn assess_technology(
    technology: &Technology,
    rules: &RuleSet,
    store: &IntelStore,
) -> Option<Assessment> {
    let version = technology.version.as_ref().map(SafeText::as_str);
    if let Some((kind, slug)) = wordpress::parse_product(&technology.product) {
        return Some(store.assess_wordpress(kind, slug, version));
    }
    let product = rules
        .find(&technology.product)
        .and_then(|index| rules.product(index))?;
    let banner = version.and_then(|version| distro::identify(version, &technology.signals));
    Some(store.assess(
        product,
        version,
        technology.confidence,
        technology.distribution_hint.is_some(),
        banner.as_ref(),
    ))
}

fn enrich(hosts: &mut [HostReport], rules: &RuleSet, store: &IntelStore) {
    for technology in hosts
        .iter_mut()
        .flat_map(|host| host.technologies.iter_mut())
    {
        let Some(assessment) = assess_technology(technology, rules, store) else {
            continue;
        };
        technology.cpe = assessment.cpe;
        technology.lifecycle = assessment.lifecycle;
        technology.vulnerability_note = assessment.vulnerability_note;
        technology.cves_checked = assessment.cves_checked;
        technology.package = assessment.package;
        technology.findings = assessment.findings;
    }
}

async fn probe_all(
    client: &Arc<HttpClient>,
    target: &Target,
    names: Vec<String>,
    parallel: usize,
    cancel: &Cancel,
) -> (Vec<LiveOrigin>, Vec<String>, BTreeSet<String>) {
    let mut live = Vec::new();
    let mut errors = Vec::new();
    let mut referenced = BTreeSet::new();
    let mut queue = names.into_iter();
    let mut tasks: JoinSet<probe::ProbeOutcome> = JoinSet::new();
    let limit = parallel.saturating_mul(2).max(1);
    loop {
        while tasks.len() < limit && !cancel.is_cancelled() {
            let Some(name) = queue.next() else { break };
            let client = Arc::clone(client);
            let target = target.clone();
            tasks.spawn(async move { probe::probe_host(&client, &target, &name).await });
        }
        match tasks.join_next().await {
            Some(Ok(outcome)) => {
                live.extend(outcome.live);
                errors.extend(outcome.errors);
                referenced.extend(outcome.referenced);
            }
            Some(Err(_)) => {}
            None => break,
        }
    }
    live.sort_by(|left, right| left.origin.as_str().cmp(right.origin.as_str()));
    (live, errors, referenced)
}

fn save_checkpoint(path: Option<&PathBuf>, checkpoint: &Checkpoint, console: &Console) {
    if let Some(path) = path
        && let Err(error) = checkpoint.save(path)
    {
        console.warn(&messages::resume_save_failed(&error.to_string()));
    }
}

pub(crate) fn write_outputs(
    outputs: &ReportOutputs,
    report: &ScanReport,
    console: &Console,
) -> bool {
    let mut ok = true;
    let writers: [(&Option<PathBuf>, &str, ReportWriter); 5] = [
        (&outputs.json, "JSON", report::write_json),
        (&outputs.markdown, "Markdown", report::write_markdown),
        (&outputs.html, "HTML", report::write_html),
        (&outputs.sarif, "SARIF", report::write_sarif),
        (&outputs.csv, "CSV", report::write_csv),
    ];
    for (path, kind, writer) in writers {
        let Some(path) = path else { continue };
        match writer(path, report) {
            Ok(()) => console.info(&messages::report_written(kind, &path.display().to_string())),
            Err(error) => {
                console.error(&messages::report_write_failed(kind, &error.to_string()));
                ok = false;
            }
        }
    }
    ok
}

struct Inputs {
    target: Target,
    rules: Arc<RuleSet>,
    content_words: Wordlist,
    subdomain_words: Wordlist,
}

fn prepare_inputs(plan: &ScanPlan, target_input: &str) -> Result<Inputs, String> {
    let target = Target::parse(target_input).map_err(|error| error.to_string())?;
    if let Some(domain) = target.domain()
        && !plan.allow_public_suffix
        && scope::is_public_suffix(domain)
    {
        return Err(messages::target_public_suffix(domain));
    }
    let rules = rules::load(&plan.rules).map_err(|error| error.to_string())?;
    let content_words = load_wordlist(WordlistKind::Content, plan.wordlist.as_deref())
        .map_err(|error| error.to_string())?;
    let subdomain_words = if plan.skip_subdomains || target.is_address() {
        Wordlist::default()
    } else {
        load_wordlist(WordlistKind::Subdomain, plan.subdomain_wordlist.as_deref())
            .map_err(|error| error.to_string())?
    };
    Ok(Inputs {
        target,
        rules: Arc::new(rules),
        content_words,
        subdomain_words,
    })
}

fn open_checkpoint(
    plan: &ScanPlan,
    target_input: &str,
    console: &Console,
    notes: &mut Vec<Note>,
) -> Result<Checkpoint, String> {
    let Some(path) = &plan.resume else {
        return Ok(Checkpoint::new(target_input));
    };
    match state::load_or_start(path, target_input) {
        Ok(Loaded::Fresh(checkpoint)) => Ok(checkpoint),
        Ok(Loaded::Resumed(checkpoint)) => {
            let message = messages::resume_loaded(checkpoint.hosts.len());
            console.info(&message);
            notes.push(Note::info("resume", &message));
            Ok(checkpoint)
        }
        Err(error) => Err(messages::resume_load_failed(&error.to_string())),
    }
}

struct SubdomainJob<'a> {
    settings: &'a Settings,
    plan: &'a ScanPlan,
    domain: &'a str,
    scope: &'a Scope,
    resolver: &'a Arc<DnsResolver>,
    words: Vec<String>,
    cancel: &'a Cancel,
}

fn passive_sources(job: &SubdomainJob<'_>, notes: &mut Vec<Note>) -> Option<PassiveSources> {
    if job.plan.skip_passive {
        return None;
    }
    match update::source_client(job.settings) {
        Ok(source_client) => Some(PassiveSources {
            client: Arc::new(source_client.with_cancel(job.cancel.clone())),
            crtsh: job.settings.sources.crtsh.clone(),
            certspotter: job.settings.sources.certspotter.clone(),
            archive: job.settings.sources.archive.clone(),
        }),
        Err(error) => {
            notes.push(Note::warning("subdomains", &error.to_string()));
            None
        }
    }
}

fn subdomain_request(job: &SubdomainJob<'_>, passive: Option<PassiveSources>) -> SubdomainRequest {
    SubdomainRequest {
        domain: job.domain.to_owned(),
        scope: job.scope.clone(),
        resolver: Arc::clone(job.resolver),
        passive,
        words: Arc::new(job.words.clone()),
        settings: job.settings.subdomains.clone(),
        cancel: job.cancel.clone(),
    }
}

type HostAddresses = BTreeMap<String, Vec<IpAddr>>;

fn cap_hosts(
    mut names: Vec<String>,
    domain: &str,
    already: usize,
    max_hosts: usize,
    notes: &mut Vec<Note>,
) -> Vec<String> {
    names.sort_by(|left, right| {
        report::host_rank(left, domain)
            .cmp(&report::host_rank(right, domain))
            .then_with(|| left.cmp(right))
    });
    names.dedup();
    let room = max_hosts.saturating_sub(already);
    if names.len() > room {
        notes.push(Note::warning(
            "hosts",
            &messages::hosts_capped(already.saturating_add(names.len()), max_hosts),
        ));
        names.truncate(room);
    }
    names
}

fn landing_bodies(live: &[LiveOrigin]) -> BTreeMap<String, String> {
    live.iter()
        .map(|origin| {
            let end = origin.landing.body.len().min(MAX_LANDING_BYTES);
            let body = origin.landing.body.get(..end).unwrap_or_default();
            (
                origin.host.clone(),
                String::from_utf8_lossy(body).into_owned(),
            )
        })
        .collect()
}

struct HostScan<'a> {
    settings: &'a Settings,
    plan: &'a ScanPlan,
    client: &'a Arc<HttpClient>,
    rules: &'a Arc<RuleSet>,
    words: Arc<Vec<String>>,
    archived: &'a BTreeMap<String, Vec<Url>>,
    entry: Option<&'a Url>,
    target: &'a str,
    cancel: &'a Cancel,
}

async fn scan_hosts(
    scan: &HostScan<'_>,
    live: Vec<LiveOrigin>,
    addresses: &HostAddresses,
    checkpoint: &mut Checkpoint,
    partial: &mut Vec<HostReport>,
    console: &Console,
    notes: &mut Vec<Note>,
) -> BTreeSet<String> {
    let mut referenced = BTreeSet::new();
    let pending: Vec<LiveOrigin> = live
        .into_iter()
        .filter(|origin| !checkpoint.has_host(SafeText::from_url(&origin.origin).as_str()))
        .collect();
    if !pending.is_empty() {
        console.stage("hosts", "");
        console.expect_items(pending.len());
    }
    let mut queue = pending.into_iter();
    let mut tasks: JoinSet<(HostReport, BTreeSet<String>)> = JoinSet::new();
    let parallel = scan.settings.parallel_hosts.max(1);
    loop {
        while tasks.len() < parallel && !scan.cancel.is_cancelled() {
            let Some(origin) = queue.next() else { break };
            console.item_started(origin.origin.as_str());
            let seeds = scan.archived.get(&origin.host).cloned().unwrap_or_default();
            tasks.spawn(run_host(HostJob {
                client: Arc::clone(scan.client),
                addresses: addresses.get(&origin.host).cloned().unwrap_or_default(),
                entry: scan
                    .entry
                    .filter(|entry| entry.host_str() == origin.origin.host_str())
                    .cloned(),
                live: origin,
                settings: scan.settings.content.clone(),
                concurrency: scan.settings.throttle.max_concurrency,
                words: Arc::clone(&scan.words),
                rules: Arc::clone(scan.rules),
                skip_content: scan.plan.skip_content,
                skip_exposure: scan.plan.skip_exposure,
                seeds,
                cancel: scan.cancel.clone(),
            }));
        }
        match tasks.join_next().await {
            Some(Ok((host, names))) => {
                console.item_finished(
                    host.origin.as_str(),
                    &messages::host_finished(
                        &crate::output::group_digits(
                            u64::try_from(host.stats.requests).unwrap_or(u64::MAX),
                        ),
                        host.content.len(),
                        host.stats.duration_seconds,
                    ),
                );
                referenced.extend(names);
                if let Some(events) = &scan.plan.events {
                    events.emit(&serde_json::json!({
                        "event": "host",
                        "target": scan.target,
                        "host": host,
                    }));
                }
                if scan.cancel.is_cancelled() {
                    partial.push(host);
                } else {
                    checkpoint.hosts.push(host);
                    save_checkpoint(scan.plan.resume.as_ref(), checkpoint, console);
                }
            }
            Some(Err(_)) => notes.push(Note::warning("host", messages::HOST_TASK_FAILED)),
            None => break,
        }
    }
    referenced
}

fn certificate_names(live: &[LiveOrigin]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for origin in live {
        let Some(der) = origin.landing.certificate.as_ref() else {
            continue;
        };
        if let Some(facts) = crate::net::cert::parse(der) {
            for name in facts.dns_names {
                names.insert(name.trim_start_matches("*.").to_owned());
            }
        }
    }
    names
}

fn group_archived(urls: Vec<Url>, limit_per_host: usize) -> BTreeMap<String, Vec<Url>> {
    let mut grouped: BTreeMap<String, Vec<Url>> = BTreeMap::new();
    for url in urls {
        let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        let entry = grouped.entry(host).or_default();
        if entry.len() < limit_per_host {
            entry.push(url);
        }
    }
    grouped
}

pub(crate) async fn refresh_intel(
    settings: &Settings,
    offline: bool,
    rules: &RuleSet,
    hosts: &[HostReport],
    cancel: &Cancel,
    console: &Console,
    notes: &mut Vec<Note>,
) -> IntelStore {
    if !offline && !cancel.is_cancelled() {
        let cached = IntelStore::without_tables(&settings.cache_dir);
        let refresh = outdated_intel(hosts, rules, &cached);
        if !refresh.is_empty() {
            let feeds: Vec<&str> = refresh.feeds.iter().map(|feed| feed.name()).collect();
            console.stage(
                "intel",
                &messages::refreshing_intel(
                    &feeds,
                    &[
                        (refresh.nvd_products.len(), "nvd"),
                        (refresh.osv_packages.len(), "osv"),
                        (refresh.eol_slugs.len(), "eol"),
                        (refresh.wordpress.len(), cache::WPVULNERABILITY),
                        (refresh.distribution.len(), cache::DISTRIBUTION),
                    ],
                ),
            );
            notes.extend(refresh_for_scan(settings, &refresh, cancel).await);
        }
    }
    IntelStore::open(&settings.cache_dir)
}

struct WordlistSizes {
    content: usize,
    subdomain: usize,
}

fn settings_summary(
    settings: &Settings,
    plan: &ScanPlan,
    run_subdomains: bool,
    rules: &RuleSet,
    sizes: &WordlistSizes,
) -> SettingsSummary {
    SettingsSummary {
        requests_per_second: settings.throttle.requests_per_second,
        concurrency_per_host: settings.throttle.max_concurrency,
        parallel_hosts: settings.parallel_hosts,
        max_depth: settings.content.max_depth,
        max_requests_per_host: settings.content.max_requests,
        max_minutes_per_host: settings.content.max_duration.as_secs() / 60,
        allow_private: settings.allow_private,
        insecure_tls: settings.insecure,
        subdomain_discovery: run_subdomains,
        passive_sources: run_subdomains && !plan.skip_passive,
        content_discovery: !plan.skip_content,
        exposure_checks: !plan.skip_exposure,
        takeover_checks: run_subdomains && !plan.skip_takeover,
        online_intel: !plan.offline,
        content_wordlist_entries: sizes.content,
        subdomain_wordlist_entries: sizes.subdomain,
        rule_files: rules
            .sources
            .iter()
            .map(|source| SafeText::from_untrusted(source))
            .collect(),
    }
}

struct Session<'a> {
    settings: &'a Settings,
    plan: &'a ScanPlan,
    target_input: &'a str,
    console: &'a Console,
    cancel: &'a Cancel,
    started: u64,
    notes: Vec<Note>,
}

impl Session<'_> {
    fn fail(self, message: &str) -> ScanOutcome {
        failed(
            self.console,
            self.target_input,
            self.started,
            self.notes,
            message,
        )
    }
}

struct Prepared {
    target: Target,
    rules: Arc<RuleSet>,
    content_words: Vec<String>,
    subdomain_words: Vec<String>,
    sizes: WordlistSizes,
    checkpoint: Checkpoint,
    resolver: Arc<DnsResolver>,
    client: Arc<HttpClient>,
    scope: Scope,
    domain: String,
    run_subdomains: bool,
}

fn prepare(session: &mut Session<'_>) -> Result<Prepared, String> {
    let Inputs {
        target,
        rules,
        content_words,
        subdomain_words,
    } = prepare_inputs(session.plan, session.target_input)?;
    if session.settings.insecure {
        session
            .notes
            .push(Note::warning("tls", messages::INSECURE_TLS_WARNING));
        session.console.warn(messages::INSECURE_TLS_WARNING);
    }
    for message in content_words
        .warnings
        .iter()
        .chain(subdomain_words.warnings.iter())
    {
        session.notes.push(Note::warning("wordlist", message));
    }
    let checkpoint = open_checkpoint(
        session.plan,
        session.target_input,
        session.console,
        &mut session.notes,
    )?;
    let resolver =
        Arc::new(DnsResolver::new(session.settings.resolver).map_err(|error| error.to_string())?);
    let scope = Scope::for_target(&target);
    let policy = AddressPolicy::for_target(&target, session.settings.allow_private);
    let client = build_target_client(
        session.settings,
        scope.clone(),
        policy,
        Arc::clone(&resolver),
    )
    .map_err(|error| error.to_string())?
    .with_cancel(session.cancel.clone());
    session.console.track_requests(client.request_counter());
    Ok(Prepared {
        sizes: WordlistSizes {
            content: content_words.entries.len(),
            subdomain: subdomain_words.entries.len(),
        },
        domain: target.scan_seed_host(),
        run_subdomains: !session.plan.skip_subdomains && !target.is_address(),
        target,
        rules,
        content_words: content_words.entries,
        subdomain_words: subdomain_words.entries,
        checkpoint,
        resolver,
        client: Arc::new(client),
        scope,
    })
}

struct Surface {
    subdomains: SubdomainSection,
    hosts: Vec<HostReport>,
}

struct Discovery {
    expansion: Option<subdomain::Expansion>,
    archived: Vec<Url>,
    names: Vec<String>,
}

async fn initial_discovery(session: &mut Session<'_>, prepared: &mut Prepared) -> Discovery {
    if !prepared.run_subdomains {
        return Discovery {
            expansion: None,
            archived: Vec::new(),
            names: vec![prepared.domain.clone()],
        };
    }
    let job = SubdomainJob {
        settings: session.settings,
        plan: session.plan,
        domain: &prepared.domain,
        scope: &prepared.scope,
        resolver: &prepared.resolver,
        words: std::mem::take(&mut prepared.subdomain_words),
        cancel: session.cancel,
    };
    if let Some(section) = prepared.checkpoint.subdomains.clone() {
        let request = subdomain_request(&job, None);
        let expansion = subdomain::Expansion::from_section(&request, &section);
        let names = section
            .records
            .iter()
            .filter(|record| record.resolved)
            .map(|record| record.name.as_str().to_owned())
            .collect();
        return Discovery {
            expansion: Some(expansion),
            archived: Vec::new(),
            names,
        };
    }
    session.console.stage(
        "subdomains",
        &messages::subdomain_stage(job.domain, !job.plan.skip_passive),
    );
    let passive = passive_sources(&job, &mut session.notes);
    let outcome = subdomain::discover(subdomain_request(&job, passive)).await;
    session.notes.extend(outcome.notes);
    if !session.cancel.is_cancelled() {
        prepared.checkpoint.subdomains = Some(outcome.section.clone());
        save_checkpoint(
            session.plan.resume.as_ref(),
            &prepared.checkpoint,
            session.console,
        );
    }
    Discovery {
        expansion: Some(outcome.expansion),
        archived: outcome.archived,
        names: outcome.resolved.into_iter().map(|host| host.name).collect(),
    }
}

async fn map_and_scan(session: &mut Session<'_>, prepared: &mut Prepared) -> Surface {
    let Discovery {
        mut expansion,
        archived,
        mut names,
    } = initial_discovery(session, prepared).await;
    let archived = group_archived(archived, session.settings.content.max_archive_seeds);
    let words = Arc::new(std::mem::take(&mut prepared.content_words));
    let host_scan = HostScan {
        settings: session.settings,
        plan: session.plan,
        client: &prepared.client,
        rules: &prepared.rules,
        words,
        archived: &archived,
        entry: prepared.target.entry.as_ref(),
        target: session.target_input,
        cancel: session.cancel,
    };
    let mut addresses = HostAddresses::new();
    let mut probed: BTreeSet<String> = BTreeSet::new();
    let mut bodies: BTreeMap<String, String> = BTreeMap::new();
    let mut partial: Vec<HostReport> = Vec::new();
    let mut any_live = !prepared.checkpoint.hosts.is_empty();
    let rounds = if prepared.run_subdomains {
        session.settings.subdomains.discovery_rounds
    } else {
        1
    };
    for round in 0..=rounds {
        if session.cancel.is_cancelled() {
            break;
        }
        if let Some(expansion) = &expansion {
            for host in expansion.resolved_hosts(&names) {
                addresses.insert(host.name, host.addresses);
            }
        }
        let fresh: Vec<String> = names
            .drain(..)
            .filter(|name| !probed.contains(name))
            .collect();
        let fresh = cap_hosts(
            fresh,
            &prepared.domain,
            probed.len(),
            session.settings.max_hosts,
            &mut session.notes,
        );
        if fresh.is_empty() {
            break;
        }
        probed.extend(fresh.iter().cloned());
        session
            .console
            .stage("probe", &messages::probing_hosts(fresh.len()));
        let (live, probe_errors, mut referenced) = probe_all(
            &prepared.client,
            &prepared.target,
            fresh,
            session.settings.parallel_hosts,
            session.cancel,
        )
        .await;
        for error in probe_errors.iter().take(MAX_PROBE_NOTES) {
            session.notes.push(Note::info("probe", error));
        }
        any_live |= !live.is_empty();
        bodies.extend(landing_bodies(&live));
        let certificate = certificate_names(&live);
        let redirected: Vec<String> = referenced
            .iter()
            .filter_map(|name| subdomain::normalize_name(name, &prepared.scope))
            .collect();
        referenced.extend(
            scan_hosts(
                &host_scan,
                live,
                &addresses,
                &mut prepared.checkpoint,
                &mut partial,
                session.console,
                &mut session.notes,
            )
            .await,
        );
        let Some(expansion) = expansion.as_mut() else {
            names = redirected;
            continue;
        };
        if round == rounds || session.cancel.is_cancelled() {
            break;
        }
        let mut candidates: BTreeMap<String, BTreeSet<SubdomainSource>> = BTreeMap::new();
        for (list, source) in [
            (referenced, SubdomainSource::Http),
            (certificate, SubdomainSource::Certificate),
        ] {
            for name in list {
                if let Some(valid) = subdomain::normalize_name(&name, &prepared.scope) {
                    candidates.entry(valid).or_default().insert(source);
                }
            }
        }
        let pending = candidates
            .iter()
            .filter(|(name, sources)| expansion.admits(name, sources))
            .count();
        if pending == 0 {
            expansion.resolve(candidates).await;
            break;
        }
        session.console.stage(
            "subdomains",
            &messages::discovery_round(round.saturating_add(1), pending),
        );
        let mut added = expansion.resolve(candidates).await;
        added.extend(expansion.permute().await);
        session.notes.extend(expansion.take_notes());
        if !session.cancel.is_cancelled() {
            prepared.checkpoint.subdomains = Some(expansion.section(Vec::new()));
            save_checkpoint(
                session.plan.resume.as_ref(),
                &prepared.checkpoint,
                session.console,
            );
        }
        names = added;
    }
    let mut subdomains = expansion
        .as_ref()
        .map_or_else(SubdomainSection::default, |expansion| {
            expansion.section(Vec::new())
        });
    if prepared.run_subdomains && !session.plan.skip_takeover && !session.cancel.is_cancelled() {
        session.console.stage("takeover", &prepared.domain);
        subdomains.takeovers = takeover::check(
            &prepared.resolver,
            &prepared.domain,
            &mut subdomains.records,
            &bodies,
        )
        .await;
    }
    if !any_live && !session.cancel.is_cancelled() {
        session
            .notes
            .push(Note::warning("probe", messages::NO_LIVE_ORIGINS));
    }
    let mut hosts = std::mem::take(&mut prepared.checkpoint.hosts);
    hosts.append(&mut partial);
    sort_hosts(&mut hosts, &prepared.domain);
    Surface { subdomains, hosts }
}

fn sort_hosts(hosts: &mut [HostReport], domain: &str) {
    hosts.sort_by(|left, right| {
        report::host_rank(left.host.as_str(), domain)
            .cmp(&report::host_rank(right.host.as_str(), domain))
            .then_with(|| left.origin.as_str().cmp(right.origin.as_str()))
    });
}

fn finish(
    mut session: Session<'_>,
    mut prepared: Prepared,
    mut subdomains: SubdomainSection,
    hosts: Vec<HostReport>,
    intel_sources: Vec<IntelSourceStatus>,
) -> ScanOutcome {
    session.console.finish_stages();
    let live_names: BTreeSet<&str> = hosts.iter().map(|host| host.host.as_str()).collect();
    for record in &mut subdomains.records {
        record.live = live_names.contains(record.name.as_str());
    }
    let interrupted = session.cancel.is_cancelled();
    if interrupted {
        session
            .notes
            .push(Note::warning("scan", messages::SCAN_INTERRUPTED));
    }
    let finished = clock::unix_now();
    let mut report = ScanReport {
        schema_version: report::model::SCHEMA_VERSION,
        tool: tool_info(),
        target: SafeText::from_untrusted(session.target_input),
        started_at: clock::format_rfc3339(session.started),
        finished_at: clock::format_rfc3339(finished),
        duration_seconds: finished.saturating_sub(session.started),
        rechecked_at: None,
        interrupted,
        settings: settings_summary(
            session.settings,
            session.plan,
            prepared.run_subdomains,
            &prepared.rules,
            &prepared.sizes,
        ),
        intel_sources,
        subdomains,
        hosts,
        notes: session.notes,
        summary: Summary::default(),
    };
    report.summary = compute_summary(&report);
    if let Some(events) = &session.plan.events {
        events.emit(&serde_json::json!({
            "event": "target",
            "target": report.target,
            "interrupted": report.interrupted,
            "summary": report.summary,
            "subdomains": report.subdomains,
        }));
    }
    let written = write_outputs(&session.plan.outputs, &report, session.console);
    if written && !interrupted {
        prepared.checkpoint.completed = true;
        prepared.checkpoint.subdomains = None;
        prepared.checkpoint.hosts.clear();
        save_checkpoint(
            session.plan.resume.as_ref(),
            &prepared.checkpoint,
            session.console,
        );
    }
    let exit_code = match (written, interrupted) {
        (false, _) => EXIT_ERROR,
        (true, true) => EXIT_INTERRUPTED,
        (true, false) => EXIT_OK,
    };
    ScanOutcome { report, exit_code }
}

pub async fn run_scan(
    settings: &Settings,
    plan: &ScanPlan,
    target_input: &str,
    console: &Console,
    cancel: &Cancel,
) -> ScanOutcome {
    let mut session = Session {
        settings,
        plan,
        target_input,
        console,
        cancel,
        started: clock::unix_now(),
        notes: Vec::new(),
    };
    let mut prepared = match prepare(&mut session) {
        Ok(prepared) => prepared,
        Err(message) => return session.fail(&message),
    };
    let Surface {
        subdomains,
        mut hosts,
    } = map_and_scan(&mut session, &mut prepared).await;
    let store = refresh_intel(
        settings,
        plan.offline,
        &prepared.rules,
        &hosts,
        cancel,
        console,
        &mut session.notes,
    )
    .await;
    enrich(&mut hosts, &prepared.rules, &store);
    let intel_sources = store.finish(&mut session.notes);
    if let Some(events) = &plan.events {
        for host in &hosts {
            events.emit(&serde_json::json!({
                "event": "findings",
                "target": target_input,
                "origin": host.origin,
                "technologies": host.technologies,
            }));
        }
    }
    finish(session, prepared, subdomains, hosts, intel_sources)
}

#[cfg(test)]
mod tests {
    use super::{Note, cap_hosts};
    use crate::report::host_rank;

    #[test]
    fn the_target_itself_survives_the_host_cap() {
        let names = || {
            ["api", "admin", "www", "blog"]
                .map(|label| format!("{label}.zeta.test"))
                .into_iter()
                .chain(["zeta.test".to_owned(), "api.zeta.test".to_owned()])
                .collect::<Vec<_>>()
        };
        let mut notes: Vec<Note> = Vec::new();
        assert_eq!(
            cap_hosts(names(), "zeta.test", 0, 3, &mut notes),
            ["zeta.test", "www.zeta.test", "admin.zeta.test"]
        );
        assert_eq!(notes.len(), 1);
        assert_eq!(cap_hosts(names(), "zeta.test", 1, 6, &mut notes).len(), 5);
        assert_eq!(notes.len(), 1);
        assert!(cap_hosts(names(), "zeta.test", 6, 6, &mut notes).is_empty());
    }

    #[test]
    fn target_host_ranks_before_its_subdomains() {
        assert_eq!(host_rank("example.com", "example.com"), 0);
        assert_eq!(host_rank("Example.com.", "example.com"), 0);
        assert_eq!(host_rank("www.example.com", "example.com"), 1);
        assert_eq!(host_rank("autoconfig.example.com", "example.com"), 2);
        assert_eq!(host_rank("www.other.com", "example.com"), 2);
    }
}
