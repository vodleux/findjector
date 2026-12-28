use std::collections::{BTreeMap, BTreeSet, HashSet};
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
use crate::intel::redhat;
use crate::intel::update::{self, RefreshPlan, Source, refresh_for_scan};
use crate::messages;
use crate::net::dns::DnsResolver;
use crate::net::{ClientProfile, HttpClient, HttpResponse, NetError};
use crate::output::Console;
use crate::ports::engine::Engine;
use crate::ports::stage::{Memory, NamedHost, PortStage};
use crate::report::model::{
    AddressReport, Confidence, ContentSource, HostReport, IntelSourceStatus, Note, ScanReport,
    SettingsSummary, SubdomainSection, SubdomainSource, Summary, Technology, ToolInfo,
    technologies_mut,
};
use crate::report::{self, compute_summary};
use crate::sanitize::SafeText;
use crate::scope::{self, AddressPolicy, Scope, Target};
use crate::session::LoginSession;
use crate::session::pass::PassRequest;
use crate::state::{self, Checkpoint, Loaded};
use crate::takeover;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_INTERRUPTED: i32 = 130;
const MAX_PROBE_NOTES: usize = 20;
const MAX_SITES_LISTED: usize = 20;
const MAX_LANDING_BYTES: usize = 64 * 1024;

type ReportWriter = fn(&std::path::Path, &ScanReport) -> std::io::Result<()>;

pub struct ScanOutcome {
    pub refused: Option<String>,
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
    session: Option<Arc<LoginSession>>,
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
        ports: Vec::new(),
        hosts: Vec::new(),
        notes,
        summary: Summary::default(),
    }
}

fn refused(target: &str, started: u64, notes: Vec<Note>, message: &str) -> ScanOutcome {
    ScanOutcome {
        refused: Some(message.to_owned()),
        report: empty_report(target, started, notes),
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
        session,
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
                entry: entry.clone(),
                seeds: seeds
                    .into_iter()
                    .map(|url| (url, ContentSource::Archive))
                    .collect(),
                settled: HashSet::new(),
                cancel: cancel.clone(),
            },
            &mut watched,
        )
        .await
    };
    let mut exposures = exposure::from_content(&outcome.records);
    let mut signed_in_findings = Vec::new();
    if let Some(session) = session.filter(|session| session.covers(&live.origin))
        && !cancel.is_cancelled()
        && !client.is_unhealthy(&live.origin)
    {
        signed_in_findings = PassRequest {
            client: &client,
            session,
            origin: &live.origin,
            entry: entry.as_ref(),
            settings: &settings,
            concurrency,
            crawl: !skip_content,
            cancel: &cancel,
        }
        .run(&mut outcome, &mut watched)
        .await;
    }
    let Watched {
        mut collector,
        pages,
    } = watched;
    let mut extra_requests = 0_usize;
    let interrupted = cancel;
    let cancel = interrupted.with_time_limit(settings.max_duration);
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
    if !skip_exposure && healthy(&client) {
        let (found, requests) = exposure::run(&client, &live.origin, &cancel).await;
        extra_requests = extra_requests.saturating_add(requests);
        exposures.extend(found);
    }
    let mut posture = crate::posture::assess_response(&live.landing);
    pages.merge_into(&mut posture);
    posture.extend(signed_in_findings);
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
    if cancel.is_cancelled() && !interrupted.is_cancelled() {
        notes.push(Note::warning(
            "checks",
            &messages::checks_time_budget_reached(settings.max_duration.as_secs() / 60),
        ));
    }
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

fn outdated_intel<'a>(
    technologies: impl Iterator<Item = &'a Technology>,
    rules: &RuleSet,
    store: &IntelStore,
) -> RefreshPlan {
    let mut matchable = false;
    let mut cpes = BTreeSet::new();
    let mut osv = BTreeSet::new();
    let mut slugs = BTreeSet::new();
    let mut extensions = BTreeSet::new();
    let mut packages = BTreeSet::new();
    for technology in technologies {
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
            if let Some(banner) = distro::identify(version, &technology.signals) {
                let server = banner
                    .web_server
                    .as_ref()
                    .map(|_| redhat::WEB_SERVER.to_owned());
                packages.extend(
                    product
                        .packages(banner.family, version)
                        .into_iter()
                        .flat_map(|package| [Some(package), server.clone()])
                        .flatten()
                        .filter(|package| !store.has_fresh_distribution(banner.family, package))
                        .map(|package| (banner.family.publisher(), package)),
                );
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
    let mut assessment = store.assess(
        product,
        version,
        technology.confidence,
        technology.distribution_hint.is_some(),
        banner.as_ref(),
    );
    let greeted = technology
        .signals
        .iter()
        .all(|signal| signal.kind == "greeting");
    if greeted && technology.distribution_hint.is_none() && !assessment.findings.is_empty() {
        assessment.vulnerability_note = SafeText::from_trusted(&format!(
            "{}; {}",
            assessment.vulnerability_note.as_str(),
            messages::GREETING_BACKPORT_NOTE
        ));
    }
    Some(assessment)
}

fn enrich<'a>(
    technologies: impl Iterator<Item = &'a mut Technology>,
    rules: &RuleSet,
    store: &IntelStore,
) {
    for technology in technologies {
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
) -> probe::ProbeOutcome {
    let mut all = probe::ProbeOutcome::default();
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
                all.live.extend(outcome.live);
                all.errors.extend(outcome.errors);
                all.referenced.extend(outcome.referenced);
                all.answered.extend(outcome.answered);
            }
            Some(Err(_)) => {}
            None => break,
        }
    }
    all.live
        .sort_by(|left, right| left.origin.as_str().cmp(right.origin.as_str()));
    all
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
        return Ok(Checkpoint::new(target_input, plan.session.is_some()));
    };
    match state::load_or_start(path, target_input, plan.session.is_some()) {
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
    session: Option<&'a Arc<LoginSession>>,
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
                session: scan.session.cloned(),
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

pub(crate) async fn refresh_intel<'a>(
    settings: &Settings,
    offline: bool,
    rules: &RuleSet,
    technologies: impl Iterator<Item = &'a Technology>,
    cancel: &Cancel,
    console: &Console,
    notes: &mut Vec<Note>,
) -> IntelStore {
    if !offline && !cancel.is_cancelled() {
        let cached = IntelStore::without_tables(&settings.cache_dir);
        let refresh = outdated_intel(technologies, rules, &cached);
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
        ports: crate::ports::list::describe(&plan.ports),
        port_connections_per_second: settings.port_connections_per_second(),
        session: None,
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
        refused(self.target_input, self.started, self.notes, message)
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
    policy: AddressPolicy,
    scope: Scope,
    domain: String,
    run_subdomains: bool,
    session: Option<Arc<LoginSession>>,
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
    let scope = Scope::for_target(&target);
    let login = match &session.plan.session {
        Some(credentials) => Some(Arc::new(LoginSession::new(credentials, &target, &scope)?)),
        None => None,
    };
    if login.is_some() && session.settings.insecure {
        session.notes.push(Note::warning(
            "session",
            messages::SESSION_OVER_UNVERIFIED_TLS,
        ));
        session.console.warn(messages::SESSION_OVER_UNVERIFIED_TLS);
    }
    let checkpoint = open_checkpoint(
        session.plan,
        session.target_input,
        session.console,
        &mut session.notes,
    )?;
    let resolver =
        Arc::new(DnsResolver::new(session.settings.resolver).map_err(|error| error.to_string())?);
    let policy = AddressPolicy::for_target(&target, session.settings.allow_private);
    let client = build_target_client(
        session.settings,
        scope.clone(),
        policy.clone(),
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
        policy,
        scope,
        session: login,
    })
}

struct Surface {
    subdomains: SubdomainSection,
    ports: Vec<AddressReport>,
    hosts: Vec<HostReport>,
}

impl Surface {
    fn technologies(&self) -> impl Iterator<Item = &Technology> {
        let services = self
            .ports
            .iter()
            .flat_map(|address| address.services.iter());
        self.hosts
            .iter()
            .flat_map(|host| host.technologies.iter())
            .chain(services.flat_map(|service| service.technologies.iter()))
    }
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
    let engine = Arc::new(Engine::new(
        session.settings.port_connections_per_second(),
        session.cancel.clone(),
    ));
    let mut memory = Memory::new(std::mem::take(&mut prepared.checkpoint.ports));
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
        let named = named_hosts(&fresh, expansion.as_ref(), session, prepared).await;
        for host in named.iter().filter(|_| expansion.is_some()) {
            addresses.insert(host.name.clone(), host.addresses.clone());
        }
        session
            .console
            .stage("probe", &messages::probing_hosts(fresh.len()));
        let probe::ProbeOutcome {
            mut live,
            errors,
            mut referenced,
            answered,
        } = probe_all(
            &prepared.client,
            &prepared.target,
            fresh,
            session.settings.parallel_hosts,
            session.cancel,
        )
        .await;
        for error in errors.iter().take(MAX_PROBE_NOTES) {
            session.notes.push(Note::info("probe", error));
        }
        bodies.extend(landing_bodies(&live));
        memory.note_answers(&prepared.rules, &answered);
        if !session.plan.ports.is_empty() && !session.cancel.is_cancelled() {
            let sites = check_ports(session, prepared, &engine, &named, &live, &mut memory).await;
            live.extend(sites);
        }
        any_live |= !live.is_empty();
        let certificate = certificate_names(&live);
        let redirected: Vec<String> = referenced
            .iter()
            .filter_map(|name| subdomain::normalize_name(name, &prepared.scope))
            .collect();
        referenced.extend(
            scan_hosts(
                &HostScan {
                    settings: session.settings,
                    plan: session.plan,
                    client: &prepared.client,
                    rules: &prepared.rules,
                    words: Arc::clone(&words),
                    archived: &archived,
                    entry: prepared.target.entry.as_ref(),
                    session: prepared.session.as_ref(),
                    target: session.target_input,
                    cancel: session.cancel,
                },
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
    let mut ports = memory.reports;
    finish_ports(&mut ports, &hosts, &prepared.domain);
    Surface {
        subdomains,
        ports,
        hosts,
    }
}

async fn named_hosts(
    names: &[String],
    expansion: Option<&subdomain::Expansion>,
    session: &Session<'_>,
    prepared: &Prepared,
) -> Vec<NamedHost> {
    if let Some(expansion) = expansion {
        return expansion
            .resolved_hosts(names)
            .into_iter()
            .map(|host| NamedHost {
                name: host.name,
                addresses: host.addresses,
                cname_chain: host.cname_chain,
            })
            .collect();
    }
    let mut named = Vec::new();
    if session.plan.ports.is_empty() {
        return named;
    }
    for name in names {
        if let Ok(resolution) = prepared.resolver.resolve(name).await {
            named.push(NamedHost {
                name: name.clone(),
                addresses: resolution.addresses,
                cname_chain: resolution.cname_chain,
            });
        }
    }
    named
}

async fn check_ports(
    session: &mut Session<'_>,
    prepared: &mut Prepared,
    engine: &Arc<Engine>,
    named: &[NamedHost],
    live: &[LiveOrigin],
    memory: &mut Memory,
) -> Vec<LiveOrigin> {
    let stage = PortStage {
        engine: Arc::clone(engine),
        ports: Arc::new(session.plan.ports.clone()),
        policy: &prepared.policy,
        scope: &prepared.scope,
        target: &prepared.target,
        domain: &prepared.domain,
        rules: &prepared.rules,
        parallel: session.settings.parallel_hosts,
        max_addresses: session.settings.max_hosts,
        console: session.console,
        cancel: session.cancel,
    };
    let found = stage.run(&mut prepared.client, named, live, memory).await;
    session.notes.extend(found.notes);
    if !session.cancel.is_cancelled() {
        prepared.checkpoint.ports.clone_from(&memory.reports);
        save_checkpoint(
            session.plan.resume.as_ref(),
            &prepared.checkpoint,
            session.console,
        );
    }
    found.sites
}

fn finish_ports(ports: &mut [AddressReport], hosts: &[HostReport], domain: &str) {
    for report in ports.iter_mut() {
        for service in &mut report.services {
            let sites: Vec<&HostReport> = hosts
                .iter()
                .filter(|host| {
                    host.host.as_str() == report.address || report.names.contains(&host.host)
                })
                .filter(|host| {
                    Url::parse(host.origin.as_str())
                        .is_ok_and(|url| url.port_or_known_default() == Some(service.port))
                })
                .take(MAX_SITES_LISTED)
                .collect();
            if service.remark.is_none() {
                service.remark = sites.first().and_then(|host| host.title.clone());
            }
            service.web = sites.iter().map(|host| host.origin.clone()).collect();
        }
    }
    ports.sort_by_cached_key(|report| {
        let rank = report
            .names
            .iter()
            .map(|name| report::host_rank(name.as_str(), domain))
            .min();
        (report.skipped.is_some(), rank, report.address.clone())
    });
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
    surface: Surface,
    intel_sources: Vec<IntelSourceStatus>,
) -> ScanOutcome {
    let Surface {
        mut subdomains,
        ports,
        hosts,
    } = surface;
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
        ports,
        hosts,
        notes: session.notes,
        summary: Summary::default(),
    };
    report.settings.session = prepared
        .session
        .as_ref()
        .map(|login| SafeText::from_trusted(&login.describe()));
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
        prepared.checkpoint.ports.clear();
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
    ScanOutcome {
        refused: None,
        report,
        exit_code,
    }
}

fn judge_login(session: &mut Session<'_>, prepared: &Prepared, hosts: &[HostReport]) {
    let Some(login) = &prepared.session else {
        return;
    };
    let scanned_earlier = hosts
        .iter()
        .any(|host| host.content.iter().any(|record| record.access.is_some()));
    if session.cancel.is_cancelled() || scanned_earlier {
        return;
    }
    if let Some(problem) = login.verdict() {
        session.notes.push(Note::warning("session", problem));
        session.console.warn(problem);
    }
}

pub async fn run_scan(
    settings: &Settings,
    plan: &ScanPlan,
    target_input: &str,
    console: &Console,
    cancel: &Cancel,
) -> ScanOutcome {
    let mut plan = plan.clone();
    plan.include_port(
        Target::parse(target_input)
            .ok()
            .and_then(|target| target.port),
    );
    let plan = &plan;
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
    let mut surface = map_and_scan(&mut session, &mut prepared).await;
    judge_login(&mut session, &prepared, &surface.hosts);
    let store = refresh_intel(
        settings,
        plan.offline,
        &prepared.rules,
        surface.technologies(),
        cancel,
        console,
        &mut session.notes,
    )
    .await;
    enrich(
        technologies_mut(&mut surface.hosts, &mut surface.ports),
        &prepared.rules,
        &store,
    );
    let intel_sources = store.finish(&mut session.notes);
    if let Some(events) = &plan.events {
        for address in &surface.ports {
            events.emit(&serde_json::json!({
                "event": "ports",
                "target": target_input,
                "address": address,
            }));
        }
        for host in &surface.hosts {
            events.emit(&serde_json::json!({
                "event": "findings",
                "target": target_input,
                "origin": host.origin,
                "technologies": host.technologies,
            }));
        }
    }
    finish(session, prepared, surface, intel_sources)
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
