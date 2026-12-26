use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use regex::Regex;
use tokio::task::JoinSet;
use url::Url;

use crate::cancel::Cancel;
use crate::config::ContentSettings;
use crate::discovery::soft404::{
    Baseline, Evidence, Shape, Verdict, is_challenge, is_definitely_missing, is_origin_unreachable,
    is_transient, judge_response, same_shape, shape_of,
};
use crate::discovery::urls;
use crate::discovery::{javascript, robots, sitemap};
use crate::markup::{self, HtmlFacts, LinkKind};
use crate::messages::{self, ContentKeepEvidence};
use crate::net::{HttpClient, HttpResponse, NetError};
use crate::report::model::{
    ContentKind, ContentRecord, ContentSource, HostStats, JavaScriptSummary, Note, SecretFinding,
};
use crate::sanitize::SafeText;

const STAGE: &str = "content";
const MAX_SIGNED_IN_ROUTES: usize = 100;
const MAX_SIGNED_IN_DEPTH: usize = 1;
const PROBE_TOKEN_LEN: usize = 12;
const PROBE_EXTENSIONS: [&str; 2] = ["php", "html"];
const MAX_LEARNED_EXTENSIONS: usize = 2;
const DRIFT_STREAK: usize = 6;
const MAX_IDENTICAL_GUESSES: usize = 3;
const MAX_RECALIBRATIONS: u8 = 2;
const ROBOTS_PATH: &str = "/robots.txt";
const MAX_RETRIES_PER_URL: u8 = 1;
const TRAP_PATTERNS_PER_URL: usize = 4;

const SITEMAP_PATH: &str = "/sitemap.xml";
const MAX_REPORTED_ENDPOINTS: usize = 300;
const MAX_REPORTED_SECRETS: usize = 50;
const MAX_REFERENCED_HOSTS: usize = 500;
const MAX_HEADER_LINKS: usize = 20;
const HOST_SCAN_BYTES: usize = 512 * 1024;

fn is_textual(response: &HttpResponse) -> bool {
    if response.undecoded {
        return false;
    }
    let content_type = response.content_type();
    content_type.is_empty()
        || content_type.starts_with("text/")
        || content_type.contains("json")
        || content_type.contains("xml")
        || content_type.contains("javascript")
}

pub trait ResponseObserver: Send {
    fn observe(&mut self, response: &HttpResponse, facts: Option<&HtmlFacts>);

    fn confirmed(&mut self, response: &HttpResponse) {
        let _ = response;
    }
}

pub struct ExploreRequest {
    pub client: Arc<HttpClient>,
    pub origin: Url,
    pub settings: ContentSettings,
    pub concurrency: usize,
    pub words: Arc<Vec<String>>,
    pub wordlist_enabled: bool,
    pub entry: Option<Url>,
    pub seeds: Vec<(Url, ContentSource)>,
    pub settled: HashSet<String>,
    pub cancel: Cancel,
}

pub struct Seen {
    pub key: String,
    pub url: Url,
    pub shape: Shape,
    pub found_on: Option<String>,
}

pub struct ExploreOutcome {
    pub records: Vec<ContentRecord>,
    pub seen: Vec<Seen>,
    pub offered: HashSet<String>,
    pub actions_skipped: usize,
    pub stats: HostStats,
    pub notes: Vec<Note>,
    pub javascript: JavaScriptSummary,
    pub referenced_hosts: BTreeSet<String>,
}

impl ExploreOutcome {
    pub fn empty() -> Self {
        Self {
            records: Vec::new(),
            seen: Vec::new(),
            offered: HashSet::new(),
            actions_skipped: 0,
            stats: HostStats::default(),
            notes: Vec::new(),
            javascript: JavaScriptSummary::default(),
            referenced_hosts: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Unprobed,
    Calibrating,
    Ready,
    Unusable,
}

struct Directory {
    url: Url,
    phase: Phase,
    wordlist: bool,
    wordlist_counted: bool,
    waiting: Vec<String>,
    baseline: Baseline,
    probe_shapes: Vec<(Shape, bool)>,
    pending_probes: usize,
    next_word: usize,
    next_learned: usize,
    recalibrations: u8,
    streak: Vec<(u16, u64)>,
}

struct PendingFetch {
    url: Url,
    directory: String,
}

struct Kept {
    record: ContentRecord,
    url: Url,
    directory: String,
    shape: Shape,
    guessed: bool,
}

enum Job {
    Calibrate {
        directory: String,
        token: String,
        reference: bool,
    },
    Fetch {
        key: String,
    },
}

struct Probe {
    directory: String,
    url: Url,
    token: String,
    reference: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    RequestBudget,
    TimeBudget,
    Cancelled,
    HostUnhealthy,
}

struct Engine {
    client: Arc<HttpClient>,
    origin: Url,
    settings: ContentSettings,
    concurrency: usize,
    words: Arc<Vec<String>>,
    wordlist_enabled: bool,
    cancel: Cancel,
    started: Instant,
    seen: HashMap<String, BTreeSet<ContentSource>>,
    pending: HashMap<String, PendingFetch>,
    ready: VecDeque<String>,
    probes: VecDeque<Probe>,
    directories: HashMap<String, Directory>,
    directory_order: Vec<String>,
    learned: Vec<String>,
    learned_set: HashSet<String>,
    learned_extensions: Vec<String>,
    kept: BTreeMap<String, Kept>,
    query_shapes: HashMap<String, usize>,
    routes: HashMap<String, usize>,
    numeric_siblings: HashMap<String, usize>,
    revisions: HashMap<String, String>,
    identical_guesses: HashMap<(u16, u64, usize), usize>,
    challenges: usize,
    origin_errors: usize,
    asset_fetches: usize,
    media_fetches: usize,
    requests_started: usize,
    stop: Option<StopReason>,
    directory_cap_hit: bool,
    url_cap_hit: bool,
    stats: HostStats,
    notes: Vec<Note>,
    sitemap_keys: HashSet<String>,
    sitemap_fetches: usize,
    source_map_keys: HashSet<String>,
    script_endpoints: usize,
    javascript: JavaScriptSummary,
    endpoints: BTreeSet<String>,
    secrets: BTreeSet<SecretFinding>,
    retries: HashMap<String, u8>,
    throttled: usize,
    speculative: HashSet<String>,
    referenced: BTreeSet<String>,
    host_pattern: Option<Regex>,
    entry: Option<Url>,
    seeds: Vec<(Url, ContentSource)>,
    settled: HashSet<String>,
    actions: HashSet<String>,
    reading: Option<String>,
    found_on: HashMap<String, String>,
}

fn looks_like_robots(response: &HttpResponse) -> bool {
    if response.looks_like_html() {
        return false;
    }
    let text = response.text().to_ascii_lowercase();
    text.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("user-agent:")
            || line.starts_with("disallow:")
            || line.starts_with("sitemap:")
    })
}

fn looks_like_sitemap(response: &HttpResponse) -> bool {
    let text = response.text();
    text.contains("<urlset") || text.contains("<sitemapindex")
}

fn probe_token() -> String {
    let mut token = String::with_capacity(PROBE_TOKEN_LEN);
    token.push(fastrand::lowercase());
    for _ in 1..PROBE_TOKEN_LEN {
        token.push(fastrand::lowercase());
    }
    token
}

fn is_guess(sources: &BTreeSet<ContentSource>) -> bool {
    sources
        .iter()
        .all(|source| matches!(source, ContentSource::Wordlist | ContentSource::Learned))
}

impl Engine {
    fn new(request: ExploreRequest) -> Self {
        let host_pattern = request
            .client
            .scope()
            .root_domain()
            .and_then(urls::host_pattern);
        Self {
            client: request.client,
            origin: request.origin,
            settings: request.settings,
            concurrency: request.concurrency.max(1),
            words: request.words,
            wordlist_enabled: request.wordlist_enabled,
            cancel: request.cancel,
            started: Instant::now(),
            seen: HashMap::new(),
            pending: HashMap::new(),
            ready: VecDeque::new(),
            probes: VecDeque::new(),
            directories: HashMap::new(),
            directory_order: Vec::new(),
            learned: Vec::new(),
            learned_set: HashSet::new(),
            learned_extensions: Vec::new(),
            kept: BTreeMap::new(),
            query_shapes: HashMap::new(),
            routes: HashMap::new(),
            numeric_siblings: HashMap::new(),
            revisions: HashMap::new(),
            identical_guesses: HashMap::new(),
            challenges: 0,
            origin_errors: 0,
            asset_fetches: 0,
            media_fetches: 0,
            requests_started: 0,
            stop: None,
            directory_cap_hit: false,
            url_cap_hit: false,
            stats: HostStats::default(),
            notes: Vec::new(),
            sitemap_keys: HashSet::new(),
            sitemap_fetches: 0,
            source_map_keys: HashSet::new(),
            script_endpoints: 0,
            javascript: JavaScriptSummary::default(),
            endpoints: BTreeSet::new(),
            secrets: BTreeSet::new(),
            retries: HashMap::new(),
            throttled: 0,
            speculative: HashSet::new(),
            referenced: BTreeSet::new(),
            host_pattern,
            entry: request.entry,
            seeds: request.seeds,
            settled: request.settled,
            actions: HashSet::new(),
            reading: None,
            found_on: HashMap::new(),
        }
    }

    fn key_of(&self, url: &Url) -> String {
        if self.client.is_signed_in() {
            urls::route_key(url)
        } else {
            urls::fetch_key(url)
        }
    }

    fn note_host(&mut self, url: &Url) {
        if self.referenced.len() >= MAX_REFERENCED_HOSTS {
            return;
        }
        if let Some(url::Host::Domain(host)) = url.host()
            && self.client.scope().contains_url(url)
        {
            self.referenced.insert(host.to_ascii_lowercase());
        }
    }

    fn scan_for_hosts(&mut self, response: &HttpResponse) {
        let Some(pattern) = self.host_pattern.as_ref() else {
            return;
        };
        let room = MAX_REFERENCED_HOSTS.saturating_sub(self.referenced.len());
        if room == 0 {
            return;
        }
        let mut found = BTreeSet::new();
        for (_, value) in response.headers.iter() {
            urls::hosts_in_text(value, pattern, &mut found, room);
        }
        if is_textual(response) {
            let end = response.body.len().min(HOST_SCAN_BYTES);
            let text = String::from_utf8_lossy(response.body.get(..end).unwrap_or_default());
            urls::hosts_in_text(&text, pattern, &mut found, room);
        }
        self.referenced.extend(found);
    }

    fn follow_headers(&mut self, url: &Url, response: &HttpResponse) {
        if !(200..400).contains(&response.status) {
            return;
        }
        let mut targets: Vec<String> = Vec::new();
        for value in response.headers.all("link") {
            for part in value.split(',') {
                if let Some(inner) = part
                    .trim()
                    .strip_prefix('<')
                    .and_then(|rest| rest.split_once('>'))
                {
                    targets.push(inner.0.to_owned());
                }
            }
        }
        if let Some(value) = response.headers.get("content-location") {
            targets.push(value.trim().to_owned());
        }
        if let Some(value) = response.headers.get("refresh")
            && let Some(position) = value.to_ascii_lowercase().find("url=")
            && let Some(target) = value.get(position.saturating_add(4)..)
        {
            targets.push(target.trim().trim_matches(['"', '\'']).to_owned());
        }
        for target in targets.into_iter().take(MAX_HEADER_LINKS) {
            if target.is_empty() || target.len() > 2_048 {
                continue;
            }
            if let Ok(joined) = url.join(&target)
                && matches!(joined.scheme(), "http" | "https")
            {
                self.offer(&joined, ContentSource::Header);
            }
        }
    }

    fn offer_speculative(&mut self, url: &Url, source: ContentSource) {
        self.speculative.insert(self.key_of(&urls::canonical(url)));
        if source == ContentSource::Sitemap {
            self.offer_sitemap(url);
        } else {
            self.offer(url, source);
        }
    }

    fn register_directory(&mut self, path: &str) {
        if self.directories.contains_key(path) {
            return;
        }
        if self.client.is_signed_in() && urls::directory_depth(path) > MAX_SIGNED_IN_DEPTH {
            return;
        }
        if self.directories.len() >= self.settings.max_directories {
            self.directory_cap_hit = true;
            return;
        }
        let Ok(url) = self.origin.join(path) else {
            return;
        };
        let depth = urls::directory_depth(path);
        let directory = Directory {
            url,
            phase: Phase::Unprobed,
            wordlist: self.wordlist_enabled && depth <= self.settings.max_depth,
            wordlist_counted: false,
            waiting: Vec::new(),
            baseline: Baseline::default(),
            probe_shapes: Vec::new(),
            pending_probes: 0,
            next_word: 0,
            next_learned: 0,
            recalibrations: 0,
            streak: Vec::new(),
        };
        self.directories.insert(path.to_owned(), directory);
        self.directory_order.push(path.to_owned());
    }

    fn judging_directory(&self, path: &str) -> String {
        let mut current = urls::parent_directory(path);
        loop {
            if self.directories.contains_key(&current) || current == "/" {
                return current;
            }
            current = urls::parent_directory(&current);
        }
    }

    fn learn_from_path(&mut self, path: &str) {
        for segment in urls::segments(path) {
            if self.learned.len() >= self.settings.max_learned_words {
                break;
            }
            if urls::is_learnable_word(segment) && self.learned_set.insert(segment.to_owned()) {
                self.learned.push(segment.to_owned());
            }
        }
        if let Some(extension) = urls::learnable_extension(path)
            && self.learned_extensions.len() < MAX_LEARNED_EXTENSIONS
            && !PROBE_EXTENSIONS.contains(&extension.as_str())
            && !self.learned_extensions.contains(&extension)
        {
            self.learned_extensions.push(extension);
        }
    }

    fn is_trap(&mut self, url: &Url, key: &str) -> bool {
        let path = url.path();
        if urls::is_path_too_long(path)
            || urls::segments(path).len() > self.settings.max_crawl_segments
            || urls::has_repeating_segments(path)
        {
            return true;
        }
        let limit = self.settings.max_urls.saturating_mul(TRAP_PATTERNS_PER_URL);
        if [
            self.revisions.len(),
            self.numeric_siblings.len(),
            self.query_shapes.len(),
        ]
        .into_iter()
        .any(|tracked| tracked >= limit)
        {
            return true;
        }
        for (pattern, concrete) in urls::revision_segments(path) {
            let first = self
                .revisions
                .entry(pattern)
                .or_insert_with(|| concrete.clone());
            if *first != concrete {
                return true;
            }
        }
        if let Some(pattern) = urls::numeric_pattern(path) {
            let count = self.numeric_siblings.entry(pattern).or_insert(0);
            if *count >= self.settings.max_numeric_siblings {
                return true;
            }
            *count = count.saturating_add(1);
        }
        if key.contains('?') {
            let route = if self.client.is_signed_in() {
                urls::route_of(url)
            } else {
                path.to_owned()
            };
            let known = self.query_shapes.contains_key(&route);
            let routes = self.routes.entry(path.to_owned()).or_insert(0);
            if !known && *routes >= MAX_SIGNED_IN_ROUTES {
                return true;
            }
            if !known {
                *routes = routes.saturating_add(1);
            }
            let count = self.query_shapes.entry(route).or_insert(0);
            if *count >= self.settings.max_query_shapes_per_path {
                return true;
            }
            *count = count.saturating_add(1);
        }
        false
    }

    fn observe_structure(&mut self, url: &Url) {
        if !self.client.scope().contains_url(url) || !urls::same_origin(url, &self.origin) {
            return;
        }
        let path = url.path().to_owned();
        if urls::is_path_too_long(&path) || urls::has_repeating_segments(&path) {
            return;
        }
        for directory in urls::ancestor_directories(&path) {
            if urls::directory_depth(&directory) <= self.settings.max_crawl_segments {
                self.register_directory(&directory);
            }
        }
        self.learn_from_path(&path);
    }

    fn offer(&mut self, url: &Url, source: ContentSource) {
        if !self.client.scope().contains_url(url) {
            self.stats.out_of_scope_links = self.stats.out_of_scope_links.saturating_add(1);
            return;
        }
        if !urls::same_origin(url, &self.origin) {
            self.note_host(url);
            return;
        }
        let url = urls::canonical(url);
        let key = self.key_of(&url);
        if self.settled.contains(&key) {
            return;
        }
        if self.client.would_act(&url) {
            if self.actions.len() < self.settings.max_urls {
                self.actions.insert(key);
            }
            return;
        }
        if let Some(sources) = self.seen.get_mut(&key) {
            sources.insert(source);
            if let Some(kept) = self.kept.get_mut(&key) {
                kept.record.sources = sources.iter().copied().collect();
                kept.guessed = is_guess(sources);
            }
            return;
        }
        let discovered = matches!(
            source,
            ContentSource::Crawl
                | ContentSource::Redirect
                | ContentSource::Robots
                | ContentSource::Sitemap
                | ContentSource::Script
                | ContentSource::Header
                | ContentSource::Comment
                | ContentSource::Archive
        );
        if self.seen.len() >= self.settings.max_urls {
            self.url_cap_hit = true;
            return;
        }
        if discovered && self.is_trap(&url, &key) {
            self.stats.trap_rejections = self.stats.trap_rejections.saturating_add(1);
            return;
        }
        if discovered {
            self.observe_structure(&url);
        }
        let directory = self.judging_directory(url.path());
        self.seen.insert(key.clone(), BTreeSet::from([source]));
        if let Some(page) = &self.reading {
            self.found_on.insert(key.clone(), page.clone());
        }
        self.pending.insert(
            key.clone(),
            PendingFetch {
                url,
                directory: directory.clone(),
            },
        );
        match self.directories.get_mut(&directory) {
            Some(state) if matches!(state.phase, Phase::Unprobed | Phase::Calibrating) => {
                state.waiting.push(key);
            }
            _ => self.ready.push_back(key),
        }
    }

    fn start_calibration(&mut self, path: &str) {
        let extensions: Vec<String> = PROBE_EXTENSIONS
            .iter()
            .map(|extension| (*extension).to_owned())
            .chain(self.learned_extensions.iter().cloned())
            .collect();
        let Some(directory) = self.directories.get_mut(path) else {
            return;
        };
        let mut names: Vec<(String, String, bool)> = Vec::new();
        for reference in [true, true] {
            let token = probe_token();
            names.push((token.clone(), token, reference));
        }
        let slash_token = probe_token();
        names.push((format!("{slash_token}/"), slash_token, false));
        for extension in extensions {
            let token = probe_token();
            names.push((format!("{token}.{extension}"), token, false));
        }
        let hidden_token = probe_token();
        names.push((format!(".{hidden_token}"), hidden_token, false));
        let htaccess_token = probe_token();
        names.push((format!(".ht{htaccess_token}"), htaccess_token, false));

        let mut queued: usize = 0;
        for (name, token, reference) in names {
            if let Some(url) = urls::join_under(&directory.url, &name) {
                self.probes.push_back(Probe {
                    directory: path.to_owned(),
                    url,
                    token,
                    reference,
                });
                queued = queued.saturating_add(1);
            }
        }
        if directory.phase == Phase::Unprobed {
            self.stats.directories_calibrated = self.stats.directories_calibrated.saturating_add(1);
        }
        directory.phase = Phase::Calibrating;
        directory.pending_probes = queued;
        directory.probe_shapes.clear();
        if queued == 0 {
            self.finish_calibration(path);
        }
    }

    fn finish_calibration(&mut self, path: &str) {
        let Some(directory) = self.directories.get_mut(path) else {
            return;
        };
        let collected = std::mem::take(&mut directory.probe_shapes);
        let references: Vec<&Shape> = collected
            .iter()
            .filter(|(_, reference)| *reference)
            .map(|(shape, _)| shape)
            .collect();
        let references_agree = match (references.first(), references.get(1)) {
            (Some(first), Some(second)) => same_shape(first, second),
            _ => true,
        };
        let shapes: Vec<Shape> = collected.iter().map(|(shape, _)| shape.clone()).collect();
        let recalibrated = !directory.baseline.is_empty();
        if recalibrated {
            directory.baseline.extend(shapes);
        } else {
            let mut baseline = Baseline::from_samples(Vec::new(), references_agree);
            baseline.extend(shapes);
            directory.baseline = baseline;
        }
        directory.streak.clear();

        if directory.baseline.is_empty() {
            directory.phase = Phase::Unusable;
            directory.wordlist = false;
            self.notes.push(Note::warning(
                STAGE,
                &messages::content_calibration_failed(path),
            ));
        } else {
            directory.phase = Phase::Ready;
            if directory.baseline.is_unstable() && !recalibrated {
                self.notes.push(Note::info(
                    STAGE,
                    &messages::content_baseline_unstable(path),
                ));
            }
        }
        let waiting = std::mem::take(&mut directory.waiting);
        self.ready.extend(waiting);
        if recalibrated {
            self.purge_after_recalibration(path);
        }
    }

    fn purge_after_recalibration(&mut self, path: &str) {
        let Some(directory) = self.directories.get(path) else {
            return;
        };
        let doomed: Vec<String> = self
            .kept
            .iter()
            .filter(|(_, kept)| {
                kept.directory == path && kept.guessed && directory.baseline.matches(&kept.shape)
            })
            .map(|(key, _)| key.clone())
            .collect();
        if doomed.is_empty() {
            return;
        }
        for key in &doomed {
            self.kept.remove(key);
        }
        self.stats.soft404_suppressed = self.stats.soft404_suppressed.saturating_add(doomed.len());
        self.notes.push(Note::info(
            STAGE,
            &messages::content_recalibrated(path, doomed.len()),
        ));
    }

    fn next_uncalibrated_directory(&self) -> Option<String> {
        self.directory_order
            .iter()
            .find(|path| {
                self.directories.get(*path).is_some_and(|directory| {
                    directory.phase == Phase::Unprobed
                        && (directory.wordlist || !directory.waiting.is_empty())
                })
            })
            .cloned()
    }

    fn next_guess(&mut self) -> Option<(Url, ContentSource)> {
        for path in &self.directory_order {
            let Some(directory) = self.directories.get_mut(path) else {
                continue;
            };
            if directory.phase != Phase::Ready || !directory.wordlist {
                continue;
            }
            if !directory.wordlist_counted {
                directory.wordlist_counted = true;
                self.stats.directories_wordlisted =
                    self.stats.directories_wordlisted.saturating_add(1);
            }
            while let Some(word) = self.words.get(directory.next_word) {
                directory.next_word = directory.next_word.saturating_add(1);
                if let Some(url) = urls::join_under(&directory.url, word) {
                    return Some((url, ContentSource::Wordlist));
                }
            }
            while let Some(word) = self.learned.get(directory.next_learned) {
                directory.next_learned = directory.next_learned.saturating_add(1);
                if let Some(url) = urls::join_under(&directory.url, word) {
                    return Some((url, ContentSource::Learned));
                }
            }
        }
        None
    }

    fn next_job(&mut self) -> Option<(Job, Url)> {
        loop {
            if let Some(probe) = self.probes.pop_front() {
                let job = Job::Calibrate {
                    directory: probe.directory,
                    token: probe.token,
                    reference: probe.reference,
                };
                return Some((job, probe.url));
            }
            if let Some(path) = self.next_uncalibrated_directory() {
                self.start_calibration(&path);
                continue;
            }
            if let Some(key) = self.ready.pop_front() {
                if let Some(pending) = self.pending.get(&key) {
                    return Some((Job::Fetch { key }, pending.url.clone()));
                }
                continue;
            }
            let (url, source) = self.next_guess()?;
            self.offer(&url, source);
        }
    }

    fn update_stop_reason(&mut self) {
        if self.stop.is_some() {
            return;
        }
        if self.cancel.is_cancelled() {
            self.stop = Some(StopReason::Cancelled);
        } else if self.requests_started >= self.settings.max_requests {
            self.stop = Some(StopReason::RequestBudget);
        } else if self.started.elapsed() >= self.settings.max_duration {
            self.stop = Some(StopReason::TimeBudget);
        } else if self.client.is_unhealthy(&self.origin) {
            self.stop = Some(StopReason::HostUnhealthy);
        }
    }

    fn handle_calibration(
        &mut self,
        path: &str,
        token: &str,
        reference: bool,
        result: Result<HttpResponse, NetError>,
        observer: &mut dyn ResponseObserver,
    ) {
        let shape = match result {
            Ok(response) if is_origin_unreachable(response.status) => {
                self.stats.failed_requests = self.stats.failed_requests.saturating_add(1);
                self.origin_errors = self.origin_errors.saturating_add(1);
                None
            }
            Ok(response) if is_transient(response.status) => {
                self.stats.failed_requests = self.stats.failed_requests.saturating_add(1);
                self.throttled = self.throttled.saturating_add(1);
                None
            }
            Ok(response) => {
                let facts = analyze_if_html(&response, self.settings.max_links_per_page);
                if is_challenge(&response, facts.as_ref()) {
                    self.challenges = self.challenges.saturating_add(1);
                    None
                } else {
                    observer.observe(&response, facts.as_ref());
                    Some(shape_of(&response, facts.as_ref(), &[token]))
                }
            }
            Err(_) => {
                self.stats.failed_requests = self.stats.failed_requests.saturating_add(1);
                None
            }
        };
        let Some(directory) = self.directories.get_mut(path) else {
            return;
        };
        if let Some(shape) = shape {
            directory.probe_shapes.push((shape, reference));
        }
        directory.pending_probes = directory.pending_probes.saturating_sub(1);
        if directory.pending_probes == 0 {
            self.finish_calibration(path);
        }
    }

    fn handle_fetch(
        &mut self,
        key: &str,
        result: Result<HttpResponse, NetError>,
        observer: &mut dyn ResponseObserver,
    ) {
        let Some(pending) = self.pending.remove(key) else {
            return;
        };
        let Ok(response) = result else {
            self.stats.failed_requests = self.stats.failed_requests.saturating_add(1);
            return;
        };
        if is_origin_unreachable(response.status) {
            self.stats.failed_requests = self.stats.failed_requests.saturating_add(1);
            self.origin_errors = self.origin_errors.saturating_add(1);
            return;
        }
        if is_transient(response.status) {
            self.throttled = self.throttled.saturating_add(1);
            let attempts = self.retries.entry(key.to_owned()).or_insert(0);
            if *attempts < MAX_RETRIES_PER_URL {
                *attempts = attempts.saturating_add(1);
                self.pending.insert(key.to_owned(), pending);
                self.ready.push_back(key.to_owned());
            } else {
                self.stats.failed_requests = self.stats.failed_requests.saturating_add(1);
            }
            return;
        }
        let facts = analyze_if_html(&response, self.settings.max_links_per_page);
        if is_challenge(&response, facts.as_ref()) {
            self.challenges = self.challenges.saturating_add(1);
            return;
        }
        observer.observe(&response, facts.as_ref());
        self.inspect_special(key, &pending.url, &response);
        self.scan_for_hosts(&response);
        self.follow_headers(&pending.url, &response);

        let path = pending.url.path().to_owned();
        let name = urls::last_segment(&path).to_owned();
        let empty = Baseline::default();
        let baseline = self
            .directories
            .get(&pending.directory)
            .map_or(&empty, |directory| &directory.baseline);
        let (verdict, shape) = judge_response(baseline, &response, facts.as_ref(), &[&name, &path]);
        if self.speculative.contains(key) {
            let valid = (200..300).contains(&response.status)
                && if path == ROBOTS_PATH {
                    looks_like_robots(&response)
                } else {
                    looks_like_sitemap(&response)
                };
            if !valid {
                if !is_definitely_missing(response.status) {
                    self.stats.soft404_suppressed = self.stats.soft404_suppressed.saturating_add(1);
                }
                return;
            }
        }
        let sources = self.seen.get(key).cloned().unwrap_or_default();
        let seeded = sources.contains(&ContentSource::Seed);
        let discovered = !is_guess(&sources);
        match verdict {
            Verdict::Found(evidence) => {
                self.keep(key, &pending, &response, facts.as_ref(), shape, evidence);
                if discovered || !response.is_redirect() {
                    observer.confirmed(&response);
                }
            }
            _ if seeded && (200..400).contains(&response.status) => {
                observer.confirmed(&response);
                self.keep(
                    key,
                    &pending,
                    &response,
                    facts.as_ref(),
                    shape,
                    Evidence::Seed,
                );
            }
            Verdict::SoftMissing => {
                self.stats.soft404_suppressed = self.stats.soft404_suppressed.saturating_add(1);
                if discovered
                    && (200..300).contains(&response.status)
                    && let Some(facts) = facts.as_ref()
                {
                    self.follow_links(&pending.url, facts);
                }
            }
            Verdict::Missing => {}
        }
    }

    fn keep(
        &mut self,
        key: &str,
        pending: &PendingFetch,
        response: &HttpResponse,
        facts: Option<&HtmlFacts>,
        shape: Shape,
        evidence: Evidence,
    ) {
        if let Some((base, _)) = key.split_once('?')
            && self
                .kept
                .get(base)
                .is_some_and(|existing| same_shape(&existing.shape, &shape))
        {
            return;
        }
        if !key.contains('?') {
            let prefix = format!("{key}?");
            self.kept.retain(|existing, kept| {
                !(existing.starts_with(&prefix) && same_shape(&kept.shape, &shape))
            });
        }
        let sources = self.seen.get(key).cloned().unwrap_or_default();
        let guessed = is_guess(&sources);
        if guessed {
            let identical = self
                .identical_guesses
                .entry((shape.status, shape.tag_hash, response.body.len()))
                .or_insert(0);
            *identical = identical.saturating_add(1);
            if *identical > MAX_IDENTICAL_GUESSES {
                self.stats.trap_rejections = self.stats.trap_rejections.saturating_add(1);
                return;
            }
        }
        let path = pending.url.path().to_owned();
        let location = response.location();
        let slash_redirect = location.as_ref().is_some_and(|target| {
            urls::same_origin(target, &self.origin) && target.path() == format!("{path}/")
        });
        let is_directory = slash_redirect || (path.ends_with('/') && path != "/");

        let kind = if is_directory {
            ContentKind::Directory
        } else if urls::is_asset(&path) || (!guessed && urls::is_static_media(&path)) {
            ContentKind::Asset
        } else if facts.is_some() {
            ContentKind::Page
        } else {
            ContentKind::File
        };
        let record = ContentRecord {
            url: SafeText::from_url(&pending.url),
            status: response.status,
            kind,
            length: response.body.len(),
            content_type: SafeText::from_untrusted(&response.content_type()),
            title: facts
                .and_then(|facts| facts.title.as_deref())
                .map(SafeText::from_untrusted),
            redirect: location.as_ref().map(SafeText::from_url),
            sources: sources.iter().copied().collect(),
            reason: SafeText::from_trusted(&keep_reason(response.status, evidence)),
            truncated: response.truncated,
            access: None,
        };
        self.track_drift(&pending.directory, &shape, guessed);
        self.kept.insert(
            key.to_owned(),
            Kept {
                record,
                url: pending.url.clone(),
                directory: pending.directory.clone(),
                shape,
                guessed,
            },
        );

        if is_directory {
            let directory_path = if path.ends_with('/') {
                path
            } else {
                format!("{path}/")
            };
            if urls::directory_depth(&directory_path) <= self.settings.max_crawl_segments {
                self.register_directory(&directory_path);
            }
        }
        if let Some(target) = location {
            self.offer(&target, ContentSource::Redirect);
        }
        if (200..300).contains(&response.status)
            && let Some(facts) = facts
        {
            self.follow_links(&pending.url, facts);
        }
    }

    fn offer_sitemap(&mut self, url: &Url) {
        if self.sitemap_fetches >= self.settings.max_sitemap_fetches
            || !urls::same_origin(url, &self.origin)
        {
            return;
        }
        let key = self.key_of(&urls::canonical(url));
        if self.sitemap_keys.insert(key) {
            self.sitemap_fetches = self.sitemap_fetches.saturating_add(1);
            self.offer(url, ContentSource::Sitemap);
        }
    }

    fn inspect_special(&mut self, key: &str, url: &Url, response: &HttpResponse) {
        if !(200..300).contains(&response.status) || response.undecoded {
            return;
        }
        let path = url.path();
        if path == ROBOTS_PATH && !response.looks_like_html() {
            let facts = robots::parse(&response.text(), url);
            for entry in facts.paths {
                if let Ok(target) = self.origin.join(&entry) {
                    self.offer(&target, ContentSource::Robots);
                }
            }
            for sitemap_url in facts.sitemaps {
                self.offer_sitemap(&sitemap_url);
            }
            return;
        }
        if self.sitemap_keys.contains(key) && !response.looks_like_html() {
            let facts = sitemap::parse(&response.text(), url);
            for page in facts.pages {
                self.offer(&page, ContentSource::Sitemap);
            }
            for nested in facts.nested {
                self.offer_sitemap(&nested);
            }
            return;
        }
        if self.source_map_keys.contains(key) {
            let text = response.text();
            if text.contains("\"mappings\"") && text.contains("\"sources\"") {
                self.javascript.source_maps.push(SafeText::from_url(url));
            }
            return;
        }
        let content_type = response.content_type();
        let is_script = content_type.contains("javascript")
            || urls::extension_of(path)
                .is_some_and(|extension| extension == "js" || extension == "mjs");
        if !is_script || response.looks_like_html() {
            return;
        }
        self.javascript.files_analyzed = self.javascript.files_analyzed.saturating_add(1);
        let facts = javascript::analyze(&response.body, url);
        for endpoint in facts.endpoints {
            if self.endpoints.len() < MAX_REPORTED_ENDPOINTS {
                self.endpoints.insert(endpoint.clone());
            }
            if self.script_endpoints >= self.settings.max_script_endpoints {
                continue;
            }
            if let Ok(target) = self.origin.join(&endpoint) {
                let before = self.seen.len();
                self.offer(&target, ContentSource::Script);
                if self.seen.len() > before {
                    self.script_endpoints = self.script_endpoints.saturating_add(1);
                }
            }
        }
        if let Some(map_url) = facts.source_map
            && urls::same_origin(&map_url, &self.origin)
        {
            let map_key = self.key_of(&urls::canonical(&map_url));
            if self.source_map_keys.len() < self.settings.max_sitemap_fetches.saturating_mul(4)
                && self.source_map_keys.insert(map_key)
            {
                self.offer(&map_url, ContentSource::Script);
            }
        }
        for (kind, masked) in facts.secrets {
            if self.secrets.len() < MAX_REPORTED_SECRETS {
                self.secrets.insert(SecretFinding {
                    kind,
                    url: SafeText::from_url(url),
                    masked: SafeText::from_trusted(&masked),
                });
            }
        }
    }

    fn track_drift(&mut self, path: &str, shape: &Shape, guessed: bool) {
        let Some(directory) = self.directories.get_mut(path) else {
            return;
        };
        if !guessed {
            directory.streak.clear();
            return;
        }
        let signature = (shape.status, shape.text_hash);
        if directory
            .streak
            .last()
            .is_some_and(|last| *last != signature)
        {
            directory.streak.clear();
        }
        directory.streak.push(signature);
        if directory.streak.len() >= DRIFT_STREAK
            && directory.recalibrations < MAX_RECALIBRATIONS
            && directory.phase == Phase::Ready
        {
            directory.recalibrations = directory.recalibrations.saturating_add(1);
            self.start_calibration(path);
        }
    }

    fn offer_media(&mut self, target: &Url) {
        if self.media_fetches < self.settings.max_media_fetches
            && self.client.scope().contains_url(target)
            && urls::same_origin(target, &self.origin)
        {
            let before = self.seen.len();
            self.offer(target, ContentSource::Crawl);
            if self.seen.len() > before {
                self.media_fetches = self.media_fetches.saturating_add(1);
            }
        } else {
            self.observe_structure(target);
        }
    }

    fn follow_links(&mut self, page: &Url, facts: &HtmlFacts) {
        let base = facts
            .base_href
            .as_deref()
            .and_then(|href| page.join(href).ok())
            .filter(|base| self.client.scope().contains_url(base))
            .unwrap_or_else(|| page.clone());
        for link in &facts.links {
            let Ok(target) = base.join(&link.target) else {
                continue;
            };
            if !matches!(target.scheme(), "http" | "https") {
                continue;
            }
            match link.kind {
                LinkKind::Form if self.client.is_signed_in() => {}
                LinkKind::Anchor | LinkKind::Frame | LinkKind::Form | LinkKind::Other => {
                    if urls::is_media(target.path()) {
                        self.offer_media(&target);
                    } else {
                        self.offer(&target, ContentSource::Crawl);
                    }
                }
                LinkKind::Script | LinkKind::Stylesheet => {
                    if self.asset_fetches < self.settings.max_asset_fetches
                        && self.client.scope().contains_url(&target)
                        && urls::same_origin(&target, &self.origin)
                    {
                        let before = self.seen.len();
                        self.offer(&target, ContentSource::Crawl);
                        if self.seen.len() > before {
                            self.asset_fetches = self.asset_fetches.saturating_add(1);
                        }
                    } else {
                        self.observe_structure(&target);
                    }
                }
                LinkKind::Media | LinkKind::Icon => self.offer_media(&target),
                LinkKind::Comment => {
                    if urls::is_media(target.path()) {
                        self.observe_structure(&target);
                    } else {
                        self.offer(&target, ContentSource::Comment);
                    }
                }
            }
        }
    }

    fn finish(mut self) -> ExploreOutcome {
        self.stats.duration_seconds = self.started.elapsed().as_secs();
        match self.stop {
            Some(StopReason::RequestBudget) => {
                self.stats.budget_exhausted = true;
                self.notes.push(Note::warning(
                    STAGE,
                    &messages::content_request_budget_reached(self.settings.max_requests),
                ));
            }
            Some(StopReason::TimeBudget) => {
                self.stats.budget_exhausted = true;
                self.notes.push(Note::warning(
                    STAGE,
                    &messages::content_time_budget_reached(
                        self.settings.max_duration.as_secs() / 60,
                    ),
                ));
            }
            Some(StopReason::HostUnhealthy) => {
                self.notes
                    .push(Note::warning(STAGE, messages::CONTENT_HOST_UNHEALTHY));
            }
            Some(StopReason::Cancelled) | None => {}
        }
        if self.directory_cap_hit {
            self.notes.push(Note::info(
                STAGE,
                &messages::content_directory_cap_reached(self.settings.max_directories),
            ));
        }
        if self.url_cap_hit {
            self.notes.push(Note::info(
                STAGE,
                &messages::content_url_cap_reached(self.settings.max_urls),
            ));
        }
        if self.throttled > 0 {
            self.notes.push(Note::warning(
                STAGE,
                &messages::content_throttled(self.throttled),
            ));
        }
        if self.stats.trap_rejections > 0 {
            self.notes.push(Note::info(
                STAGE,
                &messages::content_traps_rejected(self.stats.trap_rejections),
            ));
        }
        if self.origin_errors > 0 {
            self.notes.push(Note::warning(
                STAGE,
                &messages::content_origin_unreachable(self.origin_errors),
            ));
        }
        if self.challenges > 0 {
            self.notes.push(Note::info(
                STAGE,
                &messages::content_challenges_skipped(self.challenges),
            ));
        }
        self.javascript.endpoints = self
            .endpoints
            .iter()
            .map(|endpoint| SafeText::from_untrusted(endpoint))
            .collect();
        self.javascript.secrets = self.secrets.into_iter().collect();
        let origin_host = self
            .origin
            .host_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        self.referenced.remove(&origin_host);
        let mut records = Vec::with_capacity(self.kept.len());
        let mut seen = Vec::with_capacity(self.kept.len());
        for (key, kept) in self.kept {
            records.push(kept.record);
            seen.push(Seen {
                found_on: self.found_on.remove(&key),
                key,
                url: kept.url,
                shape: kept.shape,
            });
        }
        ExploreOutcome {
            records,
            seen,
            offered: self.seen.into_keys().collect(),
            actions_skipped: self.actions.len(),
            stats: self.stats,
            notes: self.notes,
            javascript: self.javascript,
            referenced_hosts: self.referenced,
        }
    }
}

fn keep_reason(status: u16, evidence: Evidence) -> String {
    match evidence {
        Evidence::NoBaseline => {
            messages::content_reason(status, ContentKeepEvidence::NoBaseline, 0, 0)
        }
        Evidence::StatusDiffers { baseline_status } => messages::content_reason(
            status,
            ContentKeepEvidence::StatusDiffers,
            baseline_status,
            0,
        ),
        Evidence::StructureDiffers { samples } => {
            messages::content_reason(status, ContentKeepEvidence::StructureDiffers, 0, samples)
        }
        Evidence::UnstableBaselineDiffers => {
            messages::content_reason(status, ContentKeepEvidence::UnstableBaselineDiffers, 0, 0)
        }
        Evidence::Seed => messages::content_reason(status, ContentKeepEvidence::Seed, 0, 0),
    }
}

pub fn reflected_shape(response: &HttpResponse, url: &Url, max_links: usize) -> Shape {
    let path = url.path();
    let facts = analyze_if_html(response, max_links);
    shape_of(response, facts.as_ref(), &[urls::last_segment(path), path])
}

fn analyze_if_html(response: &HttpResponse, max_links: usize) -> Option<HtmlFacts> {
    response
        .looks_like_html()
        .then(|| markup::analyze(&response.body, max_links))
}

pub async fn explore(
    request: ExploreRequest,
    observer: &mut (dyn ResponseObserver + Send),
) -> ExploreOutcome {
    let mut engine = Engine::new(request);
    let mut in_flight: JoinSet<(Job, Result<HttpResponse, NetError>)> = JoinSet::new();

    engine.register_directory("/");
    let root = engine.origin.clone();
    engine.offer(&root, ContentSource::Seed);
    if let Ok(robots_url) = root.join(ROBOTS_PATH) {
        engine.offer_speculative(&robots_url, ContentSource::Robots);
    }
    if let Ok(sitemap_url) = root.join(SITEMAP_PATH) {
        engine.offer_speculative(&sitemap_url, ContentSource::Sitemap);
    }
    let rebase = |url: &Url| {
        let mut rebased = root.clone();
        rebased.set_path(url.path());
        rebased.set_query(url.query());
        rebased
    };
    if let Some(entry) = engine.entry.take().map(|url| rebase(&url)) {
        engine.observe_structure(&entry);
        engine.offer(&entry, ContentSource::Seed);
    }
    for (seed, source) in std::mem::take(&mut engine.seeds) {
        if seed.host_str() == root.host_str() {
            engine.offer(&rebase(&seed), source);
        }
    }

    loop {
        engine.update_stop_reason();
        while engine.stop.is_none() && in_flight.len() < engine.concurrency {
            let Some((job, url)) = engine.next_job() else {
                break;
            };
            let client = Arc::clone(&engine.client);
            in_flight.spawn(async move {
                let result = client.get(&url).await;
                (job, result)
            });
            engine.requests_started = engine.requests_started.saturating_add(1);
            engine.stats.requests = engine.requests_started;
            engine.update_stop_reason();
        }
        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        match joined {
            Ok((
                Job::Calibrate {
                    directory,
                    token,
                    reference,
                },
                result,
            )) => {
                engine.handle_calibration(&directory, &token, reference, result, observer);
            }
            Ok((Job::Fetch { key }, result)) => {
                engine.reading = engine.client.is_signed_in().then(|| key.clone());
                engine.handle_fetch(&key, result, observer);
                engine.reading = None;
            }
            Err(_) => {
                engine.stats.failed_requests = engine.stats.failed_requests.saturating_add(1);
            }
        }
    }
    engine.finish()
}
