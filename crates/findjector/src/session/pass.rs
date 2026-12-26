use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use tokio::task::JoinSet;
use url::Url;

use crate::cancel::Cancel;
use crate::config::ContentSettings;
use crate::discovery::content::{
    ExploreOutcome, ExploreRequest, ResponseObserver, Seen, explore, reflected_shape,
};
use crate::discovery::soft404::{Shape, is_origin_unreachable, is_transient, same_shape};
use crate::discovery::urls;
use crate::messages;
use crate::net::HttpClient;
use crate::report::model::{
    ContentKind, ContentRecord, ContentSource, Note, PageAccess, PostureFinding, Severity,
};
use crate::sanitize::SafeText;

use super::LoginSession;

const STAGE: &str = "session";
const MAX_TRIAL_PAGES: usize = 20;
const MAX_ACCESS_CHECKS: usize = 500;
const PARALLEL_CHECKS: usize = 4;
const MAX_LISTED_PAGES: usize = 5;
const MAX_TRAIL: usize = 50;

pub struct PassRequest<'a> {
    pub client: &'a HttpClient,
    pub session: Arc<LoginSession>,
    pub origin: &'a Url,
    pub entry: Option<&'a Url>,
    pub settings: &'a ContentSettings,
    pub concurrency: usize,
    pub crawl: bool,
    pub cancel: &'a Cancel,
}

struct Proof {
    url: Url,
    without: Shape,
}

fn is_answer(status: u16) -> bool {
    !is_transient(status) && !is_origin_unreachable(status)
}

async fn shape_at(client: &HttpClient, url: &Url, max_links: usize) -> Option<Shape> {
    let response = client.get(url).await.ok()?;
    is_answer(response.status).then(|| reflected_shape(&response, url, max_links))
}

pub fn same_page(without: &Shape, with: &Shape) -> bool {
    without.status == with.status
        && without.redirect == with.redirect
        && (without.text_hash == with.text_hash
            || (without.tag_count > 0 && same_shape(without, with)))
}

fn access_of(without: &Shape, with: &Shape) -> PageAccess {
    if same_page(without, with) {
        PageAccess::Open
    } else if (200..300).contains(&without.status) {
        PageAccess::Differs
    } else {
        PageAccess::LoginOnly
    }
}

fn mark(record: &mut ContentRecord, access: PageAccess, without: Option<u16>) {
    record.access = Some(access);
    record.reason = SafeText::from_trusted(&messages::session_reason(
        record.reason.as_str(),
        access,
        without,
    ));
}

impl PassRequest<'_> {
    fn rebased(&self, url: &Url) -> Url {
        let mut rebased = self.origin.clone();
        rebased.set_path(url.path());
        rebased.set_query(url.query());
        urls::canonical(&rebased)
    }

    fn trial_pages(&self, public: &ExploreOutcome) -> Vec<Url> {
        let mut pages = vec![
            self.entry
                .map_or_else(|| self.origin.clone(), |entry| self.rebased(entry)),
        ];
        let mut rest: Vec<(u8, &Seen)> = public
            .records
            .iter()
            .zip(&public.seen)
            .filter(|(record, _)| record.kind != ContentKind::Asset)
            .map(|(record, seen)| {
                let rank = match record.status {
                    401 | 403 => 0,
                    300..=399 => 1,
                    _ => 2,
                };
                (rank, seen)
            })
            .collect();
        rest.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.key.cmp(&right.1.key))
        });
        pages.extend(rest.into_iter().map(|(_, seen)| seen.url.clone()));
        let mut known = HashSet::new();
        pages.retain(|url| known.insert(url.clone()));
        pages.truncate(MAX_TRIAL_PAGES);
        pages
    }

    async fn find_proof(
        &self,
        signed: &HttpClient,
        public: &ExploreOutcome,
        requests: &mut usize,
    ) -> Option<Proof> {
        let links = self.settings.max_links_per_page;
        for url in self.trial_pages(public) {
            if self.cancel.is_cancelled() || self.client.is_unhealthy(self.origin) {
                return None;
            }
            if signed.would_act(&url) {
                continue;
            }
            *requests = requests.saturating_add(2);
            let without = shape_at(self.client, &url, links).await;
            let with = shape_at(signed, &url, links).await;
            let (Some(without), Some(with)) = (without, with) else {
                continue;
            };
            if same_page(&without, &with) {
                continue;
            }
            *requests = requests.saturating_add(1);
            let again = shape_at(self.client, &url, links).await;
            if again.is_some_and(|again| same_page(&without, &again)) {
                return Some(Proof { url, without });
            }
        }
        None
    }

    async fn check_access(
        &self,
        waiting: Vec<(usize, Url)>,
        requests: &mut usize,
    ) -> BTreeMap<usize, Shape> {
        let mut shapes = BTreeMap::new();
        let mut queue = waiting.into_iter().take(MAX_ACCESS_CHECKS);
        let mut tasks: JoinSet<(usize, Option<Shape>)> = JoinSet::new();
        let links = self.settings.max_links_per_page;
        loop {
            while tasks.len() < PARALLEL_CHECKS
                && !self.cancel.is_cancelled()
                && !self.client.is_unhealthy(self.origin)
            {
                let Some((index, url)) = queue.next() else {
                    break;
                };
                *requests = requests.saturating_add(1);
                let client = self.client.clone();
                tasks.spawn(async move { (index, shape_at(&client, &url, links).await) });
            }
            match tasks.join_next().await {
                Some(Ok((index, Some(shape)))) => {
                    shapes.insert(index, shape);
                }
                Some(_) => {}
                None => return shapes,
            }
        }
    }

    async fn sort_pages(
        &self,
        public: &ExploreOutcome,
        found: ExploreOutcome,
        requests: &mut usize,
    ) -> Vec<(String, ContentRecord)> {
        let known: HashMap<&str, &Shape> = public
            .seen
            .iter()
            .map(|seen| (seen.key.as_str(), &seen.shape))
            .collect();
        let mut waiting = Vec::new();
        for (index, (record, seen)) in found.records.iter().zip(&found.seen).enumerate() {
            if record.kind != ContentKind::Asset && !known.contains_key(seen.key.as_str()) {
                waiting.push((index, seen.url.clone()));
            }
        }
        let checked = self.check_access(waiting, requests).await;
        let mut access: BTreeMap<usize, (PageAccess, Option<u16>)> = BTreeMap::new();
        for (index, (record, seen)) in found.records.iter().zip(&found.seen).enumerate() {
            if record.kind == ContentKind::Asset {
                continue;
            }
            let without = known.get(seen.key.as_str()).copied();
            let judged = match without.or_else(|| checked.get(&index)) {
                Some(without) => (access_of(without, &seen.shape), Some(without.status)),
                None => (PageAccess::Unchecked, None),
            };
            access.insert(index, judged);
        }
        let behind = reached_through_login(&found.seen, &access);
        let mut pages = Vec::new();
        for (index, (mut record, seen)) in found.records.into_iter().zip(found.seen).enumerate() {
            let public_key = urls::fetch_key(&seen.url);
            let answered = (200..300).contains(&record.status);
            match access.get(&index) {
                Some((judged, _))
                    if known.contains_key(seen.key.as_str())
                        && (!answered || *judged == PageAccess::Open) =>
                {
                    continue;
                }
                Some(_) if !answered => {}
                Some((PageAccess::Open, without)) => {
                    if behind.contains(&index) && !public.offered.contains(&public_key) {
                        mark(&mut record, PageAccess::Open, *without);
                    }
                }
                Some((judged, without)) => mark(&mut record, *judged, *without),
                None => {}
            }
            pages.push((seen.key, record));
        }
        pages
    }

    pub async fn run(
        &self,
        public: &mut ExploreOutcome,
        observer: &mut (dyn ResponseObserver + Send),
    ) -> Vec<PostureFinding> {
        self.session.mark_used();
        let signed = Arc::new(self.client.signed_in(Arc::clone(&self.session)));
        let mut requests = 0;
        let proof = self.find_proof(&signed, public, &mut requests).await;
        let Some(proof) = proof else {
            public.stats.requests = public.stats.requests.saturating_add(requests);
            if !self.cancel.is_cancelled() {
                public
                    .notes
                    .push(Note::info(STAGE, messages::SESSION_NOT_USED_HERE));
            }
            return Vec::new();
        };
        self.session.mark_working();
        if !self.crawl {
            if let Ok(page) = signed.get(&proof.url).await {
                observer.observe(&page, None);
            }
            public.stats.requests = public
                .stats
                .requests
                .saturating_add(requests)
                .saturating_add(1);
            return Vec::new();
        }
        let mut found = explore(
            ExploreRequest {
                client: Arc::clone(&signed),
                origin: self.origin.clone(),
                settings: self.settings.clone(),
                concurrency: self.concurrency,
                words: Arc::default(),
                wordlist_enabled: false,
                entry: Some(proof.url.clone()),
                seeds: seeds(public),
                settled: settled(public),
                cancel: self.cancel.clone(),
            },
            observer,
        )
        .await;
        requests = requests.saturating_add(found.stats.requests);
        if !self.cancel.is_cancelled() && !self.client.is_unhealthy(self.origin) {
            requests = requests.saturating_add(1);
            let last = shape_at(&signed, &proof.url, self.settings.max_links_per_page).await;
            if last.is_some_and(|last| same_page(&proof.without, &last)) {
                public
                    .notes
                    .push(Note::warning(STAGE, messages::SESSION_ENDED));
            }
        }
        if found.actions_skipped > 0 {
            public.notes.push(Note::info(
                STAGE,
                &messages::session_actions_skipped(found.actions_skipped),
            ));
        }
        absorb(public, &mut found);
        let pages = self.sort_pages(public, found, &mut requests).await;
        public.stats.requests = public.stats.requests.saturating_add(requests);
        let finding = open_pages(self.origin, &pages);
        summarize(public, &pages);
        merge(public, pages);
        finding.into_iter().collect()
    }
}

fn reached_through_login(
    seen: &[Seen],
    access: &BTreeMap<usize, (PageAccess, Option<u16>)>,
) -> HashSet<usize> {
    let positions: HashMap<&str, usize> = seen
        .iter()
        .enumerate()
        .map(|(index, seen)| (seen.key.as_str(), index))
        .collect();
    let judged = |index: usize| access.get(&index).map(|(access, _)| *access);
    let mut behind = HashSet::new();
    for start in 0..seen.len() {
        let mut current = start;
        for _ in 0..MAX_TRAIL {
            let parent = seen
                .get(current)
                .and_then(|page| page.found_on.as_deref())
                .and_then(|key| positions.get(key));
            let Some(parent) = parent else {
                break;
            };
            match judged(*parent) {
                Some(PageAccess::LoginOnly) => {
                    behind.insert(start);
                    break;
                }
                Some(PageAccess::Open) => current = *parent,
                _ => break,
            }
        }
    }
    behind
}

fn seeds(public: &ExploreOutcome) -> Vec<(Url, ContentSource)> {
    public
        .records
        .iter()
        .zip(&public.seen)
        .filter(|(record, _)| record.kind != ContentKind::Asset)
        .map(|(_, seen)| (seen.url.clone(), ContentSource::Crawl))
        .collect()
}

fn settled(public: &ExploreOutcome) -> HashSet<String> {
    public
        .records
        .iter()
        .zip(&public.seen)
        .filter(|(record, _)| record.kind == ContentKind::Asset)
        .map(|(_, seen)| seen.key.clone())
        .collect()
}

fn absorb(public: &mut ExploreOutcome, found: &mut ExploreOutcome) {
    let stats = &mut public.stats;
    let extra = &found.stats;
    stats.duration_seconds = stats
        .duration_seconds
        .saturating_add(extra.duration_seconds);
    stats.failed_requests = stats.failed_requests.saturating_add(extra.failed_requests);
    stats.soft404_suppressed = stats
        .soft404_suppressed
        .saturating_add(extra.soft404_suppressed);
    stats.trap_rejections = stats.trap_rejections.saturating_add(extra.trap_rejections);
    stats.out_of_scope_links = stats
        .out_of_scope_links
        .saturating_add(extra.out_of_scope_links);
    stats.directories_calibrated = stats
        .directories_calibrated
        .saturating_add(extra.directories_calibrated);
    stats.budget_exhausted |= extra.budget_exhausted;
    for note in found.notes.drain(..) {
        public.notes.push(Note {
            message: SafeText::from_trusted(&messages::session_note(note.message.as_str())),
            ..note
        });
    }
    public.referenced_hosts.append(&mut found.referenced_hosts);
    let known = &mut public.javascript;
    let more = std::mem::take(&mut found.javascript);
    known.files_analyzed = known.files_analyzed.saturating_add(more.files_analyzed);
    for endpoint in more.endpoints {
        if !known.endpoints.contains(&endpoint) {
            known.endpoints.push(endpoint);
        }
    }
    for secret in more.secrets {
        if !known.secrets.contains(&secret) {
            known.secrets.push(secret);
        }
    }
    for map in more.source_maps {
        if !known.source_maps.contains(&map) {
            known.source_maps.push(map);
        }
    }
}

fn count(pages: &[(String, ContentRecord)], access: PageAccess) -> usize {
    pages
        .iter()
        .filter(|(_, record)| record.access == Some(access))
        .count()
}

fn summarize(public: &mut ExploreOutcome, pages: &[(String, ContentRecord)]) {
    public.notes.push(Note::info(
        STAGE,
        &messages::session_pages(
            count(pages, PageAccess::LoginOnly),
            count(pages, PageAccess::Differs),
            count(pages, PageAccess::Open),
        ),
    ));
    let unchecked = count(pages, PageAccess::Unchecked);
    if unchecked > 0 {
        public.notes.push(Note::warning(
            STAGE,
            &messages::session_unchecked(unchecked),
        ));
    }
}

fn open_pages(origin: &Url, pages: &[(String, ContentRecord)]) -> Option<PostureFinding> {
    let open: Vec<&str> = pages
        .iter()
        .filter(|(_, record)| {
            record.access == Some(PageAccess::Open) && (200..300).contains(&record.status)
        })
        .map(|(key, _)| key.as_str())
        .collect();
    if open.is_empty() {
        return None;
    }
    let listed: Vec<&str> = open.iter().copied().take(MAX_LISTED_PAGES).collect();
    Some(PostureFinding {
        check: "open-without-login".to_owned(),
        title: messages::POSTURE_OPEN_WITHOUT_LOGIN.to_owned(),
        severity: Severity::Low,
        url: SafeText::from_url(origin),
        evidence: SafeText::from_untrusted(&messages::session_open_evidence(
            open.len(),
            &listed.join(", "),
        )),
    })
}

fn merge(public: &mut ExploreOutcome, pages: Vec<(String, ContentRecord)>) {
    let positions: HashMap<String, usize> = public
        .seen
        .iter()
        .enumerate()
        .map(|(index, seen)| (seen.key.clone(), index))
        .collect();
    for (key, mut record) in pages {
        let existing = positions
            .get(&key)
            .and_then(|index| public.records.get_mut(*index));
        match existing {
            Some(existing) => {
                record.sources.clone_from(&existing.sources);
                *existing = record;
            }
            None => public.records.push(record),
        }
    }
    public
        .records
        .sort_by(|left, right| left.url.as_str().cmp(right.url.as_str()));
}
