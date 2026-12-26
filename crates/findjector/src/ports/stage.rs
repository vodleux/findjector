use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use url::Url;

use crate::cancel::Cancel;
use crate::discovery::probe::{self, LiveOrigin, PortAnswer};
use crate::discovery::soft404::{self, Shape};
use crate::fingerprint::Collector;
use crate::fingerprint::rules::RuleSet;
use crate::markup::{self, HtmlFacts};
use crate::messages;
use crate::net::{Headers, HttpClient};
use crate::output::Console;
use crate::posture;
use crate::report::host_rank;
use crate::report::model::{AddressReport, Note, PostureFinding, ServiceReport, Severity};
use crate::sanitize::SafeText;
use crate::scope::{self, AddressPolicy, Scope, Target};

use super::edge;
use super::engine::{Engine, OpenPort, Sweep};
use super::greeting::{Access, UNKNOWN, WEB};
use super::list::{self, Habit};

const WEB_TLS: &str = "https";
const GREETING_CHARS: usize = 200;
const MAX_NAMES_PER_PORT: usize = 5;
const MAX_SITES_PER_ADDRESS: usize = 12;
const MAX_NAMES_LISTED: usize = 50;
const MIN_COMPARABLE_TEXT: usize = 64;
const SHAPE_LINKS: usize = 50;
const PARALLEL_PROBES: usize = 8;
const PARALLEL_PROBES_WHEN_ALL_ACCEPT: usize = 32;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SILENT_PORTS: usize = 64;
const DRIVER_PORT_NOTICE: &[u8] = b"It looks like you are trying to access MongoDB over HTTP";
const PARALLEL_QUESTIONS: usize = 16;

#[derive(Debug, Clone)]
pub struct NamedHost {
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub cname_chain: Vec<String>,
}

pub struct PortStage<'a> {
    pub engine: Arc<Engine>,
    pub ports: Arc<Vec<u16>>,
    pub policy: &'a AddressPolicy,
    pub scope: &'a Scope,
    pub target: &'a Target,
    pub domain: &'a str,
    pub rules: &'a Arc<RuleSet>,
    pub parallel: usize,
    pub max_addresses: usize,
    pub console: &'a Console,
    pub cancel: &'a Cancel,
}

#[derive(Default)]
pub struct Memory {
    pub reports: Vec<AddressReport>,
    edges: BTreeMap<String, String>,
    sites: BTreeMap<String, Vec<Site>>,
}

impl Memory {
    pub fn new(reports: Vec<AddressReport>) -> Self {
        Self {
            reports,
            ..Self::default()
        }
    }

    pub fn note_answers(&mut self, rules: &RuleSet, answered: &[(String, Headers)]) {
        for (host, headers) in answered {
            if let Some(owner) = edge::hosted_edge(rules, headers) {
                self.edges.insert(host.clone(), owner);
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Found {
    pub sites: Vec<LiveOrigin>,
    pub notes: Vec<Note>,
}

struct Machine {
    address: IpAddr,
    names: Vec<String>,
}

struct Finished {
    machine: Machine,
    report: AddressReport,
    candidates: Vec<u16>,
}

struct Site {
    location: String,
    port: u16,
    server: Option<String>,
    shape: Shape,
    title: Option<String>,
    extra: bool,
}

fn tls_first(port: u16) -> bool {
    list::known(port).is_some_and(|known| known.habit == Habit::WebOverTls)
}

fn shape_of(origin: &LiveOrigin, facts: Option<&HtmlFacts>) -> Shape {
    let port = origin.origin.port_or_known_default().unwrap_or(0);
    let with_port = format!("{}:{port}", origin.host);
    soft404::shape_of(
        &origin.landing,
        facts,
        &[with_port.as_str(), origin.host.as_str()],
    )
}

impl Site {
    fn of(origin: &LiveOrigin) -> Self {
        let facts = origin
            .landing
            .looks_like_html()
            .then(|| markup::analyze(&origin.landing.body, SHAPE_LINKS));
        Self {
            location: origin.origin.as_str().to_owned(),
            port: origin.origin.port_or_known_default().unwrap_or(0),
            server: origin.landing.headers.get("server").map(str::to_owned),
            shape: shape_of(origin, facts.as_ref()),
            title: facts.and_then(|facts| facts.title),
            extra: false,
        }
    }

    fn repeats(&self, other: &Self) -> bool {
        self.title == other.title
            && soft404::same_shape(&self.shape, &other.shape)
            && (self.port == other.port
                || (self.server == other.server
                    && ((200..300).contains(&self.shape.status)
                        && self.shape.length >= MIN_COMPARABLE_TEXT
                        || self.shape.redirect.is_some())))
    }
}

fn stands_for(host: &NamedHost, address: IpAddr) -> bool {
    let first_family = |other: &&IpAddr| other.is_ipv4();
    match host.addresses.iter().filter(first_family).count() {
        0 => host.addresses.len() == 1,
        1 => address.is_ipv4(),
        _ => false,
    }
}

fn display_host(machine: &Machine, hosts: &BTreeMap<&str, &NamedHost>) -> String {
    machine
        .names
        .iter()
        .find(|name| {
            hosts
                .get(name.as_str())
                .is_some_and(|host| stands_for(host, machine.address))
        })
        .cloned()
        .unwrap_or_else(|| machine.address.to_string())
}

fn service_of(open: &OpenPort) -> &str {
    match &open.greeting {
        Some(greeting) if greeting.is_recognised() => greeting.service,
        _ => list::known(open.port).map_or(UNKNOWN, |known| known.service),
    }
}

fn service_findings(open: &OpenPort, endpoint: &SafeText) -> Vec<PostureFinding> {
    let Some(greeting) = open.greeting.as_ref().filter(|found| found.is_recognised()) else {
        return Vec::new();
    };
    let name = messages::service_name(greeting.service);
    let evidence = if greeting.text.is_empty() {
        messages::EVIDENCE_SERVICE_ANSWERED
    } else {
        &greeting.text
    };
    let mut findings = Vec::new();
    let mut add = |check: &str, severity: Severity, title: &str| {
        findings.push(PostureFinding {
            check: check.to_owned(),
            title: title.to_owned(),
            severity,
            url: endpoint.clone(),
            evidence: SafeText::from_untrusted(evidence),
        });
    };
    match (greeting.service, greeting.access) {
        ("redis" | "memcached" | "vnc", Access::Open) => add(
            "service-without-login",
            Severity::High,
            &messages::port_without_login(name),
        ),
        ("zookeeper", Access::Open) => add(
            "service-without-login",
            Severity::Medium,
            &messages::port_without_login(name),
        ),
        (_, Access::Refused) => {}
        ("redis" | "mysql" | "postgresql" | "mongodb" | "mssql", _) => add(
            "database-reachable",
            Severity::Medium,
            &messages::port_reachable(name),
        ),
        ("rdp" | "vnc" | "smb", _) => add(
            "remote-access-reachable",
            Severity::Medium,
            &messages::port_reachable(name),
        ),
        ("telnet", _) => add("telnet", Severity::Medium, messages::PORT_TELNET),
        ("amqp" | "activemq", _) => add(
            "broker-reachable",
            Severity::Low,
            &messages::port_reachable(name),
        ),
        _ => {}
    }
    if greeting.offers_old_ssh_protocol() {
        add("ssh-protocol-1", Severity::Medium, messages::PORT_OLD_SSH);
    }
    findings
}

impl PortStage<'_> {
    fn skip_reason(
        &self,
        machine: &Machine,
        hosts: &BTreeMap<&str, &NamedHost>,
        edges: &BTreeMap<String, String>,
    ) -> Option<String> {
        if let Err(denied) = self.policy.check(machine.address) {
            return Some(denied.to_string());
        }
        if self.target.is_address() {
            return None;
        }
        if let Some(owner) = machine.names.iter().find_map(|name| edges.get(name)) {
            return Some(messages::port_skip_edge(owner));
        }
        if let Some(owner) = edge::published_range(machine.address) {
            return Some(messages::port_skip_edge(owner));
        }
        let aliases: Vec<Option<&str>> = machine
            .names
            .iter()
            .map(|name| {
                hosts.get(name.as_str()).and_then(|host| {
                    edge::foreign_alias(&host.cname_chain, self.domain, self.scope)
                })
            })
            .collect();
        aliases
            .iter()
            .all(Option::is_some)
            .then(|| aliases.first().copied().flatten())
            .flatten()
            .map(messages::port_skip_alias)
    }

    fn machines(&self, hosts: &[NamedHost]) -> Vec<Machine> {
        let mut names: BTreeMap<IpAddr, BTreeSet<&str>> = BTreeMap::new();
        for host in hosts {
            for address in &host.addresses {
                names.entry(*address).or_default().insert(&host.name);
            }
        }
        let mut machines: Vec<Machine> = names
            .into_iter()
            .map(|(address, names)| {
                let mut names: Vec<String> = names.into_iter().map(str::to_owned).collect();
                names.sort_by_key(|name| host_rank(name, self.domain));
                Machine { address, names }
            })
            .collect();
        machines.sort_by_key(|machine| {
            machine
                .names
                .iter()
                .map(|name| host_rank(name, self.domain))
                .min()
        });
        machines
    }

    fn service_report(&self, open: &OpenPort, host: &str) -> ServiceReport {
        let service = service_of(open);
        let bare = scope::bracketed(host);
        let endpoint = messages::port_endpoint(service, &bare, open.port);
        let text = open
            .greeting
            .as_ref()
            .map(|greeting| greeting.text.as_str())
            .filter(|text| !text.is_empty());
        let location = Url::parse(&endpoint).ok();
        let endpoint = SafeText::from_trusted(&endpoint);
        let mut technologies = Vec::new();
        if let (Some(text), Some(location)) = (text, &location)
            && open.is_recognised()
        {
            let mut collector = Collector::new(Arc::clone(self.rules));
            collector.observe_greeting(service, text, location);
            technologies = collector.finish();
        }
        let mut findings = service_findings(open, &endpoint);
        let certificate = open
            .certificate
            .as_deref()
            .zip(location.as_ref())
            .and_then(|(der, location)| posture::tls_of(der, location));
        let tls = certificate.map(|(summary, found)| {
            findings.extend(
                found
                    .into_iter()
                    .filter(|finding| finding.check != posture::NAME_MISMATCH),
            );
            summary
        });
        ServiceReport {
            endpoint,
            host: SafeText::from_untrusted(host),
            port: open.port,
            service: service.to_owned(),
            confirmed: open.is_recognised(),
            encrypted: open.encrypted,
            greeting: text.map(|text| SafeText::from_untrusted_with_limit(text, GREETING_CHARS)),
            remark: None,
            web: Vec::new(),
            technologies,
            posture: findings,
            tls,
        }
    }

    fn address_report(&self, machine: &Machine, host: &str, sweep: &Sweep) -> AddressReport {
        if sweep.unreachable {
            return AddressReport {
                address: machine.address.to_string(),
                skipped: Some(SafeText::from_trusted(messages::PORT_SKIP_NO_ROUTE)),
                ..AddressReport::default()
            };
        }
        AddressReport {
            address: machine.address.to_string(),
            names: Vec::new(),
            skipped: None,
            ports_checked: sweep.checked,
            closed: sweep.closed,
            unanswered: sweep.unanswered,
            answers_everywhere: sweep.answers_everywhere,
            services: sweep
                .open
                .iter()
                .filter(|open| !sweep.answers_everywhere || open.is_recognised() || open.maybe_web)
                .map(|open| self.service_report(open, host))
                .collect(),
        }
    }

    async fn first_answers(
        &self,
        client: &Arc<HttpClient>,
        name: &str,
        ports: Vec<u16>,
        parallel: usize,
    ) -> BTreeMap<u16, PortAnswer> {
        let mut answers = BTreeMap::new();
        let mut queue = ports.into_iter();
        let mut tasks: JoinSet<(u16, PortAnswer)> = JoinSet::new();
        loop {
            while tasks.len() < parallel && !self.cancel.is_cancelled() {
                let Some(port) = queue.next() else { break };
                let client = Arc::clone(client);
                let name = name.to_owned();
                tasks.spawn(async move {
                    let answer = probe::probe_port(&client, &name, port, tls_first(port)).await;
                    (port, answer)
                });
            }
            match tasks.join_next().await {
                Some(Ok((port, answer))) => {
                    answers.insert(port, answer);
                }
                Some(Err(_)) => {}
                None => return answers,
            }
        }
    }

    async fn name_silent_services(
        &self,
        address: IpAddr,
        report: &mut AddressReport,
        answers: &BTreeMap<u16, PortAnswer>,
    ) -> usize {
        let silent: Vec<u16> = report
            .services
            .iter()
            .filter(|service| !service.confirmed && service.greeting.is_none())
            .map(|service| service.port)
            .filter(|port| matches!(answers.get(port), Some(PortAnswer::Nothing)))
            .collect();
        let mut queue = silent.iter().copied().take(MAX_SILENT_PORTS);
        let mut tasks: JoinSet<Option<OpenPort>> = JoinSet::new();
        loop {
            while tasks.len() < PARALLEL_QUESTIONS && !self.cancel.is_cancelled() {
                let Some(port) = queue.next() else { break };
                let engine = Arc::clone(&self.engine);
                tasks.spawn(async move { engine.identify(address, port).await });
            }
            let Some(finished) = tasks.join_next().await else {
                break;
            };
            let Ok(Some(open)) = finished else { continue };
            for service in &mut report.services {
                if service.port == open.port {
                    *service = self.service_report(&open, service.host.as_str());
                }
            }
        }
        silent.len().saturating_sub(MAX_SILENT_PORTS)
    }

    async fn open_sites(
        &self,
        client: &HttpClient,
        finished: &mut Finished,
        live: &[LiveOrigin],
        sites: &mut Vec<Site>,
        found: &mut Found,
    ) {
        let Finished {
            machine,
            report,
            candidates,
        } = finished;
        let own = |origin: &&LiveOrigin| machine.names.contains(&origin.host);
        sites.extend(live.iter().filter(own).map(Site::of));
        let mut ports = Vec::new();
        for service in &mut report.services {
            let seen = live
                .iter()
                .filter(own)
                .find(|origin| origin.origin.port_or_known_default() == Some(service.port))
                .filter(|_| self.target.is_candidate_port(service.port));
            if !candidates.contains(&service.port) {
                continue;
            }
            match seen {
                Some(origin) => confirm_web(service, origin.origin.scheme() == WEB_TLS),
                None => ports.push(service.port),
            }
        }
        let Some((first, others)) = machine.names.split_first() else {
            return;
        };
        let client = Arc::new(client.hurried(PROBE_TIMEOUT));
        let parallel = if report.answers_everywhere {
            PARALLEL_PROBES_WHEN_ALL_ACCEPT
        } else {
            PARALLEL_PROBES
        };
        let mut answers = self.first_answers(&client, first, ports, parallel).await;
        for answer in answers.values_mut() {
            if matches!(answer, PortAnswer::Site(origin) if origin.landing.body.starts_with(DRIVER_PORT_NOTICE))
            {
                *answer = PortAnswer::Nothing;
            }
        }
        if !report.answers_everywhere {
            let left = self
                .name_silent_services(machine.address, report, &answers)
                .await;
            if left > 0 {
                found.notes.push(Note::warning(
                    "ports",
                    &messages::ports_not_asked(left, &report.address),
                ));
            }
        }
        for service in &mut report.services {
            let Some(mut answer) = answers.remove(&service.port) else {
                continue;
            };
            let mut names = others.iter().take(MAX_NAMES_PER_PORT);
            loop {
                match answer {
                    PortAnswer::Site(origin) => {
                        if !keep_site(service, *origin, sites, found) {
                            found.notes.push(Note::warning(
                                "ports",
                                &messages::port_sites_capped(
                                    &report.address,
                                    MAX_SITES_PER_ADDRESS,
                                ),
                            ));
                            return;
                        }
                    }
                    PortAnswer::Untrusted => {
                        confirm_web(service, true);
                        if service.web.is_empty() && service.remark.is_none() {
                            service.remark =
                                Some(SafeText::from_trusted(messages::PORT_CERTIFICATE_UNTRUSTED));
                        }
                    }
                    PortAnswer::TlsOnly => {
                        confirm_web(service, true);
                        if service.web.is_empty() && service.remark.is_none() {
                            service.remark =
                                Some(SafeText::from_trusted(messages::PORT_TLS_FAILED));
                        }
                        break;
                    }
                    PortAnswer::Nothing => break,
                }
                let Some(name) = names.next().filter(|_| !self.cancel.is_cancelled()) else {
                    break;
                };
                answer =
                    probe::probe_port(&client, name, service.port, tls_first(service.port)).await;
            }
        }
    }

    async fn sweep_all(
        &self,
        queue: Vec<(Machine, String)>,
        notes: &mut Vec<Note>,
    ) -> Vec<Finished> {
        let mut finished = Vec::new();
        let mut queue = queue.into_iter();
        let mut tasks: JoinSet<(Machine, String, Sweep)> = JoinSet::new();
        loop {
            while tasks.len() < self.parallel.max(1) && !self.cancel.is_cancelled() {
                let Some((machine, host)) = queue.next() else {
                    break;
                };
                self.console.item_started(&machine.address.to_string());
                let engine = Arc::clone(&self.engine);
                let ports = Arc::clone(&self.ports);
                tasks.spawn(async move {
                    let sweep = engine.sweep(machine.address, &host, &ports).await;
                    (machine, host, sweep)
                });
            }
            let Some(result) = tasks.join_next().await else {
                break;
            };
            let Ok((machine, host, sweep)) = result else {
                notes.push(Note::warning("ports", messages::HOST_TASK_FAILED));
                continue;
            };
            let summary = if sweep.unreachable {
                messages::PORT_SKIP_NO_ROUTE.to_owned()
            } else {
                messages::ports_finished(
                    sweep.checked,
                    sweep.open.len().saturating_add(sweep.unlisted),
                )
            };
            self.console
                .item_finished(&machine.address.to_string(), &summary);
            if sweep.failed > 0 {
                notes.push(Note::warning(
                    "ports",
                    &messages::ports_failed(sweep.failed, &machine.address.to_string()),
                ));
            }
            if sweep.unlisted > 0 {
                notes.push(Note::warning(
                    "ports",
                    &messages::ports_unlisted(sweep.unlisted, &machine.address.to_string()),
                ));
            }
            if sweep.answers_everywhere {
                notes.push(Note::warning(
                    "ports",
                    &messages::port_answers_everywhere(&machine.address.to_string()),
                ));
            }
            let candidates = sweep
                .open
                .iter()
                .filter(|open| open.maybe_web)
                .map(|open| open.port)
                .collect();
            let report = self.address_report(&machine, &host, &sweep);
            finished.push(Finished {
                machine,
                report,
                candidates,
            });
        }
        finished
    }

    fn plan(
        &self,
        hosts: &[NamedHost],
        memory: &mut Memory,
        notes: &mut Vec<Note>,
    ) -> (Vec<(Machine, String)>, Vec<Finished>) {
        let by_name: BTreeMap<&str, &NamedHost> = hosts
            .iter()
            .map(|host| (host.name.as_str(), host))
            .collect();
        let mut queue = Vec::new();
        let mut finished = Vec::new();
        let mut over_limit = 0_usize;
        for machine in self.machines(hosts) {
            let address = machine.address.to_string();
            let known = memory
                .reports
                .iter()
                .position(|report| report.address == address)
                .map(|index| memory.reports.remove(index));
            let known = match known {
                Some(report) if report.skipped.is_none() => {
                    let candidates = report
                        .services
                        .iter()
                        .filter(|service| matches!(service.service.as_str(), WEB | WEB_TLS))
                        .map(|service| service.port)
                        .collect();
                    finished.push(Finished {
                        machine,
                        report,
                        candidates,
                    });
                    continue;
                }
                other => other,
            };
            if let Some(reason) = self.skip_reason(&machine, &by_name, &memory.edges) {
                let mut report = known.unwrap_or_else(|| AddressReport {
                    address,
                    skipped: Some(SafeText::from_untrusted(&reason)),
                    ..AddressReport::default()
                });
                merge_names(&mut report, &machine.names);
                memory.reports.push(report);
                continue;
            }
            let scanned = memory
                .reports
                .iter()
                .filter(|report| report.skipped.is_none())
                .count()
                .saturating_add(finished.len())
                .saturating_add(queue.len());
            if scanned >= self.max_addresses {
                over_limit = over_limit.saturating_add(1);
                continue;
            }
            let host = display_host(&machine, &by_name);
            queue.push((machine, host));
        }
        if over_limit > 0 {
            notes.push(Note::warning(
                "ports",
                &messages::port_addresses_capped(over_limit, self.max_addresses),
            ));
        }
        (queue, finished)
    }

    pub async fn run(
        &self,
        client: &mut Arc<HttpClient>,
        hosts: &[NamedHost],
        live: &[LiveOrigin],
        memory: &mut Memory,
    ) -> Found {
        let mut found = Found::default();
        let (queue, mut finished) = self.plan(hosts, memory, &mut found.notes);
        if !queue.is_empty() {
            let least = self
                .engine
                .least_seconds(self.ports.len(), queue.len(), self.parallel);
            self.console.stage(
                "ports",
                &messages::port_stage(self.ports.len(), queue.len(), least),
            );
            self.console.expect_items(queue.len());
            self.console.count_ports(
                self.engine.restart_count(),
                self.ports.len().saturating_mul(queue.len()),
            );
            finished.extend(self.sweep_all(queue, &mut found.notes).await);
        }
        let endpoints: Vec<(String, u16)> = finished
            .iter()
            .flat_map(|entry| {
                entry.machine.names.iter().flat_map(move |name| {
                    entry
                        .candidates
                        .iter()
                        .map(move |port| (name.clone(), *port))
                })
            })
            .collect();
        if !endpoints.is_empty() {
            *client = Arc::new(client.admitting(endpoints));
        }
        for mut entry in finished {
            merge_names(&mut entry.report, &entry.machine.names);
            let address = entry.report.address.clone();
            let mut sites = memory.sites.remove(&address).unwrap_or_default();
            self.open_sites(client, &mut entry, live, &mut sites, &mut found)
                .await;
            memory.sites.insert(address, sites);
            let mut report = entry.report;
            if report.answers_everywhere {
                report.services.retain(|service| service.confirmed);
            }
            memory.reports.push(report);
        }
        found
    }
}

fn keep_site(
    service: &mut ServiceReport,
    origin: LiveOrigin,
    sites: &mut Vec<Site>,
    found: &mut Found,
) -> bool {
    confirm_web(service, origin.origin.scheme() == WEB_TLS);
    let site = Site::of(&origin);
    if let Some(earlier) = sites.iter().find(|earlier| site.repeats(earlier)) {
        if earlier.port != site.port && service.web.is_empty() {
            service.remark = Some(SafeText::from_untrusted(&messages::port_same_site(
                &earlier.location,
            )));
        }
        return true;
    }
    if sites.iter().filter(|site| site.extra).count() >= MAX_SITES_PER_ADDRESS {
        return false;
    }
    service.remark = None;
    service.web.push(SafeText::from_url(&origin.origin));
    sites.push(Site {
        extra: true,
        ..site
    });
    found.sites.push(origin);
    true
}

fn confirm_web(service: &mut ServiceReport, encrypted: bool) {
    let name = if encrypted { WEB_TLS } else { WEB };
    if service.service != name
        && let Some((_, rest)) = service.endpoint.as_str().split_once("://")
    {
        service.endpoint = SafeText::from_trusted(&format!("{name}://{rest}"));
    }
    name.clone_into(&mut service.service);
    service.confirmed = true;
    service.encrypted = encrypted;
}

fn merge_names(report: &mut AddressReport, names: &[String]) {
    for name in names.iter().filter(|name| **name != report.address) {
        let name = SafeText::from_untrusted(name);
        if report.names.len() < MAX_NAMES_LISTED && !report.names.contains(&name) {
            report.names.push(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::greeting;

    fn open(port: u16, reply: &[u8]) -> OpenPort {
        let greeting = match list::known(port).map(|known| known.habit) {
            Some(Habit::Answers(question)) => question.interpret(reply),
            _ => greeting::read(reply, port),
        };
        OpenPort {
            port,
            greeting,
            encrypted: false,
            certificate: None,
            maybe_web: false,
        }
    }

    fn host(name: &str, addresses: &[&str], aliases: &[&str]) -> NamedHost {
        NamedHost {
            name: name.to_owned(),
            addresses: addresses.iter().map(|text| text.parse().unwrap()).collect(),
            cname_chain: aliases.iter().map(|text| (*text).to_owned()).collect(),
        }
    }

    struct Fixture {
        target: Target,
        scope: Scope,
        policy: AddressPolicy,
        rules: Arc<RuleSet>,
        console: Console,
        cancel: Cancel,
    }

    impl Fixture {
        fn new(target: &str) -> Self {
            let target = Target::parse(target).unwrap();
            Self {
                scope: Scope::for_target(&target),
                policy: AddressPolicy::for_target(&target, false),
                target,
                rules: Arc::new(crate::fingerprint::rules::load(&[]).unwrap()),
                console: Console::new(true),
                cancel: Cancel::new(),
            }
        }

        fn stage(&self) -> PortStage<'_> {
            PortStage {
                engine: Arc::new(Engine::new(10, Cancel::new())),
                ports: Arc::new(vec![22]),
                policy: &self.policy,
                scope: &self.scope,
                target: &self.target,
                domain: "example.com",
                rules: &self.rules,
                parallel: 1,
                max_addresses: 2,
                console: &self.console,
                cancel: &self.cancel,
            }
        }

        fn plan(&self, hosts: &[NamedHost], memory: &mut Memory) -> (Vec<String>, Vec<Note>) {
            let mut notes = Vec::new();
            let (queue, _) = self.stage().plan(hosts, memory, &mut notes);
            let queue = queue
                .into_iter()
                .map(|(machine, host)| format!("{} as {host}", machine.address))
                .collect();
            (queue, notes)
        }
    }

    fn skipped(memory: &Memory, address: &str) -> String {
        memory
            .reports
            .iter()
            .find(|report| report.address == address)
            .and_then(|report| report.skipped.as_ref())
            .map(|reason| reason.as_str().to_owned())
            .unwrap_or_default()
    }

    #[test]
    fn machines_of_other_parties_are_left_alone() {
        let fixture = Fixture::new("example.com");
        let mut memory = Memory::default();
        memory.note_answers(
            &fixture.rules,
            &[(
                "cdn.example.com".to_owned(),
                Headers::from_pairs(&[("server", "cloudflare")]),
            )],
        );
        let hosts = [
            host("example.com", &["8.8.8.8"], &[]),
            host("cdn.example.com", &["8.8.4.4"], &[]),
            host("range.example.com", &["104.16.0.9"], &[]),
            host("shop.example.com", &["9.9.9.9"], &["shops.elsewhere.net"]),
            host("inside.example.com", &["10.0.0.5"], &[]),
        ];
        let (queue, notes) = fixture.plan(&hosts, &mut memory);
        assert_eq!(queue, ["8.8.8.8 as example.com"]);
        assert!(notes.is_empty());
        assert!(skipped(&memory, "8.8.4.4").contains("Cloudflare"));
        assert!(skipped(&memory, "104.16.0.9").contains("Cloudflare"));
        assert!(skipped(&memory, "9.9.9.9").contains("shops.elsewhere.net"));
        assert!(!skipped(&memory, "10.0.0.5").is_empty());

        let direct = [host("own.example.com", &["9.9.9.9"], &[])];
        let (queue, _) = fixture.plan(&direct, &mut memory);
        assert_eq!(queue, ["9.9.9.9 as own.example.com"]);
        assert!(skipped(&memory, "9.9.9.9").is_empty());
    }

    #[test]
    fn a_target_given_by_address_is_always_checked() {
        let fixture = Fixture::new("104.16.0.9");
        let hosts = [host("104.16.0.9", &["104.16.0.9"], &[])];
        let (queue, _) = fixture.plan(&hosts, &mut Memory::default());
        assert_eq!(queue, ["104.16.0.9 as 104.16.0.9"]);
    }

    #[test]
    fn every_address_is_checked_once_and_the_limit_is_reported() {
        let fixture = Fixture::new("example.com");
        let hosts = [
            host("www.example.com", &["8.8.8.8"], &[]),
            host("example.com", &["8.8.8.8", "2001:4860:4860::8888"], &[]),
            host("api.example.com", &["1.1.1.1", "1.0.0.1"], &[]),
        ];
        let (queue, notes) = fixture.plan(&hosts, &mut Memory::default());
        assert_eq!(
            queue,
            [
                "8.8.8.8 as example.com",
                "2001:4860:4860::8888 as 2001:4860:4860::8888"
            ]
        );
        assert_eq!(notes.len(), 1);
        assert!(notes[0].message.as_str().contains("2 addresses"));

        let mut memory = Memory::new(vec![AddressReport {
            address: "8.8.8.8".to_owned(),
            ports_checked: 1,
            ..AddressReport::default()
        }]);
        let (queue, _) = fixture.plan(&hosts[..1], &mut memory);
        assert!(queue.is_empty(), "{queue:?}");
    }

    #[test]
    fn findings_state_only_what_the_service_proved() {
        let endpoint = SafeText::from_trusted("x://example.com:1");
        let checks = |port: u16, reply: &[u8]| -> Vec<(String, Severity)> {
            service_findings(&open(port, reply), &endpoint)
                .into_iter()
                .map(|finding| (finding.check, finding.severity))
                .collect()
        };
        let one = |check: &str, severity: Severity| vec![(check.to_owned(), severity)];
        assert_eq!(
            checks(6379, b"$9\r\nredis_version:7.0.15\r\n"),
            one("service-without-login", Severity::High)
        );
        assert_eq!(
            checks(6379, b"-NOAUTH Authentication required.\r\n"),
            one("database-reachable", Severity::Medium)
        );
        assert!(checks(6379, b"-DENIED Redis is running in protected mode").is_empty());
        assert_eq!(
            checks(5432, b"S"),
            one("database-reachable", Severity::Medium)
        );
        assert_eq!(checks(23, b"\xff\xfd\x18"), one("telnet", Severity::Medium));
        assert_eq!(
            checks(22, b"SSH-1.99-OpenSSH_3.9p1\r\n"),
            one("ssh-protocol-1", Severity::Medium)
        );
        assert!(checks(22, b"SSH-2.0-OpenSSH_9.8\r\n").is_empty());
        assert!(checks(21, b"220 ready\r\n").is_empty());
        assert!(checks(3389, b"garbage").is_empty());
        assert!(checks(1521, b"").is_empty());
    }

    #[test]
    fn confirming_a_site_renames_the_endpoint() {
        let fixture = Fixture::new("example.com");
        let mut service = fixture
            .stage()
            .service_report(&open(8443, b""), "example.com");
        assert_eq!(service.endpoint.as_str(), "https://example.com:8443");
        assert!(!service.confirmed);
        confirm_web(&mut service, false);
        assert_eq!(service.endpoint.as_str(), "http://example.com:8443");
        assert_eq!(
            (service.service.as_str(), service.confirmed),
            ("http", true)
        );
        let service = fixture
            .stage()
            .service_report(&open(9999, b""), "2001:db8::1");
        assert_eq!(service.endpoint.as_str(), "tcp://[2001:db8::1]:9999");
        assert_eq!(service.service, "unknown");
    }
}
