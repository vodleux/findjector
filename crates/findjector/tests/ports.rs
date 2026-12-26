#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use findjector::cancel::Cancel;
use findjector::cli::ScanArgs;
use findjector::config::Settings;
use findjector::output::Console;
use findjector::report::diff;
use findjector::report::model::{AddressReport, ScanReport, ServiceReport};
use findjector::scan::run_scan;
use hostile_target::services::{self, Behaviour, SSH_GREETING};

struct Lab {
    root: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "findjector-ports-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    async fn scan(
        &self,
        target: &str,
        ports: &[u16],
        change: impl FnOnce(&mut ScanArgs),
    ) -> ScanReport {
        let mut settings = Settings::load(None).unwrap();
        settings.cache_dir = self.root.join("cache");
        let mut args = ScanArgs::new(target);
        let list: Vec<String> = ports.iter().map(ToString::to_string).collect();
        args.ports = Some(list.join(","));
        args.offline = true;
        args.allow_private = true;
        args.no_subdomains = true;
        args.rate = Some(500);
        args.max_requests = Some(20);
        change(&mut args);
        let plan = settings.apply_scan_args(&args).unwrap();
        let outcome = run_scan(
            &settings,
            &plan,
            target,
            &Console::new(true),
            &Cancel::new(),
        )
        .await;
        assert_eq!(outcome.exit_code, 0, "{:?}", outcome.report.notes);
        outcome.report
    }
}

fn only_address(report: &ScanReport) -> &AddressReport {
    assert_eq!(report.ports.len(), 1, "{:?}", report.ports);
    &report.ports[0]
}

fn service(address: &AddressReport, port: u16) -> &ServiceReport {
    address
        .services
        .iter()
        .find(|service| service.port == port)
        .unwrap_or_else(|| panic!("{port} missing: {address:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_services_are_read_within_limits() {
    let mut open: BTreeMap<&str, SocketAddr> = BTreeMap::new();
    for (name, behaviour) in [
        ("ssh", Behaviour::Ssh),
        ("hostile", Behaviour::Hostile),
        ("flood", Behaviour::Flood),
        ("drip", Behaviour::Drip),
        ("silent", Behaviour::Silent),
        ("slam", Behaviour::Slam),
        ("echo", Behaviour::Echo),
        ("redis", Behaviour::Redis),
        ("mongodb", Behaviour::Mongodb),
    ] {
        open.insert(name, services::start(behaviour).await.unwrap());
    }
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut ports: Vec<u16> = open.values().map(SocketAddr::port).collect();
    ports.push(closed);
    let lab = Lab::new();
    let started = Instant::now();
    let report = lab.scan("127.0.0.1", &ports, |_| {}).await;
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );
    let address = only_address(&report);
    assert_eq!(address.ports_checked, ports.len());
    assert_eq!((address.closed, address.unanswered), (1, 0));
    assert_eq!(address.services.len(), open.len());
    assert_eq!(report.summary.open_ports, open.len());

    let ssh = service(address, open["ssh"].port());
    assert_eq!((ssh.service.as_str(), ssh.confirmed), ("ssh", true));
    assert_eq!(ssh.greeting.as_ref().unwrap().as_str(), SSH_GREETING);
    assert_eq!(
        ssh.endpoint.as_str(),
        format!("ssh://127.0.0.1:{}", ssh.port)
    );
    let openssh = &ssh.technologies[0];
    assert_eq!(openssh.product, "openssh");
    assert_eq!(openssh.version.as_ref().unwrap().as_str(), "8.9p1");
    assert!(openssh.distribution_hint.is_some());

    let redis = service(address, open["redis"].port());
    assert_eq!((redis.service.as_str(), redis.confirmed), ("redis", true));
    assert_eq!(redis.technologies[0].product, "redis");
    assert_eq!(redis.posture[0].check, "service-without-login");
    assert_eq!(redis.posture[0].url, redis.endpoint);

    let mongodb = service(address, open["mongodb"].port());
    assert_eq!(mongodb.service, "mongodb");
    assert_eq!(mongodb.greeting.as_ref().unwrap().as_str(), "7.0.5");
    assert!(mongodb.web.is_empty(), "{mongodb:?}");

    for name in ["hostile", "flood", "drip", "silent", "slam", "echo"] {
        let found = service(address, open[name].port());
        assert_eq!(
            (found.service.as_str(), found.confirmed),
            ("unknown", false),
            "{name}"
        );
        assert!(
            found.technologies.is_empty() && found.web.is_empty(),
            "{name}"
        );
        let length = found
            .greeting
            .as_ref()
            .map_or(0, |text| text.as_str().chars().count());
        assert!(length <= 201, "{name}: {length}");
    }
    let text = findjector::report::to_json(&report).unwrap();
    for bad in ["\\u001b", "\\u0007", "\u{202e}"] {
        assert!(!text.contains(bad), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sites_on_other_ports_join_the_web_scan_once() {
    let first = services::start(Behaviour::Site("First"))
        .await
        .unwrap()
        .port();
    let copy = services::start(Behaviour::Site("First"))
        .await
        .unwrap()
        .port();
    let second = services::start(Behaviour::Site("Second"))
        .await
        .unwrap()
        .port();
    let lab = Lab::new();
    let report = lab.scan("127.0.0.1", &[first, copy, second], |_| {}).await;
    let mut titles: Vec<&str> = report
        .hosts
        .iter()
        .filter(|host| {
            [first, copy, second]
                .iter()
                .any(|port| host.origin.as_str().ends_with(&format!(":{port}/")))
        })
        .map(|host| host.title.as_ref().unwrap().as_str())
        .collect();
    titles.sort_unstable();
    assert_eq!(titles, ["First", "Second"]);
    let address = only_address(&report);
    let (scanned, repeated) = if first < copy {
        (first, copy)
    } else {
        (copy, first)
    };
    for port in [scanned, second] {
        let site = service(address, port);
        assert_eq!((site.service.as_str(), site.confirmed), ("http", true));
        assert_eq!(site.web[0].as_str(), format!("http://127.0.0.1:{port}/"));
    }
    let repeated = service(address, repeated);
    assert!(repeated.web.is_empty() && repeated.confirmed);
    assert!(
        repeated
            .remark
            .as_ref()
            .unwrap()
            .as_str()
            .contains(&scanned.to_string()),
        "{repeated:?}"
    );

    let fewer = lab.scan("127.0.0.1", &[first, second], |_| {}).await;
    let unchanged = diff::compare(&fewer, &report);
    assert!(unchanged.ports.is_empty(), "{:?}", unchanged.ports);
    let none = lab
        .scan("127.0.0.1", &[first], |args| {
            args.ports = None;
            args.no_ports = true;
        })
        .await;
    assert!(none.ports.is_empty() && none.settings.ports.is_empty());
    assert!(diff::compare(&none, &report).ports.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opened_and_closed_ports_show_up_as_changes() {
    let ssh = services::start(Behaviour::Ssh).await.unwrap().port();
    let lab = Lab::new();
    let later = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let before = lab.scan("127.0.0.1", &[ssh, later], |_| {}).await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", later))
        .await
        .unwrap();
    let after = lab.scan("127.0.0.1", &[ssh, later], |_| {}).await;
    drop(listener);
    let change = diff::compare(&before, &after);
    assert_eq!(change.ports.added, [format!("127.0.0.1:{later} unknown")]);
    assert!(change.ports.removed.is_empty() && change.adds_findings());
    let change = diff::compare(&after, &before);
    assert_eq!(change.ports.removed.len(), 1);
    assert!(!change.adds_findings());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_aliases_and_refused_addresses_are_told_apart() {
    let fixture = hostile_target::start("127.0.0.1:0", "127.0.0.1:0")
        .await
        .unwrap();
    let ssh = services::start(Behaviour::Ssh).await.unwrap().port();
    let lab = Lab::new();
    let words = lab.root.join("words.txt");
    std::fs::write(&words, "www\nrebind\n").unwrap();
    let report = lab
        .scan("target.test", &[ssh, fixture.http.port()], |args| {
            args.no_subdomains = false;
            args.no_passive = true;
            args.no_content = true;
            args.resolver = Some(fixture.dns.to_string());
            args.subdomain_wordlist = Some(words);
        })
        .await;
    let local = report
        .ports
        .iter()
        .find(|address| address.address == "127.0.0.1")
        .unwrap();
    assert_eq!(local.names[0].as_str(), "target.test");
    assert_eq!(
        service(local, ssh).endpoint.as_str(),
        format!("ssh://target.test:{ssh}")
    );
    let web = service(local, fixture.http.port());
    assert_eq!((web.service.as_str(), web.confirmed), ("http", true));
    assert!(!web.web.is_empty(), "{web:?}");
    let metadata = report
        .ports
        .iter()
        .find(|address| address.address == "169.254.169.254")
        .unwrap();
    assert!(metadata.skipped.is_some() && metadata.services.is_empty());
    assert_eq!(metadata.ports_checked, 0);
}
