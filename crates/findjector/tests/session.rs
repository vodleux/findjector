#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use findjector::cancel::Cancel;
use findjector::cli::ScanArgs;
use findjector::config::Settings;
use findjector::messages;
use findjector::output::{Console, EventSink};
use findjector::report::model::{ContentRecord, PageAccess, ScanReport};
use findjector::scan::run_scan;
use hostile_target::panel::{self, FIRST_SESSION, Panel, PanelOptions, Renewal};

const OPTIONS: PanelOptions = PanelOptions {
    renewal: Renewal::Never,
    elsewhere: None,
    ends_after: None,
};

const FORBIDDEN_WITH_LOGIN: [&str; 7] = [
    "/logout",
    "/admin/users/7/delete",
    "/admin/tool.php?_wpnonce=1f2e3d&page=mail",
    "/admin/cache/clear",
    "/admin/deleteEverything",
    "/admin/items.php?do=remove&id=3",
    "/api/v1/deleteOrder",
];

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
            "findjector-session-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::create_dir_all(root.join("out")).unwrap();
        Self { root }
    }

    async fn scan(&self, target: &str, change: impl FnOnce(&mut ScanArgs)) -> ScanReport {
        let mut settings = Settings::load(None).unwrap();
        settings.cache_dir = self.root.join("cache");
        let words = self.root.join("words.txt");
        std::fs::write(&words, "about\nadmin/\naccount\nlogin\nlogout\nbackup\n").unwrap();
        let mut args = ScanArgs::new(target);
        args.offline = true;
        args.allow_private = true;
        args.no_subdomains = true;
        args.no_ports = true;
        args.rate = Some(500);
        args.wordlist = Some(words);
        args.output.output_dir = Some(self.root.join("out"));
        args.resume = Some(self.root.join("out/state.json"));
        change(&mut args);
        let mut plan = settings.apply_scan_args(&args).unwrap();
        plan.events = Some(EventSink::create(&self.root.join("out/events.jsonl")).unwrap());
        run_scan(
            &settings,
            &plan,
            target,
            &Console::new(true),
            &Cancel::new(),
        )
        .await
        .report
    }

    fn written(&self) -> Vec<(String, String)> {
        std::fs::read_dir(self.root.join("out"))
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned(),
                )
            })
            .collect()
    }
}

fn page<'a>(report: &'a ScanReport, panel: &Panel, path: &str) -> Option<&'a ContentRecord> {
    let origin = format!("http://{}/", panel.address);
    let wanted = format!("http://{}{path}", panel.address);
    report
        .hosts
        .iter()
        .find(|host| host.origin.as_str() == origin)
        .unwrap()
        .content
        .iter()
        .find(|record| record.url.as_str() == wanted)
}

fn notes(report: &ScanReport) -> String {
    let own = report.notes.iter();
    let all = own.chain(report.hosts.iter().flat_map(|host| host.notes.iter()));
    all.map(|note| note.message.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_reaches_more_pages_without_leaking_or_changing_anything() {
    let elsewhere = panel::start(OPTIONS).await.unwrap();
    let panel = panel::start(PanelOptions {
        renewal: Renewal::EveryAnswer,
        elsewhere: Some(elsewhere.address),
        ..OPTIONS
    })
    .await
    .unwrap();
    let lab = Lab::new();
    let report = lab
        .scan(&format!("http://{}", panel.address), |args| {
            args.cookie = vec![format!("theme=dark; panel={FIRST_SESSION}")];
        })
        .await;

    let access = |path: &str| page(&report, &panel, path).and_then(|record| record.access);
    assert_eq!(access("/"), Some(PageAccess::Differs));
    assert_eq!(access("/account"), Some(PageAccess::LoginOnly));
    assert_eq!(access("/account/settings"), Some(PageAccess::LoginOnly));
    assert_eq!(access("/admin/"), Some(PageAccess::LoginOnly));
    assert_eq!(access("/admin/users"), Some(PageAccess::LoginOnly));
    assert_eq!(
        access("/admin/tool.php?page=mail"),
        Some(PageAccess::LoginOnly)
    );
    assert_eq!(
        access("/admin/tool.php?page=storage"),
        Some(PageAccess::LoginOnly)
    );
    assert_eq!(access("/api/v1/orders"), Some(PageAccess::LoginOnly));
    assert_eq!(access("/reports/2026"), Some(PageAccess::Open));
    assert_eq!(access("/about"), None);
    assert!(page(&report, &panel, "/about").is_some());
    assert_eq!(page(&report, &panel, "/admin/").unwrap().status, 200);

    let host = report
        .hosts
        .iter()
        .find(|host| host.origin.as_str() == format!("http://{}/", panel.address))
        .unwrap();
    let finding = host
        .posture
        .iter()
        .find(|finding| finding.check == "open-without-login")
        .unwrap();
    assert!(finding.evidence.as_str().contains("/reports/2026"));
    assert!(!finding.evidence.as_str().contains("/account"));

    let visits = panel.visits();
    assert!(visits.iter().all(|visit| visit.method == "GET"));
    for visit in visits.iter().filter(|visit| visit.cookie.is_some()) {
        assert!(visit.signed_in, "{visit:?}");
        assert!(
            !FORBIDDEN_WITH_LOGIN.contains(&visit.path.as_str()),
            "{visit:?}"
        );
        assert!(!visit.path.contains("backup"), "{visit:?}");
        assert!(!visit.path.contains("/admin/save"), "{visit:?}");
    }
    assert!(visits.iter().any(|visit| visit.path == "/backup"));
    assert!(notes(&report).contains("could sign out, start a new session or change data"));

    assert!(
        elsewhere
            .visits()
            .iter()
            .all(|visit| visit.cookie.is_none())
    );

    let mut secrets = panel.issued_sessions();
    assert!(!secrets.is_empty());
    secrets.push(FIRST_SESSION.to_owned());
    let written = lab.written();
    assert!(written.len() >= 7, "{}", written.len());
    for (name, text) in &written {
        for secret in &secrets {
            let core = secret.trim_start_matches("s:").trim_end_matches("==");
            for form in [
                core.to_owned(),
                core.replace('/', "\\/"),
                core.replace('+', "%2B").replace('/', "%2F"),
            ] {
                assert!(!text.contains(&form), "{name} contains {form}");
            }
        }
        assert!(!text.contains("Zk3"), "{name}");
    }
    let settings = report.settings.session.as_ref().unwrap();
    assert!(settings.as_str().contains("cookie panel"), "{settings:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_header_from_a_file_signs_in_too() {
    let panel = panel::start(OPTIONS).await.unwrap();
    let lab = Lab::new();
    let file = lab.root.join("login.txt");
    std::fs::write(&file, format!("X-Panel-Token: {FIRST_SESSION}\r\n\r\n")).unwrap();
    let report = lab
        .scan(&format!("http://{}/account", panel.address), |args| {
            args.header = vec![format!("@{}", file.display())];
            args.no_content = false;
        })
        .await;
    assert_eq!(
        page(&report, &panel, "/account/settings").unwrap().access,
        Some(PageAccess::LoginOnly)
    );
    assert!(lab.written().iter().all(|(_, text)| !text.contains("Zk3")));
}

#[tokio::test(flavor = "multi_thread")]
async fn problems_with_the_login_are_reported() {
    let panel = panel::start(OPTIONS).await.unwrap();
    let expired = Lab::new()
        .scan(&format!("http://{}", panel.address), |args| {
            args.cookie = vec!["panel=expired-session-value".to_owned()];
        })
        .await;
    assert!(notes(&expired).contains(messages::SESSION_NO_DIFFERENCE));
    assert!(page(&expired, &panel, "/account/settings").is_none());

    let before = panel.visits().len();
    let without_scheme = Lab::new()
        .scan(&panel.address.to_string(), |args| {
            args.cookie = vec![format!("panel={FIRST_SESSION}")];
        })
        .await;
    assert!(notes(&without_scheme).contains(messages::SESSION_NEVER_USED));
    assert!(
        panel.visits()[before..]
            .iter()
            .all(|visit| visit.cookie.is_none())
    );

    let ending = panel::start(PanelOptions {
        ends_after: Some(8),
        ..OPTIONS
    })
    .await
    .unwrap();
    let cut = Lab::new()
        .scan(&format!("http://{}", ending.address), |args| {
            args.cookie = vec![format!("panel={FIRST_SESSION}")];
        })
        .await;
    assert!(notes(&cut).contains(messages::SESSION_ENDED));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_login_nothing_changes() {
    let panel = panel::start(OPTIONS).await.unwrap();
    let report = Lab::new()
        .scan(&format!("http://{}", panel.address), |_| {})
        .await;
    assert!(report.settings.session.is_none());
    assert!(
        report
            .hosts
            .iter()
            .all(|host| host.content.iter().all(|record| record.access.is_none()))
    );
    assert!(
        panel
            .visits()
            .iter()
            .all(|visit| visit.cookie.is_none() && visit.token.is_none())
    );
}
