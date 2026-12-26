#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use findjector::cancel::Cancel;
use findjector::cli::ScanArgs;
use findjector::config::{ReportOutputs, Settings};
use findjector::fingerprint::rules;
use findjector::intel::cache::{self, CacheStore};
use findjector::net::dns::DnsResolver;
use findjector::net::{ClientProfile, HttpClient, RedirectStop};
use findjector::output::Console;
use findjector::recheck::{RecheckPlan, run_recheck};
use findjector::report::model::{ContentSource, ScanReport, SubdomainSource, TakeoverStatus};
use findjector::report::{self, diff};
use findjector::scan::run_scan;
use findjector::scope::{AddressPolicy, Scope, Target};
use hostile_target::Fixture;
use hostile_target::http::{ENV_SECRET, FAKE_AWS_KEY};
use url::Url;

const NVD_PHP: &str = r#"{"totalResults":2,"vulnerabilities":[
 {"cve":{"id":"CVE-2024-4577","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"PHP-CGI argument injection"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"7.4.0","versionEndExcluding":"8.1.29"}]}]}]}},
 {"cve":{"id":"CVE-2099-0001","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"only newer versions"}],"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.2.0","versionEndExcluding":"8.2.5"}]}]}]}}
]}"#;

fn temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "findjector-{label}-{}-{}",
        std::process::id(),
        fastrand::u64(..)
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn seed_cache(root: &Path) {
    let mut store = CacheStore::open(root.to_path_buf()).unwrap();
    store
        .write_file(
            "nvd",
            &cache::nvd_file_name("php", "php"),
            NVD_PHP.as_bytes(),
        )
        .unwrap();
    store.record_source("nvd", 2).unwrap();
    store
        .write_file(
            "kev",
            "catalog.json",
            br#"{"vulnerabilities":[{"cveID":"CVE-2024-4577","dateAdded":"2024-06-12","knownRansomwareCampaignUse":"Known"}]}"#,
        )
        .unwrap();
    store.record_source("kev", 1).unwrap();
    store
        .write_file(
            "eol",
            &cache::eol_file_name("php"),
            br#"{"result":{"releases":[{"name":"7.4","isEol":true,"eolFrom":"2022-11-28","latest":{"name":"7.4.33"}}]}}"#,
        )
        .unwrap();
    store.record_source("eol", 1).unwrap();
    store
        .write_file(
            "osv",
            &cache::osv_file_name("npm", "jquery"),
            br#"{"vulns":[{"id":"GHSA-test-jq01-0001","aliases":["CVE-2099-0100"],"summary":"jQuery test advisory","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}],"affected":[{"package":{"name":"jquery","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"3.0.0"},{"fixed":"3.6.0"}]}]}]},{"id":"GHSA-test-jq01-0002","summary":"fixed long ago","affected":[{"package":{"name":"jquery","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.9.0"}]}]}]}]}"#,
        )
        .unwrap();
    store.record_source("osv", 1).unwrap();
}

fn settings_for(fixture: &Fixture, cache_dir: &Path) -> Settings {
    let mut settings = Settings::load(None).unwrap();
    settings.cache_dir = cache_dir.to_path_buf();
    settings.target_limits.connect_timeout = Duration::from_millis(500);
    settings.target_limits.read_timeout = Duration::from_secs(3);
    settings.target_limits.total_timeout = Duration::from_secs(5);
    settings.target_limits.max_attempts = 1;
    let base = format!("http://{}/fixture/", fixture.http);
    settings.sources.allow_local = true;
    settings.sources.crtsh = Url::parse(&format!("{base}crtsh.json")).unwrap();
    settings.sources.certspotter = Url::parse(&format!("{base}certspotter.json")).unwrap();
    settings.sources.archive = Url::parse(&format!("{base}archive.json")).unwrap();
    settings.sources.osv = Url::parse(&format!("{base}osv.json")).unwrap();
    settings
}

fn all_strings(report: &ScanReport) -> String {
    report::to_json(report).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_scan_against_hostile_fixture() {
    let fixture = hostile_target::start("127.0.0.1:0", "127.0.0.1:0")
        .await
        .unwrap();
    let work = temp_dir("acceptance");
    let cache_dir = work.join("cache");
    seed_cache(&cache_dir);
    let wordlist = work.join("subdomains.txt");
    std::fs::write(&wordlist, "www\nadmin\nsoft\nmail\nassets\n").unwrap();
    let content_words = work.join("content.txt");
    std::fs::write(
        &content_words,
        "admin\nbackup\nlogin\nreal-page\nwp-admin\nuploads\nwp-login.php\nemail\nuser\nversion\nauth\norigin-down\n",
    )
    .unwrap();

    let mut settings = settings_for(&fixture, &cache_dir);
    let mut args = ScanArgs::new(&format!("http://target.test:{}", fixture.http.port()));
    args.resolver = Some(fixture.dns.to_string());
    args.allow_private = true;
    args.offline = true;
    args.no_ports = true;
    args.subdomain_wordlist = Some(wordlist);
    args.wordlist = Some(content_words);
    args.rate = Some(200);
    args.concurrency = Some(8);
    args.parallel_hosts = Some(3);
    args.max_requests = Some(600);
    args.max_minutes = Some(2);
    args.output.output_dir = Some(work.join("reports"));
    args.resume = Some(work.join("state.json"));
    let plan = settings.apply_scan_args(&args).unwrap();
    let console = Console::new(true);
    let cancel = Cancel::new();
    let target = args.target.clone().unwrap();
    let mut outcome = run_scan(&settings, &plan, &target, &console, &cancel).await;
    let port = format!(":{}/", fixture.http.port());
    outcome
        .report
        .hosts
        .retain(|host| host.origin.as_str().ends_with(&port));
    let report = &outcome.report;
    assert_eq!(outcome.exit_code, 0, "notes: {:#?}", report.notes);

    let www = report
        .hosts
        .iter()
        .find(|host| host.host.as_str() == "www.target.test")
        .unwrap_or_else(|| {
            panic!(
                "www host missing: {:?}",
                report
                    .hosts
                    .iter()
                    .map(|host| host.origin.as_str())
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(www.status, 200);

    let technology = |id: &str| {
        www.technologies
            .iter()
            .find(|technology| technology.product == id)
            .unwrap_or_else(|| {
                panic!(
                    "{id} missing: {:?}",
                    www.technologies
                        .iter()
                        .map(|t| &t.product)
                        .collect::<Vec<_>>()
                )
            })
    };
    let php = technology("php");
    assert_eq!(php.version.as_ref().unwrap().as_str(), "7.4.3");
    let cves: Vec<&str> = php
        .findings
        .iter()
        .map(|finding| finding.cve.as_str())
        .collect();
    assert_eq!(cves, vec!["CVE-2024-4577"]);
    assert!(php.findings[0].known_exploited.is_some());
    assert!(php.lifecycle.as_ref().unwrap().end_of_life);

    let html = report::html::render(report);
    for expected in [
        "Overview",
        "Technologies",
        "Vulnerabilities",
        "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
        "end of life",
        "Details",
    ] {
        assert!(
            html.contains(expected),
            "{expected} missing from the HTML report"
        );
    }
    assert!(!html.contains("<script"));
    assert!(!html.contains('\u{1b}'));

    for width in [60, 100, 160] {
        let view = report::view::render(report, width, false);
        for row in &view {
            assert!(!row.contains('\u{1b}'), "{row}");
            assert!(!row.contains('\u{7}'), "{row}");
            assert!(
                findjector::terminal::display_width(row) <= width,
                "{width}: {row}"
            );
        }
        let text = view.join("\n");
        if width < 100 {
            continue;
        }
        for expected in [
            "Subdomains",
            "Technologies",
            "Vulnerabilities",
            "CVE-2024-4577",
            "PHP",
            "7.4.3",
            "end of life",
            "www.target.test",
        ] {
            assert!(
                text.contains(expected),
                "{expected} missing at {width}:\n{text}"
            );
        }
    }
    let apache = technology("apache_httpd");
    assert_eq!(apache.version.as_ref().unwrap().as_str(), "2.4.41");
    assert_eq!(format!("{:?}", apache.confidence), "High");
    assert_eq!(
        technology("wordpress").version.as_ref().unwrap().as_str(),
        "6.4.2"
    );
    let jquery = technology("jquery");
    assert_eq!(jquery.version.as_ref().unwrap().as_str(), "3.5.1");
    let jquery_ids: Vec<&str> = jquery
        .findings
        .iter()
        .map(|finding| finding.cve.as_str())
        .collect();
    assert_eq!(jquery_ids, vec!["CVE-2099-0100"]);
    assert_eq!(jquery.findings[0].cvss.as_ref().unwrap().score, 6.1);
    assert!(
        www.posture
            .iter()
            .any(|finding| finding.check == "csp-missing"),
        "{:?}",
        www.posture
    );
    assert!(
        www.posture
            .iter()
            .any(|finding| finding.check == "cleartext-login")
    );
    let plugin = technology("wordpress-plugins:contact-form-7");
    assert_eq!(plugin.version.as_ref().unwrap().as_str(), "5.8.4");

    let url_with = |needle: &str| {
        www.content
            .iter()
            .find(|record| record.url.as_str().contains(needle))
    };
    let secret_area = url_with("/secret-area/").expect("robots path");
    assert!(secret_area.sources.contains(&ContentSource::Robots));
    let sitemap_page = url_with("/from-sitemap/").expect("sitemap page");
    assert!(sitemap_page.sources.contains(&ContentSource::Sitemap));
    let api = url_with("/api/v1/users").expect("javascript endpoint");
    assert!(api.sources.contains(&ContentSource::Script));
    assert!(url_with("/admin/").is_some());
    assert!(
        www.javascript
            .source_maps
            .iter()
            .any(|map| map.as_str().ends_with("/static/app.js.map"))
    );
    assert_eq!(www.javascript.secrets.len(), 1);

    let checks: Vec<&str> = www
        .exposures
        .iter()
        .map(|exposure| exposure.check.as_str())
        .collect();
    assert!(checks.contains(&"git-head"), "{checks:?}");
    assert!(checks.contains(&"env-file"), "{checks:?}");
    assert!(www.stats.trap_rejections > 0, "{:?}", www.stats);

    let mark = www
        .content
        .iter()
        .find(|record| record.url.as_str().ends_with("/brand/mark.svg"))
        .unwrap_or_else(|| {
            panic!(
                "linked icon missing: {:?}",
                www.content
                    .iter()
                    .map(|record| record.url.as_str())
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(format!("{:?}", mark.kind), "Asset");
    assert_eq!(mark.status, 200);

    let soft = report
        .hosts
        .iter()
        .find(|host| host.host.as_str() == "soft.target.test")
        .expect("soft host");
    assert!(
        soft.content
            .iter()
            .any(|record| record.url.as_str().ends_with("/real-page/"))
    );
    assert!(
        soft.content.len() <= 3,
        "{:?}",
        soft.content
            .iter()
            .map(|record| record.url.as_str())
            .collect::<Vec<_>>()
    );
    assert!(soft.stats.soft404_suppressed > 0);
    assert!(
        soft.content
            .iter()
            .all(|record| !record.url.as_str().ends_with("/origin-down"))
    );
    assert!(
        soft.notes
            .iter()
            .any(|note| note.message.as_str().contains("origin server")),
        "{:?}",
        soft.notes
    );

    let panel = report
        .hosts
        .iter()
        .find(|host| host.host.as_str() == "panel.target.test")
        .expect("panel host");
    let login_pages = panel
        .content
        .iter()
        .filter(|record| {
            record
                .title
                .as_ref()
                .is_some_and(|title| title.as_str() == "Panel Login")
        })
        .count();
    assert!(
        (1..=4).contains(&login_pages),
        "{:?}",
        panel
            .content
            .iter()
            .map(|record| record.url.as_str())
            .collect::<Vec<_>>()
    );

    let autoconfig = report
        .hosts
        .iter()
        .find(|host| host.host.as_str() == "autoconfig.target.test")
        .expect("autoconfig host");
    let kept: Vec<&str> = autoconfig
        .content
        .iter()
        .map(|record| record.url.as_str())
        .collect();
    assert!(kept.len() <= 1, "{kept:?}");
    assert!(
        autoconfig
            .technologies
            .iter()
            .all(|technology| technology.product != "wordpress"),
        "{:?}",
        autoconfig.technologies
    );
    assert!(
        autoconfig
            .notes
            .iter()
            .any(|note| note.message.as_str().contains("challenges")),
        "{:?}",
        autoconfig.notes
    );

    assert!(
        report
            .hosts
            .iter()
            .all(|host| host.host.as_str() != "rebind.target.test")
    );
    let takeover = report
        .subdomains
        .takeovers
        .iter()
        .find(|takeover| takeover.subdomain.as_str() == "old.target.test")
        .expect("dangling CNAME candidate");
    assert_eq!(takeover.status, TakeoverStatus::Likely);
    assert_eq!(takeover.service.as_str(), "Microsoft Azure");
    assert!(
        report
            .subdomains
            .records
            .iter()
            .all(|record| record.name.as_str() != "evil.test")
    );

    let record_sources = |name: &str| {
        report
            .subdomains
            .records
            .iter()
            .find(|record| record.name.as_str() == name)
            .map(|record| record.sources.clone())
            .unwrap_or_else(|| {
                panic!(
                    "{name} missing: {:?}",
                    report
                        .subdomains
                        .records
                        .iter()
                        .map(|record| (record.name.as_str(), record.sources.clone()))
                        .collect::<Vec<_>>()
                )
            })
    };
    assert!(record_sources("legacy.target.test").contains(&SubdomainSource::Archive));
    assert!(record_sources("mail.target.test").contains(&SubdomainSource::Dns));
    assert!(record_sources("ns1.target.test").contains(&SubdomainSource::Dns));
    assert!(record_sources("spf.target.test").contains(&SubdomainSource::Dns));
    assert!(record_sources("origin-backend.target.test").contains(&SubdomainSource::Cname));
    assert!(record_sources("assets.target.test").contains(&SubdomainSource::Http));
    assert!(record_sources("beta-api.target.test").contains(&SubdomainSource::Http));
    assert!(record_sources("static-files.target.test").contains(&SubdomainSource::Http));
    assert!(
        report
            .hosts
            .iter()
            .any(|host| host.host.as_str() == "assets.target.test"),
        "hosts found through HTTP references are scanned"
    );
    let hidden = url_with("/hidden-admin/").expect("commented-out link");
    assert!(hidden.sources.contains(&ContentSource::Comment));
    let linked = url_with("/linked-resource/").expect("Link header target");
    assert!(linked.sources.contains(&ContentSource::Header));
    let archived = url_with("/archived-page/").expect("archived URL");
    assert!(archived.sources.contains(&ContentSource::Archive));

    let seen = fixture.journal.hosts();
    assert!(!seen.contains("evil.test"), "{seen:?}");
    assert!(
        !fixture
            .journal
            .requests()
            .iter()
            .any(|request| request.contains("169.254.169.254"))
    );

    let everything = all_strings(report);
    assert!(!everything.contains('\u{1b}'));
    assert!(!everything.contains(ENV_SECRET));
    assert!(!everything.contains(FAKE_AWS_KEY));

    let reports = work.join("reports");
    let stem = format!(
        "findjector-{}",
        findjector::sanitize::safe_file_component(&target)
    );
    for extension in ["json", "md", "html", "sarif", "csv"] {
        let path = reports.join(format!("{stem}.{extension}"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} missing", path.display()));
        assert!(!text.contains('\u{1b}'), "{extension}");
        assert!(!text.contains(ENV_SECRET), "{extension}");
        assert!(!text.contains(FAKE_AWS_KEY), "{extension}");
    }
    let html = std::fs::read_to_string(reports.join(format!("{stem}.html"))).unwrap();
    assert!(!html.to_ascii_lowercase().contains("<script"));
    let parsed = report::read_json(&reports.join(format!("{stem}.json"))).unwrap();
    assert!(diff::compare(&parsed, &parsed).is_empty());

    let requests = fixture.journal.requests().len();
    let rechecked = run_recheck(
        &settings,
        &RecheckPlan {
            offline: true,
            outputs: ReportOutputs::default(),
        },
        &rules::builtin().unwrap(),
        &parsed,
        &console,
        &cancel,
    )
    .await;
    assert!(rechecked.changes.is_empty(), "{:?}", rechecked.changes);
    assert_eq!(
        rechecked.report.summary.potential_cves,
        report.summary.potential_cves
    );
    assert_eq!(fixture.journal.requests().len(), requests);
    let sarif: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(reports.join(format!("{stem}.sarif"))).unwrap(),
    )
    .unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(work.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["completed"], true);
    let _ = std::fs::remove_dir_all(work);
}

fn client_for(fixture: &Fixture, host: &str) -> (HttpClient, Url) {
    let settings = Settings::load(None).unwrap();
    let target = Target::parse(&format!("http://{host}:{}", fixture.http.port())).unwrap();
    let resolver = Arc::new(DnsResolver::new(Some(fixture.dns)).unwrap());
    let mut limits = settings.target_limits.clone();
    limits.total_timeout = Duration::from_secs(10);
    limits.read_timeout = Duration::from_secs(5);
    limits.max_attempts = 1;
    let client = HttpClient::new(
        ClientProfile {
            scope: Scope::for_target(&target),
            policy: AddressPolicy::for_target(&target, true),
            limits,
            throttle: settings.throttle.clone(),
            user_agent: settings.user_agent.clone(),
            insecure_tls: false,
            require_https: false,
            allow_post: false,
        },
        resolver,
    )
    .unwrap();
    let origin = Url::parse(&format!("http://{host}:{}/", fixture.http.port())).unwrap();
    (client, origin)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_limits_hold_against_hostile_responses() {
    let fixture = hostile_target::start("127.0.0.1:0", "127.0.0.1:0")
        .await
        .unwrap();
    let (client, origin) = client_for(&fixture, "www.target.test");
    let limits = client.limits().clone();

    let bomb = client
        .get(&origin.join("gzip-bomb").unwrap())
        .await
        .unwrap();
    assert!(bomb.truncated);
    assert!(bomb.body.len() <= limits.max_decoded_bytes);

    let huge = client.get(&origin.join("huge").unwrap()).await.unwrap();
    assert!(huge.truncated);
    assert!(huge.body.len() <= limits.max_body_bytes);

    assert!(
        client
            .get(&origin.join("many-headers").unwrap())
            .await
            .is_err()
    );
    assert!(client.get(&origin.join("slow").unwrap()).await.is_err());

    let loop_trail = client
        .get_following(&origin.join("loop/a").unwrap())
        .await
        .unwrap();
    assert_eq!(loop_trail.stopped, Some(RedirectStop::Loop));
    let out = client
        .get_following(&origin.join("redirect-out").unwrap())
        .await
        .unwrap();
    assert!(matches!(out.stopped, Some(RedirectStop::OutOfScope(_))));
    let metadata = client
        .get_following(&origin.join("redirect-metadata").unwrap())
        .await
        .unwrap();
    assert!(matches!(
        metadata.stopped,
        Some(RedirectStop::OutOfScope(_))
    ));

    let (rebind_client, rebind_origin) = client_for(&fixture, "rebind.target.test");
    let refused = rebind_client.get(&rebind_origin).await.unwrap_err();
    assert!(refused.to_string().contains("169.254.169.254"), "{refused}");
    assert!(!fixture.journal.hosts().contains("rebind.target.test"));
}
