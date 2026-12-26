#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use findjector::intel::cache::{self, CacheStore};
use findjector::report;

const BANNER: &str = "PHP/8.1.2-1ubuntu2.14";

struct Lab {
    root: PathBuf,
    target: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buffer = [0_u8; 4_096];
            let read = stream.read(&mut buffer).unwrap_or(0);
            let home = buffer[..read].starts_with(b"GET / ");
            let (status, body) = if home {
                ("200 OK", "<html><title>Lab</title>home</html>")
            } else {
                ("404 Not Found", "missing")
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nX-Powered-By: {BANNER}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    target
}

impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "findjector-cli-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::create_dir(&root).unwrap();
        Self {
            root,
            target: serve(),
        }
    }

    fn path(&self, name: &str) -> String {
        self.root.join(name).to_str().unwrap().to_owned()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_findjector"))
            .args(args)
            .env("FINDJECTOR_CACHE_DIR", self.root.join("cache"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env_remove("FINDJECTOR_NVD_API_KEY")
            .current_dir(&self.root)
            .output()
            .unwrap()
    }

    fn code(&self, args: &[&str]) -> i32 {
        let output = self.run(args);
        output.status.code().unwrap_or_else(|| {
            panic!("{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        })
    }

    fn scan(&self, directory: &str) {
        let output = self.run(&[
            "-q",
            "scan",
            &self.target,
            "--offline",
            "--no-ports",
            "--rate",
            "500",
            "--max-requests",
            "20",
            "-o",
            directory,
        ]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn cache_cve(&self, id: &str) {
        let mut store = CacheStore::open(self.root.join("cache")).unwrap();
        let record = format!(
            r#"{{"totalResults":1,"vulnerabilities":[{{"cve":{{"id":"{id}","vulnStatus":"Analyzed","published":"2026-01-01T00:00:00.000","configurations":[{{"nodes":[{{"cpeMatch":[{{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8.1.30"}}]}}]}}]}}}}]}}"#
        );
        store
            .write_file(
                "nvd",
                &cache::nvd_file_name("php", "php"),
                record.as_bytes(),
            )
            .unwrap();
        store.record_source("nvd", 1).unwrap();
    }
}

fn json_reports(directory: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "json"))
        .collect();
    found.sort();
    found
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn every_command_explains_itself_and_rejects_bad_usage() {
    let lab = Lab::new();
    std::fs::write(
        lab.root.join("good.toml"),
        "[[product]]\nid = \"demo\"\nname = \"Demo\"\ncategory = \"cms\"\nsource_package = \"demo{major}\"\n",
    )
    .unwrap();
    for args in [
        &["--help"][..],
        &["--version"],
        &["scan", "--help"],
        &["update", "--help"],
        &["diff", "--help"],
        &["recheck", "--help"],
        &["rules", "--help"],
        &["rules", "list"],
        &["rules", "check", "good.toml"],
        &["rules", "list", "--rules", "good.toml"],
    ] {
        let output = lab.run(args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(!output.stdout.is_empty(), "{args:?}");
    }
    for args in [
        &[][..],
        &["scan"],
        &["diff", "one.json"],
        &["recheck"],
        &["recheck", "a.json", "b.json", "--html", "x.html"],
        &["recheck", "a.json", "--in-place", "--json", "x.json"],
        &["update", "--source", "nope"],
        &["update", "--cpe", "nope"],
        &["scan", "com"],
        &["scan", "127.0.0.1", "--ports", "0"],
        &["scan", "127.0.0.1", "--ports", "22", "--no-ports"],
        &["unknown"],
        &["rules", "check"],
    ] {
        assert_ne!(lab.code(args), 0, "{args:?}");
    }
    std::fs::write(lab.root.join("bad.toml"), "[[product]]\nid = \"X\"\n").unwrap();
    assert_ne!(lab.code(&["rules", "check", "bad.toml"]), 0);
}

#[test]
fn a_scan_writes_every_report_and_diff_compares_them() {
    let lab = Lab::new();
    lab.cache_cve("CVE-2026-0001");
    lab.scan("first");
    let names: Vec<String> = std::fs::read_dir(lab.root.join("first"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter_map(|path| Some(path.extension()?.to_str()?.to_owned()))
        .collect();
    for kind in ["json", "md", "html", "sarif", "csv"] {
        assert!(names.iter().any(|name| name == kind), "{kind}");
    }
    let first = json_reports(&lab.root.join("first")).remove(0);
    let first = first.to_str().unwrap();
    let parsed = report::read_json(Path::new(first)).unwrap();
    assert_eq!(parsed.summary.potential_cves, 1);
    lab.cache_cve("CVE-2026-0002");
    lab.scan("second");
    let second = json_reports(&lab.root.join("second")).remove(0);
    let second = second.to_str().unwrap();
    assert_eq!(lab.code(&["diff", first, first, "--fail-on-new"]), 0);
    let output = lab.run(&["diff", first, second, "--fail-on-new"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(text(&output).contains("CVE-2026-0002") && text(&output).contains("CVE-2026-0001"));
    let output = lab.run(&["diff", first, second, "--json"]);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["cves"]["added"].as_array().unwrap().len(), 1);
}

#[test]
fn a_recheck_in_place_reports_each_change_once() {
    let lab = Lab::new();
    lab.scan("reports");
    let report = json_reports(&lab.root.join("reports")).remove(0);
    let report = report.to_str().unwrap();
    let copy = lab.path("copy.json");
    std::fs::copy(report, &copy).unwrap();
    lab.cache_cve("CVE-2026-0001");
    let recheck = |extra: &[&str]| {
        let mut args = vec!["recheck", report, "--offline", "--fail-on-new"];
        args.extend(extra);
        lab.run(&args)
    };
    for _ in 0..2 {
        let output = recheck(&[]);
        assert_eq!(output.status.code(), Some(3));
        assert!(text(&output).contains("CVE-2026-0001"));
    }
    assert_eq!(
        std::fs::read(report).unwrap(),
        std::fs::read(&copy).unwrap()
    );
    assert_eq!(recheck(&["--in-place"]).status.code(), Some(3));
    let after = report::read_json(Path::new(report)).unwrap();
    assert_eq!(after.summary.potential_cves, 1);
    assert!(after.rechecked_at.is_some());
    let output = recheck(&["--in-place"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(!text(&output).contains("CVE-2026-0001"));
}

#[test]
fn several_reports_are_rechecked_together() {
    let lab = Lab::new();
    let other = Lab::new();
    lab.scan("reports");
    other.scan("reports");
    let mine = json_reports(&lab.root.join("reports")).remove(0);
    let theirs = json_reports(&other.root.join("reports")).remove(0);
    lab.cache_cve("CVE-2026-0001");
    let (mine, theirs) = (mine.to_str().unwrap(), theirs.to_str().unwrap());
    let run = |reports: &[&str], extra: &[&str]| {
        let mut args = vec!["-q", "recheck", "--offline", "--fail-on-new"];
        args.extend(reports);
        args.extend(extra);
        lab.code(&args)
    };
    assert_eq!(run(&[mine, mine], &["-o", "out"]), 2);
    assert_eq!(run(&[mine, theirs], &["-o", "out"]), 3);
    assert_eq!(json_reports(&lab.root.join("out")).len(), 2);
    std::fs::write(lab.root.join("broken.json"), "{").unwrap();
    assert_eq!(
        run(&["broken.json", mine, theirs], &["--in-place"]),
        1,
        "an unreadable report is an error"
    );
    for path in [mine, theirs] {
        let report = report::read_json(Path::new(path)).unwrap();
        assert_eq!(report.summary.potential_cves, 1, "{path}");
    }
    assert_eq!(std::fs::read(lab.root.join("broken.json")).unwrap(), b"{");
    assert_eq!(run(&[mine, theirs], &["--in-place"]), 0);
}

fn errors(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn offline_scan<'a>(target: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "scan",
        target,
        "--offline",
        "--no-ports",
        "--rate",
        "500",
        "--max-requests",
        "20",
    ];
    args.extend(extra);
    args
}

#[test]
fn an_unwritable_report_path_stops_the_scan_before_it_starts() {
    let lab = Lab::new();
    std::fs::create_dir(lab.root.join("taken")).unwrap();
    for (flag, path) in [
        ("--json", "missing/report.json"),
        ("--html", "taken"),
        ("--csv", "/dev/null"),
        ("--sarif", "/dev/stderr"),
    ] {
        let output = lab.run(&offline_scan(&lab.target, &[flag, path]));
        assert_eq!(output.status.code(), Some(1), "{path}");
        let stderr = errors(&output);
        assert!(stderr.contains("cannot write"), "{stderr}");
        assert!(!stderr.contains("[probe]"), "{stderr}");
    }
}

#[test]
fn two_outputs_cannot_share_one_file() {
    let lab = Lab::new();
    for extra in [
        ["--json", "same", "--markdown", "same"],
        ["--html", "same", "--resume", "./same"],
        ["--jsonl", "same", "--csv", "same"],
    ] {
        let output = lab.run(&offline_scan(&lab.target, &extra));
        assert_eq!(output.status.code(), Some(1), "{extra:?}");
        assert!(errors(&output).contains("is also the file of"));
        assert!(!lab.root.join("same").exists(), "{extra:?}");
    }
}

#[test]
fn a_refused_target_is_named_once_and_has_no_overview() {
    let lab = Lab::new();
    std::fs::write(
        lab.root.join("targets"),
        format!("ftp://user:hunter2@example.test\n{}\n", lab.target),
    )
    .unwrap();
    let output = lab.run(&[
        "scan",
        "-T",
        "targets",
        "--offline",
        "--no-ports",
        "--rate",
        "500",
        "--max-requests",
        "20",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = errors(&output);
    assert!(stderr.contains("ftp://***@example.test: "), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
    assert_eq!(stderr.matches("unsupported scheme").count(), 1, "{stderr}");
    assert_eq!(
        text(&output).matches("Overview").count() + stderr.matches("Overview").count(),
        1
    );
    let output = lab.run(&["scan", "ftp://example.test"]);
    let all = text(&output) + &errors(&output);
    assert_eq!(all.matches("unsupported scheme").count(), 1, "{all}");
    assert!(!all.contains("Overview"), "{all}");
}
