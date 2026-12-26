#![no_main]

use findjector::recheck;
use findjector::report::model::ScanReport;
use findjector::report::{diff, html, markdown, view};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(report) = serde_json::from_slice::<ScanReport>(data) else {
        return;
    };
    let rendered = html::render(&report);
    assert!(!rendered.to_ascii_lowercase().contains("<script"));
    let _ = markdown::render(&report);
    let _ = diff::compare(&report, &report);
    let mut empty = report.clone();
    empty.hosts.clear();
    assert!(recheck::changes(&report, &report).is_empty());
    let changes = recheck::changes(&empty, &report);
    for line in view::render_recheck(&empty, &report, &changes, 100, false) {
        assert!(!line.contains('\u{1b}'));
    }
});
