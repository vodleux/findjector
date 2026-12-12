#![no_main]

use findjector::report::model::ScanReport;
use findjector::report::{diff, html, markdown};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(report) = serde_json::from_slice::<ScanReport>(data) else {
        return;
    };
    let rendered = html::render(&report);
    assert!(!rendered.to_ascii_lowercase().contains("<script"));
    let _ = markdown::render(&report);
    let _ = diff::compare(&report, &report);
});
