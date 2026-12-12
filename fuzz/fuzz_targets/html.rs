#![no_main]

use findjector::markup::analyze;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let facts = analyze(data, 64);
    assert!(facts.links.len() <= 64);
});
