#![no_main]

use findjector::fingerprint::rules;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if text.len() > 4096 {
        return;
    }
    let _ = rules::validate_text("fuzz.toml", text);
});
