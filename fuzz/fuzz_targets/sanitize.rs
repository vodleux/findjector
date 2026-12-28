#![no_main]

use findjector::sanitize::{SafeText, escape_markdown, strip_unsafe};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let cleaned = strip_unsafe(&text, 300);
    assert!(!cleaned.chars().any(|ch| ch.is_control()));
    assert!(cleaned.chars().count() <= 301);
    let safe = SafeText::from_untrusted(&text);
    assert!(!safe.as_str().contains('\u{1b}'));
    let escaped = escape_markdown(safe.as_str());
    assert!(!escaped.replace("@<!-- -->", "@").contains('<'));
    assert!(!escaped.contains("://"));
    let html = findjector::report::html::escape(&text);
    assert!(!html.contains('<') && !html.contains('"'));
});
