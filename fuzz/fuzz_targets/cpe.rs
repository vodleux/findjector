#![no_main]

use findjector::intel::cpe;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Some(parsed) = cpe::parse(text) {
        let formatted = cpe::format_name(&parsed.vendor, &parsed.product, parsed.version.value());
        if formatted.len() <= 512 {
            let again = cpe::parse(&formatted);
            assert!(again.is_some(), "{formatted:?}");
            assert_eq!(
                again.map(|cpe| (cpe.vendor, cpe.product)),
                Some((parsed.vendor, parsed.product))
            );
        }
    }
});
