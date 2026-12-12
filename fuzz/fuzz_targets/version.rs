#![no_main]

use findjector::intel::version::{Version, VersionScheme};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str)| {
    for scheme in [VersionScheme::Generic, VersionScheme::OpenSslLetter] {
        let left = Version::parse(data.0, scheme);
        let right = Version::parse(data.1, scheme);
        if let (Some(left), Some(right)) = (left, right) {
            assert_eq!(left.cmp(&right), right.cmp(&left).reverse());
            assert_eq!(left.cmp(&left), std::cmp::Ordering::Equal);
        }
    }
});
