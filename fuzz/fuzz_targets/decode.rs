#![no_main]

use findjector::net::decode::{ContentCoding, decode_body};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for coding in [
        ContentCoding::Identity,
        ContentCoding::Gzip,
        ContentCoding::Deflate,
    ] {
        let decoded = decode_body(data, coding, 64 * 1024);
        assert!(decoded.body.len() <= 64 * 1024);
    }
});
