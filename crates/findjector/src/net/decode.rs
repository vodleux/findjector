use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentCoding {
    Identity,
    Gzip,
    Deflate,
    Unsupported,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Decoded {
    pub body: Vec<u8>,
    pub truncated: bool,
    pub corrupt: bool,
}

impl Decoded {
    pub fn is_unreadable(&self, coding: ContentCoding, partial: bool) -> bool {
        coding == ContentCoding::Unsupported || (self.corrupt && (!partial || self.body.is_empty()))
    }
}

pub fn parse_content_coding(header: Option<&str>) -> ContentCoding {
    let Some(value) = header else {
        return ContentCoding::Identity;
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => ContentCoding::Identity,
        "gzip" | "x-gzip" => ContentCoding::Gzip,
        "deflate" => ContentCoding::Deflate,
        _ => ContentCoding::Unsupported,
    }
}

fn read_limited<R: Read>(reader: R, limit: usize) -> Decoded {
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut body = Vec::new();
    let corrupt = reader.take(cap).read_to_end(&mut body).is_err();
    let truncated = body.len() > limit;
    body.truncate(limit);
    Decoded {
        body,
        truncated,
        corrupt,
    }
}

pub fn decode_body(raw: &[u8], coding: ContentCoding, limit: usize) -> Decoded {
    match coding {
        ContentCoding::Identity | ContentCoding::Unsupported => read_limited(raw, limit),
        ContentCoding::Gzip => read_limited(GzDecoder::new(raw), limit),
        ContentCoding::Deflate => {
            let zlib = read_limited(ZlibDecoder::new(raw), limit);
            if zlib.corrupt && zlib.body.is_empty() {
                read_limited(DeflateDecoder::new(raw), limit)
            } else {
                zlib
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn recognises_codings() {
        assert_eq!(parse_content_coding(None), ContentCoding::Identity);
        assert_eq!(parse_content_coding(Some(" GZIP ")), ContentCoding::Gzip);
        assert_eq!(
            parse_content_coding(Some("deflate")),
            ContentCoding::Deflate
        );
        assert_eq!(parse_content_coding(Some("br")), ContentCoding::Unsupported);
        assert_eq!(
            parse_content_coding(Some("gzip, gzip")),
            ContentCoding::Unsupported
        );
    }

    #[test]
    fn decodes_gzip_within_limit() {
        let decoded = decode_body(&gzip(b"merhaba"), ContentCoding::Gzip, 100);
        assert_eq!(decoded.body, b"merhaba");
        assert!(!decoded.truncated && !decoded.corrupt);
    }

    #[test]
    fn gzip_bomb_is_cut_at_limit() {
        let bomb = gzip(&vec![0_u8; 8 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        let decoded = decode_body(&bomb, ContentCoding::Gzip, 1024);
        assert_eq!(decoded.body.len(), 1024);
        assert!(decoded.truncated);
    }

    #[test]
    fn corrupt_gzip_is_flagged_without_panicking() {
        let decoded = decode_body(b"\x1f\x8b\x08\x00bozuk-veri", ContentCoding::Gzip, 100);
        assert!(decoded.corrupt);
    }

    #[test]
    fn deflate_accepts_zlib_and_raw_streams() {
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(b"zlib").unwrap();
        let mut raw = DeflateEncoder::new(Vec::new(), Compression::default());
        raw.write_all(b"ham").unwrap();
        assert_eq!(
            decode_body(&zlib.finish().unwrap(), ContentCoding::Deflate, 100).body,
            b"zlib"
        );
        assert_eq!(
            decode_body(&raw.finish().unwrap(), ContentCoding::Deflate, 100).body,
            b"ham"
        );
    }

    #[test]
    fn identity_body_is_capped() {
        let decoded = decode_body(&[1_u8; 50], ContentCoding::Identity, 10);
        assert_eq!(decoded.body.len(), 10);
        assert!(decoded.truncated);
    }

    #[test]
    fn identity_aliases_and_exact_limits() {
        assert_eq!(
            parse_content_coding(Some("identity")),
            ContentCoding::Identity
        );
        assert_eq!(parse_content_coding(Some(" ")), ContentCoding::Identity);
        assert_eq!(parse_content_coding(Some("x-gzip")), ContentCoding::Gzip);
        let exact = decode_body(&[7_u8; 10], ContentCoding::Identity, 10);
        assert_eq!(exact.body.len(), 10);
        assert!(!exact.truncated);
        let unsupported = decode_body(b"raw", ContentCoding::Unsupported, 10);
        assert_eq!(unsupported.body, b"raw");
    }

    #[test]
    fn valid_empty_or_partial_zlib_is_not_reread_as_raw_deflate() {
        let mut empty = ZlibEncoder::new(Vec::new(), Compression::default());
        empty.write_all(b"").unwrap();
        let decoded = decode_body(&empty.finish().unwrap(), ContentCoding::Deflate, 100);
        assert!(decoded.body.is_empty());
        assert!(!decoded.corrupt);
        let mut long = ZlibEncoder::new(Vec::new(), Compression::none());
        long.write_all(&[b'z'; 4096]).unwrap();
        let stream = long.finish().unwrap();
        let cut = stream.get(..stream.len() / 2).unwrap();
        let partial = decode_body(cut, ContentCoding::Deflate, 10_000);
        assert!(partial.corrupt);
        assert!(!partial.body.is_empty());
        assert!(partial.body.iter().all(|byte| *byte == b'z'));
    }

    #[test]
    fn the_readable_start_of_a_partial_body_is_used() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let text: String = (0..20_000).map(|index| format!("line {index}\n")).collect();
        std::io::Write::write_all(&mut encoder, text.as_bytes()).unwrap();
        let full = encoder.finish().unwrap();
        let cut = full.get(..full.len() / 2).unwrap();
        let decoded = decode_body(cut, ContentCoding::Gzip, 1 << 22);
        assert!(decoded.corrupt && decoded.body.starts_with(b"line 0\nline 1\n"));
        assert!(!decoded.is_unreadable(ContentCoding::Gzip, true));
        assert!(decoded.is_unreadable(ContentCoding::Gzip, false));
        let noise = decode_body(b"not gzip", ContentCoding::Gzip, 100);
        assert!(noise.is_unreadable(ContentCoding::Gzip, true));
        let plain = decode_body(b"x", ContentCoding::Unsupported, 100);
        assert!(plain.is_unreadable(ContentCoding::Unsupported, true));
        assert!(
            !decode_body(&full, ContentCoding::Gzip, 1 << 22)
                .is_unreadable(ContentCoding::Gzip, false)
        );
    }
}
