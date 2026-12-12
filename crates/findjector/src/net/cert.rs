use crate::clock::{CivilDate, days_from_civil};

const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_OID: u8 = 0x06;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_BOOLEAN: u8 = 0x01;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_VERSION: u8 = 0xa0;
const TAG_EXTENSIONS: u8 = 0xa3;
const TAG_DNS_NAME: u8 = 0x82;
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
const MAX_NAMES: usize = 500;
const MAX_TEXT: usize = 253;
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateFacts {
    pub dns_names: Vec<String>,
    pub subject_common_name: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub self_issued: bool,
}

struct Element<'a> {
    tag: u8,
    content: &'a [u8],
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    fn next(&mut self) -> Option<Element<'a>> {
        let (&tag, after_tag) = self.rest.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, after_length) = after_tag.split_first()?;
        let (length, body) = if first < 0x80 {
            (usize::from(first), after_length)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 3 {
                return None;
            }
            let bytes = after_length.get(..count)?;
            let length = bytes
                .iter()
                .fold(0_usize, |total, byte| (total << 8) | usize::from(*byte));
            (length, after_length.get(count..)?)
        };
        let content = body.get(..length)?;
        self.rest = body.get(length..)?;
        Some(Element { tag, content })
    }

    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let element = self.next()?;
        (element.tag == tag).then_some(element.content)
    }
}

fn text(bytes: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(bytes).ok()?;
    let cleaned: String = value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_TEXT)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn name_attribute(name: &[u8], oid: &[u8]) -> Option<String> {
    let mut rdns = Reader::new(name);
    while let Some(rdn) = rdns.next() {
        if rdn.tag != TAG_SET {
            continue;
        }
        let mut attributes = Reader::new(rdn.content);
        while let Some(attribute) = attributes.next() {
            if attribute.tag != TAG_SEQUENCE {
                continue;
            }
            let mut fields = Reader::new(attribute.content);
            let Some(kind) = fields.expect(TAG_OID) else {
                continue;
            };
            if kind == oid
                && let Some(value) = fields.next()
            {
                return text(value.content);
            }
        }
    }
    None
}

fn digits(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub fn parse_time(element_tag: u8, bytes: &[u8]) -> Option<i64> {
    let (year, rest) = match element_tag {
        TAG_UTC_TIME => {
            let short = digits(bytes.get(..2)?)?;
            let year = short.saturating_add(if short >= 50 { 1_900 } else { 2_000 });
            (year, bytes.get(2..)?)
        }
        TAG_GENERALIZED_TIME => (digits(bytes.get(..4)?)?, bytes.get(4..)?),
        _ => return None,
    };
    if rest.last() != Some(&b'Z') || rest.len() != 11 {
        return None;
    }
    let field = |start: usize| rest.get(start..start.checked_add(2)?).and_then(digits);
    let month = u8::try_from(field(0)?).ok()?;
    let day = u8::try_from(field(2)?).ok()?;
    let hour = field(4)?;
    let minute = field(6)?;
    let second = field(8)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(CivilDate { year, month, day });
    days.checked_mul(SECONDS_PER_DAY)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

fn subject_alt_names(extensions: &[u8], names: &mut Vec<String>) {
    let mut outer = Reader::new(extensions);
    let Some(list) = outer.expect(TAG_SEQUENCE) else {
        return;
    };
    let mut entries = Reader::new(list);
    while let Some(entry) = entries.next() {
        if entry.tag != TAG_SEQUENCE {
            continue;
        }
        let mut fields = Reader::new(entry.content);
        if fields.expect(TAG_OID) != Some(OID_SUBJECT_ALT_NAME) {
            continue;
        }
        if fields.peek_tag() == Some(TAG_BOOLEAN) {
            let _ = fields.next();
        }
        let Some(value) = fields.expect(TAG_OCTET_STRING) else {
            continue;
        };
        let mut wrapper = Reader::new(value);
        let Some(general_names) = wrapper.expect(TAG_SEQUENCE) else {
            continue;
        };
        let mut items = Reader::new(general_names);
        while let Some(item) = items.next() {
            if item.tag == TAG_DNS_NAME
                && names.len() < MAX_NAMES
                && let Some(name) = text(item.content)
            {
                let lowered = name.to_ascii_lowercase();
                if !names.contains(&lowered) {
                    names.push(lowered);
                }
            }
        }
    }
}

pub fn parse(der: &[u8]) -> Option<CertificateFacts> {
    if der.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    let mut certificate = Reader::new(Reader::new(der).expect(TAG_SEQUENCE)?);
    let mut tbs = Reader::new(certificate.expect(TAG_SEQUENCE)?);
    if tbs.peek_tag() == Some(TAG_VERSION) {
        tbs.next()?;
    }
    tbs.next()?;
    tbs.expect(TAG_SEQUENCE)?;
    let issuer = tbs.expect(TAG_SEQUENCE)?;
    let mut validity = Reader::new(tbs.expect(TAG_SEQUENCE)?);
    let not_before = validity
        .next()
        .and_then(|time| parse_time(time.tag, time.content));
    let not_after = validity
        .next()
        .and_then(|time| parse_time(time.tag, time.content));
    let subject = tbs.expect(TAG_SEQUENCE)?;
    tbs.expect(TAG_SEQUENCE)?;
    let mut facts = CertificateFacts {
        dns_names: Vec::new(),
        subject_common_name: name_attribute(subject, OID_COMMON_NAME),
        issuer: name_attribute(issuer, OID_ORGANIZATION)
            .or_else(|| name_attribute(issuer, OID_COMMON_NAME)),
        not_before,
        not_after,
        self_issued: issuer == subject,
    };
    while !tbs.is_empty() {
        let element = tbs.next()?;
        if element.tag == TAG_EXTENSIONS {
            subject_alt_names(element.content, &mut facts.dns_names);
        }
    }
    Some(facts)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const TEST_CERT_B64: &str = include_str!("../../tests/fixtures/test-cert.der.b64");

    pub(crate) fn decode_base64(input: &str) -> Vec<u8> {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let mut buffer = 0_u32;
        let mut bits = 0_u32;
        for byte in input
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
        {
            let value = alphabet
                .iter()
                .position(|candidate| *candidate == byte)
                .unwrap();
            buffer = (buffer << 6) | u32::try_from(value).unwrap();
            bits = bits.saturating_add(6);
            if bits >= 8 {
                bits = bits.saturating_sub(8);
                out.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
            }
        }
        out
    }

    #[test]
    fn real_certificate_is_parsed() {
        let der = decode_base64(TEST_CERT_B64);
        let facts = parse(&der).unwrap();
        assert_eq!(
            facts.dns_names,
            vec![
                "target.test",
                "www.target.test",
                "api.target.test",
                "*.cdn.target.test"
            ]
        );
        assert_eq!(facts.subject_common_name.as_deref(), Some("target.test"));
        assert_eq!(facts.issuer.as_deref(), Some("Findjector Test CA"));
        assert_eq!(facts.not_before, Some(1_767_225_600));
        assert_eq!(facts.not_after, Some(1_798_761_600));
        assert!(!facts.self_issued);
    }

    #[test]
    fn times_are_converted() {
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101000000Z"), Some(0));
        assert_eq!(
            parse_time(TAG_UTC_TIME, b"491231235959Z"),
            Some(2_524_607_999)
        );
        assert_eq!(
            parse_time(TAG_GENERALIZED_TIME, b"20500101000000Z"),
            Some(2_524_608_000)
        );
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101000000"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"701301000000Z"), None);
        assert_eq!(parse_time(0x05, b"700101000000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101000000X"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"7a0101000000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101-10000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101+10000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700001000000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700132000000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101240000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101006000Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101000061Z"), None);
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101235960Z"), Some(86_400));
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = content.len();
        if length < 0x80 {
            out.push(u8::try_from(length).unwrap());
        } else {
            let bytes = u32::try_from(length).unwrap().to_be_bytes();
            out.extend([0x83, bytes[1], bytes[2], bytes[3]]);
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn alternative_names_are_capped_and_deduplicated() {
        let mut general = der(TAG_DNS_NAME, b"h0.test");
        general.extend(der(TAG_DNS_NAME, b"H0.TEST"));
        for index in 1..=MAX_NAMES {
            general.extend(der(TAG_DNS_NAME, format!("h{index}.test").as_bytes()));
        }
        let mut field = der(TAG_OID, OID_SUBJECT_ALT_NAME);
        field.extend(der(TAG_BOOLEAN, &[0]));
        field.extend(der(TAG_OCTET_STRING, &der(TAG_SEQUENCE, &general)));
        let extensions = der(TAG_SEQUENCE, &der(TAG_SEQUENCE, &field));
        let mut names = Vec::new();
        subject_alt_names(&extensions, &mut names);
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(names.first().map(String::as_str), Some("h0.test"));
        assert!(names.contains(&format!("h{}.test", MAX_NAMES - 1)));
        assert!(!names.contains(&format!("h{MAX_NAMES}.test")));
    }

    #[test]
    fn malformed_input_is_rejected_without_panicking() {
        let der = decode_base64(TEST_CERT_B64);
        for cut in 0..der.len() {
            let _ = parse(der.get(..cut).unwrap());
        }
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(parse(&[0x1f, 0x01, 0x00]).is_none());
        assert!(parse(&vec![0_u8; MAX_CERTIFICATE_BYTES + 1]).is_none());
        let mut padded = der.clone();
        padded.resize(64 * 1024, 0);
        assert!(parse(&padded).is_some());
        padded.push(0);
        assert!(parse(&padded).is_none());
    }

    #[test]
    fn reader_accepts_only_definite_lengths_up_to_three_bytes() {
        let content = |bytes: &[u8]| {
            Reader::new(bytes)
                .next()
                .map(|element| element.content.len())
        };
        assert_eq!(content(&[0x04, 0x00]), Some(0));
        assert_eq!(content(&[0x00, 0x01, 0xaa]), Some(1));
        assert_eq!(content(&[0x1f, 0x00]), None);
        let mut indefinite = vec![0x04, 0x80];
        indefinite.extend(std::iter::repeat_n(0_u8, 200));
        assert_eq!(content(&indefinite), None);
        assert_eq!(content(&[0x04, 0x81, 0x02, 0xaa, 0xbb]), Some(2));
        assert_eq!(
            content(&[0x04, 0x83, 0x00, 0x00, 0x02, 0xaa, 0xbb]),
            Some(2)
        );
        assert_eq!(
            content(&[0x04, 0x84, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb]),
            None
        );
        assert_eq!(content(&[0x04, 0x05, 0xaa]), None);
    }
}
