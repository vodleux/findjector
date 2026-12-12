use std::collections::BTreeMap;
use std::io::{self, Read};

use flate2::read::GzDecoder;

use crate::intel::nvd::is_valid_cve_id;
use crate::messages;

const MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

pub struct EpssTable {
    pub scores: BTreeMap<String, EpssValue>,
}

#[derive(Debug, Clone, Copy)]
pub struct EpssValue {
    pub score: f64,
    pub percentile: f64,
}

pub fn load_gz(bytes: &[u8]) -> io::Result<EpssTable> {
    let decoder = GzDecoder::new(bytes);
    let mut raw = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED_BYTES.saturating_add(1))
        .read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_DECOMPRESSED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            messages::IO_FILE_TOO_LARGE,
        ));
    }
    let text = String::from_utf8_lossy(&raw);
    Ok(parse_csv(&text))
}

fn probability(text: &str) -> Option<f64> {
    let value: f64 = text.trim().parse().ok()?;
    (value.is_finite() && (0.0..=1.0).contains(&value)).then_some(value)
}

pub fn parse_csv(text: &str) -> EpssTable {
    let mut scores = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with("cve,") {
            continue;
        }
        let mut parts = line.split(',');
        let Some(cve) = parts.next().map(str::trim) else {
            continue;
        };
        if !is_valid_cve_id(cve) {
            continue;
        }
        let Some(score) = parts.next().and_then(probability) else {
            continue;
        };
        let Some(percentile) = parts.next().and_then(probability) else {
            continue;
        };
        scores.insert(cve.to_owned(), EpssValue { score, percentile });
    }
    EpssTable { scores }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn parses_scores_and_skips_invalid_rows() {
        let table = parse_csv(
            "#model_version:v2025\ncve,epss,percentile\nCVE-2024-4577,0.94,0.99\nCVE-bad,0.1,0.1\nCVE-2023-0001,1.5,0.2\nCVE-2023-0002,NaN,0.2\n",
        );
        assert_eq!(table.scores.len(), 1);
        let value = table.scores.get("CVE-2024-4577").unwrap();
        assert!((value.score - 0.94).abs() < f64::EPSILON);
    }

    #[test]
    fn gzip_input_is_decoded_and_corrupt_input_fails() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(b"cve,epss,percentile\nCVE-2024-4577,0.5,0.5\n")
            .unwrap();
        let bytes = encoder.finish().unwrap();
        assert_eq!(load_gz(&bytes).unwrap().scores.len(), 1);
        assert!(load_gz(b"not gzip").is_err());
    }
}
