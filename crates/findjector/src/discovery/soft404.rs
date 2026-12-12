use crate::hash::fnv64;
use crate::markup::HtmlFacts;
use crate::net::HttpResponse;

const FINGERPRINT_BODY_LIMIT: usize = 256 * 1024;
const MIN_REFLECTED_TOKEN_LEN: usize = 3;
const VOLATILE_TOKEN_MIN_LEN: usize = 6;
const REFLECTION_MARKER: &str = "\u{1}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    pub status: u16,
    pub redirect: Option<String>,
    pub content_type: String,
    pub length: usize,
    pub words: usize,
    pub tag_hash: u64,
    pub tag_count: usize,
    pub text_hash: u64,
}

struct NormalizedText {
    text: String,
    words: usize,
}

fn replace_reflections(text: &str, reflected: &[&str]) -> String {
    let mut current = text.to_lowercase();
    let mut tokens: Vec<String> = reflected
        .iter()
        .map(|token| token.to_lowercase())
        .filter(|token| token.len() >= MIN_REFLECTED_TOKEN_LEN)
        .collect();
    tokens.sort_by_key(|token| std::cmp::Reverse(token.len()));
    for token in tokens {
        if current.contains(&token) {
            current = current.replace(&token, REFLECTION_MARKER);
        }
    }
    current
}

fn is_volatile(token: &str) -> bool {
    let has_digit = token.chars().any(|ch| ch.is_ascii_digit());
    if !has_digit {
        return false;
    }
    let all_digits = token.chars().all(|ch| ch.is_ascii_digit());
    all_digits || token.chars().count() >= VOLATILE_TOKEN_MIN_LEN
}

fn normalize(text: &str, reflected: &[&str]) -> NormalizedText {
    let replaced = replace_reflections(text, reflected);
    let mut output = String::with_capacity(replaced.len());
    let mut token = String::new();
    let mut words: usize = 0;
    let mut pending_space = false;

    let flush = |token: &mut String, output: &mut String, words: &mut usize| {
        if token.is_empty() {
            return;
        }
        if is_volatile(token) {
            output.push('0');
        } else {
            output.push_str(token);
        }
        *words = words.saturating_add(1);
        token.clear();
    };

    for ch in replaced.chars() {
        if ch.is_alphanumeric() {
            if pending_space && !output.is_empty() && token.is_empty() {
                output.push(' ');
            }
            pending_space = false;
            token.push(ch);
            continue;
        }
        flush(&mut token, &mut output, &mut words);
        if ch.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !output.is_empty() {
                output.push(' ');
            }
            pending_space = false;
            output.push(ch);
        }
    }
    flush(&mut token, &mut output, &mut words);
    NormalizedText {
        text: output,
        words,
    }
}

pub fn shape_of(response: &HttpResponse, facts: Option<&HtmlFacts>, reflected: &[&str]) -> Shape {
    let body = response
        .body
        .get(..response.body.len().min(FINGERPRINT_BODY_LIMIT))
        .unwrap_or_default();
    let normalized = normalize(&String::from_utf8_lossy(body), reflected);
    let redirect = response
        .location()
        .map(|location| normalize(location.as_str(), reflected).text);
    Shape {
        status: response.status,
        redirect,
        content_type: response.content_type(),
        length: normalized.text.len(),
        words: normalized.words,
        tag_hash: facts.map_or(0, |facts| facts.tag_hash),
        tag_count: facts.map_or(0, |facts| facts.tag_count),
        text_hash: fnv64(normalized.text.as_bytes()),
    }
}

fn within(first: usize, second: usize, percent: usize, slack: usize) -> bool {
    let tolerance = first.max(second).saturating_mul(percent) / 100;
    first.abs_diff(second) <= tolerance.max(slack)
}

pub fn same_shape(baseline: &Shape, candidate: &Shape) -> bool {
    if baseline.status != candidate.status {
        return false;
    }
    if baseline.redirect.is_some() || candidate.redirect.is_some() {
        return baseline.redirect == candidate.redirect;
    }
    if baseline.text_hash == candidate.text_hash {
        return true;
    }
    if baseline.content_type != candidate.content_type {
        return false;
    }
    if baseline.tag_count > 0 {
        return baseline.tag_hash == candidate.tag_hash
            && baseline.tag_count == candidate.tag_count
            && within(baseline.length, candidate.length, 5, 32);
    }
    candidate.tag_count == 0
        && baseline.words == candidate.words
        && within(baseline.length, candidate.length, 2, 8)
}

pub fn loosely_same(baseline: &Shape, candidate: &Shape) -> bool {
    baseline.status == candidate.status
        && baseline.redirect.is_some() == candidate.redirect.is_some()
        && baseline.content_type == candidate.content_type
        && within(baseline.length, candidate.length, 50, 64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Missing,
    SoftMissing,
    Found(Evidence),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    NoBaseline,
    StatusDiffers { baseline_status: u16 },
    StructureDiffers { samples: usize },
    UnstableBaselineDiffers,
    Seed,
}

#[derive(Debug, Clone, Default)]
pub struct Baseline {
    samples: Vec<Shape>,
    unstable: bool,
}

impl Baseline {
    pub fn from_samples(samples: Vec<Shape>, reference_pair_agrees: bool) -> Self {
        Self {
            samples,
            unstable: !reference_pair_agrees,
        }
    }

    pub fn extend(&mut self, samples: Vec<Shape>) {
        for sample in samples {
            if !self
                .samples
                .iter()
                .any(|existing| same_shape(existing, &sample))
            {
                self.samples.push(sample);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn is_unstable(&self) -> bool {
        self.unstable
    }

    pub fn matches(&self, candidate: &Shape) -> bool {
        self.samples.iter().any(|sample| {
            same_shape(sample, candidate) || (self.unstable && loosely_same(sample, candidate))
        })
    }

    pub fn judge(&self, candidate: &Shape) -> Verdict {
        if is_definitely_missing(candidate.status) {
            return Verdict::Missing;
        }
        if self.samples.is_empty() {
            return Verdict::Found(Evidence::NoBaseline);
        }
        if self.matches(candidate) {
            return Verdict::SoftMissing;
        }
        let same_status_exists = self
            .samples
            .iter()
            .any(|sample| sample.status == candidate.status);
        if self.unstable && same_status_exists {
            return Verdict::Found(Evidence::UnstableBaselineDiffers);
        }
        if same_status_exists {
            return Verdict::Found(Evidence::StructureDiffers {
                samples: self.samples.len(),
            });
        }
        let baseline_status = self.samples.first().map_or(0, |sample| sample.status);
        Verdict::Found(Evidence::StatusDiffers { baseline_status })
    }
}

pub fn judge_response(
    baseline: &Baseline,
    response: &HttpResponse,
    facts: Option<&HtmlFacts>,
    reflected: &[&str],
) -> (Verdict, Shape) {
    let shape = shape_of(response, facts, reflected);
    let verdict = baseline.judge(&shape);
    if matches!(verdict, Verdict::Found(_)) && !reflected.is_empty() {
        let unreflected = shape_of(response, facts, &[]);
        if baseline.judge(&unreflected) == Verdict::SoftMissing {
            return (Verdict::SoftMissing, unreflected);
        }
    }
    (verdict, shape)
}

const CHALLENGE_BODY_LIMIT: usize = 32 * 1024;
const CHALLENGE_TITLES: [&str; 8] = [
    "checking your browser",
    "just a moment",
    "attention required",
    "please wait while your request is being verified",
    "one moment, please",
    "ddos-guard",
    "verifying you are human",
    "bot verification",
];

fn is_challenge_title(title: &str) -> bool {
    let lowered = title.trim().to_lowercase().replace("&hellip;", "");
    CHALLENGE_TITLES.iter().any(|marker| {
        lowered.strip_prefix(marker).is_some_and(|rest| {
            let own = rest.split('|').next().unwrap_or_default();
            !own.chars().any(char::is_alphanumeric)
        })
    })
}

pub fn is_challenge(response: &HttpResponse, facts: Option<&HtmlFacts>) -> bool {
    if response
        .headers
        .get("cf-mitigated")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("challenge"))
    {
        return true;
    }
    if response.body.len() > CHALLENGE_BODY_LIMIT {
        return false;
    }
    facts
        .and_then(|facts| facts.title.as_deref())
        .is_some_and(is_challenge_title)
}

pub fn is_origin_unreachable(status: u16) -> bool {
    matches!(status, 520..=527 | 530)
}

pub fn is_transient(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

pub fn is_definitely_missing(status: u16) -> bool {
    matches!(status, 404 | 410) || is_transient(status) || !(200..600).contains(&status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markup;
    use crate::net::Headers;
    use std::time::Duration;
    use url::Url;

    fn response(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            url: Url::parse("http://example.test/dir/candidate").unwrap(),
            status,
            headers: Headers::from_pairs(headers),
            body: body.as_bytes().to_vec(),
            truncated: false,
            undecoded: false,
            remote_address: None,
            certificate: None,
            elapsed: Duration::ZERO,
        }
    }

    fn html_shape(status: u16, body: &str, reflected: &[&str]) -> Shape {
        let facts = markup::analyze(body.as_bytes(), 100);
        shape_of(
            &response(status, &[("content-type", "text/html")], body),
            Some(&facts),
            reflected,
        )
    }

    fn soft_page(path: &str, nonce: &str) -> String {
        format!(
            "<html><body><h1>Page not found</h1><p>Requested path: /{path}</p><p>Request id: {nonce}</p></body></html>"
        )
    }

    #[test]
    fn reflected_path_and_dynamic_tokens_do_not_change_the_shape() {
        let first = html_shape(200, &soft_page("xkqjwzpl", "a81f3c9e22"), &["xkqjwzpl"]);
        let second = html_shape(200, &soft_page("admin", "77b0e1d4aa"), &["admin"]);
        assert_eq!(first.text_hash, second.text_hash);
        assert!(same_shape(&first, &second));
    }

    #[test]
    fn constant_body_is_soft_missing_even_when_a_path_token_occurs_inside_it() {
        let body = "<?xml version=\"1.0\"?><clientConfig version=\"1.1\"><incomingServer><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></incomingServer></clientConfig>";
        let page = response(200, &[("content-type", "application/xml")], body);
        let baseline = Baseline::from_samples(vec![shape_of(&page, None, &["qzvkxjwp"])], true);
        for token in ["mail", "auth", "user", "password", "version"] {
            let (verdict, _) = judge_response(&baseline, &page, None, &[token, token]);
            assert_eq!(verdict, Verdict::SoftMissing, "{token}");
        }
        let other = response(
            200,
            &[("content-type", "application/xml")],
            "<feed><entry>one</entry></feed>",
        );
        let (verdict, _) = judge_response(&baseline, &other, None, &["feed"]);
        assert!(matches!(verdict, Verdict::Found(_)));
    }

    #[test]
    fn browser_challenge_pages_are_recognized() {
        let gate = "<html><head><title>Checking your browser&hellip;</title></head><body><script>document.cookie='hc_js_gate=1';setTimeout(function(){location.reload()},500)</script></body></html>";
        let facts = markup::analyze(gate.as_bytes(), 100);
        let page = response(200, &[("content-type", "text/html")], gate);
        assert!(is_challenge(&page, Some(&facts)));
        let flagged = response(403, &[("cf-mitigated", "challenge")], "");
        assert!(is_challenge(&flagged, None));
        let normal =
            "<html><head><title>Checking your browser compatibility guide</title></head></html>";
        let normal_facts = markup::analyze(normal.as_bytes(), 100);
        let article = response(200, &[("content-type", "text/html")], normal);
        assert!(!is_challenge(&article, Some(&normal_facts)));
        assert!(is_challenge_title("Just a moment..."));
        assert!(is_challenge_title("Attention Required! | Cloudflare"));
        assert!(is_challenge_title("DDoS-Guard"));
        let login = "<html><head><title>Log In</title></head><body><form></form></body></html>";
        let login_facts = markup::analyze(login.as_bytes(), 100);
        assert!(!is_challenge(
            &response(200, &[], login),
            Some(&login_facts)
        ));
    }

    #[test]
    fn real_page_differs_from_soft_404_template() {
        let baseline = html_shape(200, &soft_page("xkqjwzpl", "a81f3c9e22"), &["xkqjwzpl"]);
        let real = html_shape(
            200,
            "<html><body><h1>Admin</h1><form><input name=k><input name=p></form></body></html>",
            &["panel"],
        );
        assert!(!same_shape(&baseline, &real));
    }

    #[test]
    fn same_structure_with_small_text_drift_matches() {
        let first = html_shape(
            200,
            "<html><body><p>Missing: one two three four</p></body></html>",
            &[],
        );
        let second = html_shape(
            200,
            "<html><body><p>Missing: one two three five</p></body></html>",
            &[],
        );
        assert_ne!(first.text_hash, second.text_hash);
        assert!(same_shape(&first, &second));
    }

    #[test]
    fn login_redirects_match_when_only_the_reflected_path_differs() {
        let first = shape_of(
            &response(302, &[("location", "/login?next=/dir/xkqjwzpl")], ""),
            None,
            &["xkqjwzpl"],
        );
        let second = shape_of(
            &response(302, &[("location", "/login?next=/dir/admin")], ""),
            None,
            &["admin"],
        );
        let elsewhere = shape_of(
            &response(302, &[("location", "/admin/")], ""),
            None,
            &["admin"],
        );
        assert!(same_shape(&first, &second));
        assert!(!same_shape(&first, &elsewhere));
    }

    #[test]
    fn status_mismatch_never_matches() {
        let missing = html_shape(404, "<html><body>gone</body></html>", &[]);
        let found = html_shape(200, "<html><body>gone</body></html>", &[]);
        assert!(!same_shape(&missing, &found));
    }

    #[test]
    fn judge_reports_why_a_candidate_is_kept() {
        let missing = html_shape(404, "<html><body>gone</body></html>", &[]);
        let baseline = Baseline::from_samples(vec![missing.clone()], true);
        assert_eq!(baseline.judge(&missing), Verdict::Missing);

        let forbidden = html_shape(403, "<html><body>forbidden</body></html>", &[]);
        assert_eq!(
            baseline.judge(&forbidden),
            Verdict::Found(Evidence::StatusDiffers {
                baseline_status: 404
            })
        );
    }

    #[test]
    fn catch_all_site_only_reports_structurally_different_pages() {
        let template = html_shape(200, &soft_page("xkqjwzpl", "a81f3c9e22"), &["xkqjwzpl"]);
        let baseline = Baseline::from_samples(vec![template], true);
        let soft = html_shape(200, &soft_page("backup", "0c11aa90fe"), &["backup"]);
        let real = html_shape(
            200,
            "<html><body><table><tr><td>data</td></tr></table></body></html>",
            &[],
        );
        assert_eq!(baseline.judge(&soft), Verdict::SoftMissing);
        assert_eq!(
            baseline.judge(&real),
            Verdict::Found(Evidence::StructureDiffers { samples: 1 })
        );
    }

    #[test]
    fn unstable_baseline_uses_loose_matching() {
        let first = html_shape(
            200,
            "<html><body><p>random alpha beta</p></body></html>",
            &[],
        );
        let second = html_shape(
            200,
            "<html><body><div><span>different gamma</span></div></body></html>",
            &[],
        );
        let baseline = Baseline::from_samples(vec![first, second], false);
        let similar = html_shape(
            200,
            "<html><body><ul><li>another delta</li></ul></body></html>",
            &[],
        );
        let much_larger = html_shape(
            200,
            &format!("<html><body>{}</body></html>", "<p>content</p>".repeat(200)),
            &[],
        );
        assert_eq!(baseline.judge(&similar), Verdict::SoftMissing);
        assert_eq!(
            baseline.judge(&much_larger),
            Verdict::Found(Evidence::UnstableBaselineDiffers)
        );
    }

    #[test]
    fn empty_baseline_keeps_candidates_with_explicit_reason() {
        let baseline = Baseline::default();
        let page = html_shape(200, "<html></html>", &[]);
        assert_eq!(baseline.judge(&page), Verdict::Found(Evidence::NoBaseline));
    }

    #[test]
    fn missing_and_transient_statuses_are_never_findings() {
        for status in [100, 404, 410, 429, 502, 503, 504, 600, 999] {
            assert!(is_definitely_missing(status), "{status}");
        }
        for status in [200, 204, 301, 302, 400, 401, 403, 405, 500, 501, 599] {
            assert!(!is_definitely_missing(status), "{status}");
        }
        for status in [429, 502, 503, 504] {
            assert!(is_transient(status), "{status}");
        }
        for status in [200, 404, 500, 501] {
            assert!(!is_transient(status), "{status}");
        }
        for status in [520, 521, 522, 523, 524, 525, 526, 527, 530] {
            assert!(is_origin_unreachable(status), "{status}");
        }
        for status in [500, 502, 503, 504, 528, 599] {
            assert!(!is_origin_unreachable(status), "{status}");
        }
    }

    #[test]
    fn errors_that_differ_from_the_baseline_are_findings() {
        let baseline = Baseline::from_samples(vec![html_shape(404, "<p>nope</p>", &[])], true);
        let error = html_shape(500, "<h1>Fatal error in app.php</h1>", &[]);
        assert_eq!(
            baseline.judge(&error),
            Verdict::Found(Evidence::StatusDiffers {
                baseline_status: 404
            })
        );
        let catch_all = Baseline::from_samples(vec![html_shape(500, "<p>oops</p>", &[])], true);
        assert_eq!(
            catch_all.judge(&html_shape(500, "<p>oops</p>", &[])),
            Verdict::SoftMissing
        );
    }

    fn plain_shape(status: u16, body: &str) -> Shape {
        shape_of(
            &response(status, &[("content-type", "text/plain")], body),
            None,
            &[],
        )
    }

    fn shape(tag_count: usize, tag_hash: u64, length: usize, words: usize) -> Shape {
        Shape {
            status: 200,
            redirect: None,
            content_type: "text/html".to_owned(),
            length,
            words,
            tag_hash,
            tag_count,
            text_hash: fnv64(format!("{tag_count}-{tag_hash}-{length}-{words}").as_bytes()),
        }
    }

    #[test]
    fn normalisation_collapses_whitespace_around_tokens() {
        assert_eq!(normalize("a  b", &[]).text, "a b");
        assert_eq!(normalize("  a", &[]).text, "a");
        assert_eq!(normalize("a , b", &[]).text, "a , b");
        assert_eq!(normalize("a,b", &[]).text, "a,b");
        assert_eq!(normalize("a\n\tb ,", &[]).text, "a b ,");
        assert_eq!(normalize("a b", &[]).words, 2);
    }

    #[test]
    fn tolerance_is_a_percentage_of_the_larger_length() {
        assert!(within(200, 209, 5, 1));
        assert!(!within(200, 211, 5, 1));
        assert!(within(10, 12, 5, 2));
        assert!(!within(10, 13, 5, 2));
    }

    #[test]
    fn redirects_on_either_side_must_match_exactly() {
        let plain = shape(0, 0, 10, 2);
        let mut redirected = plain.clone();
        redirected.redirect = Some("/login".to_owned());
        assert!(!same_shape(&plain, &redirected));
        assert!(!same_shape(&redirected, &plain));
        assert!(same_shape(&redirected, &redirected.clone()));
    }

    #[test]
    fn structural_comparison_checks_every_field() {
        let baseline = shape(5, 1, 1000, 10);
        assert!(same_shape(&baseline, &shape(5, 1, 1040, 99)));
        assert!(!same_shape(&baseline, &shape(5, 2, 1000, 10)));
        assert!(!same_shape(&baseline, &shape(6, 1, 1000, 10)));
        assert!(!same_shape(&baseline, &shape(5, 1, 1100, 10)));
        let text = shape(0, 0, 1000, 10);
        assert!(same_shape(&text, &shape(0, 0, 1010, 10)));
        assert!(!same_shape(&text, &shape(0, 0, 1000, 11)));
        assert!(!same_shape(&text, &shape(1, 0, 1000, 10)));
    }

    #[test]
    fn baseline_extension_adds_only_new_shapes() {
        let first = plain_shape(200, "alpha beta");
        let second = plain_shape(200, "completely different and much longer text here");
        let mut baseline = Baseline::from_samples(vec![first.clone()], true);
        assert!(!baseline.matches(&second));
        baseline.extend(vec![first, second.clone()]);
        assert!(baseline.matches(&second));
        assert!(!baseline.is_empty());
        assert!(!baseline.is_unstable());
        let unstable = Baseline::from_samples(Vec::new(), false);
        assert!(unstable.is_empty());
        assert!(unstable.is_unstable());
    }

    #[test]
    fn fingerprint_covers_the_first_quarter_megabyte() {
        let prefix = "a".repeat(4000);
        let first = plain_shape(200, &format!("{prefix} tail-one"));
        let second = plain_shape(200, &format!("{prefix} tail-two"));
        assert_ne!(first.text_hash, second.text_hash);
    }
}
