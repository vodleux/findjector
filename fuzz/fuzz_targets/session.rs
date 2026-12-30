#![no_main]

use findjector::net::Headers;
use findjector::scope::{Scope, Target};
use findjector::session::{Credentials, LoginSession, guard};
use libfuzzer_sys::fuzz_target;
use url::Url;

const SECRET_BYTES: usize = 8;
const MARK: &str = "[session]";

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '\u{0}');
    let first = parts.next().unwrap_or_default().to_owned();
    let second = parts.next().unwrap_or_default().to_owned();
    let page = parts.next().unwrap_or_default();

    if let Ok(url) = Url::parse(&format!("https://example.com/{page}")) {
        let _ = guard::may_change_something(&url);
    }
    if first.starts_with('@') || second.starts_with('@') {
        return;
    }
    let _ = Credentials::parse(&[first.clone()], &[], &[]);
    let Ok(Some(credentials)) = Credentials::parse(&[], &[format!("sid={first}")], &[]) else {
        return;
    };
    let target = Target::parse("example.com").expect("fixed target");
    let session = LoginSession::new(&credentials, &target, &Scope::for_target(&target))
        .expect("no further hosts");
    assert!(!session.covers(&Url::parse("https://example.org/").expect("fixed address")));
    let headers = session.request_headers();
    let sent = headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split("; ").find_map(|pair| pair.strip_prefix("sid=")))
        .unwrap_or_default()
        .trim_matches('"');
    let renewed = format!("sid={second}; Path=/");
    session.follow_renewals(&Headers::from_pairs(&[("set-cookie", &renewed)]));
    let _ = session.request_headers();

    let mut headers = Headers::from_pairs(&[("x-echo", page)]);
    let mut body = format!("{page}{sent}{page}").into_bytes();
    session.redact(&mut headers, &mut body);
    let joins_the_mark = (1..=MARK.len()).any(|length| {
        sent.starts_with(&MARK[MARK.len() - length..]) || sent.ends_with(&MARK[..length])
    });
    if sent.len() >= SECRET_BYTES && !joins_the_mark && !MARK.contains(sent) {
        let shown = String::from_utf8_lossy(&body);
        assert!(!shown.contains(sent) || sent.contains(MARK), "{shown}");
    }
});
