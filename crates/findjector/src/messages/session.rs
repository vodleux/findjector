use crate::report::model::PageAccess;

use super::{counted, counted_addresses};

pub const CLI_HEADING_SESSION: &str = "Login";
pub const CLI_SCAN_COOKIE: &str = "Cookies of a logged-in session: \"name=value; name=value\", or @FILE. Sent only to the target's own site";
pub const CLI_SCAN_HEADER: &str = "Header of a logged-in session: \"Name: value\", or @FILE with one per line. Sent only to the target's own site";
pub const CLI_SCAN_SESSION_HOST: &str =
    "Another host of the target that gets the session too, for example app.example.com";
pub const SESSION_HIDDEN: &str = "[session]";
pub const SESSION_FILE_NOT_TEXT: &str = "not a text file";
pub const SESSION_HOST_ALONE: &str = "needs --cookie or --header";
pub const RESUME_SESSION_MISMATCH: &str =
    "the saved scan and this one differ in using a login; resume it the same way or use a new file";
pub const SESSION_EMPTY: &str = "no cookie or header was given";
pub const SESSION_HEADER_FORMAT: &str =
    "expected \"Name: value\" on one line; the given text is not shown because it may be secret";
pub const SESSION_COOKIE_FORMAT: &str = "expected \"name=value; name=value\" on one line; the given text is not shown because it may be secret";
pub const SESSION_NEVER_USED: &str = "The login session was never sent, because none of its addresses answered. It goes only to HTTPS unless the target is written with http://";
pub const SESSION_NO_DIFFERENCE: &str = "The login session made no difference, so no page behind the login was scanned. It may have expired, or the target needs the address of a page behind the login, for example https://example.com/account";
pub const SESSION_NOT_USED_HERE: &str = "the login session made no difference on this host";
pub const SESSION_ENDED: &str =
    "the login session stopped working during the scan; pages behind the login may be missing";
pub const SESSION_OVER_UNVERIFIED_TLS: &str = "The login session is sent without checking certificates (--insecure), so someone on the network path could read it";
pub const POSTURE_OPEN_WITHOUT_LOGIN: &str =
    "Pages linked only behind the login also open without it";
pub const ACCESS_LOGIN_ONLY: &str = "login only";
pub const ACCESS_DIFFERS: &str = "differs";
pub const ACCESS_OPEN: &str = "open";
pub const ACCESS_UNCHECKED: &str = "not checked";
pub const VIEW_BEHIND_LOGIN: &str = "Behind the login";
pub const VIEW_ACCESS: &str = "Access";

pub fn session_file_failed(path: &str, detail: &str) -> String {
    format!("cannot read {path}: {detail}")
}

pub fn session_header_fixed(name: &str) -> String {
    format!("{name} is set by Findjector itself")
}

pub fn session_too_many(limit: usize) -> String {
    format!("more than {limit} were given")
}

pub fn session_cookie_name(name: &str) -> String {
    format!("cookie {name}")
}

pub fn session_host_out_of_scope(host: &str) -> String {
    format!("--session-host {host} does not belong to the target")
}

pub fn session_described(names: &str, origins: &str) -> String {
    format!("{names}; sent to {origins}")
}

pub fn session_note(message: &str) -> String {
    format!("with the login: {message}")
}

pub fn session_actions_skipped(count: usize) -> String {
    format!(
        "{} skipped with the login, because opening them could sign out, start a new session or change data",
        counted_addresses(count)
    )
}

pub fn session_pages(login_only: usize, differs: usize, open: usize) -> String {
    format!(
        "with the login: {} only for signed-in users, {differs} with other content, {open} also open without it",
        counted(login_only, "page")
    )
}

pub fn session_unchecked(count: usize) -> String {
    format!(
        "{} behind the login could not be compared with the view without it",
        counted(count, "page")
    )
}

pub fn session_open_evidence(count: usize, listed: &str) -> String {
    format!(
        "{}: {listed}; check whether they should need a login",
        counted(count, "page")
    )
}

pub fn access_label(access: PageAccess) -> &'static str {
    match access {
        PageAccess::LoginOnly => ACCESS_LOGIN_ONLY,
        PageAccess::Differs => ACCESS_DIFFERS,
        PageAccess::Open => ACCESS_OPEN,
        PageAccess::Unchecked => ACCESS_UNCHECKED,
    }
}

pub fn session_reason(reason: &str, access: PageAccess, without: Option<u16>) -> String {
    let without = without.map_or_else(String::new, |status| format!(" (HTTP {status})"));
    let access = match access {
        PageAccess::LoginOnly => format!("only with the login; without it no page{without}"),
        PageAccess::Differs => format!("with the login; without it other content{without}"),
        PageAccess::Open => format!("found behind the login, also open without it{without}"),
        PageAccess::Unchecked => "found behind the login; not compared without it".to_owned(),
    };
    format!("{reason}; {access}")
}
