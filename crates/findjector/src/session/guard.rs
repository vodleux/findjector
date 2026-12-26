use url::Url;

const MAX_WORDS_JOINED: usize = 3;
const MAX_WORDS_IN_AN_ACTION: usize = 4;

const NEVER: &[&str] = &[
    "abmelden",
    "addtocart",
    "apagar",
    "ausloggen",
    "borrar",
    "cerrarsesion",
    "cikis",
    "cikisyap",
    "deconnexion",
    "del",
    "delete",
    "deleteall",
    "destroy",
    "disconnect",
    "eliminar",
    "elimina",
    "endsession",
    "erase",
    "esci",
    "excluir",
    "expunge",
    "factoryreset",
    "impersonate",
    "invalidate",
    "logoff",
    "logout",
    "loeschen",
    "oturumukapat",
    "poweroff",
    "purge",
    "reboot",
    "remove",
    "removeall",
    "restart",
    "revoke",
    "rm",
    "salir",
    "selfdestruct",
    "shutdown",
    "signoff",
    "signout",
    "sil",
    "supprimer",
    "terminate",
    "trash",
    "truncate",
    "uitloggen",
    "uninstall",
    "unlink",
    "untrash",
    "usun",
    "verwijderen",
    "wipe",
    "wyloguj",
];

const ACTIONS: &[&str] = &[
    "accept",
    "activate",
    "approve",
    "ban",
    "buy",
    "cancel",
    "checkout",
    "clear",
    "clone",
    "confirm",
    "deactivate",
    "decline",
    "deny",
    "deploy",
    "detach",
    "disable",
    "dismiss",
    "downgrade",
    "downvote",
    "duplicate",
    "empty",
    "enable",
    "exec",
    "execute",
    "flush",
    "follow",
    "import",
    "install",
    "join",
    "kick",
    "kill",
    "leave",
    "lock",
    "mark",
    "merge",
    "migrate",
    "move",
    "pay",
    "publish",
    "purchase",
    "rebuild",
    "regenerate",
    "reindex",
    "reject",
    "rename",
    "renew",
    "reset",
    "restore",
    "retry",
    "rollback",
    "rotate",
    "run",
    "send",
    "start",
    "stop",
    "submit",
    "subscribe",
    "suspend",
    "switch",
    "sync",
    "toggle",
    "transfer",
    "trigger",
    "unban",
    "unblock",
    "unfollow",
    "unlock",
    "unpublish",
    "unsubscribe",
    "unsuspend",
    "update",
    "upgrade",
    "upvote",
    "vote",
    "withdraw",
];

const SIGN_IN: &[&str] = &[
    "acceder",
    "accesso",
    "anmelden",
    "connexion",
    "einloggen",
    "entrar",
    "giris",
    "girisyap",
    "login",
    "logon",
    "signin",
    "signon",
    "userlogin",
    "wplogin",
];

const TELLING_KEYS: &[&str] = &[
    "authenticitytoken",
    "csrf",
    "csrfmiddlewaretoken",
    "csrftoken",
    "formkey",
    "nonce",
    "requestverificationtoken",
    "sesskey",
    "token",
    "welcome",
    "wpnonce",
    "xsrf",
    "xsrftoken",
];

const ACTION_SCRIPTS: &[&str] = &[
    "admin-ajax.php",
    "admin-post.php",
    "async-upload.php",
    "cron.php",
    "wp-cron.php",
];

const WORDPRESS_ADMIN: &str = "/wp-admin/";

const WORDPRESS_EDITORS: &[&str] = &[
    "customize.php",
    "post-new.php",
    "post.php",
    "site-editor.php",
];

fn words(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut after_lowercase = false;
    for ch in text.chars() {
        if !ch.is_alphanumeric() {
            found.push(std::mem::take(&mut current));
            after_lowercase = false;
            continue;
        }
        if ch.is_uppercase() && after_lowercase {
            found.push(std::mem::take(&mut current));
        }
        after_lowercase = ch.is_lowercase() || ch.is_numeric();
        current.extend(ch.to_lowercase());
    }
    found.push(current);
    found.retain(|word| !word.is_empty());
    found
}

fn holds(list: &[&str], words: &[String]) -> bool {
    (1..=MAX_WORDS_JOINED).any(|size| {
        words
            .windows(size)
            .any(|window| list.contains(&window.concat().as_str()))
    })
}

fn decoded(segment: &str) -> String {
    let pair = format!("={}", segment.replace('+', "%2B"));
    url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .map_or_else(|| segment.to_owned(), |(_, value)| value.into_owned())
}

fn starts_session(script: &str) -> bool {
    let name = script.split('.').next().unwrap_or(script);
    SIGN_IN.contains(&words(name).concat().as_str())
}

fn is_action(words: &[String]) -> bool {
    words.len() <= MAX_WORDS_IN_AN_ACTION && holds(ACTIONS, words)
}

pub fn may_change_something(url: &Url) -> bool {
    let segments: Vec<String> = url
        .path()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(decoded)
        .collect();
    if let Some(last) = segments.last() {
        let script = last.to_lowercase();
        let opens_editor =
            WORDPRESS_EDITORS.contains(&script.as_str()) && url.path().contains(WORDPRESS_ADMIN);
        if opens_editor
            || ACTION_SCRIPTS.contains(&script.as_str())
            || starts_session(last)
            || is_action(&words(last))
        {
            return true;
        }
    }
    if segments.iter().any(|segment| holds(NEVER, &words(segment))) {
        return true;
    }
    url.query_pairs().any(|(key, value)| {
        let compact: String = words(&key).concat();
        let (key, value) = (words(&key), words(&value));
        TELLING_KEYS.contains(&compact.as_str())
            || holds(NEVER, &key)
            || holds(NEVER, &value)
            || is_action(&key)
            || is_action(&value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changes(path: &str) -> bool {
        may_change_something(&Url::parse(&format!("https://app.example.com{path}")).unwrap())
    }

    #[test]
    fn links_that_end_the_session_or_change_data_are_recognised() {
        for path in [
            "/logout",
            "/Logout.php",
            "/users/sign_out",
            "/account/log-out/",
            "/auth/signOut",
            "/api/v1/session/logOff",
            "/oidc/end_session",
            "/wp-login.php?action=logout&_wpnonce=1a2b",
            "/index.php?logout",
            "/index.php?route=account%2Flogout",
            "/%6Cogout",
            "/users/5/delete",
            "/delete/5",
            "/deleteUser?id=5",
            "/posts/9/remove-image",
            "/admin/items.php?do=del&id=4",
            "/wp-admin/post.php?post=3&action=trash",
            "/wp-admin/plugins.php?action=deactivate&plugin=a",
            "/wp-admin/index.php?_wpnonce=1a2b3c",
            "/wp-admin/admin-ajax.php?action=heartbeat",
            "/WP-Cron.php",
            "/blog/wp-admin/post-new.php?post_type=page",
            "/wp-admin/post.php?post=2&action=edit",
            "/wp-admin/?welcome=0",
            "/form?csrf_token=abc",
            "/form?authenticity_token=abc",
            "/form?__RequestVerificationToken=abc",
            "/shop/?add-to-cart=12",
            "/admin/cache/clear",
            "/admin/clearCache",
            "/server/restart",
            "/api/jobs/7/run",
            "/orders/8/cancel",
            "/newsletter/unsubscribe",
            "/theme?toggle=dark",
            "/hesap/cikis-yap",
            "/konto/abmelden",
            "/items/sil/3",
            "/wp-login.php",
            "/users/sign_in",
            "/admin/login/?next=/admin/",
            "/Account/LogOn.aspx",
            "/uye/giris",
        ] {
            assert!(changes(path), "{path}");
        }
    }

    #[test]
    fn ordinary_pages_are_left_alone() {
        for path in [
            "/",
            "/dashboard",
            "/users/5/edit",
            "/users?page=2&sort=name",
            "/admin/settings",
            "/admin/users/new",
            "/updates",
            "/post.php?id=4",
            "/getting-started",
            "/removed-items",
            "/silver/plans",
            "/delivery",
            "/model/rmse",
            "/start/overview",
            "/install/requirements",
            "/blog/how-to-move-your-old-site-to-a-new-host",
            "/reports?from=2026-01-01&to=2026-02-01",
            "/search?q=blue+shoes",
            "/files/report%20final.pdf",
            "/wp-admin/edit.php?post_type=page",
            "/login-history",
            "/logins/recent",
            "/help/how-to-login",
            "/r\u{e9}sum\u{e9}",
        ] {
            assert!(!changes(path), "{path}");
        }
    }

    #[test]
    fn words_split_on_punctuation_and_capitals() {
        assert_eq!(words("sign_out"), ["sign", "out"]);
        assert_eq!(words("clearCacheNow"), ["clear", "cache", "now"]);
        assert_eq!(words("APIKey2Reset"), ["apikey2", "reset"]);
        assert!(words("--").is_empty());
    }
}
