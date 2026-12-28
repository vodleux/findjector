use url::Url;

const MAX_WORDS_JOINED: usize = 3;
const MAX_WORDS_IN_AN_ACTION: usize = 4;

const NEVER: &[&str] = &[
    "abmelden",
    "addtocart",
    "adicionaraocarrinho",
    "aggiungialcarrello",
    "agregaralcarrito",
    "ajouteraupanier",
    "anadiralcarrito",
    "apagar",
    "ausloggen",
    "borrar",
    "cancella",
    "cerrarsesion",
    "cikis",
    "cikisyap",
    "deconnecter",
    "deconnexion",
    "del",
    "delete",
    "deleteall",
    "desconectar",
    "desconectarse",
    "destroy",
    "disconnect",
    "disconnetti",
    "effacer",
    "elimina",
    "eliminar",
    "endsession",
    "entfernen",
    "erase",
    "esci",
    "excluir",
    "expunge",
    "factoryreset",
    "impersonate",
    "indenwarenkorb",
    "invalidate",
    "loeschen",
    "loggaut",
    "logoff",
    "logout",
    "losche",
    "loschen",
    "oturumukapat",
    "poweroff",
    "purge",
    "reboot",
    "remove",
    "removeall",
    "remover",
    "restart",
    "revoke",
    "rimuovi",
    "rm",
    "sair",
    "salir",
    "sedeconnecter",
    "selfdestruct",
    "sepeteekle",
    "sepetekle",
    "shutdown",
    "signoff",
    "signout",
    "sil",
    "supprimer",
    "terminarsessao",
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
    "выити",
    "выход",
    "удалить",
    "ログアウト",
    "删除",
    "削除",
    "注销",
    "登出",
    "退出",
    "로그아웃",
    "삭제",
];

const ACTIONS: &[&str] = &[
    "abschicken",
    "accept",
    "acheter",
    "acquista",
    "activar",
    "activate",
    "activer",
    "actualizar",
    "aktiflestir",
    "aktivieren",
    "aktualisieren",
    "annuler",
    "annulla",
    "approve",
    "ativar",
    "atualizar",
    "ban",
    "baslat",
    "begen",
    "bestaetigen",
    "bestatigen",
    "bosalt",
    "buy",
    "cancel",
    "cancelar",
    "checkout",
    "cikar",
    "cikart",
    "clear",
    "clone",
    "comprar",
    "conferma",
    "confirm",
    "confirmar",
    "confirmer",
    "deactivate",
    "deaktivieren",
    "decline",
    "degistir",
    "deny",
    "deploy",
    "desactivar",
    "desactiver",
    "desativar",
    "detach",
    "devredisibirak",
    "disable",
    "dismiss",
    "dondur",
    "downgrade",
    "downvote",
    "duplicate",
    "durdur",
    "empty",
    "enable",
    "engelle",
    "enviar",
    "envoyer",
    "etkinlestir",
    "exec",
    "execute",
    "flush",
    "follow",
    "gonder",
    "guncelle",
    "import",
    "install",
    "invia",
    "iptal",
    "join",
    "kaldir",
    "kapat",
    "kaufen",
    "kick",
    "kill",
    "kundigen",
    "leave",
    "lock",
    "mark",
    "merge",
    "migrate",
    "move",
    "odemeyap",
    "onayla",
    "pasiflestir",
    "pay",
    "paylas",
    "publish",
    "purchase",
    "rebuild",
    "reddet",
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
    "satinal",
    "send",
    "senden",
    "sifirla",
    "start",
    "stop",
    "stornieren",
    "submit",
    "subscribe",
    "suspend",
    "svuota",
    "switch",
    "sync",
    "takipet",
    "temizle",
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
    "vaciar",
    "valider",
    "vote",
    "withdraw",
    "yayinla",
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
    "oturumac",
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

fn plain_letter(ch: char) -> char {
    match ch {
        'à'..='å' | 'ą' | 'ă' => 'a',
        'ç' | 'ć' | 'č' => 'c',
        'ď' | 'đ' => 'd',
        'è'..='ë' | 'ę' | 'ě' => 'e',
        'ğ' => 'g',
        'ì'..='ï' | 'ı' => 'i',
        'ł' => 'l',
        'ñ' | 'ń' | 'ň' => 'n',
        'ò'..='ö' | 'ø' | 'ő' => 'o',
        'ř' => 'r',
        'ş' | 'ś' | 'š' | 'ș' => 's',
        'ţ' | 'ť' | 'ț' => 't',
        'ù'..='ü' | 'ů' | 'ű' => 'u',
        'ý' | 'ÿ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        'й' => 'и',
        _ => ch,
    }
}

fn is_accent(ch: char) -> bool {
    matches!(ch, '\u{300}'..='\u{36f}')
}

fn words(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut after_lowercase = false;
    for ch in text.chars().filter(|ch| !is_accent(*ch)) {
        if !ch.is_alphanumeric() {
            found.push(std::mem::take(&mut current));
            after_lowercase = false;
            continue;
        }
        if ch.is_uppercase() && after_lowercase {
            found.push(std::mem::take(&mut current));
        }
        after_lowercase = ch.is_lowercase() || ch.is_numeric();
        current.extend(
            ch.to_lowercase()
                .filter(|lower| !is_accent(*lower))
                .map(plain_letter),
        );
    }
    found.push(current);
    found.retain(|word| !word.is_empty());
    found
}

fn unnumbered(word: &str) -> &str {
    let digit = |ch: char| ch.is_ascii_digit();
    let shorter = word.strip_suffix(digit).unwrap_or(word);
    let shorter = shorter.strip_suffix(digit).unwrap_or(shorter);
    if shorter.ends_with(digit) {
        word
    } else {
        shorter
    }
}

fn holds(list: &[&str], words: &[String]) -> bool {
    (1..=MAX_WORDS_JOINED).any(|size| {
        words
            .windows(size)
            .any(|window| list.contains(&unnumbered(&window.concat())))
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
    SIGN_IN.contains(&unnumbered(&words(name).concat()))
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
            "/\u{e7}\u{131}k\u{131}\u{15f}",
            "/\u{c7}IKI\u{15e}",
            "/c\u{327}\u{131}k\u{131}s\u{327}",
            "/d\u{e9}connexion",
            "/logout2",
            "/oturum/kapat",
            "/uyelik/iptal",
            "/sepet/bo\u{15f}alt",
            "/konto/l\u{f6}schen/5",
            "/usu\u{144}",
            "/profil/g\u{fc}ncelle",
            "/sepet/temizle",
            "/sepete-ekle?id=4",
            "/satin-al",
            "/\u{fc}r\u{fc}n/\u{e7}\u{131}kar",
            "/se-deconnecter",
            "/cerrar-sesi\u{f3}n",
            "/\u{432}\u{44b}\u{445}\u{43e}\u{434}",
            "/\u{432}\u{44b}\u{439}\u{442}\u{438}",
            "/\u{9000}\u{51fa}",
            "/login2",
            "/oturum-ac",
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
            "/reports/run2026",
            "/top10",
            "/oauth2",
            "/kald\u{131}r\u{131}m",
            "/silindir",
            "/\u{fc}r\u{fc}nler",
            "/g\u{fc}ncel",
        ] {
            assert!(!changes(path), "{path}");
        }
    }

    #[test]
    fn accents_are_ignored_and_other_letters_stay() {
        for (written, plain) in [
            ("àåąă", "aaaa"),
            ("çćč", "ccc"),
            ("ďđ", "dd"),
            ("èëęě", "eeee"),
            ("ğ", "g"),
            ("ìïı", "iii"),
            ("ł", "l"),
            ("ñńň", "nnn"),
            ("òöøő", "oooo"),
            ("ř", "r"),
            ("şśšș", "ssss"),
            ("ţťț", "ttt"),
            ("ùüůű", "uuuu"),
            ("ýÿ", "yy"),
            ("źżž", "zzz"),
            ("й", "и"),
            ("c\u{327}a\u{301}", "ca"),
            ("xq", "xq"),
        ] {
            assert_eq!(words(written), [plain]);
        }
    }

    #[test]
    fn up_to_two_digits_behind_a_word_are_ignored() {
        assert_eq!(unnumbered("logout"), "logout");
        assert_eq!(unnumbered("logout2"), "logout");
        assert_eq!(unnumbered("logout12"), "logout");
        assert_eq!(unnumbered("run2026"), "run2026");
    }

    #[test]
    fn words_split_on_punctuation_and_capitals() {
        assert_eq!(words("sign_out"), ["sign", "out"]);
        assert_eq!(words("clearCacheNow"), ["clear", "cache", "now"]);
        assert_eq!(words("APIKey2Reset"), ["apikey2", "reset"]);
        assert!(words("--").is_empty());
    }
}
