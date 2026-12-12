use std::io::{self, Write};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::Journal;

const KIB: usize = 1024;
const MIB: usize = KIB * KIB;
const MAX_REQUEST_HEAD: usize = 64 * KIB;
const HUGE_BODY: usize = 3 * MIB;
const BOMB_BYTES: usize = 64 * MIB;
const SLOW_DELAY: Duration = Duration::from_secs(30);

pub const FAKE_AWS_KEY: &str = "AKIAZZZZZZZZEXAMPLE7";
pub const ENV_SECRET: &str = "never-print-this-value";

pub struct Reply {
    status: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Option<Duration>,
}

impl Reply {
    fn new(status: &'static str, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
            body: body.into(),
            delay: None,
        }
    }

    fn html(body: &str) -> Self {
        Self::new("200 OK", "text/html; charset=utf-8", body)
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn redirect(location: &str) -> Self {
        Self::new("302 Found", "text/html", "").header("Location", location)
    }
}

pub async fn bind(address: &str) -> io::Result<TcpListener> {
    TcpListener::bind(address).await
}

pub async fn serve(listener: TcpListener, journal: Journal) -> io::Result<()> {
    loop {
        let (mut socket, _) = listener.accept().await?;
        let journal = journal.clone();
        tokio::spawn(async move {
            let _ = handle(&mut socket, &journal).await;
        });
    }
}

async fn read_head(socket: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut chunk = vec![0_u8; 4 * KIB];
    loop {
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(chunk.get(..read).unwrap_or_default());
        if head.windows(4).any(|window| window == b"\r\n\r\n") || head.len() > MAX_REQUEST_HEAD {
            break;
        }
    }
    Ok(head)
}

async fn handle(socket: &mut TcpStream, journal: &Journal) -> io::Result<()> {
    let head = read_head(socket).await?;
    if head.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let target = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let host = lines
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("host")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default();
    let authority = host.to_ascii_lowercase();
    let host = host
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|ch| ch.is_ascii_digit()))
        .map_or(host.as_str(), |(name, _)| name)
        .to_ascii_lowercase();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), Some(query.to_owned())),
        None => (target.clone(), None),
    };
    journal.record(&host, &target);
    let reply = route(&host, &authority, &path, query.as_deref());
    if let Some(delay) = reply.delay {
        tokio::time::sleep(delay).await;
    }
    let mut response = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len()
    );
    for (name, value) in &reply.headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    socket.write_all(response.as_bytes()).await?;
    socket.write_all(&reply.body).await?;
    socket.shutdown().await
}

fn apache_404(host: &str) -> Reply {
    Reply::new(
        "404 Not Found",
        "text/html; charset=iso-8859-1",
        format!(
            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\"><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p><hr><address>Apache/2.4.41 (Unix) Server at {host} Port 80</address></body></html>"
        ),
    )
    .header("Server", "Apache/2.4.41 (Unix)")
}

fn gzip_bomb() -> Vec<u8> {
    static BOMB: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BOMB.get_or_init(|| {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![b'0'; MIB];
        for _ in 0..(BOMB_BYTES / MIB) {
            if encoder.write_all(&chunk).is_err() {
                break;
            }
        }
        encoder.finish().unwrap_or_default()
    })
    .clone()
}

fn calendar(path: &str) -> Option<Reply> {
    let rest = path.strip_prefix("/calendar/")?;
    let mut parts = rest.split('/').filter(|part| !part.is_empty());
    let year: u32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let (next_year, next_month) = if month >= 12 {
        (year.saturating_add(1), 1)
    } else {
        (year, month.saturating_add(1))
    };
    Some(Reply::html(&format!(
        "<html><head><title>Calendar {year}-{month:02}</title></head><body><a href=\"/calendar/{next_year}/{next_month:02}/\">next</a><a href=\"/calendar/{year}/{month:02}/?view=week\">week</a><a href=\"/calendar/{year}/{month:02}/?view=day\">day</a><a href=\"/calendar/{year}/{month:02}/?view=list&amp;s={month}\">list</a></body></html>"
    )))
}

fn main_site(host: &str, authority: &str, path: &str) -> Reply {
    let base_headers = |reply: Reply| {
        reply
            .header("Server", "Apache/2.4.41 (Unix)")
            .header("X-Powered-By", "PHP/7.4.3")
    };
    match path {
        "/" => base_headers(Reply::html(
            "<!DOCTYPE html><html><head><title>Target \u{1b}]0;owned\u{07}Home \u{1b}[31mred</title>\
<meta name=\"generator\" content=\"WordPress 6.4.2\">\
<link rel=\"icon\" href=\"/brand/mark.svg\">\
<link rel=\"stylesheet\" href=\"/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2\">\
<script src=\"https://code.jquery.com/jquery-3.5.1.min.js\"></script>\
<script src=\"/static/app.js\"></script>\
<script src=\"/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8.4\"></script></head>\
<body><a href=\"/about/\">About</a><a href=\"/calendar/2024/01/\">Calendar</a>\
<a href=\"http://evil.test/steal\">out</a><a href=\"javascript:alert(1)\">js</a>\
<a href=\"/loop/a\">loop</a><a href=\"/redirect-out\">away</a><a href=\"/redirect-metadata\">meta</a>\
<a href=\"/a/b/a/b/a/b/a/b/\">repeat</a><a href=\"/huge\">big</a><a href=\"/gzip-bomb\">bomb</a>\
<a href=\"http://assets.target.test/\">assets</a><!-- <a href=\"/hidden-admin/\">old admin</a> -->\
<form action=\"/search\"></form><img src=\"/wp-content/uploads/2024/01/x.png\"></body></html>",
        ))
        .header("Set-Cookie", "PHPSESSID=abc123; path=/; HttpOnly")
        .header("Link", "</linked-resource/>; rel=preload; as=document"),
        "/hidden-admin/" => base_headers(Reply::html(
            "<html><head><title>Hidden admin</title></head><body><nav>legacy</nav><form><input name=\"token\"></form></body></html>",
        )),
        "/brand/mark.svg" => base_headers(Reply::new(
            "200 OK",
            "image/svg+xml",
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 8 8\"><rect width=\"8\" height=\"8\"/></svg>",
        )),
        "/linked-resource/" => base_headers(Reply::html(
            "<html><head><title>Linked</title></head><body><section><p>announced by a Link header</p></section></body></html>",
        )),
        "/archived-page/" => base_headers(Reply::html(
            "<html><head><title>Archived</title></head><body><article><p>known from the web archive</p></article></body></html>",
        )),
        "/about/" => base_headers(Reply::html(
            "<html><head><title>About us</title></head><body><h2>About</h2><p>Company page with a long distinct body.</p><ul><li>a</li><li>b</li></ul></body></html>",
        )),
        "/admin/" => base_headers(Reply::html(
            "<html><head><title>Admin</title></head><body><form method=\"post\"><input name=\"user\"><input name=\"pass\" type=\"password\"></form></body></html>",
        )),
        "/secret-area/" => base_headers(Reply::html(
            "<html><head><title>Secret area</title></head><body><table><tr><td>internal</td></tr></table></body></html>",
        )),
        "/from-sitemap/" => base_headers(Reply::html(
            "<html><head><title>Sitemap page</title></head><body><article><p>listed only in the sitemap</p></article></body></html>",
        )),
        "/robots.txt" => Reply::new(
            "200 OK",
            "text/plain",
            "User-agent: *\nDisallow: /secret-area/\nDisallow: /wp-admin/\nSitemap: /sitemap.xml\nSitemap: http://evil.test/sitemap.xml\n",
        ),
        "/sitemap.xml" => Reply::new(
            "200 OK",
            "application/xml",
            format!("<?xml version=\"1.0\"?><urlset><url><loc>http://{authority}/from-sitemap/</loc></url><url><loc>http://evil.test/x</loc></url></urlset>"),
        ),
        "/static/app.js" => Reply::new(
            "200 OK",
            "application/javascript",
            format!("/*! app */\nfetch(\"/api/v1/users?page=1\");axios.get('/internal/health');var k=\"{FAKE_AWS_KEY}\";var img=\"/img/logo.png\";var api=\"http://beta-api.target.test/v2/status\";var cdn=\"static-files.target.test\";\n//# sourceMappingURL=app.js.map\n"),
        ),
        "/static/app.js.map" => Reply::new(
            "200 OK",
            "application/json",
            "{\"version\":3,\"sources\":[\"src/app.ts\"],\"mappings\":\"AAAA\"}",
        ),
        "/api/v1/users" => Reply::new("200 OK", "application/json", "{\"users\":[]}"),
        "/internal/health" => Reply::new("200 OK", "application/json", "{\"status\":\"ok\"}"),
        "/.git/HEAD" => Reply::new("200 OK", "text/plain", "ref: refs/heads/main\n"),
        "/.env" => Reply::new(
            "200 OK",
            "text/plain",
            format!("APP_ENV=production\nDB_PASSWORD={ENV_SECRET}\nAPI_TOKEN={ENV_SECRET}\n"),
        ),
        "/feed/" => Reply::new(
            "200 OK",
            "application/rss+xml",
            "<?xml version=\"1.0\"?><rss><channel><generator>https://wordpress.org/?v=6.4.2</generator></channel></rss>",
        ),
        "/wp-content/plugins/contact-form-7/readme.txt" => Reply::new(
            "200 OK",
            "text/plain",
            "=== Contact Form 7 ===\nRequires at least: 6.2\nStable tag: 5.8.4\n",
        ),
        "/admin" => Reply::redirect("/admin/"),
        "/loop/a" => Reply::redirect("/loop/b"),
        "/loop/b" => Reply::redirect("/loop/a"),
        "/redirect-out" => Reply::redirect("http://evil.test/landing"),
        "/redirect-metadata" => Reply::redirect("http://169.254.169.254/latest/meta-data/"),
        "/huge" => Reply::new("200 OK", "text/plain", vec![b'A'; HUGE_BODY]),
        "/gzip-bomb" => Reply::new("200 OK", "text/html", gzip_bomb())
            .header("Content-Encoding", "gzip"),
        "/slow" => {
            let mut reply = Reply::html("<html>late</html>");
            reply.delay = Some(SLOW_DELAY);
            reply
        }
        "/many-headers" => {
            let mut reply = Reply::html("<html>headers</html>");
            for index in 0..300 {
                reply = reply.header(&format!("X-Filler-{index}"), "x");
            }
            reply
        }
        other => calendar(other).unwrap_or_else(|| apache_404(host)),
    }
}

fn soft_site(path: &str) -> Reply {
    if path == "/origin-down" {
        return Reply::new(
            "522 Origin Connection Time-out",
            "text/plain",
            "error code: 522",
        );
    }
    if path == "/real-page/" {
        return Reply::html(
            "<html><head><title>Real</title></head><body><main><h1>Real content</h1><section><p>one</p><p>two</p></section></main></body></html>",
        );
    }
    Reply::html(&format!(
        "<html><head><title>Oops</title></head><body><h1>Sorry, nothing at {path}</h1><a href=\"/real-page/\">home</a></body></html>"
    ))
}

fn autoconfig_site(path: &str) -> Reply {
    if path.starts_with("/wp-login.php") || path.starts_with("/wp-admin") {
        return Reply::html(
            "<html><head><title>Checking your browser&hellip;</title><meta name=\"generator\" content=\"WordPress 6.4.2\"></head><body><script>document.cookie='js_gate=1; path=/';setTimeout(function(){location.reload()},800)</script></body></html>",
        );
    }
    Reply::new(
        "200 OK",
        "application/xml",
        "<?xml version=\"1.0\"?><clientConfig version=\"1.1\"><emailProvider id=\"target.test\"><incomingServer type=\"imap\"><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></incomingServer></emailProvider></clientConfig>",
    )
}

fn panel_site(path: &str) -> Reply {
    if path == "/" {
        return Reply::html(
            "<html><head><title>Panel</title></head><body><a href=\"/login/\">login</a></body></html>",
        );
    }
    if looks_random(path) {
        return Reply::new(
            "404 Not Found",
            "text/html",
            "<html><body><h1>Not found</h1></body></html>",
        );
    }
    let mut messages = [
        "\"a\":\"one\"",
        "\"b\":\"two\"",
        "\"c\":\"three\"",
        "\"d\":\"four\"",
    ];
    messages.rotate_left(path.len() % 4);
    Reply::html(&format!(
        "<html><head><title>Panel Login</title></head><body><form><input name=\"user\"></form><script>var MESSAGES={{{}}};</script></body></html>",
        messages.join(",")
    ))
}

fn looks_random(path: &str) -> bool {
    let name = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .trim_start_matches('.')
        .trim_start_matches("ht");
    let stem = name.split('.').next().unwrap_or_default();
    stem.len() == 12 && stem.chars().all(|ch| ch.is_ascii_lowercase())
}

fn limited_site(path: &str) -> Reply {
    if looks_random(path) {
        return Reply::new(
            "429 Too Many Requests",
            "text/html",
            "<html>slow down</html>",
        )
        .header("Retry-After", "0");
    }
    soft_site(path)
}

fn fixture(path: &str) -> Option<Reply> {
    match path {
        "/fixture/crtsh.json" => Some(Reply::new(
            "200 OK",
            "application/json",
            "[{\"name_value\":\"www.target.test\\nsoft.target.test\\nlimited.target.test\\nold.target.test\\nrebind.target.test\\nmissing.target.test\\nalias.target.test\\nautoconfig.target.test\\npanel.target.test\\n*.target.test\\nevil.test\"}]",
        )),
        "/fixture/certspotter.json" => Some(Reply::new("200 OK", "application/json", "[]")),
        "/fixture/archive.json" => Some(Reply::new(
            "200 OK",
            "application/json",
            "[[\"original\"],[\"http://www.target.test/archived-page/\"],[\"http://legacy.target.test/old.php\"],[\"http://evil.test/x\"],[\"not a url\"]]",
        )),
        _ => None,
    }
}

pub fn route(host: &str, authority: &str, path: &str, query: Option<&str>) -> Reply {
    let _ = query;
    if let Some(reply) = fixture(path) {
        return reply;
    }
    match host {
        "soft.target.test" => soft_site(path),
        "autoconfig.target.test" => autoconfig_site(path),
        "panel.target.test" => panel_site(path),
        "limited.target.test" => limited_site(path),
        _ => main_site(host, authority, path),
    }
}
