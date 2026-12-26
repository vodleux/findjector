use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

pub const FIRST_SESSION: &str = "s:Zk3+Qx9/first==";
const MAX_REQUEST_BYTES: usize = 32 * 1024;
const VALID_SESSIONS: usize = 40;
const PATIENCE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    pub method: String,
    pub path: String,
    pub cookie: Option<String>,
    pub token: Option<String>,
    pub signed_in: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    Never,
    EveryAnswer,
}

#[derive(Debug, Clone)]
pub struct PanelOptions {
    pub renewal: Renewal,
    pub elsewhere: Option<SocketAddr>,
    pub ends_after: Option<usize>,
}

#[derive(Debug)]
struct State {
    sessions: VecDeque<String>,
    issued: usize,
    signed_visits: usize,
    visits: Vec<Visit>,
}

#[derive(Debug, Clone)]
pub struct Panel {
    pub address: SocketAddr,
    state: Arc<Mutex<State>>,
}

impl Panel {
    pub fn visits(&self) -> Vec<Visit> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .visits
            .clone()
    }

    pub fn issued_sessions(&self) -> Vec<String> {
        let issued = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .issued;
        (1..=issued).map(session_number).collect()
    }
}

struct Answer {
    status: &'static str,
    headers: Vec<(String, String)>,
    body: String,
}

fn session_number(number: usize) -> String {
    format!("s:Zk3+Qx9/renewed-{number:05}==")
}

fn page(title: &str, body: &str) -> Answer {
    Answer {
        status: "200 OK",
        headers: vec![(
            "Content-Type".to_owned(),
            "text/html; charset=utf-8".to_owned(),
        )],
        body: format!(
            "<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"
        ),
    }
}

fn typed(content_type: &str, body: &str) -> Answer {
    Answer {
        status: "200 OK",
        headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
        body: body.to_owned(),
    }
}

fn redirect(location: &str) -> Answer {
    Answer {
        status: "302 Found",
        headers: vec![("Location".to_owned(), location.to_owned())],
        body: String::new(),
    }
}

fn refused(status: &'static str) -> Answer {
    Answer {
        status,
        ..page("Refused", "<p>Not here.</p>")
    }
}

fn links(targets: &[&str]) -> String {
    let items: Vec<String> = targets
        .iter()
        .map(|target| format!("<li><a href=\"{target}\">{target}</a></li>"))
        .collect();
    format!("<ul>{}</ul>", items.concat())
}

const ADMIN_LINKS: &[&str] = &[
    "/account",
    "/admin/users",
    "/admin/tool.php?page=mail",
    "/admin/tool.php?page=storage",
    "/admin/away",
    "/reports/2026",
    "/logout",
    "/admin/users/7/delete",
    "/admin/tool.php?page=mail&_wpnonce=1f2e3d",
    "/admin/cache/clear",
    "/admin/deleteEverything",
    "/admin/items.php?do=remove&id=3",
];

fn answer(path: &str, signed_in: bool, session: &str, options: &PanelOptions) -> Answer {
    let login_first = |answer: Answer| {
        if signed_in {
            answer
        } else {
            redirect("/login")
        }
    };
    match path {
        "/" => {
            let shown: &[&str] = if signed_in {
                &["/about", "/account", "/admin/", "/logout"]
            } else {
                &["/about", "/login"]
            };
            page("Panel start", &links(shown))
        }
        "/about" => page("About", "<p>The same for everyone who opens it.</p>"),
        "/login" => page(
            "Sign in",
            "<form method=\"post\" action=\"/session\"><input type=\"password\" name=\"p\"></form>",
        ),
        "/account" => {
            let shown = format!(
                "<p>Signed in as Anna. Debug {session}</p><script>var s = \"{}\";</script>{}",
                session.replace('/', "\\/"),
                links(&[
                    "/account/settings",
                    &format!("/account?back={session}"),
                    &format!("/account/files/{}", session.replace('/', "%2F")),
                ])
            );
            let mut answer = page("Account of Anna", &shown);
            answer
                .headers
                .push(("X-Debug-Session".to_owned(), session.to_owned()));
            login_first(answer)
        }
        "/account/settings" => login_first(page(
            &format!("Settings for {session}"),
            "<p>Language and time zone</p>",
        )),
        "/admin/" if signed_in => page(
            "Administration",
            &format!(
                "{}<form method=\"post\" action=\"/admin/save\"></form><script src=\"/static/admin.js\"></script>",
                links(ADMIN_LINKS)
            ),
        ),
        "/admin/" => refused("403 Forbidden"),
        "/admin/users" => login_first(page("Users", "<table><tr><td>Anna</td></tr></table>")),
        "/admin/tool.php?page=mail" => login_first(page("Mail queue", "<p>Empty</p>")),
        "/admin/tool.php?page=storage" => {
            login_first(page("Storage", "<ol><li>Disk one</li></ol>"))
        }
        "/admin/away" => match options.elsewhere {
            Some(address) => login_first(redirect(&format!("http://{address}/landed"))),
            None => refused("404 Not Found"),
        },
        "/reports/2026" => page("Report 2026", "<p>Revenue by month, meant for staff.</p>"),
        "/static/admin.js" => typed(
            "application/javascript",
            "fetch('/api/v1/orders');fetch('/api/v1/deleteOrder');",
        ),
        "/api/v1/orders" if signed_in => typed("application/json", "{\"orders\":[41,42,43]}"),
        "/api/v1/orders" => Answer {
            status: "401 Unauthorized",
            ..typed("application/json", "{\"error\":\"login\"}")
        },
        _ if path.starts_with("/account/files/") => login_first(page("Files", "<p>None yet</p>")),
        _ => refused("404 Not Found"),
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

async fn serve(mut stream: TcpStream, panel: Panel, options: PanelOptions) -> io::Result<()> {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4_096];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await?;
        if read == 0 || request.len() > MAX_REQUEST_BYTES {
            return Ok(());
        }
        request.extend_from_slice(buffer.get(..read).unwrap_or_default());
    }
    let head = String::from_utf8_lossy(&request).into_owned();
    let mut first = head.split_ascii_whitespace();
    let method = first.next().unwrap_or_default().to_owned();
    let path = first.next().unwrap_or_default().to_owned();
    let cookie = header(&head, "cookie").map(str::to_owned);
    let token = header(&head, "x-panel-token").map(str::to_owned);
    let sent = cookie
        .as_deref()
        .and_then(|cookies| {
            cookies
                .split("; ")
                .find_map(|pair| pair.strip_prefix("panel="))
        })
        .or(token.as_deref())
        .unwrap_or_default()
        .to_owned();
    let (signed_in, renewed) = {
        let mut state = panel.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ended = options
            .ends_after
            .is_some_and(|limit| state.signed_visits >= limit);
        let signed_in = !ended && state.sessions.contains(&sent);
        if signed_in {
            state.signed_visits = state.signed_visits.saturating_add(1);
        }
        state.visits.push(Visit {
            method,
            path: path.clone(),
            cookie,
            token,
            signed_in,
        });
        let renewed = if signed_in && options.renewal == Renewal::EveryAnswer {
            state.issued = state.issued.saturating_add(1);
            let fresh = session_number(state.issued);
            state.sessions.push_back(fresh.clone());
            if state.sessions.len() > VALID_SESSIONS {
                state.sessions.pop_front();
            }
            Some(fresh)
        } else {
            None
        };
        (signed_in, renewed)
    };
    let mut answer = answer(&path, signed_in, &sent, &options);
    if let Some(fresh) = renewed {
        answer.headers.push((
            "Set-Cookie".to_owned(),
            format!("panel={fresh}; Path=/; HttpOnly"),
        ));
    }
    let mut response = format!(
        "HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        answer.status,
        answer.body.len()
    );
    for (name, value) in &answer.headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(&answer.body);
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

pub async fn start(options: PanelOptions) -> io::Result<Panel> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let panel = Panel {
        address: listener.local_addr()?,
        state: Arc::new(Mutex::new(State {
            sessions: VecDeque::from([FIRST_SESSION.to_owned()]),
            issued: 0,
            signed_visits: 0,
            visits: Vec::new(),
        })),
    };
    let running = panel.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let panel = running.clone();
            let options = options.clone();
            tokio::spawn(async move {
                let _ = timeout(PATIENCE, serve(stream, panel, options)).await;
            });
        }
    });
    Ok(panel)
}
