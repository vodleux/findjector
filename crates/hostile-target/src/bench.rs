use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const WORDLIST_ONLY: usize = 30;
pub const LINKED_ONLY: usize = 20;
pub const BOTH: usize = 10;
pub const DECOYS: usize = 960;

pub fn real_paths() -> Vec<String> {
    let total = WORDLIST_ONLY + LINKED_ONLY + BOTH;
    (0..total)
        .map(|index| format!("/area-{index:03}/"))
        .collect()
}

pub fn linked_paths() -> Vec<String> {
    real_paths().into_iter().skip(WORDLIST_ONLY).collect()
}

pub fn wordlist() -> Vec<String> {
    let mut words: Vec<String> = real_paths()
        .into_iter()
        .enumerate()
        .filter(|(index, _)| *index < WORDLIST_ONLY || *index >= WORDLIST_ONLY + LINKED_ONLY)
        .map(|(_, path)| path.trim_matches('/').to_owned())
        .collect();
    words.extend((0..DECOYS).map(|index| format!("decoy-{index:04}")));
    words.sort();
    words
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Plain,
    Soft,
}

#[derive(Clone, Default)]
pub struct Counter(Arc<AtomicUsize>);

impl Counter {
    pub fn take(&self) -> usize {
        self.0.swap(0, Ordering::SeqCst)
    }
}

pub async fn serve(listener: TcpListener, mode: Mode, counter: Counter) -> io::Result<()> {
    let real: Arc<BTreeSet<String>> = Arc::new(real_paths().into_iter().collect());
    loop {
        let (socket, _) = listener.accept().await?;
        let real = Arc::clone(&real);
        let counter = counter.clone();
        tokio::spawn(async move {
            let _ = handle(socket, mode, &real, &counter).await;
        });
    }
}

fn page(title: &str, body: &str) -> String {
    format!("<!DOCTYPE html><html><head><title>{title}</title></head><body>{body}</body></html>")
}

async fn handle(
    mut socket: TcpStream,
    mode: Mode,
    real: &BTreeSet<String>,
    counter: &Counter,
) -> io::Result<()> {
    let mut buffer = vec![0_u8; 16 * 1024];
    let read = socket.read(&mut buffer).await?;
    let head = String::from_utf8_lossy(buffer.get(..read).unwrap_or_default()).into_owned();
    let path = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_owned();
    if path == "/__stats" {
        let body = counter.take().to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await?;
        return socket.shutdown().await;
    }
    counter.0.fetch_add(1, Ordering::SeqCst);
    let without_slash = path.trim_end_matches('/');
    let (status, location, body) = if path == "/" {
        let links: String = linked_paths()
            .iter()
            .map(|link| format!("<a href=\"{link}\">{link}</a> "))
            .collect();
        ("200 OK", None, page("Home", &format!("<nav>{links}</nav>")))
    } else if real.contains(&path) {
        (
            "200 OK",
            None,
            page(
                &format!("Section {without_slash}"),
                &format!(
                    "<main><h1>{without_slash}</h1><article><p>Real section with its own layout.</p><ul><li>one</li><li>two</li></ul></article></main>"
                ),
            ),
        )
    } else if real.contains(&format!("{path}/")) {
        (
            "301 Moved Permanently",
            Some(format!("{path}/")),
            String::new(),
        )
    } else {
        match mode {
            Mode::Plain => (
                "404 Not Found",
                None,
                page("Not Found", "<h1>Not Found</h1>"),
            ),
            Mode::Soft => (
                "200 OK",
                None,
                page(
                    "Oops",
                    &format!(
                        "<div class=\"error\">We looked everywhere for {path} but it is not here.</div><a href=\"/\">home</a>"
                    ),
                ),
            ),
        }
    };
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(location) = location {
        response.push_str(&format!("Location: {location}\r\n"));
    }
    response.push_str("\r\n");
    socket.write_all(response.as_bytes()).await?;
    socket.write_all(body.as_bytes()).await?;
    socket.shutdown().await
}
