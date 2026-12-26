use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const SSH_GREETING: &str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1";
const MONGODB_NOTICE: &[u8] = b"HTTP/1.0 200 OK\r\nConnection: close\r\n\
Content-Type: text/plain\r\nContent-Length: 85\r\n\r\n\
It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n";
const MONGODB_BUILD: &[u8] = b"\x28\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\xdd\x07\x00\x00\
\x00\x00\x00\x00\x00\x02version\x00\x06\x00\x00\x007.0.5\x00";
const FLOOD_CHUNK: usize = 16 * 1024;
const DRIP_INTERVAL: Duration = Duration::from_millis(300);
const PATIENCE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    Ssh,
    Hostile,
    Flood,
    Drip,
    Silent,
    Slam,
    Redis,
    Mongodb,
    Echo,
    Site(&'static str),
}

async fn play(mut stream: TcpStream, behaviour: Behaviour) -> io::Result<()> {
    match behaviour {
        Behaviour::Ssh => {
            stream.write_all(SSH_GREETING.as_bytes()).await?;
            stream.write_all(b"\r\n\x00\x00\x04\xffkeys").await?;
            tokio::time::sleep(PATIENCE).await;
        }
        Behaviour::Hostile => {
            let text =
                "\u{1b}]0;owned\u{7}\u{1b}[2J<script>alert(1)</script>=cmd|x \u{202e}| `\r\n";
            stream.write_all(text.as_bytes()).await?;
        }
        Behaviour::Flood => {
            let chunk = vec![b'A'; FLOOD_CHUNK];
            loop {
                stream.write_all(&chunk).await?;
            }
        }
        Behaviour::Drip => loop {
            stream.write_all(b"x").await?;
            tokio::time::sleep(DRIP_INTERVAL).await;
        },
        Behaviour::Silent => tokio::time::sleep(PATIENCE).await,
        Behaviour::Slam => {}
        Behaviour::Redis => {
            let mut buffer = [0_u8; 1_024];
            let read = stream.read(&mut buffer).await?;
            let asked = buffer
                .get(..read)
                .is_some_and(|request| request.starts_with(b"INFO"));
            if asked {
                let info = "# Server\r\nredis_version:7.0.15\r\nredis_mode:standalone\r\n";
                let reply = format!("${}\r\n{info}\r\n", info.len());
                stream.write_all(reply.as_bytes()).await?;
                tokio::time::sleep(PATIENCE).await;
            }
        }
        Behaviour::Mongodb => {
            let mut buffer = [0_u8; 1_024];
            let read = stream.read(&mut buffer).await?;
            let request = buffer.get(..read).unwrap_or_default();
            if request.starts_with(b"GET ") {
                stream.write_all(MONGODB_NOTICE).await?;
            } else if request.windows(9).any(|window| window == b"buildInfo") {
                stream.write_all(MONGODB_BUILD).await?;
            }
        }
        Behaviour::Echo => {
            let mut buffer = [0_u8; 1_024];
            loop {
                let read = stream.read(&mut buffer).await?;
                if read == 0 {
                    break;
                }
                stream
                    .write_all(buffer.get(..read).unwrap_or_default())
                    .await?;
            }
        }
        Behaviour::Site(title) => {
            let mut buffer = [0_u8; 4_096];
            let read = stream.read(&mut buffer).await?;
            let home = buffer
                .get(..read)
                .is_some_and(|request| request.starts_with(b"GET / "));
            let (status, body) = if home {
                (
                    "200 OK",
                    format!(
                        "<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1><p>This page is long enough to be told apart from an empty one.</p></body></html>"
                    ),
                )
            } else {
                ("404 Not Found", "missing".to_owned())
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nServer: lab\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await?;
        }
    }
    Ok(())
}

pub async fn start(behaviour: Behaviour) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(play(stream, behaviour));
        }
    });
    Ok(address)
}
