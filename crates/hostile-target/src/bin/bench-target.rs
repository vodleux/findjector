#![forbid(unsafe_code)]
#![allow(clippy::print_stderr)]

use std::io::Write;

use hostile_target::bench::{self, Counter, Mode};
use tokio::net::TcpListener;

const PLAIN_ADDR: &str = "127.0.0.1:18181";
const SOFT_ADDR: &str = "127.0.0.1:18182";

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some("wordlist") {
        let mut stdout = std::io::stdout().lock();
        for word in bench::wordlist() {
            writeln!(stdout, "{word}")?;
        }
        return Ok(());
    }
    if arguments.get(1).map(String::as_str) == Some("truth") {
        let mut stdout = std::io::stdout().lock();
        for path in bench::real_paths() {
            writeln!(stdout, "{path}")?;
        }
        return Ok(());
    }
    let plain = TcpListener::bind(PLAIN_ADDR).await?;
    let soft = TcpListener::bind(SOFT_ADDR).await?;
    tokio::spawn(bench::serve(plain, Mode::Plain, Counter::default()));
    tokio::spawn(bench::serve(soft, Mode::Soft, Counter::default()));
    eprintln!(
        "bench-target: plain http://{PLAIN_ADDR}/ soft-404 http://{SOFT_ADDR}/ (request count: GET /__stats)"
    );
    tokio::signal::ctrl_c().await
}
