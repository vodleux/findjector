#![forbid(unsafe_code)]

pub mod bench;
pub mod dns;
pub mod http;
pub mod panel;
pub mod services;

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

pub const HTTP_ADDR: &str = "127.0.0.1:18080";
pub const DNS_ADDR: &str = "127.0.0.1:15353";
pub const BASE_DOMAIN: &str = "target.test";

#[derive(Debug, Clone, Default)]
pub struct Journal {
    hosts: Arc<Mutex<BTreeSet<String>>>,
    paths: Arc<Mutex<Vec<String>>>,
}

impl Journal {
    pub fn record(&self, host: &str, path: &str) {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.to_owned());
        self.paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{host}{path}"));
    }

    pub fn hosts(&self) -> BTreeSet<String> {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn requests(&self) -> Vec<String> {
        self.paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub struct Fixture {
    pub http: SocketAddr,
    pub dns: SocketAddr,
    pub journal: Journal,
}

pub async fn start(http_bind: &str, dns_bind: &str) -> io::Result<Fixture> {
    let journal = Journal::default();
    let http = http::bind(http_bind).await?;
    let dns = dns::bind(dns_bind).await?;
    let http_address = http.local_addr()?;
    let dns_address = dns.local_addr()?;
    let http_journal = journal.clone();
    tokio::spawn(async move {
        let _ = http::serve(http, http_journal).await;
    });
    tokio::spawn(async move {
        let _ = dns::serve(dns).await;
    });
    Ok(Fixture {
        http: http_address,
        dns: dns_address,
        journal,
    })
}
