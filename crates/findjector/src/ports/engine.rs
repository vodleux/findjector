use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use crate::cancel::Cancel;
use crate::config::ThrottleSettings;
use crate::net::throttle::Throttle;
use crate::net::tls::GreetingTls;

use super::greeting::{self, Greeting};
use super::list::{self, Habit};
use super::question::{QUIET_SERVICES, Question};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(2_500);
const TLS_TIMEOUT: Duration = Duration::from_secs(6);
const PATIENT_WAIT: Duration = Duration::from_secs(8);
const SHORT_WAIT: Duration = Duration::from_millis(1_500);
const ANSWER_WAIT: Duration = Duration::from_secs(4);
const UNSURE_WAIT: Duration = Duration::from_secs(2);
const REST_WAIT: Duration = Duration::from_millis(700);
const READING_LIMIT: Duration = Duration::from_secs(3);
const SOCKET_RETRY: Duration = Duration::from_millis(500);
const MAX_SOCKET_RETRIES: usize = 20;
const MAX_REPLY_BYTES: usize = 4 * 1024;
const MAX_OPEN_SOCKETS: usize = 128;
const SUSPICIOUS_OPEN_PORTS: usize = 20;
const MAX_OPEN_PORTS_KEPT: usize = 300;
const CONTROL_PORTS: usize = 3;
const FIRST_CONTROL_PORT: u16 = 20_000;
const LAST_CONTROL_PORT: u16 = 60_999;
const NO_DESCRIPTORS: [i32; 2] = [23, 24];
const NO_BUFFERS: [i32; 2] = [55, 105];
const NO_ADDRESS_FAMILY: [i32; 2] = [47, 97];
const MAX_ADDRESS_RETRIES: usize = 3;

#[derive(Debug, Clone)]
pub struct OpenPort {
    pub port: u16,
    pub greeting: Option<Greeting>,
    pub encrypted: bool,
    pub certificate: Option<Vec<u8>>,
    pub maybe_web: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Sweep {
    pub checked: usize,
    pub closed: usize,
    pub unanswered: usize,
    pub failed: usize,
    pub unreachable: bool,
    pub answers_everywhere: bool,
    pub open: Vec<OpenPort>,
    pub unlisted: usize,
}

enum State {
    Open(Box<OpenPort>),
    Closed,
    Unanswered,
    Unreachable,
    Failed,
}

enum Reached {
    Connected(TcpStream),
    Closed,
    Unanswered,
    Unreachable,
    Failed,
}

pub struct Engine {
    connections_per_second: u32,
    checked: Arc<AtomicU64>,
    throttle: Throttle,
    sockets: Semaphore,
    tls: Option<GreetingTls>,
    cancel: Cancel,
}

fn out_of_sockets(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .is_some_and(|code| NO_DESCRIPTORS.contains(&code) || NO_BUFFERS.contains(&code))
}

fn no_route(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NetworkUnreachable
        || error
            .raw_os_error()
            .is_some_and(|code| NO_ADDRESS_FAMILY.contains(&code))
}

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S, wait: Duration) -> Vec<u8> {
    let mut reply = Vec::new();
    let mut buffer = [0_u8; 1_024];
    let mut patience = Instant::now().checked_add(wait);
    let mut last_call = None;
    while let Some(deadline) = patience {
        let Ok(Ok(count)) = timeout_at(deadline, stream.read(&mut buffer)).await else {
            break;
        };
        let room = MAX_REPLY_BYTES.saturating_sub(reply.len()).min(count);
        reply.extend_from_slice(buffer.get(..room).unwrap_or_default());
        if room == 0 || reply.len() >= MAX_REPLY_BYTES || greeting::is_complete(&reply) {
            break;
        }
        let now = Instant::now();
        let limit = *last_call.get_or_insert_with(|| now.checked_add(READING_LIMIT));
        patience = now.checked_add(REST_WAIT).min(limit);
    }
    reply
}

async fn ask<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    question: Question,
    wait: Duration,
) -> Option<Vec<u8>> {
    timeout(wait, stream.write_all(question.request()))
        .await
        .ok()?
        .ok()?;
    Some(read_reply(stream, wait).await)
}

async fn converse<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u16,
    habit: Option<Habit>,
) -> Option<Greeting> {
    let may_write = list::may_write_to(port);
    if let Some(Habit::Answers(question)) = habit
        && may_write
    {
        let reply = ask(stream, question, ANSWER_WAIT).await?;
        return question
            .interpret(&reply)
            .or_else(|| greeting::read(&reply, port));
    }
    let wait = match habit {
        Some(Habit::Greets | Habit::GreetsOverTls) => PATIENT_WAIT,
        _ => SHORT_WAIT,
    };
    let mut greeting = greeting::read(&read_reply(stream, wait).await, port)?;
    if let Some(question) = greeting.follow_up().filter(|_| may_write)
        && let Some(reply) = ask(stream, question, ANSWER_WAIT).await
        && let Some(answer) = question.interpret(&reply)
    {
        greeting.access = answer.access;
    }
    Some(greeting)
}

impl Engine {
    pub fn new(connections_per_second: u32, cancel: Cancel) -> Self {
        Self {
            connections_per_second,
            checked: Arc::default(),
            throttle: Throttle::new(&ThrottleSettings {
                requests_per_second: connections_per_second,
                max_concurrency: MAX_OPEN_SOCKETS,
            }),
            sockets: Semaphore::new(MAX_OPEN_SOCKETS),
            tls: GreetingTls::new().ok(),
            cancel,
        }
    }

    pub fn restart_count(&self) -> Arc<AtomicU64> {
        self.checked.store(0, Ordering::Relaxed);
        Arc::clone(&self.checked)
    }

    pub fn least_seconds(&self, ports: usize, addresses: usize, parallel: usize) -> u64 {
        let rounds = addresses.div_ceil(parallel.max(1));
        u64::try_from(ports.saturating_mul(rounds))
            .unwrap_or(u64::MAX)
            .checked_div(u64::from(self.connections_per_second))
            .unwrap_or(0)
    }

    async fn reach(&self, address: IpAddr, port: u16) -> Reached {
        let target = SocketAddr::new(address, port);
        let mut unassigned = 0_usize;
        for _ in 0..MAX_SOCKET_RETRIES {
            let result = timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await;
            let error = match result {
                Err(_) => return Reached::Unanswered,
                Ok(Ok(stream)) if stream.local_addr().ok() == Some(target) => {
                    return Reached::Closed;
                }
                Ok(Ok(stream)) => return Reached::Connected(stream),
                Ok(Err(error)) => error,
            };
            if no_route(&error) {
                return Reached::Unreachable;
            }
            if error.kind() == io::ErrorKind::AddrNotAvailable {
                unassigned = unassigned.saturating_add(1);
                if unassigned >= MAX_ADDRESS_RETRIES {
                    return Reached::Unreachable;
                }
            } else if !out_of_sockets(&error) {
                return match error.kind() {
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => {
                        Reached::Closed
                    }
                    _ => Reached::Unanswered,
                };
            }
            tokio::time::sleep(SOCKET_RETRY).await;
        }
        Reached::Failed
    }

    async fn check(&self, address: IpAddr, port: u16, name: &str) -> State {
        drop(self.throttle.acquire(&address.to_string()).await);
        let Ok(_socket) = self.sockets.acquire().await else {
            return State::Failed;
        };
        let mut stream = match self.reach(address, port).await {
            Reached::Connected(stream) => stream,
            Reached::Closed => return State::Closed,
            Reached::Unanswered => return State::Unanswered,
            Reached::Unreachable => return State::Unreachable,
            Reached::Failed => return State::Failed,
        };
        let habit = list::known(port).map(|known| known.habit);
        let mut encrypted = false;
        let mut certificate = None;
        let greeting = if habit == Some(Habit::GreetsOverTls) {
            let secured = match &self.tls {
                Some(tls) => timeout(TLS_TIMEOUT, tls.secure(stream, name))
                    .await
                    .ok()
                    .flatten(),
                None => None,
            };
            match secured {
                Some(mut secured) => {
                    encrypted = true;
                    certificate = secured.certificate.take();
                    converse(&mut secured.stream, port, habit).await
                }
                None => None,
            }
        } else {
            converse(&mut stream, port, habit).await
        };
        let speaks_http = greeting
            .as_ref()
            .is_some_and(|greeting| greeting.service == greeting::WEB);
        let maybe_web = speaks_http
            || (greeting.is_none()
                && !encrypted
                && list::may_write_to(port)
                && match habit {
                    None | Some(Habit::Web | Habit::WebOverTls) => true,
                    Some(Habit::Greets) => port == 2222,
                    Some(Habit::GreetsOverTls | Habit::Answers(_) | Habit::Quiet) => false,
                });
        State::Open(Box::new(OpenPort {
            port,
            greeting,
            encrypted,
            certificate,
            maybe_web,
        }))
    }

    pub async fn identify(&self, address: IpAddr, port: u16) -> Option<OpenPort> {
        if !list::may_write_to(port) {
            return None;
        }
        for question in QUIET_SERVICES {
            if self.cancel.is_cancelled() {
                return None;
            }
            drop(self.throttle.acquire(&address.to_string()).await);
            let _socket = self.sockets.acquire().await.ok()?;
            let Reached::Connected(mut stream) = self.reach(address, port).await else {
                return None;
            };
            let reply = tokio::select! {
                reply = ask(&mut stream, question, UNSURE_WAIT) => reply,
                () = self.cancel.cancelled() => return None,
            };
            if let Some(greeting) = reply.and_then(|reply| question.interpret(&reply)) {
                return Some(OpenPort {
                    port,
                    greeting: Some(greeting),
                    encrypted: false,
                    certificate: None,
                    maybe_web: false,
                });
            }
        }
        None
    }

    async fn accepts_random_ports(&self, address: IpAddr) -> bool {
        for _ in 0..CONTROL_PORTS {
            let port = fastrand::u16(FIRST_CONTROL_PORT..=LAST_CONTROL_PORT);
            drop(self.throttle.acquire(&address.to_string()).await);
            if !matches!(self.reach(address, port).await, Reached::Connected(_)) {
                return false;
            }
        }
        true
    }

    pub async fn sweep(self: &Arc<Self>, address: IpAddr, name: &str, ports: &[u16]) -> Sweep {
        let mut sweep = Sweep::default();
        let mut queue = ports.iter().copied();
        let mut tasks: JoinSet<State> = JoinSet::new();
        loop {
            while tasks.len() < MAX_OPEN_SOCKETS
                && !self.cancel.is_cancelled()
                && !sweep.unreachable
            {
                let Some(port) = queue.next() else { break };
                let engine = Arc::clone(self);
                let name = name.to_owned();
                tasks.spawn(async move { engine.check(address, port, &name).await });
            }
            let finished = tokio::select! {
                finished = tasks.join_next() => finished,
                () = self.cancel.cancelled(), if !tasks.is_empty() => {
                    tasks.shutdown().await;
                    None
                }
            };
            let Some(state) = finished else { break };
            sweep.checked = sweep.checked.saturating_add(1);
            self.checked.fetch_add(1, Ordering::Relaxed);
            match state {
                Ok(State::Open(open)) if sweep.open.len() < MAX_OPEN_PORTS_KEPT => {
                    sweep.open.push(*open);
                }
                Ok(State::Open(_)) => sweep.unlisted = sweep.unlisted.saturating_add(1),
                Ok(State::Closed) => sweep.closed = sweep.closed.saturating_add(1),
                Ok(State::Unanswered) => sweep.unanswered = sweep.unanswered.saturating_add(1),
                Ok(State::Unreachable) => {
                    sweep.unreachable |= sweep.open.is_empty() && sweep.closed == 0;
                    sweep.unanswered = sweep.unanswered.saturating_add(1);
                }
                Ok(State::Failed) | Err(_) => sweep.failed = sweep.failed.saturating_add(1),
            }
        }
        sweep.open.sort_by_key(|open| open.port);
        if sweep.open.len() >= SUSPICIOUS_OPEN_PORTS && !self.cancel.is_cancelled() {
            sweep.answers_everywhere = self.accepts_random_ports(address).await;
        }
        sweep
    }
}

impl OpenPort {
    pub fn is_recognised(&self) -> bool {
        self.greeting.as_ref().is_some_and(Greeting::is_recognised)
    }
}
