//! The two ends of a call.

use crate::collect::{Collector, ServerRecord, now_ms};
use crate::profile::{self, Profile, StreamSpec};
use crate::say;
use crate::stats::{Bucket, Receiver};
use crate::wire::{self, Message};
use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Inside the range that Meet uses for media (UDP 19302-19309), so port-based rules apply equally.
pub const DEFAULT_PORT: u16 = 19305;
pub const MAX_SECONDS: u32 = 1800;
const MAX_SESSIONS: usize = 4;
const PING_INTERVAL: Duration = Duration::from_millis(100);
/// A packet that is this far behind schedule is skipped. The sender was stalled, not the network.
const STALL_LIMIT_US: u64 = 500_000;
/// The server keeps sending through outages this long.
const IDLE_LIMIT: Duration = Duration::from_secs(120);
/// A call that nothing has come from for this long no longer holds up uploads.
const LIVE_LIMIT: Duration = Duration::from_secs(10);
/// How often the server looks for calls that ended.
const CHORES_INTERVAL: Duration = Duration::from_millis(100);
/// How long the client waits for the server's last results.
const COLLECT_LIMIT: Duration = Duration::from_secs(15);
const COOKIE_PERIOD: Duration = Duration::from_secs(30);

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn micros(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

fn random() -> u64 {
    // RandomState takes fresh keys from the operating system.
    RandomState::new().hash_one(0u8)
}

/// Parses "host:port", "host" and "[fe80::1%wlan0]:port".
pub fn resolve(text: &str) -> Result<SocketAddr> {
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (host, tail) = rest.split_once(']').context("missing ']'")?;
            (host, tail.strip_prefix(':'))
        }
        None => match text.rsplit_once(':') {
            // More than one colon and no brackets is a bare IPv6 address.
            Some((host, _)) if host.contains(':') => (text, None),
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        },
    };
    let port = port
        .map_or(Ok(DEFAULT_PORT), str::parse)
        .context("bad port")?;
    (host, port)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {host}"))?
        .next()
        .with_context(|| format!("no address for {host}"))
}

/// Whether an address can only be on a local network.
pub fn is_local(ip: IpAddr) -> bool {
    let v4 = |a: Ipv4Addr| a.is_loopback() || a.is_private() || a.is_link_local();
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(a) => v4(a),
            None => a.is_loopback() || a.is_unicast_link_local() || a.is_unique_local(),
        },
    }
}

/// What a sender could not send on time. These packets look lost to the other end.
#[derive(Debug, Default)]
struct SendCounters {
    skipped: AtomicU32,
    errors: AtomicU32,
}

/// Sends one direction's media on schedule.
struct Sender {
    socket: Arc<UdpSocket>,
    peer: Arc<Mutex<SocketAddr>>,
    session: u64,
    specs: &'static [StreamSpec],
    seconds: u32,
    start: Instant,
    counters: Arc<SendCounters>,
    stop: Arc<AtomicBool>,
}

impl Sender {
    /// Runs until done or stopped.
    fn run(self) {
        for packet in profile::schedule(self.specs, self.seconds) {
            loop {
                if self.stop.load(Relaxed) {
                    return;
                }
                let now = micros(self.start);
                if now >= packet.due_us {
                    break;
                }
                std::thread::sleep(Duration::from_micros((packet.due_us - now).min(100_000)));
            }
            let now = micros(self.start);
            if now > packet.due_us + STALL_LIMIT_US {
                self.counters.skipped.fetch_add(1, Relaxed);
                continue;
            }
            let media = Message::Media {
                session: self.session,
                stream: packet.stream,
                seq: packet.seq,
                sent_us: now,
            };
            let to = *lock(&self.peer);
            // Errors are part of the experiment: the network can be away while a laptop roams.
            if self
                .socket
                .send_to(&media.encode(packet.size.into()), to)
                .is_err()
            {
                self.counters.errors.fetch_add(1, Relaxed);
            }
        }
    }
}

#[derive(Debug)]
struct Session {
    nonce: u64,
    /// Wall-clock milliseconds at the start of the client's first second.
    began_ms: u64,
    peer: Arc<Mutex<SocketAddr>>,
    profile: &'static Profile,
    seconds: u32,
    created: Instant,
    /// How long the client had been calling when its first packet came.
    offset: Duration,
    /// Set by the first packet that proves the client knows the session.
    start: Option<Instant>,
    last_seen: Instant,
    receiver: Receiver,
    counters: Arc<SendCounters>,
    stop: Arc<AtomicBool>,
}

impl Session {
    /// What the server measured. `None` if no packet ever came.
    fn record(&mut self, id: u64, ended: &'static str) -> Option<ServerRecord> {
        let start = self.start?;
        self.receiver.tick(micros(start));
        // Timestamps come from the client. They cannot make the call longer than it was.
        let lasted = (self.offset + start.elapsed()).as_secs() as usize;
        let closed = self.receiver.closed();
        Some(ServerRecord {
            session: id,
            began_ms: self.began_ms,
            ended,
            contact_s: (self.offset + self.last_seen.saturating_duration_since(start))
                .as_secs_f64(),
            profile: self.profile.name,
            seconds: self.seconds,
            peer: *lock(&self.peer),
            up: closed[..closed.len().min(lasted)].to_vec(),
            skipped: self.counters.skipped.load(Relaxed),
            errors: self.counters.errors.load(Relaxed),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

#[derive(Debug)]
pub struct Server {
    socket: Arc<UdpSocket>,
    allow_public: bool,
    secret: RandomState,
    epoch: Instant,
    sessions: HashMap<u64, Session>,
    collector: Option<Arc<Collector>>,
    verbose: bool,
}

impl Server {
    pub fn bind(listen: SocketAddr, allow_public: bool, verbose: bool) -> Result<Server> {
        let socket =
            UdpSocket::bind(listen).with_context(|| format!("cannot listen on {listen}"))?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        Ok(Server {
            socket: Arc::new(socket),
            allow_public,
            secret: RandomState::new(),
            epoch: Instant::now(),
            sessions: HashMap::new(),
            collector: None,
            verbose,
        })
    }

    /// Saves every call's results in `dir`, with this machine's own WiFi link if `interface` is set.
    pub fn collect(&mut self, dir: &Path, interface: Option<String>) -> Result<()> {
        let collector = Collector::new(self.local_addr()?, dir, interface, self.verbose)?;
        self.collector = Some(Arc::new(collector));
        Ok(())
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    fn cookie(&self, peer: SocketAddr, nonce: u64, period: u64) -> u64 {
        // Never 0, which means "no cookie".
        self.secret.hash_one((peer, nonce, period)) | 1
    }

    /// Serves until `stop`.
    pub fn run(&mut self, stop: &AtomicBool) -> Result<()> {
        let collector = self.collector.clone();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            // Stops the other threads even if this one panics, so that the process ends.
            struct Finish<'a>(&'a AtomicBool, Option<&'a Collector>);
            impl Drop for Finish<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Relaxed);
                    if let Some(c) = self.1 {
                        c.close_queue();
                    }
                }
            }
            let _finish = Finish(&done, collector.as_deref());
            if let Some(c) = collector.as_deref() {
                let records = c.open_queue();
                scope.spawn(move || c.write(records));
                scope.spawn(|| c.accept(&done));
                scope.spawn(|| c.sample(&done));
            }
            self.serve(stop);
            for id in self.sessions.keys().copied().collect::<Vec<_>>() {
                self.end(id, "stop");
            }
        });
        Ok(())
    }

    fn serve(&mut self, stop: &AtomicBool) {
        let mut data = [0u8; wire::MAX_PACKET];
        let mut chores = Instant::now();
        while !stop.load(Relaxed) {
            if let Ok((size, peer)) = self.socket.recv_from(&mut data)
                && let Some(message) = Message::decode(&data[..size])
            {
                self.handle(message, size, peer);
            }
            if chores.elapsed() < CHORES_INTERVAL {
                continue;
            }
            chores = Instant::now();
            let idle: Vec<u64> = self
                .sessions
                .iter()
                .filter(|(_, s)| s.last_seen.elapsed() >= IDLE_LIMIT)
                .map(|(&id, _)| id)
                .collect();
            for id in idle {
                if self.verbose {
                    say!(
                        "call {id:016x}: no packets for {} s, dropped",
                        IDLE_LIMIT.as_secs()
                    );
                }
                self.end(id, "idle");
            }
            if let Some(c) = self.collector.clone() {
                for id in c.take_uploaded() {
                    self.end(id, "upload");
                }
                let live = self
                    .sessions
                    .iter()
                    .filter(|(_, s)| s.last_seen.elapsed() < LIVE_LIMIT)
                    .map(|(&id, _)| id);
                c.set_live(live.collect::<HashSet<_>>());
            }
        }
    }

    /// Ends a call. Returns whether there was one.
    fn end(&mut self, id: u64, why: &'static str) -> bool {
        let Some(mut session) = self.sessions.remove(&id) else {
            return false;
        };
        session.stop.store(true, Relaxed);
        if let Some(c) = &self.collector {
            // Another thread writes the files, as that would delay the packets of other calls.
            c.end(id, session.record(id, why));
        }
        true
    }

    fn reply(&self, message: &Message, size: usize, peer: SocketAddr) {
        let _ = self.socket.send_to(&message.encode(size), peer);
    }

    fn handle(&mut self, message: Message, size: usize, peer: SocketAddr) {
        match message {
            Message::Hello {
                nonce,
                cookie,
                profile,
                seconds,
            } if size >= wire::HANDSHAKE_SIZE && (self.allow_public || is_local(peer.ip())) => {
                self.hello(nonce, cookie, profile, seconds, peer);
            }
            Message::Media {
                session,
                stream,
                seq,
                sent_us,
            } => {
                if let Some((s, now)) = self.touch(session, peer, sent_us) {
                    s.receiver.on_media(stream, seq, sent_us, now);
                }
            }
            Message::Ping {
                session,
                sent_us,
                acked,
            } => {
                let Some((s, now)) = self.touch(session, peer, sent_us) else {
                    return;
                };
                s.receiver.tick(now);
                let closed = s.receiver.closed();
                let first = (acked as usize).min(closed.len());
                let last = (first + wire::PONG_BUCKETS).min(closed.len());
                let pong = Message::Pong {
                    session,
                    sent_us,
                    skipped: s.counters.skipped.load(Relaxed),
                    errors: s.counters.errors.load(Relaxed),
                    first: first as u32,
                    buckets: closed[first..last].to_vec(),
                };
                self.reply(&pong, wire::PING_SIZE, peer);
            }
            Message::Bye { session } => {
                let known = self.end(session, "bye");
                if known && self.verbose {
                    say!("call {session:016x}: done");
                }
            }
            _ => {}
        }
    }

    fn hello(&mut self, nonce: u64, cookie: u64, profile: u8, seconds: u32, peer: SocketAddr) {
        let period = self.epoch.elapsed().as_secs() / COOKIE_PERIOD.as_secs();
        let current = self.cookie(peer, nonce, period);
        // Nothing is stored for, and nothing large is sent to, an address that has not answered.
        if cookie != current && (period == 0 || cookie != self.cookie(peer, nonce, period - 1)) {
            return self.reply(
                &Message::Challenge {
                    nonce,
                    cookie: current,
                },
                wire::HANDSHAKE_SIZE,
                peer,
            );
        }
        if let Some((&session, _)) = self.sessions.iter().find(|(_, s)| s.nonce == nonce) {
            return self.reply(
                &Message::Accept { nonce, session },
                wire::HANDSHAKE_SIZE,
                peer,
            );
        }
        let profile = profile::by_id(profile).filter(|_| (1..=MAX_SECONDS).contains(&seconds));
        let Some(profile) = profile else {
            return self.reply(
                &Message::Reject {
                    nonce,
                    reason: wire::REJECT_REQUEST,
                },
                wire::HANDSHAKE_SIZE,
                peer,
            );
        };
        if self.sessions.len() >= MAX_SESSIONS {
            return self.reply(
                &Message::Reject {
                    nonce,
                    reason: wire::REJECT_BUSY,
                },
                wire::HANDSHAKE_SIZE,
                peer,
            );
        }
        let session = random();
        if let Some(c) = &self.collector {
            c.begin(session, seconds, peer.ip());
        }
        if self.verbose {
            say!(
                "call {session:016x}: {} for {seconds} s from {peer}",
                profile.name
            );
        }
        self.sessions.insert(
            session,
            Session {
                nonce,
                began_ms: now_ms(),
                created: Instant::now(),
                offset: Duration::ZERO,
                peer: Arc::new(Mutex::new(peer)),
                profile,
                seconds,
                start: None,
                last_seen: Instant::now(),
                receiver: Receiver::new(profile.up, seconds),
                counters: Arc::default(),
                stop: Arc::default(),
            },
        );
        self.reply(
            &Message::Accept { nonce, session },
            wire::HANDSHAKE_SIZE,
            peer,
        );
    }

    /// Finds a session, follows the client to a new address, and starts sending on first contact.
    /// `sent_us` is the client's own time since it started.
    fn touch(&mut self, id: u64, peer: SocketAddr, sent_us: u64) -> Option<(&mut Session, u64)> {
        let allowed = self.allow_public || is_local(peer.ip());
        let socket = &self.socket;
        let s = self.sessions.get_mut(&id).filter(|_| allowed)?;
        s.last_seen = Instant::now();
        *lock(&s.peer) = peer;
        let start = *s.start.get_or_insert_with(|| {
            let start = Instant::now();
            // The client cannot have started before the server knew of the call.
            s.offset = Duration::from_micros(sent_us).min(s.created.elapsed());
            s.began_ms = now_ms().saturating_sub(s.offset.as_millis() as u64);
            let sender = Sender {
                socket: Arc::clone(socket),
                peer: Arc::clone(&s.peer),
                session: id,
                specs: s.profile.down,
                seconds: s.seconds,
                start,
                counters: Arc::clone(&s.counters),
                stop: Arc::clone(&s.stop),
            };
            if let Err(e) = std::thread::Builder::new().spawn(move || sender.run()) {
                say!("call {id:016x}: cannot send: {e}");
            }
            start
        });
        Some((s, micros(start)))
    }
}

/// The client's view of a call in progress.
#[derive(Debug)]
pub struct Progress {
    /// Server to client, measured here.
    pub down: Vec<Bucket>,
    /// Client to server, reported by the server.
    pub up: Vec<Bucket>,
    /// Round-trip times in milliseconds, per second of the call, sorted.
    pub rtt: Vec<Vec<f32>>,
    pub sent_pings: Vec<u32>,
    /// Packets that each end could not send on time, and send errors.
    pub skipped: (u32, u32),
    pub errors: (u32, u32),
    pub elapsed: Duration,
}

#[derive(Debug)]
struct ClientState {
    receiver: Receiver,
    up: Vec<Bucket>,
    rtt: Vec<Vec<f32>>,
    sent_pings: Vec<u32>,
    server: (u32, u32),
}

#[derive(Debug)]
pub struct Client {
    session: u64,
    start: Instant,
    seconds: u32,
    state: Arc<Mutex<ClientState>>,
    counters: Arc<SendCounters>,
    stop: Arc<AtomicBool>,
    acked: Arc<AtomicU64>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

fn handshake(
    socket: &UdpSocket,
    server: SocketAddr,
    profile: &Profile,
    seconds: u32,
) -> Result<u64> {
    let nonce = random();
    let mut cookie = 0;
    let mut data = [0u8; wire::MAX_PACKET];
    let mut send_error = None;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    for _ in 0..20 {
        let hello = Message::Hello {
            nonce,
            cookie,
            profile: profile.id,
            seconds,
        };
        send_error = socket
            .send_to(&hello.encode(wire::HANDSHAKE_SIZE), server)
            .err();
        // Read until the next retry is due.
        while let Ok((size, _)) = socket.recv_from(&mut data) {
            match Message::decode(&data[..size]) {
                Some(Message::Challenge {
                    nonce: n,
                    cookie: c,
                }) if n == nonce => {
                    cookie = c;
                    break;
                }
                Some(Message::Accept { nonce: n, session }) if n == nonce => return Ok(session),
                Some(Message::Reject { nonce: n, reason }) if n == nonce => match reason {
                    wire::REJECT_BUSY => bail!("the server is busy with other calls"),
                    _ => bail!("the server does not support this profile or duration"),
                },
                _ => {}
            }
        }
    }
    match send_error {
        Some(e) => Err(e).with_context(|| format!("cannot send to {server}")),
        None => bail!(
            "no answer from {server}. Is `meet-workload serve` running there, and not blocked by a firewall?"
        ),
    }
}

impl Client {
    pub fn call(server: SocketAddr, profile: &'static Profile, seconds: u32) -> Result<Client> {
        if !(1..=MAX_SECONDS).contains(&seconds) {
            bail!("the duration must be 1 to {MAX_SECONDS} seconds");
        }
        let any: IpAddr = match server {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        // Not connected: the laptop's own address may change while it roams.
        let socket = Arc::new(UdpSocket::bind((any, 0))?);
        let session = handshake(&socket, server, profile, seconds)?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;

        let start = Instant::now();
        let state = Arc::new(Mutex::new(ClientState {
            receiver: Receiver::new(profile.down, seconds),
            up: Vec::new(),
            rtt: vec![Vec::new(); seconds as usize],
            sent_pings: vec![0; seconds as usize],
            server: (0, 0),
        }));
        let counters: Arc<SendCounters> = Arc::default();
        let stop: Arc<AtomicBool> = Arc::default();
        let acked: Arc<AtomicU64> = Arc::default();
        let mut threads = Vec::new();

        let sender = Sender {
            socket: Arc::clone(&socket),
            peer: Arc::new(Mutex::new(server)),
            session,
            specs: profile.up,
            seconds,
            start,
            counters: Arc::clone(&counters),
            stop: Arc::clone(&stop),
        };
        threads.push(std::thread::spawn(move || sender.run()));
        threads.push(std::thread::spawn({
            let (socket, state, stop, acked) = (
                Arc::clone(&socket),
                Arc::clone(&state),
                Arc::clone(&stop),
                Arc::clone(&acked),
            );
            move || {
                while !stop.load(Relaxed) {
                    let now = micros(start);
                    let ping = Message::Ping {
                        session,
                        sent_us: now,
                        acked: acked.load(Relaxed) as u32,
                    };
                    if let Some(n) = lock(&state).sent_pings.get_mut((now / 1_000_000) as usize) {
                        *n += 1;
                    }
                    let _ = socket.send_to(&ping.encode(wire::PING_SIZE), server);
                    std::thread::sleep(PING_INTERVAL);
                }
                for _ in 0..3 {
                    let _ = socket.send_to(&Message::Bye { session }.encode(0), server);
                }
            }
        }));
        threads.push(std::thread::spawn({
            let (state, stop, acked) = (Arc::clone(&state), Arc::clone(&stop), Arc::clone(&acked));
            move || {
                let mut data = [0u8; wire::MAX_PACKET];
                while !stop.load(Relaxed) {
                    let Ok((size, _)) = socket.recv_from(&mut data) else {
                        continue;
                    };
                    let now = micros(start);
                    match Message::decode(&data[..size]) {
                        Some(Message::Media {
                            session: s,
                            stream,
                            seq,
                            sent_us,
                        }) if s == session => {
                            lock(&state).receiver.on_media(stream, seq, sent_us, now);
                        }
                        Some(Message::Pong {
                            session: s,
                            sent_us,
                            skipped,
                            errors,
                            first,
                            buckets,
                        }) if s == session => {
                            let mut state = lock(&state);
                            if let (Some(list), Some(rtt)) = (
                                state.rtt.get_mut((sent_us / 1_000_000) as usize),
                                now.checked_sub(sent_us),
                            ) {
                                list.push(rtt as f32 / 1000.0);
                            }
                            state.server =
                                (skipped.max(state.server.0), errors.max(state.server.1));
                            for (i, bucket) in buckets.into_iter().enumerate() {
                                if first as usize + i == state.up.len()
                                    && state.up.len() < seconds as usize
                                {
                                    state.up.push(bucket);
                                }
                            }
                            acked.store(state.up.len() as u64, Relaxed);
                        }
                        _ => {}
                    }
                }
            }
        }));
        Ok(Client {
            session,
            start,
            seconds,
            state,
            counters,
            stop,
            acked,
            threads,
        })
    }

    pub fn session(&self) -> u64 {
        self.session
    }

    pub fn progress(&self) -> Progress {
        let mut state = lock(&self.state);
        state.receiver.tick(micros(self.start));
        let mut rtt = state.rtt.clone();
        for list in &mut rtt {
            list.sort_by(f32::total_cmp);
        }
        Progress {
            down: state.receiver.closed().to_vec(),
            up: state.up.clone(),
            rtt,
            sent_pings: state.sent_pings.clone(),
            skipped: (self.counters.skipped.load(Relaxed), state.server.0),
            errors: (self.counters.errors.load(Relaxed), state.server.1),
            elapsed: self.start.elapsed(),
        }
    }

    /// Whether every result is in, or will not come.
    pub fn is_over(&self) -> bool {
        let elapsed = self.start.elapsed();
        let end = Duration::from_secs(self.seconds.into());
        let complete = self.acked.load(Relaxed) == u64::from(self.seconds)
            && self.progress().down.len() == self.seconds as usize;
        elapsed >= end && (complete || elapsed >= end + COLLECT_LIMIT)
    }

    /// Ends the call and tells the server.
    pub fn close(mut self) -> Progress {
        let progress = self.progress();
        self.stop.store(true, Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        progress
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_server_addresses() {
        assert_eq!(
            resolve("127.0.0.1").unwrap(),
            "127.0.0.1:19305".parse().unwrap()
        );
        assert_eq!(
            resolve("127.0.0.1:9").unwrap(),
            "127.0.0.1:9".parse().unwrap()
        );
        assert_eq!(resolve("::1").unwrap(), "[::1]:19305".parse().unwrap());
        assert_eq!(resolve("[::1]:9").unwrap(), "[::1]:9".parse().unwrap());
        assert_eq!(resolve("[::1]").unwrap(), "[::1]:19305".parse().unwrap());
        assert!(resolve("127.0.0.1:x").is_err());
        assert!(resolve("[::1").is_err());
    }

    #[test]
    fn only_local_addresses_are_local() {
        for ip in [
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "203.0.113.1",
            "2001:db8::1",
            "::ffff:203.0.113.1",
            "172.32.0.1",
        ] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
    }
}
