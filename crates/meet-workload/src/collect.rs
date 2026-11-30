//! Results that a call leaves with the server.
//!
//! The server writes what it measured itself. The client uploads the rest over TCP, after the call,
//! so that the upload does not disturb what is being measured.
//!
//! The client sends a magic number, its session, and a length. The server answers with one byte,
//! [`SEND`] to go on. The client sends that many bytes of JSON lines, and the server answers with
//! one more byte. The session number is the only secret: 64 random bits that the server handed to
//! the caller, usable for one upload.

use crate::net::{MAX_SECONDS, is_local, lock};
use crate::stats::{Bucket, summarize};
use crate::wifi::{self, Link};
use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 4] = b"MWU1";
const HEADER_SIZE: usize = 16;
/// About five times the log of the longest call.
pub const MAX_UPLOAD: usize = 8 << 20;
/// A call may leave this much, and this much more per second it lasted. Real logs are a fifth of it.
const UPLOAD_BASE: usize = 64 << 10;
const UPLOAD_PER_SECOND: usize = 8 << 10;
/// The server stops storing results after this much, so that callers cannot fill the disk.
const MAX_STORED: u64 = 512 << 20;
/// Disks allocate in blocks, so small files cost this much too.
const BLOCK: u64 = 4096;
/// How long the server takes results after a call could have ended.
const EXPIRY: Duration = Duration::from_secs(600);
/// The most calls whose results may still arrive. The oldest give way.
const MAX_WAITING: usize = 64;
/// A client sends its header as soon as it connects.
const HEADER_LIMIT: Duration = Duration::from_secs(2);
/// The server handles uploads one at a time, and cuts off one that takes longer than this.
const UPLOAD_LIMIT: Duration = Duration::from_secs(30);
/// How long the client keeps trying. The laptop may have roamed off the network.
const RETRY_LIMIT: Duration = Duration::from_secs(120);
const RETRY_INTERVAL: Duration = Duration::from_secs(3);
/// How long, and how often, the client waits for another call to end.
const BUSY_LIMIT: Duration = Duration::from_secs(570);
const BUSY_INTERVAL: Duration = Duration::from_secs(15);
/// Attempts to make when the server answers nothing at all.
const DROPPED_LIMIT: u32 = 3;
/// Calls whose results wait to be written.
const QUEUE: usize = 16;
/// Per-second WiFi readings that the server keeps.
const MAX_SAMPLES: usize = 2 * MAX_SECONDS as usize;
/// A WiFi reading belongs to a second of the call if it is this close to its middle.
const SAMPLE_WINDOW_MS: u64 = 1000;

// Answers.
const STORED: u8 = 1;
const SEND: u8 = 2;
const UNKNOWN: u8 = 3;
const REFUSED: u8 = 4;
const FAILED: u8 = 5;
const NOT_LOCAL: u8 = 6;
const BUSY: u8 = 7;

/// Writes a line. A closed terminal must not stop the server.
#[macro_export]
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn now_s() -> u64 {
    now_ms() / 1000
}

/// Creates a file that only this user can read. Never replaces one, and leaves no partial file.
pub fn create_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(())
}

/// What the server measured in one call.
#[derive(Debug)]
pub struct ServerRecord {
    pub session: u64,
    /// Wall-clock milliseconds at the start of the client's first second.
    pub began_ms: u64,
    pub profile: &'static str,
    /// The length that the client asked for.
    pub seconds: u32,
    pub peer: SocketAddr,
    pub up: Vec<Bucket>,
    pub skipped: u32,
    pub errors: u32,
    /// Why the call ended: "bye", "idle", "upload" or "stop".
    pub ended: &'static str,
    /// Seconds from the start of the call to the last packet from the client. Anything after it
    /// was silence, which is how a killed client and a network that never came back both look.
    pub contact_s: f64,
}

#[derive(Debug)]
struct Waiting {
    name: String,
    /// When a client that is still calling could be done.
    planned_end: Instant,
    ended: Option<Instant>,
    /// How long the call has lasted, for the upload size limit.
    began: Instant,
    stored: bool,
    ip: IpAddr,
}

impl Waiting {
    /// When this entry goes away. An open call does not.
    fn deadline(&self) -> Option<Instant> {
        self.ended.map(|ended| ended.max(self.planned_end) + EXPIRY)
    }

    fn expired(&self) -> bool {
        self.deadline().is_some_and(|d| Instant::now() >= d)
    }
}

#[derive(Debug)]
pub struct Collector {
    dir: PathBuf,
    listener: TcpListener,
    waiting: Mutex<HashMap<u64, Waiting>>,
    /// Calls in progress, which an upload must not disturb.
    live: Mutex<HashSet<u64>>,
    /// Calls whose upload came, and which the server may end.
    uploaded: Mutex<Vec<u64>>,
    queue: Mutex<Option<SyncSender<ServerRecord>>>,
    stored: AtomicU64,
    interface: Option<String>,
    samples: Mutex<VecDeque<(u64, Option<Link>)>>,
    verbose: bool,
}

impl Collector {
    /// `address` is where the server listens for calls.
    pub fn new(
        address: SocketAddr,
        dir: &Path,
        interface: Option<String>,
        verbose: bool,
    ) -> Result<Collector> {
        if !dir.is_dir() {
            bail!("{} is not a directory", dir.display());
        }
        let listener = TcpListener::bind(address)
            .with_context(|| format!("cannot listen for results on {address}"))?;
        listener.set_nonblocking(true)?;
        Ok(Collector {
            dir: dir.to_path_buf(),
            listener,
            waiting: Mutex::default(),
            live: Mutex::default(),
            uploaded: Mutex::default(),
            queue: Mutex::default(),
            stored: AtomicU64::new(0),
            interface,
            samples: Mutex::default(),
            verbose,
        })
    }

    /// A call began, so its results may come.
    pub fn begin(&self, session: u64, seconds: u32, ip: IpAddr) {
        let now = Instant::now();
        let mut waiting = lock(&self.waiting);
        waiting.retain(|_, w| !w.expired());
        while waiting.len() >= MAX_WAITING {
            // Only calls that ended can give way. Those that have their results go first, then
            // the caller's own, so that one caller does not push out another's.
            let victim = waiting
                .iter()
                .filter_map(|(id, w)| Some((!w.stored, w.ip != ip, w.ended?, *id)))
                .min();
            match victim {
                Some((.., id)) => waiting.remove(&id),
                None => break,
            };
        }
        waiting.insert(
            session,
            Waiting {
                name: format!("call-{}-{session:016x}", now_s()),
                planned_end: now + Duration::from_secs(seconds.into()),
                ended: None,
                began: now,
                stored: false,
                ip,
            },
        );
        lock(&self.live).insert(session);
    }

    /// The calls that packets still come from.
    pub fn set_live(&self, live: HashSet<u64>) {
        *lock(&self.live) = live;
    }

    /// Calls whose results came. The server ends them.
    pub fn take_uploaded(&self) -> Vec<u64> {
        std::mem::take(&mut lock(&self.uploaded))
    }

    /// A call ended. The client's results may still come. `record` is `None` if the call never
    /// really began.
    pub fn end(&self, session: u64, record: Option<ServerRecord>) {
        lock(&self.live).remove(&session);
        if let Some(w) = lock(&self.waiting).get_mut(&session) {
            w.ended.get_or_insert_with(Instant::now);
        }
        if let (Some(record), Some(queue)) = (record, &*lock(&self.queue))
            && queue.try_send(record).is_err()
        {
            say!("call {session:016x}: too many results at once, not saved");
        }
    }

    /// Where `end` puts results until `close_queue`.
    pub fn open_queue(&self) -> Receiver<ServerRecord> {
        let (sender, receiver) = sync_channel(QUEUE);
        *lock(&self.queue) = Some(sender);
        receiver
    }

    pub fn close_queue(&self) {
        *lock(&self.queue) = None;
    }

    /// Saves what the server measured, one call after another, until the sender is gone.
    pub fn write(&self, records: Receiver<ServerRecord>) {
        for record in records {
            let session = record.session;
            let name = lock(&self.waiting).get(&session).map(|w| w.name.clone());
            let name =
                name.unwrap_or_else(|| format!("call-{}-{session:016x}", record.began_ms / 1000));
            if let Err(e) = self.store(&format!("{name}.server.jsonl"), &self.render(&record)) {
                say!("call {session:016x}: cannot save the server's results: {e:#}");
            }
        }
    }

    fn render(&self, r: &ServerRecord) -> Vec<u8> {
        let samples: Vec<(u64, Option<Link>)> = lock(&self.samples).iter().cloned().collect();
        // The reading nearest the middle of the second, if one is close.
        let near = |middle: u64| {
            samples
                .iter()
                .filter(|(at, _)| at.abs_diff(middle) <= SAMPLE_WINDOW_MS)
                .min_by_key(|(at, _)| at.abs_diff(middle))
                .map(|(_, link)| link)
        };
        let mut out = String::new();
        for (k, up) in r.up.iter().enumerate() {
            let at = r.began_ms + 1000 * k as u64;
            let mut row = serde_json::json!({ "time": r.began_ms / 1000 + k as u64, "up": up });
            // No reading leaves it out. `null` means that WiFi was not connected.
            if let Some(link) = near(at + 500) {
                row["wifi"] = serde_json::json!(link);
            }
            out.push_str(&format!("{row}\n"));
        }
        // Silence after the last packet is not loss. It is reported as silence.
        let heard = r.up.len().min(r.contact_s as usize);
        let summary = serde_json::json!({
            "by": "server",
            "version": env!("CARGO_PKG_VERSION"),
            "session": format!("{:016x}", r.session),
            "profile": r.profile,
            "began": r.began_ms / 1000,
            "began_ms": r.began_ms,
            "asked_seconds": r.seconds,
            "ended": r.ended,
            "contact_seconds": r.contact_s,
            "silent_seconds_at_end": r.up.len() - heard,
            "peer": r.peer.to_string(),
            "up": summarize(&r.up[..heard]),
            "skipped": r.skipped,
            "send_errors": r.errors,
            "wifi": self.interface.as_deref().map(wifi::details),
        });
        out.push_str(&format!("{summary}\n"));
        out.into_bytes()
    }

    fn store(&self, name: &str, data: &[u8]) -> Result<()> {
        let size = (data.len() as u64).div_ceil(BLOCK) * BLOCK;
        if self.stored.fetch_add(size, Relaxed) + size > MAX_STORED {
            self.stored.fetch_sub(size, Relaxed);
            bail!(
                "stored {} MiB already; restart the server to go on",
                MAX_STORED >> 20
            );
        }
        let path = self.dir.join(name);
        if let Err(e) = create_private(&path, data) {
            self.stored.fetch_sub(size, Relaxed);
            return Err(e);
        }
        if self.verbose {
            say!("saved {}", path.display());
        }
        Ok(())
    }

    /// Takes uploads until `stop`.
    pub fn accept(&self, stop: &AtomicBool) {
        while !stop.load(Relaxed) {
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    if let Err(e) = self.upload(stream, peer.ip(), stop)
                        && self.verbose
                    {
                        say!("upload from {peer}: {e:#}");
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    fn upload(&self, mut stream: TcpStream, ip: IpAddr, stop: &AtomicBool) -> Result<()> {
        // Some systems hand out the listener's mode.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_millis(200)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        // The header is read even from peers that are refused. Closing with unread data can discard
        // the answer.
        let header = read_exactly(
            &mut stream,
            HEADER_SIZE,
            Instant::now() + HEADER_LIMIT,
            stop,
        )?;
        if &header[..4] != MAGIC {
            bail!("not an upload");
        }
        let mut answer = |code: u8| -> Result<()> { Ok(stream.write_all(&[code])?) };
        if !is_local(ip) {
            answer(NOT_LOCAL)?;
            bail!("not a local address, refused");
        }
        let session = u64::from_be_bytes(header[4..12].try_into()?);
        let length = u32::from_be_bytes(header[12..16].try_into()?) as usize;
        let known = lock(&self.waiting)
            .get(&session)
            .filter(|w| !w.expired())
            .map(|w| {
                let lasted = w.began.elapsed().as_secs() as usize;
                let limit = (UPLOAD_BASE + UPLOAD_PER_SECOND * lasted).min(MAX_UPLOAD);
                (w.name.clone(), w.stored, limit)
            });
        let (name, limit) = match known {
            None => return answer(UNKNOWN),
            // The client did not get the last answer, and asks again.
            Some((_, true, _)) => return answer(STORED),
            Some((name, false, limit)) => (name, limit),
        };
        if length > limit {
            return answer(REFUSED);
        }
        if lock(&self.live).iter().any(|&id| id != session) {
            return answer(BUSY);
        }
        answer(SEND)?;
        let body = read_exactly(&mut stream, length, Instant::now() + UPLOAD_LIMIT, stop)?;
        let mut answer = |code: u8| -> Result<()> { Ok(stream.write_all(&[code])?) };
        if !is_json_lines(&body) {
            return answer(REFUSED);
        }
        if let Err(e) = self.store(&format!("{name}.client.jsonl"), &body) {
            let _ = answer(FAILED);
            return Err(e);
        }
        if let Some(w) = lock(&self.waiting).get_mut(&session) {
            w.stored = true;
        }
        // The client uploads only after its call. Its goodbye may have been lost.
        lock(&self.uploaded).push(session);
        answer(STORED)
    }

    /// Reads the server's own WiFi link every second while there are calls, until `stop`.
    pub fn sample(&self, stop: &AtomicBool) {
        let Some(interface) = &self.interface else {
            return;
        };
        let mut last = 0;
        while !stop.load(Relaxed) {
            let now = now_ms();
            if now / 1000 != last && lock(&self.waiting).values().any(|w| w.ended.is_none()) {
                last = now / 1000;
                let Ok(link) = wifi::read(interface) else {
                    continue;
                };
                let mut samples = lock(&self.samples);
                samples.push_back((now, link));
                if samples.len() > MAX_SAMPLES {
                    samples.pop_front();
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn is_json_lines(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_ok_and(|text| {
        text.lines()
            .all(|l| serde_json::from_str::<serde::de::IgnoredAny>(l).is_ok())
    })
}

fn read_exactly(
    stream: &mut TcpStream,
    size: usize,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 64 << 10];
    while data.len() < size {
        if stop.load(Relaxed) || Instant::now() > deadline {
            bail!("too slow: {} of {size} bytes", data.len());
        }
        let want = chunk.len().min(size - data.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => bail!("closed after {} of {size} bytes", data.len()),
            Ok(n) => data.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(data)
}

/// Leaves a call's results with the server. Keeps trying through short outages, until `cancel`.
/// `notify` hears about the waiting.
pub fn upload(
    server: SocketAddr,
    session: u64,
    data: &[u8],
    cancel: &AtomicBool,
    notify: &mut dyn FnMut(&str),
) -> Result<()> {
    if !is_local(server.ip()) {
        bail!("servers take results only from local addresses, and {server} is not one");
    }
    if data.len() > MAX_UPLOAD {
        bail!("{} bytes of results are too many", data.len());
    }
    let mut failing_since = None;
    let mut busy_since = None;
    let mut dropped = 0;
    loop {
        if cancel.load(Relaxed) {
            bail!("interrupted");
        }
        let Some(answer) = try_unless(cancel, server, session, data) else {
            bail!("interrupted");
        };
        let wait = match answer {
            Ok(Some(STORED)) => return Ok(()),
            Ok(Some(UNKNOWN)) => bail!("the server does not know this call any more"),
            Ok(Some(REFUSED)) => bail!("the server refused the results"),
            Ok(Some(FAILED)) => bail!("the server could not save the results"),
            Ok(Some(NOT_LOCAL)) => bail!("the server takes results only from local addresses"),
            Ok(Some(BUSY)) => {
                (failing_since, dropped) = (None, 0);
                let since: &Instant = busy_since.get_or_insert_with(|| {
                    notify("another call is in progress; waiting for it to end");
                    Instant::now()
                });
                if since.elapsed() > BUSY_LIMIT {
                    bail!("another call is still in progress");
                }
                BUSY_INTERVAL
            }
            Ok(Some(other)) => bail!("unexpected answer {other}"),
            // Connected, and then closed without an answer. That is not how an outage looks.
            Ok(None) => {
                dropped += 1;
                if dropped >= DROPPED_LIMIT {
                    bail!("the server closes the connection without an answer");
                }
                RETRY_INTERVAL
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                bail!("the server does not collect results; it needs `serve --collect`")
            }
            Err(e) => {
                let since: &Instant = failing_since.get_or_insert_with(Instant::now);
                if since.elapsed() > RETRY_LIMIT {
                    return Err(e).with_context(|| format!("cannot reach {server}"));
                }
                notify(&format!("cannot reach the server ({e}); trying again"));
                RETRY_INTERVAL
            }
        };
        let until = Instant::now() + wait;
        while Instant::now() < until && !cancel.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(100).min(wait));
        }
    }
}

/// Runs `try_upload`, and abandons it on `cancel`. Its socket calls can take most of a minute.
fn try_unless(
    cancel: &AtomicBool,
    server: SocketAddr,
    session: u64,
    data: &[u8],
) -> Option<std::io::Result<Option<u8>>> {
    let (sender, receiver) = sync_channel(1);
    let data = data.to_vec();
    std::thread::spawn(move || sender.send(try_upload(server, session, &data)));
    loop {
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(answer) => return Some(answer),
            Err(RecvTimeoutError::Timeout) if !cancel.load(Relaxed) => {}
            Err(_) => return None,
        }
    }
}

/// The server's answer, or `None` if it hung up before one.
fn try_upload(server: SocketAddr, session: u64, data: &[u8]) -> std::io::Result<Option<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, Duration::from_secs(5))?;
    // Longer than the server's own limit, which an earlier upload in the queue may use up.
    stream.set_read_timeout(Some(UPLOAD_LIMIT + Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(UPLOAD_LIMIT))?;
    let mut header = Vec::with_capacity(HEADER_SIZE);
    header.extend(MAGIC);
    header.extend(session.to_be_bytes());
    header.extend((data.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    let mut answer = [0u8];
    let read = |stream: &mut TcpStream, answer: &mut [u8; 1]| match stream.read_exact(answer) {
        Ok(()) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    };
    if !read(&mut stream, &mut answer)? {
        return Ok(None);
    }
    if answer[0] == SEND {
        stream.write_all(data)?;
        stream.read_exact(&mut answer)?;
    }
    Ok(Some(answer[0]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collector(dir: &Path) -> Collector {
        // Ports of other sockets on this machine can clash for a moment.
        for _ in 0..20 {
            if let Ok(c) = Collector::new("127.0.0.1:0".parse().unwrap(), dir, None, false) {
                return c;
            }
        }
        panic!("no free port");
    }

    fn ip(last: u8) -> IpAddr {
        [10, 0, 0, last].into()
    }

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("meet-workload-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn record() -> ServerRecord {
        ServerRecord {
            session: 7,
            began_ms: 1_000_700,
            profile: "audio",
            seconds: 60,
            peer: "10.0.0.1:9".parse().unwrap(),
            up: (0..10)
                .map(|second| Bucket {
                    second,
                    audio_expected: 50,
                    audio_received: if second < 4 { 50 } else { 0 },
                    ..Bucket::default()
                })
                .collect(),
            skipped: 3,
            errors: 5,
            ended: "idle",
            contact_s: 3.9,
        }
    }

    #[test]
    fn only_json_lines_are_stored() {
        assert!(is_json_lines(b"{\"a\":1}\n{\"b\":[2]}\n"));
        assert!(!is_json_lines(b"{\"a\":1}\nnot json\n"));
        assert!(!is_json_lines(b"\xff\xfe"));
        assert!(!is_json_lines(b"{\"a\":1}\n\n{}\n"));
    }

    #[test]
    fn private_files_are_private_and_never_replaced() {
        let dir = temp("private");
        let path = dir.join("x");
        create_private(&path, b"one").unwrap();
        assert!(create_private(&path, b"two").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_silent_end_is_not_counted_as_loss() {
        let dir = temp("silent");
        let c = collector(&dir);
        lock(&c.samples).push_back((
            1_003_300,
            Some(Link {
                bssid: "02:00:00:00:00:01".into(),
                ..Link::default()
            }),
        ));
        let text = String::from_utf8(c.render(&record())).unwrap();
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 11, "ten seconds and a summary");
        let summary = &rows[10];
        assert_eq!(summary["up"]["seconds"], 3);
        assert_eq!(summary["up"]["lost"], 0);
        assert_eq!(summary["silent_seconds_at_end"], 7);
        assert_eq!(summary["ended"], "idle");
        assert_eq!(
            (&summary["skipped"], &summary["send_errors"]),
            (&3.into(), &5.into())
        );
        assert_eq!(rows[0]["time"], 1000);
        assert!(rows[0].get("wifi").is_none() && rows[5].get("wifi").is_none());
        assert_eq!(rows[2]["wifi"]["bssid"], "02:00:00:00:00:01");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn results_stop_at_the_limit_and_failures_cost_nothing() {
        let dir = temp("limit");
        let c = collector(&dir);
        c.store("a", b"{}").unwrap();
        assert_eq!(c.stored.load(Relaxed), BLOCK);
        assert!(c.store("a", b"{}").is_err(), "never replaced");
        assert_eq!(c.stored.load(Relaxed), BLOCK);
        c.stored.store(MAX_STORED - BLOCK + 1, Relaxed);
        assert!(c.store("b", b"{}").is_err());
        assert!(!dir.join("b").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn results_are_taken_until_after_the_call_was_to_end() {
        let dir = temp("expiry");
        let c = collector(&dir);
        c.begin(1, 1800, ip(1));
        c.end(1, None);
        let mut waiting = lock(&c.waiting);
        let w = waiting.get_mut(&1).unwrap();
        // The server gave up on the call long before the client did.
        assert!(w.deadline().unwrap() > Instant::now() + Duration::from_secs(2300));
        assert!(!w.expired());
        w.ended = None;
        assert!(w.deadline().is_none(), "an open call does not expire");
        drop(waiting);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_crowd_pushes_out_its_own_calls_first() {
        let dir = temp("crowd");
        let c = collector(&dir);
        c.begin(1000, 60, ip(1));
        c.end(1000, None);
        for id in 0..MAX_WAITING as u64 + 10 {
            c.begin(id, 60, ip(2));
            c.end(id, None);
        }
        let waiting = lock(&c.waiting);
        assert_eq!(waiting.len(), MAX_WAITING);
        assert!(waiting.contains_key(&1000), "someone else's call stays");
        assert!(!waiting.contains_key(&0), "its own oldest goes");
        drop(waiting);
        // A call that has its results goes before any other.
        lock(&c.waiting).get_mut(&1000).unwrap().stored = true;
        c.begin(5000, 60, ip(2));
        assert!(!lock(&c.waiting).contains_key(&1000));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
