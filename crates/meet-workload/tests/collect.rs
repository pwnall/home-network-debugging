//! Results left with the server after a call, over loopback.

use meet_workload::collect;
use meet_workload::net::{Client, Server};
use meet_workload::profile::by_name;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::time::{Duration, Instant};

struct Rig {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    address: SocketAddr,
    dir: PathBuf,
}

impl Rig {
    fn new(collecting: bool) -> Rig {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "meet-workload-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        // Some other program may hold the same TCP port for a moment.
        let mut server = (0..20)
            .find_map(|_| {
                let mut server =
                    Server::bind("127.0.0.1:0".parse().unwrap(), false, false).unwrap();
                let free = if collecting {
                    server.collect(&dir, None).is_ok()
                } else {
                    TcpListener::bind(server.local_addr().unwrap()).is_ok()
                };
                free.then_some(server)
            })
            .expect("no free port");
        let address = server.local_addr().unwrap();
        let stop: Arc<AtomicBool> = Arc::default();
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || server.run(&stop).unwrap()
        });
        Rig {
            stop,
            thread: Some(thread),
            address,
            dir,
        }
    }

    /// Makes a short call and returns its session.
    fn call(&self) -> u64 {
        let client = Client::call(self.address, by_name("audio").unwrap(), 1).unwrap();
        let session = client.session();
        while !client.is_over() {
            std::thread::sleep(Duration::from_millis(20));
        }
        client.close();
        session
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Waits for a file whose name ends in `suffix`.
    fn wait_for(&self, suffix: &str) -> PathBuf {
        let start = Instant::now();
        loop {
            if let Some(name) = self.files().into_iter().find(|n| n.ends_with(suffix)) {
                return self.dir.join(name);
            }
            assert!(start.elapsed() < Duration::from_secs(5), "no {suffix}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        let _ = self.thread.take().unwrap().join();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn up(address: SocketAddr, session: u64, data: &[u8]) -> anyhow::Result<()> {
    collect::upload(address, session, data, &AtomicBool::new(false), &mut |_| {})
}

fn lines(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Sends a raw header and body, and returns the server's answers.
fn raw(address: SocketAddr, magic: &[u8], session: u64, length: u32, body: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(address).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(magic).unwrap();
    s.write_all(&session.to_be_bytes()).unwrap();
    s.write_all(&length.to_be_bytes()).unwrap();
    let mut first = [0u8];
    if s.read_exact(&mut first).is_err() {
        return Vec::new();
    }
    let mut out = vec![first[0]];
    if first[0] == 2 {
        let _ = s.write_all(body);
        let _ = s.shutdown(std::net::Shutdown::Write);
    }
    let _ = s.read_to_end(&mut out);
    out
}

#[test]
fn the_server_gets_both_sides_of_a_call() {
    let rig = Rig::new(true);
    let session = rig.call();
    let data = b"{\"second\":0}\n{\"by\":\"client\"}\n";
    up(rig.address, session, data).unwrap();

    let client = rig.wait_for(".client.jsonl");
    assert_eq!(std::fs::read(&client).unwrap(), data);
    let server = rig.wait_for(".server.jsonl");
    let rows = lines(&server);
    assert_eq!(rows.len(), 2, "one second and a summary");
    assert_eq!(rows[0]["up"]["audio_received"], 50);
    let summary = rows.last().unwrap();
    assert_eq!(summary["session"], format!("{session:016x}"));
    assert_eq!(summary["profile"], "audio");
    assert_eq!(summary["up"]["lost"], 0);
    assert_eq!(summary["ended"], "bye");
    let stem = |p: &Path| {
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        name.split('.').next().unwrap().to_string()
    };
    assert_eq!(stem(&client), stem(&server), "the names match");
    #[cfg(unix)]
    for path in [&client, &server] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }
}

#[test]
fn a_repeated_upload_succeeds_and_changes_nothing() {
    let rig = Rig::new(true);
    let session = rig.call();
    up(rig.address, session, b"{\"n\":1}\n").unwrap();
    up(rig.address, session, b"{\"n\":2}\n").unwrap();
    let client = rig.wait_for(".client.jsonl");
    assert_eq!(std::fs::read(client).unwrap(), b"{\"n\":1}\n");
}

#[test]
fn strangers_and_bad_data_are_refused() {
    let rig = Rig::new(true);
    let session = rig.call();
    rig.wait_for(".server.jsonl");
    let e = up(rig.address, session ^ 1, b"{}\n").unwrap_err();
    assert!(e.to_string().contains("does not know"), "{e}");
    let e = up(rig.address, session, b"not json\n").unwrap_err();
    assert!(e.to_string().contains("refused"), "{e}");
    assert!(
        raw(rig.address, b"GET ", session, 2, b"{}").is_empty(),
        "another protocol"
    );
    let too_big = collect::MAX_UPLOAD as u32 + 1;
    assert_eq!(raw(rig.address, b"MWU1", session, too_big, b"{}"), [4]);
    // Cut off in the middle: the server says nothing more, and stores nothing.
    assert_eq!(raw(rig.address, b"MWU1", session, 100, b"{}"), [2]);
    assert_eq!(rig.files().len(), 1, "{:?}", rig.files());
    // None of it used the call up.
    up(rig.address, session, b"{}\n").unwrap();
}

#[test]
fn a_server_that_does_not_collect_says_so_at_once() {
    let rig = Rig::new(false);
    let session = rig.call();
    let start = Instant::now();
    let e = up(rig.address, session, b"{}\n").unwrap_err();
    assert!(e.to_string().contains("does not collect"), "{e}");
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(rig.files().is_empty());
}

#[test]
fn an_upload_before_the_server_saw_the_end_is_taken() {
    let rig = Rig::new(true);
    let client = Client::call(rig.address, by_name("audio").unwrap(), 1).unwrap();
    up(rig.address, client.session(), b"{}\n").unwrap();
    rig.wait_for(".client.jsonl");
    client.close();
}

#[test]
fn an_upload_waits_for_other_calls() {
    let rig = Rig::new(true);
    let first = rig.call();
    let other = Client::call(rig.address, by_name("audio").unwrap(), 30).unwrap();
    let cancel = AtomicBool::new(false);
    let mut heard = Vec::new();
    let e = collect::upload(rig.address, first, b"{}\n", &cancel, &mut |text| {
        heard.push(text.to_string());
        cancel.store(true, Relaxed);
    })
    .unwrap_err();
    assert!(e.to_string().contains("interrupted"), "{e}");
    assert!(heard[0].contains("another call"), "{heard:?}");
    assert!(
        rig.files().iter().all(|n| !n.ends_with("client.jsonl")),
        "nothing was sent: {:?}",
        rig.files()
    );
    other.close();
    let start = Instant::now();
    while up(rig.address, first, b"{}\n").is_err() {
        assert!(start.elapsed() < Duration::from_secs(20));
    }
    rig.wait_for("client.jsonl");
}

#[test]
fn an_upload_survives_a_server_that_is_away_for_a_moment() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        drop(listener.accept().unwrap()); // Hangs up.
        let (mut s, _) = listener.accept().unwrap();
        let mut header = [0u8; 16];
        s.read_exact(&mut header).unwrap();
        s.write_all(&[2]).unwrap();
        let mut body = [0u8; 3];
        s.read_exact(&mut body).unwrap();
        s.write_all(&[1]).unwrap();
        body
    });
    up(address, 1, b"{}\n").unwrap();
    assert_eq!(&thread.join().unwrap(), b"{}\n");
}

#[test]
fn a_server_that_hangs_up_is_not_an_outage() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            drop(s);
        }
    });
    let start = Instant::now();
    let e = up(address, 1, b"{}\n").unwrap_err();
    assert!(e.to_string().contains("without an answer"), "{e}");
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn public_addresses_are_refused_without_traffic() {
    let start = Instant::now();
    let e = up("203.0.113.1:9".parse().unwrap(), 1, b"{}\n").unwrap_err();
    assert!(e.to_string().contains("local addresses"), "{e}");
    assert!(start.elapsed() < Duration::from_secs(1));
}

// The program itself.

fn program(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_meet-workload"));
    c.current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn kept(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("meet-workload-")
        })
        .collect()
}

#[test]
fn a_call_uploads_by_itself_and_keeps_no_copy() {
    let rig = Rig::new(true);
    let work = Rig::new(false);
    let out = program(&work.dir)
        .args(["call", &rig.address.to_string(), "-p", "audio", "-d", "1"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        out.status.success() && text.contains("results uploaded"),
        "{text}"
    );
    let rows = lines(&rig.wait_for("client.jsonl"));
    assert_eq!(rows.last().unwrap()["by"], "client");
    assert_eq!(rows.last().unwrap()["interrupted"], false);
    rig.wait_for("server.jsonl");
    assert!(kept(&work.dir).is_empty());
}

#[test]
fn no_upload_means_no_upload() {
    let rig = Rig::new(true);
    let work = Rig::new(false);
    let out = program(&work.dir)
        .args([
            "call",
            &rig.address.to_string(),
            "-p",
            "audio",
            "-d",
            "1",
            "--no-upload",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    rig.wait_for("server.jsonl");
    assert!(rig.files().iter().all(|n| !n.ends_with("client.jsonl")));
    assert!(kept(&work.dir).is_empty());
}

#[test]
fn results_stay_here_when_the_server_takes_none() {
    let rig = Rig::new(false);
    let work = Rig::new(false);
    let out = program(&work.dir)
        .args(["call", &rig.address.to_string(), "-p", "audio", "-d", "1"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let files = kept(&work.dir);
    assert_eq!(files.len(), 1, "{}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(lines(&files[0]).last().unwrap()["by"], "client");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_does_not_stop_the_upload() {
    let rig = Rig::new(true);
    let work = Rig::new(false);
    let out = program(&work.dir)
        .args(["call", &rig.address.to_string(), "-p", "audio", "-d", "1"])
        .args(["--log", "/dev/full"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "the log error is still an error");
    assert!(String::from_utf8_lossy(&out.stdout).contains("seconds bad"));
    rig.wait_for("client.jsonl");
}

#[cfg(unix)]
fn signal(pid: u32, name: &str) {
    let ok = Command::new("kill")
        .args([name, &pid.to_string()])
        .status()
        .unwrap();
    assert!(ok.success());
}

#[cfg(unix)]
#[test]
fn an_interrupted_call_still_uploads_what_it_has() {
    let rig = Rig::new(true);
    let work = Rig::new(false);
    let child = program(&work.dir)
        .args(["call", &rig.address.to_string(), "-p", "audio", "-d", "60"])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(5));
    signal(child.id(), "-INT");
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let rows = lines(&rig.wait_for("client.jsonl"));
    let summary = rows.last().unwrap();
    assert_eq!(summary["interrupted"], true);
    assert!(
        (1..10).contains(&summary["down"]["seconds"].as_u64().unwrap()),
        "{summary}"
    );
    let server = lines(&rig.wait_for("server.jsonl"));
    let server = server.last().unwrap();
    assert_eq!(server["ended"], "bye");
    assert_eq!(server["up"]["lost"], 0, "an abort is not loss: {server}");
    assert!(kept(&work.dir).is_empty());
}

#[cfg(unix)]
#[test]
fn a_stopped_server_saves_open_calls() {
    let dir = Rig::new(false);
    let mut server = program(&dir.dir)
        .args(["serve", "--listen", "127.0.0.1:0", "--collect", "."])
        .spawn()
        .unwrap();
    let mut out = BufReader::new(server.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let address: SocketAddr = line.trim().rsplit(' ').next().unwrap().parse().unwrap();
    let client = Client::call(address, by_name("audio").unwrap(), 60).unwrap();
    std::thread::sleep(Duration::from_secs(4));
    signal(server.id(), "-TERM");
    assert!(server.wait().unwrap().success());
    let record = lines(&dir.wait_for("server.jsonl"));
    let summary = record.last().unwrap();
    assert_eq!(summary["ended"], "stop");
    assert!(summary["up"]["seconds"].as_u64().unwrap() >= 1, "{summary}");
    client.close();
}

#[cfg(unix)]
#[test]
fn a_hangup_that_comes_twice_still_saves_both_sides() {
    let dir = Rig::new(false);
    let mut server = program(&dir.dir)
        .args(["serve", "--listen", "127.0.0.1:0", "--collect", "."])
        .spawn()
        .unwrap();
    let mut out = BufReader::new(server.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let address = line.trim().rsplit(' ').next().unwrap().to_string();
    let work = Rig::new(false);
    let mut call = program(&work.dir)
        .args(["call", &address, "-p", "audio", "-d", "60"])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(5));
    // The terminal goes away: nobody reads the output, and the signal comes from two sides.
    drop(call.stdout.take());
    signal(call.id(), "-HUP");
    signal(call.id(), "-HUP");
    assert!(call.wait().unwrap().success());
    let rows = lines(&dir.wait_for("client.jsonl"));
    assert_eq!(rows.last().unwrap()["interrupted"], true);
    assert!(kept(&work.dir).is_empty());

    let client = Client::call(address.parse().unwrap(), by_name("audio").unwrap(), 60).unwrap();
    std::thread::sleep(Duration::from_secs(4));
    signal(server.id(), "-HUP");
    signal(server.id(), "-HUP");
    assert!(server.wait().unwrap().success());
    let servers = || {
        dir.files()
            .iter()
            .filter(|n| n.ends_with("server.jsonl"))
            .count()
    };
    assert_eq!(servers(), 2, "{:?}", dir.files());
    client.close();
}

#[cfg(unix)]
#[test]
fn nohup_keeps_the_server_running() {
    let dir = Rig::new(false);
    let mut server = Command::new("nohup")
        .arg(env!("CARGO_BIN_EXE_meet-workload"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .current_dir(&dir.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(server.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    signal(server.id(), "-HUP");
    std::thread::sleep(Duration::from_millis(500));
    assert!(server.try_wait().unwrap().is_none(), "still running");
    signal(server.id(), "-TERM");
    assert!(server.wait().unwrap().success());
}
