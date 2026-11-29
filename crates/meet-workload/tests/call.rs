//! Whole calls over loopback, through a proxy that damages the traffic in known ways.

use meet_workload::net::{Client, Progress, Server};
use meet_workload::profile::by_name;
use meet_workload::stats::summarize;
use meet_workload::wire::Message;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Up,
    Down,
}

struct Rig {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    address: SocketAddr,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// A server behind a proxy that drops the packets for which `lose` is true. `lose` also gets the
/// time since the first media packet.
fn rig(lose: impl Fn(Way, &Message, Duration) -> bool + Send + Sync + 'static) -> Rig {
    let stop: Arc<AtomicBool> = Arc::default();
    let mut server = Server::bind("127.0.0.1:0".parse().unwrap(), false, false).unwrap();
    let server_address = server.local_addr().unwrap();
    let mut threads = Vec::new();
    threads.push(std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || server.run(&stop).unwrap()
    }));
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let address = front.local_addr().unwrap();
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let began: Arc<Mutex<Option<Instant>>> = Arc::default();
    let lose = Arc::new(lose);
    for way in [Way::Up, Way::Down] {
        let (from, to) = if way == Way::Up {
            (&front, &back)
        } else {
            (&back, &front)
        };
        let (from, to) = (Arc::clone(from), Arc::clone(to));
        from.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let (stop, client, began, lose) = (
            Arc::clone(&stop),
            Arc::clone(&client),
            Arc::clone(&began),
            Arc::clone(&lose),
        );
        threads.push(std::thread::spawn(move || {
            let mut data = [0u8; 2000];
            while !stop.load(Relaxed) {
                let Ok((size, source)) = from.recv_from(&mut data) else {
                    continue;
                };
                let target = match way {
                    Way::Up => {
                        *client.lock().unwrap() = Some(source);
                        server_address
                    }
                    Way::Down => match *client.lock().unwrap() {
                        Some(address) => address,
                        None => continue,
                    },
                };
                let message = Message::decode(&data[..size]).expect("only our packets");
                let mut began = began.lock().unwrap();
                if matches!(message, Message::Media { .. }) {
                    began.get_or_insert_with(Instant::now);
                }
                let elapsed = began.map_or(Duration::ZERO, |t| t.elapsed());
                drop(began);
                if !lose(way, &message, elapsed) {
                    let _ = to.send_to(&data[..size], target);
                }
            }
        }));
    }
    Rig {
        stop,
        threads,
        address,
    }
}

fn run(rig: &Rig, profile: &str, seconds: u32) -> Progress {
    let client = Client::call(rig.address, by_name(profile).unwrap(), seconds).unwrap();
    while !client.is_over() {
        std::thread::sleep(Duration::from_millis(50));
    }
    let p = client.close();
    assert_eq!(
        (p.up.len(), p.down.len()),
        (seconds as usize, seconds as usize),
        "every second is reported"
    );
    assert_eq!((p.skipped, p.errors), ((0, 0), (0, 0)));
    p
}

#[test]
fn a_clean_path_loses_nothing() {
    let p = run(&rig(|_, _, _| false), "group", 4);
    let (up, down) = (summarize(&p.up), summarize(&p.down));
    assert_eq!((up.lost, down.lost, up.freezes, down.freezes), (0, 0, 0, 0));
    assert!(up.expected > 500 && down.expected > 1000, "{up:?} {down:?}");
    assert!(p.rtt.iter().all(|r| r.len() >= 5), "{:?}", p.rtt);
}

#[test]
fn loss_is_measured_in_its_own_direction() {
    let lose = |way, m: &Message, _| matches!(m, Message::Media { seq, .. } if way == Way::Up && seq % 20 == 3);
    let p = run(&rig(lose), "pair", 4);
    let (up, down) = (summarize(&p.up), summarize(&p.down));
    assert!((up.loss_percent - 5.0).abs() < 0.7, "{up:?}");
    assert!(up.frames_damaged_percent > 5.0, "{up:?}");
    assert_eq!(down.lost, 0, "{down:?}");
}

#[test]
fn an_outage_is_found_and_every_second_survives_it() {
    let dark = Duration::from_millis(2000)..Duration::from_millis(4500);
    let p = run(&rig(move |_, _, t| dark.contains(&t)), "pair", 7);
    for (name, buckets) in [("up", &p.up), ("down", &p.down)] {
        let s = summarize(buckets);
        assert_eq!(s.freezes, 1, "{name} {s:?}");
        assert!((2200..3000).contains(&s.freeze_ms), "{name} {s:?}");
        assert!(buckets[3].loss_percent() > 95.0, "{name} {:?}", buckets[3]);
        assert!(
            buckets[0].lost() == 0 && buckets[6].lost() == 0,
            "{name} {buckets:?}"
        );
        let bad: Vec<u32> = buckets
            .iter()
            .filter(|b| b.is_bad())
            .map(|b| b.second)
            .collect();
        assert!((2..=4).all(|k| bad.contains(&k)), "{name} {bad:?}");
    }
}

#[test]
fn lossy_handshakes_still_connect() {
    let seen = AtomicBool::new(false);
    // Lose the first accept, which the server must answer again with the same call.
    let lose =
        move |_, m: &Message, _| matches!(m, Message::Accept { .. }) && !seen.swap(true, Relaxed);
    let p = run(&rig(lose), "audio", 2);
    assert_eq!(summarize(&p.down).lost, 0);
}

#[test]
fn an_unproven_address_gets_one_small_reply_and_no_media() {
    let mut server = Server::bind("127.0.0.1:0".parse().unwrap(), false, false).unwrap();
    let address = server.local_addr().unwrap();
    let stop: Arc<AtomicBool> = Arc::default();
    let thread = std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || server.run(&stop).unwrap()
    });
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let mut data = [0u8; 2000];
    let hello = |cookie| Message::Hello {
        nonce: 1,
        cookie,
        profile: 3,
        seconds: 10,
    };

    socket.send_to(&hello(0).encode(64), address).unwrap();
    let (size, _) = socket.recv_from(&mut data).unwrap();
    assert!(size <= 64);
    let Some(Message::Challenge { cookie, .. }) = Message::decode(&data[..size]) else {
        panic!("{:?}", &data[..size])
    };
    assert!(socket.recv_from(&mut data).is_err(), "one reply only");

    // A wrong cookie earns another challenge; a short request earns nothing.
    socket
        .send_to(&hello(cookie ^ 2).encode(64), address)
        .unwrap();
    let (size, _) = socket.recv_from(&mut data).unwrap();
    assert!(matches!(
        Message::decode(&data[..size]),
        Some(Message::Challenge { .. })
    ));
    socket.send_to(&hello(cookie).encode(0), address).unwrap();
    assert!(socket.recv_from(&mut data).is_err());

    // A cookie belongs to one address.
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    other
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    other.send_to(&hello(cookie).encode(64), address).unwrap();
    let (size, _) = other.recv_from(&mut data).unwrap();
    assert!(matches!(
        Message::decode(&data[..size]),
        Some(Message::Challenge { .. })
    ));

    // The right one opens a call, but media waits for a packet that names it.
    socket.send_to(&hello(cookie).encode(64), address).unwrap();
    let (size, _) = socket.recv_from(&mut data).unwrap();
    assert!(matches!(
        Message::decode(&data[..size]),
        Some(Message::Accept { .. })
    ));
    assert!(socket.recv_from(&mut data).is_err(), "no media yet");
    stop.store(true, Relaxed);
    thread.join().unwrap();
}
