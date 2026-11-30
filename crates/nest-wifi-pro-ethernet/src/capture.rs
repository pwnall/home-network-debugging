//! Capturing frames from a network interface of Linux.
//!
//! This is passive. The interface is asked for more frames than usual, which ends with the process, however
//! it ends.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use socket2::Socket;
use tokio::io::unix::AsyncFd;

use crate::error::{Error, Result};
use crate::frame::Frame;
use crate::socket::{self, CONTROL_ROOM, FRAME_ROOM, FRAMES_AND_ERRORS, Received};
use crate::survey::EndReason;

/// Where Linux tells about network interfaces.
const INTERFACES: &str = "/sys/class/net";

/// The type of interfaces whose frames look like those of Ethernet. WiFi interfaces have it too.
const TYPE_ETHERNET: u32 = 1;

/// Names of interfaces have up to 15 bytes.
const LONGEST_NAME: usize = 15;

/// The addresses at the start of a frame, which come before VLAN tags.
const ADDRESSES: usize = 12;

/// The length of a VLAN tag.
const TAG: usize = 4;

/// A network interface that can be captured from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    directory: PathBuf,
    name: String,
    index: i32,
    is_wifi: bool,
}

impl Interface {
    /// Finds an interface by its name, and checks that it can be captured from. Needs no privileges.
    ///
    /// # Errors
    ///
    /// When there is no such interface, it is not for Ethernet, or it has no link.
    pub fn find(name: &str) -> Result<Self> {
        Self::find_in(Path::new(INTERFACES), name)
    }

    fn find_in(interfaces: &Path, name: &str) -> Result<Self> {
        let no_such_interface = || Error::NoSuchInterface {
            name: name.to_owned(),
        };
        let is_name = !name.is_empty()
            && name.len() <= LONGEST_NAME
            && name != "."
            && name != ".."
            && !name.contains(['/', '\0']);
        if !is_name {
            return Err(no_such_interface());
        }
        let directory = interfaces.join(name);
        let number = |file: &str| read_number(&directory, file);
        let index = number("ifindex").ok_or_else(no_such_interface)?;
        let index = i32::try_from(index).map_err(|_| no_such_interface())?;
        let kind = number("type").ok_or_else(no_such_interface)?;
        let kind = u32::try_from(kind).unwrap_or(u32::MAX);
        if kind != TYPE_ETHERNET {
            return Err(Error::NotEthernet {
                name: name.to_owned(),
                kind,
            });
        }
        // Cannot be read while the interface is off.
        if number("carrier") != Some(1) {
            return Err(Error::NoLink {
                name: name.to_owned(),
            });
        }
        Ok(Self {
            name: name.to_owned(),
            index,
            is_wifi: directory.join("wireless").exists() || directory.join("phy80211").exists(),
            directory,
        })
    }

    /// The interface's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the interface is for WiFi. Access points keep some frames to themselves.
    #[must_use]
    pub const fn is_wifi(&self) -> bool {
        self.is_wifi
    }

    /// Checks that the interface is still the one that was found. An adapter that was unplugged and plugged in
    /// again is another one.
    ///
    /// # Errors
    ///
    /// When it is not.
    pub fn check(&self) -> Result<()> {
        let index = read_number(&self.directory, "ifindex");
        if index.and_then(|index| i32::try_from(index).ok()) == Some(self.index) {
            return Ok(());
        }
        Err(Error::InterfaceGone {
            name: self.name.clone(),
            source: io::Error::from_raw_os_error(libc::ENODEV),
        })
    }

    /// How often the link went down or came back since the interface exists.
    #[must_use]
    pub fn link_changes(&self) -> Option<u64> {
        read_number(&self.directory, "carrier_changes")
    }
}

fn read_number(directory: &Path, file: &str) -> Option<u64> {
    let text = fs::read_to_string(directory.join(file)).ok()?;
    text.trim().parse().ok()
}

/// Which frames the interface passes on, besides those for this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Reception {
    /// All frames for several devices.
    #[default]
    AllMulticast,
    /// All frames.
    Promiscuous,
}

/// What to capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Which frames the interface passes on.
    pub reception: Reception,
    /// Whether to keep frames for single devices, and those that this computer sends. Otherwise, only frames
    /// for several devices and ARP messages are kept, and only if they come from others.
    pub everything: bool,
}

/// How many frames there were.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Statistics {
    /// How many frames passed the filter.
    pub received: u64,
    /// How many of them were lost, because they were not read fast enough.
    pub dropped: u64,
}

/// A running capture.
#[derive(Debug)]
pub struct Capture {
    socket: AsyncFd<Socket>,
    name: String,
    buffer: Vec<u8>,
    control: [u8; CONTROL_ROOM],
    statistics: Statistics,
}

impl Capture {
    /// Starts to capture. Has to be called within a Tokio runtime with I/O.
    ///
    /// # Errors
    ///
    /// When this program is not allowed to capture, or the capture cannot be set up.
    pub fn open(interface: &Interface, options: Options) -> Result<Self> {
        let failed = |what| move |source| socket_error(what, source);
        let socket = socket::create().map_err(failed("create a packet socket"))?;
        // Nothing is queued before the socket is bound, so that nothing gets past the filter.
        if !options.everything {
            socket
                .attach_filter(&socket::GROUPS_AND_ARP)
                .map_err(failed("set the filter"))?;
        }
        socket::configure(&socket, options.everything)
            .map_err(failed("configure the packet socket"))?;
        let index = interface.index;
        let membership = match options.reception {
            Reception::AllMulticast => libc::PACKET_MR_ALLMULTI,
            Reception::Promiscuous => libc::PACKET_MR_PROMISC,
        };
        socket::bind(&socket, index).map_err(failed("capture from the interface"))?;
        socket::add_membership(&socket, index, membership)
            .map_err(failed("ask the interface for more frames"))?;
        Self::new(socket, &interface.name)
    }

    fn new(socket: Socket, name: &str) -> Result<Self> {
        let socket =
            socket::register(socket).map_err(|source| socket_error("wait for frames", source))?;
        Ok(Self {
            socket,
            name: name.to_owned(),
            buffer: vec![0; TAG + FRAME_ROOM],
            control: [0; CONTROL_ROOM],
            statistics: Statistics::default(),
        })
    }

    /// Waits for the next frame. Nothing is lost if this is cancelled.
    ///
    /// # Errors
    ///
    /// When the interface is turned off or unplugged.
    pub async fn next_frame(&mut self) -> Result<Frame<'_>> {
        let Self {
            socket,
            name,
            buffer,
            control,
            ..
        } = self;
        let received = socket
            .async_io(FRAMES_AND_ERRORS, |socket| {
                let room = buffer.get_mut(TAG..).unwrap_or_default();
                socket::receive(socket, room, control)
            })
            .await
            .map_err(|source| receive_error(name, source))?;
        let data = with_tag(buffer, &received);
        Ok(Frame {
            time: received.time.unwrap_or_else(SystemTime::now),
            data,
            // With the tag, if it was put back in.
            original_len: received.original_len + data.len() - received.length,
        })
    }

    /// Passes all frames to `each`, until `until` ends or something fails. Returns why it ended.
    pub async fn run(
        &mut self,
        until: impl Future<Output = EndReason>,
        mut each: impl FnMut(&Frame<'_>) -> Result<()>,
    ) -> EndReason {
        let mut until = std::pin::pin!(until);
        loop {
            let frame = tokio::select! {
                // Many frames must not keep the end away.
                biased;
                reason = &mut until => return self.end(reason),
                frame = self.next_frame() => frame,
            };
            if let Err(error) = frame.and_then(|frame| each(&frame)) {
                return EndReason::Failed(error.chain());
            }
        }
    }

    /// An error that was not received yet comes before any other reason.
    fn end(&self, reason: EndReason) -> EndReason {
        match self.socket.get_ref().take_error() {
            Ok(None) => reason,
            Ok(Some(source)) | Err(source) => {
                EndReason::Failed(receive_error(&self.name, source).chain())
            }
        }
    }

    /// How many frames there were so far.
    ///
    /// # Errors
    ///
    /// When the system does not say.
    pub fn statistics(&mut self) -> Result<Statistics> {
        // The kernel's numbers start over with each call.
        let (queued, dropped) = socket::statistics(self.socket.get_ref())
            .map_err(|source| socket_error("count the frames", source))?;
        self.statistics.received += u64::from(queued);
        self.statistics.dropped += u64::from(dropped);
        Ok(self.statistics)
    }
}

/// Puts the VLAN tag that the kernel stripped back in. The frame starts after the room for a tag.
fn with_tag<'a>(buffer: &'a mut [u8], received: &Received) -> &'a [u8] {
    let end = TAG + received.length;
    let start = match received.vlan {
        Some((ether_type, tag)) if received.length >= ADDRESSES => {
            buffer.copy_within(TAG..TAG + ADDRESSES, 0);
            let [a, b] = ether_type.to_be_bytes();
            let [c, d] = tag.to_be_bytes();
            for (to, from) in buffer.iter_mut().skip(ADDRESSES).zip([a, b, c, d]) {
                *to = from;
            }
            0
        }
        _ => TAG,
    };
    buffer.get(start..end).unwrap_or_default()
}

fn receive_error(name: &str, source: io::Error) -> Error {
    match source.raw_os_error() {
        Some(libc::ENETDOWN | libc::ENXIO | libc::ENODEV) => Error::InterfaceGone {
            name: name.to_owned(),
            source,
        },
        _ => socket_error("receive", source),
    }
}

fn socket_error(what: &'static str, source: io::Error) -> Error {
    match source.kind() {
        io::ErrorKind::PermissionDenied => Error::NotPermitted,
        _ => Error::Socket { what, source },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Type};
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::task::Poll;
    use std::time::Duration;

    /// A directory that looks like the one of the kernel.
    fn interfaces() -> tempfile::TempDir {
        let interfaces = tempfile::tempdir().unwrap();
        for (name, kind, carrier) in [
            ("wired", "1", Some("1")),
            ("wifi", "1", Some("1")),
            ("unplugged", "1", Some("0")),
            ("off", "1", None),
            ("loop", "772", Some("1")),
        ] {
            let directory = interfaces.path().join(name);
            fs::create_dir(&directory).unwrap();
            let write = |file: &str, text: &str| {
                fs::write(directory.join(file), format!("{text}\n")).unwrap();
            };
            write("ifindex", "7");
            write("type", kind);
            write("carrier_changes", "3");
            if let Some(carrier) = carrier {
                write("carrier", carrier);
            }
            if name == "wifi" {
                fs::create_dir(directory.join("phy80211")).unwrap();
            }
        }
        interfaces
    }

    #[test]
    fn interfaces_are_checked_before_anything_else() {
        let interfaces = interfaces();
        let find = |name: &str| Interface::find_in(interfaces.path(), name);
        let wired = find("wired").unwrap();
        assert_eq!((wired.index, wired.is_wifi()), (7, false));
        assert_eq!(wired.name(), "wired");
        assert_eq!(wired.link_changes(), Some(3));
        assert!(find("wifi").unwrap().is_wifi());
        assert!(matches!(
            find("loop").unwrap_err(),
            Error::NotEthernet { kind: 772, .. }
        ));
        for name in ["unplugged", "off"] {
            assert!(matches!(find(name).unwrap_err(), Error::NoLink { .. }));
        }
        for name in [
            "",
            ".",
            "..",
            "other",
            "../wired",
            "wired/",
            "/",
            "a-name-that-is-too-long",
            "a\0b",
        ] {
            let error = find(name).unwrap_err();
            assert!(matches!(error, Error::NoSuchInterface { .. }), "{name:?}");
        }
    }

    #[test]
    fn adapters_that_are_unplugged_are_not_there_any_more() {
        let interfaces = interfaces();
        let wired = Interface::find_in(interfaces.path(), "wired").unwrap();
        wired.check().unwrap();
        let directory = interfaces.path().join("wired");
        // Plugged in again. Its counter starts over, so it does not show this.
        fs::write(directory.join("ifindex"), "8\n").unwrap();
        assert!(matches!(
            wired.check().unwrap_err(),
            Error::InterfaceGone { .. }
        ));
        fs::remove_dir_all(directory).unwrap();
        let error = wired.check().unwrap_err().chain();
        assert!(error.starts_with("wired went away: "), "{error}");
        assert_eq!(wired.link_changes(), None);
    }

    #[test]
    fn missing_privileges_come_with_a_remedy() {
        let error = |code| socket_error("try", io::Error::from_raw_os_error(code));
        for code in [libc::EPERM, libc::EACCES] {
            let error = error(code);
            assert!(matches!(error, Error::NotPermitted), "{error:?}");
            assert!(error.to_string().contains("just bless-dev-runner"));
        }
        assert!(matches!(error(libc::ENOMEM), Error::Socket { .. }));
    }

    #[test]
    fn stripped_tags_are_put_back() {
        let frame: Vec<u8> = (0..20).collect();
        let mut buffer = vec![0xff; TAG];
        buffer.extend(&frame);
        buffer.extend([0xff; 10]);
        let received = |length, vlan| Received {
            length,
            original_len: length,
            time: None,
            vlan,
        };
        let untagged = with_tag(&mut buffer, &received(20, None)).to_vec();
        assert_eq!(untagged, frame);
        let tagged = with_tag(&mut buffer, &received(20, Some((0x88a8, 0x2007)))).to_vec();
        assert_eq!(tagged[..12], frame[..12]);
        assert_eq!(tagged[12..16], [0x88, 0xa8, 0x20, 0x07]);
        assert_eq!(tagged[16..], frame[12..]);
        // Too short to have a place for a tag.
        let mut buffer = vec![1; TAG + 5];
        let short = with_tag(&mut buffer, &received(5, Some((0x8100, 1))));
        assert_eq!(short, [1; 5]);
    }

    /// A capture that needs no privileges, and a socket that its frames come from.
    fn pair() -> (Socket, Capture) {
        let (near, far) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
        far.set_nonblocking(true).unwrap();
        (near, Capture::new(far, "pair").unwrap())
    }

    #[tokio::test]
    async fn captures_end_when_they_are_told_to() {
        let (near, mut capture) = pair();
        near.send(&[1; 60]).unwrap();
        for (number, reason) in [(2, EndReason::Stopped), (100, EndReason::Done)] {
            let seen = Cell::new(0);
            let until = poll_fn(|_| {
                if seen.get() >= number {
                    Poll::Ready(reason.clone())
                } else {
                    Poll::Pending
                }
            });
            // There always is another frame.
            let each = |frame: &Frame<'_>| {
                assert_eq!(frame.data, [1; 60]);
                seen.set(seen.get() + 1);
                let sent = near.send(&[1; 60]);
                sent.map_err(|source| socket_error("send", source))?;
                Ok(())
            };
            assert_eq!(capture.run(until, each).await, reason);
            assert_eq!(seen.get(), number);
        }
    }

    #[tokio::test]
    async fn captures_end_when_something_fails() {
        let (near, mut capture) = pair();
        near.send(&[1; 60]).unwrap();
        let full = |_: &Frame<'_>| {
            Err(Error::File {
                what: "write",
                path: "x.pcap".into(),
                source: io::Error::other("no room"),
            })
        };
        let reason = capture.run(std::future::pending(), full).await;
        assert_eq!(
            reason,
            EndReason::Failed("cannot write x.pcap: no room".into())
        );
    }

    /// A capture whose socket gets an error, and nothing to read, when the function is called. The kernel does
    /// the same to packet sockets whose interface goes away.
    fn failing() -> (Capture, impl FnOnce()) {
        let near = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        near.connect(far.local_addr().unwrap()).unwrap();
        near.set_nonblocking(true).unwrap();
        // Nobody listens there any more.
        drop(far);
        let sender = near.try_clone().unwrap();
        let fail = move || {
            sender.send(&[1]).unwrap();
        };
        (Capture::new(near.into(), "eth9").unwrap(), fail)
    }

    #[tokio::test]
    async fn errors_without_a_frame_end_the_wait() {
        let (mut capture, fail) = failing();
        let (received, ()) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(30), capture.next_frame()),
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                fail();
            }
        );
        let error = received.expect("no endless wait").unwrap_err();
        assert!(
            matches!(&error, Error::Socket { source, .. }
                if source.kind() == io::ErrorKind::ConnectionRefused),
            "{error:?}"
        );
        // The error is over, and so is the readiness.
        let again = tokio::time::timeout(Duration::from_millis(50), capture.next_frame());
        assert!(again.await.is_err());
    }

    #[tokio::test]
    async fn errors_at_the_last_moment_count() {
        let (mut capture, fail) = failing();
        let until = async {
            fail();
            EndReason::Done
        };
        let reason = capture.run(until, |_| Ok(())).await;
        assert!(
            matches!(&reason, EndReason::Failed(error) if error.starts_with("cannot receive: ")),
            "{reason:?}"
        );
    }

    #[test]
    fn interfaces_that_go_away_are_told_apart_from_other_errors() {
        let error = |code| receive_error("eth9", io::Error::from_raw_os_error(code));
        for code in [libc::ENETDOWN, libc::ENXIO, libc::ENODEV] {
            let error = error(code);
            assert!(matches!(error, Error::InterfaceGone { .. }), "{error:?}");
            assert!(error.to_string().contains("eth9 went away"));
        }
        assert!(matches!(error(libc::ENOMEM), Error::Socket { .. }));
    }

    #[tokio::test]
    async fn frames_arrive_whole_and_in_order() {
        let (near, mut capture) = pair();
        // Waiting can be given up without losing anything.
        let nothing = Duration::from_millis(20);
        assert!(
            tokio::time::timeout(nothing, capture.next_frame())
                .await
                .is_err()
        );
        near.send(&[1; 60]).unwrap();
        near.send(&[2; 1514]).unwrap();
        let frame = capture.next_frame().await.unwrap();
        assert_eq!((frame.data, frame.original_len), (&[1; 60][..], 60));
        let frame = capture.next_frame().await.unwrap();
        assert_eq!((frame.data, frame.original_len), (&[2; 1514][..], 1514));
        // Not a packet socket.
        assert!(capture.statistics().is_err());
    }
}
