//! Reading Ethernet links, drivers and counters, like `ethtool` does. Needs no privileges.
//!
//! The state of the link comes from the kernel's generic netlink family `ethtool`. The driver and its
//! counters are not available there, so that they come from the older `SIOCETHTOOL` ioctl.
//!
//! For both of them, the kernel runs the driver's code while it takes the request. A driver whose hardware does
//! not answer can block the caller for seconds. So can whatever else holds the kernel's lock for network
//! adapters. This is why the netlink connection has a thread of its own, and why the functions that use the
//! ioctl are not `async`.
//!
//! What drivers report differs a lot:
//!
//! * Many only know the speed while the link is up. Some keep reporting the last or the fastest one.
//! * The port is how the driver talks to the hardware. USB adapters often say `MII` for a twisted pair port.
//! * The lists of link modes also hold things that are not speeds, such as `Autoneg`, `TP` and `Pause`.
//! * An adapter can offer more than its driver says that it supports. Drivers for USB adapters often leave out
//!   `Pause`. The kernel does not consider such offers valid, so that they are left out, as in `ethtool`.
//! * Whether pause frames are used depends on both sides. [`Pause`] is what this side was set up for.
//! * WiFi and virtual adapters only report whether there is a link, and most of them a driver.
//! * The names and meanings of counters are up to the driver. Unknown values can be 0 or [`u64::MAX`].

use std::fmt;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread;
use std::time::Duration;

use futures_util::StreamExt;
use genetlink::{GenetlinkError, GenetlinkHandle};
use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable, NLA_F_NESTED, NLA_HEADER_SIZE, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload, NlasIterator, ParseableParametrized, parse_u8, parse_u32,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
use nix::net::if_::if_nametoindex;
use serde::Serialize;
use tokio::runtime::Builder;
use tokio::time::timeout;

use crate::error::{Error, Result};

/// How long to wait for each answer. A driver can be slow, above all while it resets its hardware.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// How often to read counters when their number changes in between.
const COUNTER_ATTEMPTS: u32 = 3;

/// The least number of counters that there is room for.
const COUNTER_ROOM: usize = 16 * 1024;

/// Numbers from `linux/ethtool_netlink.h`, `linux/ethtool.h` and `linux/if.h`.
mod uapi {
    pub const FAMILY: &str = "ethtool";
    pub const FAMILY_VERSION: u8 = 1;

    pub const LINKINFO_GET: u8 = 2;
    pub const LINKMODES_GET: u8 = 4;
    pub const LINKSTATE_GET: u8 = 6;
    pub const PAUSE_GET: u8 = 21;
    pub const EEE_GET: u8 = 23;

    /// Is the same in all messages.
    pub const HEADER: u16 = 1;
    pub const HEADER_DEV_NAME: u16 = 2;
    pub const HEADER_FLAGS: u16 = 3;
    pub const FLAG_COMPACT_BITSETS: u32 = 1;

    pub const LINKINFO_PORT: u16 = 2;
    pub const LINKINFO_TP_MDIX: u16 = 4;
    pub const LINKINFO_TP_MDIX_CTRL: u16 = 5;
    pub const LINKINFO_TRANSCEIVER: u16 = 6;

    pub const LINKMODES_AUTONEG: u16 = 2;
    pub const LINKMODES_OURS: u16 = 3;
    pub const LINKMODES_PEER: u16 = 4;
    pub const LINKMODES_SPEED: u16 = 5;
    pub const LINKMODES_DUPLEX: u16 = 6;

    pub const LINKSTATE_LINK: u16 = 2;
    pub const LINKSTATE_SQI: u16 = 3;
    pub const LINKSTATE_SQI_MAX: u16 = 4;

    pub const PAUSE_AUTONEG: u16 = 2;
    pub const PAUSE_RX: u16 = 3;
    pub const PAUSE_TX: u16 = 4;

    pub const EEE_MODES_OURS: u16 = 2;
    pub const EEE_MODES_PEER: u16 = 3;
    pub const EEE_ACTIVE: u16 = 4;
    pub const EEE_ENABLED: u16 = 5;
    pub const EEE_TX_LPI_ENABLED: u16 = 6;
    pub const EEE_TX_LPI_TIMER: u16 = 7;

    pub const BITSET_NOMASK: u16 = 1;
    pub const BITSET_BITS: u16 = 3;
    pub const BITSET_VALUE: u16 = 4;
    pub const BITSET_MASK: u16 = 5;
    pub const BITSET_BITS_BIT: u16 = 1;
    pub const BITSET_BIT_INDEX: u16 = 1;
    pub const BITSET_BIT_NAME: u16 = 2;
    pub const BITSET_BIT_VALUE: u16 = 3;

    pub const MDI: u8 = 1;
    pub const MDI_X: u8 = 2;
    pub const MDI_AUTO: u8 = 3;

    pub const GDRVINFO: u32 = 0x03;
    pub const GSTRINGS: u32 = 0x1b;
    pub const GSTATS: u32 = 0x1d;
    pub const GSSET_INFO: u32 = 0x37;
    /// The names of counters, among the sets of strings that a driver has.
    pub const SS_STATS: u32 = 1;
    pub const GSTRING_LEN: usize = 32;
    pub const DRVINFO_LEN: usize = 196;

    /// Not for programs, but some drivers let it through. Means the same as `EOPNOTSUPP`.
    pub const ENOTSUPP: i32 = 524;
}

/// The names of link modes, in the order of `ethtool_link_mode_bit_indices` in `linux/ethtool.h`. They are
/// those that the kernel uses.
const LINK_MODES: [&str; 125] = [
    "10baseT/Half",
    "10baseT/Full",
    "100baseT/Half",
    "100baseT/Full",
    "1000baseT/Half",
    "1000baseT/Full",
    "Autoneg",
    "TP",
    "AUI",
    "MII",
    "FIBRE",
    "BNC",
    "10000baseT/Full",
    "Pause",
    "Asym_Pause",
    "2500baseX/Full",
    "Backplane",
    "1000baseKX/Full",
    "10000baseKX4/Full",
    "10000baseKR/Full",
    "10000baseR_FEC",
    "20000baseMLD2/Full",
    "20000baseKR2/Full",
    "40000baseKR4/Full",
    "40000baseCR4/Full",
    "40000baseSR4/Full",
    "40000baseLR4/Full",
    "56000baseKR4/Full",
    "56000baseCR4/Full",
    "56000baseSR4/Full",
    "56000baseLR4/Full",
    "25000baseCR/Full",
    "25000baseKR/Full",
    "25000baseSR/Full",
    "50000baseCR2/Full",
    "50000baseKR2/Full",
    "100000baseKR4/Full",
    "100000baseSR4/Full",
    "100000baseCR4/Full",
    "100000baseLR4_ER4/Full",
    "50000baseSR2/Full",
    "1000baseX/Full",
    "10000baseCR/Full",
    "10000baseSR/Full",
    "10000baseLR/Full",
    "10000baseLRM/Full",
    "10000baseER/Full",
    "2500baseT/Full",
    "5000baseT/Full",
    "None",
    "RS",
    "BASER",
    "50000baseKR/Full",
    "50000baseSR/Full",
    "50000baseCR/Full",
    "50000baseLR_ER_FR/Full",
    "50000baseDR/Full",
    "100000baseKR2/Full",
    "100000baseSR2/Full",
    "100000baseCR2/Full",
    "100000baseLR2_ER2_FR2/Full",
    "100000baseDR2/Full",
    "200000baseKR4/Full",
    "200000baseSR4/Full",
    "200000baseLR4_ER4_FR4/Full",
    "200000baseDR4/Full",
    "200000baseCR4/Full",
    "100baseT1/Full",
    "1000baseT1/Full",
    "400000baseKR8/Full",
    "400000baseSR8/Full",
    "400000baseLR8_ER8_FR8/Full",
    "400000baseDR8/Full",
    "400000baseCR8/Full",
    "LLRS",
    "100000baseKR/Full",
    "100000baseSR/Full",
    "100000baseLR_ER_FR/Full",
    "100000baseCR/Full",
    "100000baseDR/Full",
    "200000baseKR2/Full",
    "200000baseSR2/Full",
    "200000baseLR2_ER2_FR2/Full",
    "200000baseDR2/Full",
    "200000baseCR2/Full",
    "400000baseKR4/Full",
    "400000baseSR4/Full",
    "400000baseLR4_ER4_FR4/Full",
    "400000baseDR4/Full",
    "400000baseCR4/Full",
    "100baseFX/Half",
    "100baseFX/Full",
    "10baseT1L/Full",
    "800000baseCR8/Full",
    "800000baseKR8/Full",
    "800000baseDR8/Full",
    "800000baseDR8_2/Full",
    "800000baseSR8/Full",
    "800000baseVR8/Full",
    "10baseT1S/Full",
    "10baseT1S/Half",
    "10baseT1S_P2MP/Half",
    "10baseT1BRR/Full",
    "200000baseCR/Full",
    "200000baseKR/Full",
    "200000baseDR/Full",
    "200000baseDR_2/Full",
    "200000baseSR/Full",
    "200000baseVR/Full",
    "400000baseCR2/Full",
    "400000baseKR2/Full",
    "400000baseDR2/Full",
    "400000baseDR2_2/Full",
    "400000baseSR2/Full",
    "400000baseVR2/Full",
    "800000baseCR4/Full",
    "800000baseKR4/Full",
    "800000baseDR4/Full",
    "800000baseDR4_2/Full",
    "800000baseSR4/Full",
    "800000baseVR4/Full",
    "1600000baseCR8/Full",
    "1600000baseKR8/Full",
    "1600000baseDR8/Full",
    "1600000baseDR8_2/Full",
];

/// Whether both sides of a link can send at the same time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Duplex {
    /// They take turns. On today's networks, this means that negotiation failed.
    Half,
    /// They can.
    Full,
}

impl fmt::Display for Duplex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Half => "half",
            Self::Full => "full",
        })
    }
}

/// What an adapter was set up to do with pause frames, with which one side of a link tells the other to
/// wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Pause {
    /// Whether the use of pause frames is negotiated with the other side.
    pub autonegotiate: bool,
    /// Whether received pause frames are obeyed.
    pub rx: bool,
    /// Whether pause frames are sent.
    pub tx: bool,
}

/// Energy-Efficient Ethernet, which lets a link sleep while there is nothing to send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Eee {
    /// Whether this side may use it.
    pub enabled: bool,
    /// Whether both sides agreed to use it on the current link.
    pub active: bool,
    /// Whether this side lets its sending direction sleep.
    pub tx_lpi: bool,
    /// How long this side has to be idle before its sending direction sleeps.
    pub tx_lpi_timer_us: Option<u32>,
    /// Link modes that this adapter can use it with.
    pub supported: Vec<String>,
    /// Link modes that this adapter offers to use it with.
    pub advertised: Vec<String>,
    /// Link modes that the other side offers to use it with.
    pub partner: Vec<String>,
}

/// An Ethernet link. What the driver does not report is `None` or empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EthernetLink {
    /// Whether there is a link to something.
    pub link: Option<bool>,
    /// The speed of the link. Some drivers make one up while there is no link.
    pub speed_mbps: Option<u32>,
    /// Whether both sides can send at the same time.
    pub duplex: Option<Duplex>,
    /// Whether speed and duplex are negotiated with the other side.
    pub autonegotiation: Option<bool>,
    /// The kind of port: `TP` (twisted pair), `AUI`, `MII`, `fibre`, `BNC`, `DA` (direct attach), `none`,
    /// `other`, or a number for kinds that this library does not know.
    pub port: Option<String>,
    /// Where the transceiver is: `internal`, `external`, or a number.
    pub transceiver: Option<String>,
    /// Whether the pairs of the cable are crossed (`on`) or not (`off`), and whether the adapter finds that
    /// out (`auto`) or is told (`forced`), such as `on (auto)`.
    pub mdix: Option<String>,
    /// The signal quality index. Only adapters for single pair cables, as in cars, have one.
    pub signal_quality_index: Option<u32>,
    /// The best possible signal quality index.
    pub signal_quality_index_max: Option<u32>,
    /// Link modes and features of the adapter, such as `1000baseT/Full` and `Autoneg`.
    pub supported: Vec<String>,
    /// Link modes and features that the adapter offers to the other side.
    pub advertised: Vec<String>,
    /// Link modes and features that the other side offers.
    pub partner: Vec<String>,
    /// How the adapter uses pause frames.
    pub pause: Option<Pause>,
    /// Energy-Efficient Ethernet.
    pub eee: Option<Eee>,
    /// Parts that the driver failed to read, and why.
    pub unread: Vec<String>,
}

impl EthernetLink {
    /// The fastest speed that both sides offer. A link that is slower than this one has a problem, which
    /// often is the cable.
    ///
    /// `None` if the driver does not know what the other side offers, as without a link or without
    /// negotiation.
    #[must_use]
    pub fn best_common_mbps(&self) -> Option<u32> {
        self.advertised
            .iter()
            .filter(|mode| self.partner.contains(mode))
            .filter_map(|mode| mode_mbps(mode))
            .max()
    }

    fn read_state(&mut self, answer: &[u8]) {
        self.link = flag(answer, uapi::LINKSTATE_LINK);
        self.signal_quality_index = number(answer, uapi::LINKSTATE_SQI);
        self.signal_quality_index_max = number(answer, uapi::LINKSTATE_SQI_MAX);
    }

    fn read_info(&mut self, answer: &[u8]) {
        self.port = byte(answer, uapi::LINKINFO_PORT).map(port_name);
        self.transceiver = byte(answer, uapi::LINKINFO_TRANSCEIVER).map(transceiver_name);
        self.mdix = mdix_text(
            byte(answer, uapi::LINKINFO_TP_MDIX),
            byte(answer, uapi::LINKINFO_TP_MDIX_CTRL),
        );
    }

    fn read_modes(&mut self, answer: &[u8]) {
        self.autonegotiation = flag(answer, uapi::LINKMODES_AUTONEG);
        self.speed_mbps = number(answer, uapi::LINKMODES_SPEED).filter(|speed| is_known(*speed));
        self.duplex = byte(answer, uapi::LINKMODES_DUPLEX).and_then(duplex);
        let ours = Bitset::find(answer, uapi::LINKMODES_OURS);
        self.supported = ours.mask;
        self.advertised = ours.value;
        self.partner = Bitset::find(answer, uapi::LINKMODES_PEER).value;
    }

    fn read_pause(&mut self, answer: &[u8]) {
        self.pause = Pause::parse(answer);
    }

    fn read_eee(&mut self, answer: &[u8]) {
        self.eee = Eee::parse(answer);
    }
}

impl Pause {
    /// `None` without fields that the kernel always sends.
    fn parse(answer: &[u8]) -> Option<Self> {
        Some(Self {
            autonegotiate: flag(answer, uapi::PAUSE_AUTONEG)?,
            rx: flag(answer, uapi::PAUSE_RX)?,
            tx: flag(answer, uapi::PAUSE_TX)?,
        })
    }
}

impl Eee {
    /// `None` without fields that the kernel always sends.
    fn parse(answer: &[u8]) -> Option<Self> {
        let ours = Bitset::find(answer, uapi::EEE_MODES_OURS);
        Some(Self {
            enabled: flag(answer, uapi::EEE_ENABLED)?,
            active: flag(answer, uapi::EEE_ACTIVE)?,
            tx_lpi: flag(answer, uapi::EEE_TX_LPI_ENABLED)?,
            tx_lpi_timer_us: number(answer, uapi::EEE_TX_LPI_TIMER),
            supported: ours.mask,
            advertised: ours.value,
            partner: Bitset::find(answer, uapi::EEE_MODES_PEER).value,
        })
    }
}

/// The driver of a network adapter. What the driver does not report is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DriverInfo {
    /// The name of the driver.
    pub driver: Option<String>,
    /// Its version. Nowadays, drivers that are part of the kernel have the version of the kernel.
    pub version: Option<String>,
    /// The version of the adapter's firmware.
    pub firmware: Option<String>,
    /// Where the adapter is connected to the computer, such as `usb-0000:00:14.0-1` or `0000:01:00.0`.
    pub bus: Option<String>,
    /// How many counters [`Ethernet::counters`] gives.
    pub counter_count: u32,
}

impl DriverInfo {
    /// Reads a `struct ethtool_drvinfo`.
    fn parse(answer: &[u8]) -> Self {
        let field = |offset: usize| {
            let text = fixed_text(answer.get(offset..)?.get(..32)?);
            (!text.is_empty() && text != "N/A").then_some(text)
        };
        Self {
            driver: field(4),
            version: field(36),
            firmware: field(68),
            bus: field(100),
            counter_count: number_at(answer, 180).unwrap_or(0),
        }
    }
}

/// Access to what the kernel knows about Ethernet adapters. Only reads. Clones share the access.
#[derive(Debug, Clone)]
pub struct Ethernet {
    netlink: GenetlinkHandle,
    /// The ioctl works on sockets of all kinds. Those of this kind exist everywhere.
    socket: Arc<UnixDatagram>,
}

/// A part of a link: its name, the command that asks for it, and what reads the answer.
type Part = (&'static str, u8, fn(&mut EthernetLink, &[u8]));

const PARTS: [Part; 5] = [
    ("state", uapi::LINKSTATE_GET, EthernetLink::read_state),
    ("port", uapi::LINKINFO_GET, EthernetLink::read_info),
    ("link modes", uapi::LINKMODES_GET, EthernetLink::read_modes),
    ("pause frames", uapi::PAUSE_GET, EthernetLink::read_pause),
    ("EEE", uapi::EEE_GET, EthernetLink::read_eee),
];

impl Ethernet {
    /// Connects to the kernel. A thread takes care of the connection until the last clone is dropped.
    ///
    /// # Errors
    ///
    /// When there are no sockets or threads left, or when the kernel refuses them.
    pub fn open() -> Result<Self> {
        let netlink = connect().map_err(|error| Error::io("open a netlink socket", error))?;
        let socket = UnixDatagram::unbound()
            .map_err(|error| Error::io("open a socket for ioctls", error))?;
        Ok(Self {
            netlink,
            socket: Arc::new(socket),
        })
    }

    /// Reads the state of a link.
    ///
    /// Parts that the driver cannot report, also because the adapter is off, are `None`. Parts that it
    /// fails to report are listed in [`EthernetLink::unread`].
    ///
    /// All clones share a connection that handles one request after the other, so that a slow adapter also
    /// delays what is read from others.
    ///
    /// # Errors
    ///
    /// * [`Error::NoSuchAdapter`] and [`Error::InvalidValue`] if there is no or cannot be such an adapter.
    /// * [`Error::Unsupported`] on kernels that do not have the netlink family.
    /// * [`Error::Kernel`] when the driver takes longer than 10 seconds for a part, or when the connection to
    ///   the kernel is broken. A broken one has to be opened again.
    ///
    /// # Panics
    ///
    /// Outside of a Tokio runtime, or in one without timers.
    pub async fn link(&self, interface: &str) -> Result<EthernetLink> {
        check_name(interface)?;
        let mut link = EthernetLink::default();
        for (name, command, read) in PARTS {
            let what = || format!("read the {name} of {interface}");
            let answer = timeout(ANSWER_LIMIT, self.ask(Message::get(command, interface)))
                .await
                .map_err(|_| Error::kernel(what(), "it takes too long"))?
                .map_err(|error| failure(what(), error))?;
            match answer {
                Answer::Attributes(answer) => read(&mut link, &answer),
                Answer::Refused(libc::EOPNOTSUPP | uapi::ENOTSUPP) => {}
                // Drivers that use a separate chip for the link answer this while the adapter is off.
                Answer::Refused(libc::ENODEV) if exists(interface) => {}
                Answer::Refused(libc::ENODEV) => {
                    return Err(Error::NoSuchAdapter(interface.to_owned()));
                }
                Answer::Refused(code) => {
                    let why = io::Error::from_raw_os_error(code);
                    link.unread.push(format!("{name}: {why}"));
                }
            }
        }
        Ok(link)
    }

    /// Sends a request that has one answer.
    async fn ask(&self, message: Message) -> std::result::Result<Answer, GenetlinkError> {
        let mut message = NetlinkMessage::from(GenlMessage::from_payload(message));
        message.header.flags = NLM_F_REQUEST;
        let mut netlink = self.netlink.clone();
        let mut answers = netlink.request(message).await?;
        while let Some(answer) = answers.next().await {
            match answer?.payload {
                NetlinkPayload::InnerMessage(message) => {
                    return Ok(Answer::Attributes(message.payload.attributes));
                }
                NetlinkPayload::Error(error) => {
                    return Ok(Answer::Refused(error.raw_code().saturating_abs()));
                }
                _ => {}
            }
        }
        Err(GenetlinkError::NoMessageReceived)
    }

    /// Reads what is known about the driver of an adapter. Blocks until the driver answers.
    ///
    /// # Errors
    ///
    /// * [`Error::NoSuchAdapter`] and [`Error::InvalidValue`] if there is no or cannot be such an adapter.
    /// * [`Error::Kernel`] when its driver fails to answer, also because the adapter is off.
    pub fn driver(&self, interface: &str) -> Result<DriverInfo> {
        let answer = self.command(interface, "driver", Command::DriverInfo)?;
        Ok(answer.map_or_else(DriverInfo::default, |answer| DriverInfo::parse(&answer)))
    }

    /// Reads the driver's own counters. Blocks until the driver answers, which can take a while as some ask
    /// the hardware.
    ///
    /// Adapters without counters have an empty list. Names can be there more than once.
    ///
    /// # Errors
    ///
    /// * [`Error::NoSuchAdapter`] and [`Error::InvalidValue`] if there is no or cannot be such an adapter.
    /// * [`Error::Kernel`] when its driver fails to answer, also because the adapter is off.
    /// * [`Error::Unexpected`] when the number of counters is absurd or keeps changing.
    pub fn counters(&self, interface: &str) -> Result<Vec<(String, u64)>> {
        let ask = |command| self.command(interface, "counters", command);
        let unexpected =
            |why: String| Error::unexpected(format!("the list of counters of {interface}"), why);
        for _ in 0..COUNTER_ATTEMPTS {
            let Some(answer) = ask(Command::CounterCount)? else {
                return Ok(Vec::new());
            };
            let count = counter_count(&answer);
            if count == 0 {
                return Ok(Vec::new());
            }
            let count =
                u16::try_from(count).map_err(|_| unexpected(format!("it has {count} entries")))?;
            let (Some(names), Some(values)) = (
                ask(Command::CounterNames(count))?,
                ask(Command::CounterValues(count))?,
            ) else {
                return Ok(Vec::new());
            };
            if let Some(counters) = pair_counters(count, &names, &values) {
                return Ok(counters);
            }
        }
        Err(unexpected("its length keeps changing".to_owned()))
    }

    /// Runs a command of the ioctl. `None` if the driver does not support it.
    fn command(&self, interface: &str, what: &str, command: Command) -> Result<Option<Vec<u8>>> {
        let name = check_name(interface)?;
        match ethtool_ioctl(&self.socket, name, command) {
            Ok(answer) => Ok(Some(answer)),
            Err(error) => match error.raw_os_error() {
                Some(libc::EOPNOTSUPP | uapi::ENOTSUPP) => Ok(None),
                Some(libc::ENODEV) if !exists(interface) => {
                    Err(Error::NoSuchAdapter(interface.to_owned()))
                }
                _ => Err(Error::kernel(
                    format!("read the {what} of {interface}"),
                    error,
                )),
            },
        }
    }
}

/// Opens a netlink connection on a thread of its own. Otherwise, a slow driver would hold up everything else
/// on the thread of the connection, including the timer that should end the wait.
fn connect() -> io::Result<GenetlinkHandle> {
    let (opened, result) = sync_channel(1);
    thread::Builder::new()
        .name("ethtool-netlink".to_owned())
        .spawn(move || serve(&opened))?;
    result
        .recv()
        .unwrap_or_else(|_| Err(io::Error::other("the thread of the connection ended")))
}

/// Opens a netlink connection, and runs it until the last handle is dropped.
fn serve(opened: &SyncSender<io::Result<GenetlinkHandle>>) {
    let run = || {
        let runtime = Builder::new_current_thread().enable_io().build()?;
        runtime.block_on(async {
            let (connection, netlink, unsolicited) = genetlink::new_connection()?;
            // The connection does not end while somebody could still read these messages.
            drop(unsolicited);
            if opened.send(Ok(netlink)).is_ok() {
                connection.await;
            }
            Ok(())
        })
    };
    if let Err(error) = run() {
        // There is nobody to tell if this fails.
        let _ = opened.send(Err(error));
    }
}

/// The meaning of a request that failed. Something is only not found if the kernel has no such netlink family,
/// as answers about adapters are not errors here.
fn failure(what: String, error: GenetlinkError) -> Error {
    match error {
        GenetlinkError::NetlinkError(why) if why.kind() == io::ErrorKind::NotFound => {
            Error::Unsupported(
                "this computer's kernel does not have ethtool's netlink interface".to_owned(),
            )
        }
        error => Error::kernel(what, error),
    }
}

/// The name of an adapter as the kernel takes it, with a zero byte at the end.
type Name = [libc::c_char; libc::IFNAMSIZ];

/// Refuses what cannot be the name of an adapter. The ioctl ignores colons and what follows, so that it would
/// answer for another adapter.
fn check_name(interface: &str) -> Result<Name> {
    let invalid = |why: String| Error::InvalidValue {
        name: "the name of a network adapter".to_owned(),
        value: interface.to_owned(),
        why,
    };
    let longest = libc::IFNAMSIZ - 1;
    if interface.is_empty() || interface.len() > longest {
        return Err(invalid(format!("names have 1 to {longest} bytes")));
    }
    if interface.contains(|c: char| matches!(c, '\0' | '/' | ':') || c.is_ascii_whitespace()) {
        return Err(invalid(
            "names have no spaces, colons, slashes or zero bytes".to_owned(),
        ));
    }
    let mut name = [0; libc::IFNAMSIZ];
    for (to, from) in name.iter_mut().zip(interface.bytes()) {
        *to = libc::c_char::from_ne_bytes([from]);
    }
    Ok(name)
}

/// The kernel also says that there is no such adapter when there is one that does not work right now.
fn exists(interface: &str) -> bool {
    if_nametoindex(interface).is_ok()
}

/// What the kernel sends back.
enum Answer {
    /// The attributes of a message.
    Attributes(Vec<u8>),
    /// The number of an error.
    Refused(i32),
}

/// A message of the netlink family. Its attributes are not parsed here, as parts that do not look as expected
/// would then make the whole message unusable.
#[derive(Debug)]
struct Message {
    command: u8,
    attributes: Vec<u8>,
}

impl Message {
    /// A request about an adapter.
    fn get(command: u8, interface: &str) -> Self {
        let name = [interface.as_bytes(), &[0]].concat();
        let flags = uapi::FLAG_COMPACT_BITSETS.to_ne_bytes().to_vec();
        let header = encode(&[
            DefaultNla::new(uapi::HEADER_DEV_NAME, name),
            DefaultNla::new(uapi::HEADER_FLAGS, flags),
        ]);
        Self {
            command,
            attributes: encode(&[DefaultNla::new(uapi::HEADER | NLA_F_NESTED, header)]),
        }
    }
}

impl GenlFamily for Message {
    fn family_name() -> &'static str {
        uapi::FAMILY
    }

    fn command(&self) -> u8 {
        self.command
    }

    fn version(&self) -> u8 {
        uapi::FAMILY_VERSION
    }
}

impl Emitable for Message {
    fn buffer_len(&self) -> usize {
        self.attributes.len()
    }

    fn emit(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&self.attributes);
    }
}

impl ParseableParametrized<[u8], GenlHeader> for Message {
    fn parse_with_param(
        attributes: &[u8],
        header: GenlHeader,
    ) -> std::result::Result<Self, DecodeError> {
        Ok(Self {
            command: header.cmd,
            attributes: attributes.to_vec(),
        })
    }
}

fn encode(attributes: &[DefaultNla]) -> Vec<u8> {
    let mut bytes = vec![0; attributes.buffer_len()];
    attributes.emit(&mut bytes);
    bytes
}

/// The attributes up to the first malformed one.
fn attributes(bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    NlasIterator::new(bytes).map_while(|attribute| {
        let attribute = attribute.ok()?;
        let end = usize::from(attribute.length());
        let value = attribute.into_inner().get(NLA_HEADER_SIZE..end)?;
        Some((attribute.kind(), value))
    })
}

fn attribute(bytes: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(bytes).find_map(|(other, value)| (other == kind).then_some(value))
}

fn byte(bytes: &[u8], kind: u16) -> Option<u8> {
    attribute(bytes, kind).and_then(|value| parse_u8(value).ok())
}

fn flag(bytes: &[u8], kind: u16) -> Option<bool> {
    byte(bytes, kind).map(|value| value != 0)
}

fn number(bytes: &[u8], kind: u16) -> Option<u32> {
    attribute(bytes, kind).and_then(|value| parse_u32(value).ok())
}

/// The names of the bits in a set, and of the bits that the set is about.
///
/// The kernel uses the latter for what an adapter supports, and the former for which of that it uses. Other
/// bits are not valid according to its documentation. It leaves them out of the verbose form of a set, but not
/// out of the compact one.
#[derive(Debug, Default, PartialEq, Eq)]
struct Bitset {
    value: Vec<String>,
    mask: Vec<String>,
}

impl Bitset {
    /// The set in an attribute. An empty one if it is missing.
    fn find(bytes: &[u8], kind: u16) -> Self {
        attribute(bytes, kind).map_or_else(Self::default, Self::parse)
    }

    /// Reads a set in either of its forms. The kernel sends the compact one when asked for, but does not
    /// promise it.
    fn parse(bytes: &[u8]) -> Self {
        if let Some(bits) = attribute(bytes, uapi::BITSET_BITS) {
            let has_mask = attribute(bytes, uapi::BITSET_NOMASK).is_none();
            return Self::verbose(bits, has_mask);
        }
        let names = |kind| attribute(bytes, kind).map(bitmap_names);
        let mut value = names(uapi::BITSET_VALUE).unwrap_or_default();
        let mask = names(uapi::BITSET_MASK);
        if let Some(mask) = &mask {
            value.retain(|name| mask.contains(name));
        }
        Self {
            value,
            mask: mask.unwrap_or_default(),
        }
    }

    /// Reads a list of bits. With a mask, it lists the bits in the mask and flags those in the set. Without
    /// one, it lists the bits in the set.
    fn verbose(bits: &[u8], has_mask: bool) -> Self {
        let mut set = Self::default();
        for (kind, bit) in attributes(bits) {
            if kind != uapi::BITSET_BITS_BIT {
                continue;
            }
            let name = listed_bit_name(bit);
            if has_mask {
                set.mask.push(name.clone());
            }
            if !has_mask || attribute(bit, uapi::BITSET_BIT_VALUE).is_some() {
                set.value.push(name);
            }
        }
        set
    }
}

/// The name of a bit that comes with a number, a name, or both.
fn listed_bit_name(bit: &[u8]) -> String {
    let index = number(bit, uapi::BITSET_BIT_INDEX);
    let known = index.and_then(link_mode);
    let name = || attribute(bit, uapi::BITSET_BIT_NAME).map(fixed_text);
    match (known, index) {
        (Some(known), _) => known.to_owned(),
        (None, Some(index)) => name().unwrap_or_else(|| format!("bit {index}")),
        (None, None) => name().unwrap_or_else(|| "unknown bit".to_owned()),
    }
}

/// The names of the bits in words of 32 bits. The lowest word comes first, and each of them has the byte
/// order of the computer.
fn bitmap_names(bitmap: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for (chunk, first) in bitmap.chunks(4).zip((0_u32..).step_by(32)) {
        let mut word = [0; 4];
        for (to, from) in word.iter_mut().zip(chunk) {
            *to = *from;
        }
        let word = u32::from_ne_bytes(word);
        for bit in (0..u32::BITS).filter(|bit| word & (1 << bit) != 0) {
            let index = first.saturating_add(bit);
            let name = link_mode(index).map_or_else(|| format!("bit {index}"), str::to_owned);
            names.push(name);
        }
    }
    names
}

fn link_mode(index: u32) -> Option<&'static str> {
    LINK_MODES.get(usize::try_from(index).ok()?).copied()
}

/// The speed of a link mode such as `2500baseT/Full`. Things without a duplex are not modes, even if they
/// look like `10000baseR_FEC`.
fn mode_mbps(mode: &str) -> Option<u32> {
    let (medium, _) = mode.split_once('/')?;
    let (speed, _) = medium.split_once("base")?;
    speed.parse().ok()
}

/// Drivers say all of these when they do not know the speed. The last one is the kernel's `SPEED_UNKNOWN`.
fn is_known(speed_mbps: u32) -> bool {
    ![0, u16::MAX.into(), u32::MAX].contains(&speed_mbps)
}

fn duplex(number: u8) -> Option<Duplex> {
    match number {
        0 => Some(Duplex::Half),
        1 => Some(Duplex::Full),
        _ => None,
    }
}

fn port_name(number: u8) -> String {
    let name = match number {
        0x00 => "TP",
        0x01 => "AUI",
        0x02 => "MII",
        0x03 => "fibre",
        0x04 => "BNC",
        0x05 => "DA",
        0xef => "none",
        0xff => "other",
        _ => return format!("port {number}"),
    };
    name.to_owned()
}

fn transceiver_name(number: u8) -> String {
    match number {
        0 => "internal".to_owned(),
        1 => "external".to_owned(),
        _ => format!("transceiver {number}"),
    }
}

/// `None` if the driver knows neither the state of the pairs nor how it was set up.
fn mdix_text(state: Option<u8>, control: Option<u8>) -> Option<String> {
    let text = match (control, state) {
        (Some(uapi::MDI), _) => "off (forced)",
        (Some(uapi::MDI_X), _) => "on (forced)",
        (Some(uapi::MDI_AUTO), Some(uapi::MDI)) => "off (auto)",
        (Some(uapi::MDI_AUTO), Some(uapi::MDI_X)) => "on (auto)",
        (Some(uapi::MDI_AUTO), _) => "unknown (auto)",
        (_, Some(uapi::MDI)) => "off",
        (_, Some(uapi::MDI_X)) => "on",
        _ => return None,
    };
    Some(text.to_owned())
}

/// A command of the `SIOCETHTOOL` ioctl.
#[derive(Debug, Clone, Copy)]
enum Command {
    DriverInfo,
    CounterCount,
    /// The names of this many counters.
    CounterNames(u16),
    /// The values of this many counters.
    CounterValues(u16),
}

impl Command {
    /// The request, followed by room for the answer, which overwrites the request.
    ///
    /// The kernel is told how many names or values are expected. New kernels then write none if the driver has
    /// another number of them by now. Old ones write all that the driver has, so there is far more room than
    /// needed. Memory that nothing is written to costs little.
    fn buffer(self) -> Vec<u8> {
        let room = |count: u16| (2 * usize::from(count)).max(COUNTER_ROOM);
        let words = |words: &[u32]| words.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let (request, length): (Vec<u8>, _) = match self {
            Self::DriverInfo => (words(&[uapi::GDRVINFO]), uapi::DRVINFO_LEN),
            Self::CounterCount => {
                let sets = 1_u64 << uapi::SS_STATS;
                let request: Vec<u8> = words(&[uapi::GSSET_INFO, 0]);
                let request = [request, sets.to_ne_bytes().to_vec()].concat();
                (request, 16 + size_of::<u32>())
            }
            Self::CounterNames(count) => (
                words(&[uapi::GSTRINGS, uapi::SS_STATS, count.into()]),
                12 + room(count) * uapi::GSTRING_LEN,
            ),
            Self::CounterValues(count) => (
                words(&[uapi::GSTATS, count.into()]),
                8 + room(count) * size_of::<u64>(),
            ),
        };
        let mut buffer = vec![0; length];
        for (to, from) in buffer.iter_mut().zip(request) {
            *to = from;
        }
        buffer
    }
}

/// Asks the driver of an adapter.
fn ethtool_ioctl(socket: &UnixDatagram, name: Name, command: Command) -> io::Result<Vec<u8>> {
    let mut buffer = command.buffer();
    let mut request = libc::ifreq {
        ifr_name: name,
        ifr_ifru: libc::__c_anonymous_ifr_ifru {
            ifru_data: buffer.as_mut_ptr().cast(),
        },
    };
    // SAFETY: `request` is what this ioctl expects, its name ends with a zero byte, and it points to a buffer
    // that lives longer than the call. The kernel copies bytes, so it does not care how the buffer is aligned.
    // All commands that `Command::buffer` writes are ones that only read, and it makes room for what the kernel
    // writes: a fixed number of bytes, or as many entries as asked for. Old kernels write as many as the driver
    // has at that moment, for which there is room unless it got thousands more since they were counted.
    let result = unsafe {
        // The type of the number depends on the C library.
        libc::ioctl(socket.as_raw_fd(), libc::SIOCETHTOOL as _, &raw mut request)
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// The number of counters in a `struct ethtool_sset_info`. Drivers without counters clear the bit.
fn counter_count(answer: &[u8]) -> u32 {
    let sets = answer
        .get(8..)
        .and_then(<[u8]>::first_chunk)
        .map_or(0, |bytes| u64::from_ne_bytes(*bytes));
    if sets & (1 << uapi::SS_STATS) == 0 {
        return 0;
    }
    number_at(answer, 16).unwrap_or(0)
}

/// Combines a `struct ethtool_gstrings` and a `struct ethtool_stats`. `None` if their lengths are not as
/// expected.
fn pair_counters(count: u16, names: &[u8], values: &[u8]) -> Option<Vec<(String, u64)>> {
    let expected = u32::from(count);
    if number_at(names, 8)? != expected || number_at(values, 4)? != expected {
        return None;
    }
    let (names, _) = names.get(12..)?.as_chunks::<{ uapi::GSTRING_LEN }>();
    let (values, _) = values.get(8..)?.as_chunks();
    let counters: Vec<_> = names
        .iter()
        .zip(values)
        .take(count.into())
        .map(|(name, value)| (fixed_text(name), u64::from_ne_bytes(*value)))
        .collect();
    (counters.len() == usize::from(count)).then_some(counters)
}

fn number_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..)?.first_chunk()?;
    Some(u32::from_ne_bytes(*bytes))
}

/// The text in a field that is filled up with zero bytes.
fn fixed_text(bytes: &[u8]) -> String {
    let text = bytes.split(|byte| *byte == 0).next().unwrap_or(bytes);
    String::from_utf8_lossy(text).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(kind: u16, attributes: &[DefaultNla]) -> DefaultNla {
        DefaultNla::new(kind | NLA_F_NESTED, encode(attributes))
    }

    fn u8_attribute(kind: u16, value: u8) -> DefaultNla {
        DefaultNla::new(kind, vec![value])
    }

    fn u32_attribute(kind: u16, value: u32) -> DefaultNla {
        DefaultNla::new(kind, value.to_ne_bytes().to_vec())
    }

    fn bitmap(kind: u16, bits: &[u32]) -> DefaultNla {
        let mut words = [0_u32; 5];
        for bit in bits {
            words[usize::try_from(bit / 32).unwrap()] |= 1 << (bit % 32);
        }
        DefaultNla::new(kind, words.map(u32::to_ne_bytes).concat())
    }

    /// A set in the compact form.
    fn compact(kind: u16, value: &[u32], mask: Option<&[u32]>) -> DefaultNla {
        let mut parts = vec![u32_attribute(2, 160), bitmap(uapi::BITSET_VALUE, value)];
        match mask {
            Some(mask) => parts.push(bitmap(uapi::BITSET_MASK, mask)),
            None => parts.push(DefaultNla::new(uapi::BITSET_NOMASK, Vec::new())),
        }
        nested(kind, &parts)
    }

    /// A bit in the verbose form.
    fn listed(index: Option<u32>, name: Option<&str>, on: bool) -> DefaultNla {
        let mut parts = Vec::new();
        parts.extend(index.map(|index| u32_attribute(uapi::BITSET_BIT_INDEX, index)));
        parts.extend(
            name.map(|name| {
                DefaultNla::new(uapi::BITSET_BIT_NAME, [name.as_bytes(), &[0]].concat())
            }),
        );
        if on {
            parts.push(DefaultNla::new(uapi::BITSET_BIT_VALUE, Vec::new()));
        }
        nested(uapi::BITSET_BITS_BIT, &parts)
    }

    fn c_string(text: &str, length: usize) -> Vec<u8> {
        let mut bytes = text.as_bytes().to_vec();
        bytes.resize(length, 0);
        bytes
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn compact_sets_are_parsed() {
        let bytes = encode(&[compact(8, &[5, 47], Some(&[3, 5, 47, 48, 159]))]);
        let set = Bitset::find(&bytes, 8);
        assert_eq!(set.value, ["1000baseT/Full", "2500baseT/Full"]);
        assert_eq!(
            set.mask,
            [
                "100baseT/Full",
                "1000baseT/Full",
                "2500baseT/Full",
                "5000baseT/Full",
                "bit 159"
            ]
        );
        // Bits that are not in the mask are not valid.
        let bytes = encode(&[compact(8, &[5, 13, 47, 158], Some(&[5, 47, 159]))]);
        let set = Bitset::find(&bytes, 8);
        assert_eq!(set.value, ["1000baseT/Full", "2500baseT/Full"]);
        assert_eq!(set.mask, ["1000baseT/Full", "2500baseT/Full", "bit 159"]);

        let bytes = encode(&[compact(8, &[0, 31, 32], None)]);
        let set = Bitset::find(&bytes, 8);
        assert_eq!(
            set.value,
            ["10baseT/Half", "25000baseCR/Full", "25000baseKR/Full"]
        );
        assert!(set.mask.is_empty());
    }

    #[test]
    fn verbose_sets_are_parsed() {
        let bits = [
            listed(Some(3), Some("100baseT/Full"), true),
            listed(Some(5), None, false),
            listed(Some(900), Some("newBaseT/Full"), true),
            listed(Some(901), None, true),
            listed(None, Some("TP"), true),
            listed(None, None, false),
        ];
        let with_mask = encode(&[nested(1, &[nested(uapi::BITSET_BITS, &bits)])]);
        let set = Bitset::find(&with_mask, 1);
        assert_eq!(
            set.value,
            ["100baseT/Full", "newBaseT/Full", "bit 901", "TP"]
        );
        assert_eq!(
            set.mask,
            [
                "100baseT/Full",
                "1000baseT/Full",
                "newBaseT/Full",
                "bit 901",
                "TP",
                "unknown bit"
            ]
        );

        let without = [
            DefaultNla::new(uapi::BITSET_NOMASK, Vec::new()),
            nested(uapi::BITSET_BITS, &[listed(Some(48), None, false)]),
        ];
        let set = Bitset::find(&encode(&[nested(1, &without)]), 1);
        assert_eq!(set.value, ["5000baseT/Full"]);
        assert!(set.mask.is_empty());
    }

    #[test]
    fn malformed_sets_are_not_errors() {
        assert_eq!(Bitset::find(&[], 1), Bitset::default());
        assert_eq!(Bitset::parse(&[1, 2, 3]), Bitset::default());
        // The attribute claims to be longer than it is.
        assert_eq!(Bitset::parse(&[200, 0, 4, 0, 255]), Bitset::default());
        assert!(bitmap_names(&[]).is_empty());
        assert!(bitmap_names(&[0; 5]).is_empty());
    }

    #[test]
    fn attributes_before_a_malformed_one_are_used() {
        let mut bytes = encode(&[u8_attribute(uapi::LINKSTATE_LINK, 1)]);
        bytes.extend(3_u16.to_ne_bytes());
        bytes.extend(uapi::LINKSTATE_SQI.to_ne_bytes());
        let mut link = EthernetLink::default();
        link.read_state(&bytes);
        assert_eq!(link.link, Some(true));
        assert_eq!(link.signal_quality_index, None);
    }

    #[test]
    fn links_are_parsed() {
        let mut link = EthernetLink::default();
        link.read_state(&encode(&[
            u8_attribute(uapi::LINKSTATE_LINK, 1),
            u32_attribute(uapi::LINKSTATE_SQI, 5),
            u32_attribute(uapi::LINKSTATE_SQI_MAX, 7),
        ]));
        link.read_info(&encode(&[
            u8_attribute(uapi::LINKINFO_PORT, 3),
            u8_attribute(uapi::LINKINFO_TRANSCEIVER, 1),
            u8_attribute(uapi::LINKINFO_TP_MDIX, 2),
            u8_attribute(uapi::LINKINFO_TP_MDIX_CTRL, 3),
        ]));
        link.read_modes(&encode(&[
            u8_attribute(uapi::LINKMODES_AUTONEG, 1),
            compact(uapi::LINKMODES_OURS, &[5, 6], Some(&[3, 5, 6])),
            compact(uapi::LINKMODES_PEER, &[3, 5], None),
            u32_attribute(uapi::LINKMODES_SPEED, 100),
            u8_attribute(uapi::LINKMODES_DUPLEX, 0),
            // From a newer kernel.
            u32_attribute(999, 1),
        ]));
        link.read_pause(&encode(&[
            u8_attribute(uapi::PAUSE_AUTONEG, 1),
            u8_attribute(uapi::PAUSE_RX, 0),
            u8_attribute(uapi::PAUSE_TX, 1),
        ]));
        link.read_eee(&encode(&[
            compact(uapi::EEE_MODES_OURS, &[5], Some(&[3, 5])),
            compact(uapi::EEE_MODES_PEER, &[3], None),
            u8_attribute(uapi::EEE_ACTIVE, 0),
            u8_attribute(uapi::EEE_ENABLED, 1),
            u8_attribute(uapi::EEE_TX_LPI_ENABLED, 1),
            u32_attribute(uapi::EEE_TX_LPI_TIMER, 250),
        ]));
        let expected = EthernetLink {
            link: Some(true),
            speed_mbps: Some(100),
            duplex: Some(Duplex::Half),
            autonegotiation: Some(true),
            port: Some("fibre".to_owned()),
            transceiver: Some("external".to_owned()),
            mdix: Some("on (auto)".to_owned()),
            signal_quality_index: Some(5),
            signal_quality_index_max: Some(7),
            supported: strings(&["100baseT/Full", "1000baseT/Full", "Autoneg"]),
            advertised: strings(&["1000baseT/Full", "Autoneg"]),
            partner: strings(&["100baseT/Full", "1000baseT/Full"]),
            pause: Some(Pause {
                autonegotiate: true,
                rx: false,
                tx: true,
            }),
            eee: Some(Eee {
                enabled: true,
                active: false,
                tx_lpi: true,
                tx_lpi_timer_us: Some(250),
                supported: strings(&["100baseT/Full", "1000baseT/Full"]),
                advertised: strings(&["1000baseT/Full"]),
                partner: strings(&["100baseT/Full"]),
            }),
            unread: Vec::new(),
        };
        assert_eq!(link, expected);
        assert_eq!(link.best_common_mbps(), Some(1000));
        assert_eq!(serde_json::to_value(&link).unwrap()["duplex"], "half");
    }

    #[test]
    fn missing_and_malformed_fields_are_none() {
        let mut link = EthernetLink::default();
        link.read_state(&[]);
        link.read_info(&encode(&[u32_attribute(uapi::LINKINFO_PORT, 0)]));
        link.read_modes(&encode(&[
            DefaultNla::new(uapi::LINKMODES_SPEED, vec![1, 2]),
            u8_attribute(uapi::LINKMODES_DUPLEX, 0xff),
        ]));
        link.read_pause(&encode(&[u8_attribute(uapi::PAUSE_RX, 1)]));
        link.read_eee(&[]);
        assert_eq!(link, EthernetLink::default());
        assert_eq!(link.best_common_mbps(), None);
    }

    #[test]
    fn unknown_speeds_are_none() {
        for (speed, expected) in [
            (0, None),
            (65_535, None),
            (u32::MAX, None),
            (2500, Some(2500)),
            (100_000, Some(100_000)),
        ] {
            let mut link = EthernetLink::default();
            link.read_modes(&encode(&[u32_attribute(uapi::LINKMODES_SPEED, speed)]));
            assert_eq!(link.speed_mbps, expected, "{speed}");
        }
    }

    #[test]
    fn the_best_speed_is_one_that_both_sides_offer() {
        let link = |advertised: &[&str], partner: &[&str]| EthernetLink {
            advertised: strings(advertised),
            partner: strings(partner),
            ..EthernetLink::default()
        };
        let ours = [
            "Autoneg",
            "10baseT/Half",
            "1000baseT/Full",
            "2500baseT/Full",
        ];
        assert_eq!(link(&ours, &ours).best_common_mbps(), Some(2500));
        assert_eq!(
            link(&ours, &["1000baseT/Full", "10000baseT/Full"]).best_common_mbps(),
            Some(1000)
        );
        assert_eq!(link(&ours, &["Autoneg", "Pause"]).best_common_mbps(), None);
        assert_eq!(link(&ours, &[]).best_common_mbps(), None);
    }

    #[test]
    fn only_modes_have_speeds() {
        for (mode, expected) in [
            ("10baseT/Half", Some(10)),
            ("2500baseT/Full", Some(2500)),
            ("100000baseLR4_ER4/Full", Some(100_000)),
            ("10baseT1S_P2MP/Half", Some(10)),
            ("10000baseR_FEC", None),
            ("Autoneg", None),
            ("bit 130", None),
            ("", None),
        ] {
            assert_eq!(mode_mbps(mode), expected, "{mode}");
        }
        let without: Vec<_> = LINK_MODES
            .into_iter()
            .filter(|mode| mode_mbps(mode).is_none())
            .collect();
        let expected = "Autoneg TP AUI MII FIBRE BNC Pause Asym_Pause Backplane 10000baseR_FEC \
                        None RS BASER LLRS";
        assert_eq!(without.join(" "), expected);
    }

    #[test]
    fn unknown_kinds_keep_their_number() {
        assert_eq!(port_name(0), "TP");
        assert_eq!(port_name(0xef), "none");
        assert_eq!(port_name(9), "port 9");
        assert_eq!(transceiver_name(0), "internal");
        assert_eq!(transceiver_name(4), "transceiver 4");
    }

    #[test]
    fn crossing_is_described() {
        for (state, control, expected) in [
            (None, None, None),
            (Some(0), Some(0), None),
            (Some(1), Some(0), Some("off")),
            (Some(2), None, Some("on")),
            (Some(0), Some(3), Some("unknown (auto)")),
            (Some(1), Some(3), Some("off (auto)")),
            (Some(2), Some(1), Some("off (forced)")),
            (Some(0), Some(2), Some("on (forced)")),
            (Some(77), Some(77), None),
        ] {
            assert_eq!(mdix_text(state, control).as_deref(), expected);
        }
    }

    #[test]
    fn drivers_are_parsed() {
        let mut bytes = vec![0; uapi::DRVINFO_LEN];
        bytes.splice(4..36, c_string("made_up", 32));
        bytes.splice(36..68, c_string("1.2.3", 32));
        bytes.splice(68..100, c_string("N/A", 32));
        bytes.splice(100..132, "x".repeat(32).into_bytes());
        bytes.splice(180..184, 12_u32.to_ne_bytes());
        let expected = DriverInfo {
            driver: Some("made_up".to_owned()),
            version: Some("1.2.3".to_owned()),
            firmware: None,
            bus: Some("x".repeat(32)),
            counter_count: 12,
        };
        assert_eq!(DriverInfo::parse(&bytes), expected);
        assert_eq!(DriverInfo::parse(&bytes[..40]).driver, expected.driver);
        assert_eq!(DriverInfo::parse(&[]), DriverInfo::default());
    }

    #[test]
    fn counters_are_paired() {
        let header = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_ne_bytes()).collect()
        };
        let names = [
            header(&[uapi::GSTRINGS, uapi::SS_STATS, 2]),
            c_string("rx_errors", 32),
            "n".repeat(32).into_bytes(),
            vec![0; 64],
        ]
        .concat();
        let values = [
            header(&[uapi::GSTATS, 2]),
            7_u64.to_ne_bytes().to_vec(),
            u64::MAX.to_ne_bytes().to_vec(),
            vec![0; 16],
        ]
        .concat();
        assert_eq!(
            pair_counters(2, &names, &values),
            Some(vec![
                ("rx_errors".to_owned(), 7),
                ("n".repeat(32), u64::MAX)
            ])
        );
        // The driver has another number of counters by now.
        assert_eq!(pair_counters(3, &names, &values), None);
        assert_eq!(pair_counters(2, &names[..60], &values), None);
        assert_eq!(pair_counters(2, &names, &values[..20]), None);
        assert_eq!(pair_counters(2, &[], &[]), None);
    }

    #[test]
    fn drivers_without_counters_have_none() {
        let answer = |sets: u64, count: u32| {
            let sets = sets.to_ne_bytes().to_vec();
            [vec![0; 8], sets, count.to_ne_bytes().to_vec()].concat()
        };
        assert_eq!(counter_count(&answer(2, 14)), 14);
        assert_eq!(counter_count(&answer(0, 14)), 0);
        assert_eq!(counter_count(&[]), 0);
    }

    #[test]
    fn requests_have_room_for_answers() {
        let driver = Command::DriverInfo.buffer();
        assert_eq!(driver.len(), uapi::DRVINFO_LEN);
        assert_eq!(number_at(&driver, 0), Some(uapi::GDRVINFO));
        let count = Command::CounterCount.buffer();
        assert_eq!(count.len(), 20);
        assert_eq!(number_at(&count, 0), Some(uapi::GSSET_INFO));
        assert_eq!(number_at(&count, 4), Some(0));
        for count in [1, 100, u16::MAX] {
            let length = usize::from(count).max(COUNTER_ROOM / 2);
            let names = Command::CounterNames(count).buffer();
            assert_eq!(names.len(), 12 + 2 * 32 * length);
            assert_eq!(number_at(&names, 0), Some(uapi::GSTRINGS));
            assert_eq!(number_at(&names, 4), Some(uapi::SS_STATS));
            assert_eq!(number_at(&names, 8), Some(count.into()));
            let values = Command::CounterValues(count).buffer();
            assert_eq!(values.len(), 8 + 2 * 8 * length);
            assert_eq!(number_at(&values, 0), Some(uapi::GSTATS));
            assert_eq!(number_at(&values, 4), Some(count.into()));
        }
        let sets = Command::CounterCount.buffer();
        assert_eq!(sets[8..16], 2_u64.to_ne_bytes());
    }

    #[test]
    fn requests_name_the_adapter() {
        let message = Message::get(uapi::EEE_GET, "eth0");
        let header = attribute(&message.attributes, uapi::HEADER).unwrap();
        let name = attribute(header, uapi::HEADER_DEV_NAME);
        assert_eq!(name, Some(&b"eth0\0"[..]));
        assert_eq!(number(header, uapi::HEADER_FLAGS), Some(1));
        assert_eq!(message.attributes.len(), message.buffer_len());
    }

    #[test]
    fn impossible_names_are_refused() {
        assert!(check_name("eth0").is_ok());
        assert!(check_name(&"e".repeat(15)).is_ok());
        for wrong in ["", "eth0:1", "a/b", "a b", "a\0b", &"e".repeat(16)] {
            assert!(
                matches!(check_name(wrong), Err(Error::InvalidValue { .. })),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn kernels_without_the_family_are_unsupported() {
        let netlink = |code| GenetlinkError::NetlinkError(io::Error::from_raw_os_error(code));
        let error = failure("read it".to_owned(), netlink(libc::ENOENT));
        assert!(matches!(error, Error::Unsupported(_)), "{error}");
        let error = failure("read it".to_owned(), netlink(libc::EPERM));
        assert!(matches!(error, Error::Kernel { .. }), "{error}");
        let error = failure("read it".to_owned(), GenetlinkError::NoMessageReceived);
        assert!(matches!(error, Error::Kernel { .. }), "{error}");
    }

    /// Bytes that look random, but are the same every time.
    fn noise(seed: u64) -> impl Iterator<Item = u8> {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        std::iter::from_fn(move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_ne_bytes().first().copied()
        })
    }

    #[test]
    fn hostile_answers_are_survived() {
        let valid = encode(&[
            compact(uapi::LINKMODES_OURS, &[5, 6], Some(&[3, 5, 6])),
            nested(
                uapi::LINKMODES_PEER,
                &[nested(
                    uapi::BITSET_BITS,
                    &[listed(Some(u32::MAX), Some("x"), true)],
                )],
            ),
            u32_attribute(uapi::LINKMODES_SPEED, 100),
        ]);
        for seed in 0..2000 {
            let mut noise = noise(seed);
            let length = usize::from(noise.next().unwrap());
            let random: Vec<u8> = noise.by_ref().take(length).collect();
            let mut broken = valid.clone();
            for _ in 0..3 {
                let at = usize::from(noise.next().unwrap()) % broken.len();
                broken[at] = noise.next().unwrap();
            }
            let cut = &valid[..length % valid.len()];
            for bytes in [&random[..], &broken, cut] {
                let mut link = EthernetLink::default();
                for (_, _, read) in PARTS {
                    read(&mut link, bytes);
                }
                let _ = link.best_common_mbps();
                let _ = DriverInfo::parse(bytes);
                let count = u16::try_from(counter_count(bytes)).unwrap_or(u16::MAX);
                for count in [0, 1, count] {
                    if let Some(counters) = pair_counters(count, bytes, bytes) {
                        assert_eq!(counters.len(), usize::from(count));
                    }
                }
            }
        }
    }

    /// `None` on computers without netlink, such as some sandboxes.
    fn open() -> Option<Ethernet> {
        Ethernet::open().ok()
    }

    async fn has_family(ethernet: &Ethernet) -> bool {
        ethernet.netlink.resolve_family::<Message>().await.is_ok()
    }

    #[tokio::test]
    async fn loopback_has_a_link_and_no_driver() {
        let Some(ethernet) = open() else { return };
        assert_eq!(ethernet.driver("lo").unwrap(), DriverInfo::default());
        assert_eq!(ethernet.counters("lo").unwrap(), []);
        if !has_family(&ethernet).await {
            let error = ethernet.link("lo").await;
            assert!(matches!(error, Err(Error::Unsupported(_))), "{error:?}");
            return;
        }
        let link = ethernet.link("lo").await.unwrap();
        assert!(link.link.is_some());
        let expected = EthernetLink {
            link: link.link,
            ..EthernetLink::default()
        };
        assert_eq!(link, expected);
    }

    #[tokio::test]
    async fn missing_adapters_are_reported() {
        let Some(ethernet) = open() else { return };
        let missing = "made-up0";
        let is_missing = |error| matches!(error, Error::NoSuchAdapter(name) if name == missing);
        assert!(ethernet.driver(missing).is_err_and(is_missing));
        assert!(ethernet.counters(missing).is_err_and(is_missing));
        if has_family(&ethernet).await {
            assert!(ethernet.link(missing).await.is_err_and(is_missing));
        }
        let long = "an-impossibly-long-name";
        let is_invalid = |error| matches!(error, Error::InvalidValue { .. });
        assert!(ethernet.driver(long).is_err_and(is_invalid));
        assert!(ethernet.counters(long).is_err_and(is_invalid));
        assert!(ethernet.link(long).await.is_err_and(is_invalid));
    }

    /// The connection does not depend on the runtime that it was opened in, and answers do not get mixed up.
    #[test]
    fn many_tasks_can_read_links() {
        let Some(ethernet) = open() else { return };
        let runtime = || Builder::new_multi_thread().enable_all().build().unwrap();
        if !runtime().block_on(has_family(&ethernet)) {
            return;
        }
        runtime().block_on(async {
            let tasks: Vec<_> = (0..50)
                .map(|number| {
                    let ethernet = ethernet.clone();
                    let name = if number % 2 == 0 { "lo" } else { "made-up0" };
                    tokio::spawn(async move { (name, ethernet.link(name).await) })
                })
                .collect();
            for task in tasks {
                let (name, link) = task.await.unwrap();
                assert_eq!(link.is_ok(), name == "lo", "{name}: {link:?}");
            }
        });
    }

    /// A request that nobody waits for any more does not harm later ones.
    #[tokio::test]
    async fn links_can_be_read_after_giving_up() {
        let Some(ethernet) = open() else { return };
        if !has_family(&ethernet).await {
            return;
        }
        for _ in 0..20 {
            let _ = timeout(Duration::ZERO, ethernet.link("lo")).await;
        }
        assert!(ethernet.link("lo").await.is_ok());
    }

    #[test]
    fn the_thread_ends_with_the_last_handle() {
        let (opened, result) = sync_channel(1);
        let thread = thread::spawn(move || serve(&opened));
        let Ok(Ok(netlink)) = result.recv() else {
            return;
        };
        let clone = netlink.clone();
        drop(netlink);
        thread::sleep(Duration::from_millis(20));
        assert!(!thread.is_finished());
        drop(clone);
        for _ in 0..1000 {
            if thread.is_finished() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("the thread still runs");
    }

    #[test]
    fn the_thread_ends_if_nobody_waits_for_it() {
        let (opened, result) = sync_channel(1);
        drop(result);
        serve(&opened);
    }

    /// The names that the kernel has for link modes.
    async fn kernel_link_modes(ethernet: &Ethernet) -> Vec<(u32, String)> {
        const STRSET_GET: u8 = 1;
        const STRSET_STRINGSETS: u16 = 2;
        const LINK_MODE_NAMES: u32 = 9;
        let set = nested(1, &[u32_attribute(1, LINK_MODE_NAMES)]);
        let message = Message {
            command: STRSET_GET,
            attributes: encode(&[nested(uapi::HEADER, &[]), nested(STRSET_STRINGSETS, &[set])]),
        };
        let Ok(Answer::Attributes(answer)) = ethernet.ask(message).await else {
            return Vec::new();
        };
        attribute(&answer, STRSET_STRINGSETS)
            .and_then(|sets| attribute(sets, 1))
            .and_then(|set| attribute(set, 3))
            .into_iter()
            .flat_map(attributes)
            .filter_map(|(_, string)| Some((number(string, 1)?, fixed_text(attribute(string, 2)?))))
            .collect()
    }

    #[tokio::test]
    async fn names_are_those_of_the_kernel() {
        let Some(ethernet) = open() else { return };
        if !has_family(&ethernet).await {
            return;
        }
        let names = kernel_link_modes(&ethernet).await;
        assert!(!names.is_empty());
        for (index, name) in names {
            // This kernel can be newer than the list.
            if let Some(known) = link_mode(index) {
                assert_eq!(known, name, "{index}");
            }
        }
    }
}
