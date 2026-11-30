//! Capture files: reading pcap and pcapng, and writing pcap.
//!
//! Only Ethernet captures are read. Files from untrusted sources are safe to read.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::bytes::Reader;
use crate::error::{Error, Result};
use crate::frame::Frame;

/// The link type of Ethernet.
const ETHERNET: u16 = 1;

/// No frame is longer, so that a longer one means that the file is damaged.
const LONGEST_FRAME: u32 = 256 * 1024;

/// Blocks of pcapng files with frames or descriptions are not longer.
const LONGEST_BLOCK: u32 = 1024 * 1024;

const NANOSECONDS: u128 = 1_000_000_000;

/// Reads frames from a capture file.
#[derive(Debug)]
pub struct CaptureFile<R> {
    input: R,
    path: String,
    format: Format,
    buffer: Vec<u8>,
    frames: u64,
    last_time: SystemTime,
    /// How many frames were lost in the sections before this one.
    earlier_drops: Option<u64>,
}

#[derive(Debug)]
enum Format {
    Pcap { endian: Endian, per_second: u128 },
    PcapNg(Section),
}

/// A part of a pcapng file.
#[derive(Debug)]
struct Section {
    endian: Endian,
    interfaces: Vec<NgInterface>,
}

#[derive(Debug)]
struct NgInterface {
    link_type: u16,
    snap_length: u32,
    per_second: u128,
    /// Seconds to add to times.
    offset: i64,
    dropped: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Big,
    Little,
}

impl Endian {
    const fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes(bytes),
            Self::Little => u16::from_le_bytes(bytes),
        }
    }

    const fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Big => u32::from_be_bytes(bytes),
            Self::Little => u32::from_le_bytes(bytes),
        }
    }

    const fn u64(self, bytes: [u8; 8]) -> u64 {
        match self {
            Self::Big => u64::from_be_bytes(bytes),
            Self::Little => u64::from_le_bytes(bytes),
        }
    }
}

/// Reads numbers in a file's byte order.
#[derive(Debug, Clone, Copy)]
struct Fields<'a> {
    reader: Reader<'a>,
    endian: Endian,
}

impl<'a> Fields<'a> {
    const fn new(bytes: &'a [u8], endian: Endian) -> Self {
        Self {
            reader: Reader::new(bytes),
            endian,
        }
    }

    fn u16(&mut self) -> Option<u16> {
        self.reader.array().map(|bytes| self.endian.u16(bytes))
    }

    fn u32(&mut self) -> Option<u32> {
        self.reader.array().map(|bytes| self.endian.u32(bytes))
    }

    fn u64(&mut self) -> Option<u64> {
        self.reader.array().map(|bytes| self.endian.u64(bytes))
    }

    /// A 64-bit number whose halves are in the order of the upper one first.
    fn split_u64(&mut self) -> Option<u64> {
        Some(u64::from(self.u32()?) << 32 | u64::from(self.u32()?))
    }

    /// The options at the end of a pcapng block.
    fn options(mut self) -> impl Iterator<Item = (u16, &'a [u8])> {
        std::iter::from_fn(move || {
            let code = self.u16()?;
            let length = self.u16()?;
            let value = self.reader.bytes(usize::from(length))?;
            // The padding of the last one can be missing.
            let padding = usize::from(length.wrapping_neg() % 4);
            let _ = self.reader.bytes(padding);
            (code != 0).then_some((code, value))
        })
    }
}

/// A frame whose data is the first part of a buffer that starts at `start`.
struct Found {
    time: SystemTime,
    start: usize,
    length: usize,
    original_len: usize,
}

impl CaptureFile<BufReader<File>> {
    /// Opens a file.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, or is not a capture.
    pub fn open(path: &Path) -> Result<Self> {
        let name = path.display().to_string();
        let file = File::open(path).map_err(|source| Error::File {
            what: "read",
            path: name.clone(),
            source,
        })?;
        Self::new(BufReader::new(file), name)
    }
}

impl<R: Read> CaptureFile<R> {
    /// Reads from `input`. `path` is for messages.
    ///
    /// # Errors
    ///
    /// When `input` cannot be read, or is not a capture.
    pub fn new(input: R, path: impl Into<String>) -> Result<Self> {
        let mut file = Self {
            input,
            path: path.into(),
            format: Format::PcapNg(Section {
                endian: Endian::Little,
                interfaces: Vec::new(),
            }),
            buffer: Vec::new(),
            frames: 0,
            last_time: UNIX_EPOCH,
            earlier_drops: None,
        };
        file.read_header()?;
        Ok(file)
    }

    /// The next frame, or `None` at the end.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, is cut off, or is damaged.
    pub fn next_frame(&mut self) -> Result<Option<Frame<'_>>> {
        let found = match &self.format {
            Format::Pcap { endian, per_second } => {
                let (endian, per_second) = (*endian, *per_second);
                self.next_pcap(endian, per_second)?
            }
            Format::PcapNg(_) => self.next_pcap_ng()?,
        };
        let Some(found) = found else {
            return Ok(None);
        };
        self.frames += 1;
        self.last_time = found.time;
        let data = self
            .buffer
            .get(found.start..)
            .and_then(|data| data.get(..found.length))
            .unwrap_or_default();
        Ok(Some(Frame {
            time: found.time,
            data,
            original_len: found.original_len,
        }))
    }

    /// How many frames the program that captured lost, if the file says so.
    #[must_use]
    pub fn dropped(&self) -> Option<u64> {
        let interfaces = match &self.format {
            Format::Pcap { .. } => &[][..],
            Format::PcapNg(section) => &section.interfaces,
        };
        interfaces
            .iter()
            .filter_map(|interface| interface.dropped)
            .chain(self.earlier_drops)
            .reduce(u64::saturating_add)
    }

    fn read_header(&mut self) -> Result<()> {
        let mut magic = [0; 4];
        if self.fill(&mut magic)? != magic.len() {
            return Err(self.not_a_capture("it is too short"));
        }
        let (endian, per_second) = match magic {
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, 1_000_000),
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, 1_000_000),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, NANOSECONDS),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, NANOSECONDS),
            [0x0a, 0x0d, 0x0d, 0x0a] => return self.read_section(),
            _ => return Err(self.not_a_capture("it is neither pcap nor pcapng")),
        };
        // The version, two unused numbers, and the snap length.
        let mut rest = [0; 20];
        if self.fill(&mut rest)? != rest.len() {
            return Err(self.not_a_capture("it is too short"));
        }
        let [.., a, b, c, d] = rest;
        // The upper half has flags.
        let [link_type, _] = match endian {
            Endian::Big => [[c, d], [a, b]],
            Endian::Little => [[a, b], [c, d]],
        };
        let link_type = endian.u16(link_type);
        if link_type != ETHERNET {
            return Err(self.link_type(link_type));
        }
        self.format = Format::Pcap { endian, per_second };
        Ok(())
    }

    fn next_pcap(&mut self, endian: Endian, per_second: u128) -> Result<Option<Found>> {
        let mut header = [0; 16];
        match self.fill(&mut header)? {
            0 => return Ok(None),
            16 => {}
            _ => return Err(self.truncated()),
        }
        let mut fields = Fields::new(&header, endian);
        let mut read = || Some((fields.u32()?, fields.u32()?, fields.u32()?, fields.u32()?));
        let Some((seconds, fraction, length, original_len)) = read() else {
            return Err(self.truncated());
        };
        if length > LONGEST_FRAME {
            return Err(self.damaged("a frame is too long"));
        }
        self.read_body(length)?;
        let ticks = u128::from(seconds) * per_second + u128::from(fraction);
        let time = time(ticks, per_second, 0).ok_or_else(|| self.damaged("a time is wrong"))?;
        Ok(Some(Found {
            time,
            start: 0,
            length: self.buffer.len(),
            original_len: size(original_len).max(self.buffer.len()),
        }))
    }

    fn next_pcap_ng(&mut self) -> Result<Option<Found>> {
        loop {
            let mut kind = [0; 4];
            match self.fill(&mut kind)? {
                0 => return Ok(None),
                4 => {}
                _ => return Err(self.truncated()),
            }
            if kind == [0x0a, 0x0d, 0x0d, 0x0a] {
                self.read_section()?;
                continue;
            }
            let Format::PcapNg(section) = &self.format else {
                return Ok(None);
            };
            let endian = section.endian;
            let mut length = [0; 4];
            if self.fill(&mut length)? != length.len() {
                return Err(self.truncated());
            }
            let length = endian.u32(length);
            // The type, the length, and the length again.
            let Some(body) = length.checked_sub(12).filter(|body| body % 4 == 0) else {
                return Err(self.damaged("the length of a block is wrong"));
            };
            let kind = endian.u32(kind);
            if !matches!(kind, 1 | 2 | 3 | 5 | 6) {
                self.skip(u64::from(body) + 4)?;
                continue;
            }
            if body > LONGEST_BLOCK {
                return Err(self.damaged("a block is too long"));
            }
            self.read_body(body)?;
            let mut again = [0; 4];
            if self.fill(&mut again)? != again.len() {
                return Err(self.truncated());
            }
            if endian.u32(again) != length {
                return Err(self.damaged("the lengths of a block differ"));
            }
            let found = match kind {
                1 => self.read_interface().map(|()| None),
                5 => self.read_statistics().map(|()| None),
                kind => self.read_packet(kind).map(Some),
            };
            match found {
                Ok(None) => {}
                Ok(found) => return Ok(found),
                Err(Wrong::LinkType(number)) => return Err(self.link_type(number)),
                Err(Wrong::Block(what)) => return Err(self.damaged(what)),
            }
        }
    }

    /// Reads the rest of the block that starts a section.
    fn read_section(&mut self) -> Result<()> {
        let mut head = [0; 8];
        if self.fill(&mut head)? != head.len() {
            return Err(self.truncated());
        }
        let [l0, l1, l2, l3, magic @ ..] = head;
        let endian = match magic {
            [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
            [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
            _ => return Err(self.damaged("the byte order of a section is not known")),
        };
        let length = endian.u32([l0, l1, l2, l3]);
        // The version, the section's length, and the length again are the least that has to follow.
        let rest = length.checked_sub(12).filter(|rest| rest % 4 == 0);
        let Some(rest) = rest.filter(|rest| *rest >= 16) else {
            return Err(self.damaged("the length of a section's header is wrong"));
        };
        self.skip(u64::from(rest))?;
        self.earlier_drops = self.dropped();
        self.format = Format::PcapNg(Section {
            endian,
            interfaces: Vec::new(),
        });
        Ok(())
    }

    /// Reads the block in the buffer, which describes an interface.
    fn read_interface(&mut self) -> Result<(), Wrong> {
        let Format::PcapNg(section) = &mut self.format else {
            return Ok(());
        };
        let mut fields = Fields::new(&self.buffer, section.endian);
        let mut read = || Some((fields.u16()?, fields.u16()?, fields.u32()?));
        let (link_type, _, snap_length) =
            read().ok_or(Wrong::Block("an interface's description is too short"))?;
        let mut interface = NgInterface {
            link_type,
            snap_length,
            per_second: 1_000_000,
            offset: 0,
            dropped: None,
        };
        for (code, value) in fields.options() {
            match (code, value) {
                (9, &[resolution]) => {
                    let exponent = u32::from(resolution & 0x7f);
                    let base: u128 = if resolution & 0x80 != 0 { 2 } else { 10 };
                    interface.per_second = base
                        .checked_pow(exponent)
                        .filter(|per_second| per_second.checked_mul(NANOSECONDS).is_some())
                        .ok_or(Wrong::Block("the resolution of times is wrong"))?;
                }
                (14, value) => {
                    if let Ok(offset) = value.try_into() {
                        interface.offset = section.endian.u64(offset).cast_signed();
                    }
                }
                _ => {}
            }
        }
        section.interfaces.push(interface);
        Ok(())
    }

    /// Reads the block in the buffer, which has an interface's statistics up to that time.
    fn read_statistics(&mut self) -> Result<(), Wrong> {
        let Format::PcapNg(section) = &mut self.format else {
            return Ok(());
        };
        let mut fields = Fields::new(&self.buffer, section.endian);
        let mut read = || Some((fields.u32()?, fields.u64()?));
        let (index, _) = read().ok_or(Wrong::Block("statistics are too short"))?;
        let interface = usize::try_from(index)
            .ok()
            .and_then(|index| section.interfaces.get_mut(index))
            .ok_or(Wrong::Block("there are statistics of an unknown interface"))?;
        // Dropped by the interface, and by the system.
        let dropped = fields
            .options()
            .filter(|(code, _)| matches!(code, 5 | 7))
            .filter_map(|(_, value)| value.try_into().ok())
            .map(|value| section.endian.u64(value))
            .reduce(u64::saturating_add);
        // The numbers are those since the start, so the last ones count.
        interface.dropped = dropped.or(interface.dropped);
        Ok(())
    }

    /// Reads the block in the buffer, which has a frame.
    fn read_packet(&self, kind: u32) -> Result<Found, Wrong> {
        let Format::PcapNg(section) = &self.format else {
            return Err(Wrong::Block("there is no section"));
        };
        let mut fields = Fields::new(&self.buffer, section.endian);
        let too_short = Wrong::Block("a frame's block is too short");
        let mut read = || match kind {
            // Simple packet blocks have the original length, and nothing else.
            3 => Some((0, None, None, fields.u32()?)),
            // Obsolete packet blocks have a count of drops.
            2 => {
                let interface = u32::from(fields.u16()?);
                let _dropped = fields.u16()?;
                let ticks = fields.split_u64()?;
                Some((interface, Some(ticks), Some(fields.u32()?), fields.u32()?))
            }
            _ => {
                let interface = fields.u32()?;
                let ticks = fields.split_u64()?;
                Some((interface, Some(ticks), Some(fields.u32()?), fields.u32()?))
            }
        };
        let (interface, ticks, length, original_len) = read().ok_or(too_short)?;
        let interface = usize::try_from(interface)
            .ok()
            .and_then(|index| section.interfaces.get(index))
            .ok_or(Wrong::Block("there is a frame of an unknown interface"))?;
        if interface.link_type != ETHERNET {
            return Err(Wrong::LinkType(interface.link_type));
        }
        let available = fields.reader.rest().len();
        let length = match length {
            Some(length) => size(length),
            // There is padding behind it.
            None => {
                let limit = match interface.snap_length {
                    0 => u32::MAX,
                    limit => limit,
                };
                size(original_len.min(limit)).min(available)
            }
        };
        if length > available {
            return Err(too_short);
        }
        let time = match ticks {
            Some(ticks) => time(u128::from(ticks), interface.per_second, interface.offset)
                .ok_or(Wrong::Block("a time is wrong"))?,
            None => self.last_time,
        };
        Ok(Found {
            time,
            start: self.buffer.len() - available,
            length,
            original_len: size(original_len).max(length),
        })
    }

    /// Fills the buffer with `length` bytes.
    fn read_body(&mut self, length: u32) -> Result<()> {
        self.buffer.clear();
        let read = (&mut self.input)
            .take(u64::from(length))
            .read_to_end(&mut self.buffer)
            .map_err(|source| self.unreadable(source))?;
        if read < size(length) {
            return Err(self.truncated());
        }
        Ok(())
    }

    fn skip(&mut self, length: u64) -> Result<()> {
        let skipped = io::copy(&mut (&mut self.input).take(length), &mut io::sink())
            .map_err(|source| self.unreadable(source))?;
        if skipped < length {
            return Err(self.truncated());
        }
        Ok(())
    }

    /// Reads until `out` is full or the input ends. Returns how many bytes there were.
    fn fill(&mut self, out: &mut [u8]) -> Result<usize> {
        let mut filled = 0;
        while let Some(rest) = out.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            match self.input.read(rest) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(source) => return Err(self.unreadable(source)),
            }
        }
        Ok(filled)
    }

    fn unreadable(&self, source: io::Error) -> Error {
        Error::File {
            what: "read",
            path: self.path.clone(),
            source,
        }
    }

    fn not_a_capture(&self, what: &'static str) -> Error {
        Error::NotACapture {
            path: self.path.clone(),
            what,
        }
    }

    fn link_type(&self, number: u16) -> Error {
        Error::LinkType {
            path: self.path.clone(),
            number,
        }
    }

    fn truncated(&self) -> Error {
        Error::Truncated {
            path: self.path.clone(),
            frames: self.frames,
        }
    }

    fn damaged(&self, what: &'static str) -> Error {
        Error::Damaged {
            path: self.path.clone(),
            frames: self.frames,
            what,
        }
    }
}

/// What is wrong with a block.
#[derive(Debug, Clone, Copy)]
enum Wrong {
    LinkType(u16),
    Block(&'static str),
}

const fn size(length: u32) -> usize {
    // There are no computers with smaller sizes that run this.
    length as usize
}

/// The time that is `ticks` after 1970, plus some seconds.
fn time(ticks: u128, per_second: u128, offset: i64) -> Option<SystemTime> {
    let seconds = i128::try_from(ticks / per_second).ok()? + i128::from(offset);
    let nanoseconds = u32::try_from(ticks % per_second * NANOSECONDS / per_second).ok()?;
    let since = Duration::new(u64::try_from(seconds).ok()?, nanoseconds);
    UNIX_EPOCH.checked_add(since)
}

/// Writes frames to a new capture file, in the classic format with nanoseconds.
#[derive(Debug)]
pub struct CaptureWriter<W: Write> {
    output: W,
    path: String,
}

impl CaptureWriter<BufWriter<File>> {
    /// Creates a file that only its owner can read. Captures are private.
    ///
    /// # Errors
    ///
    /// When the file exists, or cannot be created.
    pub fn create(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let name = path.display().to_string();
        let file = options.open(path).map_err(|source| Error::File {
            what: "create",
            path: name.clone(),
            source,
        })?;
        Self::new(BufWriter::new(file), name)
    }
}

impl<W: Write> CaptureWriter<W> {
    /// Writes to `output`. `path` is for messages.
    ///
    /// # Errors
    ///
    /// When `output` cannot be written to.
    pub fn new(output: W, path: impl Into<String>) -> Result<Self> {
        let mut writer = Self {
            output,
            path: path.into(),
        };
        let mut header = Vec::new();
        // The format, its version 2.4, two unused numbers, the longest frame, and the link type.
        header.extend(0xa1b2_3c4d_u32.to_le_bytes());
        header.extend(2_u16.to_le_bytes());
        header.extend(4_u16.to_le_bytes());
        for number in [0, 0, LONGEST_FRAME, u32::from(ETHERNET)] {
            header.extend(number.to_le_bytes());
        }
        writer.write_all(&header)?;
        Ok(writer)
    }

    /// Adds a frame.
    ///
    /// # Errors
    ///
    /// When the file cannot be written to.
    pub fn write(&mut self, frame: &Frame<'_>) -> Result<()> {
        let data = frame.data.get(..size(LONGEST_FRAME)).unwrap_or(frame.data);
        let since = frame.time.duration_since(UNIX_EPOCH).unwrap_or_default();
        let number = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
        let mut header = Vec::with_capacity(16);
        for value in [
            // Good until the year 2106, like the format itself.
            u32::try_from(since.as_secs()).unwrap_or(u32::MAX),
            since.subsec_nanos(),
            number(data.len()),
            number(frame.original_len),
        ] {
            header.extend(value.to_le_bytes());
        }
        self.write_all(&header)?;
        self.write_all(data)
    }

    /// Writes what was kept back. Errors are lost without a call to this.
    ///
    /// # Errors
    ///
    /// When the file cannot be written to.
    pub fn finish(mut self) -> Result<()> {
        self.output.flush().map_err(|source| Error::File {
            what: "write",
            path: self.path.clone(),
            source,
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.output.write_all(bytes).map_err(|source| Error::File {
            what: "write",
            path: self.path.clone(),
            source,
        })
    }
}
