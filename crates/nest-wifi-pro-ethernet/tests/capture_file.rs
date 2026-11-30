//! Reading and writing capture files.

mod support;

use std::io::{self, Read};
use std::time::{Duration, UNIX_EPOCH};

use nest_wifi_pro_ethernet::{CaptureFile, CaptureWriter, Error, Frame, Result};
use support::{Bpdu, call, frame, time};

/// Reads numbers in both byte orders.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Endian {
    Big,
    Little,
}

impl Endian {
    fn u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }

    fn u32(self, value: u32) -> [u8; 4] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }

    fn u64(self, value: u64) -> [u8; 8] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }
}

const BOTH: [Endian; 2] = [Endian::Big, Endian::Little];

/// A classic file with two frames of 60 and 20 bytes, the second of which was cut.
fn classic(endian: Endian, magic: u32, link_type: u32) -> Vec<u8> {
    let mut file = endian.u32(magic).to_vec();
    file.extend(endian.u16(2));
    file.extend(endian.u16(4));
    for value in [0, 0, 262_144, link_type] {
        file.extend(endian.u32(value));
    }
    for (number, length, original) in [(1, 60_u8, 60), (2, 20, 1514)] {
        for value in [1_700_000_000, number, u32::from(length), original] {
            file.extend(endian.u32(value));
        }
        file.extend(vec![length; usize::from(length)]);
    }
    file
}

fn block(endian: Endian, kind: u32, body: &[u8]) -> Vec<u8> {
    let mut padded = body.to_vec();
    padded.resize(body.len().next_multiple_of(4), 0);
    let length = endian.u32(u32::try_from(padded.len() + 12).unwrap());
    let mut block = endian.u32(kind).to_vec();
    block.extend(length);
    block.extend(padded);
    block.extend(length);
    block
}

fn section(endian: Endian) -> Vec<u8> {
    let mut body = endian.u32(0x1a2b_3c4d).to_vec();
    body.extend(endian.u16(1));
    body.extend(endian.u16(0));
    body.extend(endian.u64(u64::MAX));
    // A comment.
    body.extend(endian.u16(1));
    body.extend(endian.u16(5));
    body.extend(b"hello\0\0\0");
    body.extend([0; 4]);
    block(endian, 0x0a0d_0d0a, &body)
}

fn interface(endian: Endian, link_type: u16, options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = endian.u16(link_type).to_vec();
    body.extend(endian.u16(0));
    body.extend(endian.u32(0));
    for (code, value) in options {
        body.extend(endian.u16(*code));
        body.extend(endian.u16(u16::try_from(value.len()).unwrap()));
        body.extend(*value);
        body.resize(body.len().next_multiple_of(4), 0);
    }
    body.extend([0; 4]);
    block(endian, 1, &body)
}

/// An enhanced packet block.
fn packet(endian: Endian, interface: u32, ticks: u64, data: &[u8], original: u32) -> Vec<u8> {
    let mut body = endian.u32(interface).to_vec();
    body.extend(endian.u32((ticks >> 32) as u32));
    body.extend(endian.u32(ticks as u32));
    body.extend(endian.u32(u32::try_from(data.len()).unwrap()));
    body.extend(endian.u32(original));
    body.extend(data);
    block(endian, 6, &body)
}

fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

/// A frame of a file: its time since 1970, its data, and its original length.
type Found = (Duration, Vec<u8>, usize);

fn read(file: &[u8]) -> (Vec<Found>, Result<Option<u64>>) {
    let mut frames = Vec::new();
    let mut file = match CaptureFile::new(file, "test") {
        Ok(file) => file,
        Err(error) => return (frames, Err(error)),
    };
    loop {
        match file.next_frame() {
            Ok(Some(frame)) => {
                let time = frame.time.duration_since(UNIX_EPOCH).unwrap();
                frames.push((time, frame.data.to_vec(), frame.original_len));
            }
            Ok(None) => return (frames, Ok(file.dropped())),
            Err(error) => return (frames, Err(error)),
        }
    }
}

#[track_caller]
fn frames(file: &[u8]) -> Vec<Found> {
    let (frames, end) = read(file);
    end.unwrap();
    frames
}

fn error(file: &[u8]) -> (usize, Error) {
    let (frames, end) = read(file);
    (frames.len(), end.unwrap_err())
}

#[test]
fn classic_files_of_both_byte_orders_and_resolutions_are_read() {
    for endian in BOTH {
        for (magic, nanoseconds) in [(0xa1b2_c3d4, 1000), (0xa1b2_3c4d, 1)] {
            let found = frames(&classic(endian, magic, 1));
            let at = |number: u32| Duration::new(1_700_000_000, number * nanoseconds);
            assert_eq!(
                found,
                [(at(1), vec![60; 60], 60), (at(2), vec![20; 20], 1514),]
            );
        }
    }
}

#[test]
fn flags_next_to_the_link_type_are_left_out() {
    for endian in BOTH {
        let file = classic(endian, 0xa1b2_c3d4, 0x1400_0001);
        assert_eq!(frames(&file).len(), 2);
    }
}

#[test]
fn other_link_types_are_refused() {
    for endian in BOTH {
        // Linux cooked captures, such as those of all interfaces.
        let (_, found) = error(&classic(endian, 0xa1b2_c3d4, 113));
        assert!(
            matches!(found, Error::LinkType { number: 113, .. }),
            "{found:?}"
        );
        let file = join(&[
            section(endian),
            interface(endian, 1, &[]),
            interface(endian, 113, &[]),
            packet(endian, 0, 0, &[1; 60], 60),
            packet(endian, 1, 0, &[1; 60], 60),
        ]);
        let (count, found) = error(&file);
        assert!(
            matches!(found, Error::LinkType { number: 113, .. }),
            "{found:?}"
        );
        assert_eq!(count, 1);
    }
}

#[test]
fn other_files_are_refused() {
    for file in [&b""[..], b"abc", b"GET / HTTP/1.1\r\n", &[0; 100]] {
        let (_, found) = error(file);
        assert!(matches!(found, Error::NotACapture { .. }), "{found:?}");
    }
    let error = CaptureFile::open("/nonexistent/x.pcap".as_ref()).unwrap_err();
    assert!(matches!(error, Error::File { what: "read", .. }));
}

#[test]
fn files_that_end_early_say_how_many_frames_there_were() {
    let file = classic(Endian::Little, 0xa1b2_c3d4, 1);
    let (first, second) = (24 + 16 + 60, file.len());
    for length in 0..file.len() {
        let (count, end) = read(&file[..length]);
        match length {
            0..24 => assert!(matches!(end, Err(Error::NotACapture { .. })), "{length}"),
            24 => assert!(matches!(end, Ok(None))),
            _ if length == first => assert!(matches!(end, Ok(None))),
            _ => {
                let expected = u64::from(length > first);
                assert!(
                    matches!(end, Err(Error::Truncated { frames, .. }) if frames == expected),
                    "{length}: {end:?}"
                );
            }
        }
        assert_eq!(count.len(), usize::from(length >= first));
    }
    assert_eq!(frames(&file[..second]).len(), 2);
}

#[test]
fn absurd_lengths_are_not_believed() {
    let mut file = classic(Endian::Little, 0xa1b2_c3d4, 1);
    file[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    let (count, found) = error(&file);
    assert_eq!(count, 0);
    assert!(
        matches!(found, Error::Damaged { frames: 0, .. }),
        "{found:?}"
    );
    // Longer than the file, but not absurd.
    file[32..36].copy_from_slice(&200_000_u32.to_le_bytes());
    assert!(matches!(error(&file).1, Error::Truncated { .. }));
}

#[test]
fn original_lengths_are_not_shorter_than_the_data() {
    let mut file = classic(Endian::Little, 0xa1b2_c3d4, 1);
    file[36..40].copy_from_slice(&10_u32.to_le_bytes());
    assert_eq!(frames(&file)[0].2, 60);
}

#[test]
fn pcapng_files_of_both_byte_orders_are_read() {
    for endian in BOTH {
        let file = join(&[
            section(endian),
            // Microseconds, nanoseconds with an offset, and units of 1/1024 s.
            interface(endian, 1, &[(2, b"eth9")]),
            interface(endian, 1, &[(9, &[9]), (14, &endian.u64(1000))]),
            interface(endian, 1, &[(9, &[0x8a])]),
            // Names, which are not read.
            block(endian, 4, &[1; 33]),
            packet(endian, 0, 1_700_000_000_000_001, &[1; 60], 60),
            packet(endian, 1, 1_700_000_000_000_000_001, &[2; 61], 1514),
            packet(endian, 2, 1_700_000_000 * 1024 + 512, &[3; 62], 62),
        ]);
        let found = frames(&file);
        let at = Duration::new;
        assert_eq!(
            found,
            [
                (at(1_700_000_000, 1000), vec![1; 60], 60),
                (at(1_700_001_000, 1), vec![2; 61], 1514),
                (at(1_700_000_000, 500_000_000), vec![3; 62], 62),
            ]
        );
    }
}

#[test]
fn old_and_simple_blocks_of_pcapng_files_are_read() {
    for endian in BOTH {
        let mut old = endian.u16(0).to_vec();
        old.extend(endian.u16(3));
        let ticks: u64 = 1_700_000_000_000_000;
        old.extend(endian.u32((ticks >> 32) as u32));
        old.extend(endian.u32(ticks as u32));
        old.extend(endian.u32(60));
        old.extend(endian.u32(60));
        old.extend([4; 60]);
        let mut simple = endian.u32(61).to_vec();
        simple.extend([5; 61]);
        let file = join(&[
            section(endian),
            interface(endian, 1, &[]),
            block(endian, 2, &old),
            block(endian, 3, &simple),
        ]);
        let time = Duration::from_secs(1_700_000_000);
        // The time of a simple block is not known, and that of the frame before is close.
        let expected = [(time, vec![4; 60], 60), (time, vec![5; 61], 61)];
        assert_eq!(frames(&file), expected);
    }
}

#[test]
fn sections_have_byte_orders_and_interfaces_of_their_own() {
    let part = |endian| {
        join(&[
            section(endian),
            interface(endian, 1, &[]),
            packet(endian, 0, 1, &[1; 60], 60),
        ])
    };
    let file = join(&[part(Endian::Big), part(Endian::Little)]);
    assert_eq!(frames(&file).len(), 2);
    let file = join(&[
        part(Endian::Big),
        section(Endian::Big),
        packet(Endian::Big, 0, 1, &[1; 60], 60),
    ]);
    let (count, found) = error(&file);
    assert_eq!(count, 1);
    assert!(found.to_string().contains("unknown interface"), "{found}");
}

#[test]
fn pcapng_files_say_what_got_lost() {
    let endian = Endian::Little;
    let statistics = |interface: u32, dropped: &[(u16, u64)]| {
        let mut body = endian.u32(interface).to_vec();
        body.extend([0; 8]);
        for (code, value) in dropped {
            body.extend(endian.u16(*code));
            body.extend(endian.u16(8));
            body.extend(endian.u64(*value));
        }
        block(endian, 5, &body)
    };
    let start = join(&[
        section(endian),
        interface(endian, 1, &[]),
        interface(endian, 1, &[]),
    ]);
    let dropped = |blocks: &[Vec<u8>]| {
        let (_, end) = read(&join(&[start.clone(), blocks.concat()]));
        end.unwrap()
    };
    assert_eq!(dropped(&[]), None);
    assert_eq!(dropped(&[statistics(0, &[])]), None);
    assert_eq!(dropped(&[statistics(0, &[(4, 99), (5, 0)])]), Some(0));
    // The last numbers of each interface count.
    assert_eq!(
        dropped(&[
            statistics(0, &[(5, 1)]),
            statistics(1, &[(7, 5)]),
            statistics(0, &[(5, 2), (7, 10)]),
        ]),
        Some(17)
    );
    // So do those of each section.
    assert_eq!(
        dropped(&[
            statistics(0, &[(5, 1)]),
            start.clone(),
            statistics(1, &[(5, 2)])
        ]),
        Some(3)
    );
    assert_eq!(
        dropped(&[statistics(0, &[(5, u64::MAX), (7, 1)])]),
        Some(u64::MAX)
    );
}

#[test]
fn damaged_pcapng_files_do_no_harm() {
    let endian = Endian::Little;
    let file = join(&[
        section(endian),
        interface(endian, 1, &[(9, &[6]), (14, &endian.u64(0))]),
        block(endian, 4, &[1; 33]),
        packet(endian, 0, 1_700_000_000_000_001, &[1; 60], 60),
        packet(endian, 0, 1_700_000_000_000_002, &[2; 61], 1514),
    ]);
    assert_eq!(frames(&file).len(), 2);
    for length in 0..file.len() {
        let (found, end) = read(&file[..length]);
        assert!(found.len() < 2, "{length}");
        // Files can end between blocks.
        if end.is_ok() {
            assert!(length.is_multiple_of(4));
        }
    }
    for offset in 0..file.len() {
        for value in [0, 1, 4, 0x7f, 0x80, 0xff] {
            let mut changed = file.clone();
            changed[offset] = value;
            let (found, _) = read(&changed);
            assert!(found.len() <= 2, "{offset}");
        }
    }
    let with_interface = |options: &[(u16, &[u8])], ticks| {
        let blocks = [
            section(endian),
            interface(endian, 1, options),
            packet(endian, 0, ticks, &[1; 60], 60),
        ];
        error(&join(&blocks)).1.to_string()
    };
    // Powers that are too large, and times before 1970.
    for resolution in [39, 0x7f, 0xff] {
        let text = with_interface(&[(9, &[resolution])], 0);
        assert!(text.contains("resolution"), "{text}");
    }
    let before = endian.u64((-5_i64).cast_unsigned());
    let text = with_interface(&[(14, &before)], 0);
    assert!(text.contains("time is wrong"), "{text}");
    // The lengths at both ends of a block.
    let mut lengths = join(&[section(endian), interface(endian, 1, &[])]);
    let last = lengths.len() - 4;
    lengths[last] ^= 4;
    assert!(error(&lengths).1.to_string().contains("differ"));
}

#[test]
fn what_is_written_can_be_read() {
    let mut file = Vec::new();
    let mut writer = CaptureWriter::new(&mut file, "test").unwrap();
    let (bpdu, audio) = (Bpdu::GOOD.frame(), call(support::PHONE));
    writer.write(&frame(0.25, &bpdu)).unwrap();
    writer
        .write(&Frame {
            time: time(1.0) + Duration::from_nanos(7),
            data: &audio[..50],
            original_len: audio.len(),
        })
        .unwrap();
    writer.finish().unwrap();
    let since = |time: std::time::SystemTime| time.duration_since(UNIX_EPOCH).unwrap();
    assert_eq!(
        frames(&file),
        [
            (since(time(0.25)), bpdu.clone(), bpdu.len()),
            (
                since(time(1.0) + Duration::from_nanos(7)),
                audio[..50].to_vec(),
                audio.len()
            ),
        ]
    );
}

#[test]
fn new_files_are_private_and_old_ones_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.pcap");
    CaptureWriter::create(&path).unwrap().finish().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let error = CaptureWriter::create(&path).unwrap_err();
    assert!(matches!(error, Error::File { what: "create", .. }));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 24);
}

/// Returns one byte at a time, with errors in between.
struct Slow<'a>(&'a [u8], bool);

impl Read for Slow<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.1 = !self.1;
        if self.1 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let count = self.0.len().min(1).min(out.len());
        out[..count].copy_from_slice(&self.0[..count]);
        self.0 = &self.0[count..];
        Ok(count)
    }
}

#[test]
fn input_can_come_in_pieces() {
    let classic = classic(Endian::Big, 0xa1b2_c3d4, 1);
    let mut file = CaptureFile::new(Slow(&classic, false), "test").unwrap();
    for length in [60, 20] {
        assert_eq!(file.next_frame().unwrap().unwrap().data.len(), length);
    }
    assert!(file.next_frame().unwrap().is_none());
}
