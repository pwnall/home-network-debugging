//! Files with firmware that are made up, in the format of TRENDnet's. There is nothing of TRENDnet in them.
//!
//! The unit tests of the library and the tests with the fake switch use them.

#![allow(dead_code)]

use std::collections::BTreeSet;

use sha1::Sha1;
use sha2::{Digest, Sha256};

/// 4 March 2027, 05:06.
pub const KERNEL_TIME: u32 = 1_804_136_760;

/// What the switch shows for that time.
pub const KERNEL_CREATED: &str = "2027/3/4_05:06";

const BLOCK: usize = 512;

/// A file in the archive.
#[derive(Debug, Clone)]
pub struct Member {
    pub path: String,
    pub contents: Vec<u8>,
    /// What it is a link to, if it is one.
    pub link: String,
    /// Another text than usual for the size.
    pub size: Option<String>,
}

impl Member {
    pub fn new(name: &str, contents: &[u8]) -> Self {
        Self {
            path: format!("image/{name}"),
            contents: contents.to_vec(),
            link: String::new(),
            size: None,
        }
    }

    /// One with another one in it. Programs for archives see that one if they take the size of this one for 0.
    pub fn hiding(name: &str, hidden: &Self, rest: &[u8]) -> Self {
        let mut header = [0; BLOCK];
        header[..hidden.path.len()].copy_from_slice(hidden.path.as_bytes());
        header[100..108].copy_from_slice(b"0000755\0");
        let size = format!("{:011o}\0", hidden.contents.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar  \0");
        let mut contents = with_sum(header).to_vec();
        contents.extend_from_slice(&hidden.contents);
        contents.resize(contents.len().next_multiple_of(BLOCK), 0);
        contents.extend_from_slice(rest);
        Self {
            size: Some(format!("\0\0{:09o}\0", contents.len())),
            ..Self::new(name, &contents)
        }
    }

    pub fn name(&self) -> &str {
        self.path.strip_prefix("image/").unwrap_or(&self.path)
    }
}

/// A file with firmware.
#[derive(Debug, Clone)]
pub struct Firmware {
    pub name: String,
    pub numbers: [u8; 4],
    pub vendor: [u8; 8],
    pub unix_time: u32,
    pub kernel_name: String,
    pub kernel_time: u32,
    pub kernel_kind: [u8; 4],
    /// Where the kernel begins.
    pub kernel_entry: u32,
    /// What is in the kernel.
    pub kernel: Vec<u8>,
    /// What else there is. The kernel goes to where its empty entry is.
    pub members: Vec<Member>,
    /// What comes after the end of the archive.
    pub trailing: Vec<u8>,
}

impl Default for Firmware {
    fn default() -> Self {
        Self::version("1.00.17")
    }
}

impl Firmware {
    /// A good file with a version.
    pub fn version(version: &str) -> Self {
        let mut numbers = [0; 4];
        for (number, text) in numbers.iter_mut().zip(version.split('.')) {
            *number = text.parse().unwrap();
        }
        let script = |name| Member::new(name, format!("#!/bin/sh\n# made up: {name}\n").as_bytes());
        Self {
            name: format!("IMG-{version}-c1.9.99"),
            numbers,
            vendor: *b"senao\0\0\0",
            unix_time: KERNEL_TIME + 60,
            kernel_name: format!("IMG-{version} "),
            kernel_time: KERNEL_TIME,
            kernel_kind: [5, 5, 2, 3],
            kernel_entry: 0x8000_1000,
            kernel: packed(format!("made up kernel {version} ").repeat(100).as_bytes()),
            members: vec![
                Member::new("series_vmlinux.bix", b""),
                script("iss_nand_imageupgrade.sh"),
                script("iss_imageupgrade.sh"),
                script("iss_nand_imageupgrade_with_rescue.sh"),
                script("iss_imagecheck.sh"),
                Member::new(
                    "supportlist.txt",
                    b"TEG-7124WS MagicNumber 0x60520003 931X rescue 1,2,3\r\n\
                      TEG-3102WS MagicNumber 0x60520004 930X rescue 1,2,4\r\n\
                      TPE-3102WS MagicNumber 0x60520005 930X rescue 1,2,5\r\n\
                      TL2-F7120 MagicNumber 0x60521003 931X liteOS 1,2,6",
                ),
                Member::new(
                    "firmware_information.txt",
                    b"FW_VERSION=3.01.999\\nBOOT_VERSION=03.02.03\n",
                ),
            ],
            trailing: Vec::new(),
        }
    }

    pub fn member(&self, name: &str) -> &Member {
        let mut members = self.members.iter();
        members.find(|member| member.name() == name).unwrap()
    }

    pub fn member_mut(&mut self, name: &str) -> &mut Member {
        let mut members = self.members.iter_mut();
        members.find(|member| member.name() == name).unwrap()
    }

    /// The SHA-256 of what has to be looked at, as the scripts are not TRENDnet's.
    pub fn accepted(&self) -> BTreeSet<String> {
        self.members
            .iter()
            .filter(|member| !member.contents.is_empty())
            .map(|member| hex(&Sha256::digest(&member.contents)))
            .collect()
    }

    /// The kernel with its header.
    pub fn kernel_file(&self) -> Vec<u8> {
        let mut header = [0; 64];
        put(&mut header, 0x00, 0x9300_0000);
        put(&mut header, 0x08, self.kernel_time);
        put(&mut header, 0x0c, self.kernel.len() as u32);
        put(&mut header, 0x10, 0x8000_0000);
        put(&mut header, 0x14, self.kernel_entry);
        put(&mut header, 0x18, crc(!0, &self.kernel) ^ !0);
        header[0x1c..0x20].copy_from_slice(&self.kernel_kind);
        header[0x20..][..self.kernel_name.len()].copy_from_slice(self.kernel_name.as_bytes());
        let sum = crc(!0, &header) ^ !0;
        put(&mut header, 0x04, sum);
        [&header, &self.kernel[..]].concat()
    }

    fn archive(&self) -> Vec<u8> {
        let mut all = Vec::new();
        for member in &self.members {
            let kernel = self.kernel_file();
            let contents = match member.path.ends_with("image/series_vmlinux.bix") {
                true if member.contents.is_empty() => &kernel,
                _ => &member.contents,
            };
            let mut header = [0; BLOCK];
            header[..member.path.len()].copy_from_slice(member.path.as_bytes());
            header[100..108].copy_from_slice(b"0000755\0");
            header[108..116].copy_from_slice(b"0001000\0");
            header[116..124].copy_from_slice(b"0001000\0");
            let size = member.size.clone();
            let size = size.unwrap_or_else(|| format!("{:011o}\0", contents.len()));
            header[124..136].copy_from_slice(size.as_bytes());
            header[136..148].copy_from_slice(format!("{KERNEL_TIME:011o}\0").as_bytes());
            header[156] = if member.link.is_empty() { b'0' } else { b'2' };
            header[157..][..member.link.len()].copy_from_slice(member.link.as_bytes());
            header[257..265].copy_from_slice(b"ustar  \0");
            header[265..272].copy_from_slice(b"made-up");
            header[297..304].copy_from_slice(b"made-up");
            all.extend_from_slice(&with_sum(header));
            all.extend_from_slice(contents);
            all.resize(all.len().next_multiple_of(BLOCK), 0);
        }
        all.resize(all.len() + 2 * BLOCK, 0);
        if !self.trailing.is_empty() {
            all.extend_from_slice(&self.trailing);
            all.resize(all.len().next_multiple_of(BLOCK), 0);
        }
        all
    }

    /// The file for the switch.
    pub fn imag(&self) -> Vec<u8> {
        let archive = self.archive();
        let mut header = [0; 64];
        put(&mut header, 0x00, 0x0960_0001);
        put(&mut header, 0x08, self.unix_time);
        put(&mut header, 0x0c, archive.len() as u32);
        header[0x10..0x18].copy_from_slice(&self.vendor);
        put(&mut header, 0x18, crc(0, &archive));
        header[0x1c..0x20].copy_from_slice(&self.numbers);
        // The real one has anything behind the name as well.
        header[0x36..0x40].fill(7);
        header[0x20..][..self.name.len()].copy_from_slice(self.name.as_bytes());
        header[0x20 + self.name.len()] = 0;
        let sum = crc(0, &header);
        put(&mut header, 0x04, sum);
        [&header, &archive[..]].concat()
    }

    /// The name of the file for the switch.
    pub fn file_name(&self) -> String {
        let version = self.name.split('-').nth(1).unwrap();
        format!("TEG-3102WS_fw_v{version}.imag")
    }

    /// What TRENDnet's file says about its contents.
    pub fn history(&self) -> String {
        let version = self.name.split('-').nth(1).unwrap();
        format!(
            "Model: TPE-3102WS, TEG-3102WS\r\nHardware Version: v1.0R\r\n-----\r\nFirmware Version {version}\r\n\
             Release Date 04/2027\r\n\r\n- Made up\r\n-----\r\nFirmware Version: 1.00.06\r\n-Initial Release"
        )
    }

    /// A file like those that TRENDnet offers.
    pub fn package(&self) -> Vec<u8> {
        zip(
            &[
                (&self.file_name(), &self.imag()),
                (
                    "TRENDnet Firmware Release History.txt",
                    self.history().as_bytes(),
                ),
                ("Firmware Upgrade Procedure.pdf", b"made up"),
            ],
            true,
        )
    }
}

/// Adds its checksum to the header of an entry in an archive.
fn with_sum(mut header: [u8; BLOCK]) -> [u8; BLOCK] {
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

/// What begins as if it was packed with LZMA, and unpacked to 64 KiB.
pub fn packed(contents: &[u8]) -> Vec<u8> {
    let mut all = vec![0x5d];
    all.extend((1_u32 << 25).to_le_bytes());
    all.extend((64_u64 * 1024).to_le_bytes());
    all.push(0);
    all.extend_from_slice(contents);
    all
}

/// What TRENDnet would publish for a file.
pub fn sha1(data: &[u8]) -> String {
    hex(&Sha1::digest(data)).to_uppercase()
}

/// Packs files into a zip file.
pub fn zip(files: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
    let mut all = Vec::new();
    let mut list = Vec::new();
    for (name, contents) in files {
        let packed = match deflate {
            true => miniz_oxide::deflate::compress_to_vec(contents, 6),
            false => contents.to_vec(),
        };
        let mut common = Vec::new();
        let method: u16 = if deflate { 8 } else { 0 };
        for number in [20_u16, 0, method, 0, 0] {
            common.extend(number.to_le_bytes());
        }
        let sizes = [
            crc(!0, contents) ^ !0,
            packed.len() as u32,
            contents.len() as u32,
        ];
        common.extend(sizes.into_iter().flat_map(u32::to_le_bytes));
        common.extend((name.len() as u16).to_le_bytes());
        common.extend([0; 2]);
        let offset = all.len() as u32;
        all.extend(b"PK\x03\x04");
        all.extend(&common);
        all.extend(name.as_bytes());
        all.extend(&packed);
        list.extend(b"PK\x01\x02\x14\0");
        list.extend(&common);
        // A comment, the disk, and attributes.
        list.extend([0; 10]);
        list.extend(offset.to_le_bytes());
        list.extend(name.as_bytes());
    }
    let start = all.len() as u32;
    all.extend(&list);
    all.extend(b"PK\x05\x06\0\0\0\0");
    all.extend((files.len() as u16).to_le_bytes());
    all.extend((files.len() as u16).to_le_bytes());
    all.extend((list.len() as u32).to_le_bytes());
    all.extend(start.to_le_bytes());
    all.extend([0; 2]);
    all
}

fn put(header: &mut [u8], at: usize, number: u32) {
    header[at..at + 4].copy_from_slice(&number.to_be_bytes());
}

/// CRC-32 without any inversion, from its definition. The library has another implementation.
fn crc(start: u32, data: &[u8]) -> u32 {
    let table: Vec<u32> = (0..=255)
        .map(|index| {
            (0..8).fold(index, |value: u32, _| match value & 1 {
                0 => value >> 1,
                _ => (value >> 1) ^ 0xedb8_8320,
            })
        })
        .collect();
    data.iter().fold(start, |crc, &byte| {
        table[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8)
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
