//! The format of a file with firmware, whose name ends in `.imag`.
//!
//! This was worked out from TRENDnet's file with version 1.00.16. Nothing of it was tried on a switch.
//!
//! The file is a header of 64 bytes, and a tar archive. All numbers in the header have their most significant byte
//! first:
//!
//! | Offset | Bytes | Contents |
//! | ---: | ---: | :--- |
//! | 0x00 | 4 | `0x09600001`. The same for all models of the family |
//! | 0x04 | 4 | Checksum of the header, with zeros in place of itself |
//! | 0x08 | 4 | When it was made, in seconds since 1970 |
//! | 0x0c | 4 | The size of the archive |
//! | 0x10 | 8 | `senao` and zeros |
//! | 0x18 | 4 | Checksum of the archive |
//! | 0x1c | 4 | The three numbers of the version, and 0 |
//! | 0x20 | 32 | The name, such as `IMG-1.00.16-c1.9.71`, a zero, and anything |
//!
//! Both checksums are CRC-32 that begins with 0 and is not inverted at the end. The archive has plain files in the
//! directory `image`, without an entry for that:
//!
//! * `series_vmlinux.bix` is what is written to a partition: a header like that of U-Boot, with another magic number, and
//!   a kernel with all programs in it. Its two checksums are the usual CRC-32. The switch shows the name, the size and
//!   the time of this header for the partition. The time is in the zone of who made it.
//! * Four shell scripts. The switch runs some of them as root.
//! * `supportlist.txt` has the models that the file is for. The switch looks for its own model in it, so a file can
//!   claim to be for any model.
//! * `firmware_information.txt` has the version of the underlying software, which does not change with the version of
//!   the firmware, and the version of the boot loader that goes with it.
//!
//! A file can also have a boot loader, `930X_u-boot_rescue.bin`. The scripts then write that as well, whatever partition
//! was chosen, if the version in the script is newer. None of TRENDnet's files for this model has one.
//!
//! Others read the archive as well: the program in the switch that unpacks it. What that one finds must be what is looked
//! at here, so each entry has to be exactly as GNU tar writes it.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::crc::{crc32, plain_crc32};
use super::inspect::Checks;
use super::problem::{Problem, ProblemKind};
use super::version::Version;
use crate::clock::utc;
use crate::json::one_line;
use crate::tar;

/// A file has to be smaller. The switch's web page has the same limit, and a partition is as large.
pub const FILE_LIMIT: usize = 30 * 1024 * 1024;

/// The size of both headers.
const HEADER: usize = 64;

/// What the file begins with.
pub(crate) const MAGIC: u32 = 0x0960_0001;

/// Who made it.
const VENDOR: &[u8] = b"senao\0\0\0";

/// What the kernel begins with.
const KERNEL_MAGIC: u32 = 0x9300_0000;

/// Where the kernel goes in the memory.
const KERNEL_ADDRESS: u32 = 0x8000_0000;

/// Linux, for MIPS, a kernel, packed with LZMA.
const KERNEL_KIND: [u8; 4] = [5, 5, 2, 3];

/// The size of the header of what is packed with LZMA, and what it begins with.
const LZMA_HEADER: usize = 13;
const LZMA_PROPERTIES: u8 = 0x5d;

/// The sizes that the dictionary of LZMA can have. It is a power of two.
const LZMA_DICTIONARY: std::ops::RangeInclusive<u32> = 1 << 16..=1 << 28;

/// The smallest kernel with all programs in it, in bytes. TRENDnet's have 20 MB and more.
pub(super) const SMALLEST_KERNEL: usize = 10 * 1024 * 1024;

/// The largest one once it is unpacked. The switch has 512 MiB of memory.
const LARGEST_UNPACKED: u64 = 128 * 1024 * 1024;

/// The directory in the archive.
const DIRECTORY: &str = "image/";

const KERNEL: &str = "series_vmlinux.bix";
const MODELS: &str = "supportlist.txt";
const INFORMATION: &str = "firmware_information.txt";

/// What the list of models has for this one.
const THIS_MODEL: [&str; 5] = ["TEG-3102WS", "MagicNumber", "0x60520004", "930X", "rescue"];

/// The models in the list of version 1.00.16.
const KNOWN_MODELS: [&str; 4] = ["TEG-7124WS", "TEG-3102WS", "TPE-3102WS", "TL2-F7120"];

/// The boot loader that goes with version 1.00.16.
const BOOT_LOADER: &str = "03.02.03";

/// The scripts of version 1.00.16, with their SHA-256.
const SCRIPTS: [(&str, &str); 4] = [
    (
        "iss_nand_imageupgrade.sh",
        "0666dffef48b5292617d85dc9aece3373bf4c32d72dcca911761ce2fd970ab66",
    ),
    (
        "iss_imageupgrade.sh",
        "75529f5c21fdcd6ad1261c19c498511b5f3ac618a34fc3d9816920f019f2144a",
    ),
    (
        "iss_nand_imageupgrade_with_rescue.sh",
        "9a9f17af1ae8b1bef3cb6a177d0d5fe6d66379db8f5c81385bbd13e6791a5791",
    ),
    (
        "iss_imagecheck.sh",
        "887e6df3658b4dd3479e31c781913cf89554522b2e169411a4a931910ab97050",
    ),
];

/// What lines of scripts have that are about the boot loader (`mtd0`) or its variables (`mtd1`).
const BOOT_WORDS: [&str; 6] = ["mtd0", "mtd1", "mtdblock", "u-boot", "uboot", "fw_set"];

/// The first and the last line of what a script does with a boot loader in the file. The conditions are in between.
const BOOT_BEGIN: &str = "boot_name=";
const BOOT_END: &str = "fi";

/// The SHA-256 of that, in three of the scripts of version 1.00.16. It is the same in all versions that TRENDnet offers for
/// this model. The fourth script has nothing about boot loaders, and neither has the rest of these.
const BOOT_BLOCKS: [&str; 3] = [
    "d902428fd9fbbd69f54590cca2a878144d6ca8f6421e2cf94f207da94413912d",
    "832ca406b32666094006f87fc0f4737ec7ca888fe60c09401842827818c47d57",
    "196be2a9b2e0e94654b702ffaf3ec46d78205a8c2bf24006dfeb25ebf5823cd3",
];

/// What boot loaders have in them.
const BOOT_CONTENTS: [&[u8]; 3] = [b"U-Boot", b"bootcmd", b"bootdelay"];

/// The largest script or list, in bytes. Those of version 1.00.16 have less than a tenth of that.
const TEXT_LIMIT: usize = 48 * 1024;

/// The most files in the archive. Version 1.00.16 has seven.
const MOST_MEMBERS: usize = 100;

/// The header of the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Header {
    /// The name, such as `IMG-1.00.16-c1.9.71`.
    pub name: String,
    /// When it was made, in seconds since 1970.
    pub unix_time: u64,
}

/// What is written to a partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Kernel {
    /// The name, such as `IMG-1.00.16`. The switch shows it as the version of the partition.
    pub name: String,
    /// The size without its header. The switch shows it as the size of the partition's image.
    pub size: u64,
    /// When it was made, as the switch shows it, such as `2026/4/8_11:36`.
    pub created: String,
}

/// A file in the archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Member {
    /// Its name.
    pub name: String,
    /// Its size.
    pub size: usize,
    /// Its SHA-256.
    pub sha256: String,
    /// Whether it is the one of version 1.00.16. `None` for what is different in each version.
    pub known: Option<bool>,
}

/// A model in the list of those that the file is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Model {
    /// Its name.
    pub name: String,
    /// The rest of the line.
    pub details: Vec<String>,
}

/// What is in a file, as far as it could be read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Contents {
    /// The version, if the file agrees with itself about it.
    pub version: Option<Version>,
    /// The header.
    pub header: Option<Header>,
    /// What is written to a partition.
    pub kernel: Option<Kernel>,
    /// The files in the archive.
    pub members: Vec<Member>,
    /// The models that the file is for.
    pub models: Vec<Model>,
    /// The version of the boot loader that goes with it.
    pub boot_loader: Option<String>,
}

/// Reads and judges a file.
pub(crate) fn read(file: &[u8], checks: &Checks, problems: &mut Vec<Problem>) -> Contents {
    let mut reader = Reader {
        checks,
        problems,
        contents: Contents::default(),
    };
    reader.read(file);
    reader.contents
}

/// Text of bytes in hexadecimal digits.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The SHA-256, in hexadecimal digits.
pub(crate) fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// A time as the switch shows it for a partition.
pub(crate) fn created(unix_time: u64) -> String {
    let time = utc(unix_time);
    let number = |range: std::ops::Range<usize>| {
        let digits = time.get(range).unwrap_or_default();
        digits.trim_start_matches('0').to_owned()
    };
    format!(
        "{}/{}/{}_{}",
        number(0..4),
        number(5..7),
        number(8..10),
        time.get(11..16).unwrap_or_default()
    )
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// A name that ends with a zero. `None` if it has anything but plain characters.
fn name_at(data: &[u8], at: usize) -> Option<String> {
    let field = data.get(at..at + 32)?;
    let end = field.iter().position(|&byte| byte == 0)?;
    let name = std::str::from_utf8(&field[..end]).ok()?.trim_end();
    // The switch uses it in shell commands.
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    (!name.is_empty() && name.chars().all(plain)).then(|| name.to_owned())
}

/// Whether this is plain text, of a size that a script or a list can have.
fn is_text(contents: &[u8]) -> bool {
    let plain = |byte: &u8| matches!(byte, b' '..=b'~' | b'\n' | b'\r' | b'\t');
    contents.len() <= TEXT_LIMIT
        && contents.iter().all(plain)
        // On a terminal, what comes after a single carriage return hides what is in front of it.
        && contents
            .iter()
            .zip(contents.iter().skip(1).chain(b" "))
            .all(|(&byte, &next)| byte != b'\r' || next == b'\n')
}

/// The numbers of the lines of a script that are about the boot loader, other than in a block that is as in version 1.00.16,
/// with its conditions.
fn new_boot_lines(script: &[u8], blocks: &[&str]) -> Vec<usize> {
    let text = String::from_utf8_lossy(script);
    let lines: Vec<_> = text.split('\n').collect();
    let is_about_it = |line: &str| {
        let lower = line.to_ascii_lowercase();
        BOOT_WORDS.iter().any(|word| lower.contains(word))
    };
    let mut new = Vec::new();
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        if let Some(length) = known_block(&lines[at..], blocks) {
            at += length;
            continue;
        }
        at += 1;
        if is_about_it(line) {
            new.push(at);
        }
    }
    new
}

/// The number of lines of the known block that a script goes on with, if it does.
fn known_block(lines: &[&str], blocks: &[&str]) -> Option<usize> {
    if !lines.first()?.starts_with(BOOT_BEGIN) {
        return None;
    }
    let length = lines.iter().position(|line| *line == BOOT_END)? + 1;
    let digest = sha256(lines[..length].join("\n").as_bytes());
    blocks.contains(&digest.as_str()).then_some(length)
}

struct Reader<'a> {
    checks: &'a Checks,
    problems: &'a mut Vec<Problem>,
    contents: Contents,
}

impl Reader<'_> {
    fn problem(&mut self, kind: ProblemKind, text: impl Into<String>) {
        self.problems.push(Problem::new(kind, text));
    }

    /// Reports a problem unless something is so.
    fn check(&mut self, good: bool, kind: ProblemKind, text: impl Into<String>) {
        if !good {
            self.problem(kind, text);
        }
    }

    fn damage(&mut self, good: bool, text: impl Into<String>) {
        self.check(good, ProblemKind::Damage, text);
    }

    fn read(&mut self, file: &[u8]) {
        if file.len() >= FILE_LIMIT {
            let text = format!(
                "the file has {} bytes, and has to have less than {FILE_LIMIT}",
                file.len()
            );
            self.problem(ProblemKind::TooLarge, text);
            return;
        }
        let Some((header, archive)) = file.split_at_checked(HEADER) else {
            self.problem(ProblemKind::Damage, "the file is too short");
            return;
        };
        if u32_at(header, 0) != Some(MAGIC) {
            let text = "the file does not begin like firmware of this family. Give the .zip or the .imag file";
            self.problem(ProblemKind::Damage, text);
            return;
        }
        let named = self.read_header(header, archive);
        let Some(archive) = tar::read(archive) else {
            self.problem(ProblemKind::Damage, "the archive in the file is damaged");
            return;
        };
        self.damage(
            archive.rest.iter().all(|&byte| byte == 0)
                && archive.rest.len() >= 2 * tar::BLOCK
                && archive.rest.len().is_multiple_of(tar::BLOCK),
            "there is something after the end of the archive in the file",
        );
        let members = self.read_members(&archive);
        let kernel = members
            .get(KERNEL)
            .and_then(|kernel| self.read_kernel(kernel));
        self.contents.version = named.filter(|_| named == kernel);
        self.damage(
            named == kernel,
            "the header of the file and the kernel in it have different versions",
        );
        // What is no text was told, and can be anything.
        let text = |name| members.get(name).filter(|contents| is_text(contents));
        if let Some(models) = text(MODELS) {
            self.read_models(models);
        }
        if let Some(information) = text(INFORMATION) {
            self.read_information(information);
        }
    }

    /// Reads the header, and returns the version in it.
    fn read_header(&mut self, header: &[u8], archive: &[u8]) -> Option<Version> {
        let sum = plain_crc32(&[&header[..4], &[0; 4], &header[8..]]);
        self.damage(
            u32_at(header, 4) == Some(sum),
            "the checksum of the header is wrong",
        );
        self.damage(
            u32_at(header, 0x0c).map(|size| size as usize) == Some(archive.len()),
            "the file is not as long as its header says",
        );
        self.damage(
            u32_at(header, 0x18) == Some(plain_crc32(&[archive])),
            "the checksum of the contents is wrong",
        );
        self.damage(
            &header[0x10..0x18] == VENDOR,
            "the header does not have the name of the maker",
        );
        let name = name_at(header, 0x20);
        let version = name
            .as_ref()
            .filter(|name| name.starts_with("IMG-"))
            .and_then(|name| Version::parse(name));
        let Some((name, version)) = name.zip(version) else {
            self.problem(
                ProblemKind::Damage,
                "the header has no version that this tool understands",
            );
            return None;
        };
        let [major, minor, patch] = version.numbers();
        self.damage(
            header[0x1c..0x20] == [major, minor, patch, 0],
            "the header has two different versions",
        );
        self.contents.header = Some(Header {
            name,
            unix_time: u32_at(header, 8).unwrap_or_default().into(),
        });
        Some(version)
    }

    /// Lists and judges the files in the archive. Returns the contents of those that have a known name.
    fn read_members<'a>(&mut self, archive: &tar::Archive<'a>) -> BTreeMap<String, &'a [u8]> {
        let mut members = BTreeMap::new();
        self.damage(
            archive.entries.len() <= MOST_MEMBERS,
            format!("there are {} files in the file", archive.entries.len()),
        );
        for entry in archive.entries.iter().take(MOST_MEMBERS) {
            let path = String::from_utf8_lossy(entry.name).into_owned();
            let shown = one_line(&path);
            self.damage(
                entry.is_plain() && !entry.has_longer_name(),
                format!("{shown} in the file is not a plain file"),
            );
            self.damage(
                entry.has_usual_header(),
                format!(
                    "the entry of {shown} in the archive is an unusual one, which the switch may read in another way"
                ),
            );
            self.damage(
                entry.padding.iter().all(|&byte| byte == 0),
                format!("there is something behind {shown} in the file"),
            );
            let name = path.strip_prefix(DIRECTORY).unwrap_or(&path).to_owned();
            let member = Member {
                name: one_line(&name),
                size: entry.contents.len(),
                sha256: sha256(entry.contents),
                known: self.judge_member(&path, &name, entry.contents),
            };
            self.contents.members.push(member);
            if path.starts_with(DIRECTORY) && members.insert(name.clone(), entry.contents).is_some()
            {
                self.problem(
                    ProblemKind::Damage,
                    format!("{shown} is in the file more than once"),
                );
            }
        }
        let needed = SCRIPTS
            .iter()
            .map(|(name, _)| *name)
            .chain([KERNEL, MODELS, INFORMATION]);
        for name in needed {
            self.check(
                members.contains_key(name),
                ProblemKind::MissingMember,
                format!("{name} is missing in the file, which version 1.00.16 has"),
            );
        }
        members
    }

    /// Whether a file in the archive is as in version 1.00.16. `None` for those that are different each time.
    fn judge_member(&mut self, path: &str, name: &str, contents: &[u8]) -> Option<bool> {
        let shown = one_line(path);
        let lower = path.to_ascii_lowercase();
        let has = |part: &&[u8]| contents.windows(part.len()).any(|window| window == *part);
        let script = SCRIPTS.iter().find(|(known, _)| *known == name);
        let is_named = ["boot", "loader"].iter().any(|word| lower.contains(word));
        // The kernel is packed, and has programs that change the variables. In scripts, the lines count.
        let is_one = script.is_none() && name != KERNEL && BOOT_CONTENTS.iter().any(has);
        if is_named || is_one {
            self.problem(
                ProblemKind::BootLoader,
                format!(
                    "{shown} in the file looks like a boot loader. The switch would write that as well, whatever \
                     partition is chosen, and a switch without one needs to be sent in"
                ),
            );
            return Some(false);
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
        if path.strip_prefix(DIRECTORY) != Some(name)
            || name.starts_with('.')
            || !name.chars().all(plain)
        {
            // It could be unpacked to anywhere. Looking at it does not help.
            self.problem(
                ProblemKind::UnknownMember,
                format!("{shown} in the file is not in the directory of the others"),
            );
            return Some(false);
        }
        if name == KERNEL {
            return None;
        }
        // What is not text can be anything, and looking at it does not help. The scripts of version 1.00.16 have no
        // carriage returns.
        let is_list = [MODELS, INFORMATION].contains(&name);
        if !is_text(contents) || (!is_list && contents.contains(&b'\r')) {
            self.problem(
                ProblemKind::UnknownMember,
                format!("{shown} in the file is not a plain text, or too long for one"),
            );
            return Some(false);
        }
        if is_list {
            return None;
        }
        let digest = sha256(contents);
        if script.is_some_and(|(_, known)| *known == digest) {
            return Some(true);
        }
        if script.is_none() && !(name.ends_with(".sh") && contents.starts_with(b"#!")) {
            self.problem(
                ProblemKind::UnknownMember,
                format!("{shown} in the file is nothing that version 1.00.16 has, and no script"),
            );
            return Some(false);
        }
        let lines = new_boot_lines(contents, &BOOT_BLOCKS);
        if !lines.is_empty() {
            let lines: Vec<_> = lines.iter().map(ToString::to_string).collect();
            self.problem(
                ProblemKind::BootLoader,
                format!(
                    "{shown} in the file has something about the boot loader that version 1.00.16 does not have, or not \
                     under the same conditions (line {})",
                    lines.join(", ")
                ),
            );
        }
        let (kind, what) = match script {
            Some(_) => (ProblemKind::ChangedMember, "not the one of version 1.00.16"),
            None => (
                ProblemKind::UnknownMember,
                "nothing that version 1.00.16 has",
            ),
        };
        self.unless_accepted(
            &digest,
            kind,
            format!(
                "{shown} in the file is {what}, and the switch may run it as root. Somebody has to read all of it: this \
                 tool cannot tell what it does (SHA-256 {digest})"
            ),
        );
        Some(false)
    }

    /// Reports a problem about contents that nobody looked at.
    fn unless_accepted(&mut self, digest: &str, kind: ProblemKind, text: String) {
        if !self.checks.accepted.contains(digest) {
            self.problem(kind, text);
        }
    }

    /// Reads the header of the kernel, and returns the version in it.
    fn read_kernel(&mut self, kernel: &[u8]) -> Option<Version> {
        let Some((header, data)) = kernel.split_at_checked(HEADER) else {
            self.problem(ProblemKind::Damage, "the kernel in the file is too short");
            return None;
        };
        if u32_at(header, 0) != Some(KERNEL_MAGIC) {
            let text = "the kernel in the file does not begin like one";
            self.problem(ProblemKind::Damage, text);
            return None;
        }
        self.damage(
            u32_at(header, 4) == Some(crc32(&[&header[..4], &[0; 4], &header[8..]])),
            "the checksum of the kernel's header is wrong",
        );
        self.damage(
            u32_at(header, 0x0c).map(|size| size as usize) == Some(data.len()),
            "the kernel is not as long as its header says",
        );
        self.damage(
            u32_at(header, 0x18) == Some(crc32(&[data])),
            "the checksum of the kernel is wrong",
        );
        self.check(
            header[0x1c..0x20] == KERNEL_KIND && u32_at(header, 0x10) == Some(KERNEL_ADDRESS),
            ProblemKind::OtherModel,
            "the kernel is not of the kind that this model has",
        );
        self.damage(
            data.len() >= self.checks.smallest_kernel,
            format!(
                "the kernel has {} bytes, which is too little for one",
                data.len()
            ),
        );
        let entry = u32_at(header, 0x14).and_then(|entry| entry.checked_sub(KERNEL_ADDRESS));
        let unpacked = unpacked_size(data);
        self.damage(
            unpacked.is_some_and(|size| {
                size >= data.len() as u64 / 2
                    && size >= self.checks.smallest_kernel as u64
                    && size <= LARGEST_UNPACKED
            }),
            "what is in the kernel is not packed like its header says",
        );
        let begins = entry
            .zip(unpacked)
            .is_some_and(|(entry, size)| entry.is_multiple_of(4) && u64::from(entry) < size);
        self.damage(begins, "the kernel does not begin within itself");
        let name = name_at(header, 0x20);
        let version = name.as_ref().and_then(|name| Version::parse(name));
        let Some((name, version)) = name.zip(version) else {
            self.problem(
                ProblemKind::Damage,
                "the kernel has no version that this tool understands",
            );
            return None;
        };
        self.contents.kernel = Some(Kernel {
            name,
            size: data.len() as u64,
            created: created(u32_at(header, 8).unwrap_or_default().into()),
        });
        Some(version)
    }

    fn read_models(&mut self, list: &[u8]) {
        let text = String::from_utf8_lossy(list).into_owned();
        let models: Vec<_> = text
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace().map(str::to_owned);
                Some(Model {
                    name: words.next()?,
                    details: words.collect(),
                })
            })
            .collect();
        // The switch looks for texts in lines, whatever else is in them.
        let lines_with = |word: &str| {
            let word = word.to_ascii_lowercase();
            let lines = text.lines();
            lines
                .filter(|line| line.to_ascii_lowercase().contains(&word))
                .count()
        };
        let this = models.iter().find(|model| model.name == THIS_MODEL[0]);
        let right = this.is_some_and(|model| {
            let details = model.details.iter().map(String::as_str);
            details
                .take(THIS_MODEL.len() - 1)
                .eq(THIS_MODEL[1..].iter().copied())
        });
        self.check(
            right && lines_with(THIS_MODEL[2]) == 1,
            ProblemKind::OtherModel,
            format!(
                "the list of models in the file does not have the {} like version 1.00.16 does",
                THIS_MODEL[0]
            ),
        );
        let new: Vec<_> = models
            .iter()
            .filter(|model| !KNOWN_MODELS.contains(&model.name.as_str()))
            .map(|model| one_line(&model.name))
            .collect();
        if !new.is_empty() {
            let digest = sha256(list);
            let text = format!(
                "the list of models in the file has some that version 1.00.16 does not: {}. The file may be meant for \
                 one of them (SHA-256 {digest})",
                new.join(", ")
            );
            self.unless_accepted(&digest, ProblemKind::OtherModel, text);
        }
        self.contents.models = models;
    }

    fn read_information(&mut self, information: &[u8]) {
        // In version 1.00.16, the two lines are one, with a backslash and an n between them.
        let text = String::from_utf8_lossy(information).replace("\\n", "\n");
        let boot_loader = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("BOOT_VERSION="))
            .map(str::to_owned);
        if boot_loader.as_deref() != Some(BOOT_LOADER) {
            let digest = sha256(information);
            let text = format!(
                "the file goes with another boot loader ({}) than version 1.00.16 ({BOOT_LOADER}) (SHA-256 {digest})",
                boot_loader
                    .as_deref()
                    .map_or_else(|| "unknown".to_owned(), one_line)
            );
            self.unless_accepted(&digest, ProblemKind::ChangedMember, text);
        }
        self.contents.boot_loader = boot_loader;
    }
}

/// The size of what is packed with LZMA, after unpacking. `None` if it does not begin like that.
fn unpacked_size(data: &[u8]) -> Option<u64> {
    let (header, packed) = data.split_at_checked(LZMA_HEADER)?;
    let dictionary = u32::from_le_bytes(header[1..5].try_into().ok()?);
    let size = u64::from_le_bytes(header[5..].try_into().ok()?);
    let begins_like_one = header[0] == LZMA_PROPERTIES
        && dictionary.is_power_of_two()
        && LZMA_DICTIONARY.contains(&dictionary)
        // The first byte is always 0.
        && packed.first() == Some(&0);
    begins_like_one.then_some(size)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::super::made_up::{Firmware, Member as MadeUp, packed};
    use super::*;

    /// Reads a file whose scripts somebody looked at.
    fn read_file(file: &[u8]) -> (Contents, Vec<Problem>) {
        read_accepting(file, &Firmware::default().accepted())
    }

    fn read_accepting(file: &[u8], accepted: &BTreeSet<String>) -> (Contents, Vec<Problem>) {
        let checks = Checks {
            accepted: accepted.clone(),
            ..Checks::for_tests()
        };
        let mut problems = Vec::new();
        let contents = read(file, &checks, &mut problems);
        (contents, problems)
    }

    /// The only kind of problem that there is.
    #[track_caller]
    fn only_problem(firmware: &Firmware, kind: ProblemKind, text: &str) {
        let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
        let kinds: Vec<_> = problems.iter().map(|problem| problem.kind).collect();
        assert_eq!(kinds, [kind], "{problems:?}");
        assert!(problems[0].text.contains(text), "{problems:?}");
    }

    #[test]
    fn a_good_file_is_read() {
        let firmware = Firmware::default();
        let (contents, problems) = read_file(&firmware.imag());
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(contents.version.unwrap().to_string(), "1.00.17");
        assert_eq!(contents.header.unwrap().name, "IMG-1.00.17-c1.9.99");
        assert_eq!(
            contents.kernel.unwrap(),
            Kernel {
                name: "IMG-1.00.17".to_owned(),
                size: firmware.kernel.len() as u64,
                created: "2027/3/4_05:06".to_owned(),
            }
        );
        assert_eq!(contents.members.len(), 7);
        assert_eq!(contents.models.len(), 4);
        assert_eq!(contents.models[1].name, "TEG-3102WS");
        assert_eq!(contents.boot_loader.as_deref(), Some("03.02.03"));
    }

    #[test]
    fn times_are_shown_like_the_switch_does() {
        for (unix_time, text) in [
            (1_775_648_181, "2026/4/8_11:36"),
            (1_797_465_599, "2026/12/16_23:59"),
            (1_830_297_600, "2028/1/1_00:00"),
        ] {
            assert_eq!(created(unix_time), text);
        }
    }

    /// Whatever byte is damaged, the file is not a good one.
    #[test]
    fn every_damage_is_noticed() {
        let file = Firmware {
            kernel: packed(&[7; 1100]),
            ..Firmware::default()
        }
        .imag();
        assert!(read_file(&file).1.is_empty());
        for at in 0..file.len() {
            let mut damaged = file.clone();
            damaged[at] ^= 0x10;
            let (_, problems) = read_file(&damaged);
            assert!(!problems.is_empty(), "{at}");
        }
        for end in [0, 1, 63, 64, 65, 600, file.len() - 512, file.len() - 1] {
            let (_, problems) = read_file(&file[..end]);
            assert!(!problems.is_empty(), "{end}");
        }
        let (_, problems) = read_file(&[&file[..], b"x"].concat());
        assert!(!problems.is_empty());
    }

    /// Damage with checksums that were made right again.
    #[test]
    fn what_does_not_fit_together_is_damage() {
        let damage = ProblemKind::Damage;
        let firmware = Firmware::default;
        only_problem(
            &Firmware {
                name: "IMG-1.00.18-c1.9.99".to_owned(),
                numbers: [1, 0, 18, 0],
                ..firmware()
            },
            damage,
            "different versions",
        );
        only_problem(
            &Firmware {
                numbers: [1, 0, 18, 0],
                ..firmware()
            },
            damage,
            "two different versions",
        );
        only_problem(
            &Firmware {
                vendor: *b"others\0\0",
                ..firmware()
            },
            damage,
            "maker",
        );
        only_problem(
            &Firmware {
                trailing: b"#!/bin/sh".to_vec(),
                ..firmware()
            },
            damage,
            "after the end",
        );
        let mut twice = firmware();
        twice.members.push(MadeUp::new(
            "supportlist.txt",
            &twice.member("supportlist.txt").contents.clone(),
        ));
        only_problem(&twice, damage, "more than once");
        let mut link = firmware();
        link.member_mut("iss_imagecheck.sh").link = "/etc/passwd".to_owned();
        let (_, problems) = read_accepting(&link.imag(), &link.accepted());
        let kinds: Vec<_> = problems.iter().map(|problem| problem.kind).collect();
        assert_eq!(kinds, [damage; 2], "{problems:?}");
        assert!(problems[0].text.contains("not a plain file"));
        for name in [
            "IMG-1.00",
            "IMG-1.00.17;reboot",
            "IMG-$(reboot)",
            "1.00.17",
            "",
        ] {
            let odd = Firmware {
                name: name.to_owned(),
                ..firmware()
            };
            let (contents, problems) = read_accepting(&odd.imag(), &odd.accepted());
            assert_eq!(contents.version, None, "{name}");
            assert!(
                problems.iter().all(|problem| problem.kind == damage) && !problems.is_empty(),
                "{name}: {problems:?}"
            );
        }
    }

    #[test]
    fn files_for_other_models_are_told() {
        let other = ProblemKind::OtherModel;
        let with_list = |list: &str| {
            let mut firmware = Firmware::default();
            firmware.member_mut("supportlist.txt").contents = list.as_bytes().to_vec();
            firmware
        };
        let this = "TEG-3102WS MagicNumber 0x60520004 930X rescue 1,2,3\r\n";
        for list in [
            "",
            "TEG-7124WS MagicNumber 0x60520003 931X rescue 1,2,3",
            "TEG-3102WS MagicNumber 0x60520005 930X rescue 1,2,3",
            "TEG-3102WS MagicNumber 0x60520004 931X rescue 1,2,3",
            "TEG-3102WS MagicNumber 0x60520004 930X liteOS 1,2,3",
            // The switch would find two lines.
            &format!("{this}TPE-3102WS MagicNumber 0x60520004 931X liteOS 1,2,3"),
        ] {
            only_problem(&with_list(list), other, "does not have the TEG-3102WS");
        }
        // Like a file for the TL2-F7120, which also lists this model.
        let newer = with_list(&format!(
            "{this}TL2-F7080 MagicNumber 0x60521009 931X liteOS 1,2,3"
        ));
        let (_, problems) = read_file(&newer.imag());
        assert!(problems[0].text.contains("TL2-F7080"), "{problems:?}");
        assert_eq!(problems.len(), 1);
        // Somebody looked at it.
        let (_, problems) = read_accepting(&newer.imag(), &newer.accepted());
        assert!(problems.is_empty(), "{problems:?}");
        only_problem(
            &Firmware {
                kernel_kind: [5, 2, 2, 3],
                ..Firmware::default()
            },
            other,
            "kind",
        );
    }

    /// It would be written whatever partition is chosen.
    #[test]
    fn boot_loaders_are_never_accepted() {
        for name in [
            "930X_u-boot_rescue.bin",
            "930X_u-boot.bin",
            "U-BOOT",
            "new_loader",
        ] {
            let mut firmware = Firmware::default();
            firmware.members.push(MadeUp::new(name, b"made up"));
            only_problem(&firmware, ProblemKind::BootLoader, name);
        }
        // Under another name, or in a file that is there anyway.
        for contents in [
            &b"U-Boot 2011.12 (made up)"[..],
            b"\0\xffbootcmd=made up\0",
            b"bootdelay=1",
        ] {
            let mut firmware = Firmware::default();
            firmware
                .members
                .push(MadeUp::new("930X_rescue.bin", contents));
            only_problem(&firmware, ProblemKind::BootLoader, "930X_rescue.bin");
        }
        let mut firmware = Firmware::default();
        let list = &mut firmware.member_mut("supportlist.txt").contents;
        list.extend_from_slice(b"\r\nU-Boot");
        let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
        assert_eq!(problems[0].kind, ProblemKind::BootLoader, "{problems:?}");
    }

    /// Looking at them does not help.
    #[test]
    fn what_is_not_text_is_never_accepted() {
        let unknown = ProblemKind::UnknownMember;
        for (name, contents) in [
            ("930X_rescue.bin", &b"\0\x01\x02"[..]),
            ("more.sh", b"#!/bin/sh\n\0"),
            ("more.sh", b"#!/bin/sh\n\xff"),
            ("more.sh", b"made up"),
            ("more", b"#!/bin/sh\n"),
            ("more.txt", b"made up"),
        ] {
            let mut firmware = Firmware::default();
            firmware.members.push(MadeUp::new(name, contents));
            only_problem(&firmware, unknown, name);
        }
        for name in [
            "iss_imagecheck.sh",
            "supportlist.txt",
            "firmware_information.txt",
        ] {
            for more in [&b"\0"[..], b"\x1b[2J", &[b' '; TEXT_LIMIT]] {
                let mut firmware = Firmware::default();
                firmware.member_mut(name).contents.extend_from_slice(more);
                let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
                assert_eq!(problems[0].kind, unknown, "{name}: {problems:?}");
                assert!(problems[0].text.contains(name), "{problems:?}");
            }
        }
    }

    /// The program that unpacks the archive would find it, and this one would not.
    #[test]
    fn nothing_can_be_hidden_in_the_archive() {
        let hidden = MadeUp::new("930X_u-boot_rescue.bin", b"U-Boot, made up");
        let rest = b"\nFW_VERSION=3.01.999\nBOOT_VERSION=03.02.03\n";
        let mut firmware = Firmware::default();
        *firmware.member_mut("firmware_information.txt") =
            MadeUp::hiding("firmware_information.txt", &hidden, rest);
        let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
        assert_eq!(problems[0].kind, ProblemKind::Damage, "{problems:?}");
        assert!(problems[0].text.contains("archive"), "{problems:?}");
        // Other texts that mean the same to this tool, and perhaps not to others.
        for odd in [
            |size: usize| format!("{size:>11o}\0"),
            |size: usize| format!("{size:012o}"),
            |size: usize| format!("{size:o}{}", "\0".repeat(12 - format!("{size:o}").len())),
        ] {
            let mut firmware = Firmware::default();
            let member = firmware.member_mut("supportlist.txt");
            member.size = Some(odd(member.contents.len()));
            only_problem(&firmware, ProblemKind::Damage, "unusual");
        }
    }

    #[test]
    fn kernels_have_to_look_like_one() {
        let damage = ProblemKind::Damage;
        let real = packed(&[7; 2000]);
        let changed = |at: usize, byte: u8| {
            let mut kernel = real.clone();
            kernel[at] = byte;
            kernel
        };
        for kernel in [
            Vec::new(),
            vec![0x5d],
            b"made up text ".repeat(100),
            real[..13].to_vec(),
            packed(&[]),
            packed(&[7; 500]),
            // Another kind, a size of the dictionary that there is not, another beginning.
            changed(0, 0x5e),
            changed(1, 1),
            changed(4, 0),
            changed(13, 1),
            // The size after unpacking is too small, too large, or not known.
            changed(7, 0),
            changed(9, 1),
            [&real[..5], &[0xff; 8], &real[13..]].concat(),
        ] {
            let firmware = Firmware {
                kernel: kernel.clone(),
                ..Firmware::default()
            };
            let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
            assert!(
                !problems.is_empty() && problems.iter().all(|problem| problem.kind == damage),
                "{:?}: {problems:?}",
                &kernel[..kernel.len().min(20)]
            );
        }
        for entry in [0, 0x7fff_fffc, 0x8000_1001, 0x8001_0000, 0xffff_fffc] {
            let firmware = Firmware {
                kernel_entry: entry,
                ..Firmware::default()
            };
            only_problem(&firmware, damage, "begin within itself");
        }
        // Real ones are larger than those of tests.
        let file = Firmware::default().imag();
        let mut problems = Vec::new();
        let checks = Checks {
            accepted: Firmware::default().accepted(),
            ..Checks::default()
        };
        read(&file, &checks, &mut problems);
        assert!(problems[0].text.contains("too little"), "{problems:?}");
    }

    #[test]
    fn files_that_1_00_16_does_not_have_are_told() {
        for path in [
            "image/more.sh",
            "supportlist.txt",
            "image/../../etc/passwd",
            "/etc/rc",
            "image/sub/iss_imagecheck.sh",
            "image/.profile",
            "other/series_vmlinux.bix",
        ] {
            let mut firmware = Firmware::default();
            let mut member = MadeUp::new("", b"#!/bin/sh\n# made up\n");
            member.path = path.to_owned();
            firmware.members.push(member);
            let (_, problems) = read_file(&firmware.imag());
            let kinds: Vec<_> = problems.iter().map(|problem| problem.kind).collect();
            assert_eq!(kinds, [ProblemKind::UnknownMember], "{path}");
            // Looking at it only helps if it stays where it belongs.
            let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
            assert_eq!(problems.is_empty(), path == "image/more.sh", "{path}");
        }
        for name in ["iss_imagecheck.sh", "supportlist.txt", "series_vmlinux.bix"] {
            let mut firmware = Firmware::default();
            firmware.members.retain(|member| member.name() != name);
            let (_, problems) = read_file(&firmware.imag());
            let missing = problems
                .iter()
                .find(|problem| problem.kind == ProblemKind::MissingMember);
            assert!(missing.unwrap().text.contains(name), "{problems:?}");
        }
    }

    #[test]
    fn scripts_that_differ_have_to_be_read() {
        let mut firmware = Firmware::default();
        let name = "iss_nand_imageupgrade_with_rescue.sh";
        firmware.member_mut(name).contents =
            b"rm\t-rf /mnt/data; flash_eraseall /dev/mtd8; /sbin/init 6".to_vec();
        let (contents, problems) = read_file(&firmware.imag());
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(problems[0].kind, ProblemKind::ChangedMember);
        // Nothing is said about what it does, as nobody can tell that from words.
        assert!(problems[0].text.contains("read all of it"), "{problems:?}");
        assert!(!problems[0].text.contains("risky"), "{problems:?}");
        let member = contents
            .members
            .iter()
            .find(|member| member.name == name)
            .unwrap();
        assert_eq!(member.known, Some(false));
        // The text says what to accept.
        assert!(problems[0].text.contains(&member.sha256));
        let accepted = [member.sha256.clone()].into();
        let (_, problems) = read_accepting(&firmware.imag(), &accepted);
        assert!(problems.iter().all(|problem| !problem.text.contains(name)));
    }

    /// Reading them does not help: the boot loader is not for the scripts of files with firmware.
    #[test]
    fn scripts_with_something_new_about_the_boot_loader_are_never_accepted() {
        for line in [
            "mtd_debug erase /dev/mtd0 0 524288",
            "cat x > /dev/mtdblock0",
            "  flash_eraseall /dev/MTD1",
            "fw_setenv bootpartition 1",
            "cp 930X_u-boot.bin /tmp",
            "# mtd0",
        ] {
            for name in ["iss_imagecheck.sh", "more.sh"] {
                let mut firmware = Firmware::default();
                let script = format!("#!/bin/sh\necho made up\n{line}\n");
                firmware.members.retain(|member| member.name() != name);
                firmware.members.push(MadeUp::new(name, script.as_bytes()));
                only_problem(&firmware, ProblemKind::BootLoader, "(line 3)");
            }
        }
        for line in ["flash_eraseall /dev/mtd8", "echo boot", "fw_printenv"] {
            assert!(new_boot_lines(line.as_bytes(), &[]).is_empty(), "{line}");
        }
    }

    /// The same lines without what they depend on erase the boot loader of any switch.
    #[test]
    fn what_is_known_about_the_boot_loader_has_to_be_as_it_was() {
        let block = "boot_name=./made-up_u-boot.bin\nif test -f ${boot_name}\nthen\n    if made up; then\n        \
                     erase /dev/mtd0\n    fi\nfi";
        let digest = sha256(block.as_bytes());
        let lines = |script: String| new_boot_lines(script.as_bytes(), &[&digest]);
        for good in [
            format!("#!/bin/sh\n{block}\necho 0\n"),
            block.to_owned(),
            format!("{block}\n{block}"),
        ] {
            assert!(lines(good).is_empty());
        }
        let line = "        erase /dev/mtd0";
        for (bad, numbers) in [
            (format!("#!/bin/sh\n{line}\necho 0\n"), &[2][..]),
            (format!("{block}\n{line}"), &[8]),
            // Another condition, or none.
            (block.replace("if made up", "if true"), &[1, 5]),
            (block.replace("if test -f ${boot_name}\n", "\n"), &[1, 5]),
            // It goes on, or has no end.
            (format!("{block} \n"), &[1, 5]),
            (block.replace("\nfi", ""), &[1, 5]),
        ] {
            assert_eq!(lines(bad.clone()), numbers, "{bad}");
        }
    }

    /// On a terminal, they hide what is in front of them.
    #[test]
    fn scripts_have_no_carriage_returns() {
        for script in [
            &b"#!/bin/sh\nflash_eraseall /dev/mtd8; :\r# Looks for the model in the list.\necho 0\n"[..],
            b"#!/bin/sh\r\necho 0\r\n",
            b"#!/bin/sh\necho 0\r",
        ] {
            let mut firmware = Firmware::default();
            firmware.member_mut("iss_imagecheck.sh").contents = script.to_vec();
            only_problem(&firmware, ProblemKind::UnknownMember, "iss_imagecheck.sh");
        }
        // In the list, they are at the ends of lines.
        for list in [&b"\rTEG-9999WS x"[..], b" x\r"] {
            let mut firmware = Firmware::default();
            let member = firmware.member_mut("supportlist.txt");
            member.contents.extend_from_slice(list);
            let (_, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
            assert_eq!(problems[0].kind, ProblemKind::UnknownMember, "{problems:?}");
        }
    }

    /// A small .zip can have a large file, and what is said about it has to stay readable.
    #[test]
    fn little_is_kept_of_what_is_no_list() {
        for name in ["supportlist.txt", "firmware_information.txt"] {
            let mut firmware = Firmware::default();
            firmware.member_mut(name).contents = b"a\n".repeat(1 << 20);
            let (contents, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
            assert_eq!(problems[0].kind, ProblemKind::UnknownMember);
            let text = format!("{contents:?}{problems:?}");
            assert!(text.len() < 10_000, "{}", text.len());
        }
        let mut firmware = Firmware::default();
        for number in 0..5000 {
            let name = format!("more{number}.bin");
            firmware.members.push(MadeUp::new(&name, b"\0"));
        }
        let (contents, problems) = read_accepting(&firmware.imag(), &firmware.accepted());
        assert!(problems[0].text.contains("5007 files"), "{}", problems[0]);
        assert!(contents.members.len() <= 100 && problems.len() <= 200);
    }

    #[test]
    fn another_boot_loader_is_told() {
        for (text, loader) in [
            ("FW_VERSION=3.01.400\\nBOOT_VERSION=03.02.04\n", "03.02.04"),
            ("FW_VERSION=3.01.400\n", "unknown"),
            ("", "unknown"),
        ] {
            let mut firmware = Firmware::default();
            firmware.member_mut("firmware_information.txt").contents = text.as_bytes().to_vec();
            let (_, problems) = read_file(&firmware.imag());
            assert_eq!(problems.len(), 1, "{text}");
            assert!(problems[0].text.contains(loader), "{problems:?}");
        }
        let mut firmware = Firmware::default();
        firmware.member_mut("firmware_information.txt").contents =
            b"FW_VERSION=3.01.400\nBOOT_VERSION=03.02.03".to_vec();
        assert!(read_file(&firmware.imag()).1.is_empty());
    }

    #[test]
    fn large_files_are_refused() {
        for (size, kind) in [
            (FILE_LIMIT, ProblemKind::TooLarge),
            (FILE_LIMIT - 1, ProblemKind::Damage),
        ] {
            let (_, problems) = read_file(&vec![0; size]);
            assert_eq!(problems[0].kind, kind, "{problems:?}");
        }
    }
}
