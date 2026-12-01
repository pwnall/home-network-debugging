//! Tar archives, as the switch packs its flash, and as files with firmware have them.

use std::ops::Range;

/// The size of what archives consist of.
pub const BLOCK: usize = 512;

/// A file in an archive.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    /// All of what comes before the contents.
    pub header: &'a [u8],
    /// The name, without the zeros behind it.
    pub name: &'a [u8],
    /// The contents.
    pub contents: &'a [u8],
    /// What fills the last block.
    pub padding: &'a [u8],
}

impl Entry<'_> {
    /// Whether this is a plain file: not a link, a device, or a longer name for the next one.
    pub fn is_plain(&self) -> bool {
        matches!(self.header[156], b'0' | 0) && self.header[157..257].iter().all(|&byte| byte == 0)
    }

    /// Whether the name goes on elsewhere.
    pub fn has_longer_name(&self) -> bool {
        self.name.len() == 100 || self.header[345..500].iter().any(|&byte| byte != 0)
    }

    /// Whether the header is as GNU tar writes it for a plain file with a short name, byte by byte. Programs do not agree
    /// about others, so that one could find files in an archive that another one does not.
    pub fn has_usual_header(&self) -> bool {
        // Digits, and what is behind them.
        let number = |range: Range<usize>, end: &[u8]| {
            let field = &self.header[range];
            let (digits, rest) = field.split_at(field.len() - end.len());
            digits.iter().all(|byte| matches!(byte, b'0'..=b'7')) && rest == end
        };
        let zeros = |range: Range<usize>| self.header[range].iter().all(|&byte| byte == 0);
        // A text, and zeros.
        let text = |range: Range<usize>| {
            let field = &self.header[range];
            let end = field.iter().position(|&byte| byte == 0);
            end.is_some_and(|end| {
                field[..end].iter().all(u8::is_ascii_graphic)
                    && field[end..].iter().all(|&byte| byte == 0)
            })
        };
        let numbers = number(100..108, b"\0")
            && number(108..116, b"\0")
            && number(116..124, b"\0")
            && number(124..136, b"\0")
            && number(136..148, b"\0")
            && number(148..156, b"\0 ");
        numbers
            && !self.name.is_empty()
            && text(0..100)
            && self.header[156] == b'0'
            && zeros(157..257)
            && self.header[257..265] == *b"ustar  \0"
            && text(265..297)
            && text(297..329)
            && zeros(329..BLOCK)
    }
}

/// An archive.
#[derive(Debug, Clone)]
pub struct Archive<'a> {
    /// The files, as often as they are in it.
    pub entries: Vec<Entry<'a>>,
    /// What comes after the last one. Begins with a block of zeros.
    pub rest: &'a [u8],
}

/// Reads an archive until its end. `None` if it is not one, or damaged.
pub fn read(mut data: &[u8]) -> Option<Archive<'_>> {
    let mut entries = Vec::new();
    loop {
        let (header, contents) = data.split_at_checked(BLOCK)?;
        if header.iter().all(|&byte| byte == 0) {
            return Some(Archive {
                entries,
                rest: data,
            });
        }
        if checksum(header) != octal(&header[148..156])? {
            return None;
        }
        let size = octal(&header[124..136])?;
        let name = &header[..100];
        let end = name.iter().position(|&byte| byte == 0).unwrap_or(100);
        let (contents, after) = contents.split_at_checked(size)?;
        let filled = size.checked_next_multiple_of(BLOCK)?;
        let (padding, rest) = after.split_at_checked(filled.checked_sub(size)?)?;
        entries.push(Entry {
            header,
            name: &name[..end],
            contents,
            padding,
        });
        data = rest;
    }
}

/// Reads a number like all programs do: after spaces, and until the first zero or space. Nothing else can be behind that.
/// Zeros in front of it are the end of a number for some programs.
fn octal(field: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_start_matches(' ').trim_end_matches(['\0', ' ']);
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    usize::from_str_radix(text, 8).ok()
}

/// The sum of the bytes of a header, with spaces in place of the sum itself.
fn checksum(header: &[u8]) -> usize {
    header
        .iter()
        .enumerate()
        .map(|(place, &byte)| match place {
            148..156 => usize::from(b' '),
            _ => usize::from(byte),
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Packs one file, with a kind and a link's target.
    fn pack(name: &str, kind: u8, link: &str, contents: &[u8]) -> Vec<u8> {
        let mut header = [0; BLOCK];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
        header[156] = kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        let sum = format!("{:06o}\0 ", checksum(&header));
        header[148..156].copy_from_slice(sum.as_bytes());
        let mut all = header.to_vec();
        all.extend_from_slice(contents);
        all.resize(all.len().next_multiple_of(BLOCK), 0);
        all
    }

    #[test]
    fn archives_are_read() {
        let mut data = pack("a", b'0', "", b"contents");
        data.extend(pack("b", b'0', "", &[7; BLOCK]));
        data.resize(data.len() + 2 * BLOCK, 0);
        let archive = read(&data).unwrap();
        let names: Vec<_> = archive.entries.iter().map(|entry| entry.name).collect();
        assert_eq!(names, [b"a", b"b"]);
        assert_eq!(archive.entries[0].contents, b"contents");
        assert_eq!(archive.entries[0].padding.len(), BLOCK - 8);
        assert!(archive.entries[1].padding.is_empty());
        assert_eq!(archive.rest.len(), 2 * BLOCK);
        assert!(archive.entries.iter().all(Entry::is_plain));
        assert!(!archive.entries.iter().any(Entry::has_longer_name));
        assert!(read(&data[..data.len() - 2 * BLOCK]).is_none());
        assert!(read(b"").is_none());
    }

    #[test]
    fn what_is_not_a_plain_file_is_told() {
        for (kind, link, plain) in [
            (b'0', "", true),
            (0, "", true),
            (b'0', "x", false),
            (b'1', "x", false),
            (b'2', "x", false),
            (b'5', "", false),
            (b'x', "", false),
            (b'L', "", false),
        ] {
            let mut data = pack("a", kind, link, b"");
            data.resize(data.len() + BLOCK, 0);
            let archive = read(&data).unwrap();
            assert_eq!(archive.entries[0].is_plain(), plain, "{kind} {link}");
        }
        let mut data = pack(&"a".repeat(100), b'0', "", b"");
        data.resize(data.len() + BLOCK, 0);
        assert!(read(&data).unwrap().entries[0].has_longer_name());
    }

    #[test]
    fn numbers_are_octal() {
        assert_eq!(octal(b"0000017\0"), Some(15));
        assert_eq!(octal(b" 17 "), Some(15));
        // Some programs take the last ones for 0, and read what comes next as another file.
        for bad in [
            &b"8"[..],
            b"",
            b"+17",
            b"-1",
            b"\xff",
            b"1 7",
            b"1\x007",
            b"\x0017\0",
            b"\0\x00000002000\0",
            b" \x0017\0",
        ] {
            assert_eq!(octal(bad), None, "{bad:?}");
        }
    }

    /// An entry as GNU tar writes it.
    fn usual() -> Vec<u8> {
        let mut data = pack("image/a", b'0', "", b"contents");
        for (at, text) in [
            (100, &b"0000644\0"[..]),
            (108, b"0001750\0"),
            (116, b"0001750\0"),
            (136, b"15165346466\0"),
            (257, b"ustar  \0"),
            (265, b"someone"),
            (297, b"group"),
        ] {
            data[at..at + text.len()].copy_from_slice(text);
        }
        data
    }

    /// With a checksum that is right, and an end.
    fn read_header(mut data: Vec<u8>) -> bool {
        let sum = format!("{:06o}\0 ", checksum(&data[..BLOCK]));
        data[148..156].copy_from_slice(sum.as_bytes());
        data.resize(data.len() + 2 * BLOCK, 0);
        read(&data).is_some_and(|archive| archive.entries.iter().all(Entry::has_usual_header))
    }

    #[test]
    fn only_usual_headers_are_taken_for_usual() {
        assert!(read_header(usual()));
        for (at, text) in [
            // Other forms of numbers, which programs do not agree about.
            (124, &b"         10\0"[..]),
            (124, b"\0\x0000000010\0"),
            (124, b"00000000010 "),
            (100, b"    644\0"),
            (136, b"\0\0\0\0\0\0\0\0\0\0\0\0"),
            // Something behind the name, and another kind of file, link, or format.
            (20, b"x"),
            (0, b"\0"),
            (0, b"\x07"),
            (156, b"\0"),
            (156, b"2"),
            (157, b"x"),
            (257, b"ustar\x0000"),
            (257, b"\0\0\0\0\0\0\0\0"),
            (329, b"0000000\0"),
            (345, b"x"),
            (500, b"x"),
            (511, b"x"),
            (290, b"x"),
        ] {
            let mut data = usual();
            data[at..at + text.len()].copy_from_slice(text);
            assert!(!read_header(data), "{at} {text:?}");
        }
    }
}
