//! As much of zip files as TRENDnet's have.

use super::crc::crc32;

/// The signatures of the parts of a zip file.
const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;

/// The sizes of these parts without what comes after them.
const LOCAL_SIZE: usize = 30;
const CENTRAL_SIZE: usize = 46;
const END_SIZE: usize = 22;

/// The longest comment at the end.
const LONGEST_COMMENT: usize = 0xffff;

/// How contents are stored.
const STORED: u16 = 0;
const DEFLATED: u16 = 8;

/// A file in a zip file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name, with directories in front of it.
    pub name: String,
    /// Its size.
    pub size: usize,
    packed: usize,
    method: u16,
    flags: u16,
    crc: u32,
    local: usize,
}

/// Whether this begins like a zip file.
pub fn is_zip(data: &[u8]) -> bool {
    u32_at(data, 0) == Some(LOCAL)
}

/// Lists the files.
pub fn entries(data: &[u8]) -> Result<Vec<Entry>, String> {
    let damaged = || "it is not a whole zip file".to_owned();
    let first = data
        .len()
        .checked_sub(END_SIZE)
        .ok_or_else(damaged)?
        .saturating_sub(LONGEST_COMMENT);
    // The end is the last thing in the file, other than a comment that fills the rest.
    let end = (first..=data.len() - END_SIZE)
        .rev()
        .find(|&at| {
            let comment = u16_at(data, at + 20).map(usize::from);
            u32_at(data, at) == Some(END)
                && comment.map(|length| at + END_SIZE + length) == Some(data.len())
        })
        .ok_or_else(damaged)?;
    let number = |offset| u16_at(data, end + offset).unwrap_or_default();
    let count = number(10);
    if (number(4), number(6), number(8)) != (0, 0, count) || count == u16::MAX {
        return Err("it is one of several zip files, or of a kind that is not known".to_owned());
    }
    let mut at = size_at(data, end + 16).ok_or_else(damaged)?;
    let mut entries = Vec::new();
    for _ in 0..count {
        if u32_at(data, at) != Some(CENTRAL) {
            return Err(damaged());
        }
        let length = |offset| u16_at(data, at + offset).map(usize::from);
        let after: Option<usize> = [28, 30, 32].into_iter().map(length).sum();
        let name = length(28)
            .and_then(|length| data.get(at + CENTRAL_SIZE..at + CENTRAL_SIZE + length))
            .and_then(|name| std::str::from_utf8(name).ok())
            .ok_or_else(damaged)?;
        entries.push(Entry {
            name: name.to_owned(),
            flags: u16_at(data, at + 8).ok_or_else(damaged)?,
            method: u16_at(data, at + 10).ok_or_else(damaged)?,
            crc: u32_at(data, at + 16).ok_or_else(damaged)?,
            packed: size_at(data, at + 20).ok_or_else(damaged)?,
            size: size_at(data, at + 24).ok_or_else(damaged)?,
            local: size_at(data, at + 42).ok_or_else(damaged)?,
        });
        at += CENTRAL_SIZE + after.ok_or_else(damaged)?;
    }
    Ok(entries)
}

impl Entry {
    /// Unpacks the file, if it is not larger than `limit`.
    pub fn unpack(&self, data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
        if self.flags & 1 != 0 {
            return Err(format!("{} is encrypted", self.name));
        }
        if self.size > limit {
            return Err(format!(
                "{} is too large: {} bytes, and {limit} at most",
                self.name, self.size
            ));
        }
        let damaged = || format!("{} is damaged in the zip file", self.name);
        if u32_at(data, self.local) != Some(LOCAL) {
            return Err(damaged());
        }
        let length = |offset| u16_at(data, self.local + offset).map(usize::from);
        let skip = length(26).zip(length(28)).ok_or_else(damaged)?;
        let start = self.local + LOCAL_SIZE + skip.0 + skip.1;
        let packed = start
            .checked_add(self.packed)
            .and_then(|end| data.get(start..end))
            .ok_or_else(damaged)?;
        let contents = match self.method {
            STORED => packed.to_vec(),
            DEFLATED => miniz_oxide::inflate::decompress_to_vec_with_limit(packed, self.size)
                .map_err(|_| damaged())?,
            other => {
                return Err(format!(
                    "{} is packed in a way that is not known ({other})",
                    self.name
                ));
            }
        };
        if contents.len() == self.size && crc32(&[&contents]) == self.crc {
            Ok(contents)
        } else {
            Err(damaged())
        }
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn size_at(data: &[u8], at: usize) -> Option<usize> {
    // Larger files have another format.
    u32_at(data, at)
        .filter(|size| *size != u32::MAX)
        .map(|size| size as usize)
}

#[cfg(test)]
mod tests {
    use super::super::made_up::zip;
    use super::*;

    #[test]
    fn files_are_unpacked() {
        let long = b"made up ".repeat(1000);
        for deflate in [false, true] {
            let data = zip(&[("a.txt", b"one"), ("b/c", &long), ("d", b"")], deflate);
            assert!(is_zip(&data));
            let entries = entries(&data).unwrap();
            let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
            assert_eq!(names, ["a.txt", "b/c", "d"]);
            assert_eq!(entries[0].unpack(&data, 3).unwrap(), b"one");
            assert_eq!(entries[1].unpack(&data, 10_000).unwrap(), long);
            assert!(entries[2].unpack(&data, 0).unwrap().is_empty());
            let error = entries[1].unpack(&data, 7999).unwrap_err();
            assert!(error.contains("too large"), "{error}");
        }
    }

    #[test]
    fn a_comment_is_no_problem() {
        let mut data = zip(&[("a", b"one")], true);
        let end = data.len();
        data[end - 2] = 4;
        data.extend_from_slice(b"text");
        assert_eq!(entries(&data).unwrap().len(), 1);
        data.push(0);
        assert!(entries(&data).is_err());
    }

    #[test]
    fn damage_is_noticed() {
        let data = zip(&[("a", &b"made up ".repeat(100))], true);
        for end in 0..data.len() {
            assert!(entries(&data[..end]).is_err(), "{end}");
        }
        // Whatever bit it is, the contents are either right or not there.
        for at in 0..data.len() {
            let mut damaged = data.clone();
            damaged[at] ^= 4;
            let contents = entries(&damaged)
                .and_then(|entries| entries.first().ok_or(String::new())?.unpack(&damaged, 1000));
            assert!(
                contents.is_err() || contents == Ok(b"made up ".repeat(100)),
                "{at}"
            );
        }
        assert!(entries(b"").is_err() && !is_zip(b"PK"));
    }

    #[test]
    fn contents_that_are_larger_than_they_say_are_refused() {
        let mut data = zip(&[("a", &[0; 5000])], true);
        // The size in the list at the end.
        let central = data.len() - END_SIZE - CENTRAL_SIZE - 1;
        data[central + 24..central + 28].copy_from_slice(&100_u32.to_le_bytes());
        let entry = &entries(&data).unwrap()[0];
        assert_eq!(entry.size, 100);
        assert!(entry.unpack(&data, 1000).is_err());
    }

    #[test]
    fn what_is_not_known_is_refused() {
        let data = zip(&[("a", b"one")], false);
        let central = data.len() - END_SIZE - CENTRAL_SIZE - 1;
        for (at, value, why) in [(8, 1, "encrypted"), (10, 12, "not known")] {
            let mut odd = data.clone();
            odd[central + at] = value;
            let error = entries(&odd).unwrap()[0].unpack(&odd, 100).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        // Several disks, and the format for large files.
        let end = data.len() - END_SIZE;
        for (at, value) in [(4, 1), (8, 2)] {
            let mut odd = data.clone();
            odd[end + at] = value;
            assert!(entries(&odd).is_err(), "{at}");
        }
    }
}
