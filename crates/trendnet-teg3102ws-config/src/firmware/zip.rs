//! As much of zip files as TRENDnet's have.
//!
//! What is in a zip file is told twice: in front of each file, and in a list at the end. Programs differ in what they
//! believe, and in what they make of the rest. So both have to say the same, and there must not be any rest. Then this finds
//! what a person finds who unpacks it with another program.

use super::crc::crc32;

/// The signatures of the parts of a zip file.
const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;

/// The sizes of these parts without what comes after them.
const LOCAL_SIZE: usize = 30;
const CENTRAL_SIZE: usize = 46;
const END_SIZE: usize = 22;
const DESCRIPTOR_SIZE: usize = 16;

/// The longest comment at the end.
const LONGEST_COMMENT: usize = 0xffff;

/// The most files. TRENDnet's have three.
const MOST_FILES: u16 = 100;

/// The flag of contents whose checksum and sizes come behind them, in a part of its own.
const HAS_DESCRIPTOR: u16 = 1 << 3;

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
    if (number(4), number(6), number(8)) != (0, 0, count) || count > MOST_FILES {
        return Err("it is one of several zip files, or of a kind that is not known".to_owned());
    }
    let start = size_at(data, end + 16).ok_or_else(damaged)?;
    let mut at = start;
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
    let fills = entries
        .iter()
        .try_fold(0, |next, entry: &Entry| entry.end(data, next));
    let list_size = size_at(data, end + 12);
    if at != end || list_size != end.checked_sub(start) || fills != Some(start) {
        return Err(
            "the list of what is in the zip file does not fit to the rest of it, so other programs may find something \
             else in it"
                .to_owned(),
        );
    }
    Ok(entries)
}

impl Entry {
    /// Where the contents begin.
    fn start(&self, data: &[u8]) -> Option<usize> {
        let length = |offset| u16_at(data, self.local + offset).map(usize::from);
        Some(self.local + LOCAL_SIZE + length(26)? + length(28)?)
    }

    /// Where the next part of the zip file begins, if this one begins at `at`, and says the same about itself as the list.
    fn end(&self, data: &[u8], at: usize) -> Option<usize> {
        let numbers = |at: usize| {
            Some([
                u32_at(data, at)?,
                u32_at(data, at + 4)?,
                u32_at(data, at + 8)?,
            ])
        };
        let listed = [self.crc, self.packed as u32, self.size as u32];
        let has_descriptor = self.flags & HAS_DESCRIPTOR != 0;
        let name = at + LOCAL_SIZE;
        let same = self.local == at
            && u32_at(data, at) == Some(LOCAL)
            && u16_at(data, at + 6) == Some(self.flags)
            && u16_at(data, at + 8) == Some(self.method)
            && numbers(at + 14) == Some(if has_descriptor { [0; 3] } else { listed })
            && usize::from(u16_at(data, at + 26)?) == self.name.len()
            && data.get(name..name + self.name.len()) == Some(self.name.as_bytes());
        let end = self
            .start(data)?
            .checked_add(self.packed)
            .filter(|_| same)?;
        if !has_descriptor {
            return Some(end);
        }
        let described = u32_at(data, end) == Some(DESCRIPTOR) && numbers(end + 4) == Some(listed);
        described.then_some(end + DESCRIPTOR_SIZE)
    }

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
        let start = self.start(data).ok_or_else(damaged)?;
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
        // The size in the list at the end, and in front of the file.
        let central = data.len() - END_SIZE - CENTRAL_SIZE - 1;
        for at in [central + 24, 22] {
            data[at..at + 4].copy_from_slice(&100_u32.to_le_bytes());
        }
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
            odd[at - 2] = value;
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

    /// Whoever unpacks it with another program has to find the same.
    #[test]
    fn other_programs_find_nothing_else() {
        let files: [(&str, &[u8]); 2] = [("a", b"one"), ("b", b"two")];
        let data = zip(&files, true);
        assert_eq!(entries(&data).unwrap().len(), 2);
        let end = data.len() - END_SIZE;
        let odd = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut odd = data.clone();
            change(&mut odd);
            assert!(entries(&odd).is_err());
        };
        // A list with more files than the end says, or with another size.
        odd(&|data| [8, 10].into_iter().for_each(|at| data[end + at] = 1));
        odd(&|data| data[end + 12] += 1);
        // Something in front, between and behind.
        odd(&|data| drop(data.splice(0..0, *b"more")));
        odd(&|data| drop(data.splice(end..end, *b"more")));
        let list = end - 2 * (CENTRAL_SIZE + 1);
        odd(&|data| {
            data.splice(list..list, *b"more");
            let at = end + 4 + 16;
            data[at..at + 4].copy_from_slice(&(list as u32 + 4).to_le_bytes());
        });
        // One more file in the list, with the contents of another one.
        odd(&|data| {
            let first = data[list..list + CENTRAL_SIZE + 1].to_vec();
            let end = end + first.len();
            data.splice(end - first.len()..end - first.len(), first);
            data[end + 12] += CENTRAL_SIZE as u8 + 1;
        });
        // Another file without its end in front of this one. The place of the list is that of the other one.
        let hidden = zip(&[("c", b"x"), ("d", b"y")], true);
        odd(&|data| drop(data.splice(0..0, hidden[..hidden.len() - END_SIZE].to_vec())));
        // What is in front of the file says something else than the list: flags, method, checksum, sizes, name.
        for at in [6, 8, 14, 18, 22, 30] {
            odd(&|data| data[at] ^= 2);
        }
        // Too many to look at.
        let many: Vec<(String, &[u8])> = (0..=MOST_FILES)
            .map(|n| (n.to_string(), &b""[..]))
            .collect();
        let many: Vec<_> = many
            .iter()
            .map(|(name, data)| (name.as_str(), *data))
            .collect();
        assert!(entries(&zip(&many, false)).is_err());
        assert!(entries(&zip(&many[1..], false)).is_ok());
    }

    /// Like those that TRENDnet's newer files have.
    #[test]
    fn sizes_can_come_behind_the_contents() {
        let with_descriptor = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut data = zip(&[("a", b"one")], false);
            let end = data.len() - END_SIZE;
            let central = end - CENTRAL_SIZE - 1;
            let numbers = data[14..26].to_vec();
            data[14..26].fill(0);
            data[6] = 8;
            data[central + 8] = 8;
            let place = (central + DESCRIPTOR_SIZE) as u32;
            data[end + 16..end + 20].copy_from_slice(&place.to_le_bytes());
            let mut descriptor = DESCRIPTOR.to_le_bytes().to_vec();
            descriptor.extend(numbers);
            data.splice(central..central, descriptor);
            change(&mut data);
            entries(&data).map(|entries| entries[0].unpack(&data, 100))
        };
        assert_eq!(with_descriptor(&|_| {}), Ok(Ok(b"one".to_vec())));
        // In front, at the beginning of what comes behind, and in it.
        for at in [14, 34, 38, 42, 46] {
            assert!(with_descriptor(&|data| data[at] ^= 1).is_err(), "{at}");
        }
    }
}
