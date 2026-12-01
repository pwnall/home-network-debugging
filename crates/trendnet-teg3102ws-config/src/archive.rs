//! What is in the file in which the switch packs its flash: a header of 64 bytes, and a tar archive.

use std::collections::BTreeMap;

use crate::tar;

const HEADER: usize = 64;

/// Whether the settings in two backups differ. `None` if that cannot be told.
///
/// Two backups of the same flash are not the same bytes: the header has a time and checksums, and the switch writes
/// the file with the passwords anew each time.
pub fn differ(one: &[u8], other: &[u8]) -> Option<bool> {
    if one == other {
        return Some(false);
    }
    Some(files(one)? != files(other)?)
}

/// The files with their contents. `None` if this is not what is known of the switch.
pub fn files(backup: &[u8]) -> Option<BTreeMap<&[u8], &[u8]>> {
    let archive = tar::read(backup.get(HEADER..)?)?;
    let files: BTreeMap<_, _> = archive
        .entries
        .iter()
        .map(|entry| (entry.name, entry.contents))
        .collect();
    (!files.is_empty()).then_some(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tar::BLOCK;

    fn backup(stamp: u8, files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut all = vec![stamp; HEADER];
        for (name, contents, time) in files {
            let mut entry = [0; BLOCK];
            entry[..name.len()].copy_from_slice(name.as_bytes());
            entry[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
            entry[136..148].copy_from_slice(format!("{time:011o}\0").as_bytes());
            entry[148..156].fill(b' ');
            let sum: usize = entry.iter().map(|&byte| usize::from(byte)).sum();
            entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            all.extend_from_slice(&entry);
            all.extend_from_slice(contents);
            all.resize(HEADER + (all.len() - HEADER).next_multiple_of(BLOCK), 0);
        }
        all.resize(all.len() + 2 * BLOCK, 0);
        all
    }

    #[test]
    fn times_and_headers_are_not_settings() {
        let one = backup(1, &[("a", b"settings", 5), ("b", b"", 5)]);
        let same = backup(2, &[("a", b"settings", 6), ("b", b"", 7)]);
        assert_ne!(one, same);
        assert_eq!(differ(&one, &same), Some(false));
        let empty = backup(1, &[("a", b"settings", 5)]);
        for other in [
            backup(1, &[("a", b"Settings", 5), ("b", b"", 5)]),
            backup(1, &[("a", b"settings", 5), ("c", b"", 5)]),
            backup(1, &[("a", b"settings", 5), ("b", &[7; 600], 5)]),
            empty,
        ] {
            assert_eq!(differ(&one, &other), Some(true));
        }
    }

    #[test]
    fn what_is_not_understood_is_not_compared() {
        let good = backup(1, &[("a", &[7; 600], 5), ("b", b"x", 5)]);
        assert_eq!(differ(b"x", b"x"), Some(false));
        assert_eq!(differ(b"x", b"y"), None);
        assert_eq!(differ(&good, b"y"), None);
        assert_eq!(differ(&good, &backup(1, &[])), None);
        for end in 0..good.len() - 2 * BLOCK {
            assert_eq!(differ(&good, &good[..end]), None, "{end}");
        }
        let mut damaged = good.clone();
        damaged[HEADER + 130] ^= 1;
        assert_eq!(differ(&good, &damaged), None);
    }
}
