//! The two checksums in a file with firmware.

/// The polynomial of both, in reverse.
const POLYNOMIAL: u32 = 0xedb8_8320;

const TABLE: [u32; 256] = table();

const fn table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = match value & 1 {
                0 => value >> 1,
                _ => (value >> 1) ^ POLYNOMIAL,
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

fn update(crc: u32, data: &[u8]) -> u32 {
    data.iter().fold(crc, |crc, &byte| {
        TABLE[usize::from(crc as u8 ^ byte)] ^ (crc >> 8)
    })
}

/// CRC-32 as in zip files and in headers of U-Boot.
pub fn crc32(parts: &[&[u8]]) -> u32 {
    !parts.iter().fold(!0, |crc, part| update(crc, part))
}

/// The same, but it begins with 0, and nothing is inverted. The outer header has this one.
pub fn plain_crc32(parts: &[&[u8]]) -> u32 {
    parts.iter().fold(0, |crc, part| update(crc, part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_are_the_known_ones() {
        assert_eq!(crc32(&[b"123456789"]), 0xcbf4_3926);
        assert_eq!(crc32(&[b"1234", b"", b"56789"]), 0xcbf4_3926);
        assert_eq!(crc32(&[]), 0);
        // Zeros at the beginning make no difference here.
        assert_eq!(plain_crc32(&[b"123456789"]), 0x2dfd_2d88);
        assert_eq!(plain_crc32(&[&[0; 5], b"1234", b"56789"]), 0x2dfd_2d88);
        assert_eq!(plain_crc32(&[&[0; 64]]), 0);
    }
}
