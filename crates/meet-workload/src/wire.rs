//! Packet formats. All integers are big-endian.

use crate::stats::Bucket;

const MAGIC: &[u8; 4] = b"MWK1";
/// Bytes of a media packet before padding.
pub const MEDIA_HEADER: usize = 26;
/// Handshake packets are padded to one size, so the server never sends an unproven address more
/// than it received.
pub const HANDSHAKE_SIZE: usize = 64;
/// Pings match the size of a small WebRTC feedback packet.
pub const PING_SIZE: usize = 100;
/// Buckets that fit in one pong below the usual media packet size.
pub const PONG_BUCKETS: usize = 30;
pub const MAX_PACKET: usize = 1500;

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// Client asks for a call. `cookie` is 0 until the server has sent one.
    Hello {
        nonce: u64,
        cookie: u64,
        profile: u8,
        seconds: u32,
    },
    /// Server asks the client to prove that it owns its address.
    Challenge {
        nonce: u64,
        cookie: u64,
    },
    Accept {
        nonce: u64,
        session: u64,
    },
    Reject {
        nonce: u64,
        reason: u8,
    },
    Media {
        session: u64,
        stream: u8,
        seq: u32,
        sent_us: u64,
    },
    /// `acked` is how many per-second buckets the client already holds.
    Ping {
        session: u64,
        sent_us: u64,
        acked: u32,
    },
    Pong {
        session: u64,
        sent_us: u64,
        skipped: u32,
        errors: u32,
        first: u32,
        buckets: Vec<Bucket>,
    },
    Bye {
        session: u64,
    },
}

pub const REJECT_BUSY: u8 = 1;
pub const REJECT_REQUEST: u8 = 2;

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.0.split_first_chunk::<N>()?;
        self.0 = tail;
        Some(*head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.bytes().map(u8::from_be_bytes)
    }
    fn u16(&mut self) -> Option<u16> {
        self.bytes().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.bytes().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.bytes().map(u64::from_be_bytes)
    }
}

/// Every field of a bucket, in wire order.
macro_rules! bucket_fields {
    ($do:ident) => {
        $do!(
            audio_expected,
            audio_received,
            audio_late,
            video_expected,
            video_received,
            frames_expected,
            frames_complete,
            freezes,
            reordered,
            delay_p50,
            delay_p95,
            delay_max,
            max_gap_ms
        )
    };
}

impl Message {
    /// Encodes the message, padded to `size` bytes where that is larger.
    pub fn encode(&self, size: usize) -> Vec<u8> {
        let mut b = Vec::with_capacity(size.max(64));
        b.extend(MAGIC);
        match self {
            Message::Hello {
                nonce,
                cookie,
                profile,
                seconds,
            } => {
                b.push(1);
                b.extend(nonce.to_be_bytes());
                b.extend(cookie.to_be_bytes());
                b.push(*profile);
                b.extend(seconds.to_be_bytes());
            }
            Message::Challenge { nonce, cookie } => {
                b.push(2);
                b.extend(nonce.to_be_bytes());
                b.extend(cookie.to_be_bytes());
            }
            Message::Accept { nonce, session } => {
                b.push(3);
                b.extend(nonce.to_be_bytes());
                b.extend(session.to_be_bytes());
            }
            Message::Reject { nonce, reason } => {
                b.push(4);
                b.extend(nonce.to_be_bytes());
                b.push(*reason);
            }
            Message::Media {
                session,
                stream,
                seq,
                sent_us,
            } => {
                b.push(5);
                b.extend(session.to_be_bytes());
                b.push(*stream);
                b.extend(seq.to_be_bytes());
                b.extend(sent_us.to_be_bytes());
            }
            Message::Ping {
                session,
                sent_us,
                acked,
            } => {
                b.push(6);
                b.extend(session.to_be_bytes());
                b.extend(sent_us.to_be_bytes());
                b.extend(acked.to_be_bytes());
            }
            Message::Pong {
                session,
                sent_us,
                skipped,
                errors,
                first,
                buckets,
            } => {
                b.push(7);
                b.extend(session.to_be_bytes());
                b.extend(sent_us.to_be_bytes());
                b.extend(skipped.to_be_bytes());
                b.extend(errors.to_be_bytes());
                b.extend(first.to_be_bytes());
                b.push(buckets.len() as u8);
                for bucket in buckets {
                    b.extend(bucket.freeze_ms.to_be_bytes());
                    macro_rules! put {
                        ($($f:ident),*) => { $( b.extend(bucket.$f.to_be_bytes()); )* };
                    }
                    bucket_fields!(put);
                }
            }
            Message::Bye { session } => {
                b.push(8);
                b.extend(session.to_be_bytes());
            }
        }
        if b.len() < size {
            b.resize(size, 0);
        }
        b
    }

    pub fn decode(data: &[u8]) -> Option<Message> {
        let mut r = Reader(data.strip_prefix(MAGIC)?);
        Some(match r.u8()? {
            1 => Message::Hello {
                nonce: r.u64()?,
                cookie: r.u64()?,
                profile: r.u8()?,
                seconds: r.u32()?,
            },
            2 => Message::Challenge {
                nonce: r.u64()?,
                cookie: r.u64()?,
            },
            3 => Message::Accept {
                nonce: r.u64()?,
                session: r.u64()?,
            },
            4 => Message::Reject {
                nonce: r.u64()?,
                reason: r.u8()?,
            },
            5 => Message::Media {
                session: r.u64()?,
                stream: r.u8()?,
                seq: r.u32()?,
                sent_us: r.u64()?,
            },
            6 => Message::Ping {
                session: r.u64()?,
                sent_us: r.u64()?,
                acked: r.u32()?,
            },
            7 => {
                let (session, sent_us) = (r.u64()?, r.u64()?);
                let (skipped, errors, first) = (r.u32()?, r.u32()?, r.u32()?);
                let count = r.u8()?;
                let mut buckets = Vec::new();
                for i in 0..u32::from(count) {
                    let mut bucket = Bucket {
                        second: first.checked_add(i)?,
                        freeze_ms: r.u32()?,
                        ..Bucket::default()
                    };
                    macro_rules! get {
                        ($($f:ident),*) => { $( bucket.$f = r.u16()?; )* };
                    }
                    bucket_fields!(get);
                    buckets.push(bucket);
                }
                Message::Pong {
                    session,
                    sent_us,
                    skipped,
                    errors,
                    first,
                    buckets,
                }
            }
            8 => Message::Bye { session: r.u64()? },
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<Message> {
        let bucket = Bucket {
            second: 9,
            audio_expected: 50,
            delay_max: 1234,
            freeze_ms: 70_000,
            max_gap_ms: 7,
            ..Bucket::default()
        };
        vec![
            Message::Hello {
                nonce: 1,
                cookie: u64::MAX,
                profile: 3,
                seconds: 120,
            },
            Message::Challenge {
                nonce: 1,
                cookie: 2,
            },
            Message::Accept {
                nonce: 1,
                session: 2,
            },
            Message::Reject {
                nonce: 1,
                reason: REJECT_BUSY,
            },
            Message::Media {
                session: 5,
                stream: 2,
                seq: 77,
                sent_us: 1 << 40,
            },
            Message::Ping {
                session: 5,
                sent_us: 9,
                acked: 3,
            },
            Message::Pong {
                session: 5,
                sent_us: 9,
                skipped: 1,
                errors: 2,
                first: 9,
                buckets: vec![bucket],
            },
            Message::Bye { session: 5 },
        ]
    }

    #[test]
    fn round_trips_with_and_without_padding() {
        for m in samples() {
            for size in [0, 100, 1200] {
                assert_eq!(Message::decode(&m.encode(size)), Some(m.clone()));
            }
        }
    }

    #[test]
    fn media_header_size_is_exact() {
        let m = Message::Media {
            session: 5,
            stream: 2,
            seq: 77,
            sent_us: 1,
        };
        assert_eq!(m.encode(0).len(), MEDIA_HEADER);
        assert_eq!(m.encode(1200).len(), 1200);
    }

    #[test]
    fn a_full_pong_fits_one_packet() {
        let buckets = vec![Bucket::default(); PONG_BUCKETS];
        let pong = Message::Pong {
            session: 1,
            sent_us: 1,
            skipped: 0,
            errors: 0,
            first: 0,
            buckets,
        };
        assert!(pong.encode(0).len() <= 1200, "{}", pong.encode(0).len());
    }

    #[test]
    fn truncated_or_foreign_packets_are_ignored() {
        for m in samples() {
            let bytes = m.encode(0);
            for n in 0..bytes.len() {
                assert_eq!(Message::decode(&bytes[..n]), None);
            }
        }
        assert_eq!(Message::decode(b"GET / HTTP/1.1"), None);
        assert_eq!(Message::decode(b"MWK1\xff"), None);
    }
}
