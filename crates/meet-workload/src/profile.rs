//! What a Meet call puts on the wire. The numbers and their sources are in this crate's README.

/// WebRTC's usual upper bound on a media packet's UDP payload, in bytes.
const MAX_PAYLOAD: u64 = 1200;
/// WebRTC's pacer releases packets in bursts this far apart.
const PACER_TICK_US: u64 = 5_000;
/// The pacer may send at this multiple of the stream's bitrate, in percent.
const PACER_PERCENT: u64 = 250;
/// Relative frame sizes over a three-temporal-layer pattern, in thousandths. The mean is 1000.
const TEMPORAL_LAYERS: [u64; 4] = [1600, 600, 1200, 600];
/// A key frame opens each stream, and repeats as when people join or the speaker changes.
const KEYFRAME_INTERVAL_S: u64 = 20;
const KEYFRAME_FACTOR: u64 = 4;
/// Offset between streams, so that frames of different streams do not line up.
const STREAM_PHASE_US: u64 = 1_300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Media {
    Audio,
    Video,
}

/// One RTP-like stream. `bitrate` counts UDP payload bits per second.
#[derive(Clone, Copy, Debug)]
pub struct StreamSpec {
    pub media: Media,
    pub label: &'static str,
    pub bitrate: u64,
    pub fps: u64,
}

const fn audio() -> StreamSpec {
    // Opus: one packet per 20 ms. 110 bytes is 32 kbps of audio plus RTP and SRTP overhead.
    StreamSpec {
        media: Media::Audio,
        label: "audio",
        bitrate: 44_000,
        fps: 50,
    }
}

const fn video(label: &'static str, kbps: u64, fps: u64) -> StreamSpec {
    StreamSpec {
        media: Media::Video,
        label,
        bitrate: kbps * 1000,
        fps,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub id: u8,
    pub name: &'static str,
    pub about: &'static str,
    /// Client to server.
    pub up: &'static [StreamSpec],
    /// Server to client.
    pub down: &'static [StreamSpec],
}

pub const PROFILES: &[Profile] = &[
    Profile {
        id: 1,
        name: "audio",
        about: "Audio only",
        up: &[audio()],
        down: &[audio()],
    },
    Profile {
        id: 2,
        name: "pair",
        about: "One other person, 720p both ways",
        up: &[audio(), video("720p", 1500, 30)],
        down: &[audio(), video("720p", 1500, 30)],
    },
    Profile {
        id: 3,
        name: "group",
        about: "Group call: 720p out, one 720p tile and five 360p tiles in",
        up: &[audio(), video("720p", 1500, 30)],
        down: &[
            audio(),
            audio(),
            audio(),
            video("720p", 1500, 30),
            video("360p", 400, 30),
            video("360p", 400, 30),
            video("360p", 400, 30),
            video("360p", 400, 30),
            video("360p", 400, 30),
        ],
    },
    Profile {
        id: 4,
        name: "hd",
        about: "One other person, 1080p both ways",
        up: &[audio(), video("1080p", 3400, 30)],
        down: &[audio(), video("1080p", 3400, 30)],
    },
];

pub fn by_name(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.name == name)
}

pub fn by_id(id: u8) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id == id)
}

/// One packet of a schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// When to send it, from the start of the call.
    pub due_us: u64,
    /// When the first packet of the same frame is due.
    pub frame_due_us: u64,
    pub stream: u8,
    /// Position in the stream, with no gaps.
    pub seq: u32,
    pub frame: u32,
    /// Packets in the frame.
    pub frame_packets: u16,
    /// UDP payload bytes.
    pub size: u16,
}

/// A small deterministic generator, so both ends compute the same schedule.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn stream_schedule(index: usize, spec: &StreamSpec, duration_us: u64, out: &mut Vec<Packet>) {
    let mut random = SplitMix(index as u64);
    let phase = STREAM_PHASE_US * index as u64;
    let mean = spec.bitrate / 8 / spec.fps;
    let key_interval = KEYFRAME_INTERVAL_S * spec.fps;
    let mut seq = 0;
    // When the pacer may send the next packet, from the stream's own start.
    let mut pacer_free = 0;
    for frame in 0u64.. {
        let at = frame * 1_000_000 / spec.fps;
        if phase + at >= duration_us {
            break;
        }
        let bytes = match spec.media {
            Media::Audio => mean,
            Media::Video => {
                let layer = TEMPORAL_LAYERS[(frame % 4) as usize];
                let jitter = 700 + random.next() % 601;
                let key = if frame % key_interval == 0 {
                    KEYFRAME_FACTOR
                } else {
                    1
                };
                // Other frames shrink so that key frames do not raise the average.
                let budget = (key_interval - KEYFRAME_FACTOR) * 1000 / (key_interval - 1);
                let share = if key == 1 { budget } else { 1000 * key };
                let weight = if key == 1 {
                    layer * jitter / 1000
                } else {
                    1000
                };
                mean * share / 1000 * weight / 1000
            }
        };
        let count = bytes.div_ceil(MAX_PAYLOAD).max(1);
        let mut packets = Vec::with_capacity(count as usize);
        for i in 0..count {
            // Split evenly, as WebRTC's packetizers do.
            let size = bytes * (i + 1) / count - bytes * i / count;
            let free = pacer_free.max(at);
            let due = phase + free.div_ceil(PACER_TICK_US) * PACER_TICK_US;
            pacer_free = free + size * 8 * 1_000_000 * 100 / (spec.bitrate * PACER_PERCENT);
            packets.push((due, size));
        }
        // Leave out a frame that would not finish before the end.
        if packets.last().is_some_and(|p| p.0 >= duration_us) {
            break;
        }
        let frame_due_us = packets[0].0;
        for (due_us, size) in packets {
            out.push(Packet {
                due_us,
                frame_due_us,
                stream: index as u8,
                seq,
                frame: frame as u32,
                frame_packets: count as u16,
                size: size as u16,
            });
            seq += 1;
        }
    }
}

/// Every packet of a direction, in sending order.
pub fn schedule(streams: &[StreamSpec], seconds: u32) -> Vec<Packet> {
    let mut packets = Vec::new();
    for (index, spec) in streams.iter().enumerate() {
        stream_schedule(index, spec, u64::from(seconds) * 1_000_000, &mut packets);
    }
    packets.sort_by_key(|p| (p.due_us, p.stream, p.seq));
    packets
}

/// Average load of a direction.
#[derive(Clone, Copy, Debug)]
pub struct Load {
    pub kbps: f64,
    pub packets_per_second: f64,
    pub mean_bytes: f64,
}

pub fn load(streams: &[StreamSpec]) -> Load {
    let seconds = 2 * KEYFRAME_INTERVAL_S as u32;
    let packets = schedule(streams, seconds);
    let bytes: u64 = packets.iter().map(|p| u64::from(p.size)).sum();
    Load {
        kbps: bytes as f64 * 8.0 / 1000.0 / f64::from(seconds),
        packets_per_second: packets.len() as f64 / f64::from(seconds),
        mean_bytes: bytes as f64 / packets.len() as f64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn ids_and_names_are_unique() {
        for p in PROFILES {
            assert_eq!(by_id(p.id).unwrap().name, p.name);
            assert_eq!(by_name(p.name).unwrap().id, p.id);
        }
    }

    #[test]
    fn matches_the_published_meet_capture() {
        // Carrascosa and Bellalta (arXiv 2009.09786), table 5: a 720p Meet call averaging 24 fps
        // and 1.63 Mbps had 1061.3-byte RTP packets, 5.28 ms apart.
        let load = load(&[video("720p", 1630, 24)]);
        assert!((load.kbps - 1630.0).abs() < 50.0, "{load:?}");
        assert!((load.mean_bytes - 1061.3).abs() < 80.0, "{load:?}");
        let gap_ms = 1000.0 / load.packets_per_second;
        assert!((gap_ms - 5.28).abs() < 0.5, "{gap_ms}");
    }

    #[test]
    fn stays_within_google_limits() {
        // Google's network guide, for individuals: kbps up to these, per direction.
        for (name, up, down) in [
            ("audio", 100.0, 100.0),
            ("pair", 1700.0, 1700.0),
            ("group", 1700.0, 4000.0),
            ("hd", 3600.0, 3600.0),
        ] {
            let p = by_name(name).unwrap();
            assert!(load(p.up).kbps <= up, "{name} up {:?}", load(p.up));
            assert!(load(p.down).kbps <= down, "{name} down {:?}", load(p.down));
        }
    }

    #[test]
    fn bitrates_match_their_specs() {
        for p in PROFILES {
            for spec in p.up.iter().chain(p.down) {
                let kbps = load(&[*spec]).kbps;
                let want = spec.bitrate as f64 / 1000.0;
                assert!(
                    (kbps / want - 1.0).abs() < 0.05,
                    "{} {}: {kbps}",
                    p.name,
                    spec.label
                );
            }
        }
    }

    #[test]
    fn schedule_is_deterministic_ordered_and_bounded() {
        for p in PROFILES {
            let packets = schedule(p.down, 25);
            assert_eq!(packets, schedule(p.down, 25));
            assert!(packets.windows(2).all(|w| w[0].due_us <= w[1].due_us));
            assert!(packets.iter().all(|x| x.due_us < 25_000_000));
            assert!(packets.iter().all(|x| u64::from(x.size) <= MAX_PAYLOAD));
            assert!(
                packets
                    .iter()
                    .all(|x| usize::from(x.size) >= crate::wire::MEDIA_HEADER)
            );
            let mut next: HashMap<u8, u32> = HashMap::new();
            let mut frames: HashMap<(u8, u32), u16> = HashMap::new();
            for x in &packets {
                let n = next.entry(x.stream).or_default();
                assert_eq!(
                    x.seq, *n,
                    "sequence numbers have no gaps and follow sending order"
                );
                *n += 1;
                *frames.entry((x.stream, x.frame)).or_default() += 1;
            }
            assert!(
                packets
                    .iter()
                    .all(|x| frames[&(x.stream, x.frame)] == x.frame_packets)
            );
        }
    }

    #[test]
    fn a_longer_call_extends_a_shorter_one() {
        let p = by_name("group").unwrap();
        let (short, long) = (schedule(p.up, 5), schedule(p.up, 10));
        assert_eq!(short[..100], long[..100]);
    }

    #[test]
    fn audio_is_fifty_packets_a_second() {
        let load = load(&[audio()]);
        assert!((load.packets_per_second - 50.0).abs() < 0.1);
        assert!((load.mean_bytes - 110.0).abs() < 0.1);
    }
}
