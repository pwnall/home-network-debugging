//! What the fake switch does with firmware.
//!
//! What it does by default is what was seen once on a real switch, with version 1.00.16 in both partitions. What was not
//! seen, or is only a guess, has a knob: `docs/switch-analysis.md` has the details.

use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use trendnet_teg3102ws_config::clock::utc;
use trendnet_teg3102ws_config::firmware::FirmwareMemory;

/// What the switch shows about a partition.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    pub version: String,
    pub size: u64,
    pub created: String,
}

impl Shown {
    pub fn version(version: &str) -> Self {
        Self {
            version: format!("IMG-{version}"),
            size: 20_754_097,
            created: "2026/4/8_11:36".to_owned(),
        }
    }

    /// What a partition shows after a write that did not end.
    pub fn damaged() -> Self {
        Self {
            version: String::new(),
            size: 0,
            created: String::new(),
        }
    }

    /// Reads it from the kernel in a file, like the switch does with the first 100 bytes.
    fn of(imag: &[u8]) -> Option<Self> {
        let mut at = 64;
        loop {
            let header = imag.get(at..at + 512)?;
            let size = std::str::from_utf8(&header[124..135]).ok()?;
            let size = usize::from_str_radix(size, 8).ok()?;
            if header.starts_with(b"image/series_vmlinux.bix\0") {
                let kernel = imag.get(at + 512..at + 576)?;
                let number = |at: usize| u32::from_be_bytes(kernel[at..at + 4].try_into().unwrap());
                let name = kernel[0x20..].split(|&byte| byte == 0).next()?;
                return Some(Self {
                    version: std::str::from_utf8(name).ok()?.trim().to_owned(),
                    size: number(0x0c).into(),
                    created: shown_time(&utc(number(8).into())),
                });
            }
            at += 512 + size.next_multiple_of(512);
        }
    }
}

/// `2027-03-04 05:06:07` as the switch shows it.
fn shown_time(utc: &str) -> String {
    let (date, time) = utc.split_once(' ').unwrap();
    let numbers: Vec<_> = date
        .split('-')
        .map(|number| number.trim_start_matches('0'))
        .collect();
    format!("{}_{}", numbers.join("/"), &time[..5])
}

/// A part of a request with a file.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    pub name: String,
    pub file_name: String,
    pub kind: String,
    pub contents: Vec<u8>,
}

/// Takes a request with files apart, like programs for browsers do.
pub fn parse_multipart(content_type: &str, body: &[u8]) -> Option<Vec<Part>> {
    let boundary = content_type.strip_prefix("multipart/form-data; boundary=")?;
    let start = format!("--{boundary}\r\n").into_bytes();
    let between = format!("\r\n--{boundary}").into_bytes();
    let mut rest = body.strip_prefix(&start[..])?;
    let mut parts = Vec::new();
    loop {
        let end = find(rest, &between)?;
        let (part, after) = rest.split_at(end);
        let head_end = find(part, b"\r\n\r\n")?;
        let head = std::str::from_utf8(&part[..head_end]).ok()?;
        let value = |name: &str| -> Option<String> {
            head.lines().find_map(|line| {
                let (found, value) = line.split_once(": ")?;
                (found == name).then(|| value.to_owned())
            })
        };
        let disposition = value("Content-Disposition")?;
        let attribute = |name: &str| -> Option<String> {
            let from = disposition.split_once(&format!("; {name}=\""))?.1;
            Some(from.split_once('"')?.0.to_owned())
        };
        parts.push(Part {
            name: attribute("name")?,
            file_name: attribute("filename")?,
            kind: value("Content-Type")?,
            contents: part[head_end + 4..].to_vec(),
        });
        let after = &after[between.len()..];
        if after == b"--\r\n" {
            return Some(parts);
        }
        rest = after.strip_prefix(b"\r\n")?;
    }
}

fn find(data: &[u8], text: &[u8]) -> Option<usize> {
    data.windows(text.len()).position(|window| window == text)
}

/// Makes everything that is remembered older, as if it had been longer ago.
pub fn make_older(memory: &mut FirmwareMemory, seconds: u64) {
    let writes = memory.writing.iter_mut().chain(&mut memory.written);
    let said = memory.foreign.iter_mut().chain(&mut memory.left_over);
    let events = writes
        .map(|record| &mut record.event)
        .chain(memory.activated.iter_mut().map(|record| &mut record.event))
        .chain(memory.started.iter_mut().map(|record| &mut record.event))
        .chain(memory.seen.iter_mut().map(|record| &mut record.event))
        .chain(memory.good.iter_mut().map(|record| &mut record.event))
        .chain(said.map(|record| &mut record.event));
    for event in events {
        for moment in [Some(&mut event.when), event.last_look.as_mut()]
            .into_iter()
            .flatten()
        {
            moment.unix_time -= seconds;
        }
    }
    if let Some(record) = &mut memory.verified {
        record.when.unix_time -= seconds;
        record.first_unix_time -= seconds;
    }
}

/// How a write ends.
#[derive(Debug, Clone, PartialEq)]
pub enum Ends {
    /// As 1.00.16 does, whatever came of it: that it is finished, and that nothing goes on.
    Finishes,
    /// `upgradeFinish` with another status. The page takes that for a success.
    FinishesAs(&'static str),
    /// A status, without `upgradeFinish`. The page waits for ever.
    Says(&'static str),
    /// It stays at it.
    Never,
    /// The switch restarts in the middle.
    Restarts,
}

/// What a version does that is older than the one that saved the settings. 1.00.14 is the same
/// program as 1.00.16, and was tried, and does none of it. So all of it is a guess.
#[derive(Debug, Clone, Default)]
pub struct Older {
    /// Starts with the settings of the factory.
    pub loses_settings: bool,
    /// Also saves them, so that the newer version gets them as well.
    pub resets_saved: bool,
    /// Also has the address of the factory.
    pub moves: bool,
    /// Also has the password of the factory.
    pub forgets_password: bool,
    /// Does not know the questions about uploads and writes.
    pub does_not_tell: bool,
    /// What it says instead of that nothing is being written.
    pub says: Option<&'static str>,
    /// Shows the partitions in other words.
    pub shows_otherwise: bool,
    /// Paths that it does not know.
    pub lacks: BTreeSet<&'static str>,
}

/// The version that saved the settings.
const SAVED_BY: &str = "v1.00.16";

#[derive(Debug, Clone)]
struct Write {
    partitions: Vec<u8>,
    began: Instant,
}

pub struct Firmware {
    /// What the switch shows.
    pub shown: [Shown; 2],
    /// What is in the flash, and shown after the next start.
    flash: [Shown; 2],
    pub active: u8,
    pub running: u8,
    /// What the status shows.
    pub version: String,
    pub hardware: String,
    pub flash_type: String,
    pub partition_count: u64,
    /// The file that was uploaded, and when it was checked.
    staged: Option<(Vec<u8>, Option<Instant>)>,
    /// How much of a file is there, if its upload did not end.
    pub uploading: Option<u64>,
    /// Whether the upload that goes on should end.
    pub cancelled: bool,
    /// Whether the connection of an upload ended before it was cancelled.
    pub ended_uncancelled: bool,
    write: Option<Write>,
    /// Whether an upload deleted what the write reads.
    spoiled: bool,
    pub finish: bool,
    pub status: String,

    // Knobs.
    /// How long a write takes.
    pub write_time: Duration,
    /// Whether the request to write is answered when the write is over, as opposed to at once.
    pub answers_at_end: bool,
    /// Does not answer anything while it writes.
    pub stalls: bool,
    pub ends: Ends,
    /// Says that it wrote, and did not.
    pub keeps_old: bool,
    /// Also chooses what it wrote for the next start.
    pub moves_active: bool,
    /// Also writes the other partition.
    pub writes_both: bool,
    /// What the check says is in the file, whatever is in it.
    pub says_version: Option<String>,
    /// Refuses the file when it is checked.
    pub check_code: i64,
    /// Refuses the file when it is uploaded.
    pub upload_code: i64,
    /// Ends the connection after so many bytes of a file.
    pub upload_stops_after: Option<usize>,
    /// Does not receive more than so many bytes of a file, until it is told to stop.
    pub upload_hangs_after: Option<usize>,
    /// Answers an upload as if there were no session.
    pub upload_unauthorized: bool,
    /// Ends all sessions once a file is there.
    pub session_ends_in_upload: bool,
    /// Does not forget about files.
    pub keeps_files: bool,
    /// For how long a file is held after it was checked.
    pub hold: Duration,
    /// Does not know the questions about uploads and writes.
    pub does_not_tell: bool,
    /// Somebody else writes or changes something while the file is checked.
    pub active_moves_at_check: bool,
    /// What takes how long once, after a file was checked: a path, whose question has to come after one for the partitions
    /// if it is another one.
    pub slow_look: Option<(&'static str, Duration)>,
    /// What it says first when it is asked whether firmware is being written.
    pub says_first: VecDeque<String>,
    /// Answers the question whether firmware is being written with an HTTP status.
    pub upgrade_status_fails: Option<u16>,
    /// Does not answer it at all.
    pub upgrade_status_hangs_up: bool,
    /// A partition that does not start, so that the other one does. What is active stays. A guess.
    pub does_not_start: Option<u8>,
    /// What an older version does.
    pub older: Older,

    // Records.
    /// Whether the partitions were looked at with a file that was checked.
    looked: bool,
    /// Whether something took long.
    pub is_slow: bool,
    pub uploads: Vec<Part>,
    pub written: Vec<(u8, Vec<u8>)>,
    /// What must never happen.
    pub harm: Vec<String>,
}

impl Firmware {
    pub fn new() -> Self {
        let both = [Shown::version("1.00.16"), Shown::version("1.00.16")];
        Self {
            shown: both.clone(),
            flash: both,
            active: 1,
            running: 1,
            version: "v1.00.16".to_owned(),
            hardware: "v1.0R".to_owned(),
            flash_type: "NOR16_NAND128".to_owned(),
            partition_count: 2,
            staged: None,
            uploading: None,
            cancelled: false,
            ended_uncancelled: false,
            write: None,
            spoiled: false,
            finish: false,
            status: "None".to_owned(),
            write_time: Duration::from_millis(150),
            answers_at_end: false,
            stalls: false,
            ends: Ends::Finishes,
            keeps_old: false,
            moves_active: false,
            writes_both: false,
            says_version: None,
            check_code: 0,
            upload_code: 0,
            upload_stops_after: None,
            upload_hangs_after: None,
            upload_unauthorized: false,
            session_ends_in_upload: false,
            keeps_files: false,
            hold: Duration::from_secs(12),
            does_not_tell: false,
            active_moves_at_check: false,
            slow_look: None,
            says_first: VecDeque::new(),
            upgrade_status_fails: None,
            upgrade_status_hangs_up: false,
            does_not_start: None,
            older: Older::default(),
            looked: false,
            is_slow: false,
            uploads: Vec::new(),
            written: Vec::new(),
            harm: Vec::new(),
        }
    }

    /// Puts something else into a partition, as somebody else would have done before the last start.
    pub fn put(&mut self, partition: u8, shown: Shown) {
        let index = usize::from(partition) - 1;
        self.shown[index] = shown.clone();
        self.flash[index] = shown;
    }

    /// Whether an older version runs than the one that saved the settings.
    pub fn is_old(&self) -> bool {
        self.version.as_str() < SAVED_BY
    }

    /// Whether the version that runs knows the questions about uploads and writes.
    pub fn tells(&self) -> bool {
        !self.does_not_tell && !(self.older.does_not_tell && self.is_old())
    }

    /// Whether the version that runs does not know a path.
    pub fn lacks(&self, path: &str) -> bool {
        self.is_old() && self.older.lacks.contains(path)
    }

    pub fn is_writing(&self) -> bool {
        self.write.is_some()
    }

    /// Whether nothing is left of an installation.
    pub fn is_clean(&self) -> bool {
        self.staged.is_none() && self.uploading.is_none() && self.harm.is_empty()
    }

    /// The switch starts.
    pub fn start(&mut self) {
        if let Some(write) = self.write.take() {
            self.harm.push("a restart during a write".to_owned());
            for partition in write.partitions {
                self.flash[usize::from(partition) - 1] = Shown::damaged();
            }
        }
        self.shown = self.flash.clone();
        self.running = match self.does_not_start == Some(self.active) {
            true => 3 - self.active,
            false => self.active,
        };
        let version = &self.shown[usize::from(self.running) - 1].version;
        self.version = version.replace("IMG-", "v");
        self.staged = None;
        self.uploading = None;
        self.finish = false;
        self.status = "None".to_owned();
    }

    /// Does what the switch does by itself after a while. Returns whether it restarts.
    pub fn pass_time(&mut self) -> bool {
        let Some(write) = &self.write else {
            return false;
        };
        let elapsed = write.began.elapsed();
        let half = self.write_time / 2;
        // Of 37 seconds, the first was over after 2, and the last was there after 35.
        self.status = if elapsed < self.write_time / 20 {
            "Image Erasing"
        } else if elapsed < self.write_time * 19 / 20 {
            "Image Writing"
        } else {
            "Upgrade Success"
        }
        .to_owned();
        if self.ends == Ends::Restarts && elapsed >= half {
            // Not the fault of anybody.
            let write = self.write.take().unwrap();
            for partition in write.partitions {
                self.flash[usize::from(partition) - 1] = Shown::damaged();
            }
            return true;
        }
        if elapsed < self.write_time {
            return false;
        }
        match self.ends.clone() {
            Ends::Finishes => self.finish_write("None"),
            Ends::FinishesAs(status) => self.finish_write(status),
            Ends::Says(status) => {
                self.write = None;
                self.status = status.to_owned();
            }
            Ends::Never | Ends::Restarts => {}
        }
        false
    }

    fn finish_write(&mut self, status: &str) {
        let write = self.write.take().unwrap();
        let (mut file, _) = self.staged.take().unwrap_or_default();
        self.status = status.to_owned();
        self.finish = true;
        if self.keeps_old {
            return;
        }
        // Erased, and nothing is written to it.
        if std::mem::take(&mut self.spoiled) {
            file.clear();
        }
        for &partition in &write.partitions {
            // The file that was uploaded is what is shown from now on, whatever is in the flash.
            let shown = Shown::of(&file).unwrap_or(Shown::damaged());
            self.put(partition, shown);
            self.written.push((partition, file.clone()));
            if self.moves_active {
                self.active = partition;
            }
        }
    }

    /// The area `firmware`.
    pub fn show(&self) -> Value {
        let [first, second] = &self.shown;
        let otherwise = self.older.shows_otherwise && self.is_old();
        let version = |shown: &Shown| match otherwise {
            true => shown.version.replace("IMG-", "v"),
            false => shown.version.clone(),
        };
        json!({
            "Image1CreatedTime": first.created, "Image1Size": first.size, "Image2CreatedTime": second.created,
            "Image2Size": second.size, "activePartition": self.active, "partition1Version": version(first),
            "partition2Version": version(second),
        })
    }

    /// How long the answer to a question takes.
    pub fn delay(&mut self, path: &str) -> Option<Duration> {
        let is_checked = matches!(self.staged, Some((_, Some(_)))) && !self.is_writing();
        let is_look = is_checked && path == "/system/firmware";
        self.looked = is_checked && (is_look || self.looked);
        let (slow, delay) = self.slow_look?;
        if slow != path || !self.looked {
            return None;
        }
        self.slow_look = None;
        self.is_slow = true;
        Some(delay)
    }

    /// What is asked about writes.
    pub fn show_upgrade(&mut self) -> Value {
        let first = self.says_first.pop_front();
        let finish = self.finish && first.is_none();
        let status = first.unwrap_or_else(|| self.status.clone());
        let says = self.older.says.filter(|_| self.is_old());
        let status = match says {
            Some(says) if status == "None" => says.to_owned(),
            _ => status,
        };
        json!({ "upgradeFinish": finish, "upgradeStatus": status })
    }

    /// What is asked about uploads.
    pub fn upload_status(&self) -> Value {
        let held = self
            .staged
            .as_ref()
            .is_some_and(|(_, checked)| checked.is_some_and(|at| at.elapsed() < self.hold));
        match self.uploading {
            Some(percent) => json!({"errCode": 0, "rec_percent": percent}),
            None if held => {
                json!({"errCode": 1, "rec_percent": 101, "message": "Before Firmware Upgrade"})
            }
            None => json!({"errCode": 0, "rec_percent": 0}),
        }
    }

    /// A file arrived.
    pub fn upload(&mut self, parts: Option<Vec<Part>>) -> Value {
        // The file that it is written from is deleted by that.
        if self.is_writing() {
            self.harm.push("an upload during a write".to_owned());
            self.spoiled = true;
        }
        // What the program in the switch looks for.
        let file = parts.filter(|parts| parts.len() == 1 && parts[0].name == "file");
        let Some([part]) = file.as_deref() else {
            self.harm.push("an upload without a file".to_owned());
            return json!({"errCode": 1, "message": "No file was uploaded"});
        };
        if self.upload_code != 0 {
            return json!({"errCode": self.upload_code, "message": "Already Uploading FW"});
        }
        self.uploads.push(part.clone());
        self.staged = Some((part.contents.clone(), None));
        json!({"errCode": 0, "message": ""})
    }

    /// The file is checked.
    pub fn check(&mut self) -> Value {
        if self.active_moves_at_check {
            self.active = 3 - self.active;
        }
        let Some((file, checked)) = &mut self.staged else {
            return json!({"errCode": 1, "message": "Firmware file format error "});
        };
        if self.check_code != 0 || !file.starts_with(&[9, 0x60, 0, 1]) {
            let code = self.check_code.max(1);
            return json!({"errCode": code, "message": "Firmware file format error "});
        }
        *checked = Some(Instant::now());
        let name = String::from_utf8_lossy(&file[0x20..0x40]).into_owned();
        let version = name.split('-').nth(1).unwrap_or_default().to_owned();
        let version = version.split('\0').next().unwrap_or_default().to_owned();
        json!({"errCode": 0, "message": self.says_version.clone().unwrap_or(version)})
    }

    pub fn cancel_upload(&mut self) -> Value {
        self.cancelled = true;
        if !self.keeps_files {
            self.uploading = None;
        }
        json!({"errCode": 0, "message": "Cancel Upload Process"})
    }

    pub fn cancel_prepare(&mut self) -> Value {
        if !self.keeps_files {
            self.staged = None;
        }
        json!({"errCode": 0, "message": "User clean upgrade_hold"})
    }

    /// The request that writes, and that chooses a partition. `Err` is an error code.
    pub fn patch(&mut self, body: &Value) -> Result<(), i64> {
        if body.get("factoryReset").is_some() {
            self.harm.push(format!("a factory reset: {body}"));
        }
        if body.get("reboot").is_some_and(|reboot| reboot != false) {
            self.harm.push(format!("a restart: {body}"));
        }
        // Whatever it is about, and before it is looked at.
        self.finish = false;
        if self.is_writing() {
            self.harm
                .push(format!("another one during a write: {body}"));
            return Err(607);
        }
        if let Some(active) = body.get("activePartition") {
            return match active.as_u64() {
                Some(active @ (1 | 2)) => {
                    self.active = active as u8;
                    Ok(())
                }
                _ => Err(4309),
            };
        }
        let Some(partition) = body.get("upgradePartition").and_then(Value::as_u64) else {
            return Err(4300);
        };
        let checked = self
            .staged
            .as_ref()
            .is_some_and(|(_, at)| at.is_some_and(|at| at.elapsed() < self.hold));
        if !checked || body.get("upgradeImageChecked") != Some(&json!(true)) {
            self.harm.push("a write of an unchecked file".to_owned());
            return Err(4304);
        }
        let mut partitions = match partition {
            0 => {
                self.harm.push("a write of both partitions".to_owned());
                vec![1, 2]
            }
            1 | 2 => vec![partition as u8],
            _ => return Err(4307),
        };
        for partition in &partitions {
            if [self.active, self.running].contains(partition) {
                self.harm
                    .push(format!("a write of partition {partition}, which runs"));
            }
        }
        if self.writes_both {
            partitions = vec![1, 2];
        }
        self.write = Some(Write {
            partitions,
            began: Instant::now(),
        });
        self.pass_time();
        Ok(())
    }
}
