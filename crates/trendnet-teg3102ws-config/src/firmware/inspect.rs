//! Looking at a file with firmware, without a switch.

use std::collections::BTreeSet;

use serde::Serialize;
use sha1::{Digest, Sha1};

use super::image::{self, Contents, FILE_LIMIT, SMALLEST_KERNEL, hex};
use super::older::{Newest, Place};
use super::problem::{Problem, ProblemKind};
use super::state::HARDWARE;
use super::version::Version;
use super::zip;
use crate::client::MODEL;
use crate::json::one_line;

/// What the names of the files in TRENDnet's .zip files end with.
const IMAG: &str = ".imag";

/// The file in the .zip that says what it is for.
const HISTORY: &str = "release history";

/// What else there is in them.
const PROCEDURE: &str = "firmware upgrade procedure.pdf";

/// The largest text that is read.
const TEXT_LIMIT: usize = 256 * 1024;

/// What to insist on when a file is looked at.
#[derive(Debug, Clone)]
pub struct Checks {
    /// The SHA-1 that TRENDnet publishes. It is the one of the .zip file.
    pub sha1: Option<String>,
    /// The SHA-256 of contents that somebody looked at and takes for good, although they are not the same as in version
    /// 1.00.16: scripts, a list with more models than that one's, and the version of another boot loader that goes with the
    /// file. Damage, a file that is not for this model, boot loaders, and what is not text cannot be accepted.
    pub accepted: BTreeSet<String>,
    /// The size of the smallest kernel, in bytes. Only tests need another one than the default.
    pub smallest_kernel: usize,
}

impl Default for Checks {
    fn default() -> Self {
        Self {
            sha1: None,
            accepted: BTreeSet::new(),
            smallest_kernel: SMALLEST_KERNEL,
        }
    }
}

impl Checks {
    /// For files that are made up. They have everything that real ones have, but for the size.
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            smallest_kernel: 1024,
            ..Self::default()
        }
    }
}

/// Which versions are wanted although the switch does not need them. One does not mean the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowedVersions {
    /// The one that the switch already runs.
    pub same: bool,
    /// Ones that are older than that, than the one that is overwritten, or than the one that saved the settings. Only for
    /// tests, and for going back: see [`super::older_risks`].
    pub older: bool,
}

/// What TRENDnet's .zip says about the firmware in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReleaseHistory {
    /// The models.
    pub models: Vec<String>,
    /// The hardware version.
    pub hardware: Option<String>,
    /// The newest version in the list.
    pub version: Option<Version>,
    /// What changed in that version.
    pub notes: Vec<String>,
}

impl ReleaseHistory {
    fn parse(text: &str) -> Self {
        let mut history = Self::default();
        let mut sections = text.split("---").filter(|section| {
            let section = section.trim_start_matches('-').trim();
            !section.is_empty()
        });
        let value = |line: &str, name: &str| -> Option<String> {
            let rest = line.trim().strip_prefix(name)?;
            Some(one_line(rest.trim_start_matches(':').trim()))
        };
        for line in sections.next().unwrap_or_default().lines() {
            if let Some(models) = value(line, "Model") {
                history.models = models
                    .split(',')
                    .map(|model| model.trim().to_owned())
                    .collect();
            }
            if let Some(hardware) = value(line, "Hardware Version") {
                history.hardware = Some(hardware);
            }
        }
        for line in sections.next().unwrap_or_default().lines() {
            if let Some(version) = value(line, "Firmware Version") {
                history.version = Version::parse(&version);
            } else if !line.trim_matches(['-', ' ', '\r']).is_empty() {
                history.notes.push(one_line(line.trim()));
            }
        }
        history
    }
}

/// What a file has, and what speaks against it.
#[derive(Clone, Serialize)]
pub struct Inspection {
    /// The name of the file.
    pub file: String,
    /// Its size.
    pub size: usize,
    /// Its SHA-1, which TRENDnet publishes for the .zip.
    pub sha1: String,
    /// Whether that is the one that was asked for. `None` if none was.
    pub sha1_is_right: Option<bool>,
    /// Whether it is a .zip.
    pub is_zip: bool,
    /// The name of the file for the switch.
    pub imag: Option<String>,
    /// The size of the file for the switch.
    pub imag_size: usize,
    /// The SHA-256 of the file for the switch.
    pub imag_sha256: Option<String>,
    /// What the .zip says about it.
    pub history: Option<ReleaseHistory>,
    /// What is in the file for the switch.
    #[serde(flatten)]
    pub contents: Contents,
    /// What speaks against it.
    pub problems: Vec<Problem>,
    /// What a person should know.
    pub notes: Vec<String>,
    #[serde(skip)]
    image: Vec<u8>,
}

impl std::fmt::Debug for Inspection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inspection")
            .field("file", &self.file)
            .field("version", &self.contents.version)
            .field("problems", &self.problems)
            .finish_non_exhaustive()
    }
}

impl Inspection {
    /// Looks at a file: TRENDnet's .zip, or the .imag in it.
    #[must_use]
    pub fn of(file: &str, data: &[u8], checks: &Checks) -> Self {
        let sha1 = hex(&Sha1::digest(data));
        let wanted = checks.sha1.as_deref().map(str::trim);
        let sha1_is_right = wanted.map(|wanted| wanted.eq_ignore_ascii_case(&sha1));
        let mut inspection = Self {
            file: file.to_owned(),
            size: data.len(),
            sha1,
            sha1_is_right,
            is_zip: zip::is_zip(data),
            imag: None,
            imag_size: 0,
            imag_sha256: None,
            history: None,
            contents: Contents::default(),
            problems: Vec::new(),
            notes: Vec::new(),
            image: Vec::new(),
        };
        if sha1_is_right == Some(false) {
            let text = format!(
                "the SHA-1 of the file is {}, and not the one that was given",
                inspection.sha1
            );
            inspection.problem(ProblemKind::Checksum, text);
        }
        if inspection.is_zip {
            inspection.unpack(data);
        } else {
            let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
            inspection.imag = Some(name.to_owned());
            // One that is too large is noticed by its beginning.
            inspection.image = data[..data.len().min(FILE_LIMIT)].to_vec();
            inspection.notes.push(
                "TRENDnet publishes the SHA-1 of the .zip file only, so nothing says whether this is TRENDnet's file, and \
                 what it is for. `firmware install` needs the .zip"
                    .to_owned(),
            );
        }
        if inspection.image.is_empty() {
            return inspection;
        }
        inspection.imag_size = match inspection.is_zip {
            true => inspection.image.len(),
            false => data.len(),
        };
        inspection.imag_sha256 =
            (inspection.imag_size < FILE_LIMIT).then(|| image::sha256(&inspection.image));
        inspection.contents = image::read(&inspection.image, checks, &mut inspection.problems);
        inspection.compare_names();
        if sha1_is_right.is_none() && inspection.is_zip {
            inspection.notes.push(
                "the file was not compared with the SHA-1 that TRENDnet publishes. --sha1 does that"
                    .to_owned(),
            );
        }
        inspection
    }

    fn problem(&mut self, kind: ProblemKind, text: impl Into<String>) {
        self.problems.push(Problem::new(kind, text));
    }

    /// Takes the file for the switch out of the .zip.
    fn unpack(&mut self, data: &[u8]) {
        let entries = match zip::entries(data) {
            Ok(entries) => entries,
            Err(why) => return self.problem(ProblemKind::Damage, why),
        };
        let images: Vec<_> = entries
            .iter()
            .filter(|entry| entry.name.to_ascii_lowercase().ends_with(IMAG))
            .collect();
        let [entry] = images[..] else {
            let text = format!(
                "there are {} files in the .zip whose names end with {IMAG}, and there has to be one",
                images.len()
            );
            return self.problem(ProblemKind::Damage, text);
        };
        match entry.unpack(data, FILE_LIMIT) {
            Ok(image) => self.image = image,
            Err(why) => self.problem(ProblemKind::Damage, why),
        }
        let name = entry.name.rsplit(['/', '\\']).next().unwrap_or_default();
        self.imag = Some(one_line(name));
        let is_history = |entry: &zip::Entry| {
            let name = entry.name.to_ascii_lowercase();
            name.contains(HISTORY) && name.ends_with(".txt")
        };
        for other in &entries {
            let name = other.name.to_ascii_lowercase();
            if other != entry && !is_history(other) && name != PROCEDURE {
                self.tell_other(&other.name);
            }
        }
        let history = entries.iter().find(|entry| is_history(entry));
        match history.map(|entry| entry.unpack(data, TEXT_LIMIT)) {
            Some(Ok(text)) => {
                self.history = Some(ReleaseHistory::parse(&String::from_utf8_lossy(&text)));
            }
            Some(Err(why)) => self.problem(ProblemKind::Damage, why),
            None => {}
        }
    }

    /// Tells of a file in the .zip that TRENDnet's did not have before. It may be about something that has to come first.
    fn tell_other(&mut self, name: &str) {
        let lower = name.to_ascii_lowercase();
        let shown = one_line(name);
        if ["boot", "loader", ".bin"]
            .iter()
            .any(|word| lower.contains(word))
        {
            self.problem(
                ProblemKind::BootLoader,
                format!(
                    "the .zip also has {shown}, which looks like a boot loader, or like something about one. This tool \
                     does not install any"
                ),
            );
        } else {
            self.notes.push(format!(
                "the .zip also has {shown}, which others of TRENDnet's do not have. Read it first"
            ));
        }
    }

    /// Compares what the names say, and what the .zip says, with what is in the file.
    fn compare_names(&mut self) {
        let name = self.imag.clone().unwrap_or_default();
        let version = self.contents.version;
        match (named_version(&name), version) {
            (Some(named), Some(version)) if named != version => self.problem(
                ProblemKind::Damage,
                format!("{name} has version {version} in it, which is not the one in its name"),
            ),
            (None, _) => self.problem(
                ProblemKind::OtherModel,
                format!(
                    "{name} does not have a name like {MODEL}_fw_v1.00.16.imag, and files for other models and hardware \
                     can look the same"
                ),
            ),
            _ => {}
        }
        if !self.is_zip {
            return;
        }
        let Some(history) = self.history.clone() else {
            return self.problem(
                ProblemKind::OtherModel,
                "the .zip has no release history, which would say which models and hardware it is for",
            );
        };
        if !history.models.iter().any(|model| model == MODEL) {
            self.problem(
                ProblemKind::OtherModel,
                format!(
                    "the release history in the .zip is not for the {MODEL}, but for: {}",
                    history.models.join(", ")
                ),
            );
        }
        if history.version.is_none() || history.version != version {
            self.problem(
                ProblemKind::Damage,
                "the release history in the .zip does not begin with the version of the file",
            );
        }
        match history.hardware.as_deref() {
            Some(HARDWARE) => {}
            Some(hardware) => self.problem(
                ProblemKind::OtherModel,
                format!(
                    "the release history in the .zip is for hardware {hardware}, and not {HARDWARE}"
                ),
            ),
            None => self.problem(
                ProblemKind::OtherModel,
                "the release history in the .zip does not say which hardware it is for",
            ),
        }
    }

    /// Whether nothing speaks against the file itself.
    #[must_use]
    pub fn is_good(&self) -> bool {
        self.problems.is_empty() && self.contents.version.is_some()
    }

    /// What speaks against this file for a switch with a firmware and a hardware version. What else the switch has counts as
    /// well: see [`super::FirmwareStatus::compare`].
    #[must_use]
    pub fn compare(
        &self,
        firmware: Option<&str>,
        hardware: Option<&str>,
        allowed: AllowedVersions,
    ) -> Vec<Problem> {
        let running = firmware.and_then(Version::parse);
        let newest = Newest::of([(Place::Runs, running)]);
        let mut problems: Vec<_> = self.older_than(newest, allowed).into_iter().collect();
        let mut problem = |kind, text: String| problems.push(Problem::new(kind, text));
        let shown = |text: Option<&str>| text.map_or_else(|| "unknown".to_owned(), one_line);
        match (self.contents.version, running) {
            (Some(new), Some(old)) if new == old && !allowed.same => problem(
                ProblemKind::Same,
                format!(
                    "the switch already runs version {new}. Writing it again only makes sense for trying it out. \
                     --same-version allows that"
                ),
            ),
            (Some(_), Some(_)) => {}
            _ => problem(
                ProblemKind::UnknownVersion,
                format!(
                    "the versions of the file and of the switch ({}) cannot be compared",
                    shown(firmware)
                ),
            ),
        }
        let wanted = self
            .history
            .as_ref()
            .and_then(|history| history.hardware.as_deref());
        if self.is_zip && (wanted.is_none() || wanted != hardware) {
            problem(
                ProblemKind::OtherModel,
                format!(
                    "the file is for hardware {}, and the switch is {}",
                    shown(wanted),
                    shown(hardware)
                ),
            );
        }
        problems
    }

    /// What speaks against this file because it is older than the newest version that counts.
    pub(crate) fn older_than(
        &self,
        newest: Option<Newest>,
        allowed: AllowedVersions,
    ) -> Option<Problem> {
        let newest = newest.filter(|_| !allowed.older)?;
        let version = self.contents.version?;
        (version < newest.version).then(|| {
            Problem::new(
                ProblemKind::Older,
                format!(
                    "the file has version {version}, which is older than the {newest}. That can cost the settings, and is \
                     only for tests, and for going back. --older-version allows it"
                ),
            )
        })
    }

    /// What else has to be known about a file that is written to a switch.
    pub(crate) fn origin(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        if !self.is_zip {
            problems.push(Problem::new(
                ProblemKind::Checksum,
                "TRENDnet's .zip file is needed. Only that one has a published SHA-1, and says what it is for",
            ));
        } else if self.sha1_is_right.is_none() {
            problems.push(Problem::new(
                ProblemKind::Checksum,
                "the SHA-1 of the .zip file is needed, as TRENDnet publishes it (--sha1)",
            ));
        }
        problems
    }

    /// The file for the switch.
    pub(crate) fn image(&self) -> &[u8] {
        &self.image
    }
}

/// The version in a name such as `TEG-3102WS_fw_v1.00.16.imag`.
///
/// `None` for a name in any other form than the ones that TRENDnet used. Whatever else it has can mean another model, or
/// another version of the hardware.
fn named_version(name: &str) -> Option<Version> {
    let stem = name.to_ascii_lowercase();
    let stem = stem.strip_suffix(IMAG)?.trim_end();
    let stem = stem.strip_prefix("fw_").unwrap_or(stem);
    let version = stem
        .strip_prefix(&MODEL.to_ascii_lowercase())?
        .strip_prefix("_fw_v")?;
    let plain = |c: char| c.is_ascii_digit() || c == '.';
    let version = Some(version).filter(|version| version.chars().all(plain))?;
    Version::parse(version)
}

#[cfg(test)]
mod tests {
    use super::super::made_up::{Firmware, sha1, zip};
    use super::*;

    fn checks(firmware: &Firmware, data: &[u8]) -> Checks {
        Checks {
            sha1: Some(sha1(data)),
            accepted: firmware.accepted(),
            ..Checks::for_tests()
        }
    }

    fn kinds(problems: &[Problem]) -> Vec<ProblemKind> {
        problems.iter().map(|problem| problem.kind).collect()
    }

    #[test]
    fn a_package_is_looked_at() {
        let firmware = Firmware::default();
        let data = firmware.package();
        let inspection = Inspection::of("dir/fw.zip", &data, &checks(&firmware, &data));
        assert!(inspection.is_good(), "{:?}", inspection.problems);
        assert!(inspection.notes.is_empty(), "{:?}", inspection.notes);
        assert_eq!(inspection.sha1_is_right, Some(true));
        assert_eq!(
            inspection.imag.as_deref(),
            Some("TEG-3102WS_fw_v1.00.17.imag")
        );
        assert_eq!(inspection.image(), firmware.imag());
        let history = inspection.history.as_ref().unwrap();
        assert_eq!(history.models, ["TPE-3102WS", "TEG-3102WS"]);
        assert_eq!(history.hardware.as_deref(), Some("v1.0R"));
        assert_eq!(history.notes, ["Release Date 04/2027", "- Made up"]);
        assert!(inspection.origin().is_empty());
        // The contents are not for logs.
        let text = format!(
            "{inspection:?}{}",
            serde_json::to_string(&inspection).unwrap()
        );
        assert!(text.len() < 10_000, "{}", text.len());
    }

    #[test]
    fn the_file_in_a_package_is_looked_at_as_well() {
        let firmware = Firmware::default();
        let data = firmware.imag();
        let accepted = checks(&firmware, &data);
        let inspection = Inspection::of("x/TEG-3102WS_fw_v1.00.17.imag", &data, &accepted);
        assert!(inspection.is_good(), "{:?}", inspection.problems);
        assert!(inspection.notes[0].contains(".zip"));
        // But nothing says where it is from.
        assert_eq!(kinds(&inspection.origin()), [ProblemKind::Checksum]);
        assert!(
            inspection
                .compare(Some("v1.00.16"), Some("v1.0R"), AllowedVersions::default())
                .is_empty()
        );
    }

    #[test]
    fn another_checksum_is_told() {
        let firmware = Firmware::default();
        let data = firmware.package();
        let mut checks = checks(&firmware, &data);
        for wrong in ["", "x", &sha1(b"x")] {
            checks.sha1 = Some(wrong.to_owned());
            let inspection = Inspection::of("x.zip", &data, &checks);
            assert_eq!(kinds(&inspection.problems), [ProblemKind::Checksum]);
        }
        checks.sha1 = Some(format!(" {}\n", sha1(&data).to_lowercase()));
        assert!(Inspection::of("x.zip", &data, &checks).is_good());
        checks.sha1 = None;
        let inspection = Inspection::of("x.zip", &data, &checks);
        assert!(inspection.is_good() && inspection.notes[0].contains("--sha1"));
        // Real kernels are larger.
        checks.smallest_kernel = Checks::default().smallest_kernel;
        let inspection = Inspection::of("x.zip", &data, &checks);
        assert_eq!(kinds(&inspection.problems), [ProblemKind::Damage; 2]);
        checks.smallest_kernel = Checks::for_tests().smallest_kernel;
        assert_eq!(kinds(&inspection.origin()), [ProblemKind::Checksum]);
    }

    #[test]
    fn packages_for_something_else_are_told() {
        let firmware = Firmware::default();
        let imag = firmware.imag();
        let name = firmware.file_name();
        let history = firmware.history();
        let history_name = "TRENDnet Firmware Release History.txt";
        let package = |name: &str, history: &str| {
            let data = zip(
                &[(name, &imag[..]), (history_name, history.as_bytes())],
                false,
            );
            let inspection = Inspection::of("x.zip", &data, &checks(&firmware, &data));
            (kinds(&inspection.problems), inspection)
        };
        assert!(package(&name, &history).0.is_empty());
        // Names as in older files of TRENDnet.
        for name in [
            "sub/TEG-3102WS_fw_v1.00.17.imag",
            "FW_TEG-3102WS_fw_v1.00.17.imag",
            "TEG-3102WS_fw_v1.00.17 .imag",
            "teg-3102ws_fw_v1.00.17.IMAG",
        ] {
            assert!(package(name, &history).0.is_empty(), "{name}");
        }
        for name in [
            "TL2-F7120_fw_v1.00.17.imag",
            "TEG-3102WSv2_fw_v1.00.17.imag",
            "TEG-3102WS-v2_fw_v1.00.17.imag",
            "TEG-3102WS_V2.0R_fw_v1.00.17.imag",
            "TEG-3102WS_fw_v2_v1.00.17.imag",
            "TEG-3102WS_fw_v1.00.17-v2.imag",
            "TEG-3102WS_fw_v1.00.17_v1.00.17.imag",
            "TL2-F7120_TEG-3102WS_fw_v1.00.17.imag",
            "TEG-3102WS.imag",
            "fw_v1.00.17.imag",
        ] {
            let found = package(name, &history).0;
            assert_eq!(found, [ProblemKind::OtherModel], "{name}");
        }
        let (found, _) = package("TEG-3102WS_fw_v1.00.18.imag", &history);
        assert_eq!(found, [ProblemKind::Damage]);
        let other = history.replace("TEG-3102WS", "TL2-F7120");
        assert_eq!(package(&name, &other).0, [ProblemKind::OtherModel]);
        let other = history.replace("Firmware Version 1.00.17", "Firmware Version 1.00.18");
        assert_eq!(package(&name, &other).0, [ProblemKind::Damage]);
        for hardware in ["", "Hardware Version: v2.0R", "Hardware Version: V1.0"] {
            let other = history.replace("Hardware Version: v1.0R", hardware);
            assert_eq!(package(&name, &other).0, [ProblemKind::OtherModel]);
        }
        for odd in ["", "---", "\u{feff}", "Model"] {
            assert!(!package(&name, odd).0.is_empty(), "{odd}");
        }
        let (_, inspection) = package(&name, &history.replace("v1.0R", "v2.0R"));
        let newer = AllowedVersions::default();
        let found = inspection.compare(Some("v1.00.16"), Some("v1.0R"), newer);
        assert_eq!(kinds(&found), [ProblemKind::OtherModel]);
        let data = zip(&[(&name, &imag[..])], false);
        let inspection = Inspection::of("x.zip", &data, &checks(&firmware, &data));
        assert_eq!(kinds(&inspection.problems), [ProblemKind::OtherModel]);
    }

    #[test]
    fn packages_have_one_file_for_the_switch() {
        let firmware = Firmware::default();
        let imag = firmware.imag();
        for files in [
            &[("a.txt", &b"x"[..])][..],
            &[("a.imag", &imag[..]), ("b.IMAG", &imag)],
        ] {
            let data = zip(files, false);
            let inspection = Inspection::of("x.zip", &data, &checks(&firmware, &data));
            assert_eq!(kinds(&inspection.problems), [ProblemKind::Damage]);
            assert!(!inspection.is_good() && inspection.image().is_empty());
        }
        let data = firmware.package();
        let inspection = Inspection::of("x.zip", &data[..data.len() - 1], &Checks::default());
        assert_eq!(kinds(&inspection.problems), [ProblemKind::Damage]);
        for junk in [&b""[..], b"x", b"PK\x03\x04", &[0; 100]] {
            assert!(!Inspection::of("x", junk, &Checks::default()).is_good());
        }
    }

    /// It can be a notice, or something that has to be installed first.
    #[test]
    fn what_else_is_in_a_package_is_told() {
        let firmware = Firmware::default();
        let (name, imag, history) = (firmware.file_name(), firmware.imag(), firmware.history());
        let look = |other: &str| {
            let data = zip(
                &[
                    (&name, &imag[..]),
                    ("TRENDnet Firmware Release History.txt", history.as_bytes()),
                    (other, b"made up"),
                ],
                true,
            );
            Inspection::of("x.zip", &data, &checks(&firmware, &data))
        };
        let usual = look("Firmware Upgrade Procedure.pdf");
        assert!(
            usual.is_good() && usual.notes.is_empty(),
            "{:?}",
            usual.notes
        );
        let notice = look("READ ME FIRST.txt");
        assert!(notice.is_good(), "{:?}", notice.problems);
        assert!(
            notice.notes[0].contains("READ ME FIRST.txt"),
            "{:?}",
            notice.notes
        );
        for other in [
            "930X_u-boot_rescue.bin",
            "READ ME - new boot loader.txt",
            "x/Loader",
        ] {
            let found = look(other);
            assert_eq!(kinds(&found.problems), [ProblemKind::BootLoader], "{other}");
            assert!(found.problems[0].text.contains(other));
        }
    }

    #[test]
    fn versions_are_compared_with_the_switch() {
        let firmware = Firmware::default();
        let data = firmware.package();
        let inspection = Inspection::of("x.zip", &data, &checks(&firmware, &data));
        let allow = |same, older| AllowedVersions { same, older };
        let (none, same, older, all) = (
            allow(false, false),
            allow(true, false),
            allow(false, true),
            allow(true, true),
        );
        let unknown = Some(ProblemKind::UnknownVersion);
        for (running, allowed, problem) in [
            (Some("v1.00.16"), none, None),
            (Some("v1.00.16"), all, None),
            (Some("v1.00.17"), none, Some(ProblemKind::Same)),
            (Some("v1.00.17"), same, None),
            // One does not mean the other.
            (Some("v1.00.17"), older, Some(ProblemKind::Same)),
            (Some("v1.00.18"), same, Some(ProblemKind::Older)),
            (Some("v1.00.18"), none, Some(ProblemKind::Older)),
            (Some("v1.00.18"), older, None),
            (Some("v1.00.18"), all, None),
            (Some("IMG-1.00.100"), none, Some(ProblemKind::Older)),
            (Some("new"), all, unknown),
            (None, all, unknown),
        ] {
            let found = inspection.compare(running, Some("v1.0R"), allowed);
            assert_eq!(
                kinds(&found),
                problem.into_iter().collect::<Vec<_>>(),
                "{running:?} {allowed:?}"
            );
            // What helps is told.
            let flag = match problem {
                Some(ProblemKind::Older) => "--older-version",
                Some(ProblemKind::Same) => "--same-version",
                _ => "",
            };
            assert!(found.iter().all(|found| found.text.contains(flag)));
        }
        for (hardware, allowed) in [(None, none), (Some("v2.0R"), none), (None, all)] {
            let found = inspection.compare(Some("v1.00.16"), hardware, allowed);
            assert_eq!(kinds(&found), [ProblemKind::OtherModel]);
        }
    }

    #[test]
    fn versions_in_names_are_found() {
        for (name, version) in [
            ("TEG-3102WS_fw_v1.00.16.imag", Some("1.00.16")),
            ("TEG-3102WS_fw_v1.00.09 .imag", Some("1.00.09")),
            ("TEG-3102WS.imag", None),
            ("TEG-3102WS_fw_v1.00.16", None),
            ("TEG-3102WS_fw_vNext.imag", None),
            ("TEG-3102WS_fw_vIMG-1.00.16.imag", None),
            ("TEG-3102WS_fw_v1.00.16-c1.9.71.imag", None),
        ] {
            let found = named_version(name).map(|version| version.to_string());
            assert_eq!(found.as_deref(), version, "{name}");
        }
    }
}
