//! Writing to the standard output and the standard error, and the form of what is written.
//!
//! Commands that only read end when nobody reads their output any more, and fail if it cannot be written. They
//! use `out!`. Commands that change something go on, as a guard has work to do. They use `tell!`.

use std::fs::File;
use std::future::pending;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileTypeExt;
use std::sync::mpsc::{self, SyncSender, channel, sync_channel};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;
use tokio::io::Interest;
use tokio::net::unix::pipe::Sender;

/// Why there is no more output.
#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    /// It is a pipe, and nobody is at the other end any more.
    #[error("nobody reads the output")]
    NoReader,
    /// For example because the disk is full.
    #[error("cannot write the output")]
    NotWritten(#[source] io::Error),
}

impl From<io::Error> for OutputError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::BrokenPipe => Self::NoReader,
            _ => Self::NotWritten(error),
        }
    }
}

/// Like `println!`, but a function that uses it ends with an error if this fails.
macro_rules! out {
    ($($text:tt)*) => {
        $crate::cli::output::write_line(format_args!($($text)*))?
    };
}

/// Like `println!`, but does not mind if this fails.
macro_rules! tell {
    ($($text:tt)*) => {{
        let _ = $crate::cli::output::write_line(format_args!($($text)*));
    }};
}

/// Like `tell!`, for what is not the result of a command.
macro_rules! note {
    ($($text:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($text)*);
    }};
}

pub(super) use {note, out, tell};

/// How many lines can wait to be written.
const QUEUE: usize = 1000;
/// How long to wait for that.
const FLUSH: Duration = Duration::from_secs(1);

/// Writes to the standard error without waiting for that. A guard has to go on if a terminal stands still or a
/// pipe is full, which is exactly what happens if the connection over which somebody looks at it was cut.
pub struct Notes(SyncSender<Note>);

enum Note {
    Line(String),
    /// Disconnected once all that came before is written.
    End(mpsc::Sender<()>),
}

impl Notes {
    pub fn new() -> Self {
        Self::to(io::stderr)
    }

    fn to<W: Write>(open: impl FnOnce() -> W + Send + 'static) -> Self {
        let (notes, queue) = sync_channel(QUEUE);
        let write = move || {
            let mut to = open();
            for note in queue {
                match note {
                    Note::Line(line) => {
                        // Nobody has to read it.
                        let _ = writeln!(to, "{line}");
                    }
                    Note::End(written) => drop(written),
                }
            }
        };
        // Without the thread, nothing is written.
        let _ = thread::Builder::new().spawn(write);
        Self(notes)
    }

    /// Lines for which there is no room are lost.
    pub fn say(&self, line: String) {
        let _ = self.0.try_send(Note::Line(line));
    }

    /// Waits until all is written, but not for long.
    pub fn flush(&self) {
        let (written, end) = channel();
        if self.0.try_send(Note::End(written)).is_ok() {
            let _ = end.recv_timeout(FLUSH);
        }
    }
}

/// Standard output is written line by line, so that errors are not noticed later.
pub fn write_line(text: std::fmt::Arguments<'_>) -> Result<(), OutputError> {
    Ok(writeln!(io::stdout(), "{text}")?)
}

/// Completes when the standard output is a pipe that nobody reads any more. Otherwise never.
pub async fn no_reader() {
    if closed_pipe().await.is_err() {
        pending().await
    }
}

async fn closed_pipe() -> io::Result<()> {
    let output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    if !output.metadata()?.file_type().is_fifo() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // The kernel reports an error when the last reader is gone. Nothing is written here, so that the pipe does
    // not have to be one that never blocks.
    let output = Sender::from_file_unchecked(output)?;
    output.ready(Interest::ERROR).await?;
    Ok(())
}

/// One document.
pub fn json(value: &impl Serialize) -> Result<()> {
    out!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// One document per line.
pub fn json_line(value: &impl Serialize) -> Result<()> {
    out!("{}", serde_json::to_string(value)?);
    Ok(())
}

pub fn table(header: &[&str], rows: impl IntoIterator<Item = Vec<String>>) -> Result<()> {
    let header = header.iter().map(|name| (*name).to_owned()).collect();
    let lines: Vec<Vec<String>> = std::iter::once(header).chain(rows).collect();
    let width = |column: usize| {
        let cells = lines.iter().filter_map(|line| line.get(column));
        cells.map(|cell| cell.chars().count()).max()
    };
    let widths: Vec<_> = (0..).map_while(width).collect();
    for line in &lines {
        let cells = line.iter().zip(&widths);
        let cells = cells.map(|(cell, &width)| format!("{cell:<width$}"));
        out!("{}", list(cells, "  ").trim_end());
    }
    Ok(())
}

/// Names and values. Those without a value are left out.
pub fn pairs(rows: &[(&str, String)]) -> Result<()> {
    let width = rows.iter().map(|(name, _)| name.len()).max();
    let width = width.unwrap_or_default();
    for (name, value) in rows.iter().filter(|(_, value)| !value.is_empty()) {
        out!("{name:<width$}  {value}");
    }
    Ok(())
}

pub fn text<T: ToString>(value: Option<T>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

/// A number with its unit.
pub fn unit<T: ToString>(value: Option<T>, unit: &str) -> String {
    value
        .map(|value| format!("{} {unit}", value.to_string()))
        .unwrap_or_default()
}

pub fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Text that comes from elsewhere, without what could confuse a terminal.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Lists things, one after the other.
pub fn list<T: ToString>(things: impl IntoIterator<Item = T>, separator: &str) -> String {
    let things: Vec<_> = things.into_iter().map(|thing| thing.to_string()).collect();
    things.join(separator)
}

/// Seconds since 1970.
pub fn unix_time(time: SystemTime) -> f64 {
    let since = time.duration_since(UNIX_EPOCH);
    since.unwrap_or_default().as_secs_f64()
}

/// A date and a time in UTC, to compare with other logs.
pub fn time(unix_time: f64) -> String {
    let since = Duration::try_from_secs_f64(unix_time).unwrap_or_default();
    let seconds = date_and_time(since.as_secs());
    let seconds = seconds.trim_end_matches('Z');
    format!("{seconds}.{:03}Z", since.subsec_millis())
}

/// The same without fractions of seconds.
pub fn date_and_time(unix_time: u64) -> String {
    // Years begin in March here, so that a leap day is the last one.
    let days = unix_time / 86_400 + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    let second = unix_time % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_shown() {
        for (unix_time, text) in [
            (0.0, "1970-01-01 00:00:00.000Z"),
            (-1.0, "1970-01-01 00:00:00.000Z"),
            (f64::NAN, "1970-01-01 00:00:00.000Z"),
            (951_782_400.5, "2000-02-29 00:00:00.500Z"),
            (1_700_000_000.25, "2023-11-14 22:13:20.250Z"),
            (1_740_787_199.0, "2025-02-28 23:59:59.000Z"),
        ] {
            assert_eq!(time(unix_time), text);
        }
        assert_eq!(date_and_time(1_700_000_000), "2023-11-14 22:13:20Z");
        assert_eq!(unix_time(UNIX_EPOCH + Duration::from_millis(1500)), 1.5);
        assert_eq!(unix_time(UNIX_EPOCH - Duration::from_secs(1)), 0.0);
    }

    #[test]
    fn control_characters_do_not_reach_the_terminal() {
        assert_eq!(clean("a\u{1b}[2Jb\n"), "a\u{fffd}[2Jb\u{fffd}");
    }

    #[test]
    fn missing_values_are_empty() {
        assert_eq!(unit(Some(5), "s"), "5 s");
        assert_eq!(unit(None::<u32>, "s"), "");
        assert_eq!(text(None::<u32>), "");
        assert_eq!(list([1, 2], ", "), "1, 2");
    }

    #[test]
    fn notes_are_written_in_their_order() {
        let (reader, writer) = io::pipe().unwrap();
        let notes = Notes::to(move || writer);
        for text in ["one", "two"] {
            notes.say(text.to_owned());
        }
        notes.flush();
        notes.say("three".to_owned());
        drop(notes);
        assert_eq!(io::read_to_string(reader).unwrap(), "one\ntwo\nthree\n");
    }

    #[test]
    fn nobody_waits_for_notes() {
        /// Like a terminal that stands still.
        struct Stuck;
        impl Write for Stuck {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                loop {
                    thread::park();
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let notes = Notes::to(|| Stuck);
        notes.say("a line".to_owned());
        notes.flush();
        for _ in 0..2 * QUEUE {
            notes.say("a line".to_owned());
        }
        notes.flush();
    }

    #[test]
    fn only_a_missing_reader_is_no_failure() {
        let no_reader = OutputError::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert!(matches!(no_reader, OutputError::NoReader));
        let full = OutputError::from(io::Error::from(io::ErrorKind::StorageFull));
        assert!(matches!(full, OutputError::NotWritten(_)));
    }
}
