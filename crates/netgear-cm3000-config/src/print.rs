//! Output. Text from the modem is escaped, so that it cannot control the terminal.

use std::io::{ErrorKind, IsTerminal, Write, stderr, stdout};

use anyhow::{Context, Result};
use netgear_cm3000_config::{Action, Dashboard, Docsis, Error, LogEntry, Page, RawPage, Sent};
use serde::Serialize;
use serde_json::json;

/// Prints something that is not the result of a command.
pub fn note(text: &str) {
    // The terminal may be gone.
    let _ = writeln!(stderr(), "{}", escape(text, &['\n']));
}

fn print(text: &str) -> Result<()> {
    let mut out = stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        // Nobody reads any more, such as after `head`.
        Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result.context("cannot write the output"),
    }
}

fn print_json(value: &impl Serialize) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    // JSON only escapes some of the characters that terminals act on.
    let mut text = String::with_capacity(json.len() + 1);
    for c in json.chars() {
        if is_unsafe(c) && c != '\n' {
            text.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            text.push(c);
        }
    }
    text.push('\n');
    print(&text)
}

/// Control characters, and characters that are invisible or change the order of others.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

fn escape(text: &str, keep: &[char]) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) && !keep.contains(&c) {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    escaped
}

fn escape_page(html: &str) -> String {
    // A carriage return alone lets one text hide another.
    escape(&html.replace("\r\n", "\n"), &['\n', '\t'])
}

fn or_empty(value: Option<&String>) -> String {
    value.map_or_else(
        || "(the modem left this empty)".to_owned(),
        |value| escape(value, &[]),
    )
}

/// How wide columns get. Longer cells stick out, as the modem must not decide how much padding there is.
const MAX_COLUMN_WIDTH: usize = 80;

/// Columns that are as wide as their longest cell. Rows have a cell for each column.
fn table<const N: usize>(header: [&str; N], rows: impl IntoIterator<Item = [String; N]>) -> String {
    let rows: Vec<[String; N]> = [header.map(str::to_owned)]
        .into_iter()
        .chain(
            rows.into_iter()
                .map(|row| row.map(|cell| escape(&cell, &[]))),
        )
        .collect();
    let mut widths = [0; N];
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = cell.chars().count().min(MAX_COLUMN_WIDTH).max(*width);
        }
    }
    let mut text = String::new();
    for row in &rows {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(widths) {
            line.push_str(cell);
            let padding = width.saturating_sub(cell.chars().count()) + 2;
            line.extend(std::iter::repeat_n(' ', padding));
        }
        text.push_str(line.trim_end());
        text.push('\n');
    }
    text
}

fn warn(warnings: &[String]) {
    for warning in warnings {
        note(&format!("Warning: {warning}"));
    }
}

pub fn dashboard(dashboard: &Dashboard, as_json: bool) -> Result<()> {
    warn(&dashboard.warnings);
    if as_json {
        return print_json(dashboard);
    }
    print(&format!(
        "connection     {}\nmodem address  {}\n",
        or_empty(dashboard.connection_status.as_ref()),
        or_empty(dashboard.modem_ip.as_ref()),
    ))
}

pub fn docsis(docsis: &Docsis, as_json: bool) -> Result<()> {
    warn(&docsis.warnings);
    if as_json {
        return print_json(docsis);
    }
    let downstream = table(
        [
            "channel",
            "lock",
            "modulation",
            "id",
            "frequency",
            "power",
            "SNR",
            "corrected",
            "uncorrected",
        ],
        docsis.downstream.iter().cloned().map(|row| {
            [
                row.channel,
                row.lock_status,
                row.modulation,
                row.channel_id,
                row.frequency,
                row.power,
                row.snr,
                row.correctables,
                row.uncorrectables,
            ]
        }),
    );
    let upstream = table(
        [
            "channel",
            "lock",
            "type",
            "id",
            "symbol rate",
            "frequency",
            "power",
        ],
        docsis.upstream.iter().cloned().map(|row| {
            [
                row.channel,
                row.lock_status,
                row.channel_type,
                row.channel_id,
                row.symbol_rate,
                row.frequency,
                row.power,
            ]
        }),
    );
    let raw = |values: &Option<Vec<String>>| {
        values.as_ref().map_or_else(
            || "(nothing that could be read)".to_owned(),
            |values| escape(&values.join("|"), &[]),
        )
    };
    print(&format!(
        "system time  {}\nuptime       {}\n\nDownstream channels\n{downstream}\nUpstream channels\n{upstream}\n\
         Other channels, whose values have no known meaning\nOFDM   {}\nOFDMA  {}\n",
        or_empty(docsis.system_time.as_ref()),
        or_empty(docsis.uptime.as_ref()),
        raw(&docsis.ofdm),
        raw(&docsis.ofdma),
    ))
}

pub fn event_log(entries: &[LogEntry], as_json: bool) -> Result<()> {
    if as_json {
        return print_json(&entries);
    }
    print(&table(
        ["time", "priority", "description"],
        entries.iter().cloned().map(|entry| {
            [
                entry.time.unwrap_or_default(),
                entry.priority.unwrap_or_default(),
                entry.description.unwrap_or_default(),
            ]
        }),
    ))
}

pub fn page(shown: &RawPage, page: Page, as_json: bool) -> Result<()> {
    if shown.path != page.path() {
        note(&format!("Note: the modem shows {:?} instead.", shown.path));
    }
    if shown.has_login_form && page != Page::Login {
        note("Note: this has the login form. The modem likely did not accept the login.");
    }
    if shown.html.contains(char::REPLACEMENT_CHARACTER) {
        note("Note: the page has bytes that are not UTF-8. They are shown as U+FFFD.");
    }
    if as_json {
        return print_json(shown);
    }
    if stdout().is_terminal() {
        return print(&escape_page(&shown.html));
    }
    print(&shown.html)
}

/// Says that an action is about to be sent. The answer can take a minute, and may never come.
pub fn sending(action: &Action) {
    note(&format!(
        "Sending {}. From now on, take it as sent, even if this tool is stopped. {}",
        action.name(),
        advice(action)
    ));
}

/// Shows that an action was sent, and answered. Never fails, so that this is not taken for a failure of the
/// action.
pub fn sent(action: &Action, sent: Sent, as_json: bool) {
    let _ = if as_json {
        print_json(&json!({
            "sent": action.name(),
            "confirmed": false,
            "http_status": sent.http_status,
            "error": null,
        }))
    } else {
        print(&format!(
            "Sent, not confirmed. The modem answered with HTTP status {}, which does not mean that it did it. \
             No record says that this was ever tried on hardware.\n",
            sent.http_status
        ))
    };
}

/// Shows that an action was sent, and not answered as expected. Never fails, for the same reason.
pub fn unclear(action: &Action, error: &anyhow::Error, as_json: bool) {
    let text = format!("{error:#}");
    note(&format!("Error: {text}"));
    if !as_json {
        return;
    }
    let http_status = match error.downcast_ref() {
        Some(Error::Unclear { source, .. }) => match **source {
            Error::Status { status, .. } => Some(status),
            _ => None,
        },
        _ => None,
    };
    let _ = print_json(&json!({
        "sent": action.name(),
        "confirmed": false,
        "http_status": http_status,
        "error": text,
    }));
}

/// What to do after an action was sent.
pub const fn advice(action: &Action) -> &'static str {
    match action {
        Action::Reboot => "If the modem restarts, it answers again after some minutes.",
        Action::FactoryReset => {
            "Do not request anything from the modem for some minutes, and leave its power on. The manual warns \
             that its firmware can get corrupted. The password is then the one that is printed on the modem."
        }
        Action::SetPassword { .. } => {
            "Keep both passwords. Put the new one into the configuration file, and try it with `status`. If \
             neither works, only the reset button on the modem's back helps."
        }
        _ => "Check the setting on the modem's web page.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminals_are_not_controlled() {
        let text = "a\u{1b}[2J\u{9b}\u{202e}\n\t\u{7f}é";
        let escaped = escape(text, &['\n']);
        assert_eq!(escaped, "a\\u{1b}[2J\\u{9b}\\u{202e}\n\\t\\u{7f}é");
    }

    #[test]
    fn pages_cannot_overwrite_themselves() {
        let text = "one\r\n\treal\rfake\r\r\n\u{8}";
        assert_eq!(escape_page(text), "one\n\treal\\rfake\\r\n\\u{8}");
    }

    #[test]
    fn long_cells_are_not_cut_and_not_padded_to() {
        let long = "x".repeat(70_000);
        let row = [long.clone(), "y".to_owned()];
        let text = table(["a", "b"], [row]);
        assert_eq!(text, format!("a{}b\n{long}  y\n", " ".repeat(81)));
    }

    #[test]
    fn columns_are_aligned() {
        let text = table(
            ["a", "b"],
            [
                ["é".to_owned(), "x\ny".to_owned()],
                ["long".to_owned(), String::new()],
            ],
        );
        assert_eq!(text, "a     b\né     x\\ny\nlong\n");
    }
}
