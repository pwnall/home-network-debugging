//! Typed views of pages.
//!
//! The pages have their data in scripts, as text. Values stay text here, because there are too few samples to
//! know how they vary. A page that has less than it should is an error, so that `None` only means that the
//! modem left a value empty, except where it says something else.

use std::net::IpAddr;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::Serialize;

use crate::error::{Error, Result};
use crate::page::Page;
use crate::script::{Problem, group, literal, regex};

/// An overview. Where its values are on the page is written down, but no captured page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Dashboard {
    /// The state of the connection, such as `Good` or `Poor`.
    pub connection_status: Option<String>,
    /// The modem's address on the provider's network.
    pub modem_ip: Option<String>,
    /// What was odd about the page.
    pub warnings: Vec<String>,
}

/// The connection to the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Docsis {
    /// The modem's clock, such as `Sun May 24 23:16:45 2026`.
    pub system_time: Option<String>,
    /// Since when the modem runs, such as `2 days 14:05:05`.
    pub uptime: Option<String>,
    /// The SC-QAM channels that the modem receives. The modem has up to 32.
    pub downstream: Vec<Downstream>,
    /// The SC-QAM channels that the modem sends on. The modem has up to 8.
    pub upstream: Vec<Upstream>,
    /// The values about OFDM channels, as they are on the page. Their meaning is not known, except that the
    /// first one is the number of channels. `None` if the page does not have them, or if they could not be
    /// read, which is a warning.
    pub ofdm: Option<Vec<String>>,
    /// The values about OFDMA channels, in the same way.
    pub ofdma: Option<Vec<String>>,
    /// What was odd about the page.
    pub warnings: Vec<String>,
}

/// A channel that the modem receives. The examples are from a captured page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Downstream {
    /// The number of the row, such as `1`.
    pub channel: String,
    /// Such as `Locked`.
    pub lock_status: String,
    /// Such as `QAM256`.
    pub modulation: String,
    /// Such as `20`.
    pub channel_id: String,
    /// Such as `525000000 Hz`.
    pub frequency: String,
    /// Such as `-14.5`. The page has no unit. It is likely dBmV.
    pub power: String,
    /// Such as `35.4`. The page has no unit. It is likely dB.
    pub snr: String,
    /// Errors that were corrected.
    pub correctables: String,
    /// Errors that were not.
    pub uncorrectables: String,
}

/// A channel that the modem sends on. The examples are from a captured page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Upstream {
    /// The number of the row, such as `1`.
    pub channel: String,
    /// Such as `Locked`.
    pub lock_status: String,
    /// Such as `ATDMA`.
    pub channel_type: String,
    /// Such as `20`.
    pub channel_id: String,
    /// Such as `5120 Ksym/sec`.
    pub symbol_rate: String,
    /// Such as `35600000 Hz`.
    pub frequency: String,
    /// Such as `58.5 dBmV`.
    pub power: String,
}

/// A line of the event log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LogEntry {
    /// Such as `Sun May 24 23:16:59 2026`.
    pub time: Option<String>,
    /// Such as `Critical (3)`.
    pub priority: Option<String>,
    /// What happened. Has MAC addresses of the modem and of the provider's equipment.
    pub description: Option<String>,
}

impl Dashboard {
    /// Reads [`Page::DashBoard`].
    ///
    /// # Errors
    ///
    /// When the page is not as documented.
    pub fn parse(html: &str) -> Result<Self> {
        let page = Page::DashBoard;
        let values = values(page, html, "InitTagValue")?;
        let modem_ip = value(page, &values, 30)?;
        let mut warnings = Vec::new();
        if modem_ip
            .as_ref()
            .is_some_and(|ip| ip.parse::<IpAddr>().is_err())
        {
            warnings.push(odd(30, "an address"));
        }
        Ok(Self {
            connection_status: value(page, &values, 1)?,
            modem_ip,
            warnings,
        })
    }
}

impl Docsis {
    /// Reads [`Page::DocsisStatus`].
    ///
    /// # Errors
    ///
    /// When the page is not as documented.
    pub fn parse(html: &str) -> Result<Self> {
        let page = Page::DocsisStatus;
        let mut warnings = Vec::new();
        let general = values(page, html, "InitTagValue")?;
        let mut time = |index| {
            let value = value(page, &general, index)?;
            if value.as_ref().is_some_and(|value| !has_time(value)) {
                warnings.push(odd(index, "a time"));
            }
            Ok(value)
        };
        let system_time = time(10)?;
        let uptime = time(14)?;
        let downstream = rows(html, "InitDsTableTagValue", &mut warnings)?;
        let upstream = rows(html, "InitUsTableTagValue", &mut warnings)?;
        // Nobody has seen these, so they must not get in the way of the rest.
        let mut unknown = |function| {
            let values = list(html, function);
            if let Err(problem) = &values
                && html.contains(function)
            {
                warnings.push(format!("{function} cannot be read, as {problem}"));
            }
            values.ok()
        };
        let ofdm = unknown("InitDsOfdmTableTagValue");
        let ofdma = unknown("InitUsOfdmaTableTagValue");
        Ok(Self {
            system_time,
            uptime,
            downstream: downstream.into_iter().map(Downstream::from).collect(),
            upstream: upstream.into_iter().map(Upstream::from).collect(),
            ofdm,
            ofdma,
            warnings,
        })
    }
}

/// Whether a text has a time, as both the clock and the uptime do on the captured page.
fn has_time(text: &str) -> bool {
    static TIME: LazyLock<Regex> = LazyLock::new(|| regex(r"\b[0-9]{1,2}:[0-9]{2}:[0-9]{2}\b"));
    TIME.is_match(text)
}

/// The values are found by their number only, so this is the only sign that a page has others.
fn odd(index: usize, expected: &str) -> String {
    format!(
        "value {index} of InitTagValue does not look like {expected}, so the page may have other values than \
         documented"
    )
}

impl From<[String; 9]> for Downstream {
    fn from(row: [String; 9]) -> Self {
        let [
            channel,
            lock_status,
            modulation,
            channel_id,
            frequency,
            power,
            snr,
            correctables,
            uncorrectables,
        ] = row;
        Self {
            channel,
            lock_status,
            modulation,
            channel_id,
            frequency,
            power,
            snr,
            correctables,
            uncorrectables,
        }
    }
}

impl From<[String; 7]> for Upstream {
    fn from(row: [String; 7]) -> Self {
        let [
            channel,
            lock_status,
            channel_type,
            channel_id,
            symbol_rate,
            frequency,
            power,
        ] = row;
        Self {
            channel,
            lock_status,
            channel_type,
            channel_id,
            symbol_rate,
            frequency,
            power,
        }
    }
}

/// Reads [`Page::EventLog`].
///
/// # Errors
///
/// When the page is not as documented, or something in it would be lost.
pub fn event_log(html: &str) -> Result<Vec<LogEntry>> {
    static XML: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"var xmlFormat = "((?:[^"\\\r\n]|\\.)*)";"#));
    static TABLE: LazyLock<Regex> = LazyLock::new(|| regex("(?i)</?docsDevEventTable/?>"));
    static ROW: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<tr\b[^>]*>(.*?)</tr>"));
    static ENTRY: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"(?i)^\s*<docsDevEvTime>([^<]*)</docsDevEvTime>",
            r"\s*<docsDevEvLevel>([^<]*)</docsDevEvLevel>",
            r"\s*<docsDevEvText>([^<]*)</docsDevEvText>\s*$",
        ))
    });

    let unexpected = |what: String| Error::Unexpected {
        page: Page::EventLog,
        what,
    };
    let xml = literal(html, None, &XML)
        .map_err(|problem| unexpected(format!("xmlFormat cannot be read, as {problem}")))?;
    let xml = unescape(&xml);
    let mut rows = Vec::new();
    let outside = ROW.replace_all(&xml, |row: &Captures<'_>| {
        rows.push(group(row).to_owned());
        ""
    });
    if !TABLE.replace_all(&outside, "").trim().is_empty() {
        return Err(unexpected("the log has text outside of rows".to_owned()));
    }
    rows.iter()
        .zip(1..)
        .map(|(row, number)| {
            let Some(found) = ENTRY.captures(row) else {
                return Err(unexpected(format!(
                    "row {number} of the log does not have exactly a time, a level and a text"
                )));
            };
            let [time, priority, description] = found.extract().1.map(text);
            Ok(LogEntry {
                time,
                priority,
                description,
            })
        })
        .collect()
}

/// The values that a function in a page's script returns.
fn values(page: Page, html: &str, function: &str) -> Result<Vec<String>> {
    list(html, function).map_err(|problem| Error::Unexpected {
        page,
        what: format!("{function} cannot be read, as {problem}"),
    })
}

fn list(html: &str, function: &str) -> Result<Vec<String>, Problem> {
    static LIST: LazyLock<Regex> =
        LazyLock::new(|| regex(r"var tagValueList = '((?:[^'\\\r\n]|\\.)*)';"));

    let list = unescape(&literal(html, Some(function), &LIST)?);
    // Lists end with a separator, which no value follows.
    let list = list.strip_suffix('|').unwrap_or(&list);
    Ok(list
        .split('|')
        .map(|value| text(value).unwrap_or_default())
        .collect())
}

/// One of the values of a page. `None` if the modem left it empty.
fn value(page: Page, values: &[String], index: usize) -> Result<Option<String>> {
    match values.get(index) {
        Some(value) => Ok(Some(value.clone()).filter(|value| !value.is_empty())),
        None => Err(Error::Unexpected {
            page,
            what: format!(
                "it should have more than {index} values, and has {}",
                values.len()
            ),
        }),
    }
}

/// The rows of a channel table. The first value is their number.
fn rows<const N: usize>(
    html: &str,
    function: &str,
    warnings: &mut Vec<String>,
) -> Result<Vec<[String; N]>> {
    let values = values(Page::DocsisStatus, html, function)?;
    let unexpected = |what: String| Error::Unexpected {
        page: Page::DocsisStatus,
        what,
    };
    let count = values.first().map_or("", String::as_str);
    let fields = values.get(1..).unwrap_or_default();
    let Ok(count) = count.parse::<usize>() else {
        let shown: String = count.chars().take(40).collect();
        return Err(unexpected(format!(
            "{function} starts with {shown:?}, which is no number of channels"
        )));
    };
    let Some((needed, surplus)) = count
        .checked_mul(N)
        .and_then(|needed| fields.split_at_checked(needed))
    else {
        return Err(unexpected(format!(
            "{function} should have {count} channels of {N} fields, and has {} fields",
            fields.len()
        )));
    };
    if !surplus.is_empty() {
        warnings.push(format!(
            "{function} has {} more fields than {count} channels need",
            surplus.len()
        ));
    }
    Ok(needed.as_chunks::<N>().0.to_vec())
}

/// The text of a JavaScript literal. Unusual escapes are left as they are.
fn unescape(literal: &str) -> String {
    let mut text = String::with_capacity(literal.len());
    let mut chars = literal.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        match chars.next() {
            Some(c @ ('/' | '"' | '\'' | '\\')) => text.push(c),
            Some('n') => text.push('\n'),
            Some('r') => text.push('\r'),
            Some('t') => text.push('\t'),
            other => {
                text.push(c);
                text.extend(other);
            }
        }
    }
    text
}

/// The text of some HTML without tags. `None` if it is empty.
fn text(html: &str) -> Option<String> {
    static ENTITY: LazyLock<Regex> = LazyLock::new(|| regex("&(#[0-9]+|[a-z]+);"));
    let text = ENTITY.replace_all(html, |found: &Captures<'_>| {
        let name = group(found);
        let number = name
            .strip_prefix('#')
            .and_then(|digits| digits.parse().ok());
        match (name, number.and_then(char::from_u32)) {
            ("amp", _) => "&".to_owned(),
            ("lt", _) => "<".to_owned(),
            ("gt", _) => ">".to_owned(),
            ("quot", _) => "\"".to_owned(),
            ("apos", _) => "'".to_owned(),
            ("nbsp", _) => " ".to_owned(),
            (_, Some(c)) => c.to_string(),
            _ => format!("&{name};"),
        }
    });
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_are_unescaped_like_a_browser_does() {
        assert_eq!(unescape(r#"<\/tr>\"\'\\n\n"#), "</tr>\"'\\n\n");
        assert_eq!(unescape(r"\u0041\"), r"\u0041\");
        assert_eq!(unescape("é"), "é");
    }

    #[test]
    fn entities_are_decoded_once() {
        assert_eq!(
            text("&amp;lt; &lt;b&gt; &#39;&quot;").as_deref(),
            Some("&lt; <b> '\"")
        );
        assert_eq!(text("&nbsp;"), None);
        assert_eq!(text(" "), None);
        assert_eq!(
            text("&other; &#1114112; &"),
            Some("&other; &#1114112; &".to_owned())
        );
    }

    #[test]
    fn lists_have_quotes_and_entities() {
        let list = |body: &str| list(body, "F");
        let html = r"function F() { var tagValueList = 'it\'s|&amp;|&nbsp;|'; }";
        assert_eq!(list(html).unwrap(), ["it's", "&", ""]);
        // The last value is empty, and the separator that ends the list is there or not.
        for end in ["a||", "a|&nbsp;"] {
            let html = format!("function F() {{ var tagValueList = '{end}'; }}");
            assert_eq!(list(&html).unwrap(), ["a", ""]);
        }
        assert!(list("function F() { var tagValueList = 'a\n'; }").is_err());
        assert!(list("function F() { var tagValueList = 'a' + b + 'c'; }").is_err());
    }
}
