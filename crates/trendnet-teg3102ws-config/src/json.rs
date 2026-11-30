//! Reading values that can be missing, or of another type than expected.
//!
//! The switch gives some numbers as texts, and not all of its answers were seen on the real device. A value
//! that cannot be understood is `None`, so that it does not hide the others.

use std::fmt::Write as _;

use serde_json::Value;

use crate::mac::Mac;

/// A device's text as part of one line. What could start another line, or control a terminal, is shown as a code.
pub(crate) fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            // A String does not fail.
            let _ = write!(line, "\\u{:04x}", u32::from(c));
        } else {
            line.push(c);
        }
    }
    line
}

pub(crate) trait Lenient {
    /// A text that is not empty.
    fn text(&self, name: &str) -> Option<String>;
    /// A whole number, also as a text.
    fn number(&self, name: &str) -> Option<u64>;
    /// A number with a fraction, also as a text.
    fn real(&self, name: &str) -> Option<f64>;
    /// Yes or no.
    fn flag(&self, name: &str) -> Option<bool>;
    /// An Ethernet address.
    fn mac(&self, name: &str) -> Option<Mac>;
    /// The entries of a list. Empty if it is not a list.
    fn list(&self, name: &str) -> &[Value];
}

impl Lenient for Value {
    fn text(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            Self::String(text) if !text.is_empty() => Some(text.clone()),
            Self::Number(number) => Some(number.to_string()),
            _ => None,
        }
    }

    fn number(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            Self::String(text) => text.trim().parse().ok(),
            other => other.as_u64(),
        }
    }

    fn real(&self, name: &str) -> Option<f64> {
        match self.get(name)? {
            Self::String(text) => text.trim().parse().ok(),
            other => other.as_f64(),
        }
        .filter(|number: &f64| number.is_finite())
    }

    fn flag(&self, name: &str) -> Option<bool> {
        match self.get(name)? {
            Self::Bool(flag) => Some(*flag),
            Self::Number(number) => match number.as_u64()? {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            Self::String(text) => match text.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "enable" | "enabled" | "1" => Some(true),
                "false" | "no" | "off" | "disable" | "disabled" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    fn mac(&self, name: &str) -> Option<Mac> {
        self.get(name)?.as_str()?.parse().ok()
    }

    fn list(&self, name: &str) -> &[Value] {
        self.get(name)
            .and_then(Self::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn texts_of_devices_stay_in_their_line() {
        assert_eq!(one_line("a \u{e9}"), "a \u{e9}");
        assert_eq!(
            one_line("x\ny\r\u{2028}\u{1b}[2J"),
            "x\\u000ay\\u000d\\u2028\\u001b[2J"
        );
    }

    #[test]
    fn values_are_understood_in_any_form() {
        let value = json!({
            "number": 3, "digits": " 4 ", "words": "many", "real": 1.5, "float": "2.5", "inf": "-inf",
            "flag": true, "yes": "Yes", "one": 1, "two": 2, "empty": "", "null": null, "list": [1],
            "mac": "02:00:00:00:00:01", "bad": "02",
        });
        assert_eq!(value.number("number"), Some(3));
        assert_eq!(value.number("digits"), Some(4));
        for name in ["words", "real", "flag", "null", "missing", "list"] {
            assert_eq!(value.number(name), None, "{name}");
        }
        assert_eq!(value.real("real"), Some(1.5));
        assert_eq!(value.real("float"), Some(2.5));
        assert_eq!(value.real("number"), Some(3.0));
        assert_eq!(value.real("inf"), None);
        assert_eq!(value.flag("flag"), Some(true));
        assert_eq!(value.flag("yes"), Some(true));
        assert_eq!(value.flag("one"), Some(true));
        assert_eq!(value.flag("two"), None);
        assert_eq!(value.flag("words"), None);
        assert_eq!(value.text("words").as_deref(), Some("many"));
        assert_eq!(value.text("number").as_deref(), Some("3"));
        assert_eq!(value.text("empty"), None);
        assert_eq!(value.list("list").len(), 1);
        assert!(value.list("missing").is_empty() && value.list("number").is_empty());
        assert!(value.mac("mac").is_some() && value.mac("bad").is_none());
        assert_eq!(json!(3).number("number"), None);
    }
}
