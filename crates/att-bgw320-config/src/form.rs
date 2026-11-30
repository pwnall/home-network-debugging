//! Forms, and what a browser would send when submitting them.

use serde::Serialize;

use crate::error::{Error, Result};
use crate::page::Page;

/// The field that ties a form to the session and the page view it came from.
pub(crate) const NONCE: &str = "nonce";

/// Settings whose values are secret, besides password inputs. The gateway shows most of these as
/// plain text.
const SECRET: &[&str] = &[
    "password",
    "oldpassword",
    "newpassword",
    "defpassword",
    "homeSSID_key",
    "guestSSID_key",
    "key11",
    "key12",
    "key21",
    "WPSPIN",
];

/// A form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Form {
    /// The address that the form is submitted to.
    pub action: String,
    /// Whether the form uploads files. This library does not submit such forms.
    pub upload: bool,
    /// The form's fields, in the order of the page.
    pub fields: Vec<Field>,
    /// The form's submit buttons.
    pub buttons: Vec<Button>,
}

/// A form field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Field {
    /// The name that the field is submitted with.
    pub name: String,
    /// The description next to the field.
    pub label: Option<String>,
    /// The kind of field.
    #[serde(flatten)]
    pub kind: FieldKind,
    /// The current value. `None` is an unchecked checkbox, or a choice without a selection.
    #[serde(skip)]
    pub value: Option<String>,
    /// Whether the gateway does not let the field be edited right now.
    pub disabled: bool,
    /// Whether the page submits the form as soon as the field changes. The gateway then shows the page
    /// with the change, which is only stored once the form is saved.
    pub submits_on_change: bool,
}

/// The kinds of form fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum FieldKind {
    /// A text box.
    Text {
        /// The longest accepted text.
        max_length: Option<usize>,
        /// Whether the page hides the text.
        secret: bool,
    },
    /// A value that the page does not show.
    Hidden,
    /// A pulldown.
    Select {
        /// Values and what the page calls them.
        options: Vec<(String, String)>,
    },
    /// A group of radio buttons.
    Radio {
        /// Values and what the page calls them.
        options: Vec<(String, String)>,
    },
    /// A checkbox.
    Checkbox {
        /// The value that a checked box is submitted with.
        on_value: String,
    },
}

/// A submit button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Button {
    /// The name that the button is submitted with.
    pub name: String,
    /// The text on the button, which is also the value that it is submitted with.
    pub label: String,
    /// Whether the gateway does not let the button be pressed right now.
    pub disabled: bool,
}

/// Whether the value of a setting must not be shown or stored.
#[must_use]
pub fn is_secret(name: &str) -> bool {
    SECRET.contains(&name)
}

impl Field {
    /// Whether the value of this field must not be shown or stored.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        is_secret(&self.name) || matches!(self.kind, FieldKind::Text { secret: true, .. })
    }

    /// Whether the field is a setting, rather than the form's own bookkeeping.
    #[must_use]
    pub fn is_setting(&self) -> bool {
        !matches!(self.kind, FieldKind::Hidden)
    }

    /// The choices of a pulldown or a group of radio buttons.
    #[must_use]
    pub fn options(&self) -> Option<&[(String, String)]> {
        match &self.kind {
            FieldKind::Select { options } | FieldKind::Radio { options } => Some(options),
            _ => None,
        }
    }

    /// Turns what a person typed into the value that the field is submitted with. `None` unchecks a
    /// checkbox.
    ///
    /// # Errors
    ///
    /// When the field cannot take the value.
    pub fn normalize(&self, input: &str) -> Result<Option<String>> {
        let invalid = |why: String| Error::InvalidValue {
            name: self.name.clone(),
            value: if self.is_secret() {
                "(hidden)".to_owned()
            } else {
                input.to_owned()
            },
            why,
        };
        match &self.kind {
            FieldKind::Select { options } | FieldKind::Radio { options } => options
                .iter()
                .find(|(value, _)| value == input)
                .or_else(|| {
                    options.iter().find(|(value, label)| {
                        value.eq_ignore_ascii_case(input) || label.eq_ignore_ascii_case(input)
                    })
                })
                .map(|(value, _)| Some(value.clone()))
                .ok_or_else(|| {
                    let values: Vec<_> = options.iter().map(|(value, _)| value.as_str()).collect();
                    invalid(format!("the choices are {}", values.join(", ")))
                }),
            FieldKind::Checkbox { on_value } => match input.to_ascii_lowercase().as_str() {
                "on" | "true" | "yes" | "1" => Ok(Some(on_value.clone())),
                "off" | "false" | "no" | "0" => Ok(None),
                _ => Err(invalid("a checkbox is on or off".to_owned())),
            },
            FieldKind::Text { max_length, .. } => match max_length {
                Some(max) if input.chars().count() > *max => {
                    Err(invalid(format!("at most {max} characters fit")))
                }
                _ => Ok(Some(input.to_owned())),
            },
            FieldKind::Hidden => Err(invalid("the page does not let it be edited".to_owned())),
        }
    }

    /// The value as a person reads it.
    #[must_use]
    pub fn display(&self) -> String {
        match (&self.kind, &self.value) {
            (_, Some(value)) if self.is_secret() && !value.is_empty() => "(hidden)".to_owned(),
            (FieldKind::Checkbox { .. }, value) => {
                if value.is_some() { "on" } else { "off" }.to_owned()
            }
            (_, value) => value.clone().unwrap_or_default(),
        }
    }
}

impl Form {
    /// The field called `name`.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// The button called `name`.
    #[must_use]
    pub fn button(&self, name: &str) -> Option<&Button> {
        self.buttons.iter().find(|button| button.name == name)
    }

    /// The fields that are settings.
    pub fn settings(&self) -> impl Iterator<Item = &Field> {
        self.fields.iter().filter(|field| field.is_setting())
    }

    /// Sets a field, the way a person would. `page` is only used in errors.
    ///
    /// # Errors
    ///
    /// When the field does not exist, cannot be edited, or cannot take the value.
    pub fn set(&mut self, page: Page, name: &str, input: &str) -> Result<()> {
        let known = || self.settings().map(|field| field.name.clone()).collect();
        let Some(index) = self
            .fields
            .iter()
            .position(|field| field.is_setting() && field.name == name)
        else {
            return Err(Error::NoSuchField {
                page,
                name: name.to_owned(),
                known: known(),
            });
        };
        let value = self.fields[index].normalize(input)?;
        if self.fields[index].disabled {
            return Err(Error::FieldDisabled {
                page,
                name: name.to_owned(),
            });
        }
        self.fields[index].value = value;
        Ok(())
    }

    /// What a browser sends when the form is submitted, with a button or by a script.
    ///
    /// # Errors
    ///
    /// When the button does not exist or cannot be pressed.
    pub fn submission(&self, page: Page, button: Option<&str>) -> Result<Vec<(String, String)>> {
        let mut pairs: Vec<_> = self
            .fields
            .iter()
            .filter(|field| !field.disabled)
            .filter_map(|field| Some((field.name.clone(), field.value.clone()?)))
            .collect();
        if let Some(name) = button {
            let button = self.button(name).ok_or_else(|| Error::NoSuchButton {
                page,
                name: name.to_owned(),
                known: self
                    .buttons
                    .iter()
                    .map(|button| button.name.clone())
                    .collect(),
            })?;
            if button.disabled {
                return Err(Error::Unavailable {
                    page,
                    what: format!("the button {name} cannot be pressed right now"),
                });
            }
            pairs.push((button.name.clone(), button.label.clone()));
        }
        Ok(pairs)
    }
}

/// The body of a form submission.
#[must_use]
pub(crate) fn encode(pairs: &[(String, String)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::Document;

    fn form() -> Form {
        Document::parse(
            r#"<form method="post" action="/cgi-bin/syslog.ha">
            <input type="hidden" name="nonce" value="n1">
            <select name="syslog" onchange="this.form.submit()"><option value="off" selected>Off</option>
            <option value="on">On</option></select>
            <input type="text" name="location" value="" maxlength="5">
            <input type="text" name="port" value="514" disabled>
            <input type="checkbox" name="notify" checked>
            <input type="text" name="key11" value="abc">
            <input type="submit" name="Save" value="Save it">
            <input type="submit" name="Cancel" value="Cancel" disabled></form>"#,
        )
        .forms
        .remove(0)
    }

    #[test]
    fn submits_what_a_browser_would() {
        let mut form = form();
        form.set(Page::Syslog, "syslog", "ON").unwrap();
        form.set(Page::Syslog, "notify", "off").unwrap();
        form.set(Page::Syslog, "location", "a&b=").unwrap();
        let pairs = form.submission(Page::Syslog, Some("Save")).unwrap();
        assert_eq!(
            encode(&pairs),
            "nonce=n1&syslog=on&location=a%26b%3D&key11=abc&Save=Save+it"
        );
        assert_eq!(form.submission(Page::Syslog, None).unwrap().len(), 4);
    }

    #[test]
    fn choices_match_values_before_labels() {
        let doc = Document::parse(
            r#"<form action="/a"><select name="s"><option value="b">a</option>
            <option value="a">b</option></select></form>"#,
        );
        let field = doc.forms[0].field("s").unwrap();
        assert_eq!(field.normalize("a").unwrap().as_deref(), Some("a"));
        assert_eq!(field.normalize("B").unwrap().as_deref(), Some("b"));
    }

    #[test]
    fn bad_values_are_refused_before_reaching_the_gateway() {
        let mut form = form();
        let page = Page::Syslog;
        assert!(matches!(
            form.set(page, "syslog", "maybe"),
            Err(Error::InvalidValue { .. })
        ));
        assert!(matches!(
            form.set(page, "location", "too long"),
            Err(Error::InvalidValue { .. })
        ));
        assert!(matches!(
            form.set(page, "port", "1"),
            Err(Error::FieldDisabled { .. })
        ));
        assert!(matches!(
            form.set(page, "nonce", "x"),
            Err(Error::NoSuchField { .. })
        ));
        assert!(matches!(
            form.submission(page, Some("Cancel")),
            Err(Error::Unavailable { .. })
        ));
        assert!(matches!(
            form.submission(page, Some("Apply")),
            Err(Error::NoSuchButton { .. })
        ));
    }

    #[test]
    fn secrets_are_not_shown() {
        let form = form();
        assert_eq!(form.field("key11").unwrap().display(), "(hidden)");
        let error = form.field("key11").unwrap();
        assert!(error.is_secret());
        let json = serde_json::to_string(&form).unwrap();
        assert!(!json.contains("abc"), "{json}");
    }
}
