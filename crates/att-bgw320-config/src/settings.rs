//! Reading, comparing and changing settings.
//!
//! What the gateway does with a form, as observed on software version 6.40.4:
//!
//! * A pulldown that submits the form by itself only *stages* the change. The staged page belongs to
//!   the session, and is dropped when the session requests another page. `Save` stores it.
//! * A refused `Save` can still store part of the change. For example, turning syslog on without a
//!   server address is refused, but syslog stays on.
//! * A session that keeps requesting one page sees that page as it was when it first requested it.
//!   Reading back a change needs a request for another page in between.
//!
//! So [`Gateway::apply`] stages, saves, leaves the page, reads the settings back, and puts the old
//! values back when the gateway did not do what was asked.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::Gateway;
use crate::document::{Document, State};
use crate::error::{Aftermath, Error, Result};
use crate::form::{Field, FieldKind, Form, is_secret};
use crate::page::Page;

/// The button that stores a settings form.
const SAVE: &str = "Save";

/// How long to wait for the gateway to answer again after it stored a change.
const PATIENCE: Duration = Duration::from_secs(90);

/// How often to try to put old settings back. One pass can be too few, as fields depend on each other.
const RECOVERY_PASSES: u32 = 3;

/// The text that stands for a secret value.
pub const HIDDEN: &str = "(hidden)";

/// A setting to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The name of the field.
    pub name: String,
    /// The new value, as a person would choose or type it.
    pub value: String,
}

impl Change {
    /// A change of `name` to `value`.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// One setting's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The value. Checkboxes are `on` or `off`.
    pub value: String,
    /// Whether the value is in effect, as opposed to belonging to a feature that is turned off.
    pub editable: bool,
    /// Whether the value must not be shown or stored.
    pub secret: bool,
}

impl From<&Field> for Setting {
    fn from(field: &Field) -> Self {
        let value = match (&field.kind, &field.value) {
            (FieldKind::Checkbox { .. }, value) => {
                if value.is_some() { "on" } else { "off" }.to_owned()
            }
            (_, value) => value.clone().unwrap_or_default(),
        };
        Self {
            value,
            editable: !field.disabled,
            secret: field.is_secret(),
        }
    }
}

impl Setting {
    /// The value, or [`HIDDEN`].
    #[must_use]
    pub fn display(&self) -> &str {
        if self.secret && !self.value.is_empty() {
            HIDDEN
        } else {
            &self.value
        }
    }
}

/// A page's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSettings {
    /// The page.
    pub page: Page,
    /// Settings by name.
    pub fields: BTreeMap<String, Setting>,
    /// Entries that were added to the page's lists, such as custom services. Text only.
    pub entries: Vec<Vec<String>>,
}

impl PageSettings {
    /// The settings on a page that was read before.
    #[must_use]
    pub fn from_document(page: Page, doc: &Document) -> Self {
        let fields = doc
            .forms
            .iter()
            .flat_map(Form::settings)
            .filter(|_| page.purpose() == crate::page::Purpose::Settings)
            .filter(|field| !is_entry_field(page, &field.name))
            .map(|field| (field.name.clone(), Setting::from(field)))
            .collect();
        let entries = if has_entries(page) {
            doc.sections
                .iter()
                .filter(|section| !section.heading.ends_with("Entry"))
                .flat_map(|section| section.rows())
                .map(|row| {
                    row.iter()
                        .filter(|cell| !cell.is_empty())
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .filter(|row| row.len() > 1)
                .collect()
        } else {
            Vec::new()
        };
        Self {
            page,
            fields,
            entries,
        }
    }

    /// What changed from `self` to `after`. Values that are not in effect on either side are ignored.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<FieldDiff> {
        let names: std::collections::BTreeSet<_> =
            self.fields.keys().chain(after.fields.keys()).collect();
        let mut diffs: Vec<_> = names
            .into_iter()
            .filter_map(|name| {
                let (old, new) = (self.fields.get(name), after.fields.get(name));
                let in_effect = |setting: Option<&Setting>| setting.is_some_and(|s| s.editable);
                if old.map(|s| &s.value) == new.map(|s| &s.value)
                    || !(in_effect(old) || in_effect(new))
                {
                    return None;
                }
                Some(FieldDiff {
                    page: self.page,
                    name: name.clone(),
                    before: old.map(|s| s.display().to_owned()),
                    after: new.map(|s| s.display().to_owned()),
                })
            })
            .collect();
        if self.entries != after.entries {
            diffs.push(FieldDiff {
                page: self.page,
                name: "entries".to_owned(),
                before: Some(entries_text(&self.entries)),
                after: Some(entries_text(&after.entries)),
            });
        }
        diffs
    }
}

fn entries_text(entries: &[Vec<String>]) -> String {
    let rows: Vec<_> = entries.iter().map(|row| row.join(" | ")).collect();
    rows.join(" / ")
}

/// Pages with lists that entries are added to.
fn has_entries(page: Page) -> bool {
    matches!(
        page,
        Page::AppHosting
            | Page::CustomServices
            | Page::IpAllocation
            | Page::PacketFilter
            | Page::PublicSubnetHosts
            | Page::WifiMacFilter
    )
}

/// Fields that describe a new entry. They are not settings until the entry is added.
fn is_entry_field(page: Page, name: &str) -> bool {
    match page {
        Page::AppHosting | Page::CustomServices | Page::PublicSubnetHosts => true,
        Page::WifiMacFilter => !name.starts_with("wmacr"),
        _ => false,
    }
}

/// A setting that differs between two reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldDiff {
    /// The page.
    pub page: Page,
    /// The name of the field.
    pub name: String,
    /// The old value. `None` when the field did not exist.
    pub before: Option<String>,
    /// The new value. `None` when the field no longer exists.
    pub after: Option<String>,
}

impl fmt::Display for FieldDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |value: &Option<String>| match value {
            Some(value) => format!("{value:?}"),
            None => "(absent)".to_owned(),
        };
        write!(
            f,
            "{}.{}: {} -> {}",
            self.page,
            self.name,
            show(&self.before),
            show(&self.after)
        )
    }
}

/// A change that the gateway stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Applied {
    /// The page.
    pub page: Page,
    /// Everything that is different now. Empty if the settings already had the requested values.
    pub diffs: Vec<FieldDiff>,
    /// The gateway's message.
    pub message: Option<String>,
}

impl Gateway {
    /// Reads a page's settings.
    ///
    /// # Errors
    ///
    /// When the page cannot be read.
    pub async fn settings(&mut self, page: Page) -> Result<PageSettings> {
        let doc = self.read(page).await?;
        Ok(PageSettings::from_document(page, &doc))
    }

    /// Changes settings of one page, and verifies the result.
    ///
    /// Changes are made in order, pulldowns that unlock other settings first. Nothing is sent to the
    /// gateway if all settings already have the requested values. When the gateway refuses the change
    /// or keeps something else, the old values are put back, and the error says what the settings are.
    ///
    /// This does not protect from changes that cut the connection to the gateway. See
    /// [`Gateway::apply_guarded`].
    ///
    /// # Errors
    ///
    /// When the change cannot be made, or did not have the requested effect. [`Error::aftermath`] says
    /// what the settings are then. Errors without one happened before anything was changed.
    pub async fn apply(&mut self, page: Page, changes: &[Change]) -> Result<Applied> {
        let before = self.settings(page).await?;
        self.apply_from(&before, changes).await
    }

    /// Like [`Gateway::apply`], for settings that were just read.
    pub(crate) async fn apply_from(
        &mut self,
        before: &PageSettings,
        changes: &[Change],
    ) -> Result<Applied> {
        let page = before.page;
        let mut sent = false;
        let attempt = self.attempt(page, changes, Mode::Strict, &mut sent).await;
        let (message, failure) = match attempt {
            Ok(Attempt::NothingToDo) => {
                return Ok(Applied {
                    page,
                    diffs: Vec::new(),
                    message: None,
                });
            }
            Ok(Attempt::Saved(message)) => (message, None),
            Err(Error::Rejected { message, .. }) => {
                return Err(Error::Rejected {
                    page,
                    message,
                    outcome: self.recover(before).await,
                });
            }
            Err(Error::ConfirmationNeeded { buttons, .. }) => {
                return Err(Error::ConfirmationNeeded {
                    page,
                    buttons,
                    outcome: self.recover(before).await,
                });
            }
            // The gateway may have stored the change, whatever went wrong after that.
            Err(error) if sent => (None, Some(error)),
            Err(error) => return Err(error),
        };
        let doc = match self.read_patiently(page).await {
            Ok(doc) => doc,
            Err(error) => {
                let outcome = Aftermath::Unknown(error.chain());
                return Err(Error::Interrupted {
                    page,
                    source: Box::new(failure.unwrap_or(error)),
                    outcome,
                });
            }
        };
        let after = PageSettings::from_document(page, &doc);
        let wrong = wrong(before, &doc, changes);
        if wrong.is_empty() {
            return Ok(Applied {
                page,
                diffs: before.diff(&after),
                message,
            });
        }
        let outcome = self.recover(before).await;
        Err(match failure {
            None => Error::NotApplied {
                page,
                wrong,
                outcome,
            },
            Some(source) => Error::Interrupted {
                page,
                source: Box::new(source),
                outcome,
            },
        })
    }

    /// Puts old settings back, if they changed.
    pub(crate) async fn recover(&mut self, before: &PageSettings) -> Aftermath {
        let mut changed = None;
        for pass in 0..=RECOVERY_PASSES {
            let now = match self.read_patiently(before.page).await {
                Ok(doc) => PageSettings::from_document(before.page, &doc),
                Err(error) => return Aftermath::Unknown(error.chain()),
            };
            let left = before.diff(&now);
            if left.is_empty() {
                return changed.map_or(Aftermath::Unchanged, Aftermath::RolledBack);
            }
            let changes: Vec<_> = left
                .iter()
                .filter_map(|diff| {
                    let setting = before.fields.get(&diff.name)?;
                    Some(Change::new(&diff.name, &setting.value))
                })
                .collect();
            // Lists cannot be put back.
            if changes.is_empty() || pass == RECOVERY_PASSES {
                return Aftermath::LeftChanged(left);
            }
            changed.get_or_insert(left);
            let attempt = self
                .attempt(before.page, &changes, Mode::Lenient, &mut false)
                .await;
            match attempt {
                // The next pass finds out what came of it.
                Ok(_) | Err(Error::Rejected { .. } | Error::ConfirmationNeeded { .. }) => {}
                Err(error) => return Aftermath::Unknown(error.chain()),
            }
        }
        unreachable!("the last pass returns")
    }

    /// Fills in and saves the form on `page`, without checking what came of it. Sets `sent` once the
    /// gateway may have stored something.
    async fn attempt(
        &mut self,
        page: Page,
        changes: &[Change],
        mode: Mode,
        sent: &mut bool,
    ) -> Result<Attempt> {
        let mut form = settings_form(page, &self.read(page).await?)?.clone();
        let mut differs = false;

        // Pulldowns that the page submits by itself, as they change which other fields exist. Staging one
        // can unlock another.
        for _ in 0..=changes.len() {
            let mut staged = false;
            for change in changes {
                let Some(field) = form.field(&change.name) else {
                    // May appear once another pulldown changes, so it is looked up again below.
                    continue;
                };
                if !field.submits_on_change {
                    continue;
                }
                let wanted = match field.normalize(&change.value) {
                    Ok(wanted) => wanted,
                    // The choices can depend on another pulldown.
                    Err(_) if mode == Mode::Lenient => continue,
                    Err(error) => return Err(error),
                };
                // Another pulldown can unlock this one.
                if field.value == wanted || field.disabled {
                    continue;
                }
                form.set(page, &change.name, &change.value)?;
                let body = form.submission(page, None)?;
                let doc = self.submit(page, &form.action, body).await?.page(page)?;
                refuse_errors(page, &doc)?;
                form = settings_form(page, &doc)?.clone();
                if form.field(&change.name).map(|field| &field.value) != Some(&wanted) {
                    return Err(Error::Unexpected {
                        page,
                        what: format!("the page did not take the new value of {}", change.name),
                    });
                }
                staged = true;
                differs = true;
            }
            if !staged {
                break;
            }
        }

        for change in changes {
            let field = form.field(&change.name);
            if mode == Mode::Lenient && field.is_none_or(|field| field.disabled) {
                continue;
            }
            let before = field.map(|field| field.value.clone());
            match form.set(page, &change.name, &change.value) {
                Ok(()) => {}
                Err(Error::InvalidValue { .. }) if mode == Mode::Lenient => continue,
                Err(error) => return Err(error),
            }
            differs |= before != form.field(&change.name).map(|field| field.value.clone());
        }
        if !differs {
            return Ok(Attempt::NothingToDo);
        }

        let body = form.submission(page, Some(SAVE))?;
        *sent = true;
        let doc = self.submit(page, &form.action, body).await?.page(page)?;
        refuse_errors(page, &doc)?;
        match doc.notice {
            Some(notice) => Ok(Attempt::Saved(Some(notice.text))),
            None if doc.form_with(SAVE).is_some() => Ok(Attempt::Saved(None)),
            None => Err(Error::ConfirmationNeeded {
                page,
                buttons: doc
                    .forms
                    .iter()
                    .flat_map(|form| form.buttons.iter().map(|button| button.name.clone()))
                    .collect(),
                outcome: not_read_back(),
            }),
        }
    }

    /// Reads a page, while the gateway may still be busy with a change.
    async fn read_patiently(&mut self, page: Page) -> Result<Document> {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            match self.read(page).await {
                Err(Error::Http { .. } | Error::Status { .. })
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                result => return result,
            }
        }
    }
}

/// Settings on `doc` that do not have the requested values.
fn wrong(before: &PageSettings, doc: &Document, changes: &[Change]) -> Vec<FieldDiff> {
    let mut wrong = Vec::new();
    for change in changes {
        let field = doc.forms.iter().find_map(|form| form.field(&change.name));
        let right = field.is_some_and(|field| {
            field
                .normalize(&change.value)
                .is_ok_and(|wanted| wanted == field.value)
        });
        if right {
            continue;
        }
        let secret = is_secret(&change.name)
            || field.is_some_and(Field::is_secret)
            || before.fields.get(&change.name).is_some_and(|s| s.secret);
        wrong.push(FieldDiff {
            page: before.page,
            name: change.name.clone(),
            before: Some(if secret {
                HIDDEN.to_owned()
            } else {
                change.value.clone()
            }),
            after: field.map(Field::display),
        });
    }
    wrong
}

fn not_read_back() -> Aftermath {
    Aftermath::Unknown("the settings were not read back".to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Every change must be possible.
    Strict,
    /// Changes to fields that cannot be edited are skipped. For putting old values back.
    Lenient,
}

enum Attempt {
    NothingToDo,
    Saved(Option<String>),
}

fn settings_form(page: Page, doc: &Document) -> Result<&Form> {
    doc.form_with(SAVE).ok_or_else(|| Error::Unexpected {
        page,
        what: format!("it has no form with a {SAVE} button"),
    })
}

fn refuse_errors(page: Page, doc: &Document) -> Result<()> {
    if doc.state == State::Login {
        return Err(Error::SessionEnded(page));
    }
    match &doc.notice {
        Some(notice) if notice.error => Err(Error::Rejected {
            page,
            message: notice.text.clone(),
            outcome: not_read_back(),
        }),
        _ => Ok(()),
    }
}

/// The settings of all pages at one time, as stored in a file. Secrets are left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// When the snapshot was taken, in seconds since 1970.
    pub unix_time: u64,
    /// The gateway's software version.
    pub software: String,
    /// Settings by page and field.
    pub pages: BTreeMap<String, SnapshotPage>,
}

/// The settings of one page in a [`Snapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPage {
    /// Values in effect. Checkboxes are `on` or `off`, and secrets are [`HIDDEN`].
    pub fields: BTreeMap<String, String>,
    /// Values that belong to features that are turned off.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inactive: BTreeMap<String, String>,
    /// Entries in the page's lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<Vec<String>>,
}

impl From<&PageSettings> for SnapshotPage {
    fn from(settings: &PageSettings) -> Self {
        let mut page = Self {
            entries: settings.entries.clone(),
            ..Self::default()
        };
        for (name, setting) in &settings.fields {
            let map = if setting.editable {
                &mut page.fields
            } else {
                &mut page.inactive
            };
            map.insert(name.clone(), setting.display().to_owned());
        }
        page
    }
}

/// A difference between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotDiff {
    /// The page.
    pub page: String,
    /// The field, or `entries`.
    pub name: String,
    /// The value in the first snapshot.
    pub before: Option<String>,
    /// The value in the second snapshot.
    pub after: Option<String>,
}

impl Snapshot {
    /// Values in effect that differ between `self` and `after`, on pages that both have.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<SnapshotDiff> {
        let mut diffs = Vec::new();
        for (page, old) in &self.pages {
            let Some(new) = after.pages.get(page) else {
                continue;
            };
            let names: std::collections::BTreeSet<_> =
                old.fields.keys().chain(new.fields.keys()).collect();
            for name in names {
                let (before, now) = (old.fields.get(name), new.fields.get(name));
                if before != now {
                    diffs.push(SnapshotDiff {
                        page: page.clone(),
                        name: name.clone(),
                        before: before.cloned(),
                        after: now.cloned(),
                    });
                }
            }
            if old.entries != new.entries {
                diffs.push(SnapshotDiff {
                    page: page.clone(),
                    name: "entries".to_owned(),
                    before: Some(entries_text(&old.entries)),
                    after: Some(entries_text(&new.entries)),
                });
            }
        }
        diffs
    }
}

impl Gateway {
    /// Reads the settings on all settings pages.
    ///
    /// # Errors
    ///
    /// When a page cannot be read.
    pub async fn snapshot(&mut self) -> Result<Snapshot> {
        let software = self
            .read(Page::SysInfo)
            .await?
            .value("Software Version")
            .unwrap_or_default()
            .to_owned();
        let mut pages = BTreeMap::new();
        for page in Page::settings() {
            let settings = self.settings(page).await?;
            pages.insert(page.name().to_owned(), SnapshotPage::from(&settings));
        }
        Ok(Snapshot {
            unix_time: crate::unix_time(),
            software,
            pages,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(html: &str) -> PageSettings {
        PageSettings::from_document(Page::Syslog, &Document::parse(html))
    }

    #[test]
    fn values_that_are_not_in_effect_are_not_differences() {
        let old = page(
            r#"<form action="/a"><input name="a" value="1"><input name="b" value="" disabled>
            <input type="checkbox" name="c"></form>"#,
        );
        let new = page(
            r#"<form action="/a"><input name="a" value="2"><input name="b" value="x" disabled>
            <input type="checkbox" name="c" checked></form>"#,
        );
        let diffs: Vec<_> = old.diff(&new).iter().map(ToString::to_string).collect();
        assert_eq!(
            diffs,
            [r#"syslog.a: "1" -> "2""#, r#"syslog.c: "off" -> "on""#]
        );
        assert!(old.diff(&old).is_empty());
    }

    #[test]
    fn secrets_stay_out_of_differences_and_snapshots() {
        let old = page(r#"<form action="/a"><input name="key11" value="s3cret1"></form>"#);
        let new = page(r#"<form action="/a"><input name="key11" value="s3cret2"></form>"#);
        let diffs = old.diff(&new);
        assert_eq!(diffs.len(), 1);
        assert!(!format!("{diffs:?}").contains("s3cret"));
        let json = serde_json::to_string(&SnapshotPage::from(&old)).unwrap();
        assert!(!json.contains("s3cret"), "{json}");
    }

    #[test]
    fn entries_are_compared_without_the_entry_form() {
        let list = |rows: &str| {
            PageSettings::from_document(
                Page::CustomServices,
                &Document::parse(&format!(
                    r#"<form action="/a"><h2>Service List</h2><table><tr><th>Name</th><th>Port</th>
                    <th>Edit</th></tr>{rows}</table><h2>Service Entry</h2><table><tr><td>Name</td>
                    <td><input name="Service" value=""> e.g. x</td></tr></table></form>"#
                )),
            )
        };
        let none = list("");
        let one =
            list("<tr><td>game</td><td>1 - 2</td><td><input type=submit name=Edit_1></td></tr>");
        assert!(none.fields.is_empty());
        let diffs = none.diff(&one);
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].after.as_deref().unwrap().ends_with("game | 1 - 2"));
    }

    #[test]
    fn snapshots_survive_a_file_and_show_differences() {
        let mut snapshot = Snapshot {
            software: "1".into(),
            ..Snapshot::default()
        };
        snapshot.pages.insert(
            "syslog".into(),
            SnapshotPage::from(&page(
                r#"<form action="/a"><input name="a" value="1"><input name="b" value="2" disabled></form>"#,
            )),
        );
        let text = serde_json::to_string(&snapshot).unwrap();
        let mut other: Snapshot = serde_json::from_str(&text).unwrap();
        assert!(snapshot.diff(&other).is_empty());
        other
            .pages
            .get_mut("syslog")
            .unwrap()
            .fields
            .insert("a".into(), "9".into());
        assert_eq!(snapshot.diff(&other)[0].after.as_deref(), Some("9"));
    }
}
