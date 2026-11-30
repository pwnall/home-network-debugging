//! The contents of a page, without its layout.
//!
//! The gateway serves tables and forms as HTML, and has no JSON API. [`Document`] keeps what a person
//! reads (headings and tables), what they can edit (forms), and what the page says about itself (a
//! message after a change, or a login form instead of the page).

use std::collections::HashMap;

use scraper::{ElementRef, Html, Node};
use serde::Serialize;

use crate::form::{Button, Field, FieldKind, Form, is_secret, names_secret};
use crate::settings::HIDDEN;

/// Elements whose text is not part of what a person reads in a table cell or heading.
/// Tables in cells are read on their own.
const SILENT: &[&str] = &[
    "script", "style", "noscript", "select", "textarea", "title", "table",
];

/// A parsed page.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Document {
    /// The contents of `<title>`.
    pub title: String,
    /// What the gateway shows instead of, or above, the page.
    pub state: State,
    /// The message after a change.
    pub notice: Option<Notice>,
    /// Seconds after which the page reloads itself, while an action is running.
    pub refresh_seconds: Option<u64>,
    /// Text output of an action.
    pub output: Option<String>,
    /// Headings, and the tables under them. The page's help is left out.
    pub sections: Vec<Section>,
    /// The page's forms.
    pub forms: Vec<Form>,
}

/// What the gateway answered a request for a page with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The page itself.
    Page,
    /// A login form.
    Login,
    /// A first answer that only sets the session cookie.
    CookieNeeded,
    /// A refusal, as too many sessions exist.
    SessionsFull,
}

/// A message above a page's contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    /// Whether the message reports a failure.
    pub error: bool,
    /// The message.
    pub text: String,
}

/// A heading and what follows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Section {
    /// The heading. Empty for what comes before the first heading.
    pub heading: String,
    /// The tables under the heading.
    pub tables: Vec<Table>,
}

/// A table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Table {
    /// The table's rows. Rows without any text are left out.
    pub rows: Vec<Vec<String>>,
}

impl Document {
    /// Parses a page. Never fails: what is not there is empty.
    #[must_use]
    pub fn parse(html: &str) -> Self {
        let html = Html::parse_document(html);
        let root = html.root_element();
        let mut walk = Walk::default();
        walk.visit(root);
        let page_text = walk
            .sections
            .iter()
            .all(|section| section.tables.is_empty());

        let forms = parse_forms(root);
        let state = if page_text && contains_text(root, "web server sessions are in use") {
            State::SessionsFull
        } else if forms.iter().any(|form| {
            form.field("hashpassword").is_some() || form.field("hashdefpassword").is_some()
        }) {
            State::Login
        } else if page_text && contains_text(root, "Cookies must be enabled") {
            State::CookieNeeded
        } else {
            State::Page
        };

        Self {
            title: find(root, |e| e.value().name() == "title")
                .map(|e| clean(&e.text().collect::<String>()))
                .unwrap_or_default(),
            state,
            notice: parse_notice(root),
            refresh_seconds: parse_refresh(root),
            output: find(root, |e| e.value().name() == "textarea")
                .map(|e| e.text().collect::<String>().trim().to_owned()),
            sections: walk.sections,
            forms,
        }
    }

    /// The first section whose heading is `heading`, ignoring case.
    #[must_use]
    pub fn section(&self, heading: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.heading.eq_ignore_ascii_case(heading))
    }

    /// The first value of a row whose first cell is `label`, in any section.
    #[must_use]
    pub fn value(&self, label: &str) -> Option<&str> {
        self.sections
            .iter()
            .find_map(|section| section.value(label))
    }

    /// The form that has a field or button called `name`.
    #[must_use]
    pub fn form_with(&self, name: &str) -> Option<&Form> {
        self.forms
            .iter()
            .find(|form| form.field(name).is_some() || form.button(name).is_some())
    }
}

impl Section {
    /// The first value of a row whose first cell is `label`.
    #[must_use]
    pub fn value(&self, label: &str) -> Option<&str> {
        self.row(label)
            .and_then(|row| row.get(1))
            .map(String::as_str)
    }

    /// The first row whose first cell is `label`.
    #[must_use]
    pub fn row(&self, label: &str) -> Option<&[String]> {
        self.rows()
            .find(|row| row.first().is_some_and(|cell| cell == label))
    }

    /// The rows of all the section's tables.
    pub fn rows(&self) -> impl Iterator<Item = &[String]> {
        self.tables
            .iter()
            .flat_map(|table| table.rows.iter().map(Vec::as_slice))
    }
}

impl Table {
    /// The rows under the header row that starts with `first_column`, as column name to value.
    pub fn records<'a>(
        &'a self,
        first_column: &'a str,
    ) -> impl Iterator<Item = HashMap<&'a str, &'a str>> {
        let start = self
            .rows
            .iter()
            .position(|row| row.first().is_some_and(|cell| cell == first_column));
        let header = start
            .map(|index| self.rows[index].as_slice())
            .unwrap_or_default();
        self.rows
            .iter()
            .skip(start.map_or(usize::MAX, |index| index + 1))
            .filter(move |row| row.len() == header.len())
            .map(move |row| {
                header
                    .iter()
                    .map(String::as_str)
                    .zip(row.iter().map(String::as_str))
                    .collect()
            })
    }
}

/// Collects sections in document order.
#[derive(Default)]
struct Walk {
    sections: Vec<Section>,
    done: bool,
}

impl Walk {
    fn visit(&mut self, element: ElementRef<'_>) {
        if self.done {
            return;
        }
        match element.value().name() {
            // The help repeats the page's labels, and is always last.
            "h1" | "h2" | "h3" => {
                let heading = text_of(element);
                self.done = heading == "Help";
                if !self.done {
                    self.sections.push(Section {
                        heading,
                        tables: Vec::new(),
                    });
                }
                return;
            }
            "table" => {
                let mut table = Table::default();
                let mut inner = Vec::new();
                collect_rows(element, &mut table, &mut inner);
                hide_secret_columns(&mut table);
                if !table.rows.is_empty() {
                    self.current().tables.push(table);
                }
                for element in inner {
                    self.visit(element);
                }
                return;
            }
            // The status page shows some of its values without a table.
            "div" if has_class(element, "status-line") => {
                let mut cells: Vec<_> = element
                    .child_elements()
                    .filter(|e| has_class(*e, "status-label") || has_class(*e, "status-value"))
                    .map(text_of)
                    .filter(|text| !text.is_empty())
                    .collect();
                hide_secrets(&mut cells);
                if !cells.is_empty() {
                    let section = self.current();
                    match section.tables.last_mut() {
                        Some(table) => table.rows.push(cells),
                        None => section.tables.push(Table { rows: vec![cells] }),
                    }
                }
                return;
            }
            name if SILENT.contains(&name) => return,
            _ => {}
        }
        for child in element.child_elements() {
            self.visit(child);
        }
    }

    fn current(&mut self) -> &mut Section {
        if self.sections.is_empty() {
            self.sections.push(Section::default());
        }
        self.sections.last_mut().expect("a section was just added")
    }
}

/// Adds a table's rows to `table`, and the tables and headings inside its cells to `inner`.
fn collect_rows<'a>(element: ElementRef<'a>, table: &mut Table, inner: &mut Vec<ElementRef<'a>>) {
    for child in element.child_elements() {
        match child.value().name() {
            "tr" => {
                let mut row = Vec::new();
                for cell in child.child_elements() {
                    if matches!(cell.value().name(), "td" | "th") {
                        row.push(text_of(cell));
                        nested(cell, inner);
                    }
                }
                if row.iter().any(|cell| !cell.is_empty()) {
                    hide_secrets(&mut row);
                    table.rows.push(row);
                }
            }
            _ => collect_rows(child, table, inner),
        }
    }
}

/// Hides values next to a label of a secret. The Wi-Fi pages show passwords as text, and the printed ones
/// even in the labels.
fn hide_secrets(row: &mut [String]) {
    let Some(label) = row.iter().position(|cell| !cell.is_empty()) else {
        return;
    };
    if !names_secret(&row[label]) {
        return;
    }
    row[label] = without_default(&row[label]);
    for value in row[label + 1..]
        .iter_mut()
        .filter(|value| !value.is_empty())
    {
        *value = HIDDEN.to_owned();
    }
}

/// Hides the columns of a table whose headers are those of secrets.
fn hide_secret_columns(table: &mut Table) {
    let Some((header, rows)) = table.rows.split_first_mut() else {
        return;
    };
    // Two columns are a label and a value.
    if header.len() < 3 {
        return;
    }
    for (column, _) in header
        .iter()
        .enumerate()
        .filter(|(_, cell)| names_secret(cell))
    {
        for value in rows.iter_mut().filter_map(|row| row.get_mut(column)) {
            if !value.is_empty() {
                *value = HIDDEN.to_owned();
            }
        }
    }
}

/// Labels of settings end with their default value, which can be a password.
fn without_default(label: &str) -> String {
    match label.split_once("Default:") {
        Some((name, _)) if names_secret(name) => name.trim().to_owned(),
        _ => label.to_owned(),
    }
}

fn nested<'a>(element: ElementRef<'a>, inner: &mut Vec<ElementRef<'a>>) {
    for child in element.child_elements() {
        if matches!(child.value().name(), "table" | "h1" | "h2" | "h3") {
            inner.push(child);
        } else {
            nested(child, inner);
        }
    }
}

/// The message box above a page's contents. Failures have an icon.
fn parse_notice(root: ElementRef<'_>) -> Option<Notice> {
    let holder = find(root, |e| e.value().id() == Some("error-message"))?;
    let text = find(holder, |e| e.value().id() == Some("error-message-text")).map(text_of)?;
    (!text.is_empty()).then(|| Notice {
        error: find(holder, |e| e.value().id() == Some("error-message-icon")).is_some(),
        text,
    })
}

fn parse_refresh(root: ElementRef<'_>) -> Option<u64> {
    let meta = find(root, |e| {
        e.value().name() == "meta"
            && e.attr("http-equiv")
                .is_some_and(|value| value.eq_ignore_ascii_case("refresh"))
    })?;
    meta.attr("content")?.split(';').next()?.trim().parse().ok()
}

/// Forms, with each control attached to the form that a browser would submit it with.
///
/// Some pages open a form inside a table. HTML parsers then close the form element at once, and browsers
/// attach the controls that follow to it. So a control that is not inside any form belongs to the last
/// form that was opened before it.
fn parse_forms(root: ElementRef<'_>) -> Vec<Form> {
    let labels: HashMap<String, String> = descendants(root)
        .filter(|e| e.value().name() == "label")
        .filter_map(|e| Some((e.attr("for")?.to_owned(), text_of(e))))
        .filter(|(_, text)| !text.is_empty())
        .collect();
    let mut ids = HashMap::new();
    let mut forms: Vec<Form> = Vec::new();
    for element in descendants(root) {
        let name = element.value().name();
        if name == "form" {
            ids.insert(element.id(), forms.len());
            forms.push(Form {
                action: element.attr("action").unwrap_or_default().to_owned(),
                upload: element
                    .attr("enctype")
                    .is_some_and(|value| value.starts_with("multipart/")),
                fields: Vec::new(),
                buttons: Vec::new(),
            });
            continue;
        }
        if !matches!(name, "input" | "select" | "textarea") || forms.is_empty() {
            continue;
        }
        let index = element
            .ancestors()
            .find_map(|node| ids.get(&node.id()).copied())
            .unwrap_or(forms.len() - 1);
        add_control(&mut forms[index], element, &labels);
    }
    forms
}

fn add_control(form: &mut Form, element: ElementRef<'_>, labels: &HashMap<String, String>) {
    let Some(name) = element.attr("name").filter(|name| !name.is_empty()) else {
        return;
    };
    let name = name.to_owned();
    let disabled = element.attr("disabled").is_some();
    let max_length = element
        .attr("maxlength")
        .and_then(|value| value.parse().ok());
    let value = element.attr("value").unwrap_or_default().to_owned();
    let on_change = element
        .attr("onchange")
        .is_some_and(|script| script.contains("submit"));
    let label = element
        .attr("id")
        .and_then(|id| labels.get(id))
        .cloned()
        .or_else(|| row_label(element))
        .map(|label| without_default(&label));

    let secret = element
        .attr("type")
        .is_some_and(|kind| kind.eq_ignore_ascii_case("password"))
        || is_secret(&name)
        || label.as_deref().is_some_and(names_secret);
    let mut field = |kind, value| {
        form.fields.push(Field {
            name: name.clone(),
            label: label.clone(),
            // Choices and switches next to a secret are not secret.
            secret: secret && matches!(kind, FieldKind::Text { .. } | FieldKind::Hidden),
            kind,
            value,
            disabled,
            submits_on_change: on_change,
        });
    };
    match (
        element.value().name(),
        element
            .attr("type")
            .unwrap_or("text")
            .to_ascii_lowercase()
            .as_str(),
    ) {
        ("select", _) => {
            let options: Vec<(String, String)> = descendants(element)
                .filter(|e| e.value().name() == "option")
                .map(|e| {
                    let label = text_of(e);
                    (
                        e.attr("value").map_or_else(|| label.clone(), str::to_owned),
                        label,
                    )
                })
                .collect();
            let selected = descendants(element)
                .filter(|e| e.value().name() == "option")
                .position(|e| e.attr("selected").is_some())
                .unwrap_or(0);
            let value = options.get(selected).map(|(value, _)| value.clone());
            field(FieldKind::Select { options }, value);
        }
        ("textarea", _) => {}
        (_, "submit" | "button" | "image" | "reset" | "file") => {
            // Plain buttons run scripts, which this library does not.
            if element
                .attr("type")
                .is_some_and(|t| t.eq_ignore_ascii_case("submit"))
            {
                form.buttons.push(Button {
                    name,
                    label: value,
                    disabled,
                });
            }
        }
        (_, "radio") => {
            let checked = element.attr("checked").is_some();
            let label = label.unwrap_or_default();
            match form.fields.iter_mut().find(|field| field.name == name) {
                Some(Field {
                    kind: FieldKind::Radio { options },
                    value: current,
                    ..
                }) => {
                    options.push((value.clone(), label));
                    if checked {
                        *current = Some(value);
                    }
                }
                _ => form.fields.push(Field {
                    name,
                    label: row_label(element).map(|label| without_default(&label)),
                    secret: false,
                    kind: FieldKind::Radio {
                        options: vec![(value.clone(), label)],
                    },
                    value: checked.then_some(value),
                    disabled,
                    submits_on_change: on_change,
                }),
            }
        }
        (_, "checkbox") => {
            let on_value = element.attr("value").unwrap_or("on").to_owned();
            let checked = element.attr("checked").is_some();
            field(
                FieldKind::Checkbox {
                    on_value: on_value.clone(),
                },
                checked.then_some(on_value),
            );
        }
        (_, "hidden") => field(FieldKind::Hidden, Some(value)),
        _ => field(FieldKind::Text { max_length }, Some(value)),
    }
}

/// The text of the header cell in a control's table row.
fn row_label(element: ElementRef<'_>) -> Option<String> {
    let row = element
        .ancestors()
        .filter_map(ElementRef::wrap)
        .find(|e| e.value().name() == "tr")?;
    row.child_elements()
        .find(|e| e.value().name() == "th")
        .map(text_of)
        .filter(|text| !text.is_empty())
}

fn find<'a>(
    root: ElementRef<'a>,
    matches: impl Fn(ElementRef<'a>) -> bool,
) -> Option<ElementRef<'a>> {
    descendants(root).find(|element| matches(*element))
}

fn descendants(root: ElementRef<'_>) -> impl Iterator<Item = ElementRef<'_>> {
    root.descendants().filter_map(ElementRef::wrap)
}

fn has_class(element: ElementRef<'_>, class: &str) -> bool {
    element.value().classes().any(|name| name == class)
}

fn contains_text(root: ElementRef<'_>, needle: &str) -> bool {
    clean(&root.text().collect::<String>()).contains(needle)
}

/// The text of an element as a person reads it.
fn text_of(element: ElementRef<'_>) -> String {
    fn collect(element: ElementRef<'_>, out: &mut String) {
        for child in element.children() {
            match child.value() {
                Node::Text(text) => out.push_str(text),
                Node::Element(inner) if !SILENT.contains(&inner.name()) => {
                    if let Some(inner) = ElementRef::wrap(child) {
                        // Keeps words in adjacent blocks apart.
                        out.push(' ');
                        collect(inner, out);
                        out.push(' ');
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = String::new();
    collect(element, &mut out);
    clean(&out)
}

/// Collapses whitespace, including non-breaking spaces.
fn clean(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_stop_at_the_help() {
        let doc = Document::parse(
            r#"<title>A &amp; B</title><div id="content"><h1>Top&nbsp;&nbsp;Currently 42</h1>
            <table><tr><th>MTU</th><td>
            1500
            </td></tr><tr><td>&nbsp;</td></tr></table>
            <h2>Help</h2><table><tr><td>MTU</td><td>is a number</td></tr></table></div>"#,
        );
        assert_eq!(doc.title, "A & B");
        assert_eq!(doc.state, State::Page);
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].heading, "Top Currently 42");
        assert_eq!(doc.value("MTU"), Some("1500"));
        assert_eq!(doc.sections[0].tables[0].rows.len(), 1);
    }

    #[test]
    fn values_in_status_lines_are_read() {
        let doc = Document::parse(
            r#"<h2>Broadband</h2><div class="status-line"><div class="status-label">Connection</div>
            <div class="status-value state-good">Up </div><div class="status-button">
            <input type="submit" name="Broadband" value="Restart"></div></div>"#,
        );
        assert_eq!(doc.value("Connection"), Some("Up"));
    }

    #[test]
    fn records_use_the_header_row() {
        // The gateway writes this header without a row element, which HTML parsers add.
        let doc = Document::parse(
            "<table><thead><th>When</th><th>Mbps</th></thead><tbody><tr><td>1</td><td> 2</td></tr>
             <tr><td>3</td><td>4</td></tr><tr><td colspan=2>odd</td></tr></tbody></table>",
        );
        let table = &doc.sections[0].tables[0];
        let records: Vec<_> = table.records("When").collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1]["Mbps"], "4");
        assert_eq!(table.records("Nothing").count(), 0);
    }

    #[test]
    fn notices_tell_failures_from_success() {
        let notice = |icon: &str| {
            Document::parse(&format!(
                r#"<div id="error-message">{icon}<div id="error-message-text">
                Changes saved </div></div>"#
            ))
            .notice
        };
        assert_eq!(
            notice(""),
            Some(Notice {
                error: false,
                text: "Changes saved".into()
            })
        );
        assert!(notice(r#"<img id="error-message-icon">"#).is_some_and(|notice| notice.error));
        assert_eq!(Document::parse("<p>x</p>").notice, None);
    }

    #[test]
    fn running_actions_are_recognized() {
        let doc = Document::parse(
            r#"<meta http-equiv="refresh" content="2; url=/cgi-bin/diag.ha" /><textarea>a
b </textarea>"#,
        );
        assert_eq!(doc.refresh_seconds, Some(2));
        assert_eq!(doc.output.as_deref(), Some("a\nb"));
    }

    #[test]
    fn answers_other_than_the_page_are_recognized() {
        let state = |html| Document::parse(html).state;
        assert_eq!(
            state("<p>You can not connect as all web server sessions are in use. Wait.</p>"),
            State::SessionsFull
        );
        assert_eq!(
            state("<h1>Access Code Required</h1><strong>Cookies must be enabled</strong>"),
            State::CookieNeeded
        );
        assert_eq!(
            state(
                r#"<form action="/cgi-bin/login.ha"><input type=hidden name=hashpassword></form>"#
            ),
            State::Login
        );
    }

    #[test]
    fn controls_belong_to_a_form_opened_inside_a_table() {
        let doc = Document::parse(
            r#"<form action="/a"><input name="first" value="1"></form>
            <table><form action="/b"><input type="hidden" name="nonce" value="n">
            <tr><th>Mode</th><td><select name="mode" onchange="this.form.submit()">
            <option value="off">Off</option><option value="on" selected>On</option></select></td></tr>
            <tr><td><input type="submit" name="Save" value="Save"></td></tr></form></table>"#,
        );
        assert_eq!(doc.forms.len(), 2);
        assert_eq!(doc.forms[0].fields.len(), 1);
        let form = doc.form_with("Save").unwrap();
        assert_eq!(form.action, "/b");
        let mode = form.field("mode").unwrap();
        assert_eq!(mode.value.as_deref(), Some("on"));
        assert_eq!(mode.label.as_deref(), Some("Mode"));
        assert!(mode.submits_on_change);
    }

    #[test]
    fn the_last_checked_radio_wins() {
        let doc = Document::parse(
            r#"<form action="/a"><input type=radio name=d value=2 checked>
            <input type=radio name=d value=1 checked><input type=checkbox name=c checked>
            <input type=checkbox name=e></form>"#,
        );
        let form = &doc.forms[0];
        assert_eq!(form.field("d").unwrap().value.as_deref(), Some("1"));
        assert_eq!(form.field("c").unwrap().value.as_deref(), Some("on"));
        assert_eq!(form.field("e").unwrap().value, None);
    }

    #[test]
    fn passwords_are_hidden_everywhere() {
        let doc = Document::parse(
            r#"<form action="/a"><table><tr><th><label for="k">Password</label> Default: s3cret1</th>
            <td><input id="k" name="key11" value="s3cret2"></td></tr>
            <tr><th>Password Default: s3cret3</th><td>s3cret4</td></tr>
            <tr><th>Password Default: s3cret5</th><td><input name="homeSSID_key" value="s3cret6"></td></tr>
            <tr><th>Wi-Fi Password Default: s3cret7</th><td><table><tr><th>Network password</th>
            <td>s3cret8</td></tr></table></td></tr>
            <tr><th></th><th>Password Default:s3cret9</th><td>s3creta</td></tr></table>
            <table><tr><th>Name</th><th>Password</th><th>Mode</th></tr><tr><td>one</td><td>s3cretb</td>
            <td>WPA</td></tr></table>
            <div class="status-line"><div class="status-label">Password</div>
            <div class="status-value">s3cretc</div></div></form>"#,
        );
        let json = serde_json::to_string(&doc).unwrap();
        assert!(!json.contains("s3cret"), "{json}");
        assert!(json.contains("WPA") && json.contains("one"), "{json}");
    }

    #[test]
    fn plain_buttons_are_not_offered() {
        let doc = Document::parse(
            r#"<form action="/a"><input type="button" name="WRestart1" onclick="x">
            <input type="submit" name="Save" value="Save" disabled></form>"#,
        );
        assert!(doc.forms[0].button("WRestart1").is_none());
        assert!(doc.forms[0].button("Save").unwrap().disabled);
    }
}
