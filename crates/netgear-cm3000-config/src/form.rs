//! Finding the modem's forms.

use std::sync::LazyLock;

use regex::Regex;

use crate::script::{regex, without_comments};

/// Where the login form is submitted to.
pub(crate) const LOGIN: &str = "/goform/Login";

/// Where the forms of a page are submitted to, such as `/goform/Login?id=123456789`.
pub(crate) fn actions(html: &str) -> Vec<String> {
    // What is in the quotes of other attributes is not looked at.
    static FORM: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r#"(?is)<form\b(?:[^>"']|"[^"]*"|'[^']*')*?"#,
            r#"\saction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#,
        ))
    });
    FORM.captures_iter(&without_comments(html))
        .filter_map(|found| {
            let action = found.get(1).or(found.get(2)).or(found.get(3))?;
            Some(action.as_str().to_owned())
        })
        .collect()
}

/// The number that has to be sent with the form for `endpoint`. It changes whenever a page is loaded. `None`
/// if there is no such form, or if there are several with different numbers.
pub(crate) fn id(actions: &[String], endpoint: &str) -> Option<String> {
    let mut ids = actions.iter().filter_map(|action| {
        let id = action.strip_prefix(endpoint)?.strip_prefix("?id=")?;
        (!id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())).then_some(id)
    });
    let id = ids.next()?;
    ids.all(|other| other == id).then(|| id.to_owned())
}

/// Whether one of a page's forms is the login form. Other pages may have it as well, for all that is known,
/// so this only explains why something is missing.
pub(crate) fn has_login(actions: &[String]) -> bool {
    actions
        .iter()
        .any(|action| action.split('?').next() == Some(LOGIN))
}

/// Whether a path is that of the page with the login form.
pub(crate) fn is_login_path(path: &str) -> bool {
    path == "/" || path.eq_ignore_ascii_case("/Login.htm")
}

/// What in the answer to a form can mean that the modem did not accept it. No such answer is known, so these
/// are guesses.
pub(crate) fn doubt(html: &str) -> Option<&'static str> {
    if has_login(&actions(html)) {
        return Some("has the login form");
    }
    let lower = html.to_ascii_lowercase();
    if lower.contains("login.htm") {
        return Some("names the login page");
    }
    if lower.contains("alert(") {
        return Some("has a script that shows a message");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_in(html: &str, endpoint: &str) -> Option<String> {
        id(&actions(html), endpoint)
    }

    #[test]
    fn only_the_documented_form_is_found() {
        let html = r#"<form action="/goform/Other"><form action="/goform/Reboot2?id=1">
            <form id="target" method="POST" action="/goform/Reboot?id=22">"#;
        assert_eq!(id_in(html, "/goform/Reboot").as_deref(), Some("22"));
        assert_eq!(id_in(html, "/goform/Reboot2").as_deref(), Some("1"));
        assert_eq!(id_in(html, "/goform/Other"), None);
        assert_eq!(id_in(html, LOGIN), None);
        assert_eq!(actions(html).len(), 3);
        assert!(!has_login(&actions(html)));
    }

    #[test]
    fn only_forms_are_found() {
        let html = r#"<!-- <form action="/goform/Reboot?id=5"> -->
            <a action="/goform/Reboot?id=6"> <formula action="/goform/Reboot?id=7">
            <form title=' action="/goform/Reboot?id=8"' action="/goform/Upgrade">
            <form data-action="/goform/Reboot?id=9">
            <script>var forms = {action="/goform/Reboot?id=10"};</script>"#;
        assert_eq!(actions(html), ["/goform/Upgrade"]);
        let html = format!("{html} <FORM onsubmit=\"a > b\"\nACTION = '/goform/Reboot?id=1'>");
        assert_eq!(id_in(&html, "/goform/Reboot").as_deref(), Some("1"));
    }

    #[test]
    fn forms_are_not_chosen_by_chance() {
        let html = |id| {
            format!(r#"<form action="/goform/Reboot?id=2"><form action="/goform/Reboot?id={id}">"#)
        };
        assert_eq!(id_in(&html("2"), "/goform/Reboot").as_deref(), Some("2"));
        assert_eq!(id_in(&html("3"), "/goform/Reboot"), None);
    }

    #[test]
    fn ids_are_numbers() {
        for action in [
            "/goform/Login?id=",
            "/goform/Login?id=1a",
            "/goform/Login?id=1&x=2",
            "/goform/Login?id=1#x",
            "http://192.0.2.1/goform/Login?id=1",
            "/goform/Other><form action=/goform/Login?id=1",
        ] {
            let html = format!("<form action=\"{action}\">");
            assert_eq!(id_in(&html, LOGIN), None, "{action}");
        }
    }

    #[test]
    fn answers_are_doubted() {
        for html in [
            r#"<form action="/goform/Login?id=x">"#,
            "<form action='/goform/Login?id=1'>",
            "<form action=/goform/Login>",
            "<script>top.location.href='/Login.htm';</script>",
            "<script>alert('The old password is wrong')</script>",
        ] {
            assert!(doubt(html).is_some(), "{html}");
        }
        for html in ["", "anything", r#"<form action="/goform/Reboot?id=1">"#] {
            assert_eq!(doubt(html), None, "{html}");
        }
    }
}
