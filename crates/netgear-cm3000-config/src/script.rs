//! Finding literals in the pages' scripts, and leaving comments out.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use regex::{Captures, Regex};

pub(crate) fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("the pattern is valid")
}

/// The text of the first group.
pub(crate) fn group<'a>(found: &Captures<'a>) -> &'a str {
    found.get(1).map_or("", |group| group.as_str())
}

/// A page without its HTML comments. Scripts stay as they are, as their comments are different.
pub(crate) fn without_comments(html: &str) -> Cow<'_, str> {
    static COMMENT: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?is)<!--.*?(?:-->|\z)|<script\b.*?(?:</script|\z)"));
    COMMENT.replace_all(html, |found: &Captures<'_>| {
        let all = found.get(0).map_or("", |all| all.as_str());
        if all.starts_with("<!--") { "" } else { all }.to_owned()
    })
}

/// Why a page does not have a literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, thiserror::Error)]
pub(crate) enum Problem {
    #[error("no script has it")]
    NoFunction,
    #[error("no script has a value for it")]
    Missing,
    #[error("its only value is in a comment")]
    Comment,
}

/// The literal that `assignment` captures in its first match in a page that is not in a comment. With
/// `function`, only the first function of that name counts.
pub(crate) fn literal(
    html: &str,
    function: Option<&str>,
    assignment: &Regex,
) -> Result<String, Problem> {
    static TAG: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)</?script\b"));

    let html = without_comments(html);
    let mut problem = match function {
        Some(_) => Problem::NoFunction,
        None => Problem::Missing,
    };
    // An odd quote in one script, or in the text around them, must not matter to another script.
    for script in TAG.split(&html).map(Script::new) {
        let part = match function.map(|name| script.function(name)) {
            Some(Some(body)) => body,
            Some(None) => continue,
            None => 0..script.text.len(),
        };
        match script.first(assignment, part) {
            Ok(literal) => return Ok(literal.to_owned()),
            Err(reason) => problem = problem.max(reason),
        }
        if function.is_some() {
            break;
        }
    }
    Err(problem)
}

/// A part of a page that has a script, or that may have one.
struct Script<'a> {
    text: &'a str,
    comments: Vec<Range<usize>>,
}

impl<'a> Script<'a> {
    fn new(text: &'a str) -> Self {
        // Comments can look like they are in literals, and the other way around. Each alternative matches
        // even without its end, so that this takes time in proportion to the text.
        static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
            regex(concat!(
                r"'(?:[^'\\\r\n]|\\.)*'?",
                r#"|"(?:[^"\\\r\n]|\\.)*"?"#,
                r"|(?://|<!--)[^\r\n]*",
                r"|/\*(?s:.*?)(?:\*/|\z)",
            ))
        });
        let comments = TOKEN
            .find_iter(text)
            .filter(|token| token.as_str().starts_with(['/', '<']))
            .map(|token| token.range())
            .collect();
        Self { text, comments }
    }

    fn is_comment(&self, at: usize) -> bool {
        let next = self.comments.partition_point(|comment| comment.end <= at);
        self.comments
            .get(next)
            .is_some_and(|comment| comment.contains(&at))
    }

    /// The text after the start of a function, and before the next one, which has a list of its own.
    fn function(&self, name: &str) -> Option<Range<usize>> {
        let head = format!("function {name}()");
        let start = self.find(&head, 0)? + head.len();
        let end = self.find("function ", start).unwrap_or(self.text.len());
        Some(start..end)
    }

    /// Where `text` is for the first time, and not in a comment, at or after `from`.
    fn find(&self, text: &str, from: usize) -> Option<usize> {
        self.text
            .get(from..)?
            .match_indices(text)
            .map(|(at, _)| from + at)
            .find(|&at| !self.is_comment(at))
    }

    /// The literal in the first match in a part of this script.
    fn first(&self, assignment: &Regex, part: Range<usize>) -> Result<&'a str, Problem> {
        let mut problem = Problem::Missing;
        let text = self.text.get(part.clone()).unwrap_or_default();
        for found in assignment.captures_iter(text) {
            let at = found.get(0).map_or(0, |all| all.start());
            if !self.is_comment(part.start + at) {
                return Ok(group(&found));
            }
            problem = Problem::Comment;
        }
        Err(problem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment() -> Regex {
        regex(r"var x = '([^']*)';")
    }

    fn of(function: &str, html: &str) -> Result<String, Problem> {
        literal(html, Some(function), &assignment())
    }

    #[test]
    fn other_functions_are_not_taken() {
        let error = of("F", "function F() { } function G() { var x = 'a'; }").unwrap_err();
        assert_eq!(error, Problem::Missing);
        let error = of("F", "function G() { var x = 'a'; }").unwrap_err();
        assert_eq!(error, Problem::NoFunction);
        let both = "function G() { var x = 'a'; } function F() { var x = 'b'; }";
        assert_eq!(of("F", both).unwrap(), "b");
        let apart = "<script>function G() {}</script> var x = 'a';
            <SCRIPT type='x'>function F() { var x = 'b'; }</SCRIPT>";
        assert_eq!(of("F", apart).unwrap(), "b");
    }

    #[test]
    fn comments_are_skipped() {
        for comment in [
            "// var x = 'a';\n",
            "<!-- var x = 'a';\n",
            "/* var x = 'a'; */",
            "/* sample:\n var x = 'a'; */",
            "/* var y = 1;\n { } > var x = 'a'; */",
            "/* it's // */ // var x = 'a';\n",
            "/* the function that returns */",
            "// function G() {\n",
        ] {
            let body = format!("function F() {{ {comment} var x = 'b'; }}");
            let script = format!("<script>\n{body}\n</script>");
            assert_eq!(of("F", &script).unwrap(), "b", "{comment}");
            let error = of("F", &script.replace(" var x = 'b';", "")).unwrap_err();
            assert_ne!(error, Problem::NoFunction, "{comment}");
            // The sample can be a function.
            let twice = format!(
                "<script>{}\n{body}</script>",
                comment.replace("var", "function F() { var")
            );
            assert_eq!(of("F", &twice).unwrap(), "b", "{comment}");
        }
        let html = "<!-- <script>function F() { var x = 'a'; }</script> -->
            <script>function F() { var x = 'b'; }</script>";
        assert_eq!(of("F", html).unwrap(), "b");
    }

    #[test]
    fn what_only_looks_like_a_comment_is_not_one() {
        for fine in [
            "// one\n",
            "/* one */",
            "<!-- one\n",
            "var url = 'http://192.0.2.1/*';",
            r#"var types = "*/*";"#,
            r"var quote = '\'/*';",
            "var quote = \"'/*\";",
        ] {
            let html =
                format!("<p>don't /* <script> function F() {{ {fine} var x = 'b'; }}</script>");
            assert_eq!(of("F", &html).unwrap(), "b", "{fine}");
        }
        // Scripts can be hidden from very old browsers.
        let html = "<script><!--\nfunction F() { var x = 'b'; }\n//--></script>";
        assert_eq!(of("F", html).unwrap(), "b");
    }

    #[test]
    fn values_are_found_without_a_function() {
        let html = "<p>it's http://192.0.2.1 <script>// var x = 'a';</script><script>var x = 'b';";
        assert_eq!(literal(html, None, &assignment()).unwrap(), "b");
        let error = literal("// var x = 'a';<script>", None, &assignment()).unwrap_err();
        assert_eq!(error, Problem::Comment);
        let error = literal("", None, &assignment()).unwrap_err();
        assert_eq!(error, Problem::Missing);
    }

    #[test]
    fn html_comments_are_left_out() {
        for (html, expected) in [
            ("a<!-- b -->c", "ac"),
            ("a<!-- b\n--c", "a"),
            ("a<!-- <script> -->b</script>", "ab</script>"),
            (
                "<script><!-- a --></script>b",
                "<script><!-- a --></script>b",
            ),
            ("<script>a<!-- b", "<script>a<!-- b"),
        ] {
            assert_eq!(without_comments(html), expected);
        }
    }
}
