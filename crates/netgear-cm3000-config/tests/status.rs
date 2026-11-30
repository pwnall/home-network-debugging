//! Reading pages. What is left of the real pages is in `support`.

mod support;

use netgear_cm3000_config::{Dashboard, Docsis, Page, event_log};
use support::{DOCSIS, LOG, VALUES, dashboard};

fn error<T>(result: netgear_cm3000_config::Result<T>) -> String {
    match result {
        Ok(_) => panic!("this should have failed"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn dashboards_are_read() {
    let parsed = Dashboard::parse(&dashboard()).unwrap();
    assert_eq!(parsed.connection_status.as_deref(), Some("Good"));
    assert_eq!(parsed.modem_ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(parsed.warnings, [""; 0]);
    // Another page, or another firmware.
    let odd = Dashboard::parse(&dashboard().replace("198.51.100.7", "V1.01")).unwrap();
    assert!(odd.warnings[0].contains("value 30"), "{odd:?}");
}

#[test]
fn empty_values_are_not_the_same_as_missing_ones() {
    let empty = dashboard().replace("Good", "&nbsp;");
    assert_eq!(Dashboard::parse(&empty).unwrap().connection_status, None);
    // The page has fewer values than it should have, so number 1 may be something else as well.
    let message = error(Dashboard::parse(VALUES));
    assert!(
        message.contains("more than 30 values, and has 17"),
        "{message}"
    );
    assert!(error(Dashboard::parse("<html></html>")).contains("InitTagValue"));
    // The separator at the end is not followed by an empty value.
    let values = dashboard();
    let (short, _) = values.split_once("|198.51.100.7").unwrap();
    let message = error(Dashboard::parse(&format!("{short}|'; }}")));
    assert!(message.contains("has 30"), "{message}");
    let short = DOCSIS.replace("2 days 14:05:05|", "");
    let message = error(Docsis::parse(&short));
    assert!(
        message.contains("more than 14 values, and has 14"),
        "{message}"
    );
}

#[test]
fn the_captured_values_are_read() {
    let html = DOCSIS.replace("function InitTagValue()", "function Other()") + VALUES;
    let docsis = Docsis::parse(&html).unwrap();
    assert_eq!(
        docsis.system_time.as_deref(),
        Some("Sun May 24 23:16:45 2026")
    );
    assert_eq!(docsis.uptime.as_deref(), Some("2 days 14:05:05"));
    assert_eq!(docsis.warnings, [""; 0]);
}

#[test]
fn the_captured_channels_are_read() {
    let docsis = Docsis::parse(DOCSIS).unwrap();
    let down: Vec<_> = docsis
        .downstream
        .iter()
        .map(|row| {
            (
                row.channel.as_str(),
                row.frequency.as_str(),
                row.power.as_str(),
                row.snr.as_str(),
                row.uncorrectables.as_str(),
            )
        })
        .collect();
    assert_eq!(
        down,
        [
            ("1", "525000000 Hz", "-14.5", "35.4", "10919496"),
            ("2", "405000000 Hz", "-14.9", "35.4", "21954696"),
        ]
    );
    let [up] = &docsis.upstream[..] else {
        panic!("{docsis:?}");
    };
    assert_eq!(
        (
            up.channel_type.as_str(),
            up.channel_id.as_str(),
            up.power.as_str()
        ),
        ("ATDMA", "20", "58.5 dBmV")
    );
    assert_eq!(docsis.warnings, [""; 0]);
    assert_eq!((docsis.ofdm, docsis.ofdma), (None, None));
}

#[test]
fn incomplete_tables_are_errors() {
    let with = |from: &str, to: &str| Docsis::parse(&DOCSIS.replacen(from, to, 1));
    let message = error(with("'2|1|", "'3|1|"));
    assert!(
        message.contains("3 channels of 9 fields, and has 18"),
        "{message}"
    );
    assert!(error(with("'2|1|", "'x|1|")).contains("\"x\""));
    assert!(error(with("'2|1|", "'-1|1|")).contains("\"-1\""));
    assert!(error(with("'2|1|", "'18446744073709551615|1|")).contains("fields"));
    assert!(error(with("'2|1|", "'99999999999999999999|1|")).contains("number"));
    assert!(error(with("InitDsTable", "Other")).contains("InitDsTableTagValue"));
    assert!(error(with("InitUsTable", "Other")).contains("InitUsTableTagValue"));
    let message = error(with("ATDMA|20|", "ATDMA|"));
    assert!(
        message.contains("1 channels of 7 fields, and has 6"),
        "{message}"
    );
    let message = error(with("|21954696|", "|"));
    assert!(
        message.contains("2 channels of 9 fields, and has 17"),
        "{message}"
    );
    // The modem leaves the last value empty, and the separator after it stays.
    let docsis = with("|21954696|", "||").unwrap();
    assert_eq!(docsis.downstream[1].uncorrectables, "");
    assert_eq!(docsis.warnings, [""; 0]);
}

/// A value that is lost, such as with another firmware, must not move the following ones.
#[test]
fn lost_separators_are_noticed() {
    let page = DOCSIS.replace("function InitTagValue()", "function Other()") + VALUES;
    for html in [DOCSIS, &page] {
        let whole = Docsis::parse(html).unwrap();
        for (at, _) in html.match_indices('|') {
            let html = format!("{}{}", &html[..at], &html[at + 1..]);
            match Docsis::parse(&html) {
                Err(_) => {}
                Ok(docsis) if !docsis.warnings.is_empty() => {}
                // The last one of a list, or one after the values that are used.
                Ok(docsis) => assert_eq!(docsis, whole, "{html}"),
            }
        }
    }
}

#[test]
fn surplus_fields_are_warnings() {
    let docsis = Docsis::parse(&DOCSIS.replace("'2|1|", "'1|1|")).unwrap();
    assert_eq!(docsis.downstream.len(), 1);
    assert_eq!(docsis.warnings.len(), 1, "{:?}", docsis.warnings);
    assert!(docsis.warnings[0].contains("InitDsTableTagValue has 9 more"));
    let docsis = Docsis::parse(&DOCSIS.replace("58.5 dBmV|", "58.5 dBmV|extra")).unwrap();
    assert!(docsis.warnings[0].contains("InitUsTableTagValue has 1 more"));
    // A modem without a signal.
    let docsis = Docsis::parse(&DOCSIS.replace("'2|1|", "'0|").replace("'1|1|", "'0|")).unwrap();
    assert!(docsis.downstream.is_empty() && docsis.upstream.is_empty());
}

#[test]
fn unknown_tables_never_get_in_the_way() {
    for (list, readable) in [
        ("var tagValueList = ", false),
        ("var tagValueList = x", false),
        ("var tagValueList = \"1|a|b|\";", false),
        ("var tagValueList='1|a|b|';", false),
        ("// var tagValueList = '1|a|b|';\n", false),
        ("var tagValueList = '';", true),
        ("var tagValueList = '2|1|something|';", true),
    ] {
        let html = format!("{DOCSIS} function InitDsOfdmTableTagValue() {{ {list} }}");
        let docsis = Docsis::parse(&html).unwrap();
        assert_eq!(docsis.ofdm.is_some(), readable, "{list}");
        // What is there and cannot be read is not the same as what is not there.
        assert_eq!(docsis.warnings.is_empty(), readable, "{list}");
        assert_eq!(docsis.ofdma, None);
    }
    let html =
        format!("{DOCSIS} function InitDsOfdmTableTagValue() {{ var tagValueList = '1|a|b|'; }}");
    let ofdm = Docsis::parse(&html).unwrap().ofdm.unwrap();
    assert_eq!(ofdm, ["1", "a", "b"]);
}

#[test]
fn samples_in_comments_are_not_taken() {
    for comment in [
        "/* var x = 1;\n var tagValueList = '0|'; */",
        "<!-- var tagValueList = '0|';",
        "// var tagValueList = '0|';",
    ] {
        let html = DOCSIS.replace("    var", &format!("    {comment}\n    var"));
        let html = format!("<script>{html}</script>");
        assert_eq!(
            Docsis::parse(&html).unwrap(),
            Docsis::parse(DOCSIS).unwrap()
        );
    }
    let html = format!("<script>\n// {}\n{LOG}", log("<tr>sample</tr>"));
    assert_eq!(event_log(&html).unwrap().len(), 1);
}

#[test]
fn the_captured_log_is_read() {
    let entries = event_log(LOG).unwrap();
    let [entry] = &entries[..] else {
        panic!("{entries:?}");
    };
    assert_eq!(entry.time.as_deref(), Some("Sun May 24 23:16:59 2026"));
    assert_eq!(entry.priority.as_deref(), Some("Critical (3)"));
    assert_eq!(
        entry.description.as_deref(),
        Some(
            "No Ranging Response received - T3 time-out;CM-MAC=02:00:00:00:00:01;\
             CMTS-MAC=02:00:00:00:00:02;CM-QOS=1.1;CM-VER=3.1;"
        )
    );
}

fn log(rows: &str) -> String {
    format!(r#"var xmlFormat = "<docsDevEventTable>{rows}<\/docsDevEventTable>";"#)
}

fn row(time: &str, level: &str, text: &str) -> String {
    format!(
        r"<tr><docsDevEvTime>{time}<\/docsDevEvTime><docsDevEvLevel>{level}<\/docsDevEvLevel><docsDevEvText>{text}<\/docsDevEvText><\/tr>"
    )
}

#[test]
fn log_entries_do_not_mix() {
    let second = row("2", "", " ").to_ascii_uppercase().replace(r"<\/", "</");
    let entries = event_log(&log(&format!(
        "{} {second} {}",
        row("1", "a", "first"),
        row("", "&nbsp;", "third")
    )))
    .unwrap();
    let entries: Vec<_> = entries
        .iter()
        .map(|entry| {
            (
                entry.time.as_deref(),
                entry.priority.as_deref(),
                entry.description.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        [
            (Some("1"), Some("a"), Some("first")),
            (Some("2"), None, None),
            (None, None, Some("third")),
        ]
    );
}

#[test]
fn log_texts_are_decoded() {
    let entries = event_log(&log(&row("1", "", r#"a \";b&lt;c\nd"#))).unwrap();
    assert_eq!(entries[0].description.as_deref(), Some("a \";b<c\nd"));
}

#[test]
fn log_entries_are_not_lost() {
    let good = row("1", "a", "b");
    let with = |from: &str, to: &str| good.replace(from, to);
    for rows in [
        with("<docsDevEvTime>1<\\/docsDevEvTime>", ""),
        with("<docsDevEvLevel>a<\\/docsDevEvLevel>", ""),
        with("<docsDevEvText>b<\\/docsDevEvText>", ""),
        with("docsDevEvText", "docsDevEvMsg"),
        with("<docsDevEvText>", "<docsDevEvText id=1>"),
        with("<\\/tr>", "<docsDevEvText>second<\\/docsDevEvText><\\/tr>"),
        with("<\\/tr>", "<docsDevEvTime>2<\\/docsDevEvTime><\\/tr>"),
        with("<\\/tr>", "third<\\/tr>"),
        with("<\\/tr>", "<tr><\\/tr>"),
        with("<\\/tr>", ""),
        with("<\\/docsDevEvTime>", ""),
        with("tr>", "row>"),
        "something else".to_owned(),
    ] {
        assert_ne!(rows, good);
        let message = error(event_log(&log(&format!("{good}{rows}"))));
        assert!(message.contains("log"), "{rows}: {message}");
    }
    assert_eq!(event_log(&log("")).unwrap(), []);
    assert_eq!(event_log(r#"var xmlFormat = "";"#).unwrap(), []);
    assert!(error(event_log("")).contains("xmlFormat"));
    let commented = format!("<script>// {}", log(""));
    assert!(error(event_log(&commented)).contains("comment"));
}

/// Pages that end early must not look like whole ones.
#[test]
fn truncated_pages_are_errors() {
    let ends = |html: &str| html.char_indices().map(|(end, _)| end).collect::<Vec<_>>();
    let whole = Docsis::parse(DOCSIS).unwrap();
    for end in ends(DOCSIS) {
        if let Ok(docsis) = Docsis::parse(&DOCSIS[..end]) {
            assert_eq!(docsis, whole, "{end}");
        }
    }
    for end in ends(LOG) {
        assert!(event_log(&LOG[..end]).is_err(), "{end}");
    }
    let html = dashboard();
    for end in ends(&html) {
        if let Ok(parsed) = Dashboard::parse(&html[..end]) {
            assert_eq!(parsed, Dashboard::parse(&html).unwrap(), "{end}");
        }
    }
}

#[test]
fn pages_have_the_documented_addresses() {
    let paths: Vec<_> = Page::ALL.iter().map(|page| page.path()).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/index.htm",
            "/DashBoard.htm",
            "/DocsisStatus.htm",
            "/DocsisOffline.htm",
            "/eventLog.htm",
            "/PortTrunking_setting.htm",
            "/RouterStatus.htm",
            "/SetPassword.htm",
            "/WebServiceManagement.htm",
        ]
    );
}
