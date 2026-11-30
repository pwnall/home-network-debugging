//! Reading the status of made-up units, and judging it.

#[path = "support/fake_unit.rs"]
mod fake_unit;

use std::time::{Duration, Instant};

use fake_unit::{FakeUnit, SOFTWARE, status};
use nest_wifi_pro_ethernet::findings::{Finding, Severity, judge_units};
use nest_wifi_pro_ethernet::unit::{NotAStatus, Role};
use nest_wifi_pro_ethernet::{Error, Unit, UnitStatus};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wiremock::ResponseTemplate;

/// The error for an answer.
async fn error(response: ResponseTemplate) -> Error {
    let fake = FakeUnit::new().await;
    fake.answer(response).await;
    let result = Unit::new(&fake.host()).unwrap().status().await;
    assert_eq!(fake.requests().await, 1);
    result.unwrap_err()
}

#[tokio::test]
async fn a_unit_is_asked_for_nothing_but_its_status() {
    let body = status("root", 1234);
    let fake = FakeUnit::with(&body).await;
    let unit = Unit::new(&fake.host()).unwrap();
    assert_eq!(unit.host(), fake.host());
    let answer = unit.status().await.unwrap();
    assert_eq!(answer.role, Some(Role::Root));
    assert_eq!(answer.uptime_seconds, Some(1234));
    assert_eq!(answer.software.as_deref(), Some(SOFTWARE));
    let raw: Value = serde_json::from_slice(&unit.raw_status().await.unwrap()).unwrap();
    assert_eq!(raw, body);
    assert_eq!(fake.requests().await, 2);
    // What else is in the answer stays there.
    assert!(!format!("{answer:?}").contains("private"));
    assert!(!serde_json::to_string(&answer).unwrap().contains("private"));
}

#[tokio::test]
async fn other_answers_are_errors_that_do_not_quote_them() {
    for code in [204, 301, 403, 404, 500] {
        let error = error(ResponseTemplate::new(code)).await;
        assert!(
            matches!(error, Error::Status { status, .. } if status == code),
            "{error:?}"
        );
    }
    for body in ["", "<html>private</html>", "[1]", r#"{"private": 1}"#] {
        let error = error(ResponseTemplate::new(200).set_body_string(body)).await;
        assert!(matches!(error, Error::NotAUnit { .. }), "{error:?}");
        assert!(!format!("{error:?}").contains("private"));
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let elsewhere = FakeUnit::with(&status("root", 1)).await;
    let location = format!("http://{}{}", elsewhere.host(), fake_unit::PATH);
    let redirect = ResponseTemplate::new(302).insert_header("location", location);
    let error = error(redirect).await;
    assert!(matches!(error, Error::Status { status: 302, .. }));
    assert_eq!(elsewhere.requests().await, 0);
}

#[tokio::test]
async fn answers_are_not_read_without_an_end() {
    let long = format!(r#"{{"system": "{}"}}"#, "x".repeat(2 * 1024 * 1024));
    let error = error(ResponseTemplate::new(200).set_body_string(long)).await;
    assert!(
        matches!(
            &error,
            Error::NotAUnit {
                source: NotAStatus::TooLong,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.chain().contains("too long"), "{}", error.chain());
}

#[tokio::test]
async fn answers_that_are_not_understood_can_still_be_read() {
    let fake = FakeUnit::new().await;
    let body = r#"{"status": {"system": {"uptime": 1}}}"#;
    fake.answer(ResponseTemplate::new(200).set_body_string(body))
        .await;
    let unit = Unit::new(&fake.host()).unwrap();
    assert!(matches!(
        unit.status().await.unwrap_err(),
        Error::NotAUnit {
            source: NotAStatus::NothingKnown,
            ..
        }
    ));
    assert_eq!(unit.raw_status().await.unwrap(), body.as_bytes());
}

#[tokio::test]
async fn connections_are_not_used_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    // Closes a connection as soon as there is a second request, as units may do with idle ones.
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0; 1024];
                let _ = stream.read(&mut request).await;
                let body = r#"{"system": {"uptime": 1}}"#;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                stream.write_all((head + body).as_bytes()).await.unwrap();
                let _ = stream.read(&mut request).await;
            });
        }
    });
    let unit = Unit::new(&host).unwrap();
    for number in 0..4 {
        let status = unit.status().await;
        assert!(status.is_ok(), "{number}: {status:?}");
    }
    server.abort();
}

#[tokio::test]
async fn slow_units_are_given_up_on() {
    let fake = FakeUnit::new().await;
    let slow = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
    fake.answer(slow).await;
    let unit = Unit::with_timeout(&fake.host(), Duration::from_millis(200)).unwrap();
    let start = Instant::now();
    let error = unit.status().await.unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error:?}");
    assert!(start.elapsed() < Duration::from_secs(30));
}

#[tokio::test]
async fn connections_can_end_early() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move {
        // Nothing, and half of an answer.
        for answer in [
            "",
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"system\":",
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await;
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let unit = Unit::new(&host).unwrap();
    for _ in 0..2 {
        let error = unit.status().await.unwrap_err();
        assert!(matches!(error, Error::Http { .. }), "{error:?}");
        // The address is in the error once, and not as a URL.
        assert!(!error.chain().contains("http://"), "{}", error.chain());
    }
    server.await.unwrap();
    // Nobody listens any more.
    assert!(matches!(
        unit.status().await.unwrap_err(),
        Error::Http { .. }
    ));
}

fn unit(host: &str, change: impl FnOnce(&mut Value)) -> (String, UnitStatus) {
    let mut body = status("leaf", 10 * 24 * 3600);
    change(&mut body);
    let parsed = UnitStatus::parse(body.to_string().as_bytes()).unwrap();
    (host.to_owned(), parsed)
}

fn root(wan: &str) -> (String, UnitStatus) {
    unit("192.0.2.1", |body| {
        body["system"]["groupRole"] = json!("root");
        body["wan"]["localIpAddress"] = json!(wan);
    })
}

fn complaints(units: &[(String, UnitStatus)]) -> Vec<(Severity, &'static str)> {
    judge_units(units)
        .into_iter()
        .filter(|finding| finding.severity > Severity::Good)
        .map(|finding| (finding.severity, finding.area))
        .collect()
}

#[test]
fn a_network_as_it_should_be_has_no_complaints() {
    let units = [root("198.51.100.7"), unit("192.0.2.2", |_| {})];
    assert_eq!(complaints(&units), []);
    assert!(judge_units(&units).len() >= 2);
    assert_eq!(judge_units(&[]), []);
}

#[test]
fn private_addresses_only_matter_on_the_router() {
    let leaf = unit("192.0.2.2", |body| {
        body["wan"]["localIpAddress"] = json!("192.168.1.65");
    });
    let router = || root("198.51.100.7");
    assert_eq!(complaints(&[router(), leaf.clone()]), []);
    let wan = |address: &str| complaints(&[root(address), leaf.clone()]);
    assert_eq!(wan("192.168.1.65"), [(Severity::Problem, "WAN")]);
    assert_eq!(wan(""), [(Severity::Problem, "WAN")]);
    assert_eq!(wan("100.64.0.1"), [(Severity::Notice, "WAN")]);
    assert_eq!(wan("soon"), [(Severity::Notice, "WAN")]);
    assert_eq!(complaints(&[root("198.51.100.7")]), []);
    assert_eq!(complaints(&[leaf]), []);
    // The address is nobody's business.
    let text = judge_units(&[root("198.51.100.7")])
        .iter()
        .map(|finding| finding.text.clone())
        .collect::<String>();
    assert!(!text.contains("198.51.100.7"), "{text}");
}

#[test]
fn addresses_without_a_role_are_not_passed_over() {
    let alone = |role: Value, wan: &str| {
        let unit = unit("192.0.2.1", |body| {
            body["system"]["groupRole"] = role;
            body["wan"]["localIpAddress"] = json!(wan);
        });
        judge_units(&[unit])
            .into_iter()
            .filter(|finding| finding.area == "WAN")
            .map(|finding| (finding.severity, finding.text))
            .collect::<Vec<_>>()
    };
    for role in [Value::Null, json!("none")] {
        for (address, part) in [
            ("192.168.1.65", "translated twice"),
            ("198.51.100.7", "public"),
            ("soon", "unknown"),
        ] {
            let found = alone(role.clone(), address);
            let [(Severity::Notice, text)] = &found[..] else {
                panic!("{found:?}");
            };
            assert!(
                text.contains(part) && text.contains("whether 192.0.2.1 is the router"),
                "{text}"
            );
            assert!(!text.contains(address), "{text}");
        }
    }
    assert_eq!(alone(json!("ROOT"), "192.168.1.65")[0].0, Severity::Problem);
}

#[test]
fn nothing_is_claimed_to_be_tested() {
    for version in [SOFTWARE, "9"] {
        let unit = unit("192.0.2.2", |body| {
            body["software"]["softwareVersion"] = json!(version);
        });
        for finding in judge_units(&[unit]) {
            assert!(!finding.text.contains("tested"), "{finding:?}");
        }
    }
}

#[test]
fn links_that_units_report_are_not_judged() {
    let judged: Vec<Vec<Finding>> = [json!(true), json!(false), json!("x"), Value::Null]
        .into_iter()
        .map(|link| {
            judge_units(&[unit("192.0.2.2", |body| {
                body["system"]["lan0Link"] = link.clone();
                body["wan"]["ethernetLink"] = link;
            })])
        })
        .collect();
    assert!(judged.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn software_restarts_roles_and_channels_are_judged() {
    let router = || root("198.51.100.7");
    let with = |change: fn(&mut Value)| complaints(&[router(), unit("192.0.2.2", change)]);
    assert_eq!(
        with(|body| body["software"]["softwareVersion"] = json!("9")),
        [
            (Severity::Notice, "software"),
            (Severity::Notice, "software")
        ]
    );
    assert_eq!(
        with(|body| body["system"]["uptime"] = json!(60)),
        [(Severity::Notice, "uptime")]
    );
    assert_eq!(
        with(|body| body["meshInfo"]["mesh-channel"] = json!(5)),
        [(Severity::Notice, "mesh")]
    );
    assert_eq!(
        with(|body| body["system"]["groupRole"] = json!("root")),
        [(Severity::Notice, "roles")]
    );
    assert_eq!(
        complaints(&[unit("a", |_| {}), unit("b", |_| {})]),
        [(Severity::Notice, "roles")]
    );
    // Leaves that say nothing else are no reason to complain.
    assert_eq!(
        with(|body| *body = json!({"system": {"groupRole": "leaf"}})),
        []
    );
}
