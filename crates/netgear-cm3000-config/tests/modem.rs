//! The client against a fake modem.

mod support;

use std::time::Duration;

use netgear_cm3000_config::{Action, Credentials, Error, Modem, Page, Password, Sent};
use support::{FakeModem, PASSWORD, client, dashboard, form, redirect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wiremock::matchers::{any, method, path_regex};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn new_password() -> Action {
    Action::SetPassword {
        new: Password::new("made-up n%w"),
    }
}

/// The reason that it is not known whether an action was carried out.
fn unclear(result: Result<Sent, Error>) -> Error {
    match result {
        Err(Error::Unclear { source, .. }) => *source,
        other => panic!("{other:?}"),
    }
}

fn lines(requests: &[Request]) -> Vec<String> {
    requests
        .iter()
        .map(|request| {
            let path = request.url.path();
            match request.url.query() {
                Some(query) => format!("{} {path}?{query}", request.method),
                None => format!("{} {path}", request.method),
            }
        })
        .collect()
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .get(name)
        .map(|value| value.to_str().unwrap())
}

/// What the first version of this library sent. Its tool could not send `set-lacp on`, and could send
/// `set-lacp off` only in a release build. No record says which of the others were ever sent to the modem.
#[tokio::test]
async fn requests_are_what_they_always_were() {
    let page_and_form = [
        (
            Action::Reboot,
            "/RouterStatus.htm",
            "/goform/RouterStatus",
            "buttonSelect=2",
        ),
        (
            Action::FactoryReset,
            "/RouterStatus.htm",
            "/goform/RouterStatus",
            "buttonSelect=3",
        ),
        (
            Action::SetStartFrequency { hz: 525_000_000 },
            "/DocsisStatus.htm",
            "/goform/DocsisStatus",
            "Startupfreq=525000000&buttonHit=Apply&buttonValue=Apply",
        ),
        (
            Action::SetLacp { on: true },
            "/PortTrunking_setting.htm",
            "/goform/PortTrunkingSetting",
            "ptk_radio=dynamic&pTrunking_nv=disable&buttonHit=Apply&buttonValue=Apply",
        ),
        (
            Action::SetLacp { on: false },
            "/PortTrunking_setting.htm",
            "/goform/PortTrunkingSetting",
            "ptk_radio=disable&pTrunking_nv=dynamic&buttonHit=Apply&buttonValue=Apply",
        ),
        (
            new_password(),
            "/SetPassword.htm",
            "/goform/SetPassword",
            "sysOldPasswd=made-up+p%26ss%3D1%2B&sysNewPasswd=made-up+n%25w\
             &sysConfirmPasswd=made-up+n%25w&strcheckPassRec=off&checkPassRec=0\
             &buttonHit=cfAlert_Apply&buttonValue=Apply&timestamp_value=Mon+May+25+2026+00%3A00%3A00\
             +GMT-0700+%28Pacific+Daylight+Time%29",
        ),
    ];
    for (action, page, endpoint, body) in page_and_form {
        let fake = FakeModem::start().await;
        let mut notices = 0;
        let sent = fake.client().submit(&action, || notices += 1).await;
        assert_eq!((sent.unwrap().http_status, notices), (200, 1));

        let origin = format!("http://{}", fake.host());
        // Method and address, Referer, cookie and body.
        let expected = [
            ("GET /".to_owned(), None, None, ""),
            (
                "POST /goform/Login?id=1001".to_owned(),
                None,
                Some("1001"),
                "loginName=admin&loginPassword=made-up+p%26ss%3D1%2B",
            ),
            (
                "GET /index.htm".to_owned(),
                Some("/goform/Login?id=1001"),
                Some("1002"),
                "",
            ),
            (format!("GET {page}"), Some("/index.htm"), Some("1003"), ""),
            (
                format!("POST {endpoint}?id=1004"),
                Some(page),
                Some("1004"),
                body,
            ),
        ];
        let requests = fake.requests().await;
        assert_eq!(requests.len(), expected.len(), "{:?}", lines(&requests));
        for (request, (line, referer, cookie, body)) in requests.iter().zip(expected) {
            assert_eq!(lines(std::slice::from_ref(request)), [line.as_str()]);
            assert_eq!(str::from_utf8(&request.body).unwrap(), body, "{line}");
            let mut headers = vec![
                ("accept", "*/*".to_owned()),
                ("host", fake.host()),
                (
                    "user-agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
                     Chrome/120.0.0.0 Safari/537.36"
                        .to_owned(),
                ),
            ];
            headers.extend(referer.map(|path| ("referer", format!("{origin}{path}"))));
            headers.extend(cookie.map(|n| ("cookie", format!("XSRF_TOKEN=cookie-{n}"))));
            if !body.is_empty() {
                headers.push((
                    "content-type",
                    "application/x-www-form-urlencoded".to_owned(),
                ));
                headers.push(("content-length", body.len().to_string()));
            }
            for (name, value) in &headers {
                assert_eq!(header(request, name), Some(value.as_str()), "{line}");
            }
            assert_eq!(
                request.headers.len(),
                headers.len(),
                "{:?}",
                request.headers
            );
        }
    }
}

#[tokio::test]
async fn pages_are_read_after_one_login() {
    let fake = FakeModem::start().await;
    let mut modem = fake.client();
    assert_eq!(
        modem.dashboard().await.unwrap().modem_ip.as_deref(),
        Some("198.51.100.7")
    );
    assert_eq!(modem.docsis().await.unwrap().downstream.len(), 2);
    assert_eq!(modem.event_log().await.unwrap().len(), 1);
    let raw = modem.read(Page::DashBoard).await.unwrap();
    assert_eq!(
        (raw.html, raw.path.as_str()),
        (dashboard(), "/DashBoard.htm")
    );
    assert!(!raw.has_login_form);
    assert_eq!(fake.posts().await, ["/goform/Login"]);
}

#[tokio::test]
async fn wrong_passwords_are_never_successes() {
    for (wrong_password, no_session) in [
        (
            ResponseTemplate::new(200).set_body_string(form("Login")),
            None,
        ),
        (redirect(302, "/"), None),
        (redirect(302, "/"), Some(redirect(302, "/"))),
        (ResponseTemplate::new(200), None),
        (ResponseTemplate::new(200), Some(ResponseTemplate::new(401))),
        (ResponseTemplate::new(200), Some(ResponseTemplate::new(403))),
        (ResponseTemplate::new(200), Some(ResponseTemplate::new(500))),
        // No Location. The first version took this for a success as well.
        (ResponseTemplate::new(302), None),
    ] {
        let fake = FakeModem::start().await;
        {
            let mut state = fake.state();
            state.password = "another".to_owned();
            state.wrong_password = wrong_password;
            state.no_session = no_session;
        }
        let mut modem = fake.client();
        for result in [
            modem.dashboard().await.map(drop),
            modem.docsis().await.map(drop),
            modem.event_log().await.map(drop),
            modem.submit(&new_password(), || panic!()).await.map(drop),
        ] {
            let error = result.unwrap_err();
            match &error {
                Error::NotLoggedIn { .. } => {}
                Error::NoForm { found, .. } => assert_eq!(found.len(), 1),
                Error::Status {
                    after_login: true, ..
                } => {}
                _ => panic!("{error}"),
            }
            assert!(error.to_string().contains("login"), "{error}");
        }
        let raw = modem.read(Page::DashBoard).await.unwrap();
        assert_eq!(raw.has_login_form, raw.http_status == 200);
        // Tried once, and the passwords went nowhere else.
        assert_eq!(fake.posts().await, ["/goform/Login"]);
    }
}

#[tokio::test]
async fn failed_logins_are_not_repeated() {
    let fake = FakeModem::start().await;
    fake.state().right_password = ResponseTemplate::new(403);
    let mut modem = fake.client();
    let error = modem.dashboard().await.unwrap_err();
    assert!(
        matches!(
            error,
            Error::Status {
                status: 403,
                after_login: false,
                ..
            }
        ),
        "{error}"
    );
    // The password was not judged, so it must not be blamed.
    let error = modem.dashboard().await.unwrap_err();
    assert!(matches!(error, Error::LoginFailed), "{error}");
    assert_eq!(fake.posts().await, ["/goform/Login"]);
}

#[tokio::test]
async fn logins_that_were_not_sent_are_tried_again() {
    let host = vanishing(vec![answer(
        "200 OK",
        &form("Login").replace("NUMBER", "1"),
    )])
    .await;
    let mut modem = client(&host);
    for _ in 0..2 {
        let error = modem.dashboard().await.unwrap_err();
        assert!(matches!(error, Error::Http { .. }), "{error}");
    }
}

#[tokio::test]
async fn expired_sessions_are_noticed() {
    let fake = FakeModem::start().await;
    let mut modem = fake.client();
    modem.dashboard().await.unwrap();
    fake.state().expire();
    for (no_session, reason) in [
        (None, "session"),
        (
            Some(ResponseTemplate::new(200).set_body_string("?")),
            "login",
        ),
        (Some(ResponseTemplate::new(403)), "session"),
        (Some(redirect(302, "/")), "session"),
    ] {
        fake.state().no_session = no_session;
        for result in [
            modem.dashboard().await.map(drop),
            modem.submit(&Action::Reboot, || {}).await.map(drop),
        ] {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        }
    }
    assert_eq!(fake.posts().await, ["/goform/Login"]);
}

#[tokio::test]
async fn pages_are_shown_whatever_they_are() {
    let fake = FakeModem::start().await;
    fake.state().no_session = Some(ResponseTemplate::new(403).set_body_string("made-up reason"));
    fake.state().password = "another".to_owned();
    let mut modem = fake.client();
    let raw = modem.read(Page::SetPassword).await.unwrap();
    assert_eq!(
        (raw.http_status, raw.html.as_str()),
        (403, "made-up reason")
    );
    // It may have the answers to the questions for recovering the password.
    assert!(!format!("{raw:?}").contains("made-up"), "{raw:?}");
}

#[tokio::test]
async fn the_login_page_is_shown_without_a_login() {
    for html in [form("Login"), "something else".to_owned()] {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string(html.clone()))
            .mount(&server)
            .await;
        let mut modem = client(&server.address().to_string());
        let raw = modem.read(Page::Login).await.unwrap();
        assert_eq!(raw.html, html);
        assert_eq!(lines(&server.received_requests().await.unwrap()), ["GET /"]);
        // The login is not blamed before it was tried.
        let error = modem.dashboard().await.unwrap_err().to_string();
        assert!(error.contains("nothing was sent"), "{error}");
        assert!(!error.contains("did not accept"), "{error}");
    }
}

#[tokio::test]
async fn only_documented_forms_are_submitted() {
    let fake = FakeModem::start().await;
    for page in [
        form("Other"),
        form("RouterStatus2"),
        form("SetPassword"),
        form("RouterStatus").replace("?id=NUMBER", ""),
        form("RouterStatus").replace("action=\"", "action=\"http://192.0.2.1"),
        String::new(),
    ] {
        fake.state().set_page(Page::RouterStatus, page.clone());
        let error = fake
            .client()
            .submit(&Action::Reboot, || {})
            .await
            .unwrap_err();
        let Error::NoForm { found, .. } = &error else {
            panic!("{page}: {error}");
        };
        assert_eq!(found.len(), usize::from(!page.is_empty()), "{page}");
        assert!(error.to_string().contains("nothing was sent"), "{error}");
    }
    // The login is only blamed if the page has its form. What was found is named in any case.
    fake.state()
        .set_page(Page::RouterStatus, form("Other") + &form("Login"));
    let error = fake
        .client()
        .submit(&Action::Reboot, || {})
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("password is wrong") && error.contains("/goform/Other"),
        "{error}"
    );
    // Forms that nobody sees.
    let old = form("RouterStatus").replace("NUMBER", "5");
    let page = format!("<!-- {old} --><script>/* action=\"/goform/RouterStatus?id=9\" */</script>");
    fake.state().set_page(Page::RouterStatus, page.clone());
    fake.client()
        .submit(&Action::FactoryReset, || panic!())
        .await
        .unwrap_err();
    fake.state()
        .set_page(Page::RouterStatus, old + &form("RouterStatus"));
    fake.client()
        .submit(&Action::FactoryReset, || panic!())
        .await
        .unwrap_err();
    // Forms for something else are no obstacle.
    let page = format!(
        "{page}<form action=\"/goform/Other\">{}",
        form("RouterStatus")
    );
    fake.state().set_page(Page::RouterStatus, page);
    fake.client().submit(&Action::Reboot, || {}).await.unwrap();
    let requests = fake.requests().await;
    let sent = requests.last().unwrap().url.query();
    assert_ne!(sent, Some("id=5"));
    assert_ne!(sent, Some("id=9"));
    let posts = fake.posts().await;
    let (last, logins) = posts.split_last().unwrap();
    assert_eq!(last, "/goform/RouterStatus");
    assert!(
        logins.iter().all(|path| path == "/goform/Login"),
        "{logins:?}"
    );
}

#[tokio::test]
async fn other_pages_are_not_taken_for_the_requested_one() {
    let fake = FakeModem::start().await;
    let mut modem = fake.client();
    modem.dashboard().await.unwrap();
    Mock::given(path_regex("^/DocsisStatus.htm"))
        .respond_with(redirect(302, "/RouterStatus.htm"))
        .with_priority(1)
        .mount(&fake.server)
        .await;
    fake.state()
        .set_page(Page::RouterStatus, form("DocsisStatus"));
    for result in [
        modem.docsis().await.map(drop),
        modem
            .submit(&Action::SetStartFrequency { hz: 525_000_000 }, || {})
            .await
            .map(drop),
    ] {
        let error = result.unwrap_err().to_string();
        assert!(error.contains("/RouterStatus.htm"), "{error}");
    }
    let raw = modem.read(Page::DocsisStatus).await.unwrap();
    assert_eq!(raw.path, "/RouterStatus.htm");
    assert_eq!(fake.posts().await, ["/goform/Login"]);
}

#[tokio::test]
async fn passwords_are_not_sent_to_broken_pages() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(503).set_body_string(form("Login").replace("NUMBER", "1")),
        )
        .mount(&server)
        .await;
    let error = client(&server.address().to_string())
        .dashboard()
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Status { status: 503, .. }),
        "{error}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn redirects_do_not_leave_the_modem() {
    let other = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&other)
        .await;
    let secure = format!("https://{}/", other.address());
    for (status, to) in [
        (302, other.uri()),
        (303, other.uri()),
        (307, other.uri()),
        (308, other.uri()),
        (302, secure),
        (302, "ftp://192.0.2.1/".to_owned()),
    ] {
        let fake = FakeModem::start().await;
        fake.state().right_password = redirect(status, &to);
        let error = fake.client().dashboard().await.unwrap_err();
        assert!(matches!(error, Error::Redirected { .. }), "{error}");
        assert_eq!(error.to_string().contains("HTTPS"), to.starts_with("https"));

        let fake = FakeModem::start().await;
        fake.state().submitted = redirect(status, &to);
        let error = unclear(fake.client().submit(&new_password(), || {}).await);
        assert!(matches!(error, Error::Redirected { .. }), "{error}");
        assert_eq!(fake.posts().await.len(), 2);
    }
    // The login page, before the password is sent.
    let moved = MockServer::start().await;
    Mock::given(any())
        .respond_with(redirect(302, &other.uri()))
        .mount(&moved)
        .await;
    let error = client(&moved.address().to_string()).dashboard().await;
    assert!(matches!(error, Err(Error::Redirected { .. })), "{error:?}");
    assert_eq!(moved.received_requests().await.unwrap().len(), 1);
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn redirects_are_not_quoted_in_full() {
    let fake = FakeModem::start().await;
    let target = |host: &str, scheme: &str| {
        format!("{scheme}://user:made-up@{host}/index.htm?loginPassword=made-up+p%26ss#made-up")
    };
    for (to, shown) in [
        (target(&fake.host(), "https"), "/index.htm"),
        (target("192.0.2.1", "other"), "other://192.0.2.1/index.htm"),
        ("mailto:made-up".to_owned(), "mailto:..."),
        ("https://[made-up".to_owned(), "not valid"),
    ] {
        fake.state().right_password = redirect(302, &to);
        let error = fake.client().dashboard().await.unwrap_err();
        assert!(error.to_string().contains(shown), "{to}: {error}");
        assert!(
            !format!("{error}{error:?}").contains("made-up"),
            "{error:?}"
        );
    }
    // The connection fails after a redirect, and the HTTP client knows the address.
    let host = vanishing(vec![
        answer("200 OK", &form("Login").replace("NUMBER", "1")),
        answer("302 Found\r\nLocation: /?loginPassword=made-up", ""),
    ])
    .await;
    let error = client(&host).dashboard().await.unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error}");
    let text = format!("{error:?}");
    assert!(
        !text.contains("made-up") && !text.contains("/goform"),
        "{text}"
    );
}

/// The manual warns that loading another page during a factory reset can corrupt the firmware.
#[tokio::test]
async fn nothing_is_requested_after_a_restart() {
    for action in [Action::Reboot, Action::FactoryReset] {
        for status in [301, 302, 303] {
            for (to, good) in [
                ("/RouterStatus.htm", true),
                ("RouterStatus.htm?x=1", true),
                ("/goform/RouterStatus?id=1", true),
                ("/", false),
                ("/Login.htm", false),
                ("http://192.0.2.1/RouterStatus.htm", false),
            ] {
                let fake = FakeModem::start().await;
                fake.state().submitted = redirect(status, to);
                let result = fake.client().submit(&action, || {}).await;
                if good {
                    assert_eq!(result.unwrap().http_status, status);
                } else {
                    unclear(result);
                }
                let requests = lines(&fake.requests().await);
                assert_eq!(requests.len(), 5, "{requests:?}");
                assert!(requests[4].starts_with("POST "), "{requests:?}");
            }
        }
    }
    // Other changes are like in a browser.
    let fake = FakeModem::start().await;
    fake.state().submitted = redirect(302, "/index.htm");
    let sent = fake
        .client()
        .submit(&Action::SetLacp { on: true }, || {})
        .await;
    assert_eq!(sent.unwrap().http_status, 200);
    let requests = lines(&fake.requests().await);
    assert_eq!(requests.last().unwrap(), "GET /index.htm");
}

#[tokio::test]
async fn forms_are_never_sent_twice() {
    for status in [307, 308] {
        let fake = FakeModem::start().await;
        fake.state().submitted = redirect(status, "/goform/RouterStatus?id=1");
        unclear(fake.client().submit(&Action::FactoryReset, || {}).await);
        assert_eq!(
            fake.posts().await,
            ["/goform/Login", "/goform/RouterStatus"]
        );
    }
    let fake = FakeModem::start().await;
    Mock::given(method("POST"))
        .and(path_regex("^/goform/RouterStatus"))
        .respond_with_err(|_: &Request| std::io::Error::other("dropped"))
        .with_priority(1)
        .mount(&fake.server)
        .await;
    let error = unclear(fake.client().submit(&Action::Reboot, || {}).await);
    assert!(matches!(error, Error::Http { .. }), "{error}");
    assert_eq!(
        fake.posts().await,
        ["/goform/Login", "/goform/RouterStatus"]
    );
}

#[tokio::test]
async fn redirect_loops_end() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(redirect(302, "/"))
        .mount(&server)
        .await;
    let error = client(&server.address().to_string()).dashboard().await;
    assert!(matches!(error, Err(Error::Redirected { .. })), "{error:?}");
    assert_eq!(server.received_requests().await.unwrap().len(), 11);
}

#[tokio::test]
async fn odd_answers_to_a_change_are_unclear() {
    let text = |text: &str| ResponseTemplate::new(200).set_body_string(text);
    for (answer, good) in [
        (text("anything"), true),
        (ResponseTemplate::new(302), true),
        (redirect(302, "/PortTrunking_setting.htm"), true),
        (ResponseTemplate::new(500), false),
        (ResponseTemplate::new(304), false),
        (redirect(302, "/"), false),
        (redirect(302, "/nothing.htm"), false),
        (text(&form("Login")), false),
        (text("<form action='/goform/Login?id=1'>"), false),
        (
            text("<script>top.location.href='/Login.htm';</script>"),
            false,
        ),
        (
            text("<script>alert('The old password is wrong')</script>"),
            false,
        ),
    ] {
        let fake = FakeModem::start().await;
        fake.state().submitted = answer;
        let result = fake
            .client()
            .submit(&Action::SetLacp { on: true }, || {})
            .await;
        if good {
            result.unwrap();
        } else {
            // The password was accepted before, so it is not blamed.
            let error = unclear(result).to_string();
            assert!(!error.contains("password"), "{error}");
        }
    }
}

/// Answers this many requests, closes each connection, and then goes away.
async fn vanishing(answers: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        for answer in answers {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            // Good enough for requests that arrive in one piece.
            let mut buffer = [0; 4096];
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await.unwrap();
                request.extend_from_slice(&buffer[..count]);
            }
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    host
}

fn answer(status: &str, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n{body}")
}

#[tokio::test]
async fn refused_connections_are_told_apart() {
    let mut answers = vec![
        answer("200 OK", &form("Login").replace("NUMBER", "1")),
        answer("200 OK", ""),
        answer("200 OK", &form("RouterStatus").replace("NUMBER", "2")),
    ];
    // The modem goes away before the form was sent.
    let host = vanishing(answers.clone()).await;
    let result = client(&host).submit(&Action::Reboot, || {}).await;
    assert!(matches!(result, Err(Error::Http { .. })), "{result:?}");
    // It goes away while the browser is on its way to the next page.
    answers[2] = answer(
        "200 OK",
        &form("PortTrunkingSetting").replace("NUMBER", "2"),
    );
    answers.push(answer("302 Found\r\nLocation: /index.htm", ""));
    let host = vanishing(answers).await;
    let action = Action::SetLacp { on: false };
    let error = unclear(client(&host).submit(&action, || {}).await);
    assert!(matches!(error, Error::Http { .. }), "{error}");
}

#[tokio::test]
async fn silent_modems_are_not_waited_for() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
        .mount(&server)
        .await;
    let mut modem = client(&server.address().to_string()).with_timeout(Duration::from_millis(300));
    let result = tokio::time::timeout(Duration::from_secs(30), modem.dashboard())
        .await
        .unwrap();
    assert!(
        matches!(&result, Err(Error::Http { source, .. }) if source.is_timeout()),
        "{result:?}"
    );

    let fake = FakeModem::start().await;
    fake.state().submitted = ResponseTemplate::new(200).set_delay(Duration::from_secs(60));
    let mut modem = fake.client().with_timeout(Duration::from_secs(5));
    let error = unclear(modem.submit(&Action::Reboot, || {}).await);
    assert!(
        matches!(&error, Error::Http { source, .. } if source.is_timeout()),
        "{error}"
    );
}

#[tokio::test]
async fn pages_are_not_read_without_end() {
    let fake = FakeModem::start().await;
    fake.state()
        .set_page(Page::DashBoard, "x".repeat((8 << 20) + 1));
    let error = fake.client().dashboard().await.unwrap_err();
    assert!(matches!(error, Error::TooLong { .. }), "{error}");
}

#[tokio::test]
async fn invalid_values_are_not_sent() {
    let fake = FakeModem::start().await;
    for action in [
        Action::SetStartFrequency { hz: 525 },
        Action::SetPassword {
            new: Password::new(""),
        },
    ] {
        let error = fake.client().submit(&action, || {}).await.unwrap_err();
        assert!(matches!(error, Error::InvalidValue { .. }), "{error}");
    }
    assert!(fake.requests().await.is_empty());
}

#[test]
fn addresses_and_credentials_are_checked() {
    let credentials = || Credentials::new("admin", Password::new(PASSWORD));
    for host in [
        "192.168.100.1",
        "192.168.100.1:80",
        "10.0.0.1:8080",
        "127.0.0.1:8080",
    ] {
        assert!(Modem::new(host, credentials()).is_ok(), "{host}");
    }
    for host in [
        "",
        "192.168.100",
        "192.168.0100.1",
        "3232261121",
        "0xc0.168.100.1",
        "0",
        "0.0.0.0",
        "192.0.2.1",
        "[2001:db8::1]",
        "modem.example",
        " 192.168.100.1",
        "192.168.100.1:",
        "192.168.100.1:65536",
        "user:secret@192.168.100.1",
        "192.168.100.1/",
        "192.168.100.1/path",
        "192.168.100.1\\path",
        "192.168.100.1?query",
        "192.168.100.1#fragment",
        "https://192.168.100.1",
    ] {
        let error = Modem::new(host, credentials()).unwrap_err().to_string();
        assert!(
            error.contains("IPv4") && !error.contains("secret"),
            "{error}"
        );
    }
    let empty = Credentials::new("admin", Password::new(""));
    assert!(Modem::new("192.168.100.1", empty).is_err());
    let modem = Modem::new("192.168.100.1", credentials()).unwrap();
    assert!(!format!("{modem:?}{:?}", credentials()).contains(PASSWORD));
}
