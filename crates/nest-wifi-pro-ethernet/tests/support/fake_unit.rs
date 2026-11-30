//! A made-up unit that answers on this computer only.

#![allow(dead_code)]

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const PATH: &str = "/api/v1/status";

/// The software that docs/nest-wifi-analysis.md describes.
pub const SOFTWARE: &str = "3.78.518349";

/// What a unit answers. The values are made up.
pub fn status(role: &str, uptime: u64) -> Value {
    json!({
        "dns": { "mode": "automatic", "servers": ["192.0.2.254"] },
        "meshInfo": { "mesh-interface": "mesh-6000mhz", "mesh-channel": 37 },
        "setupState": "GWIFI_OOBE_COMPLETE",
        "software": { "softwareVersion": SOFTWARE, "updateStatus": "idle" },
        "system": { "groupRole": role, "uptime": uptime, "lan0Link": false, "deviceId": "private" },
        "wan": { "localIpAddress": "198.51.100.7", "ethernetLink": false },
    })
}

pub struct FakeUnit {
    server: MockServer,
}

impl FakeUnit {
    pub async fn new() -> Self {
        Self {
            server: MockServer::start().await,
        }
    }

    /// A unit with an answer.
    pub async fn with(body: &Value) -> Self {
        let unit = Self::new().await;
        unit.answer(ResponseTemplate::new(200).set_body_json(body))
            .await;
        unit
    }

    /// Answers every request like this, except for those that earlier answers are for.
    pub async fn answer(&self, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(PATH))
            .respond_with(response)
            .mount(&self.server)
            .await;
    }

    /// Answers only some requests like this.
    pub async fn answer_times(&self, times: u64, body: &Value) {
        Mock::given(method("GET"))
            .and(path(PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .up_to_n_times(times)
            .mount(&self.server)
            .await;
    }

    pub fn host(&self) -> String {
        self.server.address().to_string()
    }

    /// How many requests there were. They are all for the status: others can change a real unit.
    pub async fn requests(&self) -> usize {
        let requests = self.server.received_requests().await.unwrap();
        for request in &requests {
            assert_eq!(request.method.as_str(), "GET");
            assert_eq!(request.url.path(), PATH);
            assert_eq!(request.url.query(), None);
            assert!(request.body.is_empty());
        }
        requests.len()
    }
}
