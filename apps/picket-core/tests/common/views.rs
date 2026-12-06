//! What the UI-view suites (`alert_views`, `device_views`, `temp_allow_views`) share: a core with
//! a pinned clock, its UI events, and log lines from a fake edge.

use std::time::Duration;

use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::Core;
use super::edge::FakeEdge;
use super::logs::ts;

/// A core serving plain HTTP, its clock pinned as synchronised.
pub async fn core() -> Core {
    let c = super::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

/// The next UI event of `kind` within 60 s.
pub async fn next_event(
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    kind: &str,
) -> Value {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match rx.recv().await {
                Ok(ev) if ev.kind == kind => return ev.data,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events: {e}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} event"))
}

/// Posts `lines` from `edge`, asserting the ack.
pub async fn post(edge: &FakeEdge, lines: &[Value]) {
    let r = edge.post_logs(lines).await;
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
}

/// A query record of boot `b1` now, from `client` (and `device`) under `profile`.
pub fn q_rec(seq: u64, qname: &str, client: &str, device: Option<&str>, profile: &str) -> Value {
    let mut v = super::edge::query("b1", seq, &ts(Timestamp::now()), qname, None);
    v["source_addr"] = json!(client);
    v["device"] = json!(device);
    v["profile"] = json!(profile);
    v
}
