//! A settings write from a stale read is refused (`base_version`, api.md §7).

use crate::common;
use common::Core;
use common::bundles::{get, ui};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

/// ui/API-NEEDS A-50: `PUT settings?base_version=…` is refused (409 `settings_changed`) when the
/// settings changed since the read whose `version` it names; without it the write is
/// unconditional, and a write that changes nothing keeps the version.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_write_from_a_stale_read_is_refused() {
    let c = core().await;
    let (_, read) = get(&c, "/settings").await;
    let v1 = read["version"].as_str().unwrap().to_string();
    let put = |base: Option<&str>, body: Value| {
        let mut path = "/settings".to_string();
        if let Some(b) = base {
            path.push_str(&format!("?base_version={b}"));
        }
        ui(&c, Method::PUT, &path).json(&body).send()
    };
    // From the current version: applied, with a new version.
    let r = put(Some(&v1), json!({"alerts": {"feed_stale_days": 40}})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v2 = r.json::<Value>().await.unwrap()["version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(v1, v2);
    // A second tab still holding v1: refused, nothing changes.
    let r = put(Some(&v1), json!({"alerts": {"feed_stale_days": 10}})).await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], "settings_changed", "{body}");
    assert_eq!(c.state.settings().alerts.feed_stale_days, 40);
    let (_, read) = get(&c, "/settings").await;
    assert_eq!(read["version"], v2.as_str());
    // An empty patch from a stale read is refused too; from the current one it passes.
    let r = put(Some(&v1), json!({})).await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], "settings_changed", "{body}");
    let r = put(Some(&v2), json!({})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap()["version"], v2.as_str());
    // A write that changes nothing keeps the version; one without a base is unconditional.
    let r = put(Some(&v2), json!({"alerts": {"feed_stale_days": 40}})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap()["version"], v2.as_str());
    let r = put(None, json!({"alerts": {"feed_stale_days": 12}})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.state.settings().alerts.feed_stale_days, 12);
}
