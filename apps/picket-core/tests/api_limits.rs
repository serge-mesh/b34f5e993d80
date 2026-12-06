//! Every `limit` and bound the UI API takes is the one core enforces (api.md §7).

use crate::common;
use common::Core;
use common::bundles::{get, ui};
use reqwest::{Method, StatusCode};
use serde_json::json;

async fn core() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

/// F7 (api.md §7: the UI's client is generated from the OpenAPI document; README §2 Untrusted
/// input): every `limit` the document declares has the bounds core enforces: 0 and one past the
/// maximum are refused (`400` naming the range, nothing quietly clamped), the maximum is taken.
/// So are the backtest's `days` and `k`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_limit_has_the_bounds_core_enforces() {
    let c = core().await;
    // The objects the paths name: system feeds and bundles exist; a feed provider is added.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "p", "name": "P", "module": "http", "enabled": false,
                      "config": {"url": "https://lists.example/p.txt"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let (st, doc) = get(&c, "/openapi.json").await;
    assert_eq!(st, StatusCode::OK);
    let mut checked = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        let Some(params) = item["get"]["parameters"].as_array() else {
            continue;
        };
        let Some(limit) = params.iter().find(|p| p["name"] == "limit") else {
            continue;
        };
        assert_eq!(limit["schema"]["minimum"], 1, "{path}");
        let max = limit["schema"]["maximum"]
            .as_u64()
            .unwrap_or_else(|| panic!("{path}: no maximum"));
        let rel = path.trim_start_matches("/api/ui/v1");
        let id = if rel.starts_with("/feeds/") {
            "manual-allow"
        } else if rel.starts_with("/bundles/") {
            "block-common"
        } else if rel.starts_with("/feed-providers/") {
            "p"
        } else {
            "1"
        };
        // The other required parameters, with a value they accept.
        let mut base = rel.replace("{id}", id) + "?";
        for p in params
            .iter()
            .filter(|p| p["in"] == "query" && p["required"] == true)
        {
            let v = p["schema"]["enum"][0].as_str().unwrap_or("x");
            base += &format!("{}={v}&", p["name"].as_str().unwrap());
        }
        for bad in [0, max + 1] {
            let (st, v) = get(&c, &format!("{base}limit={bad}")).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{base}limit={bad}: {v}");
            assert_eq!(v["error"]["message"], format!("limit: 1 to {max}"), "{base}: {v}");
        }
        let (st, v) = get(&c, &format!("{base}limit={max}")).await;
        assert!(
            st == StatusCode::OK || (rel == "/alerts/{id}/evidence" && st == StatusCode::NOT_FOUND),
            "{base}limit={max}: {st} {v}"
        );
        checked.push(rel.to_string());
    }
    assert!(checked.len() >= 25, "{checked:?}");
    for p in [
        "/top",
        "/logs",
        "/alerts/{id}/evidence",
        "/temp-allows",
        "/dnssec/queue",
        "/feeds",
    ] {
        assert!(checked.iter().any(|c| c == p), "{p}: {checked:?}");
    }
    for (q, ok) in [
        ("days=0", false),
        ("days=61", false),
        ("days=60", true),
        ("k=0.05", false),
        ("k=50.5", false),
        ("k=0.1", true),
    ] {
        let (st, v) = get(&c, &format!("/feed-providers/p/backtest?{q}")).await;
        assert_eq!(st == StatusCode::OK, ok, "{q}: {st} {v}");
        if !ok {
            assert_eq!(st, StatusCode::BAD_REQUEST, "{q}: {v}");
        }
    }
}
