//! What the redesigned UI needs from core (ui/API-NEEDS.md; docs/decisions/0070): explicit time
//! ranges and what each store holds (A-1), chart boundaries and resource scopes (A-2, A-15), an
//! object's change history (A-32), when core started and since when an edge counts as offline
//! (A-51), one evidence copy and one DNSSEC result by id (A-61), temporary allows asked for from
//! core (A-26).

use crate::common;

use common::Core;
use common::bundles::{get, manual_feed, ui};
use common::edge::FakeEdge;
use picket_core::alerts::{RaiseSpec, Severity};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

fn ts(t: jiff::Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// Polls `f` until it holds, generously (CI is slow and the host can stall for seconds).
async fn until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while tokio::time::Instant::now() < end {
        if f().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(f().await, "timed out waiting for {what}");
}

fn enc(s: &str) -> String {
    s.replace(':', "%3A").replace('+', "%2B")
}

/// A-1: a range and a window are not sent together, an unreadable instant is refused, a range
/// wholly before what a store holds is `422 range_not_retained` with the instant it holds from,
/// and an answer says the range it read, its step and whether `from` was moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ranges_are_explicit_and_say_what_they_read() {
    let c = core().await;
    let now = jiff::Timestamp::now();
    let from = ts(now - jiff::SignedDuration::from_hours(2));
    let to = ts(now);
    let (st, chart) = get(&c, &format!("/metrics?series=queries,core_rss&from={}&to={}", enc(&from), enc(&to))).await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    assert_eq!(chart["range"]["from"], from.as_str());
    assert_eq!(chart["range"]["step_s"], 30, "two hours in ~300 steps, never under 30 s");
    assert_eq!(chart["range"]["clipped"], false);
    assert_eq!(chart["range"]["complete"], true);
    assert_eq!(chart["scopes"]["core_rss"], "process", "A-15: the accounting boundary is said");
    let (st, e) = get(&c, &format!("/metrics?series=queries&window=1h&from={}", enc(&from))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    let (st, e) = get(&c, "/top?kind=blocked&from=yesterday").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    let old = now - jiff::SignedDuration::from_hours(24 * 200);
    let (st, e) = get(
        &c,
        &format!(
            "/top?kind=blocked&from={}&to={}",
            enc(&ts(old)),
            enc(&ts(old + jiff::SignedDuration::from_hours(1)))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{e}");
    assert_eq!(e["error"]["code"], "range_not_retained");
    assert!(e["error"]["details"]["retained_from"].is_string(), "{e}");
    // From before the log's retention: answered from what it keeps, and said so.
    let (st, top) = get(
        &c,
        &format!(
            "/top?kind=blocked&from={}",
            enc(&ts(now - jiff::SignedDuration::from_hours(24 * 30)))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{top}");
    assert_eq!(top["range"]["clipped"], true, "{top}");
    let (st, cov) = get(&c, "/coverage").await;
    assert_eq!(st, StatusCode::OK, "{cov}");
    assert_eq!(cov["metrics"]["sample_s"], 30);
    assert!(cov["query_logs"]["retention_s"].as_u64().unwrap() > 0, "{cov}");
}

/// A-1: alerts in a range are those whose first..last seen overlaps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alerts_in_a_range_overlap_it() {
    let c = core().await;
    let a = c
        .state
        .alerts
        .raise(RaiseSpec::new("feed_held", Severity::Warning, "feed_held:x", "t", Value::Null))
        .await
        .unwrap();
    let seen = picket_core::util::parse_ts(&a.first_seen).unwrap();
    let around = format!(
        "/alerts?from={}&to={}",
        enc(&ts(seen - jiff::SignedDuration::from_mins(1))),
        enc(&ts(seen + jiff::SignedDuration::from_mins(1)))
    );
    let (st, page) = get(&c, &around).await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert!(page["range"]["from"].is_string());
    let before = format!(
        "/alerts?from={}&to={}",
        enc(&ts(seen - jiff::SignedDuration::from_hours(2))),
        enc(&ts(seen - jiff::SignedDuration::from_hours(1)))
    );
    let (_, page) = get(&c, &before).await;
    assert!(page["items"].as_array().unwrap().is_empty(), "{page}");
    let (_, page) = get(&c, "/alerts").await;
    assert!(page["range"].is_null(), "no range asked, none said");
}

/// A-32: one object's history, and the journal in a range.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_journal_lists_one_objects_changes() {
    let c = core().await;
    for id in ["kids", "guests"] {
        let r = ui(&c, Method::POST, "/profiles")
            .json(&json!({"id": id, "name": id}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
    let (st, page) = get(&c, "/config-changes?entity=profile&entity_id=kids").await;
    assert_eq!(st, StatusCode::OK, "{page}");
    let items = page["items"].as_array().unwrap();
    assert!(!items.is_empty());
    assert!(items.iter().all(|i| i["entity"] == "profile" && i["entity_id"] == "kids"), "{page}");
    let (st, _) = get(&c, "/config-changes?entity_id=kids").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "an object needs its kind");
    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let (_, page) = get(
        &c,
        &format!(
            "/config-changes?from={}&to={}",
            enc(&ts(later)),
            enc(&ts(later + jiff::SignedDuration::from_hours(1)))
        ),
    )
    .await;
    assert!(page["items"].as_array().unwrap().is_empty(), "{page}");
    // The journal keeps `retention.config_changes` (72 h): a range from before is clipped, one
    // wholly before it is refused with the instant it holds from.
    let now = jiff::Timestamp::now();
    let (st, page) = get(
        &c,
        &format!("/config-changes?from={}&to={}", enc(&ts(now - jiff::SignedDuration::from_hours(100))), enc(&ts(now))),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["range"]["clipped"], true, "{page}");
    assert!(page["range"]["retained_from"].is_string(), "{page}");
    assert!(!page["items"].as_array().unwrap().is_empty(), "{page}");
    let (st, v) = get(
        &c,
        &format!(
            "/config-changes?from={}&to={}",
            enc(&ts(now - jiff::SignedDuration::from_hours(200))),
            enc(&ts(now - jiff::SignedDuration::from_hours(100)))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["code"], "range_not_retained", "{v}");
    assert!(v["error"]["details"]["retained_from"].is_string(), "{v}");
}

/// A-51: identity says when core started, and an offline edge says since when core counts it
/// offline and after how long it alerts; a never-connected edge counts from when it was added,
/// never before core's start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_start_and_offline_since_are_served() {
    let c = core().await;
    let (_, id) = get(&c, "/identity").await;
    let started = picket_core::util::parse_ts(id["started_at"].as_str().unwrap()).unwrap();
    assert!(started <= jiff::Timestamp::now());
    let edge = FakeEdge::registered(&c, "garage").await;
    let (st, status) = get(&c, &format!("/edges/{}/status", edge.id)).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(status["online"], false);
    let since = picket_core::util::parse_ts(status["offline_since"].as_str().unwrap()).unwrap();
    assert!(since >= started - jiff::SignedDuration::from_secs(1), "{status}");
    assert_eq!(status["alert_after_s"], 300, "edge_offline's default delay");
    let (_, edges) = get(&c, "/edges").await;
    let row = &edges["items"][0]["status"];
    assert_eq!(row["offline_since"], status["offline_since"], "{edges}");
}

/// A-61: a DNSSEC result and an evidence copy are read by id; one that isn't kept is `404`. A-30:
/// the copy's reply comes decoded beside its wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_result_and_one_copy_by_id() {
    let c = core().await;
    let id: i64 = c
        .state
        .db
        .write(|c| {
            c.execute(
                "INSERT INTO dnssec_results(qname, qtype, outcome, detail, at) VALUES ('a.example', 'A', 'bogus', '{\"kind\":\"no_signature\"}', ?1)",
                [picket_core::util::now_ts()],
            )?;
            Ok::<_, anyhow::Error>(c.last_insert_rowid())
        })
        .await
        .unwrap();
    let (st, r) = get(&c, &format!("/dnssec/results/{id}")).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!((r["name"].as_str(), r["kind"].as_str()), (Some("a.example"), Some("no_signature")));
    let (st, _) = get(&c, &format!("/dnssec/results/{}", id + 1)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let a = c
        .state
        .alerts
        .raise(RaiseSpec::new("dnssec_bogus", Severity::Warning, "dnssec_bogus:a", "t", Value::Null))
        .await
        .unwrap();
    let record = picket_core::logs::record::record_id(&picket_core::util::now_ts(), "e-1", "b1", 7);
    let aid = a.id;
    let mut w: Vec<u8> = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    w.extend_from_slice(&[1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
    w.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
    let response = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&w)
    };
    let record_json = json!({"qname": "a.example", "response": response}).to_string();
    c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e-1', 'b1', 7, ?2, ?3)",
                rusqlite::params![aid, picket_core::util::now_ts(), record_json],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, copy) = get(&c, &format!("/alerts/{aid}/evidence/{record}")).await;
    assert_eq!(st, StatusCode::OK, "{copy}");
    assert_eq!(copy["item"]["qname"], "a.example");
    let d = &copy["item"]["response_decoded"];
    assert_eq!(d["question"][0]["name"], "a.example", "{copy}");
    assert_eq!(d["answer"][0]["type"], "A");
    assert_eq!(d["answer"][0]["data"], "192.0.2.1");
    assert_eq!(d["flags"], json!(["qr", "rd", "ra"]));
    let (_, page) = get(&c, &format!("/alerts/{aid}/evidence")).await;
    assert_eq!(page["items"][0]["response_decoded"]["answer"][0]["data"], "192.0.2.1", "{page}");
    let other = picket_core::logs::record::record_id(&picket_core::util::now_ts(), "e-1", "b1", 8);
    let (st, _) = get(&c, &format!("/alerts/{aid}/evidence/{other}")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, detail) = get(&c, &format!("/alerts/{aid}")).await;
    assert_eq!(detail["history_dropped"], 0);
}

async fn send(c: &Core, m: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, m, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// A-3: a configuration write says what it sets in motion: the builds it needs, the edges whose
/// object changes, or nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_says_what_it_sets_in_motion() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    manual_feed(&c, "mine", json!({})).await;
    let (st, out) = send(
        &c,
        Method::POST,
        "/bundles",
        json!({"id": "b", "name": "b", "purpose": "block", "feeds": [{"feed": "mine"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["effects"]["builds"], json!(["b"]), "{out}");
    assert_eq!(out["effects"]["none"], false);
    let (st, out) = send(&c, Method::POST, "/profiles", json!({"id": "kids", "name": "Kids", "block": ["b"]})).await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["effects"]["edges"], json!([edge.id]), "{out}");
    let body = out["entity"].clone();
    let (st, out) = send(&c, Method::PUT, "/profiles/kids", body).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["effects"], json!({"builds": [], "edges": [], "none": true}), "the same body changes nothing");
}

/// A-4, A-28: a device's protection says what the configuration gives it now and why, and what
/// its records show with how the edge chose each profile; a profile's reach counts devices by
/// way; the device list filters and pages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protection_says_why_and_reach_counts_by_way() {
    let s = common::logs::Setup::new(None).await;
    common::bundles::put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"name": "tablet", "macs": ["aa:bb:cc:dd:ee:02"], "profile": "p1"}),
    )
    .await;
    let now = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60);
    let mut a = s.block("b1", 1, now, "ads.example", "ads.example");
    a["selected"] = json!("client_mac");
    let mut b = s.q("b1", 2, now, "news.example", "allow", Value::Null);
    b["selected"] = json!("client_mac");
    let mut guest = s.q("b1", 3, now, "news.example", "allow", Value::Null);
    (guest["profile"], guest["selected"], guest["listener"]) = (json!("p2"), json!("listener_endpoint"), json!("doh-guest"));
    let old = s.q("b1", 4, now, "old.example", "allow", Value::Null);
    let mut phone = s.q("b1", 5, now, "news.example", "allow", Value::Null);
    (phone["device"], phone["source_addr"], phone["selected"]) = (json!(null), json!("192.0.2.77"), json!("default"));
    s.post(vec![a, b, guest, old, phone]).await;
    let (st, p) = get(&s.c, "/devices/tablet/protection?window=1h").await;
    assert_eq!(st, StatusCode::OK, "{p}");
    assert_eq!(p["client"], "tablet");
    assert_eq!((p["configured"]["profile"].as_str(), p["configured"]["reason"].as_str()), (Some("p1"), Some("client_mac")), "{p}");
    let rows = p["observed"].as_array().unwrap();
    let find = |profile: &str, sel: Value| rows.iter().find(|r| r["profile"] == profile && r["selected"] == sel).cloned();
    assert_eq!(find("p1", json!("client_mac")).unwrap()["queries"], 2, "{p}");
    assert_eq!(find("p2", json!("listener_endpoint")).unwrap()["listener"], "doh-guest");
    assert_eq!(find("p1", Value::Null).unwrap()["queries"], 1, "an older record says nothing");
    assert_eq!(p["range"]["complete"], true);
    let (st, r) = get(&s.c, "/profiles/p1/reach?window=1h").await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["by_reason"]["client_mac"], 1, "{r}");
    assert_eq!(r["by_reason"]["default"], 1);
    assert_eq!(r["by_reason"]["not_recorded"], 1);
    assert_eq!(r["devices_total"], 2);
    assert_eq!(r["clients"], json!(["tablet"]));
    let (st, _) = get(&s.c, "/profiles/nope/reach").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // The record's own field.
    let (_, logs) = get(&s.c, "/logs?profile=p2").await;
    assert_eq!(logs["items"][0]["selected"], "listener_endpoint", "{logs}");
    // The device list: filters, a blocked count, the configured profile, pages.
    let (_, d) = get(&s.c, "/devices?profile=p2").await;
    let keys: Vec<&str> = d["items"].as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap()).collect();
    assert_eq!(keys, vec!["tablet"], "{d}");
    assert_eq!(d["items"][0]["blocked"], 1);
    assert_eq!(d["items"][0]["configured"]["reason"], "client_mac");
    let (_, d) = get(&s.c, "/devices?limit=1").await;
    assert_eq!((d["items"].as_array().unwrap().len(), d["total"].as_u64()), (1, Some(2)), "{d}");
    let next = d["next_cursor"].as_str().unwrap().to_string();
    let (_, d2) = get(&s.c, &format!("/devices?limit=1&cursor={next}")).await;
    assert_ne!(d2["items"][0]["key"], d["items"][0]["key"]);
    assert!(d2["next_cursor"].is_null());
    let (_, d) = get(&s.c, "/devices?q=192.0.2.77").await;
    assert_eq!(d["items"][0]["key"], "192.0.2.77", "{d}");
}

/// A-20, A-9: one read says what needs a person, with exact counts; a selection of alerts is
/// resolved in one request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attention_groups_waits_watches_and_counts() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let mut ids = vec![];
    for key in ["feed_held:x", "feed_held:y"] {
        let spec = RaiseSpec::new("feed_held", Severity::Warning, key, "t", Value::Null).feed(key.trim_start_matches("feed_held:").to_string());
        ids.push(c.state.alerts.raise(spec).await.unwrap().id);
    }
    c.state
        .alerts
        .raise(RaiseSpec::new("feed_rebuilt", Severity::Info, "feed_rebuilt:x", "t", Value::Null))
        .await
        .unwrap();
    let (st, a) = get(&c, "/attention").await;
    assert_eq!(st, StatusCode::OK, "{a}");
    assert_eq!(a["state"], "ok");
    let kinds: Vec<&str> = a["alerts"].as_array().unwrap().iter().map(|g| g["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["feed_held", "feed_held"], "one group per feed; an info alert is a record: {a}");
    assert_eq!(a["counts"]["total"], 3);
    let areas: u64 = a["counts"]["by_area"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
    assert_eq!(areas, 3, "every alert in one area");
    assert_eq!(a["counts"]["by_severity"]["info"], 1);
    assert_eq!(a["waiting"]["edges_pending"], 0);
    let w = &a["watched"][0];
    assert_eq!((w["alert_kind"].as_str(), w["edge"].as_str()), (Some("edge_offline"), Some(edge.id.as_str())), "{a}");
    assert_eq!(w["alert_after_s"], 300);
    let (_, counts) = get(&c, "/alerts/counts?state=open").await;
    assert_eq!(counts["by_kind"]["feed_held"], 2, "{counts}");
    let (st, r) = send(&c, Method::POST, "/alerts/resolve", json!({"ids": [ids[0], ids[1], 999_999]})).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["resolved"], json!(ids));
    assert_eq!(r["missing"], json!([999_999]));
    let (_, counts) = get(&c, "/alerts/counts?state=open").await;
    assert_eq!(counts["total"], 1);
    let (st, _) = send(&c, Method::POST, "/alerts/resolve", json!({"ids": []})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// A-11, A-12, A-29: settings say which keys have a stored value, the schema marks what applies
/// only at a restart, and a chart says how old an edge series' latest value may be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_settings_restart_marks_and_staleness() {
    let c = core().await;
    let (st, v) = send(&c, Method::PUT, "/settings", json!({"feeds": {"max_per_provider": 50}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (_, v) = get(&c, "/settings").await;
    let stored: Vec<&str> = v["stored"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(stored.contains(&"feeds.max_per_provider"), "{stored:?}");
    assert!(stored.contains(&"web.tls"), "set at start: {stored:?}");
    assert!(!stored.contains(&"web.allow_networks"), "a default is not stored: {stored:?}");
    let (st, doc) = get(&c, "/openapi.json").await;
    assert_eq!(st, StatusCode::OK);
    let web = &doc["components"]["schemas"]["WebSettings"]["properties"];
    assert_eq!(web["port"]["x-picket"]["applies"], "restart", "{web}");
    assert!(web["allow_networks"].get("x-picket").is_none(), "applies at once: {web}");
    let (st, chart) = get(&c, "/metrics?series=queries,core_rss&window=1h").await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    assert_eq!(chart["stale_after_s"]["queries"], 90, "{chart}");
    assert!(chart["stale_after_s"].get("core_rss").is_none(), "core samples itself: {chart}");
}

/// A-6: references say what names an object and what it names, with the field and the role;
/// deleting any object adds `unknown_*` errors only where `used_by` names it; an impact preview
/// changes nothing and says the refusal, or who and what a write reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn references_and_impact_preview() {
    use picket_core::config::model::EntityKind as K;
    let c = core().await;
    manual_feed(&c, "mine", json!({})).await;
    manual_feed(&c, "other", json!({})).await;
    let (st, out) = send(
        &c,
        Method::POST,
        "/bundles",
        json!({"id": "b", "name": "B", "purpose": "block", "feeds": [{"feed": "mine"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(&c, Method::POST, "/networks", json!({"id": "home", "name": "Home", "entries": ["192.168.1.0/24"]})).await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids", "block": ["b"], "admitted_sources": [{"network": "home"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(&c, Method::POST, "/clients", json!({"name": "tablet", "macs": ["02:00:00:00:00:01"], "profile": "kids"})).await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(&c, Method::PUT, "/settings", json!({"metrics": {"allow_networks": [{"network": "home"}]}})).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let (_, r) = get(&c, "/references?kind=network&id=home").await;
    for (kind, field, role) in [("profile", "admitted_sources", "admits"), ("settings", "metrics.allow_networks", "allow_list")] {
        assert!(r["used_by"].as_array().unwrap().iter().any(|u| u["kind"] == kind && u["field"] == field && u["role"] == role), "{r}");
    }

    let (st, r) = get(&c, "/references?kind=bundle&id=b").await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["complete"], true);
    assert!(r["used_by"].as_array().unwrap().iter().any(|u| u["kind"] == "profile"
        && u["id"] == "kids" && u["field"] == "block" && u["role"] == "block" && u["name"] == "Kids"), "{r}");
    assert_eq!(r["uses"][0]["id"], "mine");
    assert_eq!(r["uses"][0]["role"], "member");
    let (_, r) = get(&c, "/references?kind=profile&id=kids").await;
    assert!(r["used_by"].as_array().unwrap().iter().any(|u| u["kind"] == "client" && u["id"] == "tablet"), "{r}");
    let (st, _) = get(&c, "/references?kind=bundle&id=nope").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Completeness: removing any referenced object adds unknown_* errors only where used_by says.
    let m = c.state.config.model().await.unwrap();
    let before = picket_core::config::validate::validate(&m);
    // Every object, not only those references reach.
    let mut targets: Vec<(K, String)> = Vec::new();
    targets.extend(m.edges.keys().map(|i| (K::Edge, i.clone())));
    targets.extend(m.listeners.keys().map(|i| (K::Listener, i.clone())));
    targets.extend(m.clients.iter().map(|c| (K::Client, c.name.clone())));
    targets.extend(m.profiles.keys().map(|i| (K::Profile, i.clone())));
    targets.extend(m.proxies.keys().map(|i| (K::Proxy, i.clone())));
    targets.extend(m.trust_stores.keys().map(|i| (K::TrustStore, i.clone())));
    targets.extend(m.networks.keys().map(|i| (K::Network, i.clone())));
    targets.extend(m.upstreams.keys().map(|i| (K::Upstream, i.clone())));
    targets.extend(m.upstream_groups.keys().map(|i| (K::UpstreamGroup, i.clone())));
    targets.extend(m.forward_zones.keys().map(|i| (K::ForwardZone, i.clone())));
    targets.extend(m.feed_providers.keys().map(|i| (K::FeedProvider, i.clone())));
    targets.extend(m.feeds.keys().map(|i| (K::Feed, i.clone())));
    targets.extend(m.bundles.keys().map(|i| (K::Bundle, i.clone())));
    targets.extend(m.lookup_providers.keys().map(|i| (K::LookupProvider, i.clone())));
    targets.extend(m.secrets.keys().map(|i| (K::Secret, i.clone())));
    assert!(targets.len() > 10, "{targets:?}");
    for (kind, id) in targets {
        let mut cut = m.clone();
        let gone = match kind {
            K::Edge => cut.edges.remove(&id).is_some(),
            K::Listener => cut.listeners.remove(&id).is_some(),
            K::Client => {
                let n = cut.clients.len();
                cut.clients.retain(|c| c.name != id);
                n != cut.clients.len()
            }
            K::Profile => cut.profiles.remove(&id).is_some(),
            K::Proxy => cut.proxies.remove(&id).is_some(),
            K::TrustStore => cut.trust_stores.remove(&id).is_some(),
            K::Network => cut.networks.remove(&id).is_some(),
            K::Upstream => cut.upstreams.remove(&id).is_some(),
            K::UpstreamGroup => cut.upstream_groups.remove(&id).is_some(),
            K::ForwardZone => cut.forward_zones.remove(&id).is_some(),
            K::FeedProvider => cut.feed_providers.remove(&id).is_some(),
            K::Feed => cut.feeds.remove(&id).is_some(),
            K::Bundle => cut.bundles.remove(&id).is_some(),
            K::LookupProvider => cut.lookup_providers.remove(&id).is_some(),
            K::Secret => cut.secrets.remove(&id).is_some(),
            K::Settings => false,
        };
        if !gone {
            continue;
        }
        let refs = picket_core::config::refs::of(&m, kind, &id);
        for i in picket_core::config::validate::new_errors(&before, &picket_core::config::validate::validate(&cut)) {
            if !i.code.starts_with("unknown_") {
                continue;
            }
            assert!(
                refs.used_by.iter().any(|u| u.kind.as_str() == i.entity
                    && (u.id == i.id || u.kind == K::Settings)),
                "{} {id}: {i:?} is not in used_by {:?}",
                kind.as_str(),
                refs.used_by
            );
        }
    }

    // A refused write: what it would add, and nothing changed.
    let (st, v) = send(&c, Method::POST, "/config/impact", json!({"kind": "bundle", "id": "b", "op": "delete"})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["accepted"], false, "{v}");
    assert_eq!(v["refusal"]["status"], 422);
    assert_eq!(v["issues"][0]["code"], "unknown_bundle", "{v}");
    assert_eq!(get(&c, "/bundles/b").await.0, StatusCode::OK, "nothing was deleted");
    // An accepted one: who and what it reaches.
    let (st, v) = send(
        &c,
        Method::POST,
        "/config/impact",
        json!({"kind": "bundle", "id": "b", "op": "put",
               "body": {"id": "b", "name": "B", "purpose": "block", "feeds": [{"feed": "other"}]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["accepted"], true, "{v}");
    assert_eq!(v["affected"]["profiles"], json!(["kids"]), "{v}");
    assert_eq!(v["affected"]["clients"], json!(["tablet"]), "{v}");
    assert_eq!(v["affected"]["builds"], json!(["b"]), "{v}");
    assert_eq!(v["affected"]["devices_seen"]["window_s"], 259200, "{v}");
    let (_, b) = get(&c, "/bundles/b").await;
    assert_eq!(b["feeds"][0]["feed"], "mine", "a preview changes nothing: {b}");
    let (st, v) = send(&c, Method::POST, "/config/impact", json!({"kind": "settings", "op": "put",
        "body": {"default_profile": "kids"}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["affected"]["profiles"].as_array().unwrap().iter().any(|p| p == "kids"), "{v}");
    assert!(v["notes"][0].as_str().unwrap().contains("default"), "{v}");
}

/// A-2, A-15: an edge's disk limit is its file system's size as the edge reports it, the meaning
/// core's own "Disk size" has; an edge that reports no size draws no line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edges_disk_limit_is_its_file_systems_size() {
    use common::edge::{heartbeat, hello};
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["disk"] = json!({"data_dir": {"used": 1000, "free": 2000, "size": 10_000},
                        "ssd_dir": {"used": 1000, "free": 2000}});
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let limits = || async {
        let (_, chart) = get(
            &c,
            &format!("/metrics?series=disk.data_dir.used,disk.ssd_dir.used&window=1h&edge={}", edge.id),
        )
        .await;
        chart["boundaries"]
            .as_array()
            .map(|b| b.iter().filter(|x| x["kind"] == "limit").cloned().collect::<Vec<_>>())
            .unwrap_or_default()
    };
    until("the heartbeat's limit", || async { !limits().await.is_empty() }).await;
    let b = limits().await;
    assert_eq!(b.len(), 1, "{b:?}");
    assert_eq!((b[0]["series"].as_str(), b[0]["label"].as_str()), (Some("disk.data_dir.used"), Some("Disk size")));
    assert_eq!(b[0]["value"].as_f64(), Some(10_000.0), "the size, not used plus free");
}

/// A-10: what each format holds, which of a feed's settings act given its format and modes, and
/// the bundle fields that apply to block bundles only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applicability_is_served() {
    let c = core().await;
    let (st, f) = get(&c, "/feed-formats").await;
    assert_eq!(st, StatusCode::OK, "{f}");
    let hosts = f.as_array().unwrap().iter().find(|x| x["format"] == "hosts").unwrap();
    assert!(f.as_array().unwrap().iter().all(|format| format["options"].as_array().unwrap().contains(&json!("strict_hostnames"))));
    assert_eq!(hosts["produces"], json!(["dns"]));
    assert_eq!(hosts["policy_options"], json!(["redirects"]));
    manual_feed(&c, "plainlist", json!({"format": "plain"})).await;
    let (_, s) = get(&c, "/feeds/plainlist/status").await;
    let a = &s["applicable"];
    assert_eq!(a["format_options.domains_as"]["applies"], true, "{a}");
    assert_eq!(a["format_options.strict_hostnames"]["applies"], true);
    assert_eq!(a["rule_policy.browser_changes"]["applies"], false);
    assert!(a["rule_policy.browser_changes"]["reason"].as_str().unwrap().contains("plain"), "{a}");
    assert_eq!(a["modes.browser"]["applies"], false);
    assert_eq!(a["modes.ip"]["applies"], true);
    manual_feed(&c, "ab", json!({"format": "adblock"})).await;
    let (_, s) = get(&c, "/feeds/ab/status").await;
    assert_eq!(s["applicable"]["rule_policy.browser_changes"]["applies"], false, "browser rules are dropped by default: {s}");
    assert_eq!(s["applicable"]["rule_policy.redirects"]["applies"], true);
    let (_, doc) = get(&c, "/openapi.json").await;
    let b = &doc["components"]["schemas"]["BundleDef"]["properties"]["hot_max_mib"];
    assert_eq!(b["x-picket"]["applies_when"]["purpose"], json!(["block"]), "{b}");
}

/// A-17: a record's context says how its profile was chosen, the configuration and versions it
/// was decided with as whole ids, and what changed since; explain takes the record's head and
/// says what it read, `410` once that version is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_says_its_context_and_explain_reads_its_head() {
    let s = common::logs::Setup::new(None).await;
    common::bundles::put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"name": "tablet", "macs": ["aa:bb:cc:dd:ee:02"], "profile": "p1"}),
    )
    .await;
    let mut a = s.block("b1", 1, jiff::Timestamp::now(), "ads.example", "ads.example");
    a["selected"] = json!("client_mac");
    s.post(vec![a]).await;
    let (_, logs) = get(&s.c, "/logs?profile=p1").await;
    let id = logs["items"][0]["id"].as_str().unwrap().to_string();
    let (st, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    let cx = &d["context"];
    assert_eq!(cx["profile_selection"], json!({"reason": "client_mac", "listener": "lan-dns", "client": "tablet"}));
    assert_eq!(cx["policy"]["edge_config"], s.config.as_str(), "{cx}");
    assert_eq!(cx["policy"]["bundles"]["b1"]["head"], s.b1.as_str());
    assert!(cx["policy"]["bundles"]["b1"]["built_at"].is_string());
    assert!(!cx["since"]["bundle_changed"].as_array().unwrap().iter().any(|b| b == "b1"), "{cx}");
    assert_eq!(cx["since"]["profile_changed"], false, "{cx}");
    assert_eq!(cx["since"]["complete"], true);
    let short = &s.b1[..16];
    let (st, e) = get(&s.c, &format!("/bundles/b1/explain?name=ads.example&head={short}")).await;
    assert_eq!(st, StatusCode::OK, "{e}");
    assert_eq!(e["represents"]["kind"], "head");
    assert_eq!(e["represents"]["head"], s.b1.as_str());
    let (_, e) = get(&s.c, "/bundles/b1/explain?name=ads.example").await;
    assert_eq!(e["represents"]["kind"], "current_feeds");
    let (st, e) = get(&s.c, "/bundles/b1/explain?name=ads.example&head=0000000000000000").await;
    assert_eq!(st, StatusCode::GONE, "{e}");
    assert_eq!(e["error"]["code"], "version_not_retained");
    // A shorter prefix could name any of several versions: refused, never a guess.
    let (st, e) = get(&s.c, &format!("/bundles/b1/explain?name=ads.example&head={}", &s.b1[..15])).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
}

/// A-31: the query log lists the records a trial counted (`would_block=`), and its totals count
/// what a filter matches, by decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_lists_what_a_trial_counted_and_totals_its_filters() {
    let s = common::logs::Setup::new(None).await;
    let now = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![
        s.q("b-t", 1, now, "trial.example", "allow", Value::Null),
        s.q("b-t", 2, now, "ok.example", "allow", Value::Null),
        s.block("b-t", 3, now, "ads.example", "ads.example"),
    ])
    .await;
    s.drain().await;
    let (st, v) = get(&s.c, "/logs?would_block=trial-b&profile=p1").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["items"].as_array().unwrap().iter().filter_map(|r| r["qname"].as_str()).collect();
    assert_eq!(names, vec!["trial.example"], "{v}");
    let (st, t) = get(&s.c, "/logs/totals?would_block=trial-b&profile=p1").await;
    assert_eq!(st, StatusCode::OK, "{t}");
    assert_eq!((t["total"].as_u64(), t["by_decision"]["allow"].as_u64()), (Some(1), Some(1)), "{t}");
    let (_, t) = get(&s.c, "/logs/totals").await;
    assert_eq!(t["total"], 3, "{t}");
    assert_eq!(t["by_decision"]["block"], 1);
    assert_eq!(t["by_decision"]["servfail"], 0, "every decision is present");
    assert_eq!(t["complete"], true);
    let (st, _) = get(&s.c, "/logs/totals?decision=maybe").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// A-26: a temporary allow asked for from core lifts a logged block. Core refuses what the edge
/// would refuse or revoke (not a block, bypass off, too long), answers a record's live grant
/// again rather than making a second, lists a grant in the edge's object until the edge reports
/// it (made or refused, in `applied.grants` or as the allow's record), and a revoked grant leaves
/// the list for the revoke list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_is_asked_for_from_a_logged_block() {
    use common::edge::{heartbeat, hello, send};
    let s = common::logs::Setup::new(None).await;
    let now = jiff::Timestamp::now();
    let mut lines = Vec::new();
    for (seq, name) in [(1, "ads.example"), (2, "tracker.example"), (3, "x.ads.example"), (4, "y.ads.example")] {
        let mut b = s.block("b1", seq, now, name, "ads.example");
        b["reason"]["block_id"] = json!(format!("blk{seq}"));
        lines.push(b);
    }
    lines.push(s.q("b1", 5, now, "ok.example", "allow", json!({"step": 6})));
    s.post(lines).await;
    let (_, logs) = get(&s.c, "/logs?profile=p1&limit=10").await;
    let id_of = |name: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let grant = |record: String, duration_s: u64| {
        let c = &s.c;
        let edge = s.edge.id.clone();
        async move {
            let r = ui(c, Method::POST, &format!("/edges/{edge}/allows"))
                .json(&json!({"record": record, "duration_s": duration_s}))
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    // p1 doesn't permit temporary allows (bypass is off by default).
    let (st, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    common::bundles::put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
               "ttl": {"min": 30, "max": 120}, "temporary_allows": {"self_service": true, "max_duration": "1h"}}),
    )
    .await;
    let (st, v) = grant(id_of("ok.example"), 600).await;
    assert_eq!((st, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("not_a_block")), "{v}");
    let (st, v) = grant(id_of("ads.example"), 7200).await;
    assert_eq!((st, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("too_long")), "{v}");
    let (st, _) = grant(id_of("ads.example"), 30).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["created"], true);
    let g1 = v["grant"].clone();
    assert_eq!(g1["state"], "requested");
    assert_eq!(g1["target"], "ads.example");
    assert_eq!(g1["source_addr"], "192.0.2.10");
    assert_eq!(g1["device"], "tablet");
    assert_eq!(g1["block_id"], "blk1");
    let g1 = g1["id"].as_str().unwrap().to_string();
    assert!(g1.starts_with("g-") && g1.len() == 14, "{g1}");
    // Asked again: the same grant.
    let (_, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!((v["created"].clone(), v["grant"]["id"].clone()), (json!(false), json!(g1)));
    // The edge's object lists it.
    let c = &s.c;
    let edge = s.edge.id.clone();
    let object = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = c
            .state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT body_json FROM edge_manifests WHERE manifest_id = ?1",
                    [cur],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let listed = |o: &Value| -> Vec<String> {
        o["requests"]["granted_allows"]
            .as_array()
            .map(|a| a.iter().map(|g| g["id"].as_str().unwrap().to_string()).collect())
            .unwrap_or_default()
    };
    until("the grant listed", || async { listed(&object().await) == vec![g1.clone()] }).await;
    let o = object().await;
    assert_eq!(o["requests"]["granted_allows"][0]["target"], "ads.example");
    assert_eq!(o["requests"]["granted_allows"][0]["profile"], "p1");
    // A second grant, then the edge reports the first made and the second refused.
    let (_, v) = grant(id_of("tracker.example"), 600).await;
    let g2 = v["grant"]["id"].as_str().unwrap().to_string();
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"grants": {g1.clone(): "made", g2.clone(): "max_active"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let edge_id = s.edge.id.as_str();
    let state = |id: String| async move {
        let (_, v) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id.as_str())
            .cloned()
            .unwrap()
    };
    until("the reports stored", || async {
        state(g2.clone()).await["state"] == "refused"
    })
    .await;
    assert_eq!(state(g1.clone()).await["state"], "made");
    assert_eq!(state(g2.clone()).await["refusal"], "max_active");
    assert!(state(g1.clone()).await["reported_at"].is_string());
    until("the object lists none", || async { listed(&object().await).is_empty() }).await;
    // A grant the edge reports by its allow record alone.
    let (_, v) = grant(id_of("x.ads.example"), 600).await;
    let g3 = v["grant"]["id"].as_str().unwrap().to_string();
    let exp = picket_api::time::format_micros(&(jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10)));
    s.post(vec![json!({"t": "allow", "ts": common::logs::ts(jiff::Timestamp::now()), "boot": "b1", "seq": 6,
        "action": "created", "allow_id": g3, "source_addr": "192.0.2.10", "device": "tablet", "kind": "dns",
        "target": "x.ads.example", "expires_at": exp, "via": "core"})])
        .await;
    until("made by its record", || async { state(g3.clone()).await["state"] == "made" }).await;
    let (_, ta) = get(c, "/temp-allows?state=active").await;
    assert!(ta["items"].as_array().unwrap().iter().any(|a| a["allow_id"] == g3.as_str()), "{ta}");
    // A grant revoked before the edge reports it: off the list, onto the revoke list.
    let (_, v) = grant(id_of("y.ads.example"), 600).await;
    let g4 = v["grant"]["id"].as_str().unwrap().to_string();
    let r = ui(c, Method::POST, &format!("/edges/{}/allows/{g4}/revoke", s.edge.id))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(state(g4.clone()).await["state"], "revoked");
    until("revoked, not granted", || async {
        let o = object().await;
        listed(&o).is_empty() && o["requests"]["revoked_allows"]["allows"] == json!([g4.clone()])
    })
    .await;
    let (_, v) = get(c, "/allow-grants?state=requested").await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
    let (_, v) = get(c, &format!("/allow-grants?record={}", enc(&id_of("ads.example")))).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
}

/// A-26: a grant revoked while its edge is offline stays revoked once the revoke's
/// temporary-allow row goes with retention (72 h after the edge acknowledged the revoke list,
/// while the grant runs for days more): the grant stores the revoke, so the edge's object never
/// lists it again. Deleting the edge deletes its grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_grant_stays_revoked_past_temp_allow_retention() {
    use common::edge::{heartbeat, hello, send};
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();
    let mut b = s.block("b1", 1, time.now(), "ads.example", "ads.example");
    b["reason"]["block_id"] = json!("blk1");
    s.post(vec![b]).await;
    let (_, logs) = get(c, "/logs?profile=p1&limit=10").await;
    let record = logs["items"][0]["id"].as_str().expect("the block's record").to_string();
    let bypass = |max: &str| {
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
               "ttl": {"min": 30, "max": 120}, "temporary_allows": {"self_service": true, "max_duration": max}})
    };
    common::bundles::put_entity(c, "profiles", "p1", bypass("7d")).await;
    let r = ui(c, Method::POST, &format!("/edges/{edge}/allows"))
        .json(&json!({"record": record, "duration_s": 7 * 24 * 3600}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let g = r.json::<Value>().await.unwrap()["grant"]["id"].as_str().unwrap().to_string();
    let object = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = s
            .scalar_core(&format!("SELECT body_json FROM edge_manifests WHERE manifest_id = '{cur}'"))
            .await;
        (cur, serde_json::from_str::<Value>(&body).unwrap())
    };
    let listed = |o: &Value| o["requests"]["granted_allows"].as_array().map_or(0, Vec::len);
    until("the grant listed", || async { listed(&object().await.1) == 1 }).await;
    // Revoked while the edge is offline (it has no session).
    let r = ui(c, Method::POST, &format!("/edges/{edge}/allows/{g}/revoke"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let request_id = r.json::<Value>().await.unwrap()["request_id"].as_str().unwrap().to_string();
    until("revoked, not granted", || async {
        let (_, o) = object().await;
        listed(&o) == 0 && o["requests"]["revoked_allows"]["allows"] == json!([g.clone()])
    })
    .await;
    // The edge comes back and applies the revoke list (it never knew the grant's allow).
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": request_id});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the revoke acknowledged", || async {
        s.scalar_core::<i64>("SELECT count(*) FROM temp_allows WHERE revoke_acked_at IS NOT NULL")
            .await
            == 1
    })
    .await;
    // Past temporary-allow retention: the revoke's row goes, the grant (days left) stays. The
    // wall clock steps: UI sessions and timers run on the monotonic one.
    time.step_wall(jiff::SignedDuration::from_hours(73));
    common::logs::run_retention(c).await;
    assert_eq!(s.scalar_core::<i64>("SELECT count(*) FROM temp_allows").await, 0, "the revoke's row went");
    assert_eq!(s.scalar_core::<i64>("SELECT count(*) FROM edge_grants").await, 1, "the grant is kept");
    // A change re-renders the edge's object: the grant stays off it.
    let (before, _) = object().await;
    common::bundles::put_entity(c, "profiles", "p1", bypass("6d")).await;
    until("the object re-rendered", || async { object().await.0 != before }).await;
    let (_, o) = object().await;
    assert_eq!(listed(&o), 0, "a revoked grant never comes back: {}", o["requests"]["granted_allows"]);
    let (_, v) = get(c, &format!("/allow-grants?edge={edge}")).await;
    assert_eq!(v["items"][0]["id"], g.as_str(), "{v}");
    assert_eq!(v["items"][0]["state"], "revoked", "{v}");
    // Deleting the edge deletes its grants: an edge added later under its id gets none.
    drop(ws);
    let r = ui(c, Method::DELETE, &format!("/edges/{edge}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(s.scalar_core::<i64>("SELECT count(*) FROM edge_grants").await, 0);
    let (_, v) = get(c, "/allow-grants").await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
}

/// #249: host swap series carry host scope, split disk vs. zram lines, report size limits when
/// non-zero, and older heartbeats without swap fields omit them rather than reporting zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_swap_series_have_host_scope_and_split_backings() {
    use common::edge::{heartbeat, hello};
    let c = core().await;
    let edge = FakeEdge::registered(&c, "ucg").await;
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["host"] = json!({
        "mem_total": 3_000_000_000u64,
        "swap_disk_size": 2_000_000_000u64,
        "swap_disk_used": 1_100_000_000u64,
        "swap_zram_size": 1_500_000_000u64,
        "swap_zram_used": 0u64,
        "zram_mem_used": 12_288u64,
    });
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;

    let query = || async {
        get(
            &c,
            &format!(
                "/metrics?series=host_swap_size,host_swap_used,host_zram_mem_used,core_host_swap_size,core_host_swap_used,core_host_zram_mem_used&window=1h&edge={}",
                edge.id
            ),
        )
        .await
    };
    until("the swap heartbeat stored", || async {
        let (_, chart) = query().await;
        chart["series"]
            .as_array()
            .is_some_and(|s| s.iter().any(|l| l["name"] == "host_swap_used"))
    })
    .await;

    let (st, chart) = query().await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    for name in [
        "host_swap_size",
        "host_swap_used",
        "host_zram_mem_used",
        "core_host_swap_size",
        "core_host_swap_used",
        "core_host_zram_mem_used",
    ] {
        assert_eq!(chart["scopes"][name], "host", "scope for {name}: {chart}");
    }
    let series = chart["series"].as_array().unwrap();
    let has_line = |name: &str, backing: Option<&str>| {
        series.iter().any(|l| {
            l["name"] == name
                && match backing {
                    Some(b) => l["labels"]["backing"] == b,
                    None => l["labels"].as_object().is_some_and(serde_json::Map::is_empty),
                }
        })
    };
    assert!(has_line("host_swap_size", Some("disk")), "{chart}");
    assert!(has_line("host_swap_size", Some("zram")), "{chart}");
    assert!(has_line("host_swap_used", Some("disk")), "{chart}");
    assert!(has_line("host_swap_used", Some("zram")), "{chart}");
    assert!(has_line("host_zram_mem_used", None), "{chart}");

    let limits: Vec<&Value> = chart["boundaries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["series"] == "host_swap_used" && b["kind"] == "limit")
        .collect();
    assert_eq!(limits.len(), 2, "{limits:?}");
    assert!(
        limits
            .iter()
            .any(|b| b["label"] == "Disk swap size" && b["value"] == 2_000_000_000.0),
        "{limits:?}"
    );
    assert!(
        limits
            .iter()
            .any(|b| b["label"] == "Zram swap size" && b["value"] == 1_500_000_000.0),
        "{limits:?}"
    );

    // An older edge that omits swap fields produces no swap points or swap limit boundaries.
    let older = FakeEdge::registered(&c, "legacy").await;
    let (mut ws2, _) = older.session(hello("b1")).await;
    let mut hb2 = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb2["host"] = json!({"mem_total": 1_000_000_000u64});
    common::edge::send(&mut ws2, json!({"type": "heartbeat", "data": hb2})).await;
    until("legacy heartbeat stored", || async {
        let (_, ch) = get(&c, &format!("/metrics?series=host_mem_size&window=1h&edge={}", older.id)).await;
        ch["series"].as_array().is_some_and(|s| !s.is_empty())
    })
    .await;
    let (st, ch) = get(
        &c,
        &format!(
            "/metrics?series=host_swap_size,host_swap_used,host_zram_mem_used&window=1h&edge={}",
            older.id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch}");
    assert!(ch["series"].as_array().unwrap().is_empty(), "{ch}");
    assert!(ch["boundaries"].as_array().unwrap().is_empty(), "{ch}");
}
