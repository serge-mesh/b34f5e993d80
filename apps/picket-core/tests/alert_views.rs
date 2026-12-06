//! Alerts as the UI shows them (core.md §9; api.md §7): evidence paging, coalesced and bounded
//! `alert` events, the kinds' delays and how each resolves, filtering by area, and alerts of a
//! deleted edge resolved.

use crate::common;
use common::views::{core, next_event};
use common::bundles::{get, ui};
use common::edge::FakeEdge;
use picket_core::config::{Actor, EntityKind, Op};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// C7 and review Q4 (api.md §7 cursor pagination; core.md §9 Evidence): `GET
/// alerts/{id}/evidence` pages its copies newest stored first, whatever their event times (a
/// backfill or an edge's late spool stores older records later); each page carries the answers
/// its copies reference; the first page also the answers no copy references, the counts and the
/// rule; `total` counts every copy as the page was read. A copy stored while paging comes first
/// on a fresh first page, never behind the cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alert_evidence_pages_its_copies() {
    let c = core().await;
    let a = c
        .state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "dnssec_bogus",
            picket_core::alerts::Severity::Critical,
            "dnssec_bogus:paged.example",
            "paged",
            json!({}),
        ))
        .await
        .unwrap();
    let id = a.id;
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            // Stored in seq order; event times in another order.
            for (i, sec) in [(0i64, 2), (1, 0), (2, 4), (3, 1), (4, 3)] {
                tx.execute(
                    "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e', 'b', ?2, ?3, ?4)",
                    rusqlite::params![
                        id,
                        i,
                        format!("2026-11-24T10:00:0{sec}.000000Z"),
                        json!({"seq": i, "answer_id": format!("ans{i}")}).to_string()
                    ],
                )?;
                tx.execute(
                    "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire) VALUES (?1, ?2, 'log', x'00')",
                    rusqlite::params![id, format!("ans{i}")],
                )?;
            }
            tx.execute(
                "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire) VALUES (?1, 'dnskey:x', 'validator', x'00')",
                [id],
            )?;
            tx.execute(
                "INSERT INTO alert_evidence_counts(alert_id, kind, key, count) VALUES (?1, 'name', 'paged.example', 5)",
                [id],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, p1) = get(&c, &format!("/alerts/{id}/evidence?limit=2")).await;
    assert_eq!(st, StatusCode::OK, "{p1}");
    let seqs = |p: &Value| -> Vec<i64> {
        p["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["seq"].as_i64().unwrap())
            .collect()
    };
    let answers = |p: &Value| -> Vec<String> {
        let mut v: Vec<String> = p["answers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["answer_id"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    assert_eq!(seqs(&p1), [4, 3]);
    assert_eq!(p1["total"], 5);
    assert_eq!(answers(&p1), ["ans3", "ans4", "dnskey:x"]);
    assert_eq!(p1["counts"]["name"]["paged.example"], 5);
    let cur = p1["next_cursor"].as_str().expect("more pages").to_string();
    let (_, p2) = get(&c, &format!("/alerts/{id}/evidence?limit=2&cursor={cur}")).await;
    assert_eq!(seqs(&p2), [2, 1]);
    assert_eq!(answers(&p2), ["ans1", "ans2"], "only this page's answers");
    assert_eq!(p2["counts"], json!({}), "the counts come with the first page");
    // A copy stored now with the oldest event time (a late spool) doesn't land behind the cursor.
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json)
                 VALUES (?1, 'e', 'b', 5, '2026-11-24T09:00:00.000000Z', ?2)",
                rusqlite::params![id, json!({"seq": 5}).to_string()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let cur = p2["next_cursor"].as_str().unwrap().to_string();
    let (_, p3) = get(&c, &format!("/alerts/{id}/evidence?limit=2&cursor={cur}")).await;
    assert_eq!(seqs(&p3), [0]);
    assert!(p3["next_cursor"].is_null());
    assert_eq!(p3["total"], 6, "exact as the page was read");
    let (_, fresh) = get(&c, &format!("/alerts/{id}/evidence?limit=2")).await;
    assert_eq!(seqs(&fresh), [5, 4], "the newest copy first");
    let (st, _) = get(&c, &format!("/alerts/{id}/evidence?cursor=!!")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = get(&c, &format!("/alerts/{id}/evidence?limit=0")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // The default page holds every copy of a small alert.
    let (_, all) = get(&c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(seqs(&all), [5, 4, 3, 2, 1, 0]);
    assert!(all["next_cursor"].is_null());
}

/// api.md §7, README §2 Bounded: a burst of alert changes (many raises, then a bulk delete of
/// them all) reaches the UI as coalesced `alert` events: at most one per second (plus the first,
/// sent at once), each listing at most 64 alerts once with their latest state, counting every
/// change; the delete's events name the deleted alerts with their kind. Before, each change was
/// its own event, and a bulk delete of thousands lagged every open socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_alert_changes_reaches_the_ui_coalesced_and_bounded() {
    use picket_core::alerts::{RaiseSpec, Severity};
    let c = core().await;
    let mut rx = c.state.events.subscribe();
    let started = tokio::time::Instant::now();
    const N: usize = 150;
    let mut ids = Vec::new();
    for i in 0..N {
        let spec = RaiseSpec::new(
            "feed_held",
            Severity::Warning,
            format!("feed_held:burst{i}"),
            "held",
            json!({}),
        )
        .feed(format!("burst{i}"));
        ids.push(c.state.alerts.raise(spec).await.unwrap().id);
    }
    assert_eq!(c.state.alerts.delete(ids.clone()).await.unwrap(), N);
    // Every change (N raises, N deletes) is counted by one event (another alert core raised
    // meanwhile would be counted too, so at least 2N), up to those naming the deleted alerts.
    let (mut events, mut changes, mut deleted) = (0u64, 0u64, std::collections::BTreeSet::new());
    let mut truncated = false;
    while changes < 2 * N as u64 || deleted.is_empty() {
        let ev = next_event(&mut rx, "alert").await;
        events += 1;
        changes += ev["changes"].as_u64().expect("changes");
        let listed = ev["alerts"].as_array().expect("alerts");
        assert!(listed.len() <= 64, "{ev}");
        truncated |= ev["alerts_truncated"] == json!(true);
        let mut seen = std::collections::BTreeSet::new();
        for a in listed {
            let id = a["id"].as_i64().unwrap();
            assert!(seen.insert(id), "each alert once: {ev}");
            if !ids.contains(&id) {
                continue;
            }
            assert_eq!(a["kind"], "feed_held", "{a}");
            if a["deleted"] == json!(true) {
                assert_eq!(a["state"], Value::Null, "{a}");
                deleted.insert(id);
            }
        }
    }
    assert!(truncated, "more than 64 changed alerts in one second");
    // One event per COALESCE_GAP (1 s) at most, plus the first: a rate bound, not a timing guess.
    let secs = started.elapsed().as_secs_f64();
    assert!(
        events as f64 <= secs + 2.0,
        "{events} alert events in {secs:.1} s for {} changes",
        2 * N
    );
}

/// #127 (ui/API-NEEDS A-9): `GET alert-kinds` lists every kind with whether a delay applies,
/// its default and effective value, and the level it fires at where it has one; `PUT settings`
/// refuses a delay for a kind whose raise never reads one, naming the kind.
#[tokio::test(flavor = "multi_thread")]
async fn alert_kinds_say_which_delays_apply_and_settings_refuse_the_rest() {
    let c = core().await;
    let (st, kinds) = get(&c, "/alert-kinds").await;
    assert_eq!(st, StatusCode::OK);
    let kinds = kinds.as_array().unwrap().clone();
    let by = |k: &str| kinds.iter().find(|v| v["kind"] == k).cloned().unwrap();
    assert_eq!(kinds.len(), picket_core::alerts::KINDS.len());
    let applicable: Vec<&str> = kinds
        .iter()
        .filter(|v| v["delay"]["applicable"] == true)
        .map(|v| v["kind"].as_str().unwrap())
        .collect();
    // #122 added `edge_secrets_unavailable` and #56 `edge_oom_killed` (raised at once by default).
    assert_eq!(applicable.len(), 27, "{applicable:?}");
    let off = by("edge_offline");
    assert_eq!(off["area"], "health");
    assert_eq!(off["type"], "operational");
    assert_eq!(off["delay"]["default_s"], 300);
    assert_eq!(off["delay"]["effective_s"], 300);
    assert_eq!(off["delay"]["overridden"], false);
    assert_eq!(off["delay"]["max_s"], 604_800);
    // A kind that defaults to "at once" still takes a delay.
    assert_eq!(by("edge_memory_low")["delay"]["applicable"], true);
    assert_eq!(by("edge_memory_low")["delay"]["default_s"], 0);
    let fw = by("edge_firmware_unsupported");
    assert_eq!(fw["delay"]["applicable"], false);
    assert!(fw["delay"]["default_s"].is_null());
    assert!(fw["delay"]["reason"].as_str().unwrap().contains("firmware"));
    // Boundaries: a fixed level with hysteresis, one from the disk's size, one from settings.
    let mem = &by("edge_memory_low")["boundary"];
    assert_eq!(mem["series"], "mem_available");
    assert_eq!(mem["direction"], "below");
    assert_eq!(mem["value"], 512.0 * 1024.0 * 1024.0);
    assert_eq!(mem["recovers_at"], 544.0 * 1024.0 * 1024.0);
    let disk = &by("core_disk_low")["boundary"];
    assert_eq!(disk["source"], "disk_size");
    assert!(disk["value"].as_f64().unwrap() >= 2.0 * 1024.0 * 1024.0 * 1024.0);
    assert_eq!(
        by("alert_evidence_full")["boundary"]["value"],
        128.0 * 1024.0 * 1024.0
    );
    assert!(by("feed_down")["boundary"].is_null());

    // An override shows as the effective value.
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"edge_offline": "10m", "edge_memory_low": "5m"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (_, kinds) = get(&c, "/alert-kinds").await;
    let off = kinds
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["kind"] == "edge_offline")
        .cloned()
        .unwrap();
    assert_eq!(off["delay"]["effective_s"], 600);
    assert_eq!(off["delay"]["overridden"], true);

    // A delay the kind's raise never reads is refused, naming the kind; nothing changes.
    for kind in ["edge_fw_repairs", "edge_firmware_unsupported", "release_invalid"] {
        let r = ui(&c, Method::PUT, "/settings")
            .json(&json!({"alerts": {"delays": {kind: "1h"}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{kind}");
        let body: Value = r.json().await.unwrap();
        assert!(body.to_string().contains(kind), "{kind}: {body}");
    }
    assert_eq!(
        c.state.settings().alerts.delays.len(),
        2,
        "the refused saves changed nothing"
    );
}

/// UI Investigate review (ui/API-NEEDS A-9): each kind says how its alerts resolve (an edge
/// condition by name, a condition core watches, a later event, or only by hand), whether it is
/// raised from query records and whether it keeps them as evidence; an alert carries its kind's
/// area, and `GET alerts?area=` lists the alerts of one area.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alert_kinds_say_how_they_resolve_and_alerts_filter_by_area() {
    use picket_core::alerts::{RaiseSpec, Severity};
    let c = core().await;
    let (_, kinds) = get(&c, "/alert-kinds").await;
    let kinds = kinds.as_array().unwrap().clone();
    let by = |k: &str| kinds.iter().find(|v| v["kind"] == k).cloned().unwrap();
    let up = by("edge_upstream_down");
    assert_eq!(up["resolves"]["how"], "condition");
    assert_eq!(up["resolves"]["condition"], "upstream_down");
    assert_eq!(up["from_query_records"], false);
    let off = by("edge_offline");
    assert_eq!(off["resolves"]["how"], "condition");
    assert!(off["resolves"]["condition"].is_null(), "core watches it: {off}");
    let build = by("bundle_build_failed");
    assert_eq!(build["resolves"]["how"], "event");
    assert!(build["resolves"]["when"].as_str().unwrap().contains("build"));
    let blocked = by("category_blocked");
    assert_eq!(blocked["resolves"]["how"], "by_hand");
    assert!(blocked["resolves"]["when"].is_null());
    assert_eq!(blocked["from_query_records"], true);
    assert_eq!(blocked["keeps_evidence"], true);
    let cold = by("bundle_cold_share");
    assert_eq!(cold["from_query_records"], true);
    assert_eq!(cold["keeps_evidence"], false);
    assert_eq!(by("wire_mismatch")["keeps_evidence"], true);
    let evidence: Vec<&str> = kinds
        .iter()
        .filter(|k| k["keeps_evidence"] == true)
        .map(|k| k["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        evidence,
        [
            "dnssec_bogus",
            "upstream_disagrees",
            "category_answered",
            "category_blocked",
            "wire_mismatch",
            "transition_false_block",
            "transition_false_allow",
        ]
    );
    for k in &kinds {
        assert!(["traffic", "lists", "health"].contains(&k["area"].as_str().unwrap()), "{k}");
        assert!(["condition", "event", "by_hand"].contains(&k["resolves"]["how"].as_str().unwrap()), "{k}");
    }

    for (kind, key) in [
        ("category_blocked", "category_blocked:tv:ads.example"),
        ("broad_allow", "broad_allow:b1:example"),
        ("edge_offline", "edge_offline:e9"),
        // A kind no longer in the catalogue (stored by an older release): a health alert.
        ("retired_kind", "retired_kind:x"),
    ] {
        c.state
            .alerts
            .raise(RaiseSpec::new(kind, Severity::Warning, key, kind, json!({})))
            .await
            .unwrap();
    }
    let kinds_of = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["kind"].as_str().unwrap().to_string())
            .collect()
    };
    let (st, all) = get(&c, "/alerts").await;
    assert_eq!(st, StatusCode::OK, "{all}");
    for a in all["items"].as_array().unwrap() {
        let area = match a["kind"].as_str().unwrap() {
            "retired_kind" => json!("health"),
            kind => by(kind)["area"].clone(),
        };
        assert_eq!(a["area"], area, "{a}");
    }
    let (_, v) = get(&c, "/alerts?area=traffic").await;
    assert_eq!(kinds_of(&v), ["category_blocked"], "{v}");
    let (_, v) = get(&c, "/alerts?area=lists").await;
    assert_eq!(kinds_of(&v), ["broad_allow"], "{v}");
    let (_, v) = get(&c, "/alerts?area=health&state=open").await;
    let mut health = kinds_of(&v);
    health.sort();
    assert_eq!(health, ["edge_offline", "retired_kind"], "{v}");
    assert!(
        v["items"].as_array().unwrap().iter().all(|a| a["area"] == "health"),
        "{v}"
    );
    let (st, _) = get(&c, "/alerts?area=system").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// Review of #160/#186 (`edges::status::watch_once`): once an edge is deleted, its open alerts
/// that core resolves itself (`edge_offline`, `lanca_listener_other_root`) are resolved by the
/// watcher's next round, since no check of the edge runs again. One raised from its query records
/// (about a name, naming the edge it came from) and one only an admin resolves stay open, and so
/// do another edge's.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_edges_alerts_that_core_resolves_are_resolved() {
    use picket_core::alerts::kinds::{Records, Resolves};
    use picket_core::alerts::{AlertState, RaiseSpec, Severity};
    let c = core().await;
    let g = FakeEdge::registered(&c, "gone").await.id;
    let k = FakeEdge::registered(&c, "kept").await.id;
    let by_hand = picket_core::alerts::KINDS
        .iter()
        .find(|d| d.resolves == Resolves::ByHand && d.records == Records::NotRaised)
        .unwrap()
        .kind;
    let resolved = [
        ("edge_offline", format!("edge_offline:{g}"), &g),
        ("lanca_listener_other_root", format!("lanca_listener_other_root:{g}"), &g),
    ];
    let open = [
        ("category_blocked", "category_blocked:tv:ads.example".to_string(), &g),
        (by_hand, format!("{by_hand}:{g}"), &g),
        // Not one the watcher evaluates for an edge reporting no conditions.
        ("edge_upstream_down", format!("edge_upstream_down:{k}"), &k),
    ];
    for (kind, key, edge) in resolved.iter().chain(&open) {
        let spec = RaiseSpec::new(kind, Severity::Warning, key.clone(), *kind, json!({})).edge(edge.as_str());
        c.state.alerts.raise(spec).await.unwrap();
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(g.clone()), Actor::cli(), None)
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    for (_, key, _) in &resolved {
        let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
        assert_eq!(a.state, AlertState::Resolved, "{key}");
        let (_, history, _) = c.state.alerts.get(a.id).await.unwrap();
        assert_eq!(
            history.last().unwrap().detail,
            Some(json!({"edge_deleted": true})),
            "{key}"
        );
    }
    for (_, key, _) in &open {
        let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
        assert_eq!(a.state, AlertState::Open, "{key}");
    }
}
