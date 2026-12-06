//! A lookup provider's status follows core.db at once, Test now tests the committed config, and a
//! provider's save clears its cached verdicts only when asked (core.md §7).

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

/// Waits until the lookups runtime has loaded what was committed (`loaded` holds of its model):
/// a reload still pending would otherwise read a later direct write to core.db.
async fn runtime_loaded(c: &Core, loaded: impl Fn(&picket_core::config::Model) -> bool) {
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while !loaded(&c.state.lookups.model()) {
        assert!(tokio::time::Instant::now() < until, "the lookups runtime never loaded the commit");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn http_json(id: &str) -> Value {
    json!({"id": id, "name": id, "module": "http_json",
        "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}})
}

/// C1 (api.md §7 `lookup-providers/{id}/status`): the status reports what core.db holds, not the
/// runtime's model, which follows a commit only after its reload: a provider just created shows
/// at once, and so does the generation a flush just moved on. A provider written to core.db that
/// the runtime never reloaded (no publish) still shows, deterministically.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_provider_status_follows_core_db_at_once() {
    let c = core().await;
    let r = ui(&c, Method::POST, "/lookup-providers")
        .json(&http_json("p1"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let (st, s) = get(&c, "/lookup-providers/p1/status").await;
    assert_eq!(st, StatusCode::OK, "right after the create: {s}");
    assert_eq!(s["provider"], "p1");
    let db_gen = |c: &Core| {
        let db = c.state.db.clone();
        async move {
            db.read(|c| {
                Ok::<String, anyhow::Error>(c.query_row(
                    "SELECT cache_generation FROM lookup_providers WHERE id = 'p1'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(s["cache_generation"], json!(db_gen(&c).await));
    let r = ui(&c, Method::POST, "/lookup-providers/p1/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let flushed: Value = r.json().await.unwrap();
    let (_, s) = get(&c, "/lookup-providers/p1/status").await;
    assert_eq!(
        s["cache_generation"], flushed["cache_generation"],
        "right after the flush"
    );
    // Written to core.db without a publish: the runtime never sees it, the status does.
    let want = flushed["cache_generation"].as_str().unwrap_or_default().to_string();
    runtime_loaded(&c, |m| m.lookup_providers.get("p1").is_some_and(|p| p.cache_generation == want)).await;
    // No reload runs until the checks below are done: one still pending would read the write.
    let held = c.state.lookups.hold_reloads().await;
    c.state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            let mut def: picket_core::config::model::LookupProviderDef =
                serde_json::from_value(http_json("p2"))?;
            def.cache_generation = "00000000000000aa".into();
            picket_core::config::store::write_provider(&tx, &def)?;
            tx.execute(
                "UPDATE lookup_providers SET cache_generation = '00000000000000bb' WHERE id = 'p1'",
                [],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(!c.state.lookups.model().lookup_providers.contains_key("p2"));
    let (st, s) = get(&c, "/lookup-providers/p2/status").await;
    assert_eq!(st, StatusCode::OK, "{s}");
    assert_eq!(s["cache_generation"], "00000000000000aa");
    assert_eq!(s["calls"], 0, "no client yet: its counters read 0");
    let (_, s) = get(&c, "/lookup-providers/p1/status").await;
    assert_eq!(s["cache_generation"], "00000000000000bb");
    let (st, _) = get(&c, "/lookup-providers/nope/status").await;
    drop(held);
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// Review Q5 (api.md §7 `lookup-providers/{id}/test`; providers.md §4 Self-tests): Test now
/// tests the committed config, as the status reads it: right after a create it waits for the
/// runtime's reload rather than answering 404, and a provider the runtime can't reach (here
/// written to core.db with no reload) is `409` "provider is being reloaded" after a bounded
/// wait, never a test of another config.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_now_tests_the_committed_config() {
    let c = core().await;
    // A module whose self-test always passes (no network).
    let module = picket_lookup::testkit::ScriptedModule::with_self_test(
        "http_json",
        picket_lookup::SelfTest {
            name: "malware.testcategory.example".into(),
            expect: picket_lookup::Expect::Block,
            cron: "0 0 1 1 *".into(),
        },
        |_cfg, _name, _n| {
            Box::pin(async {
                Ok(picket_lookup::Answer {
                    verdict: picket_lookup::Verdict::Block {
                        score: None,
                        reason: "malware".into(),
                    },
                    detail: None,
                })
            })
        },
    );
    let mut r = picket_lookup::Registry::builtin();
    r.insert(module);
    c.state.lookups.set_registry(&c.state, r).await;
    for i in 0..5 {
        let id = format!("t{i}");
        let r = ui(&c, Method::POST, "/lookup-providers")
            .json(&http_json(&id))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        let r = ui(&c, Method::POST, &format!("/lookup-providers/{id}/test"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        let st = r.status();
        let body: Value = r.json().await.unwrap();
        assert_eq!(st, StatusCode::OK, "right after the create: {body}");
        assert_eq!(body["trigger"], "manual", "{body}");
        assert_eq!(body["result"], "pass", "{body}");
    }
    runtime_loaded(&c, |m| m.lookup_providers.contains_key("t4")).await;
    let held = c.state.lookups.hold_reloads().await;
    c.state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            let def: picket_core::config::model::LookupProviderDef =
                serde_json::from_value(http_json("unseen"))?;
            picket_core::config::store::write_provider(&tx, &def)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let r = ui(&c, Method::POST, "/lookup-providers/unseen/test")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let body: Value = r.json().await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["message"], "provider is being reloaded", "{body}");
    drop(held);
    let r = ui(&c, Method::POST, "/lookup-providers/nope/test")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

/// #189: a lookup provider's save clears its cached verdicts only when it asks
/// (`clear_cached_verdicts=true`); left out (the form's unticked box) or `false`, a change to the
/// module config keeps them, so what the form shows is what the save does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_save_clears_cached_verdicts_only_when_asked() {
    let c = core().await;
    let r = ui(&c, Method::POST, "/lookup-providers")
        .json(&http_json("p1"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let generation = || async {
        let (st, s) = get(&c, "/lookup-providers/p1/status").await;
        assert_eq!(st, StatusCode::OK, "{s}");
        let g = s["cache_generation"].clone();
        assert!(g.is_string(), "{s}");
        g
    };
    let mut threshold = 6;
    let mut save = |query: &'static str| {
        let mut body = http_json("p1");
        body["config"]["verdict"]["block_if"] = json!(format!(">= {threshold}"));
        threshold -= 1;
        let req = ui(&c, Method::PUT, &format!("/lookup-providers/p1{query}")).json(&body);
        async move {
            let r = req.send().await.unwrap();
            assert!(r.status().is_success(), "{query}: {}", r.text().await.unwrap());
        }
    };
    let g0 = generation().await;
    assert!(g0.is_string(), "{g0}");
    save("").await;
    assert_eq!(generation().await, g0, "left out: the config change keeps the verdicts");
    save("?clear_cached_verdicts=false").await;
    assert_eq!(generation().await, g0, "false keeps them");
    save("?clear_cached_verdicts=true").await;
    assert_ne!(generation().await, g0, "true clears them");
}
