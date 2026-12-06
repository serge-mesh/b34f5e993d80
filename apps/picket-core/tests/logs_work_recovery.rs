//! Log analysis work across stops and failures (README §2 Restarts, "a bad item never stalls the
//! receiver"; core.md §6, §9): a prune never takes a live partition's progress, the progress of
//! hours past the window goes, trial results survive an interrupted partial trial, the evidence
//! budget holds after a rolled-back eviction, and a record that keeps failing is skipped after its
//! attempts.

use crate::common;
use common::bundles::{build, manual_feed, put_entity, save};
use common::logs::Setup;
use jiff::Timestamp;
use picket_core::logs::analysis::{self, FailPoint};
use picket_core::logs::partition::partition_file_name;
use serde_json::{Value, json};

fn core_db() -> rusqlite::Connection {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    picket_core::db::schema::create(&mut db, &picket_core::db::schema::CORE).unwrap();
    db
}

/// The progress of an hour whose partition the prune didn't see (a file made right after its
/// listing, whose first batch committed before the prune's write) is kept: the hour is inside
/// the retention window, so its records are never analysed twice (README §2 Restarts).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prune_never_takes_the_progress_of_a_live_partition() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![
        s.block("b-1", 1, now, "ads.example", "ads.example"),
        s.block("b-1", 2, now, "x.ads.example", "ads.example"),
    ])
    .await;
    s.drain().await;
    let key = picket_core::alerts::category_blocked_key("tablet", "ads.example");
    let before = s.alert(&key).await.unwrap()["count"].clone();
    let hits_before = s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await;
    // The hour's file isn't there while the prune runs.
    let dir = s.c.state.data_dir.join("logs");
    let f = dir.join(partition_file_name(&now));
    let hidden = dir.join("hidden.tmp");
    std::fs::rename(&f, &hidden).unwrap();
    analysis::prune_progress(&s.c.state).await.unwrap();
    std::fs::rename(&hidden, &f).unwrap();
    assert_eq!(s.drain().await, 0, "nothing is analysed again");
    assert_eq!(s.alert(&key).await.unwrap()["count"], before);
    assert_eq!(
        s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await,
        hits_before
    );
}

/// Progress of an hour past the retention window with no partition left goes (and so does a
/// deleted partition's, with the partition itself).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_of_hours_past_the_window_goes() {
    let s = Setup::new(None).await;
    let old = "2020-01-01T00";
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO log_progress(hour, kind, value) VALUES (?1, 'analysis', 7)",
                [old],
            )?;
            c.execute(
                "INSERT INTO trial_pending(hour, rowid_, bundle) VALUES (?1, 1, 'x')",
                [old],
            )?;
            c.execute("INSERT INTO retro_progress(hour, seen) VALUES (?1, 3)", [old])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    analysis::prune_progress(&s.c.state).await.unwrap();
    for t in ["log_progress", "trial_pending", "retro_progress"] {
        assert_eq!(
            s.scalar_core::<i64>(&format!("SELECT count(*) FROM {t} WHERE hour = '{old}'"))
                .await,
            0,
            "{t}"
        );
    }
}

/// A record checked against one trial bundle before a stop (its would-block stored, another
/// bundle still without a head) keeps that result after the bundle's head changes, and counts it
/// once (core.md §6: each record is checked once; README §2 Restarts).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_partial_trial_preserves_completed_results_and_metrics() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-new", json!({"category": "security"})).await;
    put_entity(
        &s.c,
        "bundles",
        "trial-new",
        json!({"id": "trial-new", "name": "trial-new", "feeds": [{"feed": "f-new"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b", "trial-new"]}),
    )
    .await;
    s.without_head("trial-new").await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.q(
        "partial-restart",
        1,
        now,
        "trial.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.c.state.analysis.fail_at(FailPoint::AnalysisBeforeEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-b'"
        ),
        1
    );
    assert!(
        s.part::<Option<String>>(now, "SELECT trial_check FROM events WHERE seq = 1")
            .is_none()
    );
    save(&s.c, "f-trial", "||different.example^\n").await;
    build(&s.c, "trial-b").await.unwrap();
    s.drain().await;
    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-b'"
        ),
        1
    );
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-b\"")
            .await,
        1.0,
        "the persisted would-block is counted on restart"
    );
}

/// A pending record whose retry stored its would-block but stopped before its core.db commit
/// keeps that result when the bundle's head changes before the next retry, and counts it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_trial_retry_preserves_first_checked_head() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-new", json!({"category": "security"})).await;
    put_entity(
        &s.c,
        "bundles",
        "trial-new",
        json!({"id": "trial-new", "name": "trial-new", "feeds": [{"feed": "f-new"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-new"]}),
    )
    .await;
    s.without_head("trial-new").await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.q(
        "retry-first",
        1,
        now,
        "new.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    save(&s.c, "f-new", "||new.example^\n").await;
    build(&s.c, "trial-new").await.unwrap();
    // The pending row's transaction fails once, after the partition's result is written: the
    // same seam as a stop.
    s.c.state
        .db
        .write(|c| {
            c.execute_batch(
                "CREATE TRIGGER stop_pending BEFORE DELETE ON trial_pending BEGIN SELECT RAISE(FAIL, 'review stop'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(picket_core::logs::trial::retry_pending(&s.c.state).await.is_err());
    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-new'"
        ),
        1
    );
    s.c.state
        .db
        .write(|c| {
            c.execute_batch("DROP TRIGGER stop_pending;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // The hour backed off after its failure; its wait passes.
    s.c.state.analysis.end_backoffs();
    save(&s.c, "f-new", "||other.example^\n").await;
    build(&s.c, "trial-new").await.unwrap();
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-new\"")
            .await,
        1.0,
        "the retry reuses the stored result"
    );
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        0
    );
}

/// A copy whose transaction rolls back gives back nothing it evicted: the budget never counts
/// less than what is stored (core.md §9 `alerts.evidence_total_mib`).
#[test]
fn evidence_budget_still_holds_after_an_eviction_is_rolled_back() {
    use picket_core::logs::{evidence::Capture, record::Rec};
    let mut db = core_db();
    for id in [1, 2] {
        db.execute(
            "INSERT INTO alerts(id, type, severity, kind, dedupe_key, title, details_json, first_seen, last_seen, count, state)
             VALUES (?1, 'security', 'warning', 'category_blocked', ?2, 'test', '{}', 't', 't', 1, 'open')",
            rusqlite::params![id, format!("a{id}")],
        )
        .unwrap();
        db.execute(
            "INSERT INTO alert_evidence_rules(alert_id, rule_json, created_at, domain) VALUES (?1, '{}', 't', 'x.example')",
            [id],
        )
        .unwrap();
    }
    let cap = Capture::default();
    let total = 20_000;
    let rec = |seq, padding: usize| Rec {
        edge: "e".into(),
        boot: "b".into(),
        seq,
        ts: format!("2026-11-24T00:00:0{seq}Z"),
        qname: "x.example".into(),
        client_ip: "192.0.2.1".into(),
        versions_json: "{}".into(),
        lookups_json: Some(
            serde_json::to_string(&json!(
                (0..4)
                    .map(|i| json!({"provider": format!("p{i}"), "verdict": "clean",
                                "detail": {"padding": "x".repeat(padding / 4)}}))
                    .collect::<Vec<_>>()
            ))
            .unwrap(),
        ),
        ..Rec::default()
    };
    for r in [rec(1, 0), rec(2, 10_000)] {
        let tx = db.transaction().unwrap();
        let c = cap.copy_in(&tx, 1, &r, 2, total).unwrap();
        assert!(c.copied);
        tx.commit().unwrap();
        cap.release(c.freed);
    }
    {
        // A failed transaction restores the large second copy it evicted.
        let tx = db.transaction().unwrap();
        let c = cap.copy_in(&tx, 1, &rec(3, 0), 2, total).unwrap();
        assert!(c.copied);
        assert!(c.freed > 10_000, "the large copy was evicted: {c:?}");
        tx.rollback().unwrap();
    }
    let stored = Capture::default().recount(&db).unwrap();
    assert!(
        cap.used() >= stored,
        "tracked {} < stored {stored} after a rollback",
        cap.used()
    );
    let tx = db.transaction().unwrap();
    let c = cap.copy_in(&tx, 2, &rec(4, 14_000), 2, total).unwrap();
    tx.commit().unwrap();
    cap.release(c.freed);
    let actual = Capture::default().recount(&db).unwrap();
    assert!(actual <= total, "stored {actual} > budget {total}");
}

/// A record whose retro-match keeps failing is skipped and counted after its attempts; the
/// hour's other records are matched (README §2: a bad item never stalls the receiver).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_failing_retro_match_is_skipped_after_its_attempts() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    s.post(vec![
        s.q("b-p", 1, then, "a.later.example", "allow", Value::Null),
        s.q("b-p", 2, then, "bad.later.example", "allow", Value::Null),
        s.q("b-p", 3, then, "c.later.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||198.51.100.7^\n||later.example^\n",
    )
    .await;
    s.c.state.analysis.poison_in("retro", Some("bad.later.example"));
    let mut failures = 0;
    let mut hits = 0;
    for _ in 0..10 {
        match analysis::drain_retro(&s.c.state).await {
            Ok(n) => {
                hits += n;
                break;
            }
            Err(_) => failures += 1,
        }
    }
    assert_eq!(failures, picket_core::logs::analysis::MAX_ATTEMPTS as usize - 1);
    assert_eq!(hits, 2, "the other records are matched");
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"retro\"").await,
        1.0
    );
    assert_eq!(s.metric_total("queue_dropped", "\"queue\":\"retro_match\"").await, 1.0);
}

/// A record whose effects keep failing inside the analysis transaction is skipped and counted
/// after its attempts; the batch's other records get theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_whose_effects_keep_failing_is_skipped() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![
        s.block("b-e", 1, now, "ads.example", "ads.example"),
        s.block("b-e", 2, now, "x.tracker.example", "tracker.example"),
    ])
    .await;
    s.c.state.analysis.poison_in("effects", Some("x.tracker.example"));
    let mut failures = 0;
    for _ in 0..10 {
        match analysis::drain(&s.c.state).await {
            Ok(_) => break,
            Err(_) => failures += 1,
        }
    }
    assert_eq!(failures, picket_core::logs::analysis::MAX_ATTEMPTS as usize - 1);
    let ads = picket_core::alerts::category_blocked_key("tablet", "ads.example");
    assert_eq!(s.alert(&ads).await.unwrap()["count"], 1, "counted once");
    let trk = picket_core::alerts::category_blocked_key("tablet", "x.tracker.example");
    assert!(
        s.alert(&trk).await.is_none(),
        "the failing record's effects are skipped"
    );
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"analysis\"").await,
        1.0
    );
    assert_eq!(s.drain().await, 0, "the batch is done");
}
