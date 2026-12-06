//! The bounds of log analysis and retro-match work (README §2 Bounded; core.md §6, §10): replay
//! admits exactly the compiler's patterns within its LRU and pattern budgets, retro-match caps its
//! patterns and steps and counts every match and omission, the trial retry reads no waiting rows,
//! and the metric outbox is bounded.

use crate::common;
use common::bundles::{build, manual_feed, put_entity, save};
use common::logs::Setup;
use jiff::Timestamp;
use picket_core::logs::analysis::{self};
use serde_json::{Value, json};

fn adblock_rule(line: &str) -> picket_rules::Rule {
    match picket_rules::classify::classify_adblock_line(line, false) {
        picket_rules::classify::Line::Items(items) => items
            .into_iter()
            .find_map(|x| match x {
                picket_rules::classify::Item::Rule(r) => Some(r),
                _ => None,
            })
            .unwrap(),
        _ => panic!("rule rejected: {line}"),
    }
}

/// A synchronised clock (README §2 Clocks: the outbox ages its rows only by one).
fn synced() -> picket_core::clock::Clock {
    let c = picket_core::clock::Clock::default();
    c.pin(true);
    c
}

fn core_db() -> rusqlite::Connection {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    picket_core::db::schema::create(&mut db, &picket_core::db::schema::CORE).unwrap();
    db
}

/// An entry store in which run `run` added `lines` to feed `feed`, in that order.
fn entries_of(db: &rusqlite::Connection, feed: &str, run: u64, lines: &[String]) -> picket_core::entries::Entries {
    use picket_core::feeds::testkit;
    let entries = testkit::memory(db).unwrap();
    let first = picket_core::store::record::RunRef { id: run, at: 0 };
    let recs = lines
        .iter()
        .enumerate()
        .map(|(i, raw)| testkit::rule(i as u64 + 1, &adblock_rule(raw), raw, first))
        .collect();
    testkit::seed(db, entries.registry(), feed, Some(run), recs).unwrap();
    entries
}

/// Replay admits exactly the patterns the compiler admitted (bundles.md §2 Determinism): block
/// patterns that fill the pattern budget push a later block pattern past it, so the compiled
/// bundle (and its reference matcher) doesn't block that name; the trial check's replay must not
/// block it either. (Exceptions are admitted before every block pattern, #153 §6.7, so it is a
/// block pattern that the budget drops.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_drops_the_patterns_the_compiler_dropped() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-big", json!({"category": "security"})).await;
    let mut text = String::new();
    for i in 0..200 {
        text.push_str(&format!("/(?:(?:\\w|-){{900}}a{i})/\n"));
    }
    text.push_str("/common\\.example/\n");
    save(&s.c, "f-big", &text).await;
    put_entity(
        &s.c,
        "bundles",
        "trial-big",
        json!({"id": "trial-big", "name": "trial-big", "feeds": [{"feed": "f-big"}]}),
    )
    .await;
    build(&s.c, "trial-big").await.expect("trial-big head");
    let reference = common::bundles::reference(&s.c, "trial-big").await;
    assert_eq!(
        common::bundles::decide_ref(&reference, &common::bundles::Q::name("common.example")),
        "none",
        "the compiler dropped the block pattern past the budget"
    );
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-big"]}),
    )
    .await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.q("b-big", 1, now, "common.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-big'"
        ),
        0,
        "replay must not bring back the block pattern the compiler dropped"
    );
}

/// An entry heavier than the LRU's whole byte budget is never kept (README §2 Bounded).
#[test]
fn replay_lru_refuses_a_single_entry_bigger_than_its_byte_budget() {
    let mut cache = picket_core::logs::replay::Lru::new(8192, 64 * 1024 * 1024);
    cache.insert("small", (), 1024);
    cache.insert("wide-candidate", (), 64 * 1024 * 1024 + 1);
    assert!(
        cache.weight() <= 64 * 1024 * 1024,
        "oversize entry is still resident: {}",
        cache.weight()
    );
    assert!(cache.get(&"wide-candidate").is_none());
    assert!(cache.get(&"small").is_some(), "a refused entry evicts nothing");
}

/// The pattern budget charges each regex what it really holds (its heap and a fresh cache, with
/// cache growth in one shared pool), so 32 MiB holds thousands of ordinary patterns and a pass
/// over them twice builds each once (core.md §6: "compiled lazily, LRU-cached …, 32 MB cap").
#[test]
fn the_pattern_budget_holds_thousands_of_ordinary_patterns() {
    let caches = picket_core::logs::replay::ReplayCaches::default();
    let n = 2_000;
    let specs: Vec<picket_rules::rule::PatternSpec> = (0..n)
        .map(|i| {
            adblock_rule(&format!("/^ad{i}[0-9]+\\.example$/"))
                .pattern_spec()
                .unwrap()
        })
        .collect();
    for _ in 0..2 {
        for (i, p) in specs.iter().enumerate() {
            let _ = caches.pattern_hits(p, &format!("ad{i}7.example"));
            let _ = caches.pattern_hits(p, "x.y.z.example.com");
        }
    }
    assert_eq!(caches.budget.len(), n, "every regex kept");
    assert_eq!(caches.budget.builds(), n as u64, "each built once");
    assert!(caches.budget.used() <= caches.budget.max());
}

/// A run's patterns are capped among its block patterns only: 20,001 exceptions then one block
/// pattern keep the block, and nothing is left out (core.md §6 retro-match counts blocks).
#[test]
fn retro_pattern_cap_applies_to_kept_blocks_and_counts_omissions() {
    use picket_core::logs::replay::{ReplayCaches, Value as RV};
    use picket_core::logs::retro::{RunMatcher, SeenRun};
    let db = core_db();
    let mut lines: Vec<String> = (0..20_001)
        .map(|i| format!("@@/^allow{i}[0-9]+\\.example$/"))
        .collect();
    lines.push("/^bad[0-9]+\\.example$/".into());
    let entries = entries_of(&db, "f", 1, &lines);
    let run = SeenRun {
        id: 1,
        feed: "f".into(),
        at: Timestamp::now(),
    };
    let m = RunMatcher::load(&db, &entries, &run).unwrap();
    let hits = m
        .entries_for(
            &db,
            &ReplayCaches::new(entries),
            &RV::name_from_log("bad1.example").unwrap(),
            &mut 0,
        )
        .unwrap();
    assert_eq!(hits.len(), 1, "omissions counted: {}", m.patterns_left_out);
    assert_eq!(m.patterns_left_out, 0);
}

/// Past the cap, the block patterns left out are counted, every one of them.
#[test]
fn retro_patterns_past_the_cap_are_all_counted() {
    use picket_core::logs::retro::{RUN_PATTERNS, RunMatcher, SeenRun};
    let db = core_db();
    let lines: Vec<String> = (0..RUN_PATTERNS + 7)
        .map(|i| format!("/^bad{i}[0-9]+\\.example$/"))
        .collect();
    let entries = entries_of(&db, "f", 1, &lines);
    let run = SeenRun {
        id: 1,
        feed: "f".into(),
        at: Timestamp::now(),
    };
    let m = RunMatcher::load(&db, &entries, &run).unwrap();
    assert_eq!(m.patterns_left_out, 7);
}

/// A run whose added key rows outnumber the in-memory cap but whose distinct keys fit it is
/// never held as a complete key set that misses keys (README §2 Bounded: a truncated set is
/// never taken as complete).
#[test]
fn retro_key_sets_are_complete_or_not_used() {
    use picket_core::logs::replay::{ReplayCaches, Value as RV};
    use picket_core::logs::retro::{RUN_KEYS, RunMatcher, SeenRun};
    let db = core_db();
    // One key under many rule variants (each its own entry), then the key a record names.
    let mut lines: Vec<String> = (0..=RUN_KEYS)
        .map(|i| format!("||dup.example^$client=10.0.{}.{}", i / 250, i % 250))
        .collect();
    lines.push("||target.example^".into());
    let entries = entries_of(&db, "f", 1, &lines);
    let run = SeenRun {
        id: 1,
        feed: "f".into(),
        at: Timestamp::now(),
    };
    let m = RunMatcher::load(&db, &entries, &run).unwrap();
    let hits = m
        .entries_for(
            &db,
            &ReplayCaches::new(entries),
            &RV::name_from_log("target.example").unwrap(),
            &mut 0,
        )
        .unwrap();
    assert_eq!(hits.len(), 1, "the key past the loader's limit is still found");
}

/// A run whose additions match many answered records is matched in steps capped by work, its
/// matches aggregated (each counted once, none lost), never one hit per match held at once
/// (README §2 Bounded; core.md §6 retro-match).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_steps_are_capped_by_work_and_count_every_match() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let recs: Vec<Value> = (0..40)
        .map(|i| {
            s.q(
                "b-w",
                i + 1,
                then,
                &format!("w{i}.wide.example"),
                "allow",
                Value::Null,
            )
        })
        .collect();
    s.post(recs).await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    // Thirty patterns each match every one of the forty names.
    let mut text = String::from("||ads.example^\n||tracker.example^\n||198.51.100.7^\n");
    for i in 0..30 {
        text.push_str(&format!("/wide{i}|wide\\.example$/\n"));
    }
    save(&s.c, "f-sec", &text).await;
    s.c.state
        .db
        .write(|c| Ok::<_, anyhow::Error>(picket_core::logs::retro::record_new_runs(c)?))
        .await
        .unwrap();
    s.c.state.analysis.set_retro_work(100);
    let mut steps_with_hits = 0;
    let mut total = 0;
    let mut most = 0;
    let hour = picket_core::logs::partition::hour_start(&then);
    for _ in 0..10_000 {
        let model = s.c.state.analysis.model(&s.c.state).await.unwrap();
        let out = picket_core::logs::retro::step(&s.c.state, hour, model)
            .await
            .unwrap();
        if out.hits > 0 {
            steps_with_hits += 1;
            most = most.max(out.hits);
        }
        total += out.hits;
        if !out.more {
            break;
        }
    }
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(total, 40 * 30, "every match counted once");
    assert_eq!(
        s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await,
        (40 * 30) as f64
    );
    assert!(
        steps_with_hits > 1,
        "the work cap split the matching ({steps_with_hits} steps)"
    );
    assert!(most <= 100, "a step's matches stay within its work: {most}");
    assert_eq!(
        analysis::drain_retro(&s.c.state).await.unwrap(),
        0,
        "nothing left"
    );
    let key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Feed("f-sec"),
        "w0.wide.example",
    );
    let a = s.alert(&key).await.expect("category_answered");
    assert_eq!(
        a["count"],
        40 * 30,
        "one key (the registrable domain), every match"
    );
    // C3 (core.md §9 record `edge?`): the edge whose records raised it.
    assert_eq!(a["edge"], serde_json::json!(s.edge.id), "{a}");
}

/// While metrics.db takes nothing, the outbox stays within its bounds: the oldest rows go and
/// are counted (README §2 Bounded).
#[test]
fn the_metric_outbox_is_bounded() {
    use picket_core::metrics::outbox::{MAX_ROWS, queue_in};
    let mut db = core_db();
    let item = |i: i64| {
        (
            "feed_hits".to_string(),
            picket_core::metrics::labels("", &[("feed", "f"), ("role", "decisive")]),
            i * 1000,
            1.0,
        )
    };
    for i in 0..MAX_ROWS + 50 {
        let tx = db.transaction().unwrap();
        queue_in(&tx, &[item(i)], &synced()).unwrap();
        tx.commit().unwrap();
    }
    let n: i64 = db
        .query_row("SELECT count(*) FROM metric_outbox", [], |r| r.get(0))
        .unwrap();
    assert!(n <= MAX_ROWS + 1, "{n} rows");
    let dropped: i64 = db
        .query_row(
            "SELECT count(*) FROM metric_outbox WHERE items_json LIKE '%metric_outbox%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(dropped >= 1, "the dropped rows are counted");
    // Rows older than the age bound go too.
    db.execute("UPDATE metric_outbox SET queued_at = 1", []).unwrap();
    let tx = db.transaction().unwrap();
    queue_in(&tx, &[item(1)], &synced()).unwrap();
    tx.commit().unwrap();
    let n: i64 = db
        .query_row("SELECT count(*) FROM metric_outbox", [], |r| r.get(0))
        .unwrap();
    assert!(n <= 3, "{n} rows after ageing");
}

/// The retry of records awaiting a trial head reads the waiting rows through their `bundle`
/// index, from the bundles with a head, never by scanning them all.
#[test]
fn the_trial_retry_never_scans_the_waiting_rows() {
    let db = core_db();
    let plan: Vec<String> = {
        let mut st = db
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                picket_core::logs::trial::READY_SQL
            ))
            .unwrap();
        st.query_map(rusqlite::params![512, "[\"2026-01-01T00\"]"], |r| {
            r.get::<_, String>(3)
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    };
    assert!(
        plan.iter()
            .any(|l| l.contains("trial_pending") && l.contains("INDEX")),
        "{plan:?}"
    );
    assert!(!plan.iter().any(|l| l.starts_with("SCAN p")), "{plan:?}");
}
