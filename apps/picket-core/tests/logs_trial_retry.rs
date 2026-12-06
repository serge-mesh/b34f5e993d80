//! The trial retry isolates failures per hour and per record (README §2 "a bad item never stalls
//! the receiver"; core.md §6 Trial would-block).

use crate::common;
use common::logs::Setup;
use jiff::Timestamp;
use serde_json::Value;

/// A setup whose profile p1 trials `trial-new` (feed f-new), which has no head yet
/// ([`Setup::without_head`]).
async fn trial_new_setup() -> Setup {
    use common::bundles::{manual_feed, put_entity};
    use serde_json::json;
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
    s
}

/// Gives `trial-new` its first head, blocking new.example.
async fn give_trial_new_a_head(s: &Setup) {
    common::bundles::save(&s.c, "f-new", "||new.example^\n").await;
    common::bundles::build(&s.c, "trial-new")
        .await
        .expect("trial-new head");
}

/// A partition that can't be opened fails only its own hour of the trial retry (README §2: a bad
/// item never stalls the receiver): the records waiting in later hours are checked and counted
/// (core.md §6 Trial would-block) in the same round, and the failing hour, backing off, keeps its
/// waiting rows for a later round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_retry_isolates_an_hour_that_cannot_be_opened() {
    let s = trial_new_setup().await;
    let early = Timestamp::now() - jiff::SignedDuration::from_hours(3);
    let late = Timestamp::now() - jiff::SignedDuration::from_hours(2);
    s.post(vec![
        s.q("b-v4h", 1, early, "new.example", "allow", Value::Null),
        s.q("b-v4h", 2, late, "new.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        2
    );
    give_trial_new_a_head(&s).await;
    // The early hour's partition can't be opened any more (a directory where its file was).
    let file =
        s.c.dir
            .path()
            .join("logs")
            .join(picket_core::logs::partition::partition_file_name(&early));
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let round = picket_core::logs::trial::retry_pending(&s.c.state).await;
    assert!(round.is_err(), "the failing hour is reported");
    assert_eq!(
        s.part::<i64>(
            late,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-new'"
        ),
        1,
        "the later hour's record is checked in the same round"
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-new\"")
            .await,
        1.0
    );
    assert_eq!(
        s.scalar_core::<String>("SELECT group_concat(hour) FROM trial_pending")
            .await,
        picket_core::logs::partition::hour_key(&picket_core::logs::partition::hour_start(&early)),
        "the failing hour's record still waits"
    );
    // While it backs off, the next round leaves it out and succeeds.
    assert_eq!(
        picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap(),
        0
    );
}

/// A record whose trial check keeps failing holds up neither its hour's other records nor later
/// rounds: it is retried, then after its attempts its waiting rows go, counted
/// (`analysis_skipped{work="trial_pending"}`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_retry_isolates_a_record_whose_check_keeps_failing() {
    use picket_core::logs::analysis::MAX_ATTEMPTS;
    let s = trial_new_setup().await;
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(30);
    s.post(vec![
        s.q("b-v4r", 1, at, "bad.new.example", "allow", Value::Null),
        s.q("b-v4r", 2, at, "new.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    give_trial_new_a_head(&s).await;
    s.c.state.analysis.poison_in("trial", Some("bad.new.example"));
    let first = picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    assert_eq!(first, 1, "the other record is checked");
    assert_eq!(
        s.part::<i64>(
            at,
            "SELECT count(*) FROM would_blocks WHERE seq = 2 AND bundle_id = 'trial-new'"
        ),
        1
    );
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        1,
        "the failing record waits for its next attempt"
    );
    for _ in 1..MAX_ATTEMPTS {
        picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    }
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        0,
        "given up after its attempts"
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"trial_pending\"")
            .await,
        1.0
    );
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-new\"")
            .await,
        1.0
    );
}
