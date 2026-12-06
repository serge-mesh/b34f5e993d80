//! Live evidence capture of a batch's records (core.md §9 Evidence): against rules raised later in
//! the same batch, isolated per record, taking records whose effects were skipped, and keeping its
//! attempts after the record's effects used theirs.

use crate::common;
use common::logs::Setup;
use jiff::Timestamp;
use serde_json::Value;

/// core.md §9 Evidence: "then each new one as it is ingested". Record 1 (allowed,
/// cdn.ads.example, tablet) and record 2 (blocked, ads.example, tablet) are analysed in one batch;
/// record 2 raises category_blocked:tablet:ads.example, whose rule {ads.example, tablet} record 1
/// matches. The rule's backfill covers only records at or below the progress when it was made
/// (before the batch), so record 1 has to come from the batch's live capture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_raised_mid_batch_captures_the_batchs_earlier_records() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let allowed = s.q("b-v1", 1, now, "cdn.ads.example", "allow", Value::Null);
    s.post(vec![
        allowed,
        s.block("b-v1", 2, now, "ads.example", "ads.example"),
    ])
    .await;
    s.drain().await;
    let key = picket_core::alerts::category_blocked_key("tablet", "ads.example");
    let a = s.alert(&key).await.expect("raised");
    let id = a["id"].as_i64().unwrap();
    picket_core::logs::evidence::run_backfill(&s.c.state, id)
        .await
        .unwrap();
    let copies = s
        .scalar_core::<i64>(&format!(
            "SELECT count(*) FROM alert_evidence WHERE alert_id = {id}"
        ))
        .await;
    assert_eq!(copies, 2, "both related records of the batch are copied");
    let names = s
        .scalar_core::<String>(&format!(
            "SELECT group_concat(key, ',') FROM (SELECT key FROM alert_evidence_counts
             WHERE alert_id = {id} AND kind = 'name' ORDER BY key)"
        ))
        .await;
    assert_eq!(names, "ads.example,cdn.ads.example", "both are counted per name");
    let clients = s
        .scalar_core::<i64>(&format!(
            "SELECT sum(count) FROM alert_evidence_counts WHERE alert_id = {id} AND kind = 'client'"
        ))
        .await;
    assert_eq!(clients, 2, "both are counted per client");
}

/// Every ingested record related to an alert is copied (core.md §9), one whose effects were
/// skipped too; a record whose capture keeps failing is skipped and counted after its attempts
/// (README §2), while its effects and the batch's other copies stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capture_is_isolated_per_record_and_takes_records_whose_effects_were_skipped() {
    use picket_core::logs::analysis::{self, MAX_ATTEMPTS};
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![
        s.block("b-v1i", 1, now, "ads.example", "ads.example"),
        s.block("b-v1i", 2, now, "x.ads.example", "ads.example"),
        s.block("b-v1i", 3, now, "y.ads.example", "ads.example"),
    ])
    .await;
    // Record 2's effects keep failing: skipped, but it is still an ingested record of the alert.
    s.c.state.analysis.poison_in("effects", Some("x.ads.example"));
    let mut failures = 0;
    for _ in 0..10 {
        match analysis::drain(&s.c.state).await {
            Ok(_) => break,
            Err(_) => failures += 1,
        }
    }
    assert_eq!(failures, MAX_ATTEMPTS as usize - 1);
    let key = picket_core::alerts::category_blocked_key("tablet", "ads.example");
    let id = s.alert(&key).await.expect("raised")["id"].as_i64().unwrap();
    let copied = |id: i64| {
        format!(
            "SELECT group_concat(q, ',') FROM (SELECT json_extract(record_json, '$.qname') AS q FROM alert_evidence WHERE alert_id = {id} ORDER BY q)"
        )
    };
    assert_eq!(
        s.scalar_core::<String>(&copied(id)).await,
        "ads.example,x.ads.example,y.ads.example",
        "the record whose effects were skipped is copied too"
    );
    // Record 5's capture keeps failing: skipped and counted; its effects (the alert's count) and
    // record 4's copy stay.
    s.c.state.analysis.poison_in("evidence", Some("z.ads.example"));
    s.post(vec![
        s.block("b-v1i", 4, now, "w.ads.example", "ads.example"),
        s.block("b-v1i", 5, now, "z.ads.example", "ads.example"),
    ])
    .await;
    let before = s.alert(&key).await.unwrap()["count"].as_i64().unwrap();
    let mut failures = 0;
    for _ in 0..10 {
        match analysis::drain(&s.c.state).await {
            Ok(_) => break,
            Err(_) => failures += 1,
        }
    }
    assert_eq!(failures, MAX_ATTEMPTS as usize - 1);
    assert_eq!(
        s.scalar_core::<String>(&copied(id)).await,
        "ads.example,w.ads.example,x.ads.example,y.ads.example",
        "record 4 is copied, record 5 is not"
    );
    assert_eq!(
        s.alert(&key).await.unwrap()["count"].as_i64().unwrap(),
        before + 2,
        "both records' effects are applied once"
    );
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"evidence\"").await,
        1.0
    );
    assert_eq!(s.drain().await, 0, "the batch is done");
}

/// core.md §9 Evidence ("each new one as it is ingested"); README §2 (a bad item is skipped after
/// its attempts): a record's capture has attempts of its own. Record 2's effects use all theirs
/// and are skipped; its capture then fails once (a transient failure), so the batch is tried
/// again and the record is copied, not skipped on that one failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_keeps_its_attempts_after_the_records_effects_used_theirs() {
    use picket_core::logs::analysis::{self, MAX_ATTEMPTS};
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![
        s.block("b-f4", 1, now, "ads.example", "ads.example"),
        s.block("b-f4", 2, now, "x.ads.example", "ads.example"),
    ])
    .await;
    s.c.state.analysis.poison_in("effects", Some("x.ads.example"));
    s.c.state.analysis.poison_also("evidence", "x.ads.example");
    let mut failures = 0;
    for _ in 0..MAX_ATTEMPTS {
        if analysis::drain(&s.c.state).await.is_err() {
            failures += 1;
        }
    }
    // The effects' attempts are used (the last skipped them), and the capture failed once.
    assert_eq!(failures, MAX_ATTEMPTS as usize);
    // The capture's failure was transient; the effects still fail (and stay skipped).
    s.c.state.analysis.poison_in("effects", Some("x.ads.example"));
    assert!(analysis::drain(&s.c.state).await.is_ok());
    let key = picket_core::alerts::category_blocked_key("tablet", "ads.example");
    let id = s.alert(&key).await.expect("raised")["id"].as_i64().unwrap();
    assert_eq!(
        s.scalar_core::<String>(&format!(
            "SELECT group_concat(q, ',') FROM (SELECT json_extract(record_json, '$.qname') AS q
             FROM alert_evidence WHERE alert_id = {id} ORDER BY q)"
        ))
        .await,
        "ads.example,x.ads.example",
        "the record whose effects were skipped is copied after its capture's one failure"
    );
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"evidence\"").await,
        0.0,
        "no capture was skipped"
    );
    assert_eq!(s.drain().await, 0, "the batch is done");
}
