//! Retro-match counts every pattern probe in both its phases, within its work cap (README §2
//! Bounded; core.md §6).

use crate::common;
use common::logs::Setup;
use jiff::Timestamp;
use serde_json::Value;

/// Retro-match's steps are bounded by their work (README §2 Bounded; core.md §3 bounded steps),
/// counting every pattern probe, hit or miss: forty answered names, a run adding forty patterns
/// that match none of them and one that matches all. Each value costs 41 probes, so with a cap of
/// 50 a step of the value phase stops after two values (resuming after the second) and a step of
/// the record phase after two records; every match is still counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_steps_count_every_pattern_probe_in_both_phases() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let recs: Vec<Value> = (0..40)
        .map(|i| {
            s.q(
                "b-v2",
                i + 1,
                then,
                &format!("w{i:02}.wide.example"),
                "allow",
                Value::Null,
            )
        })
        .collect();
    s.post(recs).await;
    s.drain().await;
    picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    let mut text = String::from("||ads.example^\n||tracker.example^\n||198.51.100.7^\n");
    for i in 0..40 {
        text.push_str(&format!("/nomatch{i}\\.example$/\n"));
    }
    text.push_str("/wide\\.example$/\n");
    common::bundles::save(&s.c, "f-sec", &text).await;
    s.c.state
        .db
        .write(|c| Ok::<_, anyhow::Error>(picket_core::logs::retro::record_new_runs(c)?))
        .await
        .unwrap();
    s.c.state.analysis.set_retro_work(50);
    let hour = picket_core::logs::partition::hour_start(&then);
    let (mut total, mut most_hits, mut most_values, mut values) = (0, 0, 0i64, 0i64);
    for _ in 0..10_000 {
        let model = s.c.state.analysis.model(&s.c.state).await.unwrap();
        let out = picket_core::logs::retro::step(&s.c.state, hour, model)
            .await
            .unwrap();
        let now = s.scalar_core::<i64>("SELECT count(*) FROM retro_values").await;
        most_values = most_values.max(now - values);
        values = now;
        most_hits = most_hits.max(out.hits);
        total += out.hits;
        if !out.more {
            break;
        }
    }
    assert!(
        most_values <= 2,
        "a value-phase step stays within its work: {most_values} values"
    );
    assert!(
        most_hits <= 2,
        "a record-phase step stays within its work: {most_hits} records"
    );
    assert_eq!(total, 40, "every match counted once");
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await, 40.0);
}
