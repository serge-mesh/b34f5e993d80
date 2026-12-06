//! The DNSSEC queue across a restart (core.md §8): it survives, and drops what ages out.

use crate::common;
use std::sync::Arc;
use common::edge::FakeEdge;
use common::zones::{World, ZoneResolver, name};
use hickory_proto::rr::RecordType;
use jiff::Timestamp;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn the_dnssec_queue_survives_a_restart_and_drops_what_ages_out() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.analysis.set_paused(true);
    c.state.dnssec.set_paused(true);
    c.state.clock.pin(true);
    let world = World::standard();
    c.state.dnssec.set_trust_anchors(world.anchors());
    c.state.dnssec.set_resolver(Arc::new(ZoneResolver(world.clone())));
    let edge = FakeEdge::registered(&c, "e1").await;
    let ts = |t: Timestamp| picket_api::time::format_micros(&t);
    let mut lines = Vec::new();
    for (i, n) in ["www.test", "mail.test"].iter().enumerate() {
        let wire = world.answer(&name(&format!("{n}.")), RecordType::A);
        let (a, id) = common::edge::answer("b0", (i * 2 + 1) as u64, &ts(Timestamp::now()), &wire);
        let mut q = common::edge::query("b0", (i * 2 + 2) as u64, &ts(Timestamp::now()), n, Some(&id));
        q["received_at"] = json!(ts(Timestamp::now()));
        q["profile"] = json!("default");
        lines.push(a);
        lines.push(q);
    }
    assert_eq!(edge.post_logs(&lines).await.status(), 200);
    picket_core::logs::analysis::drain(&c.state).await.unwrap();
    assert_eq!(picket_core::dnssec::queue_depth(&c.state).await.unwrap(), 2);
    // One item is older than the retention window.
    c.state
        .db
        .write(|db| {
            Ok::<_, anyhow::Error>(db.execute(
                "UPDATE dnssec_queue SET first_seen = '2000-01-01T00:00:00.000000Z' WHERE qname = 'mail.test'",
                [],
            )?)
        })
        .await
        .unwrap();
    // Restart (on a snapshot of the directory taken after the stop).
    c.stop.cancel();
    let copy = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), copy.path());
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        // Inspect the restored queue before allowing the worker to expire rows.
        clock_synced: Some(false),
        disk_watch: false,
        ..Default::default()
    };
    let (state, _info) = picket_core::run::start_with(copy.path(), stop.clone(), opts)
        .await
        .unwrap();
    state.dnssec.set_paused(true);
    state.clock.pin(true);
    state.dnssec.set_trust_anchors(world.anchors());
    state.dnssec.set_resolver(Arc::new(ZoneResolver(world.clone())));
    assert_eq!(
        picket_core::dnssec::queue_depth(&state).await.unwrap(),
        2,
        "the queue is in core.db"
    );
    picket_core::dnssec::drain(&state).await.unwrap();
    assert_eq!(picket_core::dnssec::queue_depth(&state).await.unwrap(), 0);
    let by = picket_core::dnssec::results_by_outcome(&state).await.unwrap();
    assert_eq!(by.get("secure"), Some(&1), "{by:?}");
    let dropped: f64 = state
        .metrics_db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT coalesce(sum(p.value), 0) FROM points p JOIN series s ON s.id = p.series_id
                 WHERE s.name = 'dnssec_coverage' AND s.labels_json LIKE '%\"class\":\"dropped\"%'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        dropped, 1.0,
        "an item past the retention window is dropped and counted"
    );
    stop.cancel();
}
