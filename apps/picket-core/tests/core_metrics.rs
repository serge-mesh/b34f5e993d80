//! Core's own metrics (core.md §10 Core): its resource gauges and job durations, the Prometheus
//! export of job times by kind, the queue registry's gates and windowed drops, and a scan's
//! unavailability.

use crate::common;
use common::bundles::get;
use reqwest::StatusCode;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn core_samples_its_resources_and_job_durations() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let base = picket_core::metrics::resources::CpuBase::default();
    c.state.metrics.jobs.record("resource_test", 1200);
    c.state.metrics.jobs.record("resource_test", 40);
    picket_core::metrics::resources::write(&c.state, &base).await;
    picket_core::metrics::resources::write(&c.state, &base).await;
    let points = |n: &'static str| {
        let st = c.state.clone();
        async move {
            st.metrics_db
                .read(move |db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT count(*) FROM points p JOIN series s ON s.id = p.series_id WHERE s.name = ?1",
                        [n],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    for n in [
        "core_rss",
        "core_disk_used",
        "core_disk_free",
        "db_bytes",
        "core_cpu_ms",
        "queue_depth",
    ] {
        assert!(points(n).await >= 1, "{n}");
    }
    // Startup jobs and the live sampler run concurrently. Count only this test's
    // jobs across all samples: a background drain may split the two observations.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let (count, sum): (i64, f64) = c
            .state
            .metrics_db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT coalesce(sum(h.count), 0), coalesce(sum(h.sum), 0)
                     FROM histograms h JOIN series s ON s.id = h.series_id
                     WHERE s.name = 'job_ms' AND json_extract(s.labels_json, '$.kind') = 'resource_test'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
        if (count, sum) == (2, 1240.0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "two jobs must be stored exactly once, totaling 1240 ms: count={count}, sum={sum}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // The UI charts them.
    let (st, v) = get(
        &c,
        "/metrics?series=job_ms.p50,job_ms.p99,core_rss,db_bytes&window=1h",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let series = v["series"].as_array().unwrap();
    let p99 = series
        .iter()
        .find(|l| l["name"] == json!("job_ms.p99") && l["labels"]["kind"] == json!("resource_test"))
        .unwrap_or_else(|| panic!("{v}"));
    let max = p99["points"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p[1].as_f64())
        .fold(0.0, f64::max);
    assert!(max > 500.0 && max < 2000.0, "p99 of 40 and 1200 ms: {max}");
    assert!(
        series
            .iter()
            .any(|l| l["name"] == json!("db_bytes") && l["labels"]["db"] == json!("core"))
    );
}

/// api.md §7: the Prometheus export holds `job_ms` as totals since core started, one histogram
/// per job kind (core.md §10), never one per provider.
#[tokio::test(flavor = "multi_thread")]
async fn prometheus_exports_job_ms_by_kind() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    // Core's startup jobs (feed ingests, bundle builds, ...) record their kinds too. Waiting
    // for them makes every run scrape the same family instead of racing them.
    common::settled(&c).await;
    c.state.metrics.jobs.record("compile", 1500);
    c.state
        .metrics
        .jobs
        .record(&picket_core::scheduler::job_kind("lookup:quad9"), 20);
    c.state
        .metrics
        .jobs
        .record(&picket_core::scheduler::job_kind("lookup:spamhaus"), 30);
    // A sample takes the per-sample histograms; the export's totals stay.
    c.state.metrics.jobs.take();
    let scrape = common::prom::parse(&picket_core::metrics::export::body(&c.state).await);
    assert_eq!(
        scrape.kind("picket_job_ms"),
        Some(prometheus_scraper::owned::MetricType::Histogram)
    );
    let compile = scrape.histogram("picket_job_ms", &[("kind", "compile")]).unwrap();
    assert_eq!((compile.count, compile.sum), (1, 1500.0));
    let lookup = scrape.histogram("picket_job_ms", &[("kind", "lookup")]).unwrap();
    assert_eq!((lookup.count, lookup.sum), (2, 50.0));
    // The startup jobs' kinds are in the family as well, so it holds more than these two:
    // what must hold is one series per kind, labelled by kind alone, and no provider in it.
    let labels: Vec<_> = scrape
        .family("picket_job_ms")
        .metric
        .iter()
        .map(common::prom::labels)
        .collect();
    let kinds: Vec<&str> = labels
        .iter()
        .map(|l| {
            assert_eq!(l.len(), 1, "labelled by kind alone: {labels:?}");
            l["kind"].as_str()
        })
        .collect();
    assert!(
        kinds.iter().all(|k| !k.contains(':') && !k.contains("quad9") && !k.contains("spamhaus")),
        "a kind, not a provider: {kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == "lookup").count(),
        1,
        "both providers in one kind: {kinds:?}"
    );
    let unique: std::collections::BTreeSet<_> = kinds.iter().collect();
    assert_eq!(unique.len(), kinds.len(), "one series per kind: {kinds:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_registry_reports_live_gates_and_windowed_drops() {
    let c = common::start_core(Some(json!({"web": {"tls":"off"}}))).await;
    c.state.clock.pin(false);
    let now = c.state.clock.now();
    let reason = picket_core::queues::DropReason::Full;
    c.state.metrics.count(&c.state.metrics_db, vec![
        reason.metric("crosscheck", now - jiff::SignedDuration::from_mins(2), 2.0),
        reason.metric("crosscheck", now - jiff::SignedDuration::from_hours(2), 3.0),
    ]).await;
    let clock = c.state.clock.clone();
    c.state.db.write(move |db| {
        let tx = db.transaction()?;
        picket_core::metrics::outbox::queue_in(&tx, &[reason.metric("lookup", now, 4.0)], &clock)?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    picket_core::metrics::outbox::flush(&c.state).await.unwrap();
    assert!(c.state.metrics.counters.totals().iter().any(|((name, labels), count)|
        name == "queue_dropped" && labels.get("queue").is_some_and(|q| q == "lookup") && *count == 4.0));
    let (st, list) = get(&c, "/queues?window=1h").await;
    assert_eq!(st, StatusCode::OK, "{list}");
    let rows = list.as_array().unwrap();
    for id in ["light", "heavy", "lookup", "dnssec", "feed_check", "attribution", "retro_match", "feed_store_maintenance", "feed_rebuild"] {
        assert!(rows.iter().any(|r| r["id"] == id), "{id}");
    }
    let lookup = rows.iter().find(|r| r["id"] == "lookup").unwrap();
    assert_eq!(lookup["dropped"]["by_reason"], json!({}), "untimed drops have no window");
    let audit = rows.iter().find(|r| r["id"] == "crosscheck").unwrap();
    assert_eq!(audit["status"]["waiting_reason"], "clock_unsynchronised");
    assert_eq!(audit["dropped"], json!({"window_s":3600,"by_reason":{"full":2}}));
    let (st, detail) = get(&c, "/queues/crosscheck?window=6h").await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["dropped"]["by_reason"]["full"], 5);
    assert!(detail.get("next_retry").is_some());
    let (st, lane) = get(&c, "/queues/heavy").await;
    assert_eq!(st, StatusCode::OK);
    let waiting = lane["heavy"]["waiting"].as_array().unwrap();
    assert!(waiting.len() <= picket_core::queues::registry::HEAVY_LISTED);
    assert!(lane["heavy"]["waiting_total"].as_u64().unwrap() >= waiting.len() as u64);
    assert_eq!(get(&c, "/queues?window=invalid").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get(&c, "/queues/absent").await.0, StatusCode::NOT_FOUND);

    // Make one durable depth unreadable and sample the other owners in the same pass.
    c.state.db.write(|db| {
        db.execute_batch("ALTER TABLE dnssec_queue RENAME TO unavailable_dnssec_queue")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let depths = picket_core::queues::registry::gauges(&c.state).await;
    let sampled = |id: &str| depths.iter().any(|(_, labels, _)| labels.get("queue").is_some_and(|name| name == id));
    assert!(!sampled("dnssec"));
    let (status, list) = get(&c, "/queues").await;
    assert_eq!(status, StatusCode::OK);
    let row = |id: &str| list.as_array().unwrap().iter().find(|r| r["id"] == id).unwrap();
    assert_eq!(row("dnssec")["status"]["state"], "unavailable");
    assert_ne!(row("light")["status"]["state"], "unavailable");
    c.state.metrics_db.write(|db| {
        db.execute_batch("ALTER TABLE points RENAME TO unavailable_points")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let (status, lane) = get(&c, "/queues/light").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lane["dropped"]["unavailable"], true);
    assert_ne!(lane["status"]["state"], "unavailable");
    for id in ["light", "heavy", "lookup", "crosscheck"] { assert!(sampled(id), "{id}"); }
    assert!(!sampled("bundle_build"), "a heavy kind counts in the heavy lane's depth only");
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_reports_unavailability_and_recovers_at_the_next_sample() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    let analysis = &c.state.analysis;
    let sample = async || {
        let before = analysis.turns();
        time.advance(std::time::Duration::from_secs(60));
        analysis.set_paused(false);
        analysis.idle_after(before).await;
    };

    sample().await;
    let (_, initial) = get(&c, "/queues/attribution").await;
    let last_success = initial["sampled_at"].as_str().expect("first scan sample");

    c.state.db.write(|db| {
        db.execute_batch("ALTER TABLE log_progress RENAME TO unavailable_log_progress")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    sample().await;
    let gauges = picket_core::queues::registry::gauges(&c.state).await;
    for id in ["attribution", "retro_match"] {
        let (status, report) = get(&c, &format!("/queues/{id}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["status"]["state"], "unavailable");
        assert_eq!(report["sampled_at"], last_success);
        assert!(!gauges.iter().any(|(_, labels, _)| labels.get("queue").is_some_and(|v| v == id)));
    }

    c.state.db.write(|db| {
        db.execute_batch("ALTER TABLE unavailable_log_progress RENAME TO log_progress")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    sample().await;
    for id in ["attribution", "retro_match"] {
        let (_, report) = get(&c, &format!("/queues/{id}")).await;
        assert_ne!(report["status"]["state"], "unavailable");
        assert!(report["sampled_at"].as_str().unwrap() > last_success);
    }
}
