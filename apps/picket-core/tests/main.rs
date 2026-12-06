//! picket-core's integration tests, as one test binary: one link instead of one per file. Each
//! file under `tests/` is a module here (`autotests = false` in Cargo.toml); nextest still runs
//! every test in its own process.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

/// Declares each test file as a module and lists the names for the check below.
macro_rules! test_modules {
    ($($name:ident),* $(,)?) => {
        $(mod $name;)*
        const MODULES: &[&str] = &[$(stringify!($name)),*];
    };
}

test_modules!(
    alert_views,
    api_limits,
    browser_extension,
    bundles,
    compiler,
    compiler_lifecycle,
    compiler_publication,
    compiler_tier_hold,
    core_metrics,
    datadir,
    device_views,
    dnssec,
    dnssec_restart,
    edge_api,
    edge_delivery,
    edge_e2e,
    edge_interfaces,
    edge_protocol,
    edge_release,
    edge_rollout,
    feed_live_defaults,
    feed_providers,
    feed_runs,
    feed_sqs,
    feed_stale,
    feed_transfer,
    feeds,
    instance_recovery,
    lanca_rotation,
    listener_binds,
    lists,
    live_defaults,
    logs_analysis,
    logs_attribution,
    logs_evidence,
    logs_evidence_capture,
    logs_progress,
    logs_retro_probes,
    logs_tier_query,
    logs_trial_retry,
    logs_work_bounds,
    logs_work_recovery,
    lookup_provider_status,
    lookups,
    lookups_e2e,
    metrics_export,
    metrics_outbox,
    networks,
    query_preview,
    recheck,
    retention,
    sessions,
    settings_versions,
    shared_resolver,
    store_crash,
    temp_allow_views,
    transition_check,
    trust_stores,
    ui_backend,
    validation,
    web,
);

/// A file under `tests/` that isn't declared above would silently never build or run.
#[test]
fn every_test_file_is_declared() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .filter(|n| n != "main")
        .collect();
    files.sort();
    let mut declared: Vec<&str> = MODULES.to_vec();
    declared.sort_unstable();
    assert_eq!(files, declared, "declare each tests/*.rs in tests/main.rs");
}
