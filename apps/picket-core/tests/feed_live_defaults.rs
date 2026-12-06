//! #70: feed providers and feeds store their intent and inherit live defaults. A provider
//! installed from a feed preset records a reference to it and inherits the preset's source and
//! trigger; a feed inherits the release's parsing settings and update gates. What either sets is
//! kept as set; the rest follows the release, with each field's provenance, and a change seen at
//! start has the effects of an edit.

use crate::common;

use common::bundles::get;
use common::feeds::{ui, wait_until};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn send(c: &common::Core, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, method, path).json(&body).send().await.unwrap();
    let st = r.status();
    let text = r.text().await.unwrap();
    (st, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

async fn ok(c: &common::Core, method: Method, path: &str, body: Value) -> Value {
    let (st, v) = send(c, method, path, body).await;
    assert!(st.is_success(), "{path}: {st} {v}");
    v
}

/// Stops `c` and starts a core on a copy of its data directory.
async fn restarted(c: common::Core) -> common::Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await
}

async fn sql(c: &common::Core, statement: &'static str) {
    c.state
        .db
        .write(move |db| {
            db.execute(statement, [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

async fn text(c: &common::Core, query: &'static str) -> Option<String> {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(query, [], |r| r.get::<_, Option<String>>(0))?))
        .await
        .unwrap()
}

async fn number(c: &common::Core, query: &'static str) -> i64 {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(query, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

/// Installing a preset records the reference and copies its files once; the provider stores
/// nothing of the preset's source or trigger and inherits both. An admin's override is kept as
/// set, an override replaces the trigger whole, and Remove preset (`preset: null`) leaves the
/// provider on the code defaults and what it sets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preset_install_is_a_live_reference() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(&c, Method::POST, "/feed-presets/firehol-level1", json!({})).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["preset"], json!({"id": "firehol-level1"}), "{p}");
    assert_eq!(p["config"]["url"], "https://iplists.firehol.org/files/firehol_level1.netset");
    assert_eq!(p["config"]["archive"], "auto", "the module's default, resolved on core");
    assert_eq!(p["files"][0]["match"], "response", "copied once");
    let (st, v) = get(&c, "/feed-providers/firehol/resolved").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["stored"].get("config").is_none(), "nothing of the preset's is copied: {v}");
    assert!(v["stored"].get("trigger").is_none(), "{v}");
    assert_eq!(v["provenance"]["config.url"]["source"], "preset");
    assert_eq!(v["provenance"]["config.url"]["preset"], "firehol-level1");
    assert_eq!(v["provenance"]["config.archive"]["source"], "default");
    assert_eq!(v["provenance"]["trigger"]["source"], "default", "a leaf: {v}");
    assert!(v["provenance"].get("trigger.kind").is_none());
    let layers: Vec<&str> = v["chain"].as_array().unwrap().iter().map(|l| l["layer"].as_str().unwrap()).collect();
    assert_eq!(layers, ["defaults", "preset", "provider"]);
    assert_eq!(v["chain"][1]["title"], "FireHOL level 1");

    // The provider's feed inherits the defaults; the preset's `files[].feed` settings were
    // copied into it once.
    let (_, f) = get(&c, "/feeds/firehol/resolved").await;
    assert_eq!(f["stored"]["format"], "plain", "{f}");
    assert!(f["stored"].get("update_gates").is_none(), "{f}");
    assert_eq!(f["provenance"]["update_gates.max_change_ratio"]["source"], "default");
    assert_eq!(f["effective"]["rule_policy"]["redirects"], "drop", "a downloaded feed's default");

    // A sparse save: what it sends is set here, the rest inherits; a trigger replaces the
    // inherited one whole.
    let mut body = v["stored"].clone();
    body["trigger"] = json!({"kind": "cron", "cron": "0 3 * * *"});
    body["config"] = json!({"headers": {"Accept": "text/plain"}});
    ok(&c, Method::PUT, "/feed-providers/firehol", body.clone()).await;
    let (_, v) = get(&c, "/feed-providers/firehol/resolved").await;
    assert_eq!((v["effective"]["trigger"]["kind"].as_str(), v["effective"]["trigger"]["cron"].as_str()), (Some("cron"), Some("0 3 * * *")), "{v}");
    assert_eq!(v["provenance"]["trigger"]["source"], "override");
    assert_eq!(v["provenance"]["trigger"]["inherited"]["kind"], "dynamic");
    assert_eq!(v["provenance"]["config.url"]["source"], "preset", "still inherited");
    assert_eq!(v["provenance"]["config.headers.Accept"]["source"], "override");

    // Unknown settings and a preset of another module are refused.
    let mut bad = body.clone();
    bad["triggers"] = json!({});
    let (st, _) = send(&c, Method::PUT, "/feed-providers/firehol", bad).await;
    assert!(st.is_client_error(), "{st}");
    let mut other = body.clone();
    other["preset"] = json!({"id": "hagezi"});
    let (st, e) = send(&c, Method::PUT, "/feed-providers/firehol", other).await;
    assert!(st.is_client_error(), "{st} {e}");
    assert!(e.to_string().contains("bad_preset"), "{e}");

    // Remove preset: what it inherited from the preset goes; its own settings stay. Without a
    // URL of its own the provider can't be saved, so the form keeps the preset's value as set.
    let mut detached = body.clone();
    detached["preset"] = Value::Null;
    let (st, e) = send(&c, Method::PUT, "/feed-providers/firehol", detached.clone()).await;
    assert!(st.is_client_error(), "no URL left: {st} {e}");
    detached["config"]["url"] = json!("https://iplists.firehol.org/files/firehol_level1.netset");
    ok(&c, Method::PUT, "/feed-providers/firehol", detached).await;
    let (_, v) = get(&c, "/feed-providers/firehol/resolved").await;
    assert_eq!(v["chain"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["provenance"]["config.url"]["source"], "override");

    // A draft view: a new provider choosing the preset, before anything is saved.
    let (st, d) = send(&c, Method::POST, "/download-modules/github/resolve", json!({"preset": {"id": "oisd-big"}})).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!(d["effective"]["config"]["repo"], "oisd");
    assert_eq!(d["provenance"]["config.branch"]["source"], "preset");
    let (_, d) = send(&c, Method::POST, "/download-modules/http/resolve", json!({"preset": {"id": "oisd-big"}})).await;
    assert!(d["preset_problem"].as_str().is_some_and(|p| p.contains("github")), "{d}");
}

/// A feed stores the parsing settings and gates it sets; what it leaves out inherits the
/// release's defaults, for its format and kind; `null` is a value where it means one and
/// refused where it doesn't; a mode and its expiry move together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feeds_inherit_parsing_settings_and_gates() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(
        &c,
        Method::POST,
        "/feeds",
        json!({"id": "m", "name": "Mine", "format": "plain", "update_gates": {"max_change_ratio": 0.5, "min_entries": null},
               "modes": {"dns": {"mode": "aggregate", "expire_after": "7d"}}}),
    )
    .await;
    let (_, v) = get(&c, "/feeds/m/resolved").await;
    assert_eq!(v["stored"]["update_gates"], json!({"max_change_ratio": 0.5, "min_entries": null}), "{v}");
    let prov = &v["provenance"];
    assert_eq!(prov["update_gates.max_change_ratio"]["source"], "override", "equal to the default, set here");
    assert_eq!(prov["update_gates.min_entries"]["source"], "override");
    assert_eq!(prov["update_gates.min_entries"]["inherited"], 1);
    assert_eq!(prov["update_gates.reject_drop_ratio"]["source"], "default");
    assert_eq!(prov["format_options.domains_as"]["source"], "default", "plain only: {v}");
    assert_eq!(prov["rule_policy.redirects"]["source"], "default");
    assert_eq!(v["effective"]["rule_policy"]["redirects"], "keep", "a manual feed's default");
    assert_eq!(prov["modes.dns"]["source"], "override", "a leaf");
    assert_eq!(prov["modes.ip"]["source"], "default");
    assert!(prov.get("modes.dns.mode").is_none());
    let layers: Vec<&str> = v["chain"].as_array().unwrap().iter().map(|l| l["layer"].as_str().unwrap()).collect();
    assert_eq!(layers, ["defaults", "feed"]);
    let (_, f) = get(&c, "/feeds/m").await;
    assert_eq!(f["update_gates"]["min_entries"], Value::Null);
    assert_eq!(f["modes"]["dns"]["mode"], "aggregate");
    assert_eq!(f["modes"]["dns"]["expire_after"], "1w", "7 days");

    // A save that leaves a setting out resets it; a format change takes its own defaults.
    ok(&c, Method::PUT, "/feeds/m", json!({"id": "m", "name": "Mine", "format": "adblock", "update_gates": {"max_change_ratio": 0.2}})).await;
    let (_, v) = get(&c, "/feeds/m/resolved").await;
    assert_eq!(v["effective"]["update_gates"]["min_entries"], 1, "{v}");
    assert_eq!(v["provenance"]["modes.dns"]["source"], "default");
    assert!(v["effective"]["format_options"].get("domains_as").is_none(), "{v}");

    // Refused: unknown settings at any depth, `null` where it means nothing, a field of a mode
    // it doesn't have.
    for bad in [
        json!({"update_gates": {"max_change": 1}}),
        json!({"rule_policy": {"redirects": null}}),
        json!({"modes": {"dns": {"mode": "replace", "keep": true}}}),
        json!({"modes": {"dns": {"expire_after": "7d"}}}),
        json!({"format_options": {"domains_as": "subdomains"}}),
    ] {
        let mut body = bad.clone();
        body["id"] = json!("m");
        body["name"] = json!("Mine");
        body["format"] = json!("adblock");
        let (st, e) = send(&c, Method::PUT, "/feeds/m", body).await;
        assert!(st.is_client_error(), "{bad}: {st} {e}");
    }

    // The draft view: a new plain list's defaults before anything is saved.
    let (st, d) = send(&c, Method::POST, "/feed-drafts/resolve", json!({"format": "plain"})).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!(d["inherited"]["format_options"]["domains_as"], "exact");
    assert_eq!(d["inherited"]["rule_policy"]["client_rules"], "keep");
    let (_, d) = send(&c, Method::POST, "/feed-drafts/resolve", json!({"format": "adblock", "provider": "p"})).await;
    assert_eq!(d["inherited"]["rule_policy"]["client_rules"], "drop", "a downloaded feed's");
}

/// A release that ships other defaults or another preset changes inherited values at its first
/// start, never an override, with the effects of an edit: a provider whose source changed gets
/// new source generations and is due at once; a feed whose parsing changed reads its file again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_update_reaches_inherited_values_with_an_edits_effects() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(&c, Method::POST, "/feed-presets/firehol-level1", json!({})).await;
    ok(
        &c,
        Method::POST,
        "/feeds",
        json!({"id": "m", "name": "Mine", "format": "adblock", "update_gates": {"max_change_ratio": 0.2}}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body("||a.example^\nexample.com##.ad\n")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait_until("the saved file to be applied", || {
        let c = &c;
        async move { number(c, "SELECT count(*) FROM feed_runs WHERE feed_id = 'm' AND status = 'accepted'").await > 0 }
    })
    .await;
    let source_gen = number(&c, "SELECT source_gen FROM feed_provider_state WHERE provider_id = 'firehol'").await;
    // What an earlier release resolved and wrote: the preset's older URL, older gate defaults,
    // and a file read with another browser mode.
    sql(&c, "UPDATE feed_providers SET config_json = '{\"url\": \"https://iplists.firehol.org/files/old.netset\"}' WHERE id = 'firehol'").await;
    sql(&c, "UPDATE feeds SET update_gates_json = '{\"max_change_ratio\": 0.2, \"min_entries\": 7}' WHERE id = 'm'").await;
    sql(
        &c,
        "UPDATE feed_runs SET params_json = json_set(params_json, '$.modes.browser.mode', 'replace') WHERE feed_id = 'm'",
    )
    .await;
    let c = restarted(c).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], "https://iplists.firehol.org/files/firehol_level1.netset", "this release's preset: {p}");
    assert!(
        number(&c, "SELECT source_gen FROM feed_provider_state WHERE provider_id = 'firehol'").await > source_gen,
        "a new source generation, as for an edit"
    );
    let row = text(&c, "SELECT config_json FROM feed_providers WHERE id = 'firehol'").await.unwrap();
    assert!(row.contains("firehol_level1"), "the row follows: {row}");
    let (_, f) = get(&c, "/feeds/m").await;
    assert_eq!(f["update_gates"]["min_entries"], 1, "this release's default: {f}");
    assert_eq!(f["update_gates"]["max_change_ratio"], 0.2, "the override stays");
    wait_until("the feed to read its file again", || {
        let c = &c;
        async move { number(c, "SELECT count(*) FROM feed_runs WHERE feed_id = 'm' AND kind = 'reingest'").await > 0 }
    })
    .await;

    // A release without the preset keeps the last definition, and the view says why.
    sql(&c, "UPDATE feed_providers SET preset_json = '{\"id\": \"gone\"}' WHERE id = 'firehol'").await;
    let c = restarted(c).await;
    let (_, v) = get(&c, "/feed-providers/firehol/resolved").await;
    assert!(v["preset_problem"].is_string(), "{v}");
    assert_eq!(v["effective"]["config"]["url"], "https://iplists.firehol.org/files/firehol_level1.netset", "{v}");
}

/// At start, an inherited change of a provider's source stops a waiting preset install as an edit
/// does, takes the old source's `! Expires:` floor and last check out of its way, and creates no
/// feed; a stored intent this release can't take keeps the provider's last definition instead of
/// stopping core.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_time_source_change_has_an_edits_effects_and_bad_intents_keep_the_last_definition() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(&c, Method::POST, "/feed-presets/firehol-level1", json!({})).await;
    let feeds = number(&c, "SELECT count(*) FROM feeds").await;
    // What an earlier release resolved and wrote: the preset's older URL, a preset install still
    // waiting for a file of that source, a list that said when it expires, and a recent check.
    sql(&c, "UPDATE feed_providers SET config_json = '{\"url\": \"https://iplists.firehol.org/files/old.netset\"}' WHERE id = 'firehol'").await;
    sql(
        &c,
        "INSERT INTO preset_pending(provider_id, preset_id, bundle_id, source, files_json, state, detail, created_at)
         VALUES ('firehol', 'firehol-level1', 'block-common', 'old source', '[\"other\"]', 'waiting', NULL, '2026-01-01T00:00:00.000000Z')",
    )
    .await;
    sql(&c, "UPDATE feed_state SET expires_s = 864000, last_download_at = '2026-01-01T00:00:00.000000Z' WHERE feed_id = 'firehol'").await;
    sql(&c, "UPDATE feed_provider_state SET last_check_at = '2020-01-01T00:00:00.000000Z' WHERE provider_id = 'firehol'").await;
    let c = restarted(c).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], "https://iplists.firehol.org/files/firehol_level1.netset", "{p}");
    assert_eq!(
        text(&c, "SELECT state FROM preset_pending WHERE provider_id = 'firehol'").await.as_deref(),
        Some("source_changed"),
        "as an edit of its source stops it"
    );
    assert_eq!(number(&c, "SELECT count(*) FROM feed_state WHERE feed_id = 'firehol' AND expires_s IS NOT NULL").await, 0);
    assert_eq!(
        number(&c, "SELECT count(*) FROM feed_provider_state WHERE provider_id = 'firehol' AND last_check_at = '2020-01-01T00:00:00.000000Z'").await,
        0,
        "the old source's check no longer holds the new one back"
    );
    assert_eq!(number(&c, "SELECT count(*) FROM feeds").await, feeds, "no feed is created or deleted at start");

    // Intents this release can't take: the provider keeps its last definition, and core starts.
    sql(&c, "UPDATE feed_providers SET intent_json = '{\"config\": {\"url\": \"https://iplists.firehol.org/files/firehol_level1.netset\", \"gone_option\": true}}' WHERE id = 'firehol'").await;
    sql(&c, "UPDATE feeds SET intent_json = '{\"update_gates\": 7}' WHERE id = 'firehol'").await;
    let c = restarted(c).await;
    let (st, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(st, StatusCode::OK, "{p}");
    assert_eq!(p["config"]["url"], "https://iplists.firehol.org/files/firehol_level1.netset");
    assert!(p["config"].get("gone_option").is_none(), "{p}");
    let (_, f) = get(&c, "/feeds/firehol").await;
    assert_eq!(f["update_gates"]["max_change_ratio"], 0.5, "{f}");
}

/// Credentials set on a provider never follow its preset to another host unasked: a start keeps
/// its last source, a save that changes nothing of its source keeps it too, and a save that sets
/// its source takes the new host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credentials_never_follow_a_preset_to_another_host_unasked() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(&c, Method::PUT, "/secrets/list-key", json!({"value": "k"})).await;
    ok(&c, Method::POST, "/feed-presets/firehol-level1", json!({})).await;
    let (_, v) = get(&c, "/feed-providers/firehol/resolved").await;
    let mut intent = v["stored"].clone();
    intent["config"] = json!({"headers": {"Authorization": "${secret:list-key}"}});
    ok(&c, Method::PUT, "/feed-providers/firehol", intent.clone()).await;
    const NEW: &str = "https://iplists.firehol.org/files/firehol_level1.netset";
    const OLD: &str = "https://old-lists.example/files/level1.netset";
    // What an earlier release's preset resolved: another host.
    sql(&c, "UPDATE feed_providers SET config_json = '{\"url\": \"https://old-lists.example/files/level1.netset\", \"headers\": {\"Authorization\": \"${secret:list-key}\"}}' WHERE id = 'firehol'").await;
    let c = restarted(c).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], OLD, "kept at start: {p}");
    let (_, v) = get(&c, "/feed-providers/firehol/resolved").await;
    assert_eq!(v["effective"]["config"]["url"], OLD, "the view shows what runs: {v}");
    assert!(v["preset_problem"].as_str().is_some_and(|w| w.contains("another host")), "{v}");
    // A save that changes nothing of the source (a rename) keeps it.
    let mut renamed = intent.clone();
    renamed["name"] = json!("FireHOL");
    ok(&c, Method::PUT, "/feed-providers/firehol", renamed.clone()).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], OLD, "kept by a selection-only save: {p}");
    // So does a save of another of its settings: that one applies, on the old source.
    let mut edited = renamed.clone();
    edited["config"]["headers"]["User-Agent"] = json!("picket");
    ok(&c, Method::PUT, "/feed-providers/firehol", edited.clone()).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], OLD, "kept by a save of another setting: {p}");
    assert_eq!(p["config"]["headers"]["User-Agent"], "picket", "{p}");
    // What a save no longer sets is no longer applied: the source stays, the header goes.
    ok(&c, Method::PUT, "/feed-providers/firehol", renamed.clone()).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], OLD, "{p}");
    assert!(p["config"]["headers"].get("User-Agent").is_none(), "{p}");
    assert!(p["config"]["headers"].get("Authorization").is_some(), "{p}");
    // The old address set here is no move; taking it out again sets none, so it stays.
    let mut pinned = renamed.clone();
    pinned["config"]["url"] = json!(OLD);
    ok(&c, Method::PUT, "/feed-providers/firehol", pinned).await;
    ok(&c, Method::PUT, "/feed-providers/firehol", renamed.clone()).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], OLD, "an address taken out approves no move: {p}");
    // Setting the address here approves the new host.
    let mut approved = edited;
    approved["config"]["url"] = json!(NEW);
    ok(&c, Method::PUT, "/feed-providers/firehol", approved).await;
    let (_, p) = get(&c, "/feed-providers/firehol").await;
    assert_eq!(p["config"]["url"], NEW, "{p}");
}
