//! #12: lookup providers, upstreams and upstream groups store their intent and inherit live
//! defaults. One made from a preset (or from the code defaults alone) stores only what the admin
//! set; the rest follows the release's defaults and the preset as it builds it, with each field's
//! provenance. A group preset's members are the group's own upstreams, built on every read.

use crate::common;

use common::bundles::get;
use common::feeds::ui;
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

/// A group from the `quad9` group preset (#12), as a `dns` provider names it.
async fn quad9_group(c: &common::Core, id: &str, transport: &str) {
    ok(
        c,
        Method::POST,
        "/upstream-groups",
        json!({"id": id, "name": id, "preset": {"id": "quad9", "params": {"transport": transport}}}),
    )
    .await;
}

/// A `dns` provider from the `quad9` preset, asking group `q9`.
fn quad9() -> Value {
    json!({"id": "q9", "name": "Quad9", "module": "dns", "preset": {"id": "quad9"}, "config": {"servers": {"group": "q9"}}})
}

/// Both inheritance paths for a new provider, sparse saves, explicit overrides that equal the
/// inherited value, explicit `null`, reset, a swapped preset, and the provenance the UI shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn providers_inherit_from_defaults_and_presets() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    quad9_group(&c, "q9", "dot").await;
    // Defaults → Preset → provider: only the overrides are sent.
    let mut body = quad9();
    body["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::POST, "/lookup-providers", body.clone()).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["config"]["servers"], json!({"group": "q9"}), "its group: {p}");
    assert!(p["config"].get("transport").is_none(), "the group's members say");
    assert_eq!(p["config"]["rules"].as_array().unwrap().len(), 4, "from the preset");
    assert_eq!(p["category"], "security", "the preset's category");
    assert_eq!(p["cache"]["clean_ttl_s"], 60);
    assert_eq!(p["cache"]["block_ttl_s"], 86_400, "the code default");
    let (st, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["stored"]["cache"], json!({"clean_ttl_s": 60}), "only the overrides are stored: {v}");
    assert_eq!(v["stored"]["config"], json!({"servers": {"group": "q9"}}), "the preset's config isn't copied");
    assert_eq!(v["stored"]["preset"]["id"], "quad9");
    let prov = &v["provenance"];
    assert_eq!(prov["config.rules"]["source"], "preset");
    assert_eq!(prov["config.rules"]["preset"], "quad9");
    assert_eq!(prov["config.servers.group"]["source"], "override");
    assert_eq!(prov["cache.block_ttl_s"]["source"], "default");
    assert_eq!(prov["cache.clean_ttl_s"], json!({"source": "override", "inherited": 21_600, "inherited_from": "default"}));
    let layers: Vec<&str> = v["chain"].as_array().unwrap().iter().map(|l| l["layer"].as_str().unwrap()).collect();
    assert_eq!(layers, ["defaults", "preset", "provider"]);
    assert_eq!(v["chain"][1]["title"], "Quad9");

    // A sparse save of other fields keeps the overrides it sends and inherits the rest; an
    // explicit value equal to the inherited one stays an override; `null` is a value.
    let mut edit = quad9();
    edit["name"] = json!("Quad9 (filtering)");
    edit["cache"] = json!({"block_ttl_s": 86_400});
    edit["recheck"] = json!({"max_per_day": null});
    edit["config"]["self_test"] = Value::Null;
    ok(&c, Method::PUT, "/lookup-providers/q9", edit).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["name"], "Quad9 (filtering)");
    assert_eq!(v["effective"]["cache"]["clean_ttl_s"], 21_600, "left out: inherited again (reset)");
    assert_eq!(v["provenance"]["cache.clean_ttl_s"]["source"], "default");
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["source"], "override", "equal, but set here");
    assert_eq!(v["effective"]["recheck"]["max_per_day"], Value::Null);
    assert_eq!(v["provenance"]["recheck.max_per_day"]["source"], "override");
    assert_eq!(v["effective"]["config"]["self_test"], Value::Null, "the preset's self-test is turned off");
    assert_eq!(v["provenance"]["config.self_test"]["inherited"]["name"], "isitblocked.org");

    // Swapping the preset swaps what is inherited; the overrides stay.
    let mut nx = quad9();
    nx["preset"] = json!({"id": "nextdns", "params": {"self_test": "denied.example"}});
    nx["cache"] = json!({"block_ttl_s": 86_400});
    ok(&c, Method::PUT, "/lookup-providers/q9", nx).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["category"], "mixed");
    assert_eq!(v["effective"]["config"]["self_test"]["name"], "denied.example");
    assert_eq!(v["effective"]["config"]["rules"].as_array().unwrap().len(), 2);
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["source"], "override");

    // Defaults → provider, no preset.
    ok(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "own", "name": "Own", "module": "dns", "config": {"servers": {"group": "cloudflare"}}}),
    )
    .await;
    let (_, v) = get(&c, "/lookup-providers/own/resolved").await;
    assert_eq!(v["chain"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["provenance"]["config.servers.group"]["source"], "override");
    assert_eq!(v["provenance"]["fail_mode"]["source"], "default");
    // The module's own defaults are resolved on core: the effective config (and so the edge's)
    // holds them, as defaults; the transport is the group's.
    assert_eq!(v["effective"]["config"]["qtype"], "A");
    assert!(v["effective"]["config"].get("transport").is_none(), "{v}");
    assert_eq!(v["provenance"]["config.qtype"]["source"], "default");
    // An unknown setting is refused at any depth, never stored unread.
    let (st, v) = send(&c, Method::PUT, "/lookup-providers/own", json!({"id": "own", "name": "Own", "module": "dns",
        "config": {"servers": {"group": "cloudflare"}}, "cache": {"api_key": "x"}}))
    .await;
    assert!(st.is_client_error() && v.to_string().contains("cache.api_key"), "{st} {v}");
    // A server list of its own, or a transport, is refused: a provider names a group (#11).
    for config in [
        json!({"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]}),
        json!({"servers": {"group": "cloudflare"}, "transport": "dot"}),
    ] {
        let (st, v) = send(&c, Method::PUT, "/lookup-providers/own", json!({"id": "own", "name": "Own", "module": "dns", "config": config})).await;
        assert!(st.is_client_error(), "{st} {v}");
        assert!(v.to_string().contains("servers_group_only") || v.to_string().contains("transport_from_group"), "{v}");
    }

    // A draft's view changes nothing.
    let (st, v) = send(&c, Method::POST, "/lookup-modules/dns/resolve", json!({"preset": {"id": "nextdns", "params": {"self_test": "x.example"}}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["effective"]["config"]["self_test"]["name"], "x.example");
    assert_eq!(v["effective"]["category"], "mixed");
    let (st, v) = send(&c, Method::POST, "/lookup-modules/dns/resolve", json!({"preset": {"id": "nope"}})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(v["preset_problem"].as_str().unwrap().contains("no preset"), "{v}");
    // A provider may be called `resolve`: the draft view lives outside the providers' ids.
    ok(&c, Method::POST, "/lookup-providers", json!({"id": "resolve", "name": "R", "module": "dns", "config": {"servers": {"group": "q9"}}})).await;
    let (st, _) = get(&c, "/lookup-providers/resolve").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(&c, Method::POST, "/lookup-modules/nope/resolve", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // A preset that doesn't exist or doesn't build is refused on save.
    let (st, v) = send(&c, Method::POST, "/lookup-providers", json!({"id": "bad", "name": "Bad", "module": "dns", "preset": {"id": "nope"},
        "config": {"servers": {"group": "q9"}}}))
    .await;
    assert!(st.is_client_error(), "{v}");
    assert!(v.to_string().contains("bad_preset"), "{v}");
    // Only inheritable fields are stored: an unknown one is refused, never kept unread.
    let mut extra = quad9();
    extra["$overrides"] = json!(["cache"]);
    let (st, v) = send(&c, Method::PUT, "/lookup-providers/q9", extra).await;
    assert!(st.is_client_error() && v.to_string().contains("unknown field"), "{st} {v}");
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["inherited_from"], "default", "{v}");
}

/// Upstreams and groups (#12, `config::net_live`): an upstream preset sets the endpoint, a group
/// preset gives the group its members, which the group owns; overrides, excluded slots and the
/// group's own upstreams stay the admin's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstreams_and_groups_inherit_from_presets() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let (_, presets) = get(&c, "/upstream-group-presets").await;
    let ids: Vec<&str> = presets.as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["cloudflare", "quad9", "nextdns"]);
    let (_, presets) = get(&c, "/upstream-presets").await;
    assert_eq!(presets.as_array().unwrap().len(), 3);
    // A standalone upstream from a preset, with an override.
    ok(&c, Method::POST, "/upstreams", json!({"id": "nx", "name": "NextDNS 2", "port": 8853,
        "preset": {"id": "nextdns", "params": {"profile": "abc123", "address": "v4b"}}}))
    .await;
    let (_, u) = get(&c, "/upstreams/nx").await;
    assert_eq!((u["ip"].as_str(), u["tls_host"].as_str(), u["operator"].as_str()), (Some("45.90.30.0"), Some("abc123.dns.nextdns.io"), Some("nextdns")), "{u}");
    assert_eq!(u["port"], 8853);
    let (_, v) = get(&c, "/upstreams/nx/resolved").await;
    assert_eq!(v["provenance"]["port"]["source"], "override");
    assert_eq!(v["provenance"]["port"]["inherited"], 853);
    assert_eq!(v["provenance"]["ip"]["source"], "preset");
    assert_eq!(v["stored"], json!({"id": "nx", "name": "NextDNS 2", "port": 8853, "preset": {"id": "nextdns", "params": {"profile": "abc123", "address": "v4b"}}}));
    assert_eq!(v["provenance"]["block_page_ips"]["source"], "preset", "{v}");
    // An upstream's block page addresses are the cross-check's sinkhole addresses (core.md §8),
    // in place of the old setting.
    ok(&c, Method::PUT, "/upstreams/nx", json!({"id": "nx", "name": "NextDNS 2", "port": 8853, "block_page_ips": ["146.112.61.104"],
        "preset": {"id": "nextdns", "params": {"profile": "abc123", "address": "v4b"}}}))
    .await;
    assert_eq!(c.state.config.refs().block_page_ips, vec!["146.112.61.104".parse::<std::net::IpAddr>().unwrap()]);
    // A group from a preset, leaving its IPv6 members out, with an upstream of its own.
    ok(&c, Method::POST, "/upstream-groups", json!({"id": "q9", "name": "Quad9", "strategy": "failover",
        "preset": {"id": "quad9", "params": {"transport": "dot"}}, "exclude": ["v6a", "v6b"], "upstreams": ["nx"]}))
    .await;
    let (_, g) = get(&c, "/upstream-groups/q9").await;
    assert_eq!(g["members"], json!(["q9--v4a", "q9--v4b"]), "{g}");
    assert_eq!(g["upstreams"], json!(["q9--v4a", "q9--v4b", "nx"]));
    assert_eq!(g["strategy"], "failover");
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert_eq!(v["stored"]["upstreams"], json!(["nx"]), "its own only: {v}");
    assert_eq!(v["provenance"]["optimistic"]["source"], "preset");
    assert_eq!(v["provenance"]["strategy"]["source"], "override");
    assert_eq!(v["chain"][1]["id"], "quad9");
    // Its members are built from their presets and are the group's own.
    let (_, m) = get(&c, "/upstreams/q9--v4b").await;
    assert_eq!((m["ip"].as_str(), m["owner"].as_str(), m["protocol"].as_str()), (Some("149.112.112.112"), Some("q9"), Some("dot")), "{m}");
    let (st, v) = send(&c, Method::PUT, "/upstreams/q9--v4b", json!({"name": "mine", "port": 54})).await;
    assert!(st.is_client_error() && v.to_string().contains("q9"), "{st} {v}");
    let (st, _) = send(&c, Method::DELETE, "/upstreams/q9--v4b", Value::Null).await;
    assert!(st.is_client_error(), "{st}");
    // A preset reference is `{id, params}` only: a field beside them would be stored and
    // exported unread.
    let (st, v) = send(&c, Method::POST, "/upstreams", json!({"id": "extra", "name": "x",
        "preset": {"id": "quad9", "params": {}, "token": "s3cret"}})).await;
    assert!(st.is_client_error() && v.to_string().contains("bad_preset"), "{st} {v}");
    // No other group names them, and `--` is kept for them.
    let (st, v) = send(&c, Method::POST, "/upstream-groups", json!({"id": "other", "name": "o", "upstreams": ["q9--v4a"]})).await;
    assert!(st.is_client_error() && v.to_string().contains("owned_member"), "{st} {v}");
    let (st, v) = send(&c, Method::POST, "/upstreams", json!({"id": "a--b", "name": "x", "ip": "192.0.2.1", "tls_host": "a.example", "operator": "me"})).await;
    assert!(st.is_client_error() && v.to_string().contains("--"), "{st} {v}");
    // New preset parameters change the members; what the group set stays.
    ok(&c, Method::PUT, "/upstream-groups/q9", json!({"id": "q9", "name": "Quad9", "strategy": "failover",
        "preset": {"id": "quad9", "params": {"transport": "doh"}}, "exclude": ["v6a", "v6b"], "upstreams": ["nx"]}))
    .await;
    let (_, m) = get(&c, "/upstreams/q9--v4a").await;
    assert_eq!((m["protocol"].as_str(), m["path"].as_str(), m["port"].as_u64()), (Some("doh"), Some("/dns-query"), Some(443)), "{m}");
    // A provider asks the group's members.
    ok(&c, Method::POST, "/lookup-providers", quad9()).await;
    // They survive a restart (never stored: built from the group again).
    let c = restarted(c).await;
    let (_, g) = get(&c, "/upstream-groups/q9").await;
    assert_eq!(g["upstreams"], json!(["q9--v4a", "q9--v4b", "nx"]), "{g}");
    let (st, _) = get(&c, "/upstreams/q9--v4a").await;
    assert_eq!(st, StatusCode::OK);
    // A release that can't build the group's preset keeps the group serving its last members.
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE upstream_groups SET preset_json = '{\"id\": \"gone\"}' WHERE id = 'q9'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (st, m) = get(&c, "/upstreams/q9--v4a").await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert_eq!(m["ip"], "9.9.9.9");
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert!(v["preset_problem"].is_string(), "{v}");
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE upstream_groups SET preset_json = '{\"id\": \"quad9\", \"params\": {\"transport\": \"doh\"}}' WHERE id = 'q9'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    // An intent that can't be read is kept as it is, and the upstream keeps its last definition.
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE upstreams SET intent_json = '{broken' WHERE id = 'nx'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, u) = get(&c, "/upstreams/nx").await;
    assert_eq!(u["ip"], "45.90.30.0", "{u}");
    let kept: String = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(db.query_row("SELECT intent_json FROM upstreams WHERE id = 'nx'", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(kept, "{broken", "never rewritten");
    // The system group names the `cloudflare` preset.
    let (_, g) = get(&c, "/upstream-groups/cloudflare").await;
    assert_eq!(g["preset"]["id"], "cloudflare");
    assert_eq!(g["members"].as_array().unwrap().len(), 5);
    // Removing a group's preset removes its members: a provider left asking it is refused.
    let (st, v) = send(&c, Method::PUT, "/upstream-groups/q9", json!({"id": "q9", "name": "Quad9", "upstreams": []})).await;
    assert!(st.is_client_error(), "{st} {v}");
    // A draft's view shows the members a preset would give.
    let (st, v) = send(&c, Method::POST, "/upstream-group-drafts/resolve", json!({"id": "nd", "preset": {"id": "nextdns", "params": {"profile": "abc123"}}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["effective"]["members"].as_array().unwrap().len(), 4);
    let (_, v) = send(&c, Method::POST, "/upstream-drafts/resolve", json!({"preset": {"id": "quad9", "params": {"transport": "doh"}}})).await;
    assert_eq!(v["effective"]["path"], "/dns-query");
}

/// A release that ships other defaults or presets changes inherited values at its first start,
/// with no save, and never an override: the effective rows (SQL readers included), the API and
/// core's lookup client follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_update_changes_inherited_values_only() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    quad9_group(&c, "q9", "dot").await;
    let mut body = quad9();
    body["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::POST, "/lookup-providers", body).await;
    // What an earlier release resolved and wrote: other defaults and another preset build.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE lookup_providers SET cache_json = ?1, config_json = ?2 WHERE id = 'q9'",
                [
                    json!({"block_ttl_s": 7, "clean_ttl_s": 60, "unknown_ttl_s": 7, "error_ttl_s": 7, "max_mib": 1}).to_string(),
                    json!({"servers": {"group": "q9"}, "rules": []}).to_string(),
                ],
            )?;
            db.execute("UPDATE upstream_groups SET members_json = '[]' WHERE id = 'q9'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["cache"]["block_ttl_s"], 86_400, "this release's default: {p}");
    assert_eq!(p["cache"]["clean_ttl_s"], 60, "the override stays");
    assert_eq!(p["config"]["rules"].as_array().unwrap().len(), 4, "this release's preset");
    let (_, g) = get(&c, "/upstream-groups/q9").await;
    assert_eq!(g["upstreams"].as_array().unwrap().len(), 4, "this release's group preset: {g}");
    let row: String = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(db.query_row("SELECT cache_json FROM lookup_providers WHERE id = 'q9'", [], |r| r.get(0))?))
        .await
        .unwrap();
    let row: Value = serde_json::from_str(&row).unwrap();
    assert_eq!((row["block_ttl_s"].as_u64(), row["clean_ttl_s"].as_u64()), (Some(86_400), Some(60)), "the rows SQL readers use");
    assert!(c.state.lookups.reloaded(&c.state, std::time::Duration::from_secs(10)).await);
    let client = c.state.lookups.client("q9").expect("core runs the provider");
    assert_eq!(client.settings().cache.block_ttl_s, 86_400);
    // A release without the preset keeps the last definition running, and the view shows it.
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE lookup_providers SET preset_json = '{\"id\": \"gone\"}' WHERE id = 'q9'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert!(v["preset_problem"].is_string(), "{v}");
    assert_eq!(v["effective"]["config"]["rules"].as_array().unwrap().len(), 4, "the definition core runs: {v}");
}
