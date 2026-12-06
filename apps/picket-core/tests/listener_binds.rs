//! Listener binds and paths an edge doesn't allow (core.md §4): flagged binds, and DoH paths stored
//! before the path rule shown as config issues.

use crate::common;
use common::bundles::{get, put_entity};
use common::edge::FakeEdge;
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread")]
async fn binds_an_edge_does_not_allow_are_flagged() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let edge = FakeEdge::registered(&c, "e1").await;
    put_entity(
        &c,
        "listeners",
        "lan-dot",
        json!({"id": "lan-dot", "name": "lan-dot", "proto": "dot", "bind": "192.168.1.1:853", "tls": {"managed": "dns.home.arpa"}, "edges": [edge.id]}),
    )
    .await;
    let flagged = |v: &Value| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == json!("bind_not_allowed") && i["id"] == json!("lan-dot"))
    };
    let (_, v) = get(&c, "/config/issues").await;
    assert!(!flagged(&v), "no hello yet: nothing reported");
    let (mut ws, _) = edge
        .session(json!({"edge_version": picket_api::VERSION, "arch": "x86_64", "os": "debian", "kernel": "6",
                        "platform": "debian", "firmware": null, "mem_total": 1, "mem_available": 1,
                        "allowed_binds": ["192.168.1.1:53"], "updates_enabled": true, "boot": "b1", "starts": 1,
                        "conditions": [], "applied": {}, "have": {}}))
        .await;
    assert!(
        common::edge::eventually(|| async {
            let (_, v) = get(&c, "/config/issues").await;
            flagged(&v)
        })
        .await,
        "a bind the edge's allowed_binds doesn't hold is flagged"
    );
    let _ = common::edge::closed(&mut ws).await;
}

/// edge.md §6: a DoH path an older release stored that today's rule refuses (a query, a dot
/// segment) is listed in the config issues, by upstream id with the rule, so the owner sees it
/// after the upgrade (the edge drops such an upstream). A `dns` lookup provider names a group
/// (#11), so its servers' paths are the group's upstreams'.
#[tokio::test(flavor = "multi_thread")]
async fn doh_paths_stored_before_the_path_rule_are_config_issues() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    put_entity(
        &c,
        "upstreams",
        "old-doh",
        json!({"id": "old-doh", "name": "old-doh", "protocol": "doh", "ip": "192.0.2.53", "port": 443,
               "tls_host": "dns.example", "path": "/dns-query", "operator": "me"}),
    )
    .await;
    let issues = || async {
        let (_, v) = get(&c, "/config/issues").await;
        v["items"].as_array().unwrap().clone()
    };
    assert!(
        !issues().await.iter().any(|i| i["id"] == "old-doh"),
        "a valid path: no issue"
    );
    // As an older release saved it (its rule took this): the row and the intent it resolves from.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE upstreams SET path = '/dns-query?x=1', intent_json = replace(intent_json, '/dns-query', '/dns-query?x=1')
                 WHERE id = 'old-doh'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let now = issues().await;
    let up = now
        .iter()
        .find(|i| i["id"] == "old-doh")
        .unwrap_or_else(|| panic!("the upstream is listed: {now:?}"));
    assert_eq!(
        (up["severity"].as_str(), up["code"].as_str()),
        (Some("error"), Some("bad_path")),
        "{up}"
    );
    assert!(
        up["message"].as_str().unwrap().contains("query or fragment"),
        "{up}"
    );
}
