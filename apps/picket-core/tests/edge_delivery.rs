//! What core asks an edge to run, in separate channels (decision record 0131): a request that
//! can't be applied is refused, and one that stops applying is retired, never left pending
//! (#154); secrets travel sealed to the edge's own key, in an envelope that holds only what that
//! edge needs, with no value in configs, exports, history or anything else core stores (#122);
//! and a rotation shows as applied only once the edge reports using it (#169).

use crate::common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::bundles::ui;
use common::edge::{FakeEdge, eventually, heartbeat, hello, recv_changed, send};
use jiff::Timestamp;
use picket_api::envelope::{self, Envelope, KeyPair};
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_core::edges::requests::{RequestState, RequestView};
use picket_core::edges::secrets::{DeliveryState, SecretOnEdge};
use picket_core::error::CoreError;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

/// A lookup provider whose requests carry `${secret:<secret>}`.
fn provider(id: &str, secret: &str) -> Value {
    json!({"id": id, "name": id, "module": "http_json",
        "config": {"url": "https://lookup.example/{domain}", "headers": {"X-Token": format!("${{secret:{secret}}}")},
                   "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}})
}

/// Profile `kids` with these (provider, mode) attachments.
fn profile(attach: &[(&str, &str)]) -> Value {
    let lp: Vec<Value> = attach
        .iter()
        .map(|(p, m)| json!({"provider": p, "timing": m}))
        .collect();
    json!({"id": "kids", "name": "Kids", "lookup_providers": lp})
}

async fn apply(c: &common::Core, kind: EntityKind, op: Op) {
    c.state.config.apply(kind, op, Actor::cli(), None).await.unwrap();
}

async fn set_secret(c: &common::Core, name: &str, value: &str) -> StatusCode {
    ui(c, Method::PUT, &format!("/secrets/{name}"))
        .json(&json!({"value": value}))
        .send()
        .await
        .unwrap()
        .status()
}

/// `edge`'s request of `kind` (and lookup provider) as its page shows it.
async fn request(c: &common::Core, edge: &str, kind: &str, provider: Option<&str>) -> Option<RequestView> {
    let v = picket_core::edges::status::view(&c.state, edge).await.unwrap();
    v.requests
        .into_iter()
        .find(|r| r.kind == kind && r.provider.as_deref() == provider)
}

/// A hello reporting `kp` as the edge's secrets key.
fn hello_with_key(boot: &str, kp: &KeyPair) -> Value {
    let mut h = hello(boot);
    h["have"]["secrets_key"] = serde_json::to_value(kp.report()).unwrap();
    h
}

/// The envelope the edge's manifest names now, fetched as the edge fetches it, verified and
/// opened with `kp`: (id, revisions, values). `None` while the manifest names none.
async fn opened(a: &FakeEdge, kp: &KeyPair) -> Option<(String, BTreeMap<String, String>, BTreeMap<String, String>)> {
    let (_, _, m) = a.manifest(None).await;
    let id = m["secrets"]["id"].as_str()?.to_string();
    assert_eq!(m["secrets"]["key"], kp.id().as_str(), "sealed to the key the edge reported");
    let r = a.get(&format!("/objects/secrets/{}/{id}.json", a.fp_path)).await;
    assert_eq!(r.status(), 200);
    let bytes = r.bytes().await.unwrap();
    assert_eq!(picket_api::ids::object_id(&bytes), id, "the envelope's id is its BLAKE3");
    let env = Envelope::parse(&bytes).unwrap();
    let o = envelope::open(&env, &a.id, &[kp]).unwrap();
    assert_eq!(o.revisions, env.revisions, "the revisions readable without the key are the sealed ones");
    Some((id, o.revisions, o.values))
}

/// Where secret `name` stands on `edge` (the Secrets page).
async fn on_edge(c: &common::Core, name: &str, edge: &str) -> Option<SecretOnEdge> {
    picket_core::edges::secrets::views(&c.state)
        .await
        .unwrap()
        .into_iter()
        .find(|v| v.name == name)?
        .edges
        .into_iter()
        .find(|e| e.edge == edge)
}

/// Every file under `dir` that holds `needle`.
fn files_holding(dir: &std::path::Path, needle: &[u8]) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_holding(&p, needle));
        } else if std::fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle)) {
            out.push(p);
        }
    }
    out
}

/// #154, the owner's acceptance test: a flush of a lookup provider the edge doesn't run is
/// refused; one accepted while it ran is retired once the provider stops running there
/// (detached, or deleted), and is no longer sent. None stays pending for ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_flush_that_cant_apply_is_refused_or_retired_never_pending() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    assert_eq!(set_secret(&c, "tok", "flush-test-token").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "after_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (_ws, _) = a.session(hello("b1")).await;
    assert!(eventually(|| async { a.config(None).await.0 == 200 }).await);

    // Attached async only: core calls it, the edge keeps no cache of it.
    let err = picket_core::edges::requests::flush(&c.state, &a.id, Some("q9".into()))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ConflictCode("not_on_edge", _)), "{err:?}");
    let r = ui(&c, Method::POST, &format!("/edges/{}/flush", a.id))
        .json(&json!({"provider": "q9"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert!(r.text().await.unwrap().contains("not_on_edge"));
    assert!(request(&c, &a.id, "flush_lookups", Some("q9")).await.is_none(), "nothing recorded");

    // Attached sync: accepted and carried in the manifest's requests.
    apply(&c, EntityKind::Profile, Op::Update("kids".into(), profile(&[("q9", "before_answer")]))).await;
    assert!(eventually(|| async { !a.config(None).await.2["lookup_providers"]["q9"].is_null() }).await);
    let id = picket_core::edges::requests::flush(&c.state, &a.id, Some("q9".into()))
        .await
        .unwrap();
    assert!(eventually(|| async { a.manifest(None).await.2["requests"]["flush_lookups"]["q9"] == id.as_str() }).await);
    let r = request(&c, &a.id, "flush_lookups", Some("q9")).await.unwrap();
    assert_eq!((r.state, r.pending), (RequestState::Pending, true));

    // Detached before the edge applied it: retired, no longer sent.
    apply(&c, EntityKind::Profile, Op::Update("kids".into(), profile(&[("q9", "after_answer")]))).await;
    assert!(
        eventually(|| async {
            request(&c, &a.id, "flush_lookups", Some("q9"))
                .await
                .is_some_and(|r| r.state == RequestState::Retired)
        })
        .await
    );
    let r = request(&c, &a.id, "flush_lookups", Some("q9")).await.unwrap();
    assert_eq!(r.retired_reason.as_deref(), Some("provider_not_on_edge"));
    assert!(!r.pending && r.retired_at.is_some());
    // Retirement is committed before publication. Inspect the requests in the same
    // manifest that delivers the config without q9.
    assert!(
        eventually(|| async {
            let (status, _, config) = a.config(None).await;
            assert_eq!(status, 200);
            let providers = config["lookup_providers"].as_object().expect("published lookup providers");
            if providers.contains_key("q9") {
                return false;
            }
            assert!(config["requests"]["flush_lookups"]["q9"].is_null(), "detached provider still has a flush");
            true
        })
        .await,
        "the detached provider's config was never published"
    );

    // Asked again once it runs there: pending again. Then the provider is deleted: retired.
    apply(&c, EntityKind::Profile, Op::Update("kids".into(), profile(&[("q9", "before_answer")]))).await;
    assert!(eventually(|| async { !a.config(None).await.2["lookup_providers"]["q9"].is_null() }).await);
    let id2 = picket_core::edges::requests::flush(&c.state, &a.id, Some("q9".into()))
        .await
        .unwrap();
    assert_ne!(id2, id);
    let r = request(&c, &a.id, "flush_lookups", Some("q9")).await.unwrap();
    assert_eq!((r.state, r.retired_reason), (RequestState::Pending, None));
    apply(&c, EntityKind::Profile, Op::Update("kids".into(), profile(&[]))).await;
    apply(&c, EntityKind::LookupProvider, Op::Delete("q9".into())).await;
    assert!(
        eventually(|| async {
            request(&c, &a.id, "flush_lookups", Some("q9"))
                .await
                .is_some_and(|r| r.state == RequestState::Retired
                    && r.retired_reason.as_deref() == Some("provider_not_on_edge"))
        })
        .await
    );
    // A flush of the DNS cache always applies, and stays pending until the edge reports it.
    let dns = picket_core::edges::requests::flush(&c.state, &a.id, None).await.unwrap();
    assert!(eventually(|| async { a.manifest(None).await.2["requests"]["flush_dns"] == dns.as_str() }).await);
    assert_eq!(
        request(&c, &a.id, "flush_dns", None).await.unwrap().state,
        RequestState::Pending
    );
}

/// #122: an edge's envelope is sealed to the key it reported and holds only the secrets its own
/// config references; nothing is sent before it reports one, and no value appears in its config,
/// manifest, the change history or any file core keeps.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_gets_only_its_secrets_sealed_to_its_key_and_no_value_is_stored_in_clear() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    assert_eq!(set_secret(&c, "tok", "edge-token-value-1").await, StatusCode::OK);
    assert_eq!(set_secret(&c, "core_only", "core-only-value").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    // Called by core only (async): its secret never goes to an edge.
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q8", "core_only"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer"), ("q8", "after_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;

    // No key reported yet: no envelope, and the Secrets page says why.
    let (ws, _) = a.session(hello("b1")).await;
    assert!(eventually(|| async { a.config(None).await.0 == 200 }).await);
    assert!(
        eventually(|| async {
            on_edge(&c, "tok", &a.id)
                .await
                .is_some_and(|e| e.state == DeliveryState::WaitingForKey)
        })
        .await
    );
    assert!(a.manifest(None).await.2["secrets"].is_null());
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert!(v.secrets_waiting_for_key && v.secrets.is_none());
    assert!(on_edge(&c, "core_only", &a.id).await.is_none(), "not needed on the edge");
    drop(ws);

    // The edge reports its key: an envelope sealed to it, with only `tok`.
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b2", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    let (env, revisions, values) = opened(&a, &kp).await.unwrap();
    assert_eq!(values, BTreeMap::from([("tok".to_string(), "edge-token-value-1".to_string())]));
    assert_eq!(revisions.keys().collect::<Vec<_>>(), ["tok"]);
    // Another key opens nothing.
    let bytes = a
        .get(&format!("/objects/secrets/{}/{env}.json", a.fp_path))
        .await
        .bytes()
        .await
        .unwrap();
    let other = KeyPair::generate().unwrap();
    assert!(envelope::open(&Envelope::parse(&bytes).unwrap(), &a.id, &[&other]).is_err());
    // Another edge can't fetch it.
    let b = FakeEdge::registered(&c, "edge-b").await;
    let (_wsb, _) = b.session(hello("b1")).await;
    let r = b.get(&format!("/objects/secrets/{}/{env}.json", a.fp_path)).await;
    assert!(r.status().is_client_error(), "{}", r.status());

    // The config names the secret; no value anywhere.
    let (_, _, cfg) = a.config(None).await;
    let text = cfg.to_string();
    assert!(text.contains("${secret:tok}"), "{text}");
    let r = ui(&c, Method::GET, "/config-changes?limit=500").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let journal = r.text().await.unwrap();
    assert!(journal.contains("${secret:tok}"), "the history names the secret");
    let r = ui(&c, Method::GET, &format!("/edges/{}/config", a.id)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let preview = r.text().await.unwrap();
    assert!(preview.contains("${secret:tok}"), "{preview}");
    for value in ["edge-token-value-1", "core-only-value"] {
        for (what, t) in [("config", &text), ("history", &journal), ("preview", &preview)] {
            assert!(!t.contains(value), "{value} in the {what}");
        }
        let found = files_holding(c.dir.path(), value.as_bytes());
        assert!(found.is_empty(), "{value} in {found:?}");
    }
}

/// #169: a rotated secret is resealed at once, apart from the config, and shows as applied on an
/// edge only once the edge reports using the envelope that holds the new revision.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_is_pending_until_the_edge_reports_the_new_envelope() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    assert_eq!(set_secret(&c, "tok", "first").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (mut ws, _) = a.session(hello_with_key("b1", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    let (env1, revs1, _) = opened(&a, &kp).await.unwrap();
    let config1 = a.config(None).await.2["config_id"].clone();
    let beat = |envelope: &str, up: u64| {
        let mut hb = heartbeat("b1", Timestamp::now(), up, 0);
        hb["have"]["secrets"] = json!([envelope]);
        hb["have"]["secrets_key"] = serde_json::to_value(kp.report()).unwrap();
        hb
    };
    send(&mut ws, json!({"type": "heartbeat", "data": beat(&env1, 1000)})).await;
    assert!(
        eventually(|| async {
            on_edge(&c, "tok", &a.id)
                .await
                .is_some_and(|e| e.state == DeliveryState::Applied && e.applied_revision.as_ref() == revs1.get("tok"))
        })
        .await
    );

    // Rotated: a new envelope, the same config; pending while the edge still uses the old one.
    let (_, etag, _) = a.manifest(None).await;
    assert_eq!(set_secret(&c, "tok", "second").await, StatusCode::OK);
    recv_changed(&mut ws, etag.as_deref().unwrap()).await.expect("changed");
    assert!(eventually(|| async { opened(&a, &kp).await.is_some_and(|(id, _, _)| id != env1) }).await);
    let (env2, revs2, values2) = opened(&a, &kp).await.unwrap();
    assert_eq!(values2["tok"], "second");
    assert_ne!(revs2["tok"], revs1["tok"]);
    assert_eq!(a.config(None).await.2["config_id"], config1, "the config didn't change");
    let e = on_edge(&c, "tok", &a.id).await.unwrap();
    assert_eq!(e.state, DeliveryState::Pending, "{e:?}");
    assert_eq!(e.sent_revision.as_ref(), revs2.get("tok"));
    assert_eq!(e.applied_revision.as_ref(), revs1.get("tok"));
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    let item = v.rollout.secrets.clone().expect("a secrets rollout item");
    assert_ne!(item.state, picket_core::edges::rollout::ItemState::Applied, "{item:?}");
    assert_eq!(item.published, env2);

    // The edge reports the new envelope: applied.
    send(&mut ws, json!({"type": "heartbeat", "data": beat(&env2, 2000)})).await;
    assert!(
        eventually(|| async {
            on_edge(&c, "tok", &a.id)
                .await
                .is_some_and(|e| e.state == DeliveryState::Applied && e.applied_revision.as_ref() == revs2.get("tok"))
        })
        .await
    );
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert!(
        v.rollout
            .secrets
            .is_some_and(|i| i.state == picket_core::edges::rollout::ItemState::Applied)
    );
}

/// #122: a read-only source sits beside core's own store. Its names can't be written through
/// core; its values reach the edges that need them; while it can't answer, the edge keeps the
/// envelope it has rather than losing a credential that still works.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_source_serves_alongside_local_and_an_outage_keeps_the_envelope() {
    use picket_core::config::sources::testing::ReadOnly;
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let vault = Arc::new(ReadOnly {
        id: "vault".into(),
        ..Default::default()
    });
    vault
        .values
        .lock()
        .unwrap()
        .insert("vault_tok".into(), ("vault-value-1".into(), "v1".into()));
    c.state.config.secret_sources().add(vault.clone());
    assert_eq!(set_secret(&c, "tok", "local-value").await, StatusCode::OK);

    // Names another source provides can't be written or deleted here.
    let r = ui(&c, Method::PUT, "/secrets/vault_tok")
        .json(&json!({"value": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert!(r.text().await.unwrap().contains("read_only_source"));
    let r = ui(&c, Method::DELETE, "/secrets/vault_tok").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let list = picket_core::edges::secrets::views(&c.state).await.unwrap();
    let v = list.iter().find(|v| v.name == "vault_tok").unwrap();
    assert_eq!((v.source.as_str(), v.writable, v.has_value), ("vault", false, true));
    assert_eq!(v.reference, "${secret:vault_tok}");

    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q7", "vault_tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer"), ("q7", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b1", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some_and(|(_, _, v)| v.len() == 2) }).await);
    let (env, _, values) = opened(&a, &kp).await.unwrap();
    assert_eq!(values["vault_tok"], "vault-value-1");
    assert_eq!(values["tok"], "local-value");

    // The vault goes down, and a local value changes meanwhile: the envelope stays as it is.
    vault.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(set_secret(&c, "tok", "local-value-2").await, StatusCode::OK);
    c.state.edges.publisher.trigger(None);
    assert!(
        eventually(|| async {
            on_edge(&c, "vault_tok", &a.id)
                .await
                .is_some_and(|e| e.state == DeliveryState::SourceUnavailable)
        })
        .await
    );
    assert_eq!(opened(&a, &kp).await.unwrap().0, env, "kept while the vault can't answer");
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(v.unavailable_secrets, ["vault_tok"]);

    // Back: resealed with both current values.
    vault.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    c.state.edges.publisher.trigger(None);
    assert!(eventually(|| async { opened(&a, &kp).await.is_some_and(|(id, _, _)| id != env) }).await);
    assert_eq!(opened(&a, &kp).await.unwrap().2["tok"], "local-value-2");
}

/// #122: a secret an edge needs that has no value (a restored configuration names secrets
/// without values) is said on each such edge, not sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_without_a_value_is_said_per_edge() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    assert_eq!(set_secret(&c, "tok", "v").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b1", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    // Emptied (a restored configuration names secrets without values): no value to send.
    c.state
        .db
        .write(|conn| {
            conn.execute("UPDATE secrets SET value_enc = x'00' WHERE name = 'tok'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.edges.publisher.trigger(None);
    assert!(
        eventually(|| async {
            on_edge(&c, "tok", &a.id)
                .await
                .is_some_and(|e| e.state == DeliveryState::NoValue)
        })
        .await
    );
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(v.missing_secrets, ["tok"]);
}

/// Decision record 0130 with 0131: core never sends an envelope larger than an edge accepts
/// (`MAX_ENVELOPE`). The edge keeps the manifest it has, and the configuration view says why;
/// once the values fit again, they go out.
#[tokio::test(flavor = "multi_thread")]
async fn an_envelope_larger_than_an_edge_accepts_is_held_back() {
    use picket_core::edges::publish::HeldReason;
    let c = common::start_core(plain()).await;
    assert_eq!(set_secret(&c, "tok", "v").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b1", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    let before = c.state.edges.publisher.current(&a.id).unwrap();
    // 81 values of 16,000 bytes, each within its own bound, in three providers of 27 headers
    // (a provider has at most 32): more than an envelope holds.
    let big = "x".repeat(16_000);
    for i in 0..81 {
        assert_eq!(set_secret(&c, &format!("big{i:02}"), &big).await, StatusCode::OK);
    }
    let big_provider = |id: &str, from: usize, n: usize| {
        let mut p = provider(id, "tok");
        p["config"]["headers"] = (from..from + n)
            .map(|i| (format!("X-Big-{i:02}"), json!(format!("${{secret:big{i:02}}}"))))
            .collect::<serde_json::Map<_, _>>()
            .into();
        p
    };
    for b in 0..3 {
        apply(&c, EntityKind::LookupProvider, Op::Create(big_provider(&format!("b{b}"), b * 27, 27))).await;
    }
    let all = [("q9", "before_answer"), ("b0", "before_answer"), ("b1", "before_answer"), ("b2", "before_answer")];
    apply(&c, EntityKind::Profile, Op::Update("kids".into(), profile(&all))).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (served, decision) = c.state.edges.publisher.served(&a.id);
    // Bundles built since `before` may have changed its manifest; never its config or envelope.
    let served = served.unwrap();
    assert_eq!(served.config_id, before.config_id, "the edge keeps the config it has");
    assert_eq!(served.manifest.secrets, before.manifest.secrets, "and the envelope");
    let held = decision.held.expect("held back");
    assert_eq!(held.reason, HeldReason::TooLarge);
    assert!(held.message.contains("secrets envelope"), "{}", held.message);
    let view: Value = ui(&c, Method::GET, &format!("/edges/{}/config", a.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(view["held"]["reason"], "too_large", "{view}");
    assert_eq!(view["manifest_id"], served.id.as_str());

    // Four of them fit.
    apply(&c, EntityKind::LookupProvider, Op::Update("b0".into(), big_provider("b0", 0, 4))).await;
    apply(&c, EntityKind::Profile, Op::Update("kids".into(), profile(&all[..2]))).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (served, decision) = c.state.edges.publisher.served(&a.id);
    assert_ne!(served.unwrap().manifest.secrets, before.manifest.secrets);
    assert_eq!(decision.held, None);
    let (_, _, values) = opened(&a, &kp).await.unwrap();
    assert_eq!(values.len(), 5);
    assert_eq!(values.values().filter(|v| **v == big).count(), 4);
}

/// #169, decision record 0131: a secret is `applied` on an edge only while the edge uses the
/// revision its source holds now. A rotation no render has read yet is pending, and so is one a
/// hold keeps from the edge (here a lookup module it stops reporting): the edge still uses the old
/// value, so the old credential must not be revoked yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_is_pending_before_its_render_and_through_a_hold() {
    use picket_core::edges::publish::HeldReason;
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    assert_eq!(set_secret(&c, "tok", "first").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (mut ws, _) = a.session(hello_with_key("b1", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    let (env1, revs1, _) = opened(&a, &kp).await.unwrap();
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["have"]["secrets"] = json!([env1]);
    hb["have"]["secrets_key"] = serde_json::to_value(kp.report()).unwrap();
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            on_edge(&c, "tok", &a.id)
                .await
                .is_some_and(|e| e.state == DeliveryState::Applied)
        })
        .await
    );

    // The source holds a new revision; no render has read it (nothing triggers one).
    c.state
        .db
        .write(|conn| {
            conn.execute("UPDATE secrets SET revision = 'r-unrendered' WHERE name = 'tok'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let e = on_edge(&c, "tok", &a.id).await.unwrap();
    assert_eq!(e.state, DeliveryState::Pending, "{e:?}");
    assert_eq!(e.applied_revision.as_ref(), revs1.get("tok"));

    // The edge stops reporting the module its provider needs: core keeps its manifest. A
    // rotation now stays pending for as long as the hold lasts.
    c.state.edges.hub.update_live(&a.id, |l| {
        if let Some(h) = l.hello.as_mut() {
            h.lookup_modules = vec![];
        }
    });
    assert_eq!(set_secret(&c, "tok", "second").await, StatusCode::OK);
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (served, decision) = c.state.edges.publisher.served(&a.id);
    assert_eq!(decision.held.map(|h| h.reason), Some(HeldReason::MissingModule));
    let served = served.unwrap();
    assert_eq!(served.envelope.as_ref().map(|e| e.id.as_str()), Some(env1.as_str()), "the edge keeps its envelope");
    let e = on_edge(&c, "tok", &a.id).await.unwrap();
    assert_eq!(e.state, DeliveryState::Pending, "{e:?}");
    assert_eq!(e.sent_revision.as_ref(), revs1.get("tok"));
    assert_eq!(e.applied_revision.as_ref(), revs1.get("tok"));
}

/// #154 with decision record 0131: a seal that fails is that edge's alone. 271 secrets for one
/// edge (written around validation, which refuses them) hold that edge on the manifest it has,
/// and another edge still gets the new configuration.
#[tokio::test(flavor = "multi_thread")]
async fn too_many_secrets_hold_one_edge_and_the_others_still_converge() {
    use picket_core::edges::publish::HeldReason;
    let c = common::start_core(plain()).await;
    assert_eq!(set_secret(&c, "tok", "v").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b1", &kp)).await;
    // edge-b reports its lookup modules (so its synchronous providers may render) but no key.
    let (_ws_b, _) = b.session(hello("b2")).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    let before = c.state.edges.publisher.current(&a.id).unwrap();
    // Nine providers of 30 secrets each: each within its own bounds.
    for i in 0..270 {
        assert_eq!(set_secret(&c, &format!("s{i:03}"), "v").await, StatusCode::OK);
    }
    let mut attach = vec![("q9".to_string(), "before_answer")];
    for p in 0..9 {
        let id = format!("p{p}");
        let mut body = provider(&id, "tok");
        body["config"]["headers"] = (p * 30..p * 30 + 30)
            .map(|i| (format!("X-S{i:03}"), json!(format!("${{secret:s{i:03}}}"))))
            .collect::<serde_json::Map<_, _>>()
            .into();
        apply(&c, EntityKind::LookupProvider, Op::Create(body)).await;
        attach.push((id, "before_answer"));
    }
    let attach: Vec<(&str, &str)> = attach.iter().map(|(p, m)| (p.as_str(), *m)).collect();
    // Validation refuses it...
    let refused = c
        .state
        .config
        .apply(EntityKind::Profile, Op::Update("kids".into(), profile(&attach)), Actor::cli(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, CoreError::Validation(issues) if issues.iter().any(|i| i.code == "too_many_secrets")),
        "{refused:?}"
    );
    // ...so it is written around it, as an older release could have stored it.
    let def: picket_core::config::model::ProfileDef = serde_json::from_value(profile(&attach)).unwrap();
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            picket_core::config::store::write_profile(&tx, &def)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (served, decision) = c.state.edges.publisher.served(&a.id);
    let served = served.unwrap();
    assert_eq!(served.config_id, before.config_id, "edge-a keeps its config");
    assert_eq!(served.manifest.secrets, before.manifest.secrets, "and its envelope");
    let held = decision.held.expect("edge-a is held");
    assert_eq!(held.reason, HeldReason::TooLarge);
    assert!(held.message.contains("271 secrets"), "{}", held.message);
    // edge-b, which reported no key (nothing to seal), runs the new configuration.
    let (served_b, decision_b) = c.state.edges.publisher.served(&b.id);
    assert_eq!(decision_b.held, None);
    assert_eq!(served_b.unwrap().config.lookup_providers.len(), 10);
}

/// Decision record 0131, Sealing: a config held over its budgets keeps the secrets it references
/// even when the model no longer does. Here its provider moves to another secret while the hold
/// lasts: the edge still runs the held config, so its envelope keeps the old value.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_config_keeps_the_secrets_the_model_no_longer_references() {
    use common::bundles::{build, save};
    use picket_core::edges::publish::HeldReason;
    let c = common::start_core(plain()).await;
    assert_eq!(set_secret(&c, "tok", "first").await, StatusCode::OK);
    assert_eq!(set_secret(&c, "tok2", "other").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b1", &kp)).await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    let h = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    // The edge's head grows past a lowered budget: held, on the config it has.
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 20971520) WHERE head_id = ?1",
                [h],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let m = c.state.config.model().await.unwrap();
    let mut def = m.edges.get(&a.id).unwrap().clone();
    def.settings.bundle_budget_mib = 16;
    apply(&c, EntityKind::Edge, Op::Update(a.id.clone(), serde_json::to_value(&def).unwrap())).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (_, decision) = c.state.edges.publisher.served(&a.id);
    assert_eq!(decision.held.map(|h| h.reason), Some(HeldReason::OverBudget));
    let held_config = c.state.edges.publisher.current(&a.id).unwrap().config_id.clone();

    // The provider moves to tok2; the hold lasts.
    apply(&c, EntityKind::LookupProvider, Op::Update("q9".into(), provider("q9", "tok2"))).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (served, decision) = c.state.edges.publisher.served(&a.id);
    assert_eq!(decision.held.map(|h| h.reason), Some(HeldReason::OverBudget));
    let served = served.unwrap();
    assert_eq!(served.config_id, held_config, "the held config runs");
    assert!(served.missing_secrets.is_empty(), "{:?}", served.missing_secrets);
    let (_, _, values) = opened(&a, &kp).await.expect("the manifest still names an envelope");
    assert_eq!(values.get("tok").map(String::as_str), Some("first"));
}

/// Decision record 0131: deleting an edge deletes its secrets key, the envelopes sealed to it and
/// its manifests.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_edge_deletes_its_key_envelopes_and_manifests() {
    let c = common::start_core(plain()).await;
    assert_eq!(set_secret(&c, "tok", "v").await, StatusCode::OK);
    apply(&c, EntityKind::LookupProvider, Op::Create(provider("q9", "tok"))).await;
    apply(&c, EntityKind::Profile, Op::Create(profile(&[("q9", "before_answer")]))).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let kp = KeyPair::generate().unwrap();
    let (_ws, _) = a.session(hello_with_key("b1", &kp)).await;
    assert!(eventually(|| async { opened(&a, &kp).await.is_some() }).await);
    let rows = |id: String| {
        let db = c.state.db.clone();
        async move {
            db.read(move |conn| {
                let n = |t: &str| -> rusqlite::Result<i64> {
                    conn.query_row(&format!("SELECT count(*) FROM {t} WHERE edge_id = ?1"), [&id], |r| r.get(0))
                };
                Ok::<_, anyhow::Error>((n("edge_keys")?, n("edge_envelopes")?, n("edge_manifests")?))
            })
            .await
            .unwrap()
        }
    };
    let (keys, envelopes, manifests) = rows(a.id.clone()).await;
    assert!(keys == 1 && envelopes >= 1 && manifests >= 1, "{keys} {envelopes} {manifests}");
    apply(&c, EntityKind::Edge, Op::Delete(a.id.clone())).await;
    assert_eq!(rows(a.id.clone()).await, (0, 0, 0));
}

/// Insert without a config-change trigger so a test can exercise the first publication.
async fn unpublished_edge(c: &common::Core) {
    c.state.db.write(|db| {
        let tx = db.transaction()?;
        let edge = serde_json::from_value(json!({"id": "new-edge", "name": "New edge",
            "platform": "debian", "key": format!("SHA256:{}", "A".repeat(43))}))?;
        picket_core::config::store::write_edge(&tx, &edge)?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
}

/// #247: a whole-pass render failure does not break the config GET's nothing-served view.
#[tokio::test(flavor = "multi_thread")]
async fn an_unpublished_edges_config_get_survives_a_render_failure() {
    let c = common::start_core(plain()).await;
    common::settled(&c).await;
    unpublished_edge(&c).await;
    c.state.db.write(|db| {
        db.execute("DROP TABLE verdict_set_state", [])?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    assert!(c.state.edges.publisher.render(&c.state, None).await.is_err());
    assert!(c.state.edges.publisher.current("new-edge").is_none());
    let response = ui(&c, Method::GET, "/edges/new-edge/config").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: Value = response.json().await.unwrap();
    for field in ["id", "config", "manifest_id", "manifest", "published_at"] {
        assert!(view[field].is_null(), "{field}: {view}");
    }
    assert!(c.state.edges.publisher.current("new-edge").is_none());
    c.stop.cancel();
}

/// One edge's failed request read must not discard the other edges' first publications.
#[tokio::test(flavor = "multi_thread")]
async fn an_edges_render_failure_does_not_block_healthy_edges() {
    let c = common::start_core(plain()).await;
    common::settled(&c).await;
    unpublished_edge(&c).await;
    c.state.db.write(|db| {
        let tx = db.transaction()?;
        for id in ["a-edge", "bad-edge"] {
            let edge = serde_json::from_value(json!({"id": id, "name": id,
                "platform": "debian", "key": picket_api::ids::fingerprint_spki(id.as_bytes())}))?;
            picket_core::config::store::write_edge(&tx, &edge)?;
        }
        // Inject a read failure for just this edge: SQLite accepts the TEXT, but it isn't UTF-8.
        tx.execute("INSERT INTO edge_requests(edge_id, kind, request_id, requested_at)
            VALUES ('bad-edge', 'flush_dns', CAST(x'ff' AS TEXT), ?1)", [picket_core::util::now_ts()])?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    assert!(picket_core::edges::requests(&c.state.db, "bad-edge").await.is_err());

    // The healthy edges sort before and after the failing one. Both must publish, while the
    // error still reaches the render loop so it retries rather than reporting idle/success.
    assert!(c.state.edges.publisher.render(&c.state, None).await.is_err());
    for edge in ["a-edge", "new-edge"] {
        assert!(c.state.edges.publisher.current(edge).is_some(), "{edge} must publish");
    }
    assert!(c.state.edges.publisher.current("bad-edge").is_none());
    assert!(c.state.edges.publisher.render(&c.state, None).await.is_err(),
        "unchanged healthy manifests must not hide the error on the next retry");

    c.state.db.write(|db| {
        db.execute("UPDATE edge_requests SET request_id = '0123456789abcdef' WHERE edge_id = 'bad-edge'", [])?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert!(c.state.edges.publisher.current("bad-edge").is_some(), "the failed edge recovers on retry");
    c.stop.cancel();
}

/// #247: unknown ids use the same capacity; refusing one never mutates the existing list.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_capacity_is_atomic_and_a_full_list_fits_the_manifest() {
    use picket_core::edges::requests::{MAX_REVOKED_ALLOWS, refresh_revoke_list};
    let c = common::start_core(plain()).await;
    common::settled(&c).await;
    unpublished_edge(&c).await;
    c.state.db.write(|db| {
        let tx = db.transaction()?;
        for n in 0..MAX_REVOKED_ALLOWS {
            tx.execute("INSERT INTO temp_allows(edge_id, allow_id, revoke_requested_at)
                VALUES ('new-edge', ?1, ?2)", rusqlite::params![format!("a-{n:04}"), picket_core::util::now_ts()])?;
        }
        refresh_revoke_list(&tx, "new-edge")?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let original = picket_core::edges::requests(&c.state.db, "new-edge").await.unwrap();
    let response = ui(&c, Method::POST, "/edges/new-edge/allows/extra/revoke")
        .json(&json!({})).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response.json::<Value>().await.unwrap()["error"]["code"], "revoke_list_full");
    assert_eq!(picket_core::edges::requests(&c.state.db, "new-edge").await.unwrap(), original);
    let repeat = picket_core::edges::requests::revoke_allow(&c.state, "new-edge", "a-0000").await.unwrap();
    assert_eq!(repeat, original.revoked_allows.as_ref().unwrap().id);

    let model = c.state.config.model().await.unwrap();
    let mut state = picket_core::edges::EdgeState::of_model(&model);
    state.requests = original;
    // Exercise worst-case escaping, not just ordinary ASCII ids.
    state.requests.revoked_allows.as_mut().unwrap().allows = (0..MAX_REVOKED_ALLOWS)
        .map(|n| format!("{n:04}{}", "\u{0001}".repeat(60))).collect();
    let mut rendered = picket_core::edges::render(&model, "new-edge", &state).unwrap();
    // Fill the other bounded collections too, including the envelope added after render.
    rendered.manifest.bundles = (0..picket_core::config::validate::max_entities(EntityKind::Bundle))
        .map(|n| (format!("{n:04}{}", "b".repeat(60)), "0".repeat(64))).collect();
    rendered.manifest.verdict_sets = (0..picket_core::config::validate::max_entities(EntityKind::LookupProvider))
        .map(|n| (format!("{n:04}{}", "p".repeat(60)), "0".repeat(64))).collect();
    rendered.manifest.requests.flush_lookups = rendered.manifest.verdict_sets.clone();
    rendered.manifest.requests.granted_allows = (0..picket_api::edge_config::MAX_GRANTED_ALLOWS)
        .map(|n| picket_api::edge_config::GrantedAllow {
            id: format!("g-{n:012x}"), source_addr: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into(),
            target: "x".repeat(253), device: Some("d".repeat(128)),
            block_id: Some("0".repeat(64)), profile: Some("p".repeat(63)),
            ..Default::default()
        }).collect();
    rendered.manifest.secrets = Some(picket_api::edge_config::SecretsRef { id: "0".repeat(64), key: "0".repeat(64) });
    rendered.manifest.release = Some(picket_api::edge_config::ReleaseOffer {
        auto_update: true, version: "v".repeat(64), blake3: "0".repeat(64), install_now: None,
    });
    rendered.manifest.requests.flush_dns = Some("0".repeat(16));
    rendered.manifest.requests.install_now = Some(picket_api::edge_config::InstallNow {
        id: "0".repeat(16), version: "v".repeat(64), blake3: "0".repeat(64),
        downgrade_from: Some("v".repeat(64)),
    });
    let bytes = picket_core::edges::render::manifest_bytes(&rendered.manifest).unwrap().0;
    assert!(picket_api::edge_limits::check_object(&bytes).is_ok());

    c.state.db.write(move |db| {
        let tx = db.transaction()?;
        let ack = picket_core::edges::requests::ack_revoke_list(&tx, "new-edge", Some(&repeat))?;
        assert_eq!(ack.allows, MAX_REVOKED_ALLOWS);
        assert!(ack.changed);
        let views = picket_core::edges::requests::views(&tx, "new-edge", &Default::default())?;
        assert!(!views.iter().any(|v| v.kind == "revoked_allows"));
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    picket_core::edges::requests::revoke_allow(&c.state, "new-edge", "extra").await.unwrap();
    c.stop.cancel();
}

/// Revoking a logged allow preserves its history, including after acknowledgement.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_logged_allow_preserves_its_history() {
    let c = common::start_core(plain()).await;
    common::settled(&c).await;
    unpublished_edge(&c).await;
    c.state.db.write(|db| {
        db.execute("INSERT INTO temp_allows(edge_id, allow_id, revoke_requested_at, created_at,
            updated_at, client, target) VALUES ('new-edge', 'logged-allow', NULL, ?1, ?1, '192.0.2.1', 'example.com')",
            [picket_core::util::now_ts()])?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let id = picket_core::edges::requests::revoke_allow(&c.state, "new-edge", "logged-allow").await.unwrap();
    let pending = picket_core::edges::requests(&c.state.db, "new-edge").await.unwrap().revoked_allows.unwrap();
    assert_eq!(pending.id, id);
    assert_eq!(pending.allows, ["logged-allow"]);
    c.state.db.write(move |db| {
        let tx = db.transaction()?;
        let ack = picket_core::edges::requests::ack_revoke_list(&tx, "new-edge", Some(&id))?;
        assert_eq!(ack.allows, 1);
        let history: (String, String, bool) = tx.query_row("SELECT client, target, revoke_acked_at IS NOT NULL
            FROM temp_allows WHERE edge_id = 'new-edge' AND allow_id = 'logged-allow'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        assert_eq!(history, ("192.0.2.1".into(), "example.com".into(), true));
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    c.stop.cancel();
}
