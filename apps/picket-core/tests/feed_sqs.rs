//! The `sqs` trigger against a local SQS-compatible server (build-and-test.md §5 "Scheduler",
//! feed-scheduling.md §7): SigV4-signed JSON-protocol requests, messages coalesced into one
//! nudge and one check, the nudge recorded in core.db before the batch is deleted (so a restart
//! between receive and check loses none), a redelivered message id ignored, a delete reply with
//! failed entries retried, a nudge during a check, the backstop, receives failing raising
//! `feed_provider_trigger_down`, and a queue a second provider can't use.

use crate::common;

#[path = "feed_sqs/connect_proxy.rs"]
mod connect_proxy;

use std::collections::{HashSet, VecDeque};
use std::fmt::Display;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::feeds::{check_provider, ui, wait_until};
use common::{Core, client};
use jiff::Timestamp;
use picket_core::feeds::sqs::PausePoint;
use picket_core::modules::download::testkit::{Reply, ReplyBody, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const SQS: &str = "sqs.us-east-1.amazonaws.com";
const LISTS: &str = "lists.example";
const QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/lists";
/// A second queue (a trigger edited to another queue).
const OTHER: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/other";
const TEST_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const BODY: &str = "SECRET-MESSAGE-BODY {\"Records\": []}";

/// The fake queue.
#[derive(Default)]
struct Queue {
    /// (id, receipt) waiting.
    waiting: VecDeque<(String, String)>,
    /// Receipts deleted, in order.
    deleted: Vec<String>,
    /// Receipts whose delete fails (once each).
    fail_delete: HashSet<String>,
    /// Omit these entries once from both result lists.
    omit_delete: HashSet<String>,
    /// Receipts whose delete fails once with `ReceiptHandleIsInvalid` (a sender fault), as a FIFO
    /// queue's do after the visibility timeout.
    stale_once: HashSet<String>,
    /// Message ids whose deletes always fail: `(code, sender fault)`.
    fail_always: std::collections::HashMap<String, (String, bool)>,
    /// Messages received and not deleted come back at the next receive with a new receipt handle
    /// (a visibility timeout of zero).
    redeliver: bool,
    /// (id, receipt) received and not deleted.
    inflight: Vec<(String, String)>,
    receive_fails: bool,
    receive_reply: Option<Reply>,
    receive_redirect: Option<String>,
    expected_key_id: Option<String>,
    receives: tokio::sync::watch::Sender<usize>,
    /// `nudged_at` as core.db held it when each delete arrived.
    nudged_at_delete: Vec<bool>,
    /// A request whose signature header was wrong.
    bad_auth: Vec<String>,
    db: Option<std::path::PathBuf>,
    next: u32,
    /// Delete entries answered with a failure from `fail_always`.
    delete_failures: usize,
    /// Entire batch requests rejected before SQS applies any entry.
    reject_deletes: bool,
    /// Hold the next delete response until the test releases it.
    hold_delete: Option<(tokio::sync::oneshot::Sender<()>, CancellationToken)>,
    /// Receives of [`OTHER`].
    other_receives: tokio::sync::watch::Sender<usize>,
}

impl Queue {
    fn push(&mut self, id: &str) {
        self.next += 1;
        self.waiting
            .push_back((id.to_string(), format!("rh-{id}-{}", self.next)));
    }
}

/// A missing fixture event should name what stalled, even when the poller's clock is manual.
async fn wait_signal<T, E: Display>(event: impl Display, signal: impl Future<Output = Result<T, E>>) {
    tokio::time::timeout(Duration::from_secs(60), signal)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {event}"))
        .unwrap_or_else(|e| panic!("failed waiting for {event}: {e}"));
}

fn pause_once(
    c: &Core,
    point: PausePoint,
) -> (impl Future<Output = ()> + use<>, tokio::sync::oneshot::Sender<()>) {
    let (reached, resume) = c.state.feeds.sqs_pause_once(point);
    (wait_signal(format!("SQS checkpoint {point:?}"), reached), resume)
}

async fn wait_receives(q: &Mutex<Queue>, count: usize) {
    let mut receives = q.lock().unwrap().receives.subscribe();
    wait_signal(
        format!("{count} queue receives"),
        receives.wait_for(|n| *n >= count),
    )
    .await;
}

/// Verify the signed headers and payload exactly as received, including headers/URI rebuilt
/// by the transport. The HTTP client can also add unsigned headers of its own.
fn verify_signature(s: &Seen, key_id: &str) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
    use aws_sigv4::sign::v4;

    let auth = s.header("authorization").context("missing Authorization")?;
    let signed = auth
        .split(", ")
        .find_map(|field| field.strip_prefix("SignedHeaders="))
        .context("missing SignedHeaders")?;
    let names: HashSet<_> = signed.split(';').collect();
    ensure!(
        ["host", "x-amz-date", "x-amz-target", "content-type"]
            .iter()
            .all(|h| names.contains(h)),
        "missing signed SQS header"
    );
    let date =
        jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", s.header("x-amz-date").context("missing date")?)?;
    let identity = aws_credential_types::Credentials::new(key_id, TEST_SECRET, None, None, "fixture").into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region("us-east-1")
        .name("sqs")
        .time(jiff::tz::Offset::UTC.to_timestamp(date)?.try_into()?)
        .settings(SigningSettings::default())
        .build()?
        .into();
    let mut uri = format!("https://{}{}", s.header("host").unwrap_or(&s.host), s.path);
    if let Some(query) = &s.query {
        uri.push('?');
        uri.push_str(query);
    }
    let headers = s
        .headers
        .iter()
        .filter(|(k, _)| names.contains(k.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()));
    let request = SignableRequest::new(&s.method, uri.as_str(), headers, SignableBody::Bytes(&s.body))?;
    let (instructions, _) = sign(request, &params)?.into_parts();
    ensure!(
        instructions
            .headers()
            .any(|(name, value)| name == "authorization" && value == auth),
        "SigV4 signature mismatch"
    );
    Ok(())
}

fn handle(q: &Mutex<Queue>, s: &Seen, queue_url: &str) -> Reply {
    let mut q = q.lock().unwrap();
    if let Err(e) = verify_signature(s, q.expected_key_id.as_deref().unwrap_or("AKIDTEST")) {
        q.bad_auth.push(e.to_string());
    }
    let body: Value = serde_json::from_slice(&s.body).unwrap_or(Value::Null);
    if body["QueueUrl"] == OTHER {
        // The other queue is only ever polled, and stays empty.
        assert_eq!(s.header("x-amz-target"), Some("AmazonSQS.ReceiveMessage"));
        q.other_receives.send_modify(|n| *n += 1);
        return Reply {
            status: 200,
            headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
            body: ReplyBody::Slow {
                chunk: bytes::Bytes::from_static(b"{\"Messages\": []}"),
                count: 1,
                delay: Duration::from_millis(200),
            },
        };
    }
    assert_eq!(body["QueueUrl"], queue_url);
    match s.header("x-amz-target") {
        Some("AmazonSQS.ReceiveMessage") => {
            q.receives.send_modify(|n| *n += 1);
            if let Some(reply) = q.receive_reply.take() {
                return reply;
            }
            if let Some(location) = q.receive_redirect.clone() {
                return Reply::status(307).header("location", &location);
            }
            if q.receive_fails {
                let mut r = Reply::ok(
                    "{\"__type\": \"com.amazonaws.sqs#AccessDenied\", \"message\": \"account 123456789012\"}",
                )
                .header("content-type", "application/x-amz-json-1.0");
                r.status = 400;
                return r;
            }
            if q.redeliver {
                let back: Vec<(String, String)> = std::mem::take(&mut q.inflight);
                for (id, _) in back.into_iter().rev() {
                    q.next += 1;
                    let rh = format!("rh-{id}-{}", q.next);
                    q.waiting.push_front((id, rh));
                }
            }
            let batch: Vec<(String, String)> = {
                let n = q.waiting.len().min(10);
                q.waiting.drain(..n).collect()
            };
            if q.redeliver {
                q.inflight.extend(batch.iter().cloned());
            }
            let msgs: Vec<Value> = batch
                .into_iter()
                .map(|(id, rh)| json!({"MessageId": id, "ReceiptHandle": rh, "MD5OfBody": "x", "Body": BODY}))
                .collect();
            let text = json!({"Messages": msgs}).to_string();
            if msgs.is_empty() {
                // A long poll that waits: a short delay keeps the loop from spinning.
                return Reply {
                    status: 200,
                    headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
                    body: ReplyBody::Slow {
                        chunk: bytes::Bytes::from(text),
                        count: 1,
                        delay: Duration::from_millis(200),
                    },
                };
            }
            Reply::ok(text).header("content-type", "application/x-amz-json-1.0")
        }
        Some("AmazonSQS.DeleteMessageBatch") => {
            let nudged = q.db.as_ref().is_some_and(|db| {
                let c = rusqlite::Connection::open(db).unwrap();
                c.query_row(
                    "SELECT nudged_at IS NOT NULL FROM feed_provider_state WHERE provider_id = 'q'",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false)
            });
            q.nudged_at_delete.push(nudged);
            if q.reject_deletes {
                let mut r = Reply::ok(r#"{"__type":"ServiceUnavailable","message":"private queue detail"}"#);
                r.status = 503;
                return r;
            }
            let mut ok = Vec::new();
            let mut failed = Vec::new();
            let entries = body["Entries"].as_array().cloned().unwrap_or_default();
            assert!(entries.len() <= 10, "DeleteMessageBatch takes at most 10 entries");
            for e in entries {
                let rh = e["ReceiptHandle"].as_str().unwrap().to_string();
                let id = e["Id"].as_str().unwrap().to_string();
                let msg = rh
                    .strip_prefix("rh-")
                    .and_then(|r| r.rsplit_once('-'))
                    .map(|(m, _)| m.to_string())
                    .unwrap_or_default();
                if let Some((code, sender)) = q.fail_always.get(&msg).cloned() {
                    failed.push(json!({"Id": id, "SenderFault": sender, "Code": code, "Message": "x"}));
                    q.delete_failures += 1;
                } else if q.stale_once.remove(&rh) {
                    failed.push(
                        json!({"Id": id, "SenderFault": true, "Code": "ReceiptHandleIsInvalid", "Message": "x"}),
                    );
                    q.delete_failures += 1;
                } else if q.omit_delete.remove(&rh) {
                    continue;
                } else if q.fail_delete.remove(&rh) {
                    failed.push(
                        json!({"Id": id, "SenderFault": false, "Code": "InternalError", "Message": "x"}),
                    );
                } else {
                    q.inflight.retain(|(_, r)| *r != rh);
                    q.deleted.push(rh);
                    ok.push(json!({"Id": id}));
                }
            }
            Reply::ok(json!({"Successful": ok, "Failed": failed}).to_string())
                .header("content-type", "application/x-amz-json-1.0")
        }
        other => panic!("unexpected SQS target {other:?}"),
    }
}

/// The fake SQS and a list server whose reply a test can hold during a check.
async fn servers() -> (
    TestServer,
    Arc<Mutex<Queue>>,
    Arc<Mutex<Option<CancellationToken>>>,
) {
    servers_for(QUEUE).await
}

async fn servers_for(queue_url: &'static str) -> (
    TestServer,
    Arc<Mutex<Queue>>,
    Arc<Mutex<Option<CancellationToken>>>,
) {
    let q = Arc::new(Mutex::new(Queue::default()));
    let list_gate = Arc::new(Mutex::new(None::<CancellationToken>));
    let (q2, gate) = (q.clone(), list_gate.clone());
    let srv = TestServer::start(&[SQS, LISTS], move |s: &Seen| {
        if s.host == SQS {
            let mut reply = handle(&q2, s, queue_url);
            if s.header("x-amz-target") == Some("AmazonSQS.DeleteMessageBatch")
                && let Some((reached, release)) = q2.lock().unwrap().hold_delete.take()
                && let ReplyBody::Bytes(chunk) = reply.body
            {
                #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
                let _ = reached.send(());
                reply.body = ReplyBody::Gated { chunk, release };
            }
            return reply;
        }
        if let Some(release) = gate.lock().unwrap().clone() {
            return Reply {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: ReplyBody::Gated {
                    chunk: bytes::Bytes::from_static(b"a.example\nb.example\n"),
                    release,
                },
            };
        }
        Reply::ok("a.example\n")
    })
    .await;
    (srv, q, list_gate)
}

async fn core_with(srv: &TestServer, patch: Value, time: Option<picket_core::clock::ManualTime>) -> Core {
    let mut p = json!({"web": {"tls": "off"}});
    for (k, v) in patch.as_object().unwrap() {
        p[k] = v.clone();
    }
    common::start_core_with(
        Some(p),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv.http_options(),
            time,
            ..Default::default()
        },
    )
    .await
}

async fn secrets(c: &Core) {
    for (n, v) in [("aws_id", "AKIDTEST"), ("aws_key", TEST_SECRET)] {
        let r = ui(c, Method::PUT, &format!("/secrets/{n}"))
            .json(&json!({"value": v}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }
}

fn provider(min_interval: &str, backstop: &str) -> Value {
    json!({"id": "q", "name": "Q", "module": "http", "config": {"url": format!("https://{LISTS}/a.txt")},
           "files": [{"match": "response", "feed": {"format": "plain"}}],
           "trigger": {"kind": "sqs", "queue_url": QUEUE, "access_key_id": "${secret:aws_id}",
                       "secret_access_key": "${secret:aws_key}", "backstop": backstop, "min_interval": min_interval}})
}

async fn q_i64(c: &Core, sql: &str) -> i64 {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn sqs_checks(c: &Core) -> i64 {
    q_i64(
        c,
        "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q' AND cause = 'sqs'",
    )
    .await
}

async fn nudged(c: &Core) -> bool {
    q_i64(
        c,
        "SELECT count(*) FROM feed_provider_state WHERE provider_id = 'q' AND nudged_at IS NOT NULL",
    )
    .await
        == 1
}

async fn alert_state(c: &Core, key: &str) -> Option<String> {
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| {
        serde_json::to_value(a.state)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    })
}

async fn start(srv: &TestServer, q: &Arc<Mutex<Queue>>, patch: Value) -> Core {
    start_with_time(srv, q, patch, None).await
}

async fn start_with_time(
    srv: &TestServer,
    q: &Arc<Mutex<Queue>>,
    patch: Value,
    time: Option<picket_core::clock::ManualTime>,
) -> Core {
    let c = core_with(srv, patch, time).await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    secrets(&c).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("1m", "1h"))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the first check", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
        .await
            >= 1
            && !c.state.feeds.is_checking("q")
            && !c.state.feeds.is_busy("q")
    })
    .await;
    reloaded(&c).await;
    c
}

/// Starts core on `ManualTime` and parks the poller at its first `PollDecision` once the initial
/// provider check has completed, so tests can arm checkpoints before the first poll runs.
async fn start_manual(
    srv: &TestServer,
    q: &Arc<Mutex<Queue>>,
    patch: Value,
    time: picket_core::clock::ManualTime,
    configure_secrets: bool,
) -> (Core, tokio::sync::oneshot::Sender<()>) {
    let c = core_with(srv, patch, Some(time)).await;
    let (reached, resume) = pause_once(&c, PausePoint::PollDecision);
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    if configure_secrets {
        secrets(&c).await;
    }
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("1m", "1h"))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the first check", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
        .await
            >= 1
            && !c.state.feeds.is_checking("q")
            && !c.state.feeds.is_busy("q")
    })
    .await;
    reloaded(&c).await;
    reached.await;
    (c, resume)
}

/// Core's configured resolver group (#11, one DoH member) supplies the queue address for the SDK
/// operations.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_uses_the_configured_doh_resolver_for_the_regional_hostname() {
    use base64::Engine;
    use hickory_proto::op::Message;
    use hickory_proto::rr::{RData, Record, RecordType, rdata::A};

    let (queue, q, _) = servers().await;
    let std::net::IpAddr::V4(queue_ip) = queue.addr.ip() else {
        panic!("expected IPv4 loopback")
    };
    let sqs_name = common::zones::name(SQS);
    let dns = TestServer::start(&["resolver.example"], move |request| {
        let query = Message::from_vec(&request.body).unwrap();
        let question = query.queries.first().unwrap();
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.add_query(question.clone());
        if question.name() == &sqs_name && question.query_type() == RecordType::A {
            reply.add_answer(Record::from_rdata(sqs_name.clone(), 30, RData::A(A(queue_ip))));
        }
        Reply::ok(reply.to_vec().unwrap()).header("content-type", "application/dns-message")
    })
    .await;
    let ca = base64::engine::general_purpose::STANDARD.encode(&dns.root_der);
    let trust_store = format!("-----BEGIN CERTIFICATE-----\n{ca}\n-----END CERTIFICATE-----\n");

    let mut feed_http = queue.http_options();
    feed_http.resolve.retain(|(host, _)| host != SQS);
    feed_http.test_dns_port = queue.addr.port();
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    // #11: core's resolver is a shared upstream group; the DoH server is its only member.
    for (path, body) in [
        ("/trust-stores", json!({"id": "test-ca", "name": "Test CA", "pem": trust_store})),
        (
            "/upstreams",
            json!({"id": "test-doh", "name": "Test DoH", "protocol": "doh", "ip": dns.addr.ip(),
                   "port": dns.addr.port(), "tls_host": "resolver.example", "path": "/dns-query",
                   "trust_store": "test-ca", "operator": "test"}),
        ),
        ("/upstream-groups", json!({"id": "core-dns", "name": "Core DNS", "upstreams": ["test-doh"]})),
    ] {
        let r = ui(&c, Method::POST, path).json(&body).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    }
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"resolver": {"group": "core-dns"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    q.lock().unwrap().push("dns");
    secrets(&c).await;
    let (deleted, resume) = pause_once(&c, PausePoint::DeleteComplete);
    let response = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("1m", "1h"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "{}",
        response.text().await.unwrap()
    );
    deleted.await;

    let expected = common::zones::name(SQS);
    assert!(dns.seen().iter().any(|s| {
        s.path == "/dns-query"
            && Message::from_vec(&s.body)
                .unwrap()
                .queries
                .iter()
                .any(|q| q.name() == &expected && q.query_type() == RecordType::A)
    }));
    let requests = queue.seen();
    for operation in ["AmazonSQS.ReceiveMessage", "AmazonSQS.DeleteMessageBatch"] {
        assert!(
            requests
                .iter()
                .any(|s| s.host == SQS && s.header("x-amz-target") == Some(operation))
        );
    }
    let q = q.lock().unwrap();
    assert_eq!(q.deleted, ["rh-dns-1"]);
    assert!(q.bad_auth.is_empty(), "{:?}", q.bad_auth);
    resume.send(()).unwrap();
}

/// Messages coalesce into one nudge and one check; the nudge is in core.db before the batch is
/// deleted; a redelivered id doesn't nudge again; a delete with a failed entry is retried; the
/// body is never stored; every request is signed.
#[tokio::test(flavor = "multi_thread")]
async fn messages_nudge_once_are_deleted_after_the_nudge_and_redeliveries_are_ignored() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    {
        let mut g = q.lock().unwrap();
        g.push("m1");
        g.push("m2");
        g.push("m3");
    }
    wait_until("the nudge", || async {
        nudged(&c).await || sqs_checks(&c).await >= 1
    })
    .await;
    // min_interval holds the check back; the test skips the wait.
    c.state.feeds.clear_last_check("q");
    wait_until("one sqs check", || async {
        sqs_checks(&c).await == 1 && !nudged(&c).await
    })
    .await;
    wait_until("the deletes", || async { q.lock().unwrap().deleted.len() == 3 }).await;
    assert!(
        q.lock().unwrap().nudged_at_delete.iter().all(|n| *n),
        "the nudge is recorded before the batch is deleted"
    );
    // A redelivered id: deleted, no new nudge.
    let receives = *q.lock().unwrap().receives.borrow();
    q.lock().unwrap().push("m2");
    wait_until("the redelivery's delete", || async {
        q.lock().unwrap().deleted.len() == 4
    })
    .await;
    wait_receives(&q, receives + 2).await;
    assert!(!nudged(&c).await);
    c.state.feeds.clear_last_check("q");
    assert_eq!(
        sqs_checks(&c).await,
        1,
        "a redelivered message id doesn't nudge again"
    );
    // A delete reply with a failed entry (HTTP 200): retried.
    {
        let mut g = q.lock().unwrap();
        g.push("m4");
        let rh = g.waiting.back().unwrap().1.clone();
        g.fail_delete.insert(rh);
        g.push("m5");
        g.push("m6");
        let rh = g.waiting.back().unwrap().1.clone();
        g.omit_delete.insert(rh);
    }
    wait_until("the retried delete", || async {
        let g = q.lock().unwrap();
        ["rh-m4-", "rh-m6-"]
            .iter()
            .all(|prefix| g.deleted.iter().any(|d| d.starts_with(prefix)))
    })
    .await;
    c.state.feeds.clear_last_check("q");
    wait_until("m4's check", || async { sqs_checks(&c).await == 2 }).await;
    // The body is never stored; the trigger's state keeps counts and times.
    let all: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT trigger_state_json FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(!all.contains("SECRET-MESSAGE-BODY"), "{all}");
    let st: Value = serde_json::from_str(&all).unwrap();
    assert_eq!(st["messages"], 6, "{st}");
    assert_eq!(
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .filter(|rh| rh.starts_with("rh-m5-"))
            .count(),
        1,
        "the successful sibling was never retried"
    );
    assert!(st["last_receive_at"].is_string() && st["last_message_at"].is_string());
    let ps = client()
        .get(common::feeds::url(&c, "/feed-providers/q/status"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(ps["trigger"], "sqs");
    assert!(ps["sqs"]["last_receive_at"].is_string(), "{ps}");
    {
        let q = q.lock().unwrap();
        assert!(q.bad_auth.is_empty(), "{:?}", q.bad_auth);
    }
    let mut captured_delete = srv
        .seen()
        .into_iter()
        .find(|s| s.header("x-amz-target") == Some("AmazonSQS.DeleteMessageBatch"))
        .unwrap();
    captured_delete.body = bytes::Bytes::from_static(b"{}");
    assert!(verify_signature(&captured_delete, "AKIDTEST").is_err());
}

/// A whole batch fails. Its durable nudge survives shutdown during the retry, and the next
/// core acknowledges the redelivery with a fresh handle without counting a second message.
#[tokio::test(flavor = "multi_thread")]
async fn restart_during_a_failed_delete_recovers_the_nudge_and_deduplicates_redelivery() {
    let (srv, q, _) = servers().await;
    let c = start(
        &srv,
        &q,
        json!({"alerts":{"delays":{"feed_provider_trigger_down":"0s"}}}),
    )
    .await;
    let (complete, resume) = pause_once(&c, PausePoint::DeleteComplete);
    {
        let mut g = q.lock().unwrap();
        g.reject_deletes = true;
        g.redeliver = true;
        g.push("restart");
    }
    complete.await;
    assert!(nudged(&c).await);
    assert!(q.lock().unwrap().deleted.is_empty());
    let rotated = ui(&c, Method::PUT, "/secrets/aws_id")
        .json(&json!({"value":"ROTATED"}))
        .send()
        .await
        .unwrap();
    assert!(rotated.status().is_success());
    let release = CancellationToken::new();
    let (at, retry) = tokio::sync::oneshot::channel();
    {
        let mut g = q.lock().unwrap();
        g.expected_key_id = Some("ROTATED".into());
        g.hold_delete = Some((at, release.clone()));
    }
    resume.send(()).unwrap();
    wait_signal("the retried batch delete", retry).await;
    assert_eq!(
        alert_state(&c, "feed_provider_trigger_down:q").await.as_deref(),
        Some("open")
    );
    let state = trigger_state(&c).await;
    assert!(state["last_error"].as_str().unwrap().contains("503"), "{state}");
    assert!(!state.to_string().contains("private queue detail"));
    assert!(
        q.lock().unwrap().bad_auth.is_empty(),
        "the delete retry used the rotated credential"
    );

    let (exited, _finish) = pause_once(&c, PausePoint::TaskExited);
    c.stop.cancel();
    exited.await; // cancellation drops the in-flight SDK operation with its reply still held
    release.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let mut g = q.lock().unwrap();
        g.db = Some(dir.path().join("core.db"));
        g.reject_deletes = false;
    }
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: srv.http_options(),
            release_dir: "/nonexistent/picket-core/edge".into(),
            ..Default::default()
        },
    )
    .await;
    restarted.state.feeds.clear_last_check("q");
    wait_until("redelivery deleted", || async {
        !q.lock().unwrap().deleted.is_empty()
    })
    .await;
    assert_eq!(q.lock().unwrap().deleted, ["rh-restart-2"]);
    assert_eq!(messages(&restarted).await, 1);
    assert_eq!(sqs_checks(&restarted).await, 1);
    assert!(!nudged(&restarted).await);
}

/// SQS may return ten 1 MiB tab bodies, with each tab encoded in six bytes of JSON.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_batch_of_large_escaped_bodies_is_nudged_before_delete() {
    use std::fmt::Write;

    let (srv, q, _) = servers().await;
    let (c, poll) = start_manual(&srv, &q, json!({}), picket_core::clock::ManualTime::new(), true).await;
    let encoded_body = r"\u0009".repeat(1 << 20);
    let mut reply = String::with_capacity((60 << 20) + 1024);
    reply.push_str(r#"{"Messages":["#);
    for i in 0..10 {
        if i > 0 {
            reply.push(',');
        }
        write!(
            reply,
            r#"{{"MessageId":"m{i}","ReceiptHandle":"rh-m{i}-1","Body":"{encoded_body}"}}"#
        )
        .unwrap();
    }
    reply.push_str("]}");
    assert!(reply.len() > (60 << 20));
    q.lock().unwrap().receive_reply =
        Some(Reply::ok(reply).header("content-type", "application/x-amz-json-1.0"));
    let (deleted, resume) = pause_once(&c, PausePoint::DeleteComplete);
    poll.send(()).unwrap();
    deleted.await;
    assert_eq!(messages(&c).await, 10);
    {
        let q = q.lock().unwrap();
        let mut deleted = q.deleted.clone();
        deleted.sort();
        let expected: Vec<_> = (0..10).map(|i| format!("rh-m{i}-1")).collect();
        assert_eq!(deleted, expected);
        assert_eq!(q.nudged_at_delete, [true]);
        assert!(q.bad_auth.is_empty(), "{:?}", q.bad_auth);
    }
    resume.send(()).unwrap();
}

/// The transport caps even a well-formed response before decoding. Malformed messages and
/// non-JSON replies invalidate the batch without leaking body text or acknowledging siblings.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_or_incomplete_receives_cannot_acknowledge_messages() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let (c, mut poll_go) = start_manual(&srv, &q, json!({}), time.clone(), true).await;

    let mut overfull: Vec<_> = (0..10)
        .map(|i| json!({"MessageId": format!("m{i}"), "ReceiptHandle": format!("r{i}")}))
        .collect();
    overfull.push(json!({"MessageId": "missing-receipt"}));
    // Valid JSON with enough trailing whitespace to exceed the success response limit by one byte.
    let mut oversized = br#"{"Messages":[]}"#.to_vec();
    oversized.resize((61 << 20) + 1, b' ');
    let cases: Vec<(Reply, &str, Option<&str>)> = vec![
        (
            Reply::ok(json!({"Messages": overfull}).to_string())
                .header("content-type", "application/x-amz-json-1.0"),
            "more than 10 messages",
            None,
        ),
        (
            Reply::ok(oversized).header("content-type", "application/x-amz-json-1.0"),
            "63963136",
            None,
        ),
        (
            Reply {
                status: 503,
                headers: vec![],
                body: ReplyBody::Bytes(bytes::Bytes::from(vec![b' '; (1 << 20) + 1])),
            },
            "1048576",
            None,
        ),
        (
            Reply::ok(
                json!({"Messages":[{"MessageId":"valid","ReceiptHandle":"r"},{"MessageId":"missing-receipt"}]})
                    .to_string(),
            )
            .header("content-type", "application/x-amz-json-1.0"),
            "missing",
            None,
        ),
        (
            Reply::ok(
                json!({"Messages":[{"MessageId":"valid","ReceiptHandle":"r"},{"MessageId":"","ReceiptHandle":"r2"}]})
                    .to_string(),
            )
            .header("content-type", "application/x-amz-json-1.0"),
            "invalid",
            None,
        ),
        (
            Reply::ok(
                json!({"Messages":[{"MessageId":"valid","ReceiptHandle":"r"},{"MessageId":"m2","ReceiptHandle":"x".repeat(8193)}]})
                    .to_string(),
            )
            .header("content-type", "application/x-amz-json-1.0"),
            "invalid",
            None,
        ),
        (
            Reply::ok("<html>SECRET-200-BODY</html>").header("content-type", "text/html"),
            "unreadable SQS response (HTTP 200)",
            Some("SECRET-200-BODY"),
        ),
        (
            {
                let mut r = Reply::ok("<html>SECRET-503-BODY</html>").header("content-type", "text/html");
                r.status = 503;
                r
            },
            "SQS answered HTTP 503",
            Some("SECRET-503-BODY"),
        ),
    ];

    for (reply, expected, secret) in cases {
        let (backed_off, resume_backoff) = pause_once(&c, PausePoint::ReceiveBackoff);
        q.lock().unwrap().receive_reply = Some(reply);
        poll_go.send(()).unwrap();
        backed_off.await;
        let state = trigger_state(&c).await;
        let last_error = state["last_error"].as_str().unwrap_or_default();
        assert!(
            last_error.contains(expected),
            "expected {expected:?} in {last_error:?}"
        );
        if let Some(secret) = secret {
            assert!(!state.to_string().contains(secret), "{state}");
        }
        let (next_poll, next_go) = pause_once(&c, PausePoint::PollDecision);
        time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
        resume_backoff.send(()).unwrap();
        next_poll.await;
        poll_go = next_go;
    }
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = poll_go.send(());
    assert_eq!(messages(&c).await, 0);
    assert!(q.lock().unwrap().deleted.is_empty());
}

/// A signed receive and its request body stay at the configured queue host across cross-origin
/// and same-origin redirects alike.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_cannot_forward_a_signed_request() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let (c, mut poll_go) = start_manual(&srv, &q, json!({}), time.clone(), true).await;

    for target in [
        "https://lists.example/redirected",
        "https://sqs.us-east-1.amazonaws.com/redirected",
    ] {
        let (backed_off, resume_backoff) = pause_once(&c, PausePoint::ReceiveBackoff);
        q.lock().unwrap().receive_redirect = Some(target.into());
        poll_go.send(()).unwrap();
        backed_off.await;
        assert_eq!(
            trigger_state(&c).await["last_error"].as_str(),
            Some("redirects are not allowed")
        );
        let (next_poll, next_go) = pause_once(&c, PausePoint::PollDecision);
        time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
        resume_backoff.send(()).unwrap();
        next_poll.await;
        poll_go = next_go;
    }
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = poll_go.send(());
    assert!(srv.seen().iter().all(|s| s.path != "/redirected"));
}

/// Missing AWS secrets surface Picket's own error through the SDK credentials provider without
/// sending a request, follow `state.clock.now()` for the alert threshold, and recover once set.
#[tokio::test(flavor = "multi_thread")]
async fn missing_aws_secrets_surface_picket_error_and_follow_clock_threshold() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let (c, start_polling) = start_manual(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "1h"}}}),
        time.clone(),
        false,
    )
    .await;
    let key = "feed_provider_trigger_down:q";

    let (first_backoff, resume_first) = pause_once(&c, PausePoint::ReceiveBackoff);
    start_polling.send(()).unwrap();
    first_backoff.await;
    assert_eq!(
        trigger_state(&c).await["last_error"].as_str(),
        Some("the AWS keys' secrets have no value yet")
    );
    assert_eq!(*q.lock().unwrap().receives.borrow(), 0);
    assert_ne!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "the 1 h threshold has not elapsed yet"
    );

    let (second_backoff, resume_second) = pause_once(&c, PausePoint::ReceiveBackoff);
    time.advance(Duration::from_secs(3600));
    resume_first.send(()).unwrap();
    second_backoff.await;
    assert_eq!(*q.lock().unwrap().receives.borrow(), 0);
    assert_eq!(alert_state(&c, key).await.as_deref(), Some("open"));

    secrets(&c).await;
    time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
    resume_second.send(()).unwrap();
    wait_until("trigger_down resolved after secrets added", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    let checks = sqs_checks(&c).await;
    let (deleted, resume_poll) = pause_once(&c, PausePoint::DeleteComplete);
    q.lock().unwrap().push("m-recovered");
    deleted.await;
    assert!(
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .any(|d| d.starts_with("rh-m-recovered-"))
    );
    c.state.feeds.clear_last_check("q");
    wait_until("the recovered message's check to finish", || async {
        sqs_checks(&c).await > checks && !c.state.feeds.is_checking("q")
    })
    .await;
    assert!(
        !nudged(&c).await,
        "the completed check consumed the recovered message's nudge"
    );
    let receives = *q.lock().unwrap().receives.borrow();
    resume_poll.send(()).unwrap();
    wait_receives(&q, receives + 1).await;
}

/// A check clears only the nudges recorded before it started: one recorded during a check makes
/// the provider due again when it ends; the task doesn't poll while a check runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_during_a_check_makes_the_provider_due_again() {
    let (srv, q, slow) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    let before = sqs_checks(&c).await;
    let started = || async {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT check_started_at FROM feed_provider_state WHERE provider_id = 'q'",
                    [],
                    |r| r.get::<_, Option<String>>(0),
                )?)
            })
            .await
            .unwrap()
    };
    let started_before = started().await;
    // Start the check between polls, with every earlier receive already counted.
    let (between_polls, poll) = pause_once(&c, PausePoint::PollDecision);
    between_polls.await;
    check_provider(&c, "q").await;
    // The check has recorded its start (a nudge after it is one "during" the check).
    wait_until("the check to run", || async {
        c.state.feeds.is_checking("q") && started().await != started_before
    })
    .await;
    let receives = *q.lock().unwrap().receives.borrow();
    let (next_decision, resume) = pause_once(&c, PausePoint::PollDecision);
    poll.send(()).unwrap();
    next_decision.await;
    assert_eq!(
        *q.lock().unwrap().receives.borrow(),
        receives,
        "no polling while a check runs"
    );
    // Record a nudge during the check, as when a previously started long poll returns.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_provider_state SET nudged_at = ?1 WHERE provider_id = 'q'",
                [picket_core::util::now_ts()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the check to end", || async { !c.state.feeds.is_checking("q") }).await;
    assert!(nudged(&c).await, "a nudge during the check survives it");
    resume.send(()).unwrap();
    c.state.feeds.clear_last_check("q");
    wait_until("the nudge's check", || async {
        sqs_checks(&c).await > before && !nudged(&c).await
    })
    .await;
}

/// The backstop: with no message, the provider is due `backstop` after its previous check.
#[tokio::test(flavor = "multi_thread")]
async fn the_backstop_schedules_a_quiet_queue() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let last: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_check_at FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let last = picket_core::util::parse_ts(&last).unwrap();
    let due = c.state.feeds.next_due("q").unwrap();
    let gap = (due - last).as_secs();
    assert!((3500..=3700).contains(&gap), "the backstop (1 h): {gap} s");
}

/// Receives failing for the threshold raise `feed_provider_trigger_down` (which says which);
/// both succeeding again resolve it. A second provider can't use the queue.
#[tokio::test(flavor = "multi_thread")]
async fn failing_receives_raise_trigger_down_and_a_shared_queue_is_refused() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().receive_fails = true;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    wait_until("trigger_down", || async {
        alert_state(&c, "feed_provider_trigger_down:q").await.as_deref() == Some("open")
    })
    .await;
    let a = c
        .state
        .alerts
        .get_by_key("feed_provider_trigger_down:q")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.details["failing"], json!(["receive"]), "{}", a.details);
    assert!(a.details["last_error"].as_str().unwrap().contains("AccessDenied"));
    assert!(
        !a.details.to_string().contains("123456789012"),
        "nothing the reply said beyond its type"
    );
    // Backstop checks go on: the provider keeps its schedule.
    assert!(c.state.feeds.next_due("q").is_some());
    q.lock().unwrap().receive_fails = false;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, "feed_provider_trigger_down:q").await.as_deref() == Some("resolved")
    })
    .await;
    let mut other = provider("2m", "1h");
    other["id"] = json!("q2");
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&other)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.text().await.unwrap().contains("queue_shared"));
}

async fn edit_provider(c: &Core, f: impl FnOnce(&mut Value)) {
    let r = client()
        .get(common::feeds::url(c, "/feed-providers/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut p: Value = r.json().await.unwrap();
    f(&mut p);
    let r = ui(c, Method::PUT, "/feed-providers/q")
        .json(&p)
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::OK, "{}", r.text().await.unwrap());
}

/// feed-scheduling.md §5: an edit of a provider's source while a check of the old source finishes
/// resets its last check (`invalidate_provider_source`), so the edited source's own check runs at
/// once rather than after `min_interval`; the old check, ending, doesn't record its time over that
/// reset. On ManualTime, where a check held back for `min_interval` would never run.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edited_while_a_check_finishes_is_checked_at_once() {
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(picket_core::clock::ManualTime::new())).await;
    let (committed, resume) = pause_once(&c, PausePoint::AfterProviderCommit);
    check_provider(&c, "q").await;
    committed.await;
    let mut def = provider("1m", "1h");
    def["config"]["url"] = json!(format!("https://{LISTS}/b.txt"));
    save_config(&c, Method::PUT, "/feed-providers/q", &def).await;
    reloaded(&c).await;
    assert_eq!(c.state.feeds.last_check("q"), None, "the edit reset the last check");
    resume.send(()).unwrap();
    wait_until("the edited source's check", || async {
        srv.seen().iter().any(|r| r.host == LISTS && r.path == "/b.txt")
    })
    .await;
}

/// The feed watcher has finished applying the last committed edit, including the poller sync.
async fn reloaded(c: &Core) {
    let generation = *c.state.config.subscribe().borrow();
    let mut seen = c.state.feeds.config_seen().subscribe();
    wait_signal(
        format!("feed configuration generation {generation}"),
        seen.wait_for(|n| *n >= generation),
    )
    .await;
}

/// Messages counted in the trigger's state.
async fn messages(c: &Core) -> i64 {
    q_i64(
        c,
        "SELECT coalesce(json_extract(trigger_state_json, '$.messages'), 0) FROM feed_provider_state WHERE provider_id = 'q'",
    )
    .await
}

/// Lets the pending nudge's check run (min_interval holds it back) and waits until it is served.
async fn serve_nudge(c: &Core) {
    wait_until("the nudge", || async { nudged(c).await }).await;
    c.state.feeds.clear_last_check("q");
    wait_until("the nudge's check", || async {
        !nudged(c).await && !c.state.feeds.is_checking("q")
    })
    .await;
}

/// feed-scheduling.md §7: the nudge is recorded before the batch is deleted. A nudge that can't
/// be recorded deletes nothing; the message comes back and is deleted once its nudge is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_that_cant_be_recorded_deletes_nothing() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let c = start(&srv, &q, json!({})).await;
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_nudge BEFORE UPDATE OF nudged_at ON feed_provider_state
                 WHEN NEW.nudged_at IS NOT NULL BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let receives = *q.lock().unwrap().receives.borrow();
    q.lock().unwrap().push("m1");
    wait_receives(&q, receives + 3).await;
    assert!(
        q.lock().unwrap().deleted.is_empty(),
        "no delete without a durable nudge"
    );
    assert!(!nudged(&c).await);
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_nudge")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    wait_until("the delete", || async { !q.lock().unwrap().deleted.is_empty() }).await;
    assert!(q.lock().unwrap().nudged_at_delete.iter().all(|n| *n));
    serve_nudge(&c).await;
    assert_eq!(sqs_checks(&c).await, 1);
}

/// feed-scheduling.md §7 Errors: a delete entry that can't succeed with its receipt handle (an
/// invalid one, as a FIFO queue's become after the visibility timeout) is a failing delete that
/// isn't retried with that handle: its message comes back and the delete goes through with the
/// fresh one, which ends the streak. One the server keeps failing is retried on its own backoff
/// while receives go on (its message coming back meanwhile takes the fresh handle and waits for
/// that backoff), raises `feed_provider_trigger_down` ("delete") after its threshold, and
/// resolves once it goes through.
#[tokio::test(flavor = "multi_thread")]
async fn failing_deletes_never_stop_receives() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    let key = "feed_provider_trigger_down:q";
    {
        let mut g = q.lock().unwrap();
        g.push("m1");
        let rh = g.waiting.back().unwrap().1.clone();
        g.stale_once.insert(rh);
    }
    wait_until("m1's failed delete", || async {
        q.lock().unwrap().delete_failures >= 1
    })
    .await;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    serve_nudge(&c).await;
    wait_until("m1 deleted with its fresh receipt handle", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m1-"))
    })
    .await;
    assert_eq!(
        q.lock().unwrap().delete_failures,
        1,
        "an entry that can't succeed isn't retried with its handle"
    );
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    q.lock().unwrap().push("m2");
    wait_until("m2's nudge", || async { messages(&c).await >= 2 }).await;
    serve_nudge(&c).await;
    // The server fails m3's delete every time.
    q.lock()
        .unwrap()
        .fail_always
        .insert("m3".into(), ("InternalError".into(), false));
    q.lock().unwrap().push("m3");
    wait_until("m3's retries", || async {
        q.lock().unwrap().delete_failures >= 3
    })
    .await;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["failing"], json!(["delete"]), "{}", a.details);
    serve_nudge(&c).await;
    q.lock().unwrap().push("m4");
    wait_until("m4's nudge while m3's delete is retried", || async {
        messages(&c).await >= 4
    })
    .await;
    wait_until("m4 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m4-"))
    })
    .await;
    assert_eq!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "m3's delete still fails"
    );
    q.lock().unwrap().fail_always.clear();
    wait_until("m3 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m3-"))
    })
    .await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
}

/// feed-scheduling.md §7, README §2 Alerts: pending deletes live in memory, so a task's start
/// ends a delete streak a stop left behind (an idle queue raises no `feed_provider_trigger_down`
/// for it); a trigger changed away from `sqs` resolves an open one.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_start_ends_a_delete_streak_and_leaving_sqs_resolves_trigger_down() {
    let (srv, q, _) = servers().await;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    let key = "feed_provider_trigger_down:q";
    let old = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(2)));
    c.state
        .db
        .write(move |db| {
            let j: String = db.query_row(
                "SELECT trigger_state_json FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?;
            let mut v: Value = serde_json::from_str(&j)?;
            v["delete_failing_since"] = json!(old);
            db.execute(
                "UPDATE feed_provider_state SET trigger_state_json = ?1 WHERE provider_id = 'q'",
                [v.to_string()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // The task starts again, as after a restart (a trigger edit restarts it).
    edit_provider(&c, |p| p["trigger"]["backstop"] = json!("2h")).await;
    let receives = *q.lock().unwrap().receives.borrow();
    wait_receives(&q, receives + 2).await;
    assert_ne!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "no delete is pending, so nothing is failing"
    );
    // Receives failing: open; the trigger changed to `dynamic`: resolved.
    q.lock().unwrap().receive_fails = true;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"})
    })
    .await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    reloaded(&c).await;
    assert!(!c.state.feeds.sqs_running("q").await);
    assert_eq!(
        alert_state(&c, key).await.as_deref(),
        Some("resolved"),
        "the stopped task writes nothing more"
    );
}

/// feed-scheduling.md §5: a trigger edit takes effect at once: `sqs` to a minutely `cron` with a
/// 1-minute floor is due within minutes, not at the old trigger's or a default hour.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_takes_effect_at_once() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    edit_provider(
        &c,
        |p| p["trigger"] = json!({"kind": "cron", "cron": "* * * * *", "jitter": "0s", "min_interval": "1m"}),
    )
    .await;
    wait_until("the cron edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Cron { .. }))
    })
    .await;
    // The definition lands first and the next check is recomputed right after it (same reload),
    // so wait for that rather than reading once; a regression to the old trigger's time (an hour
    // away) still fails here.
    wait_until("a minutely cron's next check within minutes", || async {
        c.state
            .feeds
            .next_due("q")
            .is_some_and(|due| due < Timestamp::now() + jiff::SignedDuration::from_mins(3))
    })
    .await;
}

/// feeds.md §3 step 1: a busy feed (its run waiting) is left out of a check "until its run is
/// stored": a nudge the check couldn't serve for it stays recorded (durable), and once the run
/// is stored the provider is due again and a check covers the feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_waits_for_a_busy_feed() {
    use picket_core::scheduler::Priority;
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    // the feed's re-ingest waits behind it: the feed is busy.
    let r = client()
        .get(common::feeds::url(&c, "/feeds/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut f: Value = r.json().await.unwrap();
    f["modes"]["dns"] = json!({"mode": "aggregate"});
    let r = ui(&c, Method::PUT, "/feeds/q").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the feed busy", || async { c.state.feeds.is_busy("q") }).await;
    let feed_checks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_checks fc JOIN feed_provider_checks pc ON pc.id = fc.provider_check_id
             WHERE fc.feed_id = 'q' AND pc.cause = 'sqs'",
        )
        .await
    };
    q.lock().unwrap().push("m1");
    wait_until("the nudge", || async { nudged(&c).await }).await;
    c.state.feeds.clear_last_check("q");
    wait_until("the nudge's check", || async {
        sqs_checks(&c).await == 1 && !c.state.feeds.is_checking("q")
    })
    .await;
    assert_eq!(feed_checks().await, 0, "the feed was left out");
    assert!(nudged(&c).await, "the nudge stays for the feed left out");
    assert_eq!(c.state.feeds.owed("q"), Some("sqs"));
    gate.notify_one();
    wait_until("the feed's run stored", || async { !c.state.feeds.is_busy("q") }).await;
    c.state.feeds.clear_last_check("q");
    wait_until("the check that covers the feed", || async {
        feed_checks().await == 1 && !nudged(&c).await && !c.state.feeds.is_checking("q")
    })
    .await;
    assert_eq!(c.state.feeds.owed("q"), None);
}

/// The trigger's stored state.
async fn trigger_state(c: &Core) -> Value {
    let j: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT trigger_state_json FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    serde_json::from_str(&j).unwrap()
}

/// Q1 (feed-scheduling.md §7 Errors, core.md §9): a failed delete entry SQS says can't succeed
/// with its receipt handle (`SenderFault`) is a failing delete: it starts the delete streak
/// (`feed_provider_trigger_down` "delete" after its threshold), which only a delete that goes
/// through ends; the message comes back and is deleted with its fresh receipt handle.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_entry_that_cant_succeed_keeps_the_streak_until_a_delete_succeeds() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    let key = "feed_provider_trigger_down:q";
    q.lock()
        .unwrap()
        .fail_always
        .insert("m1".into(), ("AccessDenied".into(), true));
    q.lock().unwrap().push("m1");
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["failing"], json!(["delete"]), "{}", a.details);
    // Served, the queue hands m1 back: still failing, still open.
    serve_nudge(&c).await;
    let fails = q.lock().unwrap().delete_failures;
    wait_until("m1's delete retried", || async {
        q.lock().unwrap().delete_failures > fails
    })
    .await;
    assert_eq!(alert_state(&c, key).await.as_deref(), Some("open"));
    assert!(trigger_state(&c).await["delete_failing_since"].is_string());
    // The delete goes through with m1's fresh receipt handle: resolved.
    q.lock().unwrap().fail_always.clear();
    wait_until("m1 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m1-"))
    })
    .await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    assert!(trigger_state(&c).await["delete_failing_since"].is_null());
}

/// Q4 (feed-scheduling.md §7 Errors and Pacing): a message whose delete is pending comes back
/// (here at once, a visibility timeout of zero): it takes its fresh receipt handle and waits for
/// the pending backoff (1, 2, 4 … s), and receives that bring only such messages wait for it too
/// (at most a long poll's time), instead of a delete, a receive and a core.db write per loop.
#[tokio::test(flavor = "multi_thread")]
async fn a_redelivered_message_whose_delete_is_pending_waits_for_its_backoff() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let time = picket_core::clock::ManualTime::new();
    let (c, start_polling) = start_manual(&srv, &q, json!({}), time.clone(), true).await;
    let (first_delete, resume) = pause_once(&c, PausePoint::DeleteComplete);
    {
        let mut g = q.lock().unwrap();
        g.fail_always.insert("m1".into(), ("InternalError".into(), false));
        g.push("m1");
    }
    start_polling.send(()).unwrap();
    first_delete.await;
    serve_nudge(&c).await;
    let initial_receives = *q.lock().unwrap().receives.borrow();
    let one = Duration::from_secs(1);
    let (mut reached, mut go) = pause_once(&c, PausePoint::RedeliveryWait(one));
    resume.send(()).unwrap();
    for failures in 1..=3 {
        reached.await;
        {
            let g = q.lock().unwrap();
            assert_eq!(g.delete_failures, failures);
            assert_eq!(*g.receives.borrow() - initial_receives, failures);
        }
        let delay = one * (1 << (failures - 1));
        if failures == 3 {
            q.lock().unwrap().fail_always.clear();
            time.advance(delay);
            go.send(()).unwrap();
            break;
        }
        let next = pause_once(&c, PausePoint::RedeliveryWait(delay * 2));
        time.advance(delay);
        go.send(()).unwrap();
        (reached, go) = next;
    }
    wait_until("m1 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m1-"))
    })
    .await;
}

/// Q5 (feed-scheduling.md §7, README §2 Alerts): disabling an `sqs` provider ends its trigger
/// state like a trigger change (the receive streak goes, so enabling it again doesn't alert at
/// the first failed receive), and a stopped task's delete still in flight writes nothing (its
/// result can't reopen `feed_provider_trigger_down`).
#[tokio::test(flavor = "multi_thread")]
async fn disabling_ends_the_trigger_state_and_a_stopped_task_writes_nothing() {
    let (srv, q, _) = servers().await;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    let key = "feed_provider_trigger_down:q";
    q.lock().unwrap().receive_fails = true;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    let (first_exited, release_first) = pause_once(&c, PausePoint::TaskExited);
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    first_exited.await;
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = release_first.send(());
    assert!(!c.state.feeds.sqs_running("q").await);
    assert!(
        trigger_state(&c).await["receive_failing_since"].is_null(),
        "the receive streak ends with the task"
    );
    // A completed delete is about to record a failure when the provider is disabled.
    q.lock().unwrap().receive_fails = false;
    edit_provider(&c, |p| p["enabled"] = json!(true)).await;
    reloaded(&c).await;
    let (complete, resume) = pause_once(&c, PausePoint::DeleteComplete);
    let (exited, release) = pause_once(&c, PausePoint::TaskExited);
    {
        let mut g = q.lock().unwrap();
        g.fail_always.insert("m1".into(), ("InternalError".into(), false));
        g.push("m1");
    }
    complete.await;
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    reloaded(&c).await;
    resume.send(()).unwrap();
    exited.await;
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = release.send(());
    assert_ne!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "a stopped task reopened a disabled provider's alert"
    );
    assert!(trigger_state(&c).await["delete_failing_since"].is_null());
}

/// Q3 (feed-scheduling.md §5): a trigger edit during a check takes effect when the check ends:
/// the check stores no schedule of the trigger it started under (`sqs`, backstop 1 h); the
/// minutely `cron` with a 1-minute floor is due within minutes.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_during_a_check_takes_effect_when_it_ends() {
    let (srv, q, slow) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    check_provider(&c, "q").await;
    wait_until("the check", || async { c.state.feeds.is_checking("q") }).await;
    edit_provider(
        &c,
        |p| p["trigger"] = json!({"kind": "cron", "cron": "* * * * *", "jitter": "0s", "min_interval": "1m"}),
    )
    .await;
    wait_until("the cron edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Cron { .. }))
    })
    .await;
    assert!(c.state.feeds.is_checking("q"), "the edit landed during the check");
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the check to end", || async {
        !c.state.feeds.is_checking("q") && !c.state.feeds.is_busy("q")
    })
    .await;
    let due = c.state.feeds.next_due("q").unwrap();
    let now = Timestamp::now();
    assert!(
        due < now + jiff::SignedDuration::from_mins(3),
        "a minutely cron edited during a check is next due at {due} (now {now})"
    );
    let stored: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_check_at FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let stored = stored.and_then(|s| picket_core::util::parse_ts(&s)).unwrap();
    assert!(
        stored < now + jiff::SignedDuration::from_mins(3),
        "the stored next check is the cron's: {stored}"
    );
}

/// Q8 (feed-scheduling.md: `min_interval` is a hard floor "whatever starts them"): the check an
/// edit of `config` makes is a first check; a busy feed it leaves out owes its provider an edit's
/// check, which waits for `min_interval` after that check, not a first check due at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_left_out_of_an_edits_check_waits_for_min_interval() {
    use picket_core::scheduler::Priority;
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    // the feed's re-ingest waits behind it: the feed is busy.
    let r = client()
        .get(common::feeds::url(&c, "/feeds/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut f: Value = r.json().await.unwrap();
    f["modes"]["dns"] = json!({"mode": "aggregate"});
    let r = ui(&c, Method::PUT, "/feeds/q").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the feed busy", || async { c.state.feeds.is_busy("q") }).await;
    let checks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
        .await
    };
    let before = checks().await;
    // A config edit: its check, due at once, is a first check; the feed is left out.
    edit_provider(&c, |p| {
        p["config"]["headers"] = json!({"user-agent": "picket-test"})
    })
    .await;
    wait_until("the edit's check", || async {
        checks().await > before && !c.state.feeds.is_checking("q")
    })
    .await;
    assert!(c.state.feeds.owed("q").is_some(), "the feed was left out");
    let edit_check = checks().await;
    gate.notify_one();
    wait_until("the feed's run stored", || async { !c.state.feeds.is_busy("q") }).await;
    common::wait::settled(&c).await;
    assert_eq!(
        checks().await,
        edit_check,
        "no check sooner than min_interval after the edit's check"
    );
    let due = c.state.feeds.next_due("q").unwrap();
    assert!(
        due > Timestamp::now() + jiff::SignedDuration::from_secs(30),
        "the owed check waits for min_interval (1 min): due {due}"
    );
}

/// Q3 (feed-scheduling.md §5): the feeds' asks a check stores follow its provider's current
/// trigger: a check that started under `dynamic` (its feed asking by the model) and ended after
/// an edit to a yearly `cron` leaves no model ask holding the provider, which waits for the cron.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_during_a_check_rederives_the_feeds_asks() {
    let (srv, q, slow) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"})
    })
    .await;
    wait_until("the dynamic edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Dynamic { .. }))
    })
    .await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    check_provider(&c, "q").await;
    wait_until("the check", || async { c.state.feeds.is_checking("q") }).await;
    edit_provider(
        &c,
        |p| p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"}),
    )
    .await;
    wait_until("the cron edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Cron { .. }))
    })
    .await;
    assert!(c.state.feeds.is_checking("q"), "the edit landed during the check");
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the check to end", || async {
        !c.state.feeds.is_checking("q") && !c.state.feeds.is_busy("q")
    })
    .await;
    wait_until("the asks re-derived", || async {
        c.state.feeds.ask("q").is_none()
    })
    .await;
    let due = c.state.feeds.next_due("q").unwrap();
    assert!(
        due > Timestamp::now() + jiff::SignedDuration::from_hours(24),
        "the yearly cron decides: due {due}"
    );
    let stored: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_ask_at FROM feed_state WHERE feed_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(stored, None, "no stored ask of the old trigger");
}

/// Z3 (feed-scheduling.md §7; README §2 Restarts): a poll task that ends by itself (the stored
/// trigger names another queue for a while, as when edits A→B→A are coalesced into one reload)
/// leaves no entry behind, so the next reload starts a new task and the queue is read again.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_task_that_ends_by_itself_is_started_again() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let orig = stored_trigger(&c).await;
    assert!(orig.contains(QUEUE), "{orig}");
    let (exited, resume) = pause_once(&c, PausePoint::TaskExited);
    set_stored_trigger(&c, orig.replace("/lists", "/other")).await;
    exited.await;
    assert!(!c.state.feeds.sqs_running("q").await);
    resume.send(()).unwrap();

    // Restore the original trigger and let an ordinary edit's reload replace the task.
    set_stored_trigger(&c, orig).await;
    let r0 = *q.lock().unwrap().receives.borrow();
    edit_provider(&c, |p| p["name"] = json!("Q renamed")).await;
    reloaded(&c).await;
    assert!(c.state.feeds.sqs_running("q").await);
    wait_receives(&q, r0 + 1).await;
    q.lock().unwrap().push("m9");
    wait_until("the message's nudge", || async { nudged(&c).await }).await;
}

/// The stored trigger, as `trigger_json`.
async fn stored_trigger(c: &Core) -> String {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT trigger_json FROM feed_providers WHERE id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn set_stored_trigger(c: &Core, json: String) {
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_providers SET trigger_json = ?1 WHERE id = 'q'",
                [&json],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Verify continued receives after the edited generation has actually been applied.
async fn other_queue_keeps_its_poller(c: &Core, q: &Arc<Mutex<Queue>>) {
    reloaded(c).await;
    let mut receives = q.lock().unwrap().other_receives.subscribe();
    let target = *receives.borrow() + 3;
    wait_signal(
        format!("{target} receives on the edited queue"),
        receives.wait_for(|n| *n >= target),
    )
    .await;
    assert!(c.state.feeds.sqs_running("q").await);
}

/// X4, R2 (feed-scheduling.md §7: one long-poll task per enabled `sqs` provider, following its
/// trigger): syncs of the task map don't overlap. A sync that has read the definitions before a
/// trigger edit (held here once it has read them) makes the edit's own sync wait until it is
/// done, so that one reads the edited definitions after it, and the older sync never puts back a
/// task for the old queue in place of the edited queue's (which would end at once, leaving no
/// poller). A sync reading the definitions outside the task map's lock would let the edit's sync
/// run first.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_sync_never_replaces_a_newer_syncs_poller() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let (read, go) = pause_once(&c, PausePoint::SyncRead);
    let s = c.state.clone();
    let older = tokio::spawn(async move { picket_core::feeds::sqs::sync(&s).await });
    read.await;
    let (waiting, proceed) = pause_once(&c, PausePoint::SyncWaiting);
    edit_provider(&c, |p| p["trigger"]["queue_url"] = json!(OTHER)).await;
    waiting.await;
    assert_eq!(*q.lock().unwrap().other_receives.borrow(), 0);
    proceed.send(()).unwrap();
    go.send(()).unwrap();
    older.await.unwrap();
    other_queue_keeps_its_poller(&c, &q).await;
}

/// X4 (feed-scheduling.md §7; Z3): a task that ended by itself because the stored trigger named
/// another queue, while the edit back to its own queue was reloaded before it removed its entry
/// (that reload's sync saw it still registered and kept it), starts its successor at once
/// (`restart_if_back`), so the queue is read again without another reload.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_ending_after_its_trigger_came_back_starts_its_successor() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let orig = stored_trigger(&c).await;
    assert!(orig.contains(QUEUE), "{orig}");
    let (reached, go) = pause_once(&c, PausePoint::TaskEnding);
    // An edit to another queue, committed and not reloaded yet: the task sees it and ends.
    set_stored_trigger(&c, orig.replace("/lists", "/other")).await;
    reached.await;
    let r0 = *q.lock().unwrap().receives.borrow();
    // The edit undone, and a reload while the ending task is still registered: its sync keeps
    // the entry. (The reload follows the edit asynchronously: wait for its sync to finish.)
    set_stored_trigger(&c, orig).await;
    edit_provider(&c, |p| p["name"] = json!("Q renamed")).await;
    reloaded(&c).await;
    assert!(
        c.state.feeds.sqs_running("q").await,
        "the ending task is still registered"
    );
    go.send(()).unwrap();
    wait_receives(&q, r0 + 2).await;
    assert!(c.state.feeds.sqs_running("q").await);
    q.lock().unwrap().push("m9");
    wait_until("the message's nudge", || async { nudged(&c).await }).await;
}

/// R1 (feed-scheduling.md §7: one long-poll task per enabled `sqs` provider; core.md §2 edits):
/// reloads don't overlap. A one-off reload (a request for a feed not loaded yet) that has begun
/// before a trigger edit, held here after its first read, makes the config watcher's reload of
/// the edit wait until it is done, so it never applies its older definitions after the edit's
/// (which would put back a task for the old queue that ends at once, leaving no poller, and keep
/// the old definitions until the next edit).
#[tokio::test(flavor = "multi_thread")]
async fn an_older_reload_never_applies_its_definitions_after_a_newer_one() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let (read, go) = pause_once(&c, PausePoint::ReloadRead);
    let state = c.state.clone();
    let old = tokio::spawn(async move { state.feeds.def_or_reload(&state, "missing-probe-feed").await });
    read.await;
    let (waiting, proceed) = pause_once(&c, PausePoint::ReloadWaiting);
    edit_provider(&c, |p| p["trigger"]["queue_url"] = json!(OTHER)).await;
    waiting.await;
    assert_eq!(*q.lock().unwrap().other_receives.borrow(), 0);
    proceed.send(()).unwrap();
    go.send(()).unwrap();
    assert!(old.await.unwrap().is_none());
    other_queue_keeps_its_poller(&c, &q).await;
    let t = serde_json::to_value(c.state.feeds.provider_def("q").unwrap().trigger).unwrap();
    assert_eq!(t["queue_url"], OTHER, "the runtime holds the edited definitions");
}

/// A request that publishes a disabled provider must finish stopping its poller and clearing
/// the old failure streak even if the request disappears while synchronizing the task map.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_finishes_the_sqs_reload_it_started() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().receive_fails = true;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    let key = "feed_provider_trigger_down:q";
    wait_until("the receive failure alert", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;

    // Queue the request behind a watcher that already read the enabled provider. The disable
    // arrives before the request gets the lock, so the request owns that transition.
    let (watch_read, release_watch) = pause_once(&c, PausePoint::ReloadRead);
    edit_provider(&c, |p| p["name"] = json!("renamed")).await;
    watch_read.await;
    let (queued, proceed) = pause_once(&c, PausePoint::ReloadWaiting);
    let state = c.state.clone();
    let request = tokio::spawn(async move { state.feeds.def_or_reload(&state, "missing-probe-feed").await });
    queued.await;
    proceed.send(()).unwrap();
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    let (request_read, publish) = pause_once(&c, PausePoint::ReloadRead);
    release_watch.send(()).unwrap();
    request_read.await;

    let (syncing, finish_sync) = pause_once(&c, PausePoint::SyncRead);
    publish.send(()).unwrap();
    syncing.await;
    assert!(!c.state.feeds.provider_def("q").unwrap().enabled);
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    finish_sync.send(()).unwrap();

    reloaded(&c).await;
    assert!(!c.state.feeds.sqs_running("q").await);
    assert_eq!(alert_state(&c, key).await.as_deref(), Some("resolved"));
    assert!(trigger_state(&c).await["receive_failing_since"].is_null());
}

/// A failed schedule write during `trigger_edited` does not silently advance in-memory asks ahead
/// of SQLite: it retries persistence once writes succeed again, and a restart picks up the new
/// trigger's persisted schedule rather than the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_trigger_edit_schedule_write_retries_and_survives_restart() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_yearly_due: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    check_provider(&c, "q").await;
    wait_until("initial dynamic check", || async {
        !c.state.feeds.is_checking("q") && !c.state.feeds.is_busy("q") && c.state.feeds.ask("q").is_some()
    })
    .await;
    let old_ask = c.state.feeds.ask("q").unwrap();

    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    assert!(
        c.state.feeds.schedule_retry_pending("q"),
        "failed trigger_edited persistence must arm a retry"
    );
    assert_eq!(
        c.state.feeds.ask("q"),
        Some(old_ask),
        "live ask must stay aligned with SQLite while the write is failing"
    );

    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("trigger_edited retry persisted", || async {
        !c.state.feeds.schedule_retry_pending("q") && c.state.feeds.next_due("q") == Some(expected_yearly_due)
    })
    .await;
    assert_eq!(c.state.feeds.ask("q"), None);
    assert_eq!(
        c.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "live schedule uses the yearly cron after retry"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: srv.http_options(),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(restarted.state.feeds.ask("q"), None);
    assert_eq!(
        restarted.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "scheduler after restart must use the persisted yearly cron schedule"
    );
}

/// A failed `set_provider_next` write at the end of `finish_feeds` arms a background persistence
/// retry without imposing setup backoff on the live scheduler, and once persisted survives a
/// restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_check_completion_schedule_write_retries_and_survives_restart() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_yearly_due: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    let stale_ts = picket_core::util::ts(&(fixed_now - jiff::SignedDuration::from_hours(1)));
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_provider_state SET next_check_at = ?1 WHERE provider_id = 'q'",
                [stale_ts],
            )?;
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    c.state.feeds.clear_last_check("q");
    check_provider(&c, "q").await;
    wait_until("failed finish_feeds write surfaced", || async {
        !c.state.feeds.is_checking("q") && c.state.feeds.schedule_retry_pending("q")
    })
    .await;
    assert_eq!(
        c.state.feeds.retry_pending("q"),
        None,
        "a failed post-check schedule write must rely on ScheduleRetry without imposing setup backoff"
    );
    assert_eq!(
        c.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "live schedule keeps the completed check's deadline while persistence retries"
    );

    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("finish_feeds schedule retry persisted", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: srv.http_options(),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        restarted.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "scheduler after restart must use the persisted next_check_at rather than the stale timestamp"
    );
}

/// A trigger edit that commits a replacement schedule supersedes any pending `provider_next`
/// retry from an earlier failed check-completion write, so the stale timestamp cannot later
/// overwrite SQLite and postpone checks after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_invalidates_stale_failed_check_schedule_retry() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    // Fail `finish_feeds` so `schedule_retry` captures the yearly cron's `provider_next`.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.feeds.clear_last_check("q");
    check_provider(&c, "q").await;
    wait_until("failed finish_feeds retry armed", || async {
        !c.state.feeds.is_checking("q") && c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    // Restore writes and edit the trigger to an hourly cron before the retry runs; the edit's
    // successful persistence must clear the stale yearly `provider_next` retry.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 * * * *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert!(
        !c.state.feeds.schedule_retry_pending("q"),
        "successful trigger edit must supersede stale pending provider_next retry"
    );

    let now = Timestamp::now();
    let stored: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_check_at FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let stored = stored.and_then(|s| picket_core::util::parse_ts(&s)).unwrap();
    assert!(
        stored < now + jiff::SignedDuration::from_hours(2),
        "persisted schedule must reflect the new hourly cron, not the stale yearly deadline: {stored}"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: srv.http_options(),
            release_dir: "/nonexistent/picket-core/edge".into(),
            ..Default::default()
        },
    )
    .await;
    let restarted_due = restarted.state.feeds.next_due("q").unwrap();
    assert!(
        restarted_due < now + jiff::SignedDuration::from_hours(2),
        "scheduler after restart must use the hourly cron: {restarted_due}"
    );
}

/// If a trigger edit commits in SQLite (marking `schedule_dirty = 1`) and `trigger_edited` fails
/// before core restarts, startup recovers the pending trigger edit instead of keeping the old
/// trigger's deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_trigger_edit_recovers_after_restart() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_hourly_due: Timestamp = "2026-06-15T13:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    // Simulate storage failure while editing yearly cron -> hourly cron so `schedule_dirty = 1`
    // is committed atomically with the trigger edit while `next_check_at` still holds January 2027.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 * * * *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert!(c.state.feeds.schedule_retry_pending("q"));

    // Core restarts before the in-memory retry ever runs; drop the simulated fault on the snapshot
    // database before startup so startup recovery can persist the hourly schedule.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let conn = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        conn.execute_batch("DROP TRIGGER fail_next_check").unwrap();
    }
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: srv.http_options(),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        restarted.state.feeds.next_due("q"),
        Some(expected_hourly_due),
        "startup must recover the pending hourly trigger edit rather than restoring the yearly deadline"
    );
    let dirty: i64 = restarted
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT schedule_dirty FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(dirty, 0, "startup recovery must clear schedule_dirty");
}

/// If a provider's source changes in SQLite after a check's `set_provider_next` failed, the
/// pending retry must observe the newer `source_gen` in SQLite and must not overwrite
/// `next_check_at = NULL, due_cause = 'edit'` with the superseded yearly deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_change_rejects_stale_failed_check_schedule_retry() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.feeds.clear_last_check("q");
    check_provider(&c, "q").await;
    wait_until("failed finish_feeds retry armed", || async {
        !c.state.feeds.is_checking("q") && c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    // Simulate a source edit committing in SQLite before `apply_reload` runs in memory: bump
    // `source_gen` and reset `next_check_at = NULL, due_cause = 'edit'`.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            db.execute(
                "UPDATE feed_provider_state
                 SET source_gen = coalesce(source_gen, 0) + 1, next_check_at = NULL, due_cause = 'edit'
                 WHERE provider_id = 'q'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("stale source retry dropped", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    let (next_check_at, due_cause): (Option<String>, Option<String>) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_check_at, due_cause FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        next_check_at, None,
        "stale retry must not restore the old yearly next_check_at after a source edit"
    );
    assert_eq!(
        due_cause.as_deref(),
        Some("edit"),
        "stale retry must not erase the source edit's due_cause"
    );
}

/// A newly selected feed whose `feed_state` row was created before its first check (null
/// `last_check_at` and `next_ask_at`) must not be suppressed as `restored` across a restart; the
/// initial reload must still queue `Cause::Edit` so it does not wait behind a yearly cron.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchecked_feed_added_before_restart_still_schedules_its_first_check() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_yearly_due: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert_eq!(c.state.feeds.next_due("q"), Some(expected_yearly_due));

    // Seed an unchecked feed row (with an empty `feed_state` row, as feed selection writes before
    // the feed's first check) and restart core immediately.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let conn = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        conn.execute(
            "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format,
                               format_options_json, modes_json, rule_policy_json,
                               update_gates_json, safety_check_against_json)
             SELECT 'q-new', 'Q new', category, 1, provider_id, 'b.txt', format,
                    format_options_json, modes_json, rule_policy_json,
                    update_gates_json, safety_check_against_json
             FROM feeds WHERE id = 'q'",
            [],
        )
        .unwrap();
        let future_ask = picket_core::util::ts(&(fixed_now + jiff::SignedDuration::from_hours(6)));
        conn.execute(
            "INSERT INTO feed_state(feed_id, next_ask_at) VALUES ('q-new', ?1)",
            [future_ask],
        )
        .unwrap();
    }
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: srv.http_options(),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    let restarted_due = restarted.state.feeds.next_due("q").unwrap();
    assert!(
        restarted_due <= fixed_now + jiff::SignedDuration::from_mins(2),
        "unchecked feed added before restart must schedule an immediate edit check instead of waiting until {expected_yearly_due}: got {restarted_due}"
    );
}

/// If a feed is enabled in SQLite while a trigger-edit persistence retry is pending and before
/// reload applies it to runtime state, the trigger-edit writer must derive and persist that
/// feed's ask from SQLite before clearing `schedule_dirty`.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_retry_derives_asks_for_feeds_enabled_in_sqlite_before_reload() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;

    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert_eq!(c.state.feeds.ask("q"), None);

    // Disable feed `q` through the API so runtime state knows it as disabled with no ask.
    let r = client()
        .get(common::feeds::url(&c, "/feeds/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut f: Value = r.json().await.unwrap();
    f["enabled"] = json!(false);
    let r = ui(&c, Method::PUT, "/feeds/q").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    reloaded(&c).await;

    // Block `next_check_at` updates and edit the provider to a dynamic trigger so `schedule_dirty`
    // is set and the trigger-edit retry stays pending.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "5m"});
    })
    .await;
    reloaded(&c).await;
    assert!(c.state.feeds.schedule_retry_pending("q"));

    // Restore writes and enable `q` directly in SQLite before reload updates runtime state.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            db.execute("UPDATE feeds SET enabled = 1 WHERE id = 'q'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("trigger_edited retry completed", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    let (stored_ask, dirty): (Option<String>, i64) = c
        .state
        .db
        .read(|db| {
            let ask: Option<String> = db.query_row(
                "SELECT next_ask_at FROM feed_state WHERE feed_id = 'q'",
                [],
                |r| r.get(0),
            )?;
            let dirty: i64 = db.query_row(
                "SELECT schedule_dirty FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((ask, dirty))
        })
        .await
        .unwrap();
    assert_eq!(dirty, 0, "schedule_dirty clears once the retry commits");
    assert!(
        stored_ask.is_some(),
        "feed enabled in SQLite before reload must receive a derived next_ask_at before schedule_dirty clears"
    );
    assert!(
        c.state.feeds.ask("q").is_some(),
        "live ask for q must match the derived ask"
    );
}

/// If SQLite deletes a provider before reload clears its runtime definition, a pending
/// trigger-edit persistence retry retires cleanly instead of spinning on `TxOutcome::Gone`.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_provider_retires_its_pending_trigger_edit_retry() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;

    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert!(c.state.feeds.schedule_retry_pending("q"));

    // Delete the provider row directly in SQLite before reload removes its runtime definition.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            db.execute("DELETE FROM feeds WHERE provider_id = 'q'", [])?;
            db.execute("DELETE FROM feed_providers WHERE id = 'q'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("deleted provider retry retired", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;
}

/// A loopback proxy with one fixed target. Only this proxy knows the target's port.
async fn socks_fixture(
    target: std::net::SocketAddr,
    auth: Option<(&'static str, &'static str)>,
) -> (std::net::SocketAddr, impl Future<Output = ()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let server = tokio::spawn(async move {
        let mut tunnels = tokio::task::JoinSet::new();
        loop {
            let (mut client, _) = tokio::select! {
                _ = shutdown.cancelled() => break,
                Some(done) = tunnels.join_next() => { done.unwrap(); continue; },
                conn = listener.accept() => conn.unwrap(),
            };
            let shutdown = shutdown.clone();
            tunnels.spawn(async move {
                let tunnel = async {
                    let method = if auth.is_some() { 2 } else { 0 };
                    let mut hello = [0; 3];
                    client.read_exact(&mut hello).await?;
                    assert_eq!(hello, [5, 1, method]);
                    client.write_all(&[5, method]).await?;
                    if let Some((user, password)) = auth {
                        assert_eq!(client.read_u8().await?, 1);
                        let mut username = vec![0; client.read_u8().await? as usize];
                        client.read_exact(&mut username).await?;
                        let mut supplied = vec![0; client.read_u8().await? as usize];
                        client.read_exact(&mut supplied).await?;
                        let ok = username == user.as_bytes() && supplied == password.as_bytes();
                        client.write_all(&[1, u8::from(!ok)]).await?;
                        if !ok {
                            return Ok(());
                        }
                    }
                    let mut request = [0; 4];
                    client.read_exact(&mut request).await?;
                    assert_eq!(request, [5, 1, 0, 3], "the proxy resolves the destination name");
                    let mut name = vec![0; client.read_u8().await? as usize];
                    client.read_exact(&mut name).await?;
                    assert!(name == SQS.as_bytes() || name == LISTS.as_bytes());
                    assert_eq!(client.read_u16().await?, 443);
                    let mut upstream = TcpStream::connect(target).await?;
                    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                    Ok::<_, std::io::Error>(())
                };
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = tunnel => {}
                }
            });
        }
        drop(listener);
        while let Some(done) = tunnels.join_next().await { done.unwrap(); }
    });
    (address, async move { stop.cancel(); server.await.unwrap(); })
}

async fn save_config(c: &Core, method: Method, path: &str, body: &Value) {
    let response = ui(c, method, path).json(body).send().await.unwrap();
    let status = response.status();
    assert!(
        status.is_success(),
        "{path}: {status} {}",
        response.text().await.unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_download_stops_before_a_redirect_after_its_resolver_changes() {
    let (release, blocked) = std::sync::mpsc::channel();
    let blocked = Mutex::new(blocked);
    let entered = CancellationToken::new();
    let started = entered.clone();
    let server = TestServer::start(&[LISTS], move |req| {
        if req.path == "/a.txt" {
            started.cancel();
            blocked.lock().unwrap().recv_timeout(Duration::from_secs(15)).unwrap();
            Reply::status(302).header("location", "/next")
        } else {
            Reply::ok("unexpected")
        }
    }).await;
    let c = common::start_core_with(Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions { feed_http: server.http_options(), ..Default::default() }).await;
    let mut def = provider("1m", "1h");
    def["trigger"] = json!({"kind":"dynamic"});
    save_config(&c, Method::POST, "/feed-providers", &def).await;
    tokio::time::timeout(Duration::from_secs(15), entered.cancelled()).await.unwrap();
    // Core's resolver names a shared upstream group (#11).
    save_config(&c, Method::POST, "/upstreams", &json!({"id":"tmp-dot","name":"tmp","protocol":"dot",
        "ip":"127.0.0.1","port":853,"tls_host":"resolver.example","operator":"test"})).await;
    save_config(&c, Method::POST, "/upstream-groups", &json!({"id":"tmp","name":"tmp","upstreams":["tmp-dot"]})).await;
    save_config(&c, Method::PUT, "/settings", &json!({"resolver":{"group":"tmp"}})).await;
    release.send(()).unwrap();
    wait_until("redirect refused after the resolver edit", || async {
        q_i64(&c, "SELECT count(*) FROM feed_provider_checks WHERE provider_id='q' AND ok=0
            AND error LIKE '%provider route changed%'").await > 0
    }).await;
    assert_eq!(server.seen().len(), 1);
    c.stop.cancel();
}

/// Coalesce both provider edits into one reload while the direct poller is in receive backoff.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_sqs_poller_wakes_after_a_proxy_edit_is_reverted_between_reloads() {
    let (srv, queue, _) = servers().await;
    let (c, poll) = start_manual(
        &srv,
        &queue,
        json!({}),
        picket_core::clock::ManualTime::new(),
        true,
    )
    .await;
    queue.lock().unwrap().receive_fails = true;
    let (backoff, resume) = pause_once(&c, PausePoint::ReceiveBackoff);
    poll.send(()).unwrap();
    backoff.await;

    let (snapshot, release) = pause_once(&c, PausePoint::ReloadRead);
    save_config(
        &c,
        Method::POST,
        "/proxies",
        &json!({"id":"temporary","name":"Temporary","address":"127.0.0.1:1"}),
    )
    .await;
    snapshot.await;
    edit_provider(&c, |p| p["proxy"] = json!("temporary")).await;
    edit_provider(&c, |p| p["proxy"] = Value::Null).await;
    release.send(()).unwrap();
    reloaded(&c).await;
    queue.lock().unwrap().receive_fails = false;
    resume.send(()).unwrap();

    // Manual time stays frozen. Only the route revision can interrupt the failed receive's backoff.
    wait_receives(&queue, 2).await;
    wait_until("the next direct receive clears the failure", || async {
        trigger_state(&c).await["receive_failing_since"].is_null()
    })
    .await;
}

/// While a download waits on a secret source, move the proxy and rotate its password.
/// A successful retry must use the new endpoint; even a TCP connection to the old one fails the test.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_cutover_during_a_secret_read_discards_the_superseded_route() {
    cut_over_during_secret_read("proxy-password").await;
}

/// The check has already obtained its client when it asks for a destination credential.
#[tokio::test(flavor = "multi_thread")]
async fn a_prepared_download_cannot_open_a_connection_to_its_retired_proxy() {
    cut_over_during_secret_read("module-token").await;
}

async fn cut_over_during_secret_read(paused_name: &'static str) {
    use picket_core::config::sources::{Read, SecretEntry, SecretSource, testing::ReadOnly};
    use picket_core::error::CoreResult;
    use std::collections::BTreeMap;
    use tokio::sync::oneshot;

    struct PausedSource {
        source: ReadOnly,
        paused_name: &'static str,
        first_read: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    }

    #[async_trait::async_trait]
    impl SecretSource for PausedSource {
        fn id(&self) -> &str {
            self.source.id()
        }
        fn writable(&self) -> bool {
            false
        }
        async fn list(&self) -> CoreResult<Vec<SecretEntry>> {
            self.source.list().await
        }
        async fn read(&self, names: &[String]) -> CoreResult<BTreeMap<String, Read>> {
            if names.iter().any(|name| name == self.paused_name) {
                let pause = self.first_read.lock().unwrap().take();
                if let Some((reached, resume)) = pause {
                    reached.send(()).unwrap();
                    resume.await.unwrap();
                }
            }
            self.source.read(names).await
        }
    }

    let (server, _, _) = servers().await;
    let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
    let mut feed_http = direct.http_options();
    feed_http.extra_roots.push(server.root_der.clone());
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    let retired = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (replacement, stop) = socks_fixture(server.addr, Some(("reader", "new-password"))).await;
    let (entered, reading) = oneshot::channel();
    let (resume, release) = oneshot::channel();
    let source = Arc::new(PausedSource {
        paused_name,
        source: ReadOnly {
            id: "test-vault".into(),
            ..Default::default()
        },
        first_read: Mutex::new(Some((entered, release))),
    });
    let rotate = |value: &str, rev: &str| {
        source
            .source
            .values
            .lock()
            .unwrap()
            .insert("proxy-password".into(), (value.into(), rev.into()));
    };
    source.source.values.lock().unwrap().insert("module-token".into(), ("test-token".into(), "1".into()));
    rotate("old-password", "1");
    c.state.config.secret_sources().add(source.clone());
    let mut proxy = json!({"id":"cutover", "name":"cutover", "address":retired.local_addr().unwrap(),
        "authentication":{"username":"reader", "password_secret":"${secret:proxy-password}"}});
    save_config(&c, Method::POST, "/proxies", &proxy).await;

    let mut def = provider("1m", "1h");
    def["trigger"] = json!({"kind":"dynamic"});
    def["proxy"] = json!("cutover");
    def["config"]["headers"] = json!({"Authorization":"${secret:module-token}"});
    save_config(&c, Method::POST, "/feed-providers", &def).await;
    wait_signal(format!("download reading {paused_name}"), reading).await;
    proxy["address"] = json!(replacement);
    save_config(&c, Method::PUT, "/proxies/cutover", &proxy).await;
    rotate("new-password", "2");
    resume.send(()).unwrap();

    tokio::select! {
        biased;
        _ = retired.accept() => panic!("a connection reached the retired proxy during cutover"),
        () = wait_until("download through the replacement proxy", || async {
            server.seen().iter().any(|request| request.host == LISTS)
        }) => {}
    }
    assert!(direct.seen().is_empty());
    c.stop.cancel();
    stop.await;
}

/// Suspend the first check between observing its inputs and acquiring its HTTP client.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_cannot_adopt_a_replacement_route_with_the_same_proxy_id() {
    for recreate in [false, true] {
        let (routed, _, _) = servers().await;
        let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
        let (old_address, stop_old) = socks_fixture(routed.addr, None).await;
        let (new_address, stop_new) = socks_fixture(routed.addr, None).await;
        let mut feed_http = direct.http_options();
        feed_http.extra_roots.push(routed.root_der.clone());
        let c = common::start_core_with(
            Some(json!({"web":{"tls":"off"}})),
            picket_core::run::StartOptions { feed_http, ..Default::default() },
        ).await;
        let mut proxy = json!({"id":"relay","name":"Relay","address":old_address});
        save_config(&c, Method::POST, "/proxies", &proxy).await;
        let mut def = provider("1m", "1h");
        // Excluding the child feed allows deletion through the public API.
        def["exclude"] = json!(["response"]);
        def["trigger"] = json!({"kind":"dynamic"});
        def["proxy"] = json!("relay");
        let (observed, resume) = pause_once(&c, PausePoint::BeforeCheckRoute);
        save_config(&c, Method::POST, "/feed-providers", &def).await;
        observed.await;
        reloaded(&c).await;
        let (read, publish) = pause_once(&c, PausePoint::ReloadRead);
        if recreate {
            save_config(&c, Method::DELETE, "/feed-providers/q", &json!({})).await;
            read.await;
            save_config(&c, Method::POST, "/feed-providers", &def).await;
        } else {
            proxy["address"] = json!(new_address);
            save_config(&c, Method::PUT, "/proxies/relay", &proxy).await;
            read.await;
        }
        resume.send(()).unwrap();
        wait_until("retired check finished", || async { !c.state.feeds.is_checking("q") }).await;
        assert!(routed.seen().is_empty(), "retired check used the replacement route");
        assert!(direct.seen().is_empty());
        publish.send(()).unwrap();
        wait_until("replacement check uses its proxy", || async {
            routed.seen().iter().any(|request| request.host == LISTS)
        }).await;
        assert!(direct.seen().is_empty());
        c.stop.cancel();
        stop_old.await;
        stop_new.await;
    }
}

/// Suspend a delete before its transport call. Commit a direct route that belongs to a
/// replacement, then let the old poller finish before reload can cancel it.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_sqs_delete_cannot_adopt_a_replacement_providers_route() {
    for replacement_queue in [None, Some(OTHER), Some(QUEUE)] {
        let (routed, queue, _) = servers().await;
        let direct = TestServer::start(&[SQS, LISTS], |_| Reply::status(503)).await;
        let (proxy, stop) = socks_fixture(routed.addr, None).await;
        let mut feed_http = direct.http_options();
        feed_http.extra_roots.push(routed.root_der.clone());
        let c = common::start_core_with(
            Some(json!({"web":{"tls":"off"}})),
            picket_core::run::StartOptions {
                feed_http,
                ..Default::default()
            },
        )
        .await;
        secrets(&c).await;
        save_config(
            &c,
            Method::POST,
            "/proxies",
            &json!({"id":"old","name":"old","address":proxy}),
        )
        .await;
        let mut def = provider("1m", "1h");
        // Keep this provider free of child feeds so we can delete it through the API.
        def["exclude"] = json!(["response"]);
        def["proxy"] = json!("old");
        save_config(&c, Method::POST, "/feed-providers", &def).await;
        wait_receives(&queue, 1).await;
        let (pending, resume) = pause_once(&c, PausePoint::BeforeDelete);
        queue.lock().unwrap().push("old-message");
        pending.await;
        reloaded(&c).await;
        let (read, publish) = pause_once(&c, PausePoint::ReloadRead);
        def["proxy"] = Value::Null;
        if let Some(queue) = replacement_queue {
            def["trigger"]["queue_url"] = json!(OTHER);
            save_config(&c, Method::PUT, "/feed-providers/q", &def).await;
            read.await;
            if queue == QUEUE {
                // Restore identical trigger settings while reload still holds the intermediate snapshot.
                def["trigger"]["queue_url"] = json!(QUEUE);
                save_config(&c, Method::PUT, "/feed-providers/q", &def).await;
            }
        } else {
            save_config(&c, Method::DELETE, "/feed-providers/q", &json!({})).await;
            read.await;
            save_config(&c, Method::POST, "/feed-providers", &def).await;
        }
        let (exited, release) = pause_once(&c, PausePoint::TaskExited);
        resume.send(()).unwrap();
        exited.await;
        assert!(
            direct.seen().is_empty(),
            "old poller used the replacement's direct route"
        );
        assert!(
            queue.lock().unwrap().deleted.is_empty(),
            "old receipt was deleted"
        );
        release.send(()).unwrap();
        publish.send(()).unwrap();
        c.stop.cancel();
        stop.await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_proxy_routes_downloads_and_signed_queue_operations_without_direct_fallback() {
    const BLUE_QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/blue";
    let (red, red_queue, _) = servers().await;
    let (blue, blue_queue, _) = servers_for(BLUE_QUEUE).await;
    let direct = TestServer::start(&[SQS, LISTS], |_| Reply::status(503)).await;
    let (red_proxy, stop_red) = socks_fixture(red.addr, Some(("red:user", "test%2F/@secret"))).await;
    let (blue_proxy, stop_blue) = socks_fixture(blue.addr, None).await;
    let mut feed_http = direct.http_options();
    feed_http
        .extra_roots
        .extend([red.root_der.clone(), blue.root_der.clone()]);
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    secrets(&c).await;
    for (name, value) in [("route-user", "red:user"), ("route-pass", "test%2F/@secret")] {
        ui(&c, Method::PUT, &format!("/secrets/{name}"))
            .json(&json!({"value":value}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    for (id, address, authentication) in [
        (
            "red",
            red_proxy,
            json!({"username_secret":"${secret:route-user}","password_secret":"${secret:route-pass}"}),
        ),
        ("blue", blue_proxy, Value::Null),
    ] {
        let proxy = json!({"id":id, "name":id, "address":address, "authentication":authentication});
        ui(&c, Method::POST, "/proxies")
            .json(&proxy)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    for (id, route, queue) in [("q", "red", QUEUE), ("b", "blue", BLUE_QUEUE)] {
        let mut def = provider("1m", "1h");
        def["id"] = json!(id);
        def["name"] = json!(id);
        def["proxy"] = json!(route);
        def["trigger"]["queue_url"] = json!(queue);
        ui(&c, Method::POST, "/feed-providers")
            .json(&def)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    // Let both providers finish their initial downloads before delivering the queue messages.
    wait_until("initial downloads", || async {
        [&red, &blue]
            .iter()
            .all(|s| s.seen().iter().any(|r| r.host == LISTS))
    })
    .await;
    for (q, id, msg) in [(&red_queue, "q", "red"), (&blue_queue, "b", "blue")] {
        c.state.feeds.clear_last_check(id);
        q.lock().unwrap().push(msg);
    }
    for (server, queue, name) in [(&red, &red_queue, "red"), (&blue, &blue_queue, "blue")] {
        wait_until("routed download and SQS delete", || async {
            queue.lock().unwrap().deleted.contains(&format!("rh-{name}-1"))
                && server.seen().iter().any(|s| s.host == LISTS)
        })
        .await;
        let seen = server.seen();
        for operation in ["AmazonSQS.ReceiveMessage", "AmazonSQS.DeleteMessageBatch"] {
            assert!(
                seen.iter()
                    .any(|s| s.host == SQS && s.header("x-amz-target") == Some(operation))
            );
        }
        assert!(queue.lock().unwrap().bad_auth.is_empty());
        assert!(seen.iter().all(|s| s.header("proxy-authorization").is_none()));
    }
    assert!(direct.seen().is_empty());
    // The shared object and its credentials cannot be removed while referenced.
    for path in ["/proxies/red", "/secrets/route-user"] {
        assert!(
            ui(&c, Method::DELETE, path)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    let refs: Value = ui(&c, Method::GET, "/references?kind=proxy&id=red")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refs["used_by"][0]["id"], "q");
    let exported = ui(&c, Method::GET, "/config/export")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(exported.contains("route-pass"));
    assert!(!exported.contains("test%2F/@secret"));
    async fn generations(c: &Core) -> (i64, i64) {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT creation_gen, source_gen FROM feed_provider_state WHERE provider_id = 'q'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    }
    async fn failed_download(c: &Core) -> String {
        let last = |db: &rusqlite::Connection| -> anyhow::Result<(i64, String)> {
            Ok(db.query_row("SELECT coalesce(max(id),0), coalesce(error,'') FROM feed_provider_checks WHERE provider_id='q' AND ok=0", [], |r| Ok((r.get(0)?, r.get(1)?)))?)
        };
        let before = c.state.db.read(last).await.unwrap().0;
        check_provider(c, "q").await;
        wait_until("failed download recorded", || async {
            c.state.db.read(last).await.unwrap().0 > before
        })
        .await;
        c.state.db.read(last).await.unwrap().1
    }
    let original = generations(&c).await;
    const ROTATED: &str = "rotated/%25:@password";
    ui(&c, Method::PUT, "/secrets/route-pass")
        .json(&json!({"value":ROTATED}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wait_until("proxy rejects the rotated password", || async {
        trigger_state(&c).await["receive_failing_since"].is_string()
    })
    .await;
    let trigger_error = trigger_state(&c).await["last_error"].as_str().unwrap().to_owned();
    let check_error = failed_download(&c).await;
    for error in [&trigger_error, &check_error] {
        assert!(error.to_lowercase().contains("credentials not accepted"), "{error}");
        assert!(
            !error.contains(ROTATED) && !error.contains("test%2F/@secret") && !error.contains("red:user")
        );
    }
    assert_eq!(generations(&c).await, original);
    let (replacement, stop_replacement) = socks_fixture(red.addr, Some(("feed-reader", ROTATED))).await;
    ui(&c, Method::PUT, "/proxies/red").json(&json!({"name":"red", "address":replacement,
        "authentication":{"username":"feed-reader","password_secret":"${secret:route-pass}"}})).send().await.unwrap().error_for_status().unwrap();
    stop_red.await;
    wait_until("SQS reconnects through the edited proxy", || async {
        trigger_state(&c).await["receive_failing_since"].is_null()
    })
    .await;
    let changed = generations(&c).await;
    assert_eq!(changed.0, original.0);
    assert_ne!(changed.1, original.1);
    let (pending_delete, resume_delete) = pause_once(&c, PausePoint::BeforeDelete);
    c.state.feeds.clear_last_check("q");
    red_queue.lock().unwrap().push("pending");
    pending_delete.await;
    stop_replacement.await;
    resume_delete.send(()).unwrap();
    wait_until("offline route reported for SQS delete and receive", || async {
        let status = trigger_state(&c).await;
        status["delete_failing_since"].is_string() && status["receive_failing_since"].is_string()
    })
    .await;
    let offline = failed_download(&c).await;
    assert!(offline.to_lowercase().contains("socks"), "{offline}");
    assert!(
        !red_queue
            .lock()
            .unwrap()
            .deleted
            .iter()
            .any(|r| r.starts_with("rh-pending-"))
    );
    blue_queue.lock().unwrap().push("healthy");
    wait_until("independent queue keeps deleting", || async {
        blue_queue
            .lock()
            .unwrap()
            .deleted
            .iter()
            .any(|s| s.starts_with("rh-healthy-"))
    })
    .await;
    assert!(
        direct.seen().is_empty(),
        "traffic reached the direct DNS override"
    );
    // With redelivery disabled, only the original pending receipt can finish this delete.
    let (recovered, stop_recovered) = socks_fixture(red.addr, Some(("feed-reader", ROTATED))).await;
    ui(&c, Method::PUT, "/proxies/red")
        .json(&json!({"name":"red", "address":recovered, "authentication":{
            "username":"feed-reader", "password_secret":"${secret:route-pass}"}}))
        .send().await.unwrap().error_for_status().unwrap();
    wait_until("the original pending delete succeeds on the repaired route", || async {
        red_queue.lock().unwrap().deleted.iter().any(|r| r.starts_with("rh-pending-"))
    }).await;
    wait_until("delete alert clears after the receipt is deleted", || async {
        trigger_state(&c).await["delete_failing_since"].is_null()
    }).await;
    stop_recovered.await;
    stop_blue.await;
    c.stop.cancel();
}
