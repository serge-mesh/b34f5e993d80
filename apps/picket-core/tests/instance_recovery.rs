//! Instance backup and restart-based recovery (decision record 0240; #81).
//!
//! A core with a provider feed, manual feeds (one with a rejected save), a secret, an alert and
//! an edge with pending requests is backed up through `GET instance/backup`, changed, and
//! recovered with `POST instance/recovery`: validated in the background, accepted, then
//! installed by the next start (here: a start on a copy of the directory, as the re-executed
//! process would do; `the_process_restarts_in_place` runs the real binary).

use crate::common;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Core;
use common::bundles::{manual_feed, put_entity, save};
use common::edge::FakeEdge;
use common::feeds::{ui, wait_until};
use picket_core::modules::download::testkit::{Reply, Seen, TestServer};
use picket_core::recovery::{self, archive};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

fn opts(srv: &TestServer) -> picket_core::run::StartOptions {
    picket_core::run::StartOptions {
        release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: srv.http_options(),
        ..Default::default()
    }
}

async fn core_with(srv: &TestServer) -> Core {
    common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts(srv)).await
}

/// `edge_named`'s rows: (edge, kind, target, id, named_at, active_at).
type Named = (String, String, String, String, String, Option<String>);

async fn edge_named(c: &Core) -> Vec<Named> {
    c.state
        .db
        .read(|db| {
            let mut st = db.prepare(
                "SELECT edge_id, kind, target, id, named_at, active_at FROM edge_named ORDER BY edge_id, kind, target",
            )?;
            let rows = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
                .collect::<rusqlite::Result<Vec<Named>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await
        .unwrap()
}

async fn q_i64(c: &Core, sql: &str) -> i64 {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn q_text(c: &Core, sql: &str) -> Option<String> {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| {
            use rusqlite::OptionalExtension;
            Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, Option<String>>(0)).optional()?.flatten())
        })
        .await
        .unwrap()
}

async fn server() -> TestServer {
    let body = Arc::new(Mutex::new("a.example\nb.example\n".to_string()));
    TestServer::start(&["lists.example"], move |s: &Seen| {
        if s.header("if-none-match") == Some("\"e1\"") {
            return Reply::status(304);
        }
        Reply::ok(body.lock().unwrap().clone()).header("etag", "\"e1\"")
    })
    .await
}

fn open_entries(state: &picket_core::state::AppState, feed: &str, key: &str) -> usize {
    picket_core::feeds::testkit::rows(state, feed)
        .iter()
        .filter(|r| r.is_open() && r.key == key)
        .count()
}

/// A core with a provider feed (applied), a manual feed, a manual feed whose last save was
/// rejected, a bundle, a secret, an alert and an edge with pending requests.
async fn populated(srv: &TestServer) -> (Core, FakeEdge) {
    let c = core_with(srv).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "p", "name": "P", "module": "http", "config": {"url": "https://lists.example/l.txt"},
                      "files": [{"match": "response", "feed": {"format": "plain", "category": "security"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the provider feed's first run", || async {
        q_i64(&c, "SELECT count(*) FROM feed_runs WHERE feed_id = 'p' AND status = 'accepted'").await >= 1
            && !c.state.feeds.is_busy("p")
            && !c.state.feeds.is_checking("p")
    })
    .await;
    manual_feed(&c, "m1", json!({"category": "security"})).await;
    save(&c, "m1", "||ads.example^\n||tracker.example^\n").await;
    put_entity(&c, "feeds", "m2", json!({"id": "m2", "name": "m2", "format": "plain"})).await;
    save(&c, "m2", "good.example\n").await;
    // Parse errors past max_parse_error_ratio: the run is rejected, the file still saved.
    save(&c, "m2", "good.example\nnew.example\nthis is not a plain line\n").await;
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feed_runs WHERE feed_id = 'm2' AND status = 'rejected'").await,
        1
    );
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "m1"}, {"feed": "p"}]}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/secrets/s1")
        .json(&json!({"value": "v1-secret"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    c.state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            "feed_held:m1",
            "held",
            json!({"why": "test"}),
        ))
        .await
        .unwrap();
    let edge = FakeEdge::registered(&c, "e1").await;
    picket_core::edges::requests::revoke_allow(&c.state, &edge.id, "allow-1")
        .await
        .unwrap();
    (c, edge)
}

async fn backup_bytes(c: &Core) -> Vec<u8> {
    let r = ui(c, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-type"], "application/zstd");
    assert!(
        r.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"picket-backup-")
    );
    assert_eq!(r.headers()["cache-control"], "no-store");
    r.bytes().await.unwrap().to_vec()
}

async fn upload(c: &Core, bytes: Vec<u8>) -> reqwest::Response {
    ui(c, Method::POST, "/instance/recovery")
        .header("content-type", "application/zstd")
        .body(bytes)
        .send()
        .await
        .unwrap()
}

async fn recovery_view(c: &Core) -> Value {
    let r = ui(c, Method::GET, "/instance/recovery").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json().await.unwrap()
}

/// Waits until the operation `id` is no longer validating; the operation.
async fn validated(c: &Core, id: &str) -> Value {
    let find = |v: &Value| {
        std::iter::once(&v["current"])
            .chain(v["recent"].as_array().into_iter().flatten())
            .find(|o| o["id"] == json!(id))
            .cloned()
            .unwrap_or(Value::Null)
    };
    wait_until("the backup's validation", || async {
        find(&recovery_view(c).await)["phase"] != json!("validating")
    })
    .await;
    find(&recovery_view(c).await)
}

/// The start the re-executed process makes: on a copy of `c`'s directory (an in-process core
/// never releases its directory), with `c` stopped first.
async fn restart(c: Core, srv: &TestServer) -> Core {
    c.stop.cancel();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    common::start_core_in(dir, init, opts(srv)).await
}

/// #81 acceptance: an instance backup recovers its declared state and files without logical
/// replay; what stays local stays; the edges' newer operations are kept; manual files keep their
/// saved, rejected and applied versions; tabs of the old dataset can no longer write.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_recovers_the_instance_through_a_restart() {
    let srv = server().await;
    let (a, edge) = populated(&srv).await;
    let dataset_before = a.state.recovery.dataset.clone();
    let segments = q_i64(&a, "SELECT count(*) FROM feed_segments").await;
    assert!(segments > 0);
    // What the edge was served (its publish names it) and runs (its report activates it).
    a.state.edges.publisher.trigger(Some(&edge.id));
    wait_until("the edge's config is named", || async {
        q_i64(&a, "SELECT count(*) FROM edge_named WHERE kind = 'config'").await > 0
    })
    .await;
    a.state
        .db
        .write(|db| {
            db.execute("UPDATE edge_named SET active_at = named_at", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let named_before = edge_named(&a).await;
    assert!(!named_before.is_empty());
    let bytes = backup_bytes(&a).await;

    // Changes after the backup: some to be undone by the recovery, some that stay local.
    let r = ui(&a, Method::DELETE, "/feeds/m1").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let r = ui(&a, Method::PUT, "/secrets/s1")
        .json(&json!({"value": "v2-secret"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let password = "a new admin password 123";
    let hash = picket_core::web::auth::hash_password(password).unwrap();
    a.state
        .db
        .write(move |db| {
            Ok::<_, anyhow::Error>(db.execute("UPDATE ui_account SET password_argon2id = ?1", [&hash])?)
        })
        .await
        .unwrap();
    picket_core::edges::requests::revoke_allow(&a.state, &edge.id, "allow-2")
        .await
        .unwrap();

    let r = upload(&a, bytes).await;
    assert_eq!(r.status(), StatusCode::ACCEPTED, "{}", r.text().await.unwrap());
    let op: Value = r.json().await.unwrap();
    assert_eq!(op["phase"], "validating");
    let id = op["id"].as_str().unwrap().to_string();
    let done = validated(&a, &id).await;
    assert_eq!(done["phase"], "accepted", "{done}");
    assert!(done["backup"]["fingerprint"] == json!(a.info.fingerprint), "{done}");
    wait_until("the planned restart", || async { a.state.recovery.restart.is_requested() }).await;
    // A second recovery waits for this one.
    let r = upload(&a, b"x".to_vec()).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let old_session = a.session.clone();

    let b = restart(a, &srv).await;
    // Installed and confirmed.
    let v = recovery_view(&b).await;
    assert!(v["current"].is_null(), "{v}");
    let op = &v["recent"][0];
    assert_eq!(op["id"], json!(id));
    assert_eq!(op["phase"], "completed", "{op}");
    assert!(op["previous_kept_until"].is_string());
    assert!(recovery::previous_dir(b.dir.path(), &id).join("core.db").exists());
    // A new dataset; the old one's changes are refused.
    assert_ne!(b.state.recovery.dataset, dataset_before);
    assert_eq!(v["dataset"], json!(b.state.recovery.dataset));
    let r = ui(&b, Method::PUT, "/secrets/s2")
        .header("x-picket-dataset", &dataset_before)
        .json(&json!({"value": "stale"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "dataset_replaced", "{e}");
    // A page whose session the recovery ended is asked to sign in first: a request without a
    // session isn't told about the dataset.
    let r = common::client()
        .put(format!("{}/api/ui/v1/secrets/s2", b.base("http")))
        .header("X-Picket-UI", "1")
        .header("cookie", common::cookie_for(&old_session))
        .header("x-picket-dataset", &dataset_before)
        .json(&json!({"value": "stale"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // Signing in is no change to the data: a page of the replaced dataset signs in, then reloads.
    let r = common::client()
        .post(format!("{}/api/ui/v1/session", b.base("http")))
        .header("X-Picket-UI", "1")
        .header("x-picket-dataset", &dataset_before)
        .json(&json!({"user": "admin", "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = ui(&b, Method::PUT, "/secrets/s2")
        .header("x-picket-dataset", &b.state.recovery.dataset)
        .json(&json!({"value": "fresh"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let (_, id_info) = common::bundles::get(&b, "/identity").await;
    assert_eq!(id_info["dataset"], json!(b.state.recovery.dataset));
    // No earlier browser session comes back.
    let r = common::client()
        .get(format!("{}/api/ui/v1/identity", b.base("http")))
        .header("cookie", common::cookie_for(&old_session))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // The backup's state, physically: the feed stores as they were, no replay.
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feeds WHERE id = 'm1'").await, 1);
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feed_segments").await, segments);
    assert_eq!(open_entries(&b.state, "m1", "example.ads"), 1);
    let s1 = b.state.config.secret_values(vec!["s1".into()]).await.unwrap();
    assert_eq!(s1.get("s1").map(String::as_str), Some("v1-secret"));
    // A manual feed's saved file stays rejected; its applied version stays applied.
    assert_eq!(open_entries(&b.state, "m2", "example.good"), 1);
    assert_eq!(open_entries(&b.state, "m2", "example.new"), 0, "the rejected save isn't applied");
    let (_, f) = common::bundles::get(&b, "/feeds/m2/file").await;
    assert!(f.to_string().contains("not a plain line"), "the saved file stays: {f}");
    // What stays local: the admin password, and the edge's newer operations.
    let r = common::sign_in(&b.base("http"), password).await;
    assert_eq!(r.status(), StatusCode::OK, "the password set after the backup stays");
    assert_eq!(
        q_i64(
            &b,
            "SELECT count(*) FROM temp_allows WHERE allow_id = 'allow-2' AND revoke_requested_at IS NOT NULL"
        )
        .await,
        1,
        "a revocation made after the backup stays pending"
    );
    // No edge is reported converged on what the recovered instance names until it reports.
    // Every row the backup held is named again, with no activation, until its edge reports.
    let named_after = edge_named(&b).await;
    for (edge, kind, target, id, named_at, _) in &named_before {
        let row = named_after
            .iter()
            .find(|r| (&r.0, &r.1, &r.2) == (edge, kind, target))
            .unwrap_or_else(|| panic!("{edge} {kind} {target} is no longer named: {named_after:?}"));
        assert_eq!(&row.3, id, "{row:?}");
        assert!(row.4 > *named_at, "named again: {row:?}");
        assert!(row.5.is_none(), "not active until the edge reports: {row:?}");
    }
    // Logs and metrics start empty.
    assert_eq!(q_i64(&b, "SELECT count(*) FROM log_progress").await, 0);
    let logs: Vec<_> = std::fs::read_dir(b.dir.path().join("logs")).unwrap().collect();
    assert!(logs.is_empty());
    assert_eq!(
        q_text(&b, "SELECT source FROM dataset").await.as_deref(),
        Some("recovery")
    );
}

/// Disaster recovery: a new instance (`init`) takes a backup offline (`picket-core recover`),
/// installs it at its first start and becomes the backed-up instance, keeping its own admin
/// password.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_instance_recovers_offline_from_a_backup_file() {
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let bytes = backup_bytes(&a).await;
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("b.tar.zst");
    std::fs::write(&file, &bytes).unwrap();

    let (dir, init, _, _) = common::init_dir();
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--archive",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Accepted"));
    let b = common::start_core_in(dir, init.clone(), opts(&srv)).await;
    assert_eq!(b.info.fingerprint, a.info.fingerprint, "core's identity comes with the backup");
    assert_eq!(b.state.marker.instance_id, a.state.marker.instance_id);
    assert_eq!(b.state.lanca.load().fingerprint(), a.state.lanca.load().fingerprint());
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feeds WHERE id = 'm1'").await, 1);
    assert_eq!(open_entries(&b.state, "m1", "example.tracker"), 1);
    let r = common::sign_in(&b.base("http"), &init.password).await;
    assert_eq!(r.status(), StatusCode::OK, "the new instance's own password stays");
    let v = recovery_view(&b).await;
    assert_eq!(v["recent"][0]["phase"], "completed");
    assert_eq!(v["recent"][0]["source"], "cli");

    // A refused file changes nothing and exits 1.
    let bad = files.path().join("bad.tar.zst");
    std::fs::write(&bad, &bytes[..bytes.len() / 2]).unwrap();
    let (dir2, _, _, _) = common::init_dir();
    let before = common::listing(dir2.path());
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        dir2.path().to_str().unwrap(),
        "--archive",
        bad.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refused"));
    let mut after = common::listing(dir2.path());
    after.retain(|n| n != recovery::DIR);
    assert_eq!(after, before);
}

/// `picket-core backup`, offline: the same archive a running core streams.
#[tokio::test(flavor = "multi_thread")]
async fn the_offline_backup_writes_a_complete_archive() {
    let (dir, init, _, _) = common::init_dir();
    // A build that stopped between registering its blobs and writing their files: the backup
    // leaves them out rather than failing on files that were never written.
    {
        let c = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        let b3 = "ab".repeat(32);
        c.execute(
            "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, 'bundle', 1, '2026-12-01T00:00:00.000000Z', 0)",
            [&b3],
        )
        .unwrap();
        c.execute("INSERT INTO bundle_build_blobs(bundle_id, blake3) VALUES ('b', ?1)", [&b3])
            .unwrap();
    }
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("o.tar.zst");
    let out = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let m = unpacked(&file, &files.path().join("x")).0;
    assert_eq!(m.instance_id, init.marker.instance_id);
    assert_eq!(m.fingerprint, init.fingerprint);
    assert_eq!(m.core_schema, picket_core::db::schema::CORE.version);
    assert!(!m.excluded.is_empty());
    // An instance that never started (no LAN CA root recorded yet) recovers from its backup.
    let (other, _, _, _) = common::init_dir();
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        other.path().to_str().unwrap(),
        "--archive",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // An existing file is never overwritten.
    let out = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
}

fn unpacked(file: &Path, out: &Path) -> (archive::Manifest, Vec<archive::Unpacked>) {
    let mut seen = Vec::new();
    let m = archive::unpack(file, out, &archive::Limits::default(), &mut |_| Ok(()), &mut |u| {
        seen.push(u.clone());
        Ok(())
    })
    .unwrap();
    (m, seen)
}

/// Re-packs an unpacked backup at `dir` (after a test changed it), its manifest's sums updated.
fn repack(dir: &Path, m: &archive::Manifest, edit: impl FnOnce(&mut archive::Manifest)) -> Vec<u8> {
    let data = dir.join("data");
    let mut m = m.clone();
    let mut sources = Vec::new();
    for e in walkdir(&data) {
        let rel = e.strip_prefix(&data).unwrap().to_string_lossy().into_owned();
        let size = std::fs::metadata(&e).unwrap().len();
        sources.push(archive::Source { rel, path: e, size });
    }
    for f in &mut m.files {
        let (size, b3) = recovery::backup::hash_file(&data.join(&f.path)).unwrap();
        f.size = size;
        f.blake3 = b3;
    }
    m.entries = sources.len() as u64;
    m.bytes = sources.iter().map(|s| s.size).sum();
    edit(&mut m);
    let mut out = Vec::new();
    archive::compress(&m, sources, &mut out).unwrap();
    out
}

fn walkdir(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walkdir(&p));
        } else {
            out.push(p);
        }
    }
    out.sort();
    out
}

/// #81 acceptance: invalid or unsupported candidates are rejected before activation, and leave
/// the instance as it was.
#[tokio::test(flavor = "multi_thread")]
async fn invalid_backups_are_refused_and_change_nothing() {
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let bytes = backup_bytes(&a).await;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("b.tar.zst");
    std::fs::write(&file, &bytes).unwrap();
    let feeds = q_i64(&a, "SELECT count(*) FROM feeds").await;

    let mut cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("cut off", bytes[..bytes.len() * 2 / 3].to_vec(), "damaged or cut off"),
        ("not a backup", b"plain text".to_vec(), "not a backup"),
    ];
    let fresh = |n: &str| {
        let d = tmp.path().join(n);
        let (m, _) = unpacked(&file, &d);
        (d, m)
    };
    // A provider naming a module this build lacks.
    let (d, m) = fresh("module");
    rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute("UPDATE feed_providers SET module = 'not-in-this-build'", [])
        .unwrap();
    cases.push(("missing module", repack(&d, &m, |_| {}), "can't run the backup's configuration"));
    // Another release's schema.
    let (d, m) = fresh("schema");
    cases.push((
        "schema",
        repack(&d, &m, |m| m.core_schema += 1),
        "schema version",
    ));
    // Key material that doesn't match: another identity key, another secrets.key.
    let (d, m) = fresh("identity");
    let (_, other_key) = picket_core::identity::Identity::generate().unwrap();
    std::fs::write(d.join("data/identity/core.key"), other_key).unwrap();
    cases.push(("identity", repack(&d, &m, |_| {}), "identity"));
    let (d, m) = fresh("secrets");
    std::fs::remove_file(d.join("data/secrets.key")).unwrap();
    picket_core::config::SecretsKey::create(&d.join("data")).unwrap();
    cases.push(("secrets.key", repack(&d, &m, |_| {}), "doesn't open with its secrets.key"));
    // A feed segment another file replaced (whole: its own trailing hash matches), and one whose
    // bytes changed.
    let (d, m) = fresh("segment");
    let seg = walkdir(&d.join("data/feeds"))[0].clone();
    let mut b = std::fs::read(&seg).unwrap();
    let body = b.len() - 32;
    b[0] ^= 0xff;
    let h = *blake3::hash(&b[..body]).as_bytes();
    b[body..].copy_from_slice(&h);
    std::fs::write(&seg, b).unwrap();
    cases.push(("segment", repack(&d, &m, |_| {}), "feed segment"));
    let (d, m) = fresh("segment-bytes");
    let seg = walkdir(&d.join("data/feeds"))[0].clone();
    let mut b = std::fs::read(&seg).unwrap();
    b[0] ^= 0xff;
    std::fs::write(&seg, b).unwrap();
    cases.push(("segment bytes", repack(&d, &m, |_| {}), "doesn't match its own hash"));
    // A file the database doesn't name.
    let (d, m) = fresh("extra");
    let mut stray = b"not named".to_vec();
    let h = *blake3::hash(&stray).as_bytes();
    stray.extend_from_slice(&h);
    let seg_dir = walkdir(&d.join("data/feeds"))[0].parent().unwrap().to_path_buf();
    std::fs::write(seg_dir.join("99-b.seg"), stray).unwrap();
    cases.push(("extra", repack(&d, &m, |_| {}), "doesn't name"));
    // A damaged database.
    let (d, m) = fresh("db");
    {
        let p = d.join("data/core.db");
        let mut b = std::fs::read(&p).unwrap();
        let mid = b.len() / 2;
        for x in &mut b[mid..mid + 4096] {
            *x = 0x5a;
        }
        std::fs::write(&p, b).unwrap();
    }
    cases.push(("damaged db", repack(&d, &m, |_| {}), "core.db"));

    for (what, body, want) in cases {
        let r = upload(&a, body).await;
        assert_eq!(r.status(), StatusCode::ACCEPTED, "{what}");
        let op: Value = r.json().await.unwrap();
        let done = validated(&a, op["id"].as_str().unwrap()).await;
        assert_eq!(done["phase"], "rejected", "{what}: {done}");
        let e = done["error"].as_str().unwrap();
        assert!(e.contains(want), "{what}: {e}");
        assert!(!a.state.recovery.restart.is_requested(), "{what}");
        assert_eq!(q_i64(&a, "SELECT count(*) FROM feeds").await, feeds, "{what}");
        assert!(
            !recovery::candidate_dir(a.dir.path(), op["id"].as_str().unwrap()).exists(),
            "{what}: the refused candidate goes"
        );
    }
}

/// Decision record 0240 step 5: until a start confirms the install it runs, neither the UI's
/// changes nor what an edge sends are taken (a rollback would undo them); both are told to try
/// again, and are taken once it is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_taken_until_the_install_is_confirmed() {
    let srv = server().await;
    let (a, edge) = populated(&srv).await;
    let line = common::edge::query("b-held", 1, &common::logs::ts(jiff::Timestamp::now()), "held.example", None);
    a.state.recovery.set_confirmed_for_tests(false);
    let r = ui(&a, Method::PUT, "/secrets/held")
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "starting", "{e}");
    let r = edge.post_logs_once(std::slice::from_ref(&line)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.headers().contains_key("retry-after"));
    // Refused before anything was taken.
    assert_eq!(q_i64(&a, "SELECT count(*) FROM secrets WHERE name = 'held'").await, 0);
    assert_eq!(q_i64(&a, "SELECT count(*) FROM edge_boots WHERE boot = 'b-held'").await, 0);
    a.state.recovery.set_confirmed_for_tests(true);
    let r = ui(&a, Method::PUT, "/secrets/held")
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let r = edge.post_logs(&[line]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(q_i64(&a, "SELECT count(*) FROM secrets WHERE name = 'held'").await, 1);
    assert_eq!(q_i64(&a, "SELECT count(*) FROM edge_boots WHERE boot = 'b-held'").await, 1);
}

/// README §2 Bounded: one upload at a time, within the archive's bound, with room on the disk,
/// in the media types it takes; one backup download at a time.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_and_downloads_are_bounded() {
    let srv = server().await;
    let a = core_with(&srv).await;
    let r = ui(&a, Method::POST, "/instance/recovery")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    a.state.recovery.set_limits(archive::Limits {
        compressed: 10,
        ..Default::default()
    });
    let r = upload(&a, vec![0u8; 100]).await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // Streamed with no declared length: the bound holds as the bytes arrive.
    let chunks: Vec<Result<Vec<u8>, std::io::Error>> = (0..5).map(|_| Ok(vec![0u8; 4])).collect();
    let r = ui(&a, Method::POST, "/instance/recovery")
        .header("content-type", "application/zstd")
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(chunks)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(recovery_view(&a).await["current"].is_null(), "nothing recorded");
    a.state.recovery.set_limits(archive::Limits::default());
    a.state.recovery.set_margins(u64::MAX / 4, u64::MAX / 4);
    let r = upload(&a, vec![0u8; 100]).await;
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    let r = ui(&a, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    a.state.recovery.set_margins(1, 1);
    let slot = a.state.recovery.begin_backup().unwrap();
    let r = ui(&a, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    drop(slot);
    // Room for the archive but not for what it unpacks to: refused in validation as a disk
    // shortage, before anything is unpacked.
    let bytes = backup_bytes(&a).await;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("b.tar.zst");
    std::fs::write(&file, &bytes).unwrap();
    let out = tmp.path().join("candidate");
    let r = recovery::candidate::validate(
        &file,
        &out,
        &archive::Limits::default(),
        &a.state.config.modules,
        &mut |n| Err(archive::Refusal::Disk(n >> 20)),
    );
    let e = r.unwrap_err();
    assert!(matches!(e, archive::Refusal::Disk(_)), "{e}");
    assert!(e.to_string().contains("free space"), "{e}");
    assert!(!out.join("data/core.db").exists());
}

/// Accepted work survives the client and a stop: an operation stored but not yet validated is
/// validated by the next start.
#[tokio::test(flavor = "multi_thread")]
async fn a_validation_a_stop_interrupted_runs_at_the_next_start() {
    let srv = server().await;
    let a = core_with(&srv).await;
    let bytes = backup_bytes(&a).await;
    let (dir, init, _, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let id = recovery::new_id();
    let up = recovery::upload_path(dir.path(), &id);
    std::fs::create_dir_all(up.parent().unwrap()).unwrap();
    std::fs::write(&up, &bytes).unwrap();
    // The stop came while it unpacked: part of its candidate is there.
    let cand = recovery::candidate_dir(dir.path(), &id);
    std::fs::create_dir_all(cand.join("data")).unwrap();
    std::fs::write(cand.join("data/core.db"), b"part of a file").unwrap();
    recovery::write_state(
        dir.path(),
        &recovery::State {
            current: Some(recovery::Operation::new(id.clone(), "upload", bytes.len() as u64)),
            recent: vec![],
        },
    )
    .unwrap();
    let b = common::start_core_in(dir, init, opts(&srv)).await;
    let done = validated(&b, &id).await;
    assert_eq!(done["phase"], "accepted", "{done}");
    wait_until("the planned restart", || async { b.state.recovery.restart.is_requested() }).await;
    assert!(!up.exists(), "the upload goes once validated");
}

/// #81: a recovered instance that fails its first start is rolled back by the next start, which
/// runs the state from before, and reports why.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovered_instance_that_fails_to_start_is_rolled_back() {
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let bytes = backup_bytes(&a).await;
    let r = ui(&a, Method::DELETE, "/feeds/m1").send().await.unwrap();
    assert!(r.status().is_success());
    let r = upload(&a, bytes).await;
    let op: Value = r.json().await.unwrap();
    let id = op["id"].as_str().unwrap().to_string();
    assert_eq!(validated(&a, &id).await["phase"], "accepted");
    a.stop.cancel();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(a.dir.path(), dir.path());
    // Something the validation couldn't see: the accepted candidate's database changes to one this
    // release can't open (another schema version).
    rusqlite::Connection::open(recovery::candidate_dir(dir.path(), &id).join("data/core.db"))
        .unwrap()
        .execute_batch("PRAGMA user_version = 999")
        .unwrap();
    let o = picket_core::run::StartOptions {
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..opts(&srv)
    };
    let stop = tokio_util::sync::CancellationToken::new();
    let first = picket_core::run::start_with(dir.path(), stop.clone(), o.clone()).await;
    let e = first.err().expect("the bad candidate doesn't start");
    // Never 78: the supervisor starts core again, and that start rolls back.
    assert_eq!(e.code, 1, "{}", e.message);
    let b = common::start_core_in(dir, a.init.clone(), opts(&srv)).await;
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feeds WHERE id = 'm1'").await, 0, "the state from before");
    let v = recovery_view(&b).await;
    let op = &v["recent"][0];
    assert_eq!(op["phase"], "failed", "{op}");
    assert!(op["error"].as_str().unwrap().contains("didn't start"), "{op}");
    assert!(recovery::failed_dir(b.dir.path(), &id).join("core.db").exists());
}

/// The real process: an accepted backup makes core re-execute itself in place (the same
/// process, so the supervisor never sees it stop), install it and serve again.
#[tokio::test(flavor = "multi_thread")]
async fn the_process_restarts_in_place() {
    let (dir, init, web, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let mut child = std::process::Command::new(common::bin())
        .args(["run", "--data-dir"])
        .arg(dir.path())
        .env("PICKET_CORE_LOG", "info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.contains("picket-core started") && tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut guard = Kill(Some(child));
    rx.recv_timeout(Duration::from_secs(60)).expect("core started");
    let base = format!("http://127.0.0.1:{web}");
    let session = |r: &reqwest::Response| common::set_session(r).unwrap();
    let r = common::sign_in(&base, &init.password).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookie = common::cookie_for(&session(&r));
    let get = |path: &str| {
        common::client()
            .get(format!("{base}/api/ui/v1{path}"))
            .header("cookie", &cookie)
    };
    let backup = get("/instance/backup").send().await.unwrap().bytes().await.unwrap();
    let mut first = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(&backup[..])
        .unwrap()
        .take(512)
        .read_to_end(&mut first)
        .unwrap();
    assert!(String::from_utf8_lossy(&first).starts_with("manifest.json"));
    let r = common::client()
        .post(format!("{base}/api/ui/v1/instance/recovery"))
        .header("cookie", &cookie)
        .header("X-Picket-UI", "1")
        .header("content-type", "application/octet-stream")
        .body(backup.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    rx.recv_timeout(Duration::from_secs(120)).expect("core started again");
    let r = get("/identity").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "sessions end with the process");
    let r = common::sign_in(&base, &init.password).await;
    let cookie = common::cookie_for(&session(&r));
    // The start confirms the install right after its listeners: it reads completed within moments.
    let mut v = Value::Null;
    for _ in 0..100 {
        v = common::client()
            .get(format!("{base}/api/ui/v1/instance/recovery"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if v["recent"][0]["phase"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(v["recent"][0]["phase"], "completed", "{v}");
    let child = guard.0.as_mut().unwrap();
    assert!(child.try_wait().unwrap().is_none(), "the same process runs on");
    assert_eq!(child.id(), pid);
}

struct Kill(Option<std::process::Child>);

impl Drop for Kill {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            common::kill(c);
        }
    }
}
