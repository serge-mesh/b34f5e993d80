//! LAN CA rotation (core.md §11 `lanca.zones`: "Changing it means a new CA root, trusted again on
//! every device"; security.md §2).
//!
//! **A rotation** is a `PUT settings` whose `lanca.zones` names other zones than the current
//! root's and whose `lanca.rotate_from` names the current root's fingerprint ([`rotate`]). Other
//! zones without it are refused (`422`, by the route), so a stale form (an old tab's "keep my
//! changes") can't make a root nobody asked for, and a `rotate_from` that is no longer the current
//! root is refused (`409`, code [`ROOT_CHANGED`]; a `null` one counts as left out). The rotation
//! runs as a task of its own that holds the rotation lock and its staged root from the first check
//! to the last step, so a caller that goes away (a closed tab, a proxy timeout) only stops waiting:
//!
//! 1. Checked before anything changes: the wall clock is synchronised (`503` otherwise: the new
//!    root and the certificates it signs carry dates, and nothing repairs a root dated in the
//!    future, README §2 Clocks); every name in use is under the new zones (managed listener names
//!    and `web.names` must be, core.md §2: `422` naming those the change would orphan); a
//!    `base_version` that is no longer the settings' version (`409`); then the whole patch
//!    against the whole model, as any settings save (`422`). What listeners serve
//!    doesn't hold a rotation up (#160): an offline edge, or one that can't install its
//!    certificates, never blocks the next change.
//! 2. The new root is generated and staged in `lanca/next-<hex>/ca.{key,crt}` (directory 0700,
//!    files 0600, each fsync'd), the directory named by the root's fingerprint, so the staged files
//!    of two roots can never be mixed. The clock is checked again right before the root is dated
//!    (`503`): it may have stopped being synchronised while the checks waited.
//! 3. One `core.db` transaction checks again, writes the settings, replaces the root
//!    (`lanca_roots` holds the current root alone: the old row is deleted) and journals both
//!    (`rotate_root`, naming the old and the new root). Its commit is the rotation's commit point;
//!    a refusal removes the staged root, so a rejected request changes nothing.
//! 4. On the writer, right after the commit, before the new settings are published: that root's
//!    staged files are renamed into `lanca/ca.{key,crt}` (key first), its staging directory is
//!    removed, and the running core switches to the new root, the only one it trusts from then
//!    on. Then the settings and the config generation are published, so every edge's config
//!    object names the new root (`EdgeConfig.lanca_root`) and each edge replaces its managed
//!    listener certificates (edge.md §5; an offline edge when it reconnects). The managed web
//!    certificate is re-issued under the new root on a synchronised clock (if the clock stopped
//!    being synchronised meanwhile, the minute refresh re-issues it once it is,
//!    `web::refresh_web_cert`), and a `lanca` UI event ([`LancaEvent`]) says the root changed.
//!
//! **Recovery** ([`open`], at start, before anything signs): a stop at any point leaves the old
//! root or the new one, never a mix. Only the staging directory of the root the committed current
//! row names is renamed into place (whatever of it is still there); every other staged root is
//! discarded.
//!
//! **Listener certificates** (#160): a rotation is planned, disruptive maintenance. No previous
//! root is kept: from the commit, a client that trusts the current root alone refuses a listener
//! serving a certificate from the old root until its edge re-issues. Core's DNSSEC audit no longer
//! goes through listeners (#72), so nothing of core's waits on them. Devices trust the new root only once someone
//! installs it on them, whatever the edges serve; a browser using the extension against an edge's
//! HTTPS API, and a `trust_store` pasted with the old root, need the new one too. An online edge
//! re-issues within moments; an offline one when it reconnects, straight from the root current
//! then, however many rotations it missed. Each edge reports, in `hello` and every heartbeat, the
//! root of the certificate each managed listener serves now (`cert_roots`, api.md §3); core keeps
//! the last report in the edge's live state only (`edges::hub::EdgeLive::cert_roots`) and shows
//! each assigned managed listener as [`ListenerCertState`] (`current`, `other_root`, `none`, or
//! `offline` while its edge has no session): [`listener_certs`]. Every `hello`, a heartbeat that
//! changes an edge's report, and the end of its session send a coalesced `lanca_served` UI event.
//! An online listener left on another root, or with no certificate from the LAN CA, raises its
//! edge's `lanca_listener_other_root` after the kind's delay, each listener timed on its own on
//! the monotonic clock; the open alert names the listeners that have waited that long, as they
//! change ([`other_root_tick`]).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use super::{CA_CERT, CA_KEY, LanCa, lanca_dir, name_under_zones, same_zones};
use crate::config::model::{EntityKind, Model};
use crate::config::{Actor, journal, store};
use crate::db::Db;
use crate::error::{CoreError, CoreResult};
use crate::settings::Settings;
use crate::state::{AppState, SharedState};

/// A rotation stages its new root in `lanca/` under this prefix and the hex of the root's
/// fingerprint ([`staging_dir`]).
pub const NEXT_PREFIX: &str = "next-";
/// The error code (`409`) of a rotation asked for from a root that is no longer the current one
/// (`lanca.rotate_from` stale: another change replaced it), so the UI can tell it from the other
/// `409`s of `PUT settings` (module docs; api.md §2 error shape).
pub const ROOT_CHANGED: &str = "lanca_root_changed";

/// Points where a test stops a rotation as a crash would ([`Runtime::fail_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The new key is staged, its certificate isn't.
    KeyStaged,
    /// The new root is staged; the settings transaction hasn't run.
    Staged,
    /// The transaction committed; nothing is renamed yet.
    Committed,
    /// `ca.key` is the new key, `ca.crt` still the old certificate.
    KeyPromoted,
    /// Both files are in place; the staging directory remains.
    Promoted,
    /// The running core uses the new root; the web certificate isn't re-issued yet.
    Switched,
}

/// Every [`Step`], in order.
pub const STEPS: &[Step] = &[
    Step::KeyStaged,
    Step::Staged,
    Step::Committed,
    Step::KeyPromoted,
    Step::Promoted,
    Step::Switched,
];

/// The LAN CA's runtime state: one rotation at a time, one web-certificate issue at a time, and
/// when each online managed listener was first seen on another root ([`other_root_tick`]).
#[derive(Default)]
pub struct Runtime {
    lock: tokio::sync::Mutex<()>,
    fail: Mutex<Option<Step>>,
    /// Held while the managed web certificate is checked, issued, written and swapped in
    /// (`web::managed_web_cert`, `web::refresh_web_cert`), so two issues never interleave their
    /// writes of `lanca/web.{key,crt}`.
    web_cert: Mutex<()>,
    /// (Edge id, listener id) → since when (monotonic) that online managed listener serves no
    /// certificate from the current root ([`other_root_tick`]): each listener waits its own
    /// delay. Entries go when the listener's condition clears, it is no longer one of the edge's
    /// managed listeners, or the edge is deleted ([`forget_deleted_edges`]).
    other_root_since: Mutex<crate::clock::Starts<(String, String)>>,
}

impl Runtime {
    /// Tests: stop the next rotations at `step` as a crash would (nothing after it runs, nothing
    /// is cleaned up).
    pub fn fail_at(&self, step: Option<Step>) {
        if let Ok(mut g) = self.fail.lock() {
            *g = step;
        }
    }

    fn failing(&self, step: Step) -> bool {
        self.fail.lock().is_ok_and(|g| *g == Some(step))
    }

    /// Holds the rotation lock: no rotation commits or moves its files meanwhile (an instance
    /// backup's snapshot, decision record 0240).
    pub async fn hold(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lock.lock().await
    }

    /// The managed web certificate's lock (above). Blocking: taken on blocking threads only.
    pub fn web_cert_lock(&self) -> MutexGuard<'_, ()> {
        self.web_cert.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn stopped(step: Step) -> CoreError {
    CoreError::Other(anyhow::anyhow!("the rotation stopped after {step:?} (test)"))
}

/// The refusal while the wall clock isn't synchronised (module docs, steps 1–2).
fn unsynchronised() -> CoreError {
    CoreError::Unavailable(
        "the wall clock isn't synchronised yet: a new LAN CA root and the certificates it signs \
         carry dates, and a root dated in the future would leave every certificate invalid \
         (README §2 Clocks). Try again once the clock is synchronised"
            .into(),
    )
}

// ---------------------------------------------------------------------------------------------
// Roots and their use

fn current_fingerprint(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT fingerprint FROM lanca_roots", [], |r| r.get(0))
        .optional()?)
}

/// What an assigned managed listener serves, as its edge reports it now (module docs, Listener
/// certificates).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListenerCertState {
    /// A certificate from the current root.
    Current,
    /// A certificate from another root: an older one until the edge re-issues (an online edge
    /// does within moments of a rotation), or one core never made. Core can't reach it meanwhile.
    OtherRoot,
    /// The edge reports no certificate for it yet.
    None,
    /// The edge has no session: what it serves isn't known (it re-issues when it reconnects, from
    /// the root current then).
    Offline,
}

/// One assigned managed listener's certificate (`GET settings` `lanca.listeners`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ListenerCertView {
    pub edge_id: String,
    pub edge_name: String,
    /// The listener id.
    pub listener: String,
    pub state: ListenerCertState,
    /// The fingerprint of the root its certificate comes from (`current` and `other_root`).
    pub root: Option<String>,
}

/// Each assigned managed listener's certificate state, by edge then listener (module docs). Read
/// from the edges' live reports: what a listener serves is reported only while its edge has a
/// session.
pub fn listener_certs(model: &Model, state: &AppState) -> Vec<ListenerCertView> {
    listener_certs_of(model, state, None)
}

/// [`listener_certs`] of one edge's listeners (`only`), or of every edge's.
fn listener_certs_of(model: &Model, state: &AppState, only: Option<&str>) -> Vec<ListenerCertView> {
    let current = state.lanca.load().fingerprint();
    let mut out = Vec::new();
    for l in model.listeners.values() {
        if l.tls.as_ref().and_then(|t| t.managed.as_ref()).is_none() {
            continue;
        }
        for edge in &l.edges {
            if only.is_some_and(|o| o != edge) {
                continue;
            }
            let Some(def) = model.edges.get(edge) else {
                continue;
            };
            let (cert_state, root) = cert_state(state, edge, &l.id, &current);
            out.push(ListenerCertView {
                edge_id: edge.clone(),
                edge_name: def.name.clone(),
                listener: l.id.clone(),
                state: cert_state,
                root,
            });
        }
    }
    out.sort_by(|a, b| (&a.edge_id, &a.listener).cmp(&(&b.edge_id, &b.listener)));
    out
}

/// What `edge` reports its listener `listener` serves, against the current root `current`. Reads
/// the one report in place (`Hub::cert_root`).
fn cert_state(
    state: &AppState,
    edge: &str,
    listener: &str,
    current: &str,
) -> (ListenerCertState, Option<String>) {
    if !state.edges.hub.connected(edge) {
        return (ListenerCertState::Offline, None);
    }
    match state.edges.hub.cert_root(edge, listener) {
        Some(r) if r == current => (ListenerCertState::Current, Some(r)),
        Some(r) => (ListenerCertState::OtherRoot, Some(r)),
        None => (ListenerCertState::None, None),
    }
}

/// The listeners of `edge` among `waiting` (each serving no certificate from the current root
/// now) that have waited at least `threshold`, each with its start, noted in `starts` as of
/// `mono` ([`other_root_tick`]). Each listener waits its own delay, from when it was first seen
/// waiting; a listener of `edge` that no longer waits is forgotten, so it starts again if it
/// waits again.
fn overdue_listeners(
    starts: &mut crate::clock::Starts<(String, String)>,
    edge: &str,
    waiting: Vec<ListenerCertView>,
    mono: tokio::time::Instant,
    threshold: std::time::Duration,
) -> Vec<(ListenerCertView, tokio::time::Instant)> {
    starts.retain(|(e, l)| e != edge || waiting.iter().any(|v| v.listener == *l));
    waiting
        .into_iter()
        .filter_map(|v| {
            let start = starts.note(&(edge.to_string(), v.listener.clone()), true, mono)?;
            (mono.saturating_duration_since(start) >= threshold).then_some((v, start))
        })
        .collect()
}

/// The watcher's check of `edge` (`edges::status::watch_once`): `lanca_listener_other_root` is
/// raised once one of its online managed listeners has served no certificate from the current
/// root (`other_root` or `none`) for the kind's delay, each listener timed on its own from when it
/// was first seen so, on the monotonic clock (README §2 Clocks: a wall-clock step doesn't change
/// it). The alert names the listeners that have waited that long, and follows them while it is
/// open (`Alerts::condition_following`): its title and `details.listeners` change as listeners
/// join or recover. It resolves when none has waited that long, or the edge goes offline
/// (`edge_offline` covers that). An online edge re-issues within moments, so a listener still
/// waiting has a failing certificate request: most often core's clock isn't synchronised (core
/// refuses every CSR with 503 until it is, README §2 Clocks), or the edge can't store the
/// certificate.
pub async fn other_root_tick(
    state: &SharedState,
    model: &Model,
    edge: &str,
    edge_name: &str,
) -> CoreResult<()> {
    let current = state.lanca.load().fingerprint();
    let waiting: Vec<ListenerCertView> = listener_certs_of(model, state, Some(edge))
        .into_iter()
        .filter(|v| matches!(v.state, ListenerCertState::OtherRoot | ListenerCertState::None))
        .collect();
    let threshold = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::LANCA_LISTENER_OTHER_ROOT);
    let now = crate::util::now();
    let mono = tokio::time::Instant::now();
    let overdue = overdue_listeners(
        &mut state
            .lanca_rt
            .other_root_since
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        edge,
        waiting,
        mono,
        threshold,
    );
    // Held since the longest-waiting listener's start; not held while none has waited the delay.
    let since = crate::clock::held_since(overdue.iter().map(|(_, s)| *s).min(), mono, now);
    let title = if overdue.iter().all(|(v, _)| v.state == ListenerCertState::None) {
        format!("Edge {edge_name} serves listeners without a certificate from the LAN CA")
    } else {
        format!("Edge {edge_name} serves listener certificates from another LAN CA root")
    };
    let listeners: Vec<serde_json::Value> = overdue
        .iter()
        .map(|(v, _)| serde_json::json!({"listener": v.listener, "state": v.state, "root": v.root}))
        .collect();
    let spec = crate::alerts::RaiseSpec::new(
        crate::alerts::delayed::LANCA_LISTENER_OTHER_ROOT.kind(),
        crate::alerts::Severity::Warning,
        format!("lanca_listener_other_root:{edge}"),
        title,
        serde_json::json!({
            "edge": edge,
            "current_root": current,
            "listeners": listeners,
            "clock_synced": state.clock.synced(),
            "hint": "Core can't reach these listeners over TLS, and clients that trust the current root reject them. An online edge asks for new certificates within moments of a rotation: check that core's clock is synchronised (core refuses every certificate request with 503 until it is) and the edge's log for a certificate it couldn't request or store.",
        }),
    )
    .edge(edge);
    state
        .alerts
        .condition_following(spec, since, threshold, now)
        .await?;
    Ok(())
}

/// Notes `edge`'s report of what its managed listeners serve (`cert_roots` in the `hello` and
/// every heartbeat of session `sid`, api.md §3) in its live state (module docs, Listener
/// certificates). A `hello` always sends a coalesced `lanca_served` UI event (its listeners were
/// `offline` until it, whatever it reports); a heartbeat sends one when its report changes the
/// live state. A replaced session's report changes nothing.
pub fn note_cert_roots(
    state: &AppState,
    edge: &str,
    sid: u64,
    roots: &BTreeMap<String, String>,
    hello: bool,
) {
    if !state.edges.hub.is_current(edge, sid) {
        return;
    }
    let mut changed = false;
    state.edges.hub.update_live(edge, |l| {
        if l.cert_roots.as_ref() != Some(roots) {
            l.cert_roots = Some(roots.clone());
            changed = true;
        }
    });
    if changed || hello {
        state.events.coalesced().lanca_served(edge);
    }
}

/// Drops what [`other_root_tick`] remembers of edges that no longer exist (the watcher, after its
/// round over the edges in `model`).
pub fn forget_deleted_edges(state: &AppState, model: &Model) {
    state
        .lanca_rt
        .other_root_since
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(edge, _)| model.edges.contains_key(edge));
}

/// The names in use that `new`'s zones wouldn't cover: managed listener names and `web.names`
/// (core.md §2).
fn orphans(m: &Model, new: &Settings) -> Vec<String> {
    let zones = &new.lanca.zones;
    let mut out = Vec::new();
    for l in m.listeners.values() {
        if let Some(n) = l.tls.as_ref().and_then(|t| t.managed.as_ref())
            && !name_under_zones(n, zones)
        {
            out.push(format!("{n} (listener {})", l.id));
        }
    }
    for n in &new.web.names {
        if !name_under_zones(n, zones) {
            out.push(format!("{n} (web.names)"));
        }
    }
    out
}

/// The checks before a rotation changes anything (module docs, step 1). `patch` holds the new
/// zones; `base` is the settings version it was made from (`PUT settings?base_version=…`), refused
/// here already when stale, so no root is generated for a write that can't commit (the commit
/// checks it again).
fn precheck(
    conn: &Connection,
    patch: &Value,
    base: Option<&str>,
    modules: &crate::modules::Catalogues,
) -> CoreResult<()> {
    let before = store::load_selected(conn, None, modules)?;
    store::check_settings_base(&before.settings, base)?;
    let (new, _) = crate::settings::apply_patch(&before.settings, patch, true)
        .map_err(|e| CoreError::Invalid(format!("{e:#}")))?;
    let lost = orphans(&before, &new);
    if !lost.is_empty() {
        return Err(CoreError::Invalid(format!(
            "lanca.zones {} would orphan names in use: {}. Managed listener names and web.names must \
             be under lanca.zones (core.md §2): rename them first, or move in two steps: widen \
             lanca.zones to hold both zones, rename, then narrow it (each change is a new root)",
            new.lanca.zones.join(", "),
            lost.join(", ")
        )));
    }
    let mut after = before.clone();
    after.settings = new;
    store::check(&before, &after)
}

// ---------------------------------------------------------------------------------------------
// Files

/// Where a rotation stages root `fingerprint` (module docs, step 2): `lanca/next-<hex>`.
pub fn staging_dir(dir: &Path, fingerprint: &str) -> PathBuf {
    let hex = fingerprint
        .strip_prefix(picket_api::ids::FP_PREFIX)
        .unwrap_or(fingerprint);
    dir.join(format!("{NEXT_PREFIX}{hex}"))
}

/// Writes `ca` to its staging directory (module docs, step 2). False: a test stopped it.
fn stage(dir: &Path, ca: &LanCa, rt: &Runtime) -> Result<bool> {
    let next = staging_dir(dir, &ca.fingerprint());
    if fs::symlink_metadata(&next).is_ok() {
        // Only a stop of a rotation to this very root could leave it (its key is random).
        fs::remove_dir_all(&next).with_context(|| format!("remove {}", next.display()))?;
    }
    fs::create_dir(&next).with_context(|| format!("create {}", next.display()))?;
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(&next, fs::Permissions::from_mode(0o700))?;
    crate::util::fsync_dir(dir)?;
    crate::util::write_atomic(&next.join(CA_KEY), ca.key_pem().as_bytes(), 0o600)?;
    if rt.failing(Step::KeyStaged) {
        return Ok(false);
    }
    crate::util::write_atomic(&next.join(CA_CERT), ca.cert_pem.as_bytes(), 0o600)?;
    Ok(!rt.failing(Step::Staged))
}

/// Renames what is still in `staged` into place: the key, then the certificate, each fsync'd
/// (module docs, step 4). False: a test stopped it after the key.
fn promote(dir: &Path, staged: &Path, rt: Option<&Runtime>) -> Result<bool> {
    let key = staged.join(CA_KEY);
    if fs::symlink_metadata(&key).is_ok() {
        fs::rename(&key, dir.join(CA_KEY)).context("rename the staged ca.key")?;
        crate::util::fsync_dir(dir)?;
    }
    if rt.is_some_and(|r| r.failing(Step::KeyPromoted)) {
        return Ok(false);
    }
    let crt = staged.join(CA_CERT);
    if fs::symlink_metadata(&crt).is_ok() {
        fs::rename(&crt, dir.join(CA_CERT)).context("rename the staged ca.crt")?;
        crate::util::fsync_dir(dir)?;
    }
    Ok(true)
}

/// Removes a staging directory and what is left in it.
fn remove_staged(dir: &Path, staged: &Path) -> Result<()> {
    if fs::symlink_metadata(staged).is_ok() {
        fs::remove_dir_all(staged).with_context(|| format!("remove {}", staged.display()))?;
        crate::util::fsync_dir(dir)?;
    }
    Ok(())
}

/// The fingerprint of the certificate staged in `staged`, if one is there and parses.
fn staged_fingerprint(staged: &Path) -> Option<String> {
    let pem = fs::read_to_string(staged.join(CA_CERT)).ok()?;
    let der = crate::identity::pem_to_der(&pem, "CERTIFICATE").ok()?;
    Some(picket_api::ids::cert_fingerprint(&der))
}

/// Finishes or discards the rotations a stop interrupted (module docs, Recovery). `committed` is
/// the current root `core.db` names: only its staging directory is put in place, and only when
/// the certificate still staged there (if any is left) is that root.
fn recover(dir: &Path, committed: Option<&str>) -> Result<()> {
    let ours = committed.map(|c| staging_dir(dir, c));
    let mut staged: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("next"))
        .map(|e| e.path())
        .collect();
    staged.sort();
    for s in staged {
        let finish = ours.as_deref() == Some(s.as_path())
            && staged_fingerprint(&s).is_none_or(|fp| Some(fp.as_str()) == committed);
        if finish {
            tracing::warn!(root = ?committed, "finishing a LAN CA rotation a stop interrupted");
            promote(dir, &s, None)?;
        } else {
            tracing::warn!(staged = %s.display(), "discarding a LAN CA root staged by a rotation that never committed");
        }
        remove_staged(dir, &s)?;
    }
    Ok(())
}

/// Opens the LAN CA at start: recovers an interrupted rotation, loads the current root and records
/// it in `lanca_roots` (module docs).
pub async fn open(data_dir: &Path, db: &Db) -> Result<LanCa> {
    let dir = lanca_dir(data_dir);
    db.write(move |c| -> Result<LanCa> {
        let committed = current_fingerprint(c)?;
        recover(&dir, committed.as_deref())?;
        let ca = LanCa::load(&dir)?;
        let fp = ca.fingerprint();
        if committed.as_deref() != Some(fp.as_str()) {
            if let Some(other) = &committed {
                // Only a hand-edited data directory gets here: the files hold the key, so their
                // root signs, and it is the only one trusted.
                tracing::warn!(files = %fp, db = %other, "lanca/ca.crt isn't the root core.db names; the files' root applies");
            }
            let tx = c.transaction()?;
            tx.execute("DELETE FROM lanca_roots", [])?;
            tx.execute(
                "INSERT INTO lanca_roots (fingerprint, cert_pem, zones_json, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![fp, ca.cert_pem, serde_json::to_string(ca.zones())?, crate::util::now_ts()],
            )?;
            tx.commit()?;
        }
        Ok(ca)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// The rotation

/// Changes `lanca.zones` to `zones` (normalized, and other than the current root's), applying the
/// rest of the settings `patch` with them, when `from` is the current root's fingerprint (module
/// docs, A rotation). Runs in a task of its own that holds the rotation lock and the staged root
/// to the end; dropping this future only stops the wait.
pub async fn rotate(
    state: &SharedState,
    zones: Vec<String>,
    patch: Value,
    from: String,
    actor: Actor,
) -> CoreResult<Settings> {
    rotate_from_base(state, zones, patch, from, actor, None).await
}

/// [`rotate`] with a patch made from the settings at version `base` (`PUT
/// settings?base_version=…`): refused (`409`, `config::store::SETTINGS_CHANGED`) when the
/// settings changed since, checked in the rotation's own transaction.
pub async fn rotate_from_base(
    state: &SharedState,
    zones: Vec<String>,
    patch: Value,
    from: String,
    actor: Actor,
    base: Option<String>,
) -> CoreResult<Settings> {
    let st = state.clone();
    tokio::spawn(async move { rotate_owned(&st, zones, patch, from, actor, base).await })
        .await
        .map_err(|e| CoreError::Other(anyhow::anyhow!("the rotation stopped: {e}")))?
}

/// The rotation itself ([`rotate`]), holding the lock throughout.
async fn rotate_owned(
    state: &SharedState,
    zones: Vec<String>,
    mut patch: Value,
    from: String,
    actor: Actor,
    base: Option<String>,
) -> CoreResult<Settings> {
    let rt = &state.lanca_rt;
    let _serial = rt.lock.lock().await;
    let old = state.lanca.load_full();
    if same_zones(old.zones(), &zones) {
        // A rotation to these zones finished meanwhile: the rest of the patch is a plain save
        // (an empty one still refused from a stale base, as any write from it).
        if patch.as_object().is_some_and(|p| p.is_empty()) {
            let current = state.config.settings().as_ref().clone();
            store::check_settings_base(&current, base.as_deref())?;
            return Ok(current);
        }
        return state.config.patch_settings_from(patch, actor, base).await;
    }
    let old_fp = old.fingerprint();
    if from != old_fp {
        return Err(CoreError::ConflictCode(
            ROOT_CHANGED,
            format!(
                "lanca.rotate_from names {from}, but the LAN CA root is {old_fp} (zones {}) now: \
                 another change replaced it. Reload the settings and decide again",
                old.zones().join(", ")
            ),
        ));
    }
    if !state.clock.synced() {
        return Err(unsynchronised());
    }
    let Some(obj) = patch.as_object_mut() else {
        return Err(CoreError::Invalid("settings are a JSON object".into()));
    };
    obj.remove("lanca.zones");
    match obj.get_mut("lanca").and_then(Value::as_object_mut) {
        Some(l) => {
            l.insert("zones".into(), serde_json::json!(zones));
        }
        None => {
            obj.insert("lanca".into(), serde_json::json!({ "zones": zones }));
        }
    }

    // 1. Checks, before anything changes.
    let (p, b) = (patch.clone(), base.clone());
    let modules = state.config.modules.clone();
    state
        .db
        .read(move |c| precheck(c, &p, b.as_deref(), &modules))
        .await?;

    // 2. The new root, staged in a directory of its own. The clock is checked again right before
    //    the root is dated: it may have stopped being synchronised while the checks waited for a
    //    reader (README §2 Clocks).
    let dir = lanca_dir(&state.data_dir);
    let (ca, staged) = {
        let st = state.clone();
        let dir = dir.clone();
        let zones = zones.clone();
        tokio::task::spawn_blocking(move || -> CoreResult<(LanCa, bool)> {
            if !st.clock.synced() {
                return Err(unsynchronised());
            }
            let name = format!(
                "Picket LAN CA {} {}",
                picket_api::ids::short_id(&st.marker.instance_id),
                crate::util::utc_minute(&jiff::Timestamp::now())
            );
            let ca = LanCa::generate(&zones, &name)?;
            let staged = stage(&dir, &ca, &st.lanca_rt)?;
            Ok((ca, staged))
        })
        .await
        .map_err(|e| CoreError::Other(anyhow::anyhow!("staging the new root: {e}")))??
    };
    if !staged {
        return Err(stopped(if rt.failing(Step::KeyStaged) {
            Step::KeyStaged
        } else {
            Step::Staged
        }));
    }

    // 3. The commit point, and 4. the switch on the writer right after it.
    let new_fp = ca.fingerprint();
    let staged_dir = staging_dir(&dir, &new_fp);
    let committed = {
        let st2 = state.clone();
        let dir = dir.clone();
        let staged_dir = staged_dir.clone();
        let (new_fp, old_fp) = (new_fp.clone(), old_fp.clone());
        let modules = state.config.modules.clone();
        let new_pem = ca.cert_pem.clone();
        let new_zones = ca.zones().to_vec();
        state
            .config
            .change_settings(
                move |tx| {
                    if current_fingerprint(tx)?.as_deref() != Some(old_fp.as_str()) {
                        return Err(CoreError::ConflictCode(
                            ROOT_CHANGED,
                            "the LAN CA root changed during the rotation; reload the settings".into(),
                        ));
                    }
                    let new = store::apply_settings_from(tx, &patch, &actor, true, base.as_deref(), &modules)?;
                    if !same_zones(&new.lanca.zones, &new_zones) {
                        return Err(CoreError::Invalid("lanca.zones changed during the rotation".into()));
                    }
                    // The old root goes: no previous root is kept (module docs, Listener
                    // certificates); the journal names it.
                    let now = crate::util::now_ts();
                    tx.execute("DELETE FROM lanca_roots", [])?;
                    tx.execute(
                        "INSERT INTO lanca_roots (fingerprint, cert_pem, zones_json, created_at)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![
                            new_fp,
                            new_pem,
                            serde_json::to_string(&new_zones).map_err(anyhow::Error::from)?,
                            now
                        ],
                    )?;
                    journal::record(
                        tx,
                        actor.ip.as_deref(),
                        &actor.source,
                        EntityKind::Settings,
                        "lanca",
                        &serde_json::json!({"op": "rotate_root", "from": old_fp, "to": new_fp, "zones": new_zones}),
                    )?;
                    Ok(new)
                },
                move |_| {
                    let rt = &st2.lanca_rt;
                    if rt.failing(Step::Committed) {
                        return false;
                    }
                    match promote(&dir, &staged_dir, Some(rt)) {
                        Ok(false) => return false,
                        Ok(true) => {
                            if rt.failing(Step::Promoted) {
                                return false;
                            }
                            if let Err(e) = remove_staged(&dir, &staged_dir) {
                                tracing::warn!(error = %format!("{e:#}"), "cannot remove the staged LAN CA root");
                            }
                        }
                        Err(e) => tracing::error!(
                            error = %format!("{e:#}"),
                            "the new LAN CA root is committed but not in place; the next start finishes it"
                        ),
                    }
                    st2.lanca.store(Arc::new(ca));
                    true
                },
            )
            .await
    };
    let new = match committed {
        Ok((new, true)) => new,
        Ok((_, false)) => {
            return Err(stopped(if rt.failing(Step::Committed) {
                Step::Committed
            } else if rt.failing(Step::KeyPromoted) {
                Step::KeyPromoted
            } else {
                Step::Promoted
            }));
        }
        Err(e) => {
            // Refused (or failed) before the commit: the staged root goes, unless core.db names
            // it after all (an error after the commit), in which case the next start finishes it.
            let fp = new_fp.clone();
            let ours = state
                .db
                .read(move |c| Ok::<_, CoreError>(current_fingerprint(c)?.as_deref() == Some(fp.as_str())))
                .await
                .unwrap_or(true);
            if !ours {
                let d = dir.clone();
                if let Err(e) = tokio::task::spawn_blocking(move || remove_staged(&d, &staged_dir))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r)
                {
                    tracing::warn!(error = %format!("{e:#}"), "cannot remove the staged LAN CA root");
                }
            }
            return Err(e);
        }
    };
    tracing::info!(from = %old_fp, to = %new_fp, zones = ?new.lanca.zones, "rotated the LAN CA root");
    if rt.failing(Step::Switched) {
        return Err(stopped(Step::Switched));
    }
    // The web certificate comes from the new root (core.md §11), issued only on a synchronised
    // clock (README §2 Clocks): `refresh_web_cert` checks it right before signing.
    let st = state.clone();
    match tokio::task::spawn_blocking(move || crate::web::refresh_web_cert(&st)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %format!("{e:#}"), "cannot re-issue the web certificate; retried every minute")
        }
        Err(e) => tracing::warn!(error = %e, "web certificate task failed"),
    }
    event(state, LancaEventKind::Rotated, &new_fp, &old_fp, &new_fp);
    Ok(new)
}

// ---------------------------------------------------------------------------------------------
// The view and the event

/// What a `lanca` UI event reports (api.md §7; the spec is silent on the event, so it follows the
/// other events' style).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LancaEventKind {
    /// A `lanca.zones` change made `root` the current root in place of `previous`, which core no
    /// longer trusts (`lanca_served` events follow the edges as they re-issue).
    Rotated,
}

/// A `lanca` UI event's data (api.md §7): the LAN CA's roots changed; refetch `GET settings`.
/// A `rotated` event goes out before the rotating `PUT settings` is answered, so the tab that
/// rotated can see it (and its refetch) first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LancaEvent {
    pub event: LancaEventKind,
    /// The new current root.
    pub root: String,
    /// The root the rotation replaced.
    pub previous: String,
    /// The current root's fingerprint.
    pub current: String,
}

fn event(state: &SharedState, event: LancaEventKind, root: &str, previous: &str, current: &str) {
    let ev = LancaEvent {
        event,
        root: root.into(),
        previous: previous.into(),
        current: current.into(),
    };
    if let Ok(data) = serde_json::to_value(ev) {
        state.events.send("lanca", data);
    }
}

/// The LAN CA in `GET` and `PUT settings` (core.md §11, §12): its zones and root, and what each
/// assigned managed listener serves.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LancaView {
    /// `lanca.zones`: the zones the current root signs names under.
    pub zones: Vec<String>,
    /// The current root's fingerprint: `SHA256:` and the hex SHA-256 of its certificate, as
    /// browsers show it. A rotation names it in `lanca.rotate_from` (`PUT settings`).
    pub fingerprint: String,
    /// When the current root was made (at `init`, or by the last `lanca.zones` change).
    pub created_at: Option<String>,
    /// The current root's download path (also on the plain-HTTP port when set).
    pub download: String,
    /// Each assigned managed listener's certificate as its edge reports it now (`lanca_served`
    /// UI events tell of changes). Edge certificates only: it says nothing of the devices that
    /// trust the root, which each need the current root installed after a rotation. A rotation
    /// doesn't wait for these: an offline edge re-issues when it reconnects.
    pub listeners: Vec<ListenerCertView>,
    /// Whether core's wall clock is synchronised: a rotation is refused (503) until it is, and so
    /// is every listener certificate request (README §2 Clocks).
    pub clock_synced: bool,
}

/// The view (above).
pub async fn view(state: &SharedState) -> CoreResult<LancaView> {
    let ca = state.lanca.load_full();
    let fp = ca.fingerprint();
    let f = fp.clone();
    let created_at = state
        .db
        .read(move |c| {
            Ok::<_, CoreError>(
                c.query_row(
                    "SELECT created_at FROM lanca_roots WHERE fingerprint = ?1",
                    [&f],
                    |r| r.get(0),
                )
                .optional()?,
            )
        })
        .await?;
    let model = state.config.model().await?;
    Ok(LancaView {
        zones: ca.zones().to_vec(),
        fingerprint: fp,
        created_at,
        download: "/lanca/ca.crt".into(),
        listeners: listener_certs(&model, state),
        clock_synced: state.clock.synced(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting(listener: &str) -> ListenerCertView {
        ListenerCertView {
            edge_id: "e1".into(),
            edge_name: "ucg".into(),
            listener: listener.into(),
            state: ListenerCertState::OtherRoot,
            root: Some("sha256:old".into()),
        }
    }

    /// Each listener waits its own delay (`other_root_tick`): listener a waited 15 min and
    /// recovers the moment b starts waiting, so nothing is overdue then (the edge's alert
    /// resolves) until b has waited the delay itself. A listener that recovers and waits again
    /// starts again, and another edge's listener of the same id is timed apart.
    #[test]
    fn each_listener_waits_its_own_delay() {
        let mut s = crate::clock::Starts::default();
        let t0 = tokio::time::Instant::now();
        let delay = std::time::Duration::from_secs(600);
        // The overdue listeners of `edge` at minute `m` while `ls` wait, each with the minute it
        // started.
        let mut at = |edge: &str, ls: &[&str], m: u64| {
            let mono = t0 + std::time::Duration::from_secs(60 * m);
            let ls = ls.iter().map(|l| waiting(l)).collect();
            overdue_listeners(&mut s, edge, ls, mono, delay)
                .into_iter()
                .map(|(v, start)| (v.listener, start.duration_since(t0).as_secs() / 60))
                .collect::<Vec<_>>()
        };
        let o = |l: &str, m: u64| vec![(l.to_string(), m)];
        assert_eq!(at("e1", &["a"], 0), []);
        assert_eq!(
            at("e1", &["a"], 15),
            o("a", 0),
            "a counts from when it was first seen"
        );
        assert_eq!(
            at("e1", &["b"], 15),
            [],
            "a recovers as b starts: b waits its own delay"
        );
        assert_eq!(at("e1", &["b", "a"], 20), [], "a starts again");
        assert_eq!(at("e1", &["a", "b"], 25), o("b", 15));
        assert_eq!(at("e2", &["b"], 25), [], "e2's listener b is timed apart");
        assert_eq!(
            at("e1", &["a", "b"], 26),
            o("b", 15),
            "e2's round leaves e1's starts"
        );
        assert_eq!(at("e1", &[], 27), [], "nothing waits: forgotten");
        assert_eq!(at("e1", &["b"], 36), []);
    }

    fn ca(zones: &[&str]) -> LanCa {
        LanCa::generate(&zones.iter().map(|z| z.to_string()).collect::<Vec<_>>(), "t").unwrap()
    }

    fn write(dir: &Path, ca: &LanCa) {
        crate::util::write_atomic(&dir.join(CA_KEY), ca.key_pem().as_bytes(), 0o600).unwrap();
        crate::util::write_atomic(&dir.join(CA_CERT), ca.cert_pem.as_bytes(), 0o600).unwrap();
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("next"))
            .collect()
    }

    /// Every stop point of the file steps, recovered with the commit made (`committed` = new) or
    /// not (= old): the loaded root is always the committed one, with its key, and no staging
    /// directory is left.
    #[test]
    fn recovery_leaves_the_committed_root_after_a_stop_at_any_file_step() {
        for commit in [false, true] {
            for stop in [Step::KeyStaged, Step::Staged, Step::KeyPromoted, Step::Promoted] {
                let d = tempfile::tempdir().unwrap();
                let old = ca(&["home.arpa"]);
                write(d.path(), &old);
                let new = ca(&["lan.example"]);
                let rt = Runtime::default();
                rt.fail_at(Some(stop));
                let staged = stage(d.path(), &new, &rt).unwrap();
                if matches!(stop, Step::KeyStaged | Step::Staged) {
                    assert!(!staged);
                    if commit {
                        // A commit needs the whole staged root: no such state.
                        continue;
                    }
                } else {
                    assert!(staged);
                    if !commit {
                        continue; // promotion only follows a commit
                    }
                    let s = staging_dir(d.path(), &new.fingerprint());
                    let done = promote(d.path(), &s, Some(&rt)).unwrap();
                    assert_eq!(done, stop != Step::KeyPromoted);
                }
                let committed = if commit {
                    new.fingerprint()
                } else {
                    old.fingerprint()
                };
                recover(d.path(), Some(&committed)).unwrap();
                let loaded = LanCa::load(d.path()).unwrap();
                assert_eq!(loaded.fingerprint(), committed, "{stop:?} commit={commit}");
                assert!(leftovers(d.path()).is_empty(), "{stop:?} commit={commit}");
            }
        }
    }

    /// R1 (module docs, step 2 and Recovery): two roots staged at once never mix. Each has a
    /// directory of its own; recovery installs only the committed root's files, whichever was
    /// staged last, and discards the other root and any leftover.
    #[test]
    fn staged_roots_never_mix_and_only_the_committed_one_is_installed() {
        let d = tempfile::tempdir().unwrap();
        let old = ca(&["home.arpa"]);
        write(d.path(), &old);
        let (a, b) = (ca(&["a.example"]), ca(&["b.example"]));
        let rt = Runtime::default();
        assert!(stage(d.path(), &a, &rt).unwrap());
        assert!(stage(d.path(), &b, &rt).unwrap());
        let (sa, sb) = (
            staging_dir(d.path(), &a.fingerprint()),
            staging_dir(d.path(), &b.fingerprint()),
        );
        assert_ne!(sa, sb);
        assert_eq!(staged_fingerprint(&sa), Some(a.fingerprint()));
        assert_eq!(staged_fingerprint(&sb), Some(b.fingerprint()));
        // A leftover of an older layout, and a directory named for the committed root that holds
        // another root's certificate, are never installed.
        fs::create_dir(d.path().join("next")).unwrap();
        recover(d.path(), Some(&a.fingerprint())).unwrap();
        let loaded = LanCa::load(d.path()).unwrap();
        assert_eq!(loaded.fingerprint(), a.fingerprint());
        assert_eq!(loaded.zones(), ["a.example"]);
        assert!(leftovers(d.path()).is_empty());

        let d = tempfile::tempdir().unwrap();
        write(d.path(), &old);
        assert!(stage(d.path(), &b, &rt).unwrap());
        fs::rename(
            staging_dir(d.path(), &b.fingerprint()),
            staging_dir(d.path(), &a.fingerprint()),
        )
        .unwrap();
        recover(d.path(), Some(&a.fingerprint())).unwrap();
        assert_eq!(LanCa::load(d.path()).unwrap().fingerprint(), old.fingerprint());
        assert!(leftovers(d.path()).is_empty());
    }

    #[test]
    fn zone_sets_compare_without_order_or_case() {
        let v = |z: &[&str]| z.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(same_zones(&v(&["home.arpa", "lan"]), &v(&["LAN.", "home.arpa"])));
        assert!(!same_zones(&v(&["home.arpa"]), &v(&["home.arpa", "lan"])));
    }

    /// #160: core trusts the current root alone; a leaf from another root isn't the current
    /// root's.
    #[test]
    fn trust_holds_the_current_root_alone() {
        let c = ca(&["home.arpa"]);
        let old = ca(&["lan"]);
        let pem = c.trust_pem();
        assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 1);
        let (leaf, _) = old
            .issue_with_new_key(&["dns.lan".into()], &[], crate::lanca::LEAF_VALIDITY)
            .unwrap();
        let der = crate::identity::pem_to_der(&leaf.cert_pem, "CERTIFICATE").unwrap();
        assert!(old.signed(&der));
        assert!(!c.signed(&der));
    }
}
