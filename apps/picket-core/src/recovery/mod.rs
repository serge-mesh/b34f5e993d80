//! Instance backup and restart-based recovery (decision record 0240; #81).
//!
//! **A backup** ([`backup`]) is a file the admin downloads (`GET instance/backup`) or the offline
//! `picket-core backup` writes: a `.tar.zst` archive ([`archive`]) of a consistent snapshot of
//! `core.db` and the files its rows name (blobs, feed segments, key-set files), with the marker,
//! core's identity, the LAN CA and `secrets.key`. Query logs, `metrics.db` and the browser lists
//! are left out, and the snapshot's rows that follow the logs are cleared ([`backup::CLEARED`]).
//!
//! **A recovery** replaces the instance with a backup's, through a restart of the process rather
//! than inside it, so nothing of the old instance's in-process work can outlive it:
//!
//! 1. **Receive** (`POST instance/recovery`, or `picket-core recover` offline): the archive is
//!    stored under `recovery/uploads/`, and the operation ([`Operation`]) is recorded in
//!    `recovery/state.json` before the request is answered (`202`), so a client that goes away
//!    abandons nothing.
//! 2. **Validate** in the background ([`candidate`]): unpacked under `recovery/candidates/<op>`
//!    within the archive's bounds, then every file against the manifest or the row that names
//!    it, `core.db`'s integrity and schema version, the modules its providers name, its
//!    configuration, and the key material (identity, LAN CA, every secret opening with
//!    `secrets.key`). A refused candidate changes nothing (`rejected`). A core that stops
//!    mid-validation validates again at its next start.
//! 3. **Accept and restart:** the accepted candidate is recorded (`accepted`), and core stops and
//!    starts again in place ([`Restart`]; the process re-executes itself, so the supervisor
//!    never sees it stop). Startup cleanup leaves `recovery/` alone.
//! 4. **Install** at start, holding the data directory's lock, before any database is opened
//!    ([`at_start`], [`install`]): the admin password and the edges' own state are carried into
//!    the candidate, the current state is parked in `recovery/previous/<op>`, the candidate is put
//!    in its place, and a new dataset id is recorded. Each step is recorded first, so an
//!    interrupted install finishes at the next start.
//! 5. **Confirm or roll back:** the first start that reaches its ports confirms it (`completed`).
//!    One that doesn't (a failure, or a stop before confirming) is followed by a start that rolls
//!    back to the parked state (`failed`), once: a candidate that can't start never makes core
//!    restart in a loop. The parked state is kept for [`WINDOW`] after a completed recovery.
//!
//! What stays with the instance being replaced, and why, is decision record 0240's.

pub mod api;
pub mod archive;
pub mod backup;
pub mod candidate;
pub mod install;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ExitError;

/// The recovery's directory under the data directory: not cleaned at start.
pub const DIR: &str = "recovery";
const STATE_FILE: &str = "state.json";
/// How long the state a recovery replaced is kept after the recovery completed (policy choice: a
/// week, long enough to notice a wrong backup; it is removed sooner once the next recovery is
/// confirmed).
pub const WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
/// Finished operations kept in `state.json` for the UI.
pub const RECENT: usize = 5;

pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR)
}

fn sub(data_dir: &Path, name: &str, op: &str) -> PathBuf {
    dir(data_dir).join(name).join(op)
}

/// Where an operation's uploaded archive waits until its validation ends.
pub fn upload_path(data_dir: &Path, op: &str) -> PathBuf {
    dir(data_dir).join("uploads").join(format!("{op}.tar.zst"))
}

/// Where an operation's candidate is unpacked (`data/` under it).
pub fn candidate_dir(data_dir: &Path, op: &str) -> PathBuf {
    sub(data_dir, "candidates", op)
}

/// Where the state an operation replaced is parked.
pub fn previous_dir(data_dir: &Path, op: &str) -> PathBuf {
    sub(data_dir, "previous", op)
}

/// Where a candidate that failed to start is moved by the rollback (kept for [`WINDOW`]).
pub fn failed_dir(data_dir: &Path, op: &str) -> PathBuf {
    sub(data_dir, "failed", op)
}

/// Scratch for backups being written ([`backup`]): emptied at start.
pub fn work_dir(data_dir: &Path) -> PathBuf {
    dir(data_dir).join("work")
}

/// Where a recovery operation stands (decision record 0240).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The archive is stored; its validation runs (again after a restart).
    Validating,
    /// The archive was refused; nothing changed. Final.
    Rejected,
    /// The candidate passed every check; core restarts to install it.
    Accepted,
    /// Being installed, at start (only seen in `state.json`: core serves nothing meanwhile).
    Installing,
    /// Installed; the first start with it hasn't confirmed yet.
    Starting,
    /// Core started with the recovered instance. Final.
    Completed,
    /// The recovered instance didn't start, and is being swapped back for the parked one.
    RollingBack,
    /// Rolled back: core runs the state it had before, with the error that stopped the recovery.
    /// Final.
    Failed,
}

impl Phase {
    pub fn is_final(self) -> bool {
        matches!(self, Phase::Rejected | Phase::Completed | Phase::Failed)
    }
}

/// What a recovered instance was made from: its backup's manifest, in short.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupInfo {
    pub created_at: String,
    pub core_version: String,
    pub instance_id: String,
    pub fingerprint: String,
    pub files: u64,
    pub bytes: u64,
}

/// The step an install or a rollback is at ([`install`]): each is recorded before it starts, so
/// an interrupted one is finished at the next start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Moving the current state into `previous/<op>`.
    Park,
    /// Moving the candidate into the data directory.
    Place,
    /// Moving the failed instance into `failed/<op>`.
    Unplace,
    /// Moving the parked state back.
    Unpark,
}

/// One recovery operation (`recovery/state.json`; `GET instance/recovery`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Operation {
    pub id: String,
    pub phase: Phase,
    /// `upload` (the UI API) or `cli` (`picket-core recover`).
    pub source: String,
    /// The archive's size.
    pub archive_bytes: u64,
    /// When the archive was received.
    pub received_at: String,
    /// When the phase last changed.
    pub updated_at: String,
    /// The backup, once its manifest was read.
    #[serde(default)]
    pub backup: Option<BackupInfo>,
    /// Why it was rejected or failed.
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub accepted_at: Option<String>,
    #[serde(default)]
    pub installed_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    /// Until when the state it replaced is kept (`recovery/previous/<id>`), once completed.
    #[serde(default)]
    pub previous_kept_until: Option<String>,
    /// The dataset id the recovered instance got.
    #[serde(default)]
    pub dataset: Option<String>,
    /// The install's or rollback's step, while one runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub step: Option<Step>,
}

impl Operation {
    pub fn new(id: String, source: &str, archive_bytes: u64) -> Self {
        let now = crate::util::now_ts();
        Self {
            id,
            phase: Phase::Validating,
            source: source.into(),
            archive_bytes,
            received_at: now.clone(),
            updated_at: now,
            backup: None,
            error: None,
            accepted_at: None,
            installed_at: None,
            finished_at: None,
            previous_kept_until: None,
            dataset: None,
            step: None,
        }
    }

    fn set(&mut self, phase: Phase) {
        self.phase = phase;
        self.updated_at = crate::util::now_ts();
        if phase.is_final() {
            self.finished_at = Some(self.updated_at.clone());
        }
    }
}

/// `recovery/state.json`: the operation under way, if any, and the last few that ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub current: Option<Operation>,
    #[serde(default)]
    pub recent: Vec<Operation>,
}

impl State {
    /// Moves a final current operation into `recent`, which keeps the last [`RECENT`] and any
    /// older one whose parked state is still kept: the history is also what [`expire`] keeps
    /// directories by, so later refusals never shorten a parked instance's window.
    pub fn settle(&mut self) {
        if let Some(op) = self.current.take_if(|o| o.phase.is_final()) {
            self.recent.insert(0, op);
        }
        let now = crate::util::now();
        let mut n = 0;
        self.recent.retain(|o| {
            n += 1;
            n <= RECENT || keeps_parked(o, now)
        });
    }

    /// The operation under way, or the last one.
    pub fn latest(&self) -> Option<&Operation> {
        self.current.as_ref().or(self.recent.first())
    }
}

/// Reads `recovery/state.json` (an empty state when there is none). An unreadable file stops
/// the start: it may hold an install that must finish first.
pub fn read_state(data_dir: &Path) -> Result<State> {
    let p = dir(data_dir).join(STATE_FILE);
    match fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).with_context(|| format!("{} is unreadable", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
    }
}

/// Writes `recovery/state.json` durably (temporary file, fsync, rename, directory fsync).
pub fn write_state(data_dir: &Path, st: &State) -> Result<()> {
    let d = dir(data_dir);
    ensure_private_dir(&d)?;
    crate::util::write_atomic(&d.join(STATE_FILE), &serde_json::to_vec_pretty(st)?, 0o600)
}

/// Creates `p` (and parents) 0700 when missing.
pub(crate) fn ensure_private_dir(p: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => anyhow::bail!("{} exists and is not a directory", p.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The missing ancestors first; each new directory's name is made durable in its
            // parent before anything (a journal step) depends on it.
            // An existing parent may be reached through a symlink (the data directory may be
            // one); only what is created here is checked for one.
            let parent = p.parent().filter(|q| !q.as_os_str().is_empty());
            if let Some(q) = parent {
                match fs::metadata(q) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => anyhow::bail!("{} exists and is not a directory", q.display()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => ensure_private_dir(q)?,
                    Err(e) => return Err(e).with_context(|| format!("stat {}", q.display())),
                }
            }
            match fs::DirBuilder::new().mode(0o700).create(p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return ensure_private_dir(p),
                Err(e) => return Err(e).with_context(|| format!("create {}", p.display())),
            }
            fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
            if let Some(q) = parent {
                crate::util::fsync_dir(q)?;
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

/// Removes a file or a directory tree; a missing one is fine.
pub fn remove_any(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p).with_context(|| format!("remove {}", p.display())),
        Ok(_) => fs::remove_file(p).with_context(|| format!("remove {}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

pub(crate) fn exists(p: &Path) -> Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

/// A new operation id: `r-` and 16 hex digits.
pub fn new_id() -> String {
    format!("r-{}", crate::util::random_hex(8))
}

// ---------------------------------------------------------------------------------------------
// At start

/// What [`at_start`] did, for the start's log and [`confirm_start`].
#[derive(Clone, Debug, Default)]
pub struct AtStart {
    /// An install waits for this start to confirm it.
    pub unconfirmed: Option<String>,
    /// An operation whose archive is still to validate.
    pub validate: Option<String>,
}

/// Runs before anything opens a database, holding the data directory's lock: finishes an
/// interrupted install or rollback, installs an accepted candidate, rolls back one whose first
/// start didn't confirm, and removes what has outlived [`WINDOW`] (module docs).
pub fn at_start(data_dir: &Path) -> Result<AtStart, ExitError> {
    let fail = |e: anyhow::Error| {
        ExitError::failed(format!(
            "the instance recovery under {} can't go on: {e:#}",
            dir(data_dir).display()
        ))
    };
    if !exists(&dir(data_dir)).map_err(fail)? {
        return Ok(AtStart::default());
    }
    remove_any(&work_dir(data_dir)).map_err(fail)?;
    let mut st = read_state(data_dir).map_err(fail)?;
    let mut out = AtStart::default();
    if let Some(mut op) = st.current.take() {
        let mut persist = |op: &Operation| write_op(data_dir, op);
        match op.phase {
            Phase::Validating => {
                // Validated again from its upload: what a stop left of its candidate goes first
                // (the validation removes it again, and refuses the upload if it can't).
                if let Err(e) = remove_any(&candidate_dir(data_dir, &op.id)) {
                    tracing::warn!(operation = %op.id, error = %format!("{e:#}"), "cannot remove an interrupted validation's candidate");
                }
                out.validate = Some(op.id.clone());
            }
            Phase::Accepted | Phase::Installing => {
                tracing::info!(operation = %op.id, "installing the accepted backup");
                match install::install(data_dir, &mut op, &mut persist) {
                    Ok(()) => out.unconfirmed = Some(op.id.clone()),
                    Err(e) if op.step.is_none() && op.phase != Phase::Starting => {
                        // Nothing was moved yet: the current state stays as it was.
                        tracing::error!(operation = %op.id, error = %format!("{e:#}"), "the backup can't be installed");
                        op.error = Some(format!("the backup can't be installed: {e:#}"));
                        op.set(Phase::Failed);
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort cleanup; expire() retries"
                        )]
                        let _ = remove_any(&candidate_dir(data_dir, &op.id));
                    }
                    Err(e) if matches!(op.step, Some(Step::Park | Step::Place)) => {
                        // The live state is (partly) parked and a step keeps failing: core goes
                        // back to the parked state now rather than retry it at every start.
                        tracing::error!(operation = %op.id, error = %format!("{e:#}"), "the backup can't be installed; going back to the state before it");
                        op.error = Some(format!(
                            "the backup can't be installed, so core went back to the state it had before: {e:#}"
                        ));
                        if op.step == Some(Step::Place) {
                            // What was placed goes to `failed/`, then the parked state returns.
                            op.set(Phase::Starting);
                            op.step = None;
                        } else {
                            // Recorded before anything moves back: a stop meanwhile resumes the
                            // rollback, never the install.
                            op.set(Phase::RollingBack);
                            op.step = Some(Step::Unpark);
                            persist(&op).map_err(fail)?;
                        }
                        install::roll_back(data_dir, &mut op, &mut persist).map_err(fail)?;
                    }
                    Err(e) => return Err(fail(e)),
                }
            }
            Phase::Starting | Phase::RollingBack => {
                if op.phase == Phase::Starting {
                    let why = op.error.clone().unwrap_or_else(|| {
                        "core stopped before the recovered instance had started".to_string()
                    });
                    tracing::error!(operation = %op.id, error = %why, "the recovered instance didn't start; rolling back");
                    op.error = Some(format!(
                        "the recovered instance didn't start, so core went back to the state it had before: {why}"
                    ));
                }
                install::roll_back(data_dir, &mut op, &mut persist).map_err(fail)?;
            }
            Phase::Rejected | Phase::Completed | Phase::Failed => {}
        }
        st.current = Some(op);
    }
    st.settle();
    write_state(data_dir, &st).map_err(fail)?;
    expire(data_dir, &st);
    Ok(out)
}

/// `o`'s parked instance (`previous/`) or failed one (`failed/`) is still kept at `now`.
fn keeps_parked(o: &Operation, now: jiff::Timestamp) -> bool {
    let until = |t: Option<&str>| t.and_then(crate::util::parse_ts);
    until(o.previous_kept_until.as_deref()).is_some_and(|u| u > now)
        || (o.phase == Phase::Failed
            && until(o.finished_at.as_deref()).is_some_and(|at| plus_window(at) > now))
}

fn plus_window(t: jiff::Timestamp) -> jiff::Timestamp {
    jiff::SignedDuration::try_from(WINDOW)
        .ok()
        .and_then(|w| t.checked_add(w).ok())
        .unwrap_or(t)
}

/// Replaces the current operation in `state.json` with `op` (the same id), settling it when final.
pub fn write_op(data_dir: &Path, op: &Operation) -> Result<()> {
    let mut st = read_state(data_dir)?;
    match st.current.as_mut() {
        Some(c) if c.id == op.id => *c = op.clone(),
        _ => anyhow::bail!("operation {} is no longer the current one", op.id),
    }
    write_state(data_dir, &st)
}

/// Removes parked and failed states past [`WINDOW`], and anything under `recovery/` no
/// operation names (an upload or candidate a stop left behind). Best effort.
fn expire(data_dir: &Path, st: &State) {
    let now = crate::util::now();
    let current = st.current.as_ref().map(|o| o.id.as_str());
    let keep_previous = |id: &str| {
        st.recent.iter().any(|o| {
            o.id == id
                && o.previous_kept_until
                    .as_deref()
                    .and_then(crate::util::parse_ts)
                    .is_some_and(|until| until > now)
        })
    };
    let keep_failed = |id: &str| {
        st.recent.iter().any(|o| {
            o.id == id
                && o.finished_at
                    .as_deref()
                    .and_then(crate::util::parse_ts)
                    .is_some_and(|at| plus_window(at) > now)
        })
    };
    for (name, keep) in [
        ("previous", &keep_previous as &dyn Fn(&str) -> bool),
        ("failed", &keep_failed),
        ("candidates", &|_: &str| false),
    ] {
        let Ok(rd) = fs::read_dir(dir(data_dir).join(name)) else {
            continue;
        };
        for e in rd.flatten() {
            let id = e.file_name().to_string_lossy().into_owned();
            if Some(id.as_str()) == current || keep(&id) {
                continue;
            }
            if let Err(err) = remove_any(&e.path()) {
                tracing::warn!(path = %e.path().display(), error = %format!("{err:#}"), "cannot remove an expired recovery directory");
            } else {
                tracing::info!(path = %e.path().display(), "removed an expired recovery directory");
            }
        }
    }
    if let Ok(rd) = fs::read_dir(dir(data_dir).join("uploads")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if current.is_some_and(|c| name == format!("{c}.tar.zst")) {
                continue;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of an orphaned upload"
            )]
            let _ = remove_any(&e.path());
        }
    }
}

/// After a start reached its ports: confirms the install it ran with (`completed`).
pub fn confirm_start(data_dir: &Path, at: &AtStart) -> Result<()> {
    let Some(id) = at.unconfirmed.as_deref() else {
        return Ok(());
    };
    let mut st = read_state(data_dir)?;
    let Some(op) = st
        .current
        .as_mut()
        .filter(|o| o.id == id && o.phase == Phase::Starting)
    else {
        return Ok(());
    };
    op.set(Phase::Completed);
    op.previous_kept_until = Some(crate::util::ts(&plus_window(crate::util::now())));
    tracing::info!(operation = %id, "the recovered instance started");
    // One parked state at a time (decision record 0240, Disk): an earlier recovery's goes once
    // this one is confirmed, first from the history, then from the disk (or by `expire`).
    for o in &mut st.recent {
        o.previous_kept_until = None;
    }
    st.settle();
    write_state(data_dir, &st)?;
    if let Ok(rd) = fs::read_dir(dir(data_dir).join("previous")) {
        for e in rd.flatten().filter(|e| e.file_name() != id) {
            if let Err(err) = remove_any(&e.path()) {
                tracing::warn!(path = %e.path().display(), error = %format!("{err:#}"), "cannot remove an earlier parked instance; the next start does");
            }
        }
    }
    Ok(())
}

/// After a start failed: records why on the install it ran with, so the next start rolls back
/// naming it. The start's exit code becomes 1 (never 78), so the supervisor starts core again
/// to roll back.
pub fn start_failed(data_dir: &Path, at: &AtStart, e: ExitError) -> ExitError {
    let Some(id) = at.unconfirmed.as_deref() else {
        return e;
    };
    let note = || -> Result<()> {
        let mut st = read_state(data_dir)?;
        if let Some(op) = st.current.as_mut().filter(|o| o.id == id) {
            op.error = Some(e.message.clone());
            op.updated_at = crate::util::now_ts();
        }
        write_state(data_dir, &st)
    };
    if let Err(err) = note() {
        tracing::error!(error = %format!("{err:#}"), "cannot record why the recovered instance didn't start");
    }
    ExitError::failed(format!(
        "{}; the recovered instance didn't start, so the next start goes back to the state before it",
        e.message
    ))
}

// ---------------------------------------------------------------------------------------------
// The running core's side

/// A planned restart (module docs, step 3): set once, seen by `run`, which stops core and
/// re-executes the process.
#[derive(Debug)]
pub struct Restart {
    tx: tokio::sync::watch::Sender<bool>,
}

impl Default for Restart {
    fn default() -> Self {
        Self {
            tx: tokio::sync::watch::channel(false).0,
        }
    }
}

impl Restart {
    pub fn request(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_requested(&self) -> bool {
        *self.tx.borrow()
    }

    /// Resolves once a restart is requested.
    pub async fn requested(&self) {
        let mut rx = self.tx.subscribe();
        #[expect(clippy::let_underscore_must_use, reason = "the sender lives as long as self")]
        let _ = rx.wait_for(|v| *v).await;
    }
}

/// The recovery's runtime state in a running core.
pub struct Runtime {
    /// One backup download at a time (decision record 0240: bounded disk for its snapshot).
    backup: Arc<AtomicBool>,
    /// One upload at a time.
    upload: Arc<AtomicBool>,
    /// Serialises this process's writes of `state.json`.
    pub(crate) state_lock: tokio::sync::Mutex<()>,
    pub restart: Restart,
    /// The dataset this core serves (`dataset` table): the UI tells a replaced one by it.
    pub dataset: String,
    /// The archive bounds (tests lower them).
    limits: std::sync::Mutex<archive::Limits>,
    /// (floor, cap) of the free space a backup or an upload leaves besides what it writes.
    margins: std::sync::Mutex<(u64, u64)>,
    stream_idle_ms: std::sync::atomic::AtomicU64,
    /// What `at_start` found (the validation to resume).
    pub(crate) at_start: AtStart,
    /// The install this start runs is confirmed (or there was none): until then a change from
    /// the UI or an edge's request is refused, and nothing is taken from an SQS queue, since a
    /// rollback would undo it.
    confirmed: tokio::sync::watch::Sender<bool>,
}

/// The most free space a backup or an upload leaves on the data disk besides what it writes
/// (README §2 Bounded): a policy choice, a quarter of the 2 GB at which `core_disk_low` fires.
pub const DISK_MARGIN: u64 = 512 * 1024 * 1024;
/// The least it leaves.
pub const DISK_MARGIN_FLOOR: u64 = 64 * 1024 * 1024;
/// How long a download may take no chunk, or an upload send nothing, before it is ended.
pub const STREAM_IDLE: Duration = Duration::from_secs(60);

/// The free space a job writing `bytes` leaves besides them: its own size within (floor, cap).
pub fn margin_for(bytes: u64, (floor, cap): (u64, u64)) -> u64 {
    bytes.clamp(floor, cap.max(floor))
}

/// A job slot ([`Runtime::begin_backup`]); dropping it frees the slot.
#[derive(Debug)]
#[must_use = "the job runs while the slot is held"]
pub struct Slot(Arc<AtomicBool>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn take(flag: &Arc<AtomicBool>) -> Option<Slot> {
    flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| Slot(flag.clone()))
}

impl Runtime {
    pub fn new(dataset: String, at_start: AtStart) -> Self {
        Self {
            backup: Arc::default(),
            upload: Arc::default(),
            state_lock: tokio::sync::Mutex::new(()),
            restart: Restart::default(),
            dataset,
            limits: std::sync::Mutex::new(archive::Limits::default()),
            margins: std::sync::Mutex::new((DISK_MARGIN_FLOOR, DISK_MARGIN)),
            stream_idle_ms: std::sync::atomic::AtomicU64::new(picket_api::duration::as_millis_u64(
                STREAM_IDLE,
            )),
            confirmed: tokio::sync::watch::Sender::new(at_start.unconfirmed.is_none()),
            at_start,
        }
    }

    /// Whether the UI's changes are taken: not while the install this start runs is unconfirmed.
    pub fn confirmed(&self) -> bool {
        *self.confirmed.borrow()
    }

    /// Returns once the install this start runs is confirmed (at once when there was none).
    pub async fn wait_confirmed(&self) {
        let mut rx = self.confirmed.subscribe();
        // The sender lives as long as `self`, so the wait ends only once it is confirmed.
        #[expect(clippy::let_underscore_must_use, reason = "the sender outlives this borrow")]
        let _ = rx.wait_for(|c| *c).await;
    }

    /// The install is confirmed ([`confirm_start`]).
    pub(crate) fn set_confirmed(&self) {
        self.confirmed.send_replace(true);
    }

    /// Tests: a start whose install isn't confirmed yet (`false`), or confirmed.
    #[doc(hidden)]
    pub fn set_confirmed_for_tests(&self, confirmed: bool) {
        self.confirmed.send_replace(confirmed);
    }

    pub fn begin_backup(&self) -> Option<Slot> {
        take(&self.backup)
    }

    pub fn begin_upload(&self) -> Option<Slot> {
        take(&self.upload)
    }

    pub fn limits(&self) -> archive::Limits {
        *self
            .limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Tests: lower bounds.
    #[doc(hidden)]
    pub fn set_limits(&self, l: archive::Limits) {
        *self
            .limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = l;
    }

    pub fn margins(&self) -> (u64, u64) {
        *self
            .margins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Tests: a disk without room, or with little.
    #[doc(hidden)]
    pub fn set_margins(&self, floor: u64, cap: u64) {
        *self
            .margins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (floor, cap);
    }

    pub fn stream_idle(&self) -> Duration {
        Duration::from_millis(self.stream_idle_ms.load(Ordering::Relaxed))
    }

    #[doc(hidden)]
    pub fn set_stream_idle(&self, d: Duration) {
        self.stream_idle_ms.store(
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

/// Free space on the data disk: at least `need` plus `margin`.
pub fn has_room(data_dir: &Path, need: u64, margin: u64) -> bool {
    crate::run::disk_space(data_dir).is_ok_and(|(free, _)| free >= need.saturating_add(margin))
}

// ---------------------------------------------------------------------------------------------
// The dataset id

/// The dataset `core.db` holds (`dataset` table): made at `init`, replaced by each recovery.
pub fn dataset(c: &rusqlite::Connection) -> Result<String> {
    use rusqlite::OptionalExtension;
    if let Some(id) = c
        .query_row("SELECT id FROM dataset LIMIT 1", [], |r| r.get::<_, String>(0))
        .optional()?
    {
        return Ok(id);
    }
    let id = new_dataset_id();
    c.execute(
        "INSERT INTO dataset(id, since, source) VALUES (?1, ?2, 'init')",
        rusqlite::params![id, crate::util::now_ts()],
    )?;
    Ok(id)
}

/// A new dataset id: `d-` and 16 hex digits.
pub fn new_dataset_id() -> String {
    format!("d-{}", crate::util::random_hex(8))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A data directory with a `core.db` of this schema holding `tag` in `ui_account`, and a
    /// file in each other item, all saying `tag`.
    fn instance(dir: &Path, tag: &str) {
        fs::create_dir_all(dir).unwrap();
        let opts = crate::db::DbOptions::core(dir);
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        c.execute(
            "INSERT INTO ui_account(name, password_argon2id, changed_at) VALUES ('admin', ?1, 'now')",
            [tag],
        )
        .unwrap();
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)", []).ok();
        drop(c);
        for d in ["blobs", "feeds", "bundles", "identity", "lanca", "logs"] {
            fs::create_dir_all(dir.join(d)).unwrap();
            fs::write(dir.join(d).join("x"), tag).unwrap();
        }
        fs::write(dir.join("secrets.key"), tag).unwrap();
        fs::write(
            dir.join(crate::instance::MARKER),
            serde_json::to_vec(&crate::instance::Marker {
                format: 1,
                instance_id: format!("i-{tag}"),
                created_at: "now".into(),
                created_by: String::new(),
            })
            .unwrap(),
        )
        .unwrap();
    }

    fn tag_of(dir: &Path) -> String {
        let c = rusqlite::Connection::open(dir.join("core.db")).unwrap();
        c.query_row("SELECT password_argon2id FROM ui_account", [], |r| r.get(0))
            .unwrap()
    }

    fn file(dir: &Path, rel: &str) -> String {
        fs::read_to_string(dir.join(rel)).unwrap()
    }

    /// An accepted candidate ("new") beside the current instance ("old").
    fn accepted(dir: &Path) -> String {
        instance(dir, "old");
        let id = new_id();
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        instance(&cand, "new");
        // A candidate never holds the logs.
        remove_any(&cand.join("logs")).unwrap();
        let mut op = Operation::new(id.clone(), "cli", 1);
        op.phase = Phase::Accepted;
        write_state(
            dir,
            &State {
                current: Some(op),
                recent: vec![],
            },
        )
        .unwrap();
        id
    }

    #[test]
    fn an_accepted_candidate_is_installed_and_confirmed() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()));
        // What stays local: the admin password of the instance it replaced.
        assert_eq!(tag_of(d.path()), "old", "the password is carried over");
        assert_eq!(file(d.path(), "feeds/x"), "new");
        assert_eq!(file(d.path(), "secrets.key"), "new");
        assert!(!d.path().join("logs").exists(), "the logs start empty");
        let marker = crate::instance::read_marker(d.path()).unwrap().unwrap();
        assert_eq!(marker.instance_id, "i-new");
        let prev = previous_dir(d.path(), &id);
        assert_eq!(file(&prev, "feeds/x"), "old");
        assert_eq!(file(&prev, "logs/x"), "old");
        assert_eq!(tag_of(&prev), "old");
        assert!(
            !candidate_dir(d.path(), &id).exists(),
            "the candidate's leftovers go"
        );
        let st = read_state(d.path()).unwrap();
        assert_eq!(st.current.as_ref().unwrap().phase, Phase::Starting);
        confirm_start(d.path(), &at).unwrap();
        let st = read_state(d.path()).unwrap();
        assert!(st.current.is_none());
        assert_eq!(st.recent[0].phase, Phase::Completed);
        assert!(st.recent[0].previous_kept_until.is_some());
        assert!(st.recent[0].dataset.is_some());
        // The next start leaves it alone, and the parked state stays within the window.
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert!(prev.join("core.db").exists());
    }

    /// Interruption: a stop at any step of the install finishes it at the next start, never
    /// mixing the two sets. (A stop once it is installed, before a start confirmed it, rolls
    /// back: `a_start_that_never_confirmed_rolls_back_once`.)
    #[test]
    fn an_interrupted_install_finishes_at_the_next_start() {
        for stop_after in 1..=2 {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            let mut st = read_state(d.path()).unwrap();
            let mut op = st.current.take().unwrap();
            let mut n = 0;
            let r = install::install(d.path(), &mut op, &mut |o| {
                write_op(d.path(), o)?;
                n += 1;
                if n == stop_after {
                    anyhow::bail!("stopped");
                }
                Ok(())
            });
            assert!(r.is_err(), "step {stop_after}");
            at_start(d.path()).unwrap();
            assert_eq!(file(d.path(), "feeds/x"), "new", "step {stop_after}");
            assert_eq!(
                file(&previous_dir(d.path(), &id), "feeds/x"),
                "old",
                "step {stop_after}"
            );
            assert_eq!(
                read_state(d.path()).unwrap().current.unwrap().phase,
                Phase::Starting
            );
        }
    }

    /// A recovered instance whose first start didn't confirm is rolled back once: the next
    /// start runs the state it replaced, and the one after that changes nothing (no loop).
    #[test]
    fn a_start_that_never_confirmed_rolls_back_once() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        let e = start_failed(d.path(), &at, ExitError::config("core.db is broken"));
        assert_eq!(
            e.code, 1,
            "never 78: the supervisor must start core again to roll back"
        );
        at_start(d.path()).unwrap();
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(file(d.path(), "logs/x"), "old");
        assert_eq!(tag_of(d.path()), "old");
        assert_eq!(
            crate::instance::read_marker(d.path())
                .unwrap()
                .unwrap()
                .instance_id,
            "i-old"
        );
        assert_eq!(file(&failed_dir(d.path(), &id), "feeds/x"), "new");
        let st = read_state(d.path()).unwrap();
        assert!(st.current.is_none());
        let op = &st.recent[0];
        assert_eq!(op.phase, Phase::Failed);
        assert!(
            op.error.as_deref().unwrap().contains("core.db is broken"),
            "{op:?}"
        );
        let again = at_start(d.path()).unwrap();
        assert!(again.unconfirmed.is_none());
        assert_eq!(file(d.path(), "feeds/x"), "old");
    }

    #[test]
    fn an_interrupted_rollback_finishes_at_the_next_start() {
        let d = tempfile::tempdir().unwrap();
        accepted(d.path());
        at_start(d.path()).unwrap();
        let mut st = read_state(d.path()).unwrap();
        let mut op = st.current.take().unwrap();
        let r = install::roll_back(d.path(), &mut op, &mut |o| {
            write_op(d.path(), o)?;
            if o.step == Some(Step::Unpark) {
                anyhow::bail!("stopped");
            }
            Ok(())
        });
        assert!(r.is_err());
        at_start(d.path()).unwrap();
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(read_state(d.path()).unwrap().recent[0].phase, Phase::Failed);
    }

    /// A candidate that can't be installed (here: its core.db isn't a database) is refused
    /// before anything moves.
    #[test]
    fn a_candidate_that_cannot_be_carried_into_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let cand = candidate_dir(d.path(), &id).join(archive::DATA);
        fs::write(cand.join("core.db"), b"not a database").unwrap();
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert_eq!(file(d.path(), "feeds/x"), "old");
        let st = read_state(d.path()).unwrap();
        assert_eq!(st.recent[0].phase, Phase::Failed);
    }

    /// A current core.db that can't be read past its first page (here: a table the carry reads is
    /// gone) carries nothing, and the recovery goes on; one without an admin account keeps the
    /// backup's.
    #[test]
    fn a_damaged_current_database_carries_nothing() {
        for damage in ["DROP TABLE edge_grants", "DELETE FROM ui_account"] {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
            c.execute_batch(damage).unwrap();
            drop(c);
            let at = at_start(d.path()).unwrap();
            assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()), "{damage}");
            assert_eq!(tag_of(d.path()), "new", "{damage}: the backup's password stays");
            assert_eq!(file(d.path(), "feeds/x"), "new");
        }
    }

    fn exec(db: &Path, sql: &str) {
        rusqlite::Connection::open(db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn boots(db: &Path) -> Vec<String> {
        let c = rusqlite::Connection::open(db).unwrap();
        let mut st = c
            .prepare("SELECT edge_id || '/' || boot FROM edge_boots ORDER BY 1")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    const EDGES: &str = "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at) VALUES
        ('e1', 'one', 'k1', 'x', '{}', 'now'), ('e2', 'two', 'k2', 'x', '{}', 'now');";

    /// An edge's own state is carried when the candidate has it with the same id and key; the
    /// candidate's own rows for it are replaced, and those of an edge with another key kept.
    #[test]
    fn edge_state_is_carried_for_the_same_edge_only() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let cand = candidate_dir(d.path(), &id).join(archive::DATA).join("core.db");
        exec(
            &d.path().join("core.db"),
            &format!(
                "{EDGES} INSERT INTO edge_boots(edge_id, boot, first_seen) VALUES ('e1', 'now', 'x'), ('e2', 'now', 'x');"
            ),
        );
        exec(
            &cand,
            &format!(
                "{} INSERT INTO edge_boots(edge_id, boot, first_seen) VALUES ('e1', 'then', 'x'), ('e2', 'then', 'x');",
                EDGES.replace("'k2'", "'k2-other'")
            ),
        );
        at_start(d.path()).unwrap();
        assert_eq!(boots(&d.path().join("core.db")), ["e1/now", "e2/then"]);
    }

    /// A candidate the carried state can't be written into (here: it refuses the admin account,
    /// or has no edges to compare with) fails the install before anything moves.
    #[test]
    fn a_failed_write_into_the_candidate_changes_nothing() {
        for refuse in [
            "CREATE TRIGGER refuse BEFORE INSERT ON ui_account BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            "DROP TABLE edges;",
        ] {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            exec(&d.path().join("core.db"), EDGES);
            exec(
                &candidate_dir(d.path(), &id).join(archive::DATA).join("core.db"),
                refuse,
            );
            let at = at_start(d.path()).unwrap();
            assert!(at.unconfirmed.is_none(), "{refuse}");
            assert_eq!(file(d.path(), "feeds/x"), "old", "{refuse}");
            assert_eq!(tag_of(d.path()), "old", "{refuse}");
            let st = read_state(d.path()).unwrap();
            assert_eq!(st.recent[0].phase, Phase::Failed, "{refuse}");
        }
    }

    /// A park that can't make its directory (here: `recovery/previous` is a dangling link) moved
    /// nothing: the rollback ends at once, and core starts with the state it had.
    #[test]
    fn a_park_that_moved_nothing_rolls_back_at_once() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let previous = dir(d.path()).join("previous");
        std::os::unix::fs::symlink(d.path().join("nowhere"), &previous).unwrap();
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert_eq!(tag_of(d.path()), "old");
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(
            crate::instance::read_marker(d.path())
                .unwrap()
                .unwrap()
                .instance_id,
            "i-old"
        );
        let st = read_state(d.path()).unwrap();
        assert!(st.current.is_none());
        assert_eq!(st.recent[0].id, id);
        assert_eq!(st.recent[0].phase, Phase::Failed);
        fs::remove_file(&previous).unwrap();
        assert!(at_start(d.path()).unwrap().unconfirmed.is_none());
        assert_eq!(file(d.path(), "feeds/x"), "old");
    }

    /// A second accepted candidate ("newer") beside the instance a first recovery installed.
    fn accept_another(dir: &Path) -> String {
        let id = new_id();
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        instance(&cand, "newer");
        remove_any(&cand.join("logs")).unwrap();
        let mut st = read_state(dir).unwrap();
        let mut op = Operation::new(id.clone(), "cli", 1);
        op.phase = Phase::Accepted;
        st.current = Some(op);
        write_state(dir, &st).unwrap();
        id
    }

    /// An earlier recovery's parked instance stays through the next one's install and failed
    /// start (still in the history), and goes once a next one is confirmed.
    #[test]
    fn an_earlier_parked_instance_stays_until_the_next_recovery_is_confirmed() {
        let d = tempfile::tempdir().unwrap();
        let first = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        confirm_start(d.path(), &at).unwrap();
        let kept = |d: &Path| {
            let st = read_state(d).unwrap();
            st.recent
                .iter()
                .find(|o| o.id == first)
                .and_then(|o| o.previous_kept_until.clone())
        };
        assert!(kept(d.path()).is_some());
        // A second recovery whose first start fails: rolled back, the first's parked state stays.
        accept_another(d.path());
        let at = at_start(d.path()).unwrap();
        assert!(previous_dir(d.path(), &first).join("core.db").exists());
        let e = start_failed(d.path(), &at, ExitError::config("broken"));
        assert_eq!(e.code, 1);
        at_start(d.path()).unwrap();
        assert_eq!(file(d.path(), "feeds/x"), "new");
        assert_eq!(file(&previous_dir(d.path(), &first), "feeds/x"), "old");
        assert!(kept(d.path()).is_some());
        // A third that is confirmed: the first's parked state goes, from the history too.
        let third = accept_another(d.path());
        let at = at_start(d.path()).unwrap();
        confirm_start(d.path(), &at).unwrap();
        assert!(!previous_dir(d.path(), &first).exists());
        assert!(kept(d.path()).is_none());
        assert_eq!(file(&previous_dir(d.path(), &third), "feeds/x"), "new");
        assert_eq!(file(d.path(), "feeds/x"), "newer");
    }

    /// A data directory reached through a symlink installs and rolls back like any other.
    #[test]
    fn a_data_directory_behind_a_symlink_installs_and_rolls_back() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let id = accepted(&link);
        let at = at_start(&link).unwrap();
        assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()));
        assert_eq!(file(&link, "feeds/x"), "new");
        assert_eq!(file(&previous_dir(&link, &id), "feeds/x"), "old");
        start_failed(&link, &at, ExitError::config("broken"));
        at_start(&link).unwrap();
        assert_eq!(file(&link, "feeds/x"), "old");
        assert_eq!(file(&failed_dir(&link, &id), "feeds/x"), "new");
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    }

    /// What waits for the confirmation (an SQS poller) waits while a recovered instance's first
    /// start is unconfirmed, and goes on once it is; a start with no install goes on at once.
    #[tokio::test]
    async fn waiting_for_the_confirmation_ends_once_the_install_is_confirmed() {
        let quick = std::time::Duration::from_millis(50);
        let none = Runtime::new("d-1".into(), AtStart::default());
        tokio::time::timeout(quick, none.wait_confirmed()).await.unwrap();
        let installed = Runtime::new(
            "d-1".into(),
            AtStart {
                unconfirmed: Some("r-1".into()),
                ..AtStart::default()
            },
        );
        assert!(
            tokio::time::timeout(quick, installed.wait_confirmed())
                .await
                .is_err()
        );
        let wait = installed.wait_confirmed();
        installed.set_confirmed();
        tokio::time::timeout(quick, wait).await.unwrap();
        assert!(installed.confirmed());
    }

    /// Refused uploads after a recovery never shorten its parked instance's window.
    #[test]
    fn later_refusals_keep_the_parked_instance() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        confirm_start(d.path(), &at).unwrap();
        for _ in 0..RECENT + 2 {
            let mut st = read_state(d.path()).unwrap();
            let mut op = Operation::new(new_id(), "upload", 1);
            op.phase = Phase::Rejected;
            st.current = Some(op);
            st.settle();
            write_state(d.path(), &st).unwrap();
        }
        at_start(d.path()).unwrap();
        assert!(previous_dir(d.path(), &id).join("core.db").exists());
        let st = read_state(d.path()).unwrap();
        assert!(st.recent.iter().any(|o| o.id == id));
    }

    /// A step of the install that keeps failing once the live state is parked (here: a file the
    /// candidate would replace is in the way) goes back to the parked state at once.
    #[test]
    fn a_placement_that_keeps_failing_goes_back_at_once() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let mut st = read_state(d.path()).unwrap();
        let mut op = st.current.take().unwrap();
        let mut n = 0;
        // Stops once the state is parked and the placement is recorded as next.
        let r = install::install(d.path(), &mut op, &mut |o| {
            write_op(d.path(), o)?;
            n += 1;
            if n == 2 {
                anyhow::bail!("stopped");
            }
            Ok(())
        });
        assert!(r.is_err());
        fs::write(d.path().join("secrets.key"), b"in the way").unwrap();
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert_eq!(tag_of(d.path()), "old");
        assert_eq!(file(d.path(), "feeds/x"), "old");
        let st = read_state(d.path()).unwrap();
        let op = &st.recent[0];
        assert_eq!(op.id, id);
        assert_eq!(op.phase, Phase::Failed, "{op:?}");
        assert!(
            op.error.as_deref().is_some_and(|e| e.contains("went back")),
            "{op:?}"
        );
    }

    #[test]
    fn work_and_orphans_are_cleaned_at_start() {
        let d = tempfile::tempdir().unwrap();
        instance(d.path(), "old");
        fs::create_dir_all(work_dir(d.path()).join("b-1")).unwrap();
        fs::create_dir_all(dir(d.path()).join("uploads")).unwrap();
        fs::write(upload_path(d.path(), "r-gone"), b"x").unwrap();
        fs::create_dir_all(candidate_dir(d.path(), "r-gone")).unwrap();
        at_start(d.path()).unwrap();
        assert!(!work_dir(d.path()).exists());
        assert!(!upload_path(d.path(), "r-gone").exists());
        assert!(!candidate_dir(d.path(), "r-gone").exists());
    }
}
