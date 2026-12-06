//! The UI API of instance backup and recovery (decision record 0240): `GET instance/backup`,
//! `POST instance/recovery`, `GET instance/recovery`; and the background validation.

use std::sync::Arc;

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use schemars::JsonSchema;
use serde::Serialize;

use super::{Operation, Phase, archive};
use crate::error::CoreError;
use crate::state::SharedState;
use crate::web::error::ApiError;

/// The media types a backup is sent and received as.
pub const MEDIA: &[&str] = &["application/zstd", "application/octet-stream"];

const BACKUP_BUSY: &str = "another backup is being downloaded; wait for it to finish";

fn no_room(what: &str, margin: u64) -> ApiError {
    ApiError::new(
        StatusCode::INSUFFICIENT_STORAGE,
        "no_room",
        format!(
            "the data disk has too little free space for the {what} (at least {} MiB must stay free besides it)",
            margin >> 20
        ),
    )
}

fn other(e: anyhow::Error) -> ApiError {
    ApiError::from(CoreError::Other(e))
}

/// `GET instance/backup`: a backup of the instance, streamed as it is written (module docs of
/// [`super::backup`]). `409` while another one is downloaded; `507` without room on the data
/// disk for the snapshot's copy of `core.db` and the margin. A download that takes no chunk for
/// [`super::STREAM_IDLE`] is ended, and the response then fails rather than ending short.
pub async fn get_backup(
    axum::extract::State(s): axum::extract::State<SharedState>,
) -> Result<axum::response::Response, ApiError> {
    let slot = s
        .recovery
        .begin_backup()
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "busy", BACKUP_BUSY))?;
    // The snapshot holds what the database and its write-ahead log hold together.
    let mut db_bytes = 0u64;
    for f in ["core.db", "core.db-wal"] {
        db_bytes += tokio::fs::metadata(s.data_dir.join(f))
            .await
            .map_or(0, |m| m.len());
    }
    let margin = super::margin_for(db_bytes, s.recovery.margins());
    if !super::has_room(&s.data_dir, db_bytes, margin) {
        return Err(no_room("backup's snapshot", margin));
    }
    let origin = super::backup::Origin {
        data_dir: s.data_dir.clone(),
        store_root: s.entries.registry().root().to_path_buf(),
        core: Some(s.clone()),
    };
    // The capture runs to its end in a task of its own, holding the backup's slot and the
    // rotation lock (a rotation commits its root and renames its files together: none runs
    // meanwhile), even when the request goes away: a blocking capture isn't cancelled with it.
    let st = s.clone();
    let (snap, slot) = tokio::spawn(async move {
        let _rotation = st.lanca_rt.hold().await;
        let snap = tokio::task::spawn_blocking(move || super::backup::snapshot(&origin)).await;
        (snap, slot)
    })
    .await
    .map_err(|e| other(anyhow::anyhow!("the backup's snapshot stopped: {e}")))?;
    let snap = snap
        .map_err(|e| other(anyhow::anyhow!("the backup's snapshot stopped: {e}")))?
        .map_err(other)?;
    let name = format!(
        "picket-backup-{}-{}.tar.zst",
        picket_api::ids::short_id(&s.marker.instance_id),
        jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S")
    );
    let body = stream(snap, slot, s.recovery.stream_idle());
    Ok((
        [
            (header::CONTENT_TYPE, "application/zstd".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response())
}

/// The compressed archive as a response body: written on a blocking thread into a channel of
/// chunks. The thread ends when the archive is written, when the response is gone, or when the
/// response takes no chunk for `idle`; the snapshot and the slot go with it. A failure sends an
/// error, so the client sees a failed download, never a short archive.
fn stream(snap: super::backup::Snapshot, slot: super::Slot, idle: std::time::Duration) -> axum::body::Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(4);
    let handle = tokio::runtime::Handle::current();
    // Why the download ended early, beside the data: set without waiting for room in a channel a
    // client may not be draining, so the worker always ends (and frees the slot), and the body
    // then fails rather than ending as if complete.
    let failed: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let failed_w = failed.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let w = ChannelWriter {
            tx,
            handle: handle.clone(),
            idle,
            buf: Vec::with_capacity(CHUNK),
        };
        let mut w = std::io::BufWriter::with_capacity(CHUNK, w);
        let r = snap.write(&mut w).and_then(|n| {
            use std::io::Write;
            w.flush()?;
            Ok(n)
        });
        // The outcome is stored while `w` still holds the channel open: the body reads the slot
        // only once the channel closed, so it never ends clean after a failure.
        match &r {
            Ok(n) => tracing::info!(bytes = n, "a backup was downloaded"),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "a backup's download ended early");
                *failed_w.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(format!("{e:#}"));
            }
        }
        drop(w);
        drop(snap);
    });
    let chunks = futures_util::stream::unfold(Some(rx), move |rx| {
        let failed = failed.clone();
        async move {
            let mut rx = rx?;
            match rx.recv().await {
                Some(c) => Some((c, Some(rx))),
                None => failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .map(|e| (Err(std::io::Error::other(e)), None)),
            }
        }
    });
    axum::body::Body::from_stream(chunks)
}

const CHUNK: usize = 256 * 1024;

struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>,
    handle: tokio::runtime::Handle,
    idle: std::time::Duration,
    buf: Vec<u8>,
}

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        if self.buf.len() >= CHUNK {
            self.flush()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = bytes::Bytes::from(std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK)));
        match self
            .handle
            .block_on(tokio::time::timeout(self.idle, self.tx.send(Ok(chunk))))
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(std::io::Error::other("the download's client went away")),
            Err(_) => Err(std::io::Error::other(format!(
                "the download took no data for {} s",
                self.idle.as_secs()
            ))),
        }
    }
}

/// `GET instance/recovery`: the recovery under way, if any, and the last ones.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RecoveryView {
    /// The operation under way (`validating` or `accepted`; the others only last while core
    /// isn't serving).
    pub current: Option<Operation>,
    /// The last operations that ended, newest first: the last 5, and any older one whose parked
    /// state is still kept.
    pub recent: Vec<Operation>,
    /// Core is about to restart to install `current`.
    pub restarting: bool,
    /// The dataset this core serves: a new one after each recovery.
    pub dataset: String,
}

pub async fn get_recovery(
    axum::extract::State(s): axum::extract::State<SharedState>,
) -> Result<axum::Json<RecoveryView>, ApiError> {
    let dir = s.data_dir.clone();
    let st = tokio::task::spawn_blocking(move || super::read_state(&dir))
        .await
        .map_err(|e| other(anyhow::anyhow!("{e}")))?
        .map_err(other)?;
    Ok(axum::Json(RecoveryView {
        current: st.current,
        recent: st.recent,
        restarting: s.recovery.restart.is_requested(),
        dataset: s.recovery.dataset.clone(),
    }))
}

/// An upload not recorded yet: removed when its request ends ([`post_recovery`]).
struct UploadGuard(Option<std::path::PathBuf>);

impl Drop for UploadGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take()
            && let Err(e) = std::fs::remove_file(&p)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %p.display(), error = %e, "cannot remove an unrecorded upload; the next start does");
        }
    }
}

/// `POST instance/recovery`: receives a backup to recover the instance from (decision record
/// 0240). The body streams into `recovery/uploads/` (`413` past the archive bound, `408` when it
/// stalls, `507` without room); the operation is recorded before the answer (`202`), and its
/// validation runs whether or not the client stays. `409` while another upload or recovery runs.
pub async fn post_recovery(
    axum::extract::State(s): axum::extract::State<SharedState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<(StatusCode, axum::Json<Operation>), ApiError> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let media = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
    if !media.as_deref().is_some_and(|m| MEDIA.contains(&m)) {
        return Err(crate::web::media::unsupported(
            "a backup file (Content-Type: application/zstd or application/octet-stream)",
        ));
    }
    let _slot = s
        .recovery
        .begin_upload()
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "busy", "another backup is being uploaded"))?;
    if let Some(op) = current(&s).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "recovery_running",
            format!("a recovery is under way ({:?}); wait for it to end", op.phase).to_lowercase(),
        ));
    }
    let limits = s.recovery.limits();
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            format!("a backup is at most {} MiB", limits.compressed >> 20),
        )
    };
    if declared > limits.compressed {
        return Err(too_large());
    }
    let margins = s.recovery.margins();
    if !super::has_room(&s.data_dir, declared, super::margin_for(declared, margins)) {
        return Err(no_room("backup", super::margin_for(declared, margins)));
    }
    let id = super::new_id();
    let path = super::upload_path(&s.data_dir, &id);
    let dir = path
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default();
    super::ensure_private_dir(&dir).map_err(other)?;
    let idle = s.recovery.stream_idle();
    // Until the operation is recorded, the upload goes with the request: a refusal, an error, or
    // a client that goes away (axum then drops this handler) leaves nothing behind.
    let guard = UploadGuard(Some(path.clone()));
    let received = async {
        let f = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .await
            .map_err(|e| other(e.into()))?;
        let mut w = tokio::io::BufWriter::with_capacity(256 * 1024, f);
        let mut stream = body.into_data_stream();
        let mut n: u64 = 0;
        let mut checked: u64 = 0;
        loop {
            let Ok(next) = tokio::time::timeout(idle, stream.next()).await else {
                return Err(ApiError::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "timeout",
                    format!(
                        "the upload stalled for {} s; send the backup again",
                        idle.as_secs()
                    ),
                ));
            };
            let Some(chunk) = next else { break };
            let chunk = chunk.map_err(|e| ApiError::bad_request(format!("the upload was cut off: {e}")))?;
            n += chunk.len() as u64;
            if n > limits.compressed {
                return Err(too_large());
            }
            if n - checked >= 32 << 20 {
                checked = n;
                let m = super::margin_for(n, margins);
                if !super::has_room(&s.data_dir, 0, m) {
                    return Err(no_room("backup", m));
                }
            }
            w.write_all(&chunk).await.map_err(|e| other(e.into()))?;
        }
        // The reserve holds once what is still buffered is written too.
        let m = super::margin_for(n, margins);
        if !super::has_room(&s.data_dir, w.buffer().len() as u64, m) {
            return Err(no_room("backup", m));
        }
        w.flush().await.map_err(|e| other(e.into()))?;
        w.into_inner().sync_all().await.map_err(|e| other(e.into()))?;
        let d = dir.clone();
        tokio::task::spawn_blocking(move || crate::util::fsync_dir(&d))
            .await
            .map_err(|e| other(anyhow::anyhow!("{e}")))?
            .map_err(other)?;
        Ok(n)
    }
    .await;
    let n = received?;
    let op = Operation::new(id.clone(), "upload", n);
    // From here the request can't cancel it: the operation is recorded and its validation
    // starts, or the upload goes (`guard`), in a task of its own.
    tokio::spawn(record_upload(s.clone(), op.clone(), guard))
        .await
        .map_err(|e| other(anyhow::anyhow!("{e}")))??;
    Ok((StatusCode::ACCEPTED, axum::Json(op)))
}

/// Records a received upload as the operation under way and starts its validation; refused
/// while another one is under way. The upload goes unless it was recorded.
async fn record_upload(s: SharedState, op: Operation, mut guard: UploadGuard) -> Result<(), ApiError> {
    /// How recording went.
    enum Recorded {
        /// Another operation is under way.
        Busy,
        /// Recorded, durably.
        Yes,
        /// `state.json` names it, but syncing its directories failed: it is validated (never
        /// left without its upload), yet not answered as taken.
        NotDurable(anyhow::Error),
        /// The write failed and `state.json` can't be read back: it may name the operation, so
        /// its upload is kept (the next start validates it if it does, and removes it if not).
        Unknown(anyhow::Error),
    }
    let _g = s.recovery.state_lock.lock().await;
    let dir = s.data_dir.clone();
    let rec = op.clone();
    let id = op.id.clone();
    let recorded = tokio::task::spawn_blocking(move || -> anyhow::Result<Recorded> {
        let mut st = super::read_state(&dir)?;
        if st.current.as_ref().is_some_and(|c| !c.phase.is_final()) {
            return Ok(Recorded::Busy);
        }
        st.settle();
        st.current = Some(rec);
        // The data directory too: the `recovery/` entry a first backup or upload created is
        // durable before the 202.
        let sync = || crate::util::fsync_dir(&super::dir(&dir)).and_then(|()| crate::util::fsync_dir(&dir));
        match super::write_state(&dir, &st).and_then(|()| sync()) {
            Ok(()) => Ok(Recorded::Yes),
            Err(e) => match super::read_state(&dir) {
                Ok(now) if now.current.as_ref().is_some_and(|c| c.id == id) => {
                    // Renamed in: one more try at making it durable.
                    tracing::warn!(error = %format!("{e:#}"), "syncing the upload's record failed once");
                    Ok(sync().map_or_else(Recorded::NotDurable, |()| Recorded::Yes))
                }
                Ok(_) => Err(e),
                Err(_) => Ok(Recorded::Unknown(e)),
            },
        }
    })
    .await
    .map_err(|e| other(anyhow::anyhow!("{e}")))?
    .map_err(other)?;
    let not_durable = match recorded {
        Recorded::Busy => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "recovery_running",
                "a recovery started meanwhile; wait for it to end",
            ));
        }
        Recorded::Yes => None,
        Recorded::NotDurable(e) => Some(e),
        Recorded::Unknown(e) => {
            guard.0 = None;
            return Err(other(e.context(format!(
                "core can't tell whether it recorded operation {}: GET instance/recovery says once \
                 core can read its state; a recorded one is validated at the next start",
                op.id
            ))));
        }
    };
    guard.0 = None;
    tracing::info!(operation = %op.id, bytes = op.archive_bytes, "received a backup to recover from; validating it");
    spawn_validation(s.clone(), op.id.clone());
    match not_durable {
        None => Ok(()),
        Some(e) => Err(other(e.context(format!(
            "operation {} is recorded and validated, but core couldn't make its record durable: GET instance/recovery follows it",
            op.id
        )))),
    }
}

/// The operation under way, if any.
async fn current(s: &SharedState) -> Result<Option<Operation>, ApiError> {
    let dir = s.data_dir.clone();
    let st = tokio::task::spawn_blocking(move || super::read_state(&dir))
        .await
        .map_err(|e| other(anyhow::anyhow!("{e}")))?
        .map_err(other)?;
    Ok(st.current.filter(|o| !o.phase.is_final()))
}

/// How long core waits after accepting a candidate before it restarts, so a page polling the
/// operation sees it accepted (policy choice).
pub const RESTART_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

/// Validates operation `id`'s archive in the background ([`super::candidate`]), then records
/// the outcome: `accepted` (and a restart), or `rejected` with why. A stop meanwhile leaves the
/// operation `validating`, and the next start validates it again.
pub fn spawn_validation(s: SharedState, id: String) {
    tokio::spawn(async move {
        let archive_path = super::upload_path(&s.data_dir, &id);
        let out = super::candidate_dir(&s.data_dir, &id);
        let limits = s.recovery.limits();
        let modules = s.config.modules.clone();
        let data_dir = s.data_dir.clone();
        let margins = s.recovery.margins();
        let r = tokio::task::spawn_blocking(move || {
            let mut room = |more: u64| -> Result<(), archive::Refusal> {
                let m = super::margin_for(more, margins);
                if super::has_room(&data_dir, more, m) {
                    Ok(())
                } else {
                    Err(archive::Refusal::Disk(m >> 20))
                }
            };
            super::candidate::validate(&archive_path, &out, &limits, &modules, &mut room)
        })
        .await;
        let outcome = match r {
            Ok(r) => r.map_err(|e| e.to_string()),
            Err(e) => Err(format!("the validation stopped: {e}")),
        };
        // An outcome that can't be recorded is tried again (the operation stays `validating`
        // meanwhile, and the next start validates its upload again if core stops first).
        let mut wait = OUTCOME_RETRY;
        while let Err(e) = finish_validation(&s, &id, outcome.clone()).await {
            tracing::error!(operation = %id, error = %format!("{e:#}"), retry_in = ?wait, "cannot record the backup's validation");
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(OUTCOME_RETRY_MAX);
        }
    });
}

/// The first and longest wait before recording a validation's outcome again.
const OUTCOME_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
const OUTCOME_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// Records a validation's outcome (an accepted manifest, or why it was refused); nothing when the
/// operation is no longer the one validating.
async fn finish_validation(
    s: &SharedState,
    id: &str,
    outcome: Result<archive::Manifest, String>,
) -> anyhow::Result<()> {
    let _g = s.recovery.state_lock.lock().await;
    let dir = s.data_dir.clone();
    let id2 = id.to_string();
    let accepted = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        let mut st = super::read_state(&dir)?;
        let Some(op) = st.current.as_mut().filter(|o| o.id == id2) else {
            return Ok(false);
        };
        if op.phase != Phase::Validating {
            // An earlier attempt recorded the outcome but couldn't tell (its upload is kept):
            // only the restart an accepted one asks for remains.
            return Ok(op.phase == Phase::Accepted);
        }
        let accepted = match outcome {
            Ok(m) => {
                op.backup = Some(super::BackupInfo {
                    created_at: m.created_at,
                    core_version: m.core_version,
                    instance_id: m.instance_id,
                    fingerprint: m.fingerprint,
                    files: m.entries,
                    bytes: m.bytes,
                });
                op.accepted_at = Some(crate::util::now_ts());
                op.set(Phase::Accepted);
                true
            }
            Err(e) => {
                op.error = Some(e);
                op.set(Phase::Rejected);
                false
            }
        };
        // A refused candidate goes before the refusal is recorded, and the upload after the
        // outcome is durably: a stop in between validates the upload again. A failed removal
        // still records the outcome; what it leaves goes at a later start (`expire`).
        if !accepted && let Err(e) = super::remove_any(&super::candidate_dir(&dir, &id2)) {
            tracing::warn!(error = %format!("{e:#}"), "cannot remove a refused candidate; the next start does");
        }
        st.settle();
        // Written again once when it fails. A write that failed after `state.json` was renamed
        // in (its directory's sync) recorded the outcome, but maybe not durably: core goes on as
        // recorded and keeps the upload, which a crash that loses the outcome validates again.
        let durable = match super::write_state(&dir, &st).or_else(|_| super::write_state(&dir, &st)) {
            Ok(()) => true,
            Err(e) => {
                let recorded = super::read_state(&dir)?;
                let latest = recorded.latest().filter(|o| o.id == id2).map(|o| o.phase);
                if !matches!(latest, Some(Phase::Accepted | Phase::Rejected)) {
                    return Err(e.context("record the validation's outcome"));
                }
                tracing::warn!(error = %format!("{e:#}"), "recording the validation's outcome reported an error after it was recorded; its upload is kept until a later start");
                false
            }
        };
        let upload = super::upload_path(&dir, &id2);
        if durable && let Err(e) = super::remove_any(&upload) {
            tracing::warn!(path = %upload.display(), error = %format!("{e:#}"), "cannot remove a validated upload");
        }
        Ok(accepted)
    })
    .await??;
    if accepted {
        tracing::info!(operation = %id, "the backup was accepted; core restarts to install it");
        let s = Arc::clone(s);
        tokio::spawn(async move {
            tokio::time::sleep(RESTART_DELAY).await;
            s.recovery.restart.request();
        });
    } else {
        tracing::warn!(operation = %id, "the backup was refused");
    }
    Ok(())
}
