//! The partition writer: one thread owns every write to the hourly log partitions
//! (`logs/YYYY-MM-DDTHH.db`, storage.md §2–§3), so batches from several edges never contend for
//! a partition's lock, and retention deletes a partition only through the same thread, after
//! closing it.
//!
//! - **Durability:** partitions run `synchronous=FULL`, so a store returns only once the batch is
//!   durable; the ack follows (core.md §6).
//! - **Dedupe:** `events` is keyed on (edge, boot, seq) (`INSERT OR IGNORE`); `answers` on `id`,
//!   stored in the partition of each record that references it ([`StoreJob`]). A record only the
//!   transition replay takes goes to [`super::partition::TRANSITION_ONLY`] instead, keyed the same
//!   way (in `transition_only_seen`, which outlives the rows the replay drops), with its answer's
//!   wire in its own row and nothing in `answers` (decision record 0043).
//! - **Failures:** a batch that fails to store is retried record by record; a record that still
//!   fails is dropped and counted. A failure that isn't the record's (disk full, I/O, a locked or
//!   unreadable file) is returned as [`StoreError::System`], and the edge retries the batch.
//! - Bounded: a few partitions are kept open (an LRU), and the job queue is bounded.

use std::collections::{HashMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use jiff::Timestamp;
use rusqlite::{ErrorCode, OptionalExtension, ToSql};
use tokio::sync::{mpsc, oneshot};

use super::partition::{LogStore, Partition};

/// Partitions kept open at once.
const OPEN_PARTITIONS: usize = 4;
/// Jobs queued for the writer; senders wait when it is full.
const QUEUE: usize = 64;
/// Version-set ids cached per partition.
const VERSION_SET_CACHE: usize = 10_000;

/// One `q` record ready for its partition's `events` row.
#[derive(Clone, Debug, PartialEq)]
pub struct EventRow {
    pub edge_id: String,
    pub boot: String,
    pub seq: i64,
    pub ts: String,
    pub versions_json: String,
    pub versions_blake3: String,
    pub listener: String,
    pub proto: String,
    pub client_ip: String,
    pub device: Option<String>,
    pub profile: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub decision: String,
    pub step: Option<i64>,
    pub bundle: Option<String>,
    pub rule_key: Option<String>,
    pub match_kind: Option<String>,
    pub stage: Option<String>,
    pub block_id: Option<String>,
    pub reason_json: Option<String>,
    pub answers_json: String,
    pub targets_json: String,
    pub truncated: bool,
    pub response: Option<Vec<u8>>,
    pub tc: bool,
    pub answer_id: Option<String>,
    pub received_at: Option<String>,
    pub age_s: Option<i64>,
    pub client_do: bool,
    pub cname_json: String,
    pub lookups_json: String,
    pub cold_unchecked_json: Option<String>,
    pub upstream_json: Option<String>,
    pub fw_json: Option<String>,
    pub timings_json: String,
    pub trace_json: Option<String>,
    pub edns_json: Option<String>,
    /// How the edge chose `profile` (UI need A-4); `None` when it doesn't say.
    pub selected: Option<String>,
    /// The activation attempt whose published snapshot served this query (#153 §4).
    pub attempt_id: Option<String>,
    /// The boot-monotonic snapshot publication id (#153 §4).
    pub publication_id: Option<i64>,
    /// True when a response-stage temporary allow decided an item of this query (#153 §4).
    pub temp_allowed: bool,
    /// Only the transition replay takes it (decision record 0043): it goes to
    /// [`super::partition::TRANSITION_ONLY`], not `events`.
    pub transition_only: bool,
}

/// One partition's share of a batch.
pub struct StoreJob {
    pub hour: Timestamp,
    pub rows: Vec<EventRow>,
    /// The batch's answers by id (decoded wire), shared by every partition of the batch.
    pub answers: Arc<HashMap<String, Vec<u8>>>,
    /// For transition-only rows (decision record 0043): how many more each attempt's window
    /// keeps. A new row past it is [`StoreOutcome::not_kept`]: its key is kept, its content not.
    /// A duplicate takes no room. Empty: none left for any attempt.
    pub room: HashMap<String, i64>,
}

/// What storing one partition's share did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreOutcome {
    /// Rows written now, by index into the job's rows.
    pub stored: Vec<usize>,
    /// Rows already there (a repeated batch), count.
    pub duplicates: usize,
    /// Rows already there (a repeated batch), by index into the job's rows.
    pub duplicate_indices: Vec<usize>,
    /// Input rows with an Edge trace actually retained by this partition.
    pub retained_traces: Vec<usize>,
    /// Rows that failed for a reason of their own.
    pub failed: usize,
    /// Stored rows whose answer neither the batch nor the partition holds.
    pub answer_missing: usize,
    /// Transition-only rows not kept for the replay: past their window's room, or the partition
    /// has no table for them (made by an older release). By index into the job's rows.
    pub not_kept: Vec<usize>,
    /// Per attempt of the job's transition-only rows: how many of its records this partition
    /// holds, kept and not kept (`transition_only_totals`, kept with each new key), whatever this
    /// job added. The window's
    /// counts are these per hour, so a batch sent again after core.db failed to count it still
    /// counts once (decision record 0043). A partition without the table: this job's rows.
    pub totals: std::collections::BTreeMap<String, (i64, i64)>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Not the records' fault (disk full, I/O, …): the batch is retried by the edge.
    #[error("log storage unavailable: {0}")]
    System(String),
}

/// Work on one existing partition, run on the writer thread ([`LogWriter::with_partition`]):
/// `None` when the partition doesn't exist (retention deleted it, or nothing was stored there).
type PartitionFn = Box<dyn FnOnce(Option<&mut Partition>) + Send>;

enum Job {
    Store(StoreJob, oneshot::Sender<Result<StoreOutcome, StoreError>>),
    Delete(Timestamp, oneshot::Sender<anyhow::Result<()>>),
    Exec(Timestamp, PartitionFn),
    Delivery(Timestamp, PartitionFn),
}

/// The handle to the writer thread.
#[derive(Clone)]
pub struct LogWriter {
    tx: mpsc::Sender<Job>,
    store: LogStore,
}

/// True when an SQLite error is the system's, not the record's.
pub fn is_system_error(e: &rusqlite::Error) -> bool {
    match e {
        rusqlite::Error::SqliteFailure(f, _) => matches!(
            f.code,
            ErrorCode::DiskFull
                | ErrorCode::SystemIoFailure
                | ErrorCode::CannotOpen
                | ErrorCode::DatabaseBusy
                | ErrorCode::DatabaseLocked
                | ErrorCode::ReadOnly
                | ErrorCode::OutOfMemory
                | ErrorCode::NotADatabase
                | ErrorCode::DatabaseCorrupt
                | ErrorCode::FileLockingProtocolFailed
                | ErrorCode::PermissionDenied
        ),
        rusqlite::Error::SqliteSingleThreadedMode | rusqlite::Error::InvalidPath(_) => true,
        _ => false,
    }
}

struct Open {
    hour: Timestamp,
    part: Partition,
    version_sets: HashMap<String, i64>,
}

impl LogWriter {
    /// Starts the writer thread for the partitions under `store`.
    pub fn start(store: LogStore) -> anyhow::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<Job>(QUEUE);
        let s2 = store.clone();
        std::thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || {
                let mut open: VecDeque<Open> = VecDeque::new();
                let mut deferred = None;
                loop {
                    // Only one optional chunk can be in flight. Service normal work
                    // first, including jobs that arrived after the optional chunk.
                    let job = if deferred.is_some() {
                        rx.try_recv().ok().or_else(|| deferred.take())
                    } else {
                        rx.blocking_recv()
                    };
                    let Some(job) = job else { break };
                    if matches!(job, Job::Delivery(..)) && deferred.is_none() && !rx.is_empty() {
                        deferred = Some(job);
                        continue;
                    }
                    match job {
                        Job::Store(j, reply) => {
                            let r =
                                std::panic::catch_unwind(AssertUnwindSafe(|| store_job(&s2, &mut open, j)))
                                    .unwrap_or_else(|_| {
                                        Err(StoreError::System("the log writer panicked".into()))
                                    });
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort channel send; receiver may have dropped"
                            )]
                            let _ = reply.send(r);
                        }
                        Job::Delete(hour, reply) => {
                            open.retain(|o| o.hour != hour);
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort channel send; receiver may have dropped"
                            )]
                            let _ = reply.send(s2.delete(&hour));
                        }
                        Job::Exec(hour, f) | Job::Delivery(hour, f) => {
                            // A panic in `f` drops its reply sender: the caller sees an error.
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "panic intentionally contained to protect worker loop"
                            )]
                            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                                match open_existing(&s2, &mut open, hour) {
                                    Some(o) => f(Some(&mut o.part)),
                                    None => f(None),
                                }
                            }));
                        }
                    }
                }
            })?;
        Ok(Self { tx, store })
    }

    pub fn store(&self) -> &LogStore {
        &self.store
    }

    /// Stores one partition's share of a batch; returns once it is durable.
    pub async fn write(&self, job: StoreJob) -> Result<StoreOutcome, StoreError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Job::Store(job, tx))
            .await
            .map_err(|_| StoreError::System("the log writer stopped".into()))?;
        rx.await
            .map_err(|_| StoreError::System("the log writer stopped".into()))?
    }

    /// Runs `f` on the writer thread with the partition of `hour`, if it exists (`Ok(None)`
    /// otherwise; never creates one): the analysis writes its results and markers through the
    /// same thread that stores batches, so they never contend for a partition's lock (core.md §6:
    /// analysis never delays ingest beyond its turn on the writer). `f` should be short: one
    /// transaction of one batch's results.
    pub async fn with_partition<T, F>(&self, hour: Timestamp, f: F) -> anyhow::Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Partition) -> anyhow::Result<T> + Send + 'static,
    {
        self.partition_job(hour, f, Job::Exec).await
    }

    /// Runs a marker update once queued primary and analysis work has had its turn.
    pub(super) async fn with_idle_partition<T, F>(&self, hour: Timestamp, f: F) -> anyhow::Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Partition) -> anyhow::Result<T> + Send + 'static,
    {
        self.partition_job(hour, f, Job::Delivery).await
    }

    async fn partition_job<T, F>(
        &self,
        hour: Timestamp,
        f: F,
        make_job: fn(Timestamp, PartitionFn) -> Job,
    ) -> anyhow::Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Partition) -> anyhow::Result<T> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel::<anyhow::Result<Option<T>>>();
        let job: PartitionFn = Box::new(move |p| {
            let r = match p {
                Some(p) => f(p).map(Some),
                None => Ok(None),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(r);
        });
        self.tx
            .send(make_job(hour, job))
            .await
            .map_err(|_| anyhow::anyhow!("the log writer stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("the log writer failed the job"))?
    }

    /// Deletes a whole partition (retention), closing it first.
    pub async fn delete(&self, hour: Timestamp) -> anyhow::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Job::Delete(hour, tx))
            .await
            .map_err(|_| anyhow::anyhow!("the log writer stopped"))?;
        rx.await.map_err(|_| anyhow::anyhow!("the log writer stopped"))?
    }
}

fn open_partition<'a>(
    store: &LogStore,
    open: &'a mut VecDeque<Open>,
    hour: Timestamp,
) -> Result<&'a mut Open, StoreError> {
    if let Some(o) = take_open(open, hour) {
        return Ok(open.push_front_mut(o));
    }
    let part = store
        .open(&hour, true)
        .map_err(|e| StoreError::System(format!("{e:#}")))?
        .ok_or_else(|| StoreError::System("partition missing".into()))?;
    Ok(push_open(open, hour, part))
}

/// Takes `hour`'s partition out of the open ones, if it is open.
fn take_open(open: &mut VecDeque<Open>, hour: Timestamp) -> Option<Open> {
    let i = open.iter().position(|o| o.hour == hour)?;
    open.remove(i)
}

/// Makes `part` the most recently used open partition, closing the least recently used one
/// beyond [`OPEN_PARTITIONS`].
fn push_open(open: &mut VecDeque<Open>, hour: Timestamp, part: Partition) -> &mut Open {
    open.truncate(OPEN_PARTITIONS.saturating_sub(1));
    open.push_front_mut(Open {
        hour,
        part,
        version_sets: HashMap::new(),
    })
}

/// The open partition of `hour`, opening it if its file exists; `None` when there is none.
fn open_existing<'a>(
    store: &LogStore,
    open: &'a mut VecDeque<Open>,
    hour: Timestamp,
) -> Option<&'a mut Open> {
    if let Some(o) = take_open(open, hour) {
        return Some(open.push_front_mut(o));
    }
    let part = match store.open(&hour, false) {
        Ok(Some(p)) => p,
        Ok(None) => return None,
        Err(e) => {
            tracing::warn!(hour = %hour, error = %format!("{e:#}"), "cannot open a log partition");
            return None;
        }
    };
    Some(push_open(open, hour, part))
}

fn sys(e: rusqlite::Error) -> StoreError {
    StoreError::System(e.to_string())
}

enum RowOutcome {
    Inserted {
        missing: bool,
        traced: bool,
    },
    Duplicate {
        traced: bool,
    },
    /// A transition-only row not kept: past its window's room (its key is kept, so it counts
    /// once), or the partition lacks the table (an older release made it).
    NotKept,
}

impl StoreOutcome {
    fn record(&mut self, index: usize, row: RowOutcome) {
        let traced = match row {
            RowOutcome::Inserted { missing, traced } => {
                self.stored.push(index);
                self.answer_missing += usize::from(missing);
                traced
            }
            RowOutcome::Duplicate { traced } => {
                self.duplicates += 1;
                self.duplicate_indices.push(index);
                traced
            }
            RowOutcome::NotKept => {
                self.not_kept.push(index);
                false
            }
        };
        if traced {
            self.retained_traces.push(index);
        }
    }
}

/// The partition's id of `row`'s version set, inserting it when new.
fn version_set_id(o: &mut Open, row: &EventRow) -> rusqlite::Result<i64> {
    if let Some(id) = o.version_sets.get(&row.versions_blake3) {
        return Ok(*id);
    }
    let p = &o.part;
    p.insert(
        "version_sets",
        &[
            ("blake3", &row.versions_blake3),
            ("versions_json", &row.versions_json),
        ],
        true,
    )?;
    let id: i64 = p.conn.query_row(
        "SELECT id FROM version_sets WHERE blake3 = ?1",
        [&row.versions_blake3],
        |r| r.get(0),
    )?;
    if o.version_sets.len() >= VERSION_SET_CACHE {
        o.version_sets.clear();
    }
    o.version_sets.insert(row.versions_blake3.clone(), id);
    Ok(id)
}

/// Stores a record only the transition replay takes (decision record 0043) in
/// [`super::partition::TRANSITION_ONLY`]: the `events` columns the replay reads, its answer's
/// wire in the row (so the row's deletion takes it), no waterfall and nothing in `answers`. The
/// key goes in first, so a duplicate takes none of `room`; past it the row is not kept. A
/// partition without the table (made by an older release) keeps none.
fn insert_transition_row(
    o: &mut Open,
    row: &EventRow,
    answers: &HashMap<String, Vec<u8>>,
    room: &mut HashMap<String, i64>,
) -> rusqlite::Result<RowOutcome> {
    use super::partition::TRANSITION_ONLY;
    if !o.part.has_table(TRANSITION_ONLY)
        || !o.part.has_table("transition_only_seen")
        || !o.part.has_table("transition_only_totals")
    {
        return Ok(RowOutcome::NotKept);
    }
    let Some(attempt_id) = row.attempt_id.as_deref() else {
        return Ok(RowOutcome::NotKept);
    };
    let has_room = room.get(attempt_id).is_some_and(|n| *n > 0);
    // Keyed in `transition_only_seen`, which keeps the key when the row goes once its window is
    // checked, so a batch sent again after that is still a duplicate, and says whether the
    // window kept it.
    if o.part
        .conn
        .prepare_cached(
            "INSERT OR IGNORE INTO transition_only_seen (edge_id, boot, seq, attempt_id, kept)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(rusqlite::params![
            row.edge_id,
            row.boot,
            row.seq,
            attempt_id,
            has_room
        ])?
        == 0
    {
        return Ok(RowOutcome::Duplicate { traced: false });
    }
    o.part
        .conn
        .prepare_cached(
            "INSERT INTO transition_only_totals (edge_id, attempt_id, kept, not_kept)
             VALUES (?1, ?2, ?3, 1 - ?3)
             ON CONFLICT (edge_id, attempt_id) DO UPDATE SET
                 kept = kept + excluded.kept,
                 not_kept = not_kept + excluded.not_kept",
        )?
        .execute(rusqlite::params![row.edge_id, attempt_id, i64::from(has_room)])?;
    match room.get_mut(attempt_id) {
        Some(n) if *n > 0 => *n -= 1,
        _ => return Ok(RowOutcome::NotKept),
    }
    let vs_id = version_set_id(o, row)?;
    let p = &o.part;
    let answer_wire = row.answer_id.as_ref().and_then(|aid| answers.get(aid));
    let answer_missing = match (&row.answer_id, answer_wire) {
        (Some(aid), None) => !p
            .conn
            .prepare_cached("SELECT 1 FROM answers WHERE id = ?1")?
            .exists([aid])?,
        _ => false,
    };
    let truncated = row.truncated as i64;
    let tc = row.tc as i64;
    let do_ = row.client_do as i64;
    let missing = answer_missing as i64;
    let temp_allowed = row.temp_allowed as i64;
    let values: Vec<(&str, &dyn ToSql)> = vec![
        ("edge_id", &row.edge_id),
        ("boot", &row.boot),
        ("seq", &row.seq),
        ("ts", &row.ts),
        ("version_set", &vs_id),
        ("listener", &row.listener),
        ("proto", &row.proto),
        ("client_ip", &row.client_ip),
        ("device", &row.device),
        ("profile", &row.profile),
        ("qname", &row.qname),
        ("qtype", &row.qtype),
        ("rcode", &row.rcode),
        ("decision", &row.decision),
        ("step", &row.step),
        ("bundle", &row.bundle),
        ("rule_key", &row.rule_key),
        ("match_kind", &row.match_kind),
        ("stage", &row.stage),
        ("block_id", &row.block_id),
        ("reason_json", &row.reason_json),
        ("answers_json", &row.answers_json),
        ("targets_json", &row.targets_json),
        ("truncated", &truncated),
        ("response", &row.response),
        ("tc", &tc),
        ("answer_id", &row.answer_id),
        ("answer_wire", &answer_wire),
        ("received_at", &row.received_at),
        ("age_s", &row.age_s),
        ("answer_missing", &missing),
        ("client_do", &do_),
        ("cname_json", &row.cname_json),
        ("lookups_json", &row.lookups_json),
        ("cold_unchecked_json", &row.cold_unchecked_json),
        ("upstream_json", &row.upstream_json),
        ("fw_json", &row.fw_json),
        ("timings_json", &row.timings_json),
        ("edns_json", &row.edns_json),
        ("selected", &row.selected),
        ("attempt_id", &row.attempt_id),
        ("publication_id", &row.publication_id),
        ("temp_allowed", &temp_allowed),
    ];
    p.insert(TRANSITION_ONLY, &values, false)?;
    Ok(RowOutcome::Inserted {
        missing: answer_missing,
        traced: false,
    })
}

fn insert_row(
    o: &mut Open,
    row: &EventRow,
    answers: &HashMap<String, Vec<u8>>,
    room: &mut HashMap<String, i64>,
) -> rusqlite::Result<RowOutcome> {
    if row.transition_only {
        return insert_transition_row(o, row, answers, room);
    }
    let p = &o.part;
    let traced = row.trace_json.is_some() && p.has_column("events", "trace_json");
    let duplicate = if traced {
        "SELECT trace_json IS NOT NULL FROM events WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    } else {
        "SELECT 0 FROM events WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    };
    if let Some(traced) = p
        .conn
        .prepare_cached(duplicate)?
        .query_row(rusqlite::params![row.edge_id, row.boot, row.seq], |r| r.get(0))
        .optional()?
    {
        return Ok(RowOutcome::Duplicate { traced });
    }
    let vs_id = version_set_id(o, row)?;
    let p = &o.part;
    // The answer goes into this record's partition, whatever its own time (core.md §6).
    let mut answer_missing = false;
    if let Some(aid) = &row.answer_id {
        match answers.get(aid) {
            Some(wire) => {
                p.insert("answers", &[("id", aid), ("wire", wire)], true)?;
            }
            None => {
                answer_missing = !p
                    .conn
                    .prepare_cached("SELECT 1 FROM answers WHERE id = ?1")?
                    .exists([aid])?;
            }
        }
    }
    let truncated = row.truncated as i64;
    let tc = row.tc as i64;
    let do_ = row.client_do as i64;
    let missing = answer_missing as i64;
    let temp_allowed = row.temp_allowed as i64;
    let values: Vec<(&str, &dyn ToSql)> = vec![
        ("edge_id", &row.edge_id),
        ("boot", &row.boot),
        ("seq", &row.seq),
        ("ts", &row.ts),
        ("version_set", &vs_id),
        ("listener", &row.listener),
        ("proto", &row.proto),
        ("client_ip", &row.client_ip),
        ("device", &row.device),
        ("profile", &row.profile),
        ("qname", &row.qname),
        ("qtype", &row.qtype),
        ("rcode", &row.rcode),
        ("decision", &row.decision),
        ("step", &row.step),
        ("bundle", &row.bundle),
        ("rule_key", &row.rule_key),
        ("match_kind", &row.match_kind),
        ("stage", &row.stage),
        ("block_id", &row.block_id),
        ("reason_json", &row.reason_json),
        ("answers_json", &row.answers_json),
        ("targets_json", &row.targets_json),
        ("truncated", &truncated),
        ("response", &row.response),
        ("tc", &tc),
        ("answer_id", &row.answer_id),
        ("received_at", &row.received_at),
        ("age_s", &row.age_s),
        ("answer_missing", &missing),
        ("client_do", &do_),
        ("cname_json", &row.cname_json),
        ("lookups_json", &row.lookups_json),
        ("cold_unchecked_json", &row.cold_unchecked_json),
        ("upstream_json", &row.upstream_json),
        ("fw_json", &row.fw_json),
        ("timings_json", &row.timings_json),
        ("trace_json", &row.trace_json),
        ("edns_json", &row.edns_json),
        ("selected", &row.selected),
        ("attempt_id", &row.attempt_id),
        ("publication_id", &row.publication_id),
        ("temp_allowed", &temp_allowed),
    ];
    p.insert("events", &values, false)?;
    Ok(RowOutcome::Inserted {
        missing: answer_missing,
        traced,
    })
}

/// Runs `f` in one transaction on the partition (explicit `BEGIN`/`COMMIT`, so `f` may borrow
/// the partition mutably), rolling back on error.
fn in_tx<T>(o: &mut Open, f: impl FnOnce(&mut Open) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    o.part.conn.execute_batch("BEGIN IMMEDIATE")?;
    match f(o) {
        Ok(v) => match o.part.conn.execute_batch("COMMIT") {
            Ok(()) => Ok(v),
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort transaction rollback after error"
                )]
                let _ = o.part.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        },
        Err(e) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort transaction rollback after error"
            )]
            let _ = o.part.conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// [`StoreOutcome::totals`] for the transition-only rows of `rows`, read after they are stored.
fn transition_totals(
    part: &Partition,
    rows: &[EventRow],
    out: &StoreOutcome,
) -> rusqlite::Result<std::collections::BTreeMap<String, (i64, i64)>> {
    let mut totals = std::collections::BTreeMap::new();
    let attempts: std::collections::BTreeSet<(&str, &str)> = rows
        .iter()
        .filter(|r| r.transition_only)
        .filter_map(|r| Some((r.edge_id.as_str(), r.attempt_id.as_deref()?)))
        .collect();
    if attempts.is_empty() {
        return Ok(totals);
    }
    if !part.has_table("transition_only_totals") {
        // Nothing records them here: what this job brought, not kept.
        for &i in &out.not_kept {
            if let Some(aid) = rows.get(i).and_then(|r| r.attempt_id.clone()) {
                totals.entry(aid).or_insert((0, 0)).1 += 1;
            }
        }
        return Ok(totals);
    }
    let mut st = part.conn.prepare_cached(
        "SELECT kept, not_kept FROM transition_only_totals WHERE edge_id = ?1 AND attempt_id = ?2",
    )?;
    for (edge, aid) in attempts {
        let n = st
            .query_row(rusqlite::params![edge, aid], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .unwrap_or((0, 0));
        totals.insert(aid.to_string(), n);
    }
    Ok(totals)
}

fn store_job(store: &LogStore, open: &mut VecDeque<Open>, job: StoreJob) -> Result<StoreOutcome, StoreError> {
    let hour = job.hour;
    let mut out = store_rows(store, open, &job)?;
    if let Some(o) = open.iter().find(|o| o.hour == hour) {
        out.totals = transition_totals(&o.part, &job.rows, &out).map_err(sys)?;
    }
    Ok(out)
}

fn store_rows(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    job: &StoreJob,
) -> Result<StoreOutcome, StoreError> {
    let o = open_partition(store, open, job.hour)?;
    // First the whole share in one transaction.
    let whole = in_tx(o, |o| {
        let mut out = StoreOutcome::default();
        let mut room = job.room.clone();
        for (i, row) in job.rows.iter().enumerate() {
            out.record(i, insert_row(o, row, &job.answers, &mut room)?);
        }
        Ok(out)
    });
    match whole {
        Ok(out) => Ok(out),
        Err(e) if is_system_error(&e) => {
            // A cached handle may be broken; reopen next time.
            open.retain(|x| x.hour != job.hour);
            Err(sys(e))
        }
        Err(_) => {
            // core.md §6: retried record by record; one that still fails is dropped and counted.
            o.version_sets.clear();
            let mut out = StoreOutcome::default();
            let mut room = job.room.clone();
            for (i, row) in job.rows.iter().enumerate() {
                // A row that fails takes none of the room: it is spent on a copy.
                let mut left = room.clone();
                match in_tx(o, |o| insert_row(o, row, &job.answers, &mut left)) {
                    Ok(result) => {
                        room = left;
                        out.record(i, result);
                    }
                    Err(e) if is_system_error(&e) => {
                        open.retain(|x| x.hour != job.hour);
                        return Err(sys(e));
                    }
                    Err(e) => {
                        o.version_sets.clear();
                        tracing::debug!(error = %e, "a log record failed to store; dropped");
                        out.failed += 1;
                    }
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queued_primary_work_overtakes_a_delivery_update() {
        let dir = tempfile::tempdir().unwrap();
        let writer = LogWriter::start(LogStore::new(dir.path())).unwrap();
        let hour = Timestamp::now();
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let (seen, mut order) = mpsc::unbounded_channel();
        writer
            .tx
            .send(Job::Exec(hour, Box::new(move |_| gate.recv().unwrap())))
            .await
            .unwrap();
        let marker = seen.clone();
        writer
            .tx
            .send(Job::Delivery(
                hour,
                Box::new(move |_| marker.send("delivery").unwrap()),
            ))
            .await
            .unwrap();
        writer
            .tx
            .send(Job::Exec(hour, Box::new(move |_| seen.send("primary").unwrap())))
            .await
            .unwrap();
        release.send(()).unwrap();
        assert_eq!(order.recv().await, Some("primary"));
        assert_eq!(order.recv().await, Some("delivery"));
    }
}
