//! `lookup_queue` (core.md §7 "Queue", "Order", "Re-checks", "Execution"; storage.md §3).
//!
//! - **One row per (provider, name)**, deduplicated: the row keeps every pending need, every
//!   pending re-check deadline and who asked (bounded). `next_at` is its earliest pending deadline
//!   (or the backoff after a failed call); `class` orders the work: retries (0, answered under the
//!   provider's `fail_mode` on the edge), then async attachments (1), then re-checks (2).
//! - **Admission** ([`admit`]): a retry or async-attachment lookup is settled at once when
//!   `lookup_verdicts` holds a live entry for the name; otherwise it is queued (or merged into the
//!   row). A retry's first attempt waits until `after_answer_timeout_ms` + 5 s after its record was
//!   ingested, so the edge's late answer arrives first. A re-check adds a deadline per `after`
//!   delay (plus a random share of `jitter`) from the answer that asked, unless the row's last
//!   pending deadline is still ahead of that answer ("later answers add none until the last one
//!   has passed"). A provider's share of the queue is capped, and so is the whole queue; an item
//!   that doesn't fit is dropped and counted. A batch reads the room left once, on the writer,
//!   and counts each new row against both caps as it writes it ([`Room`]), so a batch that starts
//!   one row short of a cap adds one row, not a batch's worth. The room comes from approximate
//!   depths: counted from the table at start, every 30 s and after every reload of the
//!   configuration (a provider's deletion empties rows without moving them), and
//!   moved by each commit that adds or removes a row, right after it commits. A count that such a
//!   commit overtook is not applied (`QueueState::depths`), so the depths never miss a row a
//!   commit added; it is read again at once, a few times, so a busy queue still gets counted.
//! - **Execution** ([`process`], light lane, keyed per provider): `lookup_verdicts` is checked
//!   again before every attempt (a live entry settles a need without a call). Before every call
//!   the name must be within the scope of an asking profile's attachment and of the provider, and
//!   that profile must still attach the provider ([`super::scope::call_skip`]; core.md §7 Sources
//!   (b)); otherwise the need is dropped without a call and counted. A due re-check is also
//!   skipped when the name is in one of the asking profiles' allow bundles or forward zones, or
//!   has been blocked by the provider (current generation) since it was answered; otherwise its
//!   share of `max_per_day` is reserved in `lookup_recheck_days` before the call, and past it the
//!   re-check is dropped and counted; a re-check always calls (skipping the cache) and its result
//!   replaces the entry. A deadline is met only by a call made at or after it.
//! - **`max_per_day`** counts the calls the provider answered (made and not rejected; a failed
//!   call counts). Every lookup makes at most one call ([`picket_lookup::AsyncOptions::one_attempt`]),
//!   so each call has its own reservation, persisted before it is made (concurrent workers and a
//!   restart during the call never pass the cap); the reservation is given back when no call was
//!   made, when the provider rejected the call, and when its result is discarded (another
//!   generation, or an unsynchronised clock); a later attempt reserves again.
//! - **Generations** (providers.md §4): a result is stored only under the provider's generation
//!   in the writer's transaction; a result of an older generation (a call that spanned a flush)
//!   settles nothing: the work stays and the next attempt calls under the new generation.
//! - **Clocks** (README §2): core's calls stamp `obtained_at` with core's clock, and re-check day
//!   counts, backoffs and deadlines read it ([`super::Lookups::now`]), so nothing is called
//!   before the wall clock is synchronised: the dispatcher hands out no work until then, and the
//!   client checks again right before each call, after any wait for a slot or a token
//!   ([`picket_lookup::AsyncResult::ClockUnsynced`]: no call, no attempt used). A lookup that
//!   ends after the clock lost its synchronisation writes no deadline read from it (a retry
//!   time, a pause): a clock days ahead would park the row for days after the correction. The
//!   row stays due and goes out again once the clock is synchronised; the client's own pause and
//!   breaker, on the monotonic clock, still hold the provider back. A result that comes back on
//!   an unsynchronised clock is discarded like one of another generation.
//! - **Failures:** an error retries with exponential backoff (30 s → 1 h, ±20 % jitter) up to
//!   `after_answer_max_attempts`, then the due work is dropped and counted. Only a call that is made and
//!   fails uses an attempt: while the breaker is open or the provider is paused after a rejection,
//!   its items wait (the dispatcher holds the provider back until then), and afterwards the
//!   client's token bucket paces the backlog.
//! - **Too old:** work due longer ago than the log retention window is dropped and counted (a
//!   re-check deadline still ahead is never old), once the wall clock is synchronised (README §2
//!   Clocks: a boot clock days ahead never discards persisted work).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::queues::{Backoff, Capacity, Claims, Completion, DropReason, ItemQueue, Refused};
use jiff::Timestamp;
use picket_lookup::{AsyncResult, ErrorKind};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use super::store::{self, ProviderView};
use crate::config::Model;
use crate::config::model::LookupProviderDef;
use crate::state::{AppState, SharedState};

/// Rows one provider may hold (README §2 Bounded, capped shares). Re-check deadlines keep a row
/// per distinct answered name for up to the longest `after` delay (two days by default), so this
/// is sized for a busy household's distinct names. Policy choice: the spec gives no number.
pub const MAX_PER_PROVIDER: i64 = 200_000;
/// Rows across providers.
pub const MAX_TOTAL: i64 = 1_000_000;
/// Lookup jobs dispatched to the light lane at once (their calls are paced by each client).
pub const MAX_DISPATCHED: usize = 64;
/// Profiles and askers kept per row.
const MAX_ASKERS: usize = 16;
/// A retry's first attempt waits this long past `after_answer_timeout_ms` (core.md §7).
pub const RETRY_GRACE: Duration = Duration::from_secs(5);
/// Backoff after a failed call: 30 s, doubling, up to 1 h, ±20 % (core.md §7).
pub const BACKOFF_MIN: Duration = Duration::from_secs(30);
pub const BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// Which first lookup a row wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeedKind {
    /// A sync lookup that timed out, failed or was rejected (source a).
    Retry,
    /// An async attachment (source b).
    AfterAnswer,
}

/// A first lookup a row wants, from `due_at` on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    pub kind: NeedKind,
    pub due_at: String,
}

/// A row's `context_json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ItemCtx {
    /// Dedicated indexed column; absent until after-answer work has a traced subscriber.
    #[serde(skip)]
    pub trace_key: Option<String>,
    /// Last covered admission for this work identity, independent of optional timing storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_through: Option<u64>,
    pub version: u64,
    pub need: Option<Need>,
    /// Latest admission version and earliest due time of each kind since the last claim.
    /// The aggregate need also includes work already present at claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub async_merge: Option<(u64, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_merge: Option<(u64, String)>,
    /// Pending re-check deadlines (RFC 3339, sorted).
    pub rechecks: Vec<String>,
    /// The answer the pending deadlines come from (the earliest not yet re-checked).
    pub answered_at: Option<String>,
    /// Profiles whose queries asked.
    pub profiles: Vec<String>,
    /// Who asked: `edge/client`.
    pub asked: Vec<String>,
    /// After a failed or refused call: no attempt before this.
    pub retry_at: Option<String>,
    pub last_error: Option<String>,
}

impl ItemCtx {
    fn add_profile(&mut self, p: Option<&str>) {
        if let Some(p) = p
            && !self.profiles.iter().any(|x| x == p)
            && self.profiles.len() < MAX_ASKERS
        {
            self.profiles.push(p.to_string());
        }
    }

    fn add_asker(&mut self, a: Option<&str>) {
        if let Some(a) = a
            && !self.asked.iter().any(|x| x == a)
            && self.asked.len() < MAX_ASKERS
        {
            self.asked.push(a.to_string());
        }
    }

    /// Clear the completed need and keep any admissions the claim did not cover.
    fn clear_covered_need(&mut self, coverage: NeedCoverage) {
        self.need = None;
        for (kind, pending) in [
            (NeedKind::AfterAnswer, &mut self.async_merge),
            (NeedKind::Retry, &mut self.retry_merge),
        ] {
            let Some((version, due)) = pending else { continue };
            if coverage.covers(kind, *version) {
                *pending = None;
                continue;
            }
            // Retry takes precedence when both remain. The earliest deadline opens the row.
            let due_at = self
                .need
                .take()
                .map_or_else(|| due.clone(), |n| n.due_at.min(due.clone()));
            self.need = Some(Need { kind, due_at });
        }
    }

    /// Nothing left to do.
    pub fn is_empty(&self) -> bool {
        self.need.is_none() && self.rechecks.is_empty()
    }

    /// The earliest pending deadline, and the class of the work it opens: a need first (retry 0,
    /// async 1), else a re-check (2).
    pub fn schedule(&self) -> Option<(String, i64, &'static str)> {
        let need = self.need.as_ref().map(|n| {
            let (c, r) = match n.kind {
                NeedKind::Retry => (0, "retry"),
                NeedKind::AfterAnswer => (1, "after_answer"),
            };
            (n.due_at.clone(), c, r)
        });
        let re = self.rechecks.first().map(|d| (d.clone(), 2, "recheck"));
        let first = match (need, re) {
            (Some(n), Some(r)) => {
                if n.0 <= r.0 {
                    n
                } else {
                    r
                }
            }
            (Some(n), None) => n,
            (None, Some(r)) => r,
            (None, None) => return None,
        };
        let at = match &self.retry_at {
            Some(r) if *r > first.0 => r.clone(),
            _ => first.0,
        };
        Some((at, first.1, first.2))
    }
}

/// The dispatcher's state.
pub struct QueueState {
    pub(crate) claims: Arc<Claims<(String, String)>>,
    pub receipts: super::receipts::Receipts,
    last_refresh: Mutex<Option<tokio::time::Instant>>,
    /// Approximate rows per provider: counted from the table, moved by every commit that adds or
    /// removes a row (right after it commits), and how many such moves there have been. A count
    /// read from the table replaces the map only if no move happened while it was read: a move
    /// whose commit the count's snapshot didn't see happened after the read began, so it would be
    /// lost (module docs).
    depths: Mutex<Depths>,
}

#[derive(Default)]
struct Depths {
    rows: HashMap<String, i64>,
    moves: u64,
}

/// The room left in the queue for new rows, read once for a batch on the writer and counted down
/// as the batch writes new rows (module docs): a batch never takes more than what is left of the
/// provider's share or of the whole queue.
pub type Room = Capacity;

impl Default for QueueState {
    fn default() -> Self {
        Self {
            claims: Default::default(),
            receipts: Default::default(),
            last_refresh: Default::default(),
            depths: Mutex::new(Depths::default()),
        }
    }
}

impl QueueState {
    /// The room left now (call it on the writer, so no other admission commits meanwhile).
    pub fn room(&self) -> Room {
        let rows = self.depths.lock().map(|d| d.rows.clone()).unwrap_or_default();
        let total = rows.values().sum();
        Room {
            shares: rows.into_iter().collect(),
            total,
        }
    }

    /// `provider`'s approximate depth (module docs).
    pub fn depth(&self, provider: &str) -> i64 {
        self.depths
            .lock()
            .map(|d| d.rows.get(provider).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Moves `provider`'s depth by `n`, right after the commit that added or removed rows.
    pub fn bump(&self, provider: &str, n: i64) {
        if let Ok(mut d) = self.depths.lock() {
            *d.rows.entry(provider.to_string()).or_insert(0) += n;
            d.moves = d.moves.wrapping_add(1);
        }
    }
}

/// What to queue.
#[derive(Clone, Debug)]
pub enum AdmitKind {
    /// A first lookup (retry or async attachment) wanted from `due_at` on.
    Need { kind: NeedKind, due_at: Timestamp },
    /// Re-checks for an answer at `answered_at`, at these deadlines.
    Recheck {
        answered_at: Timestamp,
        deadlines: Vec<Timestamp>,
    },
}

/// What admission did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// A live entry answered it: no queue item.
    Settled,
    Queued,
    /// Merged into the name's existing row.
    Merged,
    /// Nothing to add (the row already holds the work, or no deadline applies).
    Unchanged,
    /// The provider's share is full: dropped and counted.
    Full,
}

/// The re-check deadlines for an answer at `at` (each `after` delay plus a random share of
/// `jitter`).
pub fn recheck_deadlines(p: &LookupProviderDef, at: Timestamp) -> Vec<Timestamp> {
    let r = &p.settings.recheck;
    if !r.enabled {
        return Vec::new();
    }
    let jitter = r.jitter.as_secs();
    let mut v: Vec<Timestamp> = r
        .after
        .iter()
        .map(|d| {
            let j = if jitter > 0 {
                rand::random_range(0..=jitter)
            } else {
                0
            };
            picket_api::time::saturating_add(
                at,
                jiff::SignedDuration::from_secs(
                    i64::try_from(d.as_secs().saturating_add(j)).unwrap_or(i64::MAX),
                ),
            )
        })
        .collect();
    v.sort();
    v
}

pub(super) fn read_row(
    tx: &rusqlite::Connection,
    provider: &str,
    name: &str,
) -> rusqlite::Result<Option<(i64, ItemCtx)>> {
    tx.query_row(
        "SELECT attempts, context_json, trace_key FROM lookup_queue WHERE provider_id = ?1 AND name = ?2",
        params![provider, name],
        |r| {
            let raw: Option<String> = r.get(1)?;
            let mut ctx: ItemCtx = raw
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            ctx.trace_key = r.get(2)?;
            Ok((r.get(0)?, ctx))
        },
    )
    .optional()
}

/// Writes a row back: deleted when nothing is left, else with its schedule.
fn write_row(
    tx: &Transaction<'_>,
    provider: &str,
    name: &str,
    attempts: i64,
    ctx: &ItemCtx,
    now: &str,
) -> rusqlite::Result<()> {
    let Some((next_at, class, reason)) = ctx.schedule() else {
        tx.execute(
            "DELETE FROM lookup_queue WHERE provider_id = ?1 AND name = ?2",
            params![provider, name],
        )?;
        return Ok(());
    };
    let json = serde_json::to_string(ctx).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json, class, trace_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(provider_id, name) DO UPDATE SET reason = excluded.reason, attempts = excluded.attempts,
             next_at = excluded.next_at, context_json = excluded.context_json, class = excluded.class, trace_key = excluded.trace_key",
        params![provider, name, reason, now, attempts, next_at, json, class, ctx.trace_key],
    )?;
    Ok(())
}

/// Queues work for (provider, name) inside the caller's transaction (module docs). `room`: what
/// is left of the queue's caps for the caller's batch; a new row that doesn't fit is dropped
/// (merging into an existing row still works), and one written is counted in it.
#[expect(
    clippy::too_many_arguments,
    reason = "an admission's fields, written by one statement in the caller's transaction"
)]
pub fn admit(
    tx: &Transaction<'_>,
    p: &ProviderView<'_>,
    name: &str,
    kind: &AdmitKind,
    profile: Option<&str>,
    asker: Option<&str>,
    room: &mut Room,
    now: Timestamp,
) -> rusqlite::Result<Admitted> {
    Ok(admit_with_observation(tx, p, name, kind, profile, asker, room, now, false, false)?.result)
}

pub(super) struct Admission {
    pub cached: Option<picket_bundle::verdict::VerdictKind>,
    pub shared_need: bool,
    pub trace_key: Option<String>,
    pub result: Admitted,
    pub rechecks: Option<Vec<String>>,
    pub need: Option<(NeedKind, u64)>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "an admission's fields, written by one statement in the caller's transaction"
)]
pub(super) fn admit_with_observation(
    tx: &Transaction<'_>,
    p: &ProviderView<'_>,
    name: &str,
    kind: &AdmitKind,
    profile: Option<&str>,
    asker: Option<&str>,
    room: &mut Room,
    now: Timestamp,
    observe: bool,
    trace: bool,
) -> rusqlite::Result<Admission> {
    let mut admission = Admission {
        cached: None,
        shared_need: false,
        trace_key: None,
        result: Admitted::Unchanged,
        rechecks: None,
        need: None,
    };
    if let AdmitKind::Need { .. } = kind
        && let Some((verdict, _)) = store::live_entry(tx, p, name, now)?
    {
        return Ok(Admission {
            result: Admitted::Settled,
            cached: Some(verdict),
            ..admission
        });
    }
    let existing = read_row(tx, p.id, name)?;
    let had = existing.is_some();
    if !had && !room.fits(p.id, MAX_TOTAL, MAX_PER_PROVIDER) {
        return Ok(Admission {
            result: Admitted::Full,
            ..admission
        });
    }
    let (attempts, mut ctx) = existing.unwrap_or_default();
    let before = ctx.clone();
    match kind {
        AdmitKind::Need { kind, due_at } => {
            let due = crate::util::ts(due_at);
            ctx.need = Some(match ctx.need.take() {
                None => Need {
                    kind: *kind,
                    due_at: due,
                },
                Some(n) => Need {
                    // A retry outranks an async attachment; the earlier due time stands.
                    kind: if n.kind == NeedKind::Retry || *kind == NeedKind::Retry {
                        NeedKind::Retry
                    } else {
                        NeedKind::AfterAnswer
                    },
                    due_at: n.due_at.min(due),
                },
            });
        }
        AdmitKind::Recheck {
            answered_at,
            deadlines,
        } => {
            let at = crate::util::ts(answered_at);
            let blocked = ctx.rechecks.last().is_some_and(|last| *last > at);
            if observe {
                admission.rechecks = Some(if blocked {
                    ctx.rechecks.clone()
                } else {
                    deadlines.iter().map(crate::util::ts).collect()
                });
            }
            if !blocked && !deadlines.is_empty() {
                ctx.rechecks.extend(deadlines.iter().map(crate::util::ts));
                ctx.rechecks.sort();
                ctx.rechecks.dedup();
                if ctx.answered_at.is_none() || before.rechecks.is_empty() {
                    ctx.answered_at = Some(at);
                }
            }
        }
    }
    ctx.add_profile(profile);
    ctx.add_asker(asker);
    let unchanged = ctx == before;
    if unchanged && !matches!(kind, AdmitKind::Need { .. }) {
        return Ok(admission);
    }
    if ctx.is_empty() {
        return Ok(admission);
    }
    ctx.version = ctx.version.saturating_add(1);
    if let AdmitKind::Need { kind, due_at } = kind {
        let last = match kind {
            NeedKind::AfterAnswer => &mut ctx.async_merge,
            NeedKind::Retry => &mut ctx.retry_merge,
        };
        let due = crate::util::ts(due_at);
        let earliest = last.take().map_or(due.clone(), |(_, earlier)| earlier.min(due));
        *last = Some((ctx.version, earliest));
        if observe {
            admission.need = Some((*kind, ctx.version));
        }
    }
    if trace {
        admission.shared_need = before.need.is_some();
        admission.trace_key = Some(
            ctx.trace_key
                .get_or_insert_with(|| format!("{:032x}", rand::random::<u128>()))
                .clone(),
        );
    }
    write_row(tx, p.id, name, attempts, &ctx, &crate::util::ts(&now))?;
    admission.result = if unchanged {
        Admitted::Unchanged
    } else if had {
        Admitted::Merged
    } else {
        room.took(p.id);
        Admitted::Queued
    };
    Ok(admission)
}

/// At start: the approximate depths (README §2 Restarts: rows are durable; nothing else to do).
pub async fn recover(state: &AppState) -> anyhow::Result<()> {
    refresh_depths(state).await.map(|_| ())
}

/// How many times a count of the depths that a move overtook is read again at once.
const REFRESH_TRIES: usize = 3;

/// Counts the depths from the table (module docs); whether a count was applied. A count that a
/// move overtook is read again, at most [`REFRESH_TRIES`] times in all; past that the next
/// refresh corrects them.
pub(crate) async fn refresh_depths(state: &AppState) -> anyhow::Result<bool> {
    for _ in 0..REFRESH_TRIES {
        let moves = state.lookups.queue.depths.lock().map(|d| d.moves).unwrap_or(0);
        let d: HashMap<String, i64> = state
            .db
            .read(|c| {
                let mut st =
                    c.prepare("SELECT provider_id, count(*) FROM lookup_queue GROUP BY provider_id")?;
                let m = st
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                    .collect::<rusqlite::Result<HashMap<_, _>>>()?;
                Ok::<_, anyhow::Error>(m)
            })
            .await?;
        if let Ok(mut depths) = state.lookups.queue.depths.lock()
            && depths.moves == moves
        {
            depths.rows = d;
            return Ok(true);
        }
    }
    Ok(false)
}

/// The dispatcher: hands due rows to the light lane in order (class, then due time), never two
/// jobs for one row, never a held provider's rows.
pub async fn run(state: SharedState) {
    crate::queues::run::<Lookups>(state).await;
}

struct Lookups;

impl ItemQueue for Lookups {
    fn wake(state: &SharedState) -> &Notify {
        &state.lookups.queue.claims.wake
    }
    async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
        turn(state).await
    }
}

/// Drives one production dispatch pass without waiting for other queues.
pub async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
    let now = state.clock.instant();
    let refresh = {
        let mut last = state
            .lookups
            .queue
            .last_refresh
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(30));
        if due {
            *last = Some(now);
        }
        due
    };
    if refresh {
        refresh_depths(state).await?;
    }
    dispatch(state).await
}

/// How often the dispatcher looks again while the wall clock isn't synchronised.
const UNSYNCED_WAIT: Duration = Duration::from_secs(5);

/// How long the dispatcher leaves a provider at its in-flight limit before it looks again. The
/// queue's own calls wake it sooner: each releases its claim when it ends. A slot that another
/// user of the client frees (a sync lookup, a self-test) wakes nothing, so the dispatcher finds
/// it on this look, as the client's own wait for a slot does.
pub const CAPACITY_RECHECK: Duration = Duration::from_secs(1);

/// Whether a provider that isn't `held` (a JSON array of ids) has a row. One index step per
/// provider with rows, so a dispatcher whose providers are all held skips the page query, which
/// would read every due row only to leave them all out.
fn unheld_rows(c: &rusqlite::Connection, held: &str) -> rusqlite::Result<bool> {
    c.prepare_cached(
        "WITH RECURSIVE p(id) AS (
             SELECT min(provider_id) FROM lookup_queue
             UNION ALL
             SELECT (SELECT min(provider_id) FROM lookup_queue WHERE provider_id > p.id)
               FROM p WHERE p.id IS NOT NULL
         )
         SELECT EXISTS (SELECT 1 FROM p WHERE p.id IS NOT NULL
                          AND p.id NOT IN (SELECT value FROM json_each(?1)))",
    )?
    .query_row([held], |r| r.get(0))
}

/// One dispatch pass; returns how long to wait before the next.
async fn dispatch(state: &SharedState) -> anyhow::Result<Duration> {
    // No call before the wall clock is synchronised (module docs, README §2 Clocks).
    if state.shutdown.is_cancelled() || !state.clock.synced() {
        return Ok(UNSYNCED_WAIT);
    }
    if state.scheduler.light.is_full() {
        return Ok(Duration::from_secs(1));
    }
    let now = crate::util::ts(&state.lookups.now());
    // Held providers' rows stay out of the page, so they never crowd out the others'.
    let mut held = Vec::new();
    let mut next_gate = Duration::from_secs(5);
    for provider in state.lookups.model().lookup_providers.keys() {
        use picket_lookup::client::Refusal;
        let wait = match state.lookups.queue_refusal(provider) {
            Some(Refusal::Paused { until } | Refusal::BreakerOpen { until }) => {
                until.saturating_duration_since(tokio::time::Instant::now())
            }
            // A token is due at `retry_in`. A full provider waits for a released claim
            // (CAPACITY_RECHECK).
            Some(Refusal::Limits { retry_in }) => retry_in.unwrap_or(CAPACITY_RECHECK),
            None => continue,
        };
        held.push(provider.clone());
        next_gate = next_gate.min(wait);
    }
    let held_json = serde_json::to_string(&held).unwrap_or_else(|_| "[]".into());
    let any_held = !held.is_empty();
    let (due, next): (Vec<(String, String)>, Option<String>) = state
        .db
        .read(move |c| {
            // Every provider with rows is held: nothing to page until a released claim, a gate's
            // deadline or new work.
            if any_held && !unheld_rows(c, &held_json)? {
                return Ok((Vec::new(), None));
            }
            let mut st = c.prepare_cached(
                "SELECT provider_id, name FROM lookup_queue WHERE next_at <= ?1
                   AND provider_id NOT IN (SELECT value FROM json_each(?2))
                 ORDER BY class, next_at LIMIT 512",
            )?;
            let due = st
                .query_map(params![now, held_json], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let next: Option<String> = c
                .query_row(
                    "SELECT min(next_at) FROM lookup_queue WHERE next_at > ?1",
                    [&now],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            Ok::<_, anyhow::Error>((due, next))
        })
        .await?;
    let q = &state.lookups.queue;
    let mut busy = false;
    for (provider, name) in due {
        if state.shutdown.is_cancelled() {
            break;
        }
        if state.lookups.queue_refusal(&provider).is_some() {
            continue;
        }
        let key = (provider.clone(), name.clone());
        let claim = match q.claims.claim(key.clone(), MAX_DISPATCHED) {
            Ok(claim) => claim,
            Err(Refused::Busy) => continue,
            Err(Refused::Full) => {
                busy = true;
                break;
            }
        };
        let Some(snapshot) = snapshot(state, &provider, &name).await? else {
            continue;
        };
        let st = state.clone();
        let lane = lane_key_of(&provider);
        let spawned = claim.spawn(&state.scheduler.light, &[&lane], move |slot| async move {
            if st.clock.synced()
                && st.lookups.queue_refusal(&key.0).is_none()
                && let Err(e) = process_snapshot(&st, &key.0, &key.1, snapshot, Some(&slot)).await
            {
                tracing::warn!(provider = %key.0, error = %format!("{e:#}"), "a lookup queue item failed");
            }
        });
        if spawned.is_none() {
            busy = true;
            break;
        }
    }
    if busy {
        return Ok(Duration::from_secs(1));
    }
    let wait = next
        .as_deref()
        .and_then(crate::util::parse_ts)
        .map(|t| std::time::Duration::try_from(t - state.lookups.now()).unwrap_or(Duration::ZERO))
        .unwrap_or(Duration::from_secs(5));
    Ok(wait
        .min(next_gate)
        .clamp(Duration::from_millis(20), Duration::from_secs(5)))
}

fn lane_key_of(provider: &str) -> String {
    super::lane_key(provider)
}

/// The backoff before attempt `attempts + 1` (30 s doubling to 1 h, ±20 %).
pub fn backoff(attempts: i64) -> Duration {
    Backoff {
        first: BACKOFF_MIN,
        cap: BACKOFF_MAX,
        jitter: true,
    }
    .delay(u32::try_from(attempts).unwrap_or(0))
}

/// Why a due re-check doesn't call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecheckSkip {
    /// Skipped (allow bundle, forward zone, blocked since, out of scope, not attached).
    Skipped(&'static str),
    /// Over `max_per_day`: dropped.
    Dropped,
}

/// Decides whether a due re-check calls (module docs).
#[expect(
    clippy::too_many_arguments,
    reason = "one re-check: the stores it reads, its provider, its item and the day"
)]
pub fn recheck_decision(
    c: &rusqlite::Connection,
    entries: &crate::entries::Entries,
    model: &Model,
    provider: &str,
    p: &LookupProviderDef,
    name: &str,
    ctx: &ItemCtx,
    today: &str,
) -> crate::entries::Result<Option<RecheckSkip>> {
    // Blocked by the provider (its current generation) since it was answered.
    if let Some(at) = &ctx.answered_at {
        let blocked: Option<i64> = c
            .query_row(
                "SELECT 1 FROM lookup_blocks b JOIN lookup_providers p
                   ON p.id = b.provider_id AND p.cache_generation = b.generation
                 WHERE b.provider_id = ?1 AND b.name = ?2 AND b.obtained_at >= ?3 LIMIT 1",
                params![provider, name, at],
                |r| r.get(0),
            )
            .optional()?;
        if blocked.is_some() {
            return Ok(Some(RecheckSkip::Skipped("blocked_since")));
        }
    }
    let mut why = "not_attached";
    let mut any = false;
    for pid in &ctx.profiles {
        let Some(prof) = model.profiles.get(pid) else {
            continue;
        };
        let Some(att) = prof.edge.lookup_providers.iter().find(|a| a.provider == provider) else {
            continue;
        };
        if super::scope::in_forward_zone(model, prof, name) {
            why = "forward_zone";
            continue;
        }
        if prof
            .edge
            .allow
            .iter()
            .any(|b| super::scope::in_bundle(c, entries, model, b, name).unwrap_or(false))
        {
            why = "allow_bundle";
            continue;
        }
        if !super::scope::in_scope(c, entries, model, p, att, name)? {
            why = "out_of_scope";
            continue;
        }
        any = true;
        break;
    }
    if !any {
        return Ok(Some(RecheckSkip::Skipped(why)));
    }
    let _ = today;
    Ok(None)
}

/// Reserves one re-check call of `today`'s `max_per_day` in the writer (module docs): false when
/// the day's allowance is used up. Without a cap the call is only counted.
pub fn reserve_recheck(
    tx: &Transaction<'_>,
    provider: &str,
    max_per_day: Option<u32>,
    today: &str,
) -> rusqlite::Result<bool> {
    let n: i64 = tx
        .query_row(
            "SELECT count FROM lookup_recheck_days WHERE provider_id = ?1 AND day = ?2",
            params![provider, today],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if max_per_day.is_some_and(|m| n >= i64::from(m)) {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO lookup_recheck_days(provider_id, day, count) VALUES (?1, ?2, 1)
         ON CONFLICT(provider_id, day) DO UPDATE SET count = count + 1",
        params![provider, today],
    )?;
    Ok(true)
}

/// Gives back a reservation of `day` for a re-check whose call doesn't count (module docs: no
/// call made, a rejection, a discarded result).
pub fn release_recheck(tx: &Transaction<'_>, provider: &str, day: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE lookup_recheck_days SET count = max(count - 1, 0) WHERE provider_id = ?1 AND day = ?2",
        params![provider, day],
    )?;
    Ok(())
}

#[derive(Clone)]
struct Snapshot {
    ctx: ItemCtx,
    attempts: i64,
    generation: String,
    claimed_at: String,
}

async fn snapshot(state: &AppState, provider: &str, name: &str) -> anyhow::Result<Option<Snapshot>> {
    let (p, n) = (provider.to_owned(), name.to_owned());
    let lookups = state.lookups.clone();
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let snapshot = claim_in(&tx, &p, &n, crate::util::ts(&lookups.now()))?;
            tx.commit()?;
            Ok(snapshot)
        })
        .await
}

fn claim_in(
    tx: &Transaction<'_>,
    p: &str,
    n: &str,
    claimed_at: String,
) -> rusqlite::Result<Option<Snapshot>> {
    let Some((attempts, mut ctx)) = read_row(tx, p, n)? else {
        return Ok(None);
    };
    // ctx.need contains all work through this claim. Start a fresh minimum for each kind
    // so reconciliation can retain exactly the needs that arrive while this claim runs.
    if ctx.async_merge.is_some() || ctx.retry_merge.is_some() {
        ctx.async_merge = None;
        ctx.retry_merge = None;
        write_row(tx, p, n, attempts, &ctx, &claimed_at)?;
    }
    Ok(Some(Snapshot {
        ctx,
        attempts,
        generation: store::current_generation(tx, p)?.unwrap_or_default(),
        claimed_at,
    }))
}

/// What one attempt did, applied to the row in the writer ([`finish`]).
#[derive(Clone, Debug, Default)]
struct Outcome {
    observed: Option<super::waterfall::Execution>,
    completion: Option<Completion>,
    /// The need due before the attempt began was satisfied (settled, answered or dropped).
    clear_need_due_by: Option<String>,
    /// Deadlines at or before this are met (a call made at or after them) or dropped.
    clear_rechecks_by: Option<String>,
    attempts: Option<i64>,
    retry_at: Option<Option<String>>,
    /// A reload wait can follow a generation change; attempt and provider backoffs cannot.
    reload_wait: bool,
    last_error: Option<Option<String>>,
    /// A re-check reserved a share of this day's `max_per_day` but its call doesn't count: give
    /// it back.
    release_recheck: Option<String>,
}

impl Outcome {
    fn reload(now: Timestamp) -> Self {
        Self {
            retry_at: Some(Some(crate::util::ts(&(now + jiff::SignedDuration::from_secs(1))))),
            reload_wait: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct NeedCoverage {
    through: u64,
    same_kind: Option<NeedKind>,
}
impl NeedCoverage {
    pub(super) fn covers(self, kind: NeedKind, version: u64) -> bool {
        version <= self.through || self.same_kind == Some(kind)
    }
}

/// The writer publishes this receipt set only after the row and its effects commit.
struct AppliedClaim {
    timing: Option<super::waterfall::Covered>,
    completion: Completion,
    need: Option<NeedCoverage>,
    cleared: Vec<String>,
    gone: bool,
}

impl AppliedClaim {
    fn take_timing(
        &mut self,
        snapshot: &Snapshot,
        outcome: &Outcome,
        clock: &crate::clock::Clock,
    ) -> Option<super::waterfall::Terminal> {
        self.timing.take().map(|covered| {
            super::waterfall::Terminal::new(
                covered,
                &snapshot.generation,
                self.completion,
                outcome.observed,
                snapshot.attempts,
                clock,
            )
        })
    }

    fn publish(
        self,
        obsolete: Vec<((String, String), u64)>,
        queue: &QueueState,
        key: (String, String),
        generation: &str,
    ) {
        queue.receipts.supersede(obsolete);
        queue
            .receipts
            .applied(&key, generation, self.need, &self.cleared, self.completion);
        if self.gone {
            queue.bump(&key.0, -1);
        }
    }
}

fn apply_in(
    tx: &Transaction<'_>,
    p: &str,
    n: &str,
    snapshot: &Snapshot,
    o: &Outcome,
    now: &str,
    clock: &crate::clock::Clock,
) -> anyhow::Result<AppliedClaim> {
    if let Some(day) = &o.release_recheck {
        release_recheck(tx, p, day)?;
    }
    let current = store::current_generation(tx, p)?;
    let superseded = AppliedClaim {
        timing: None,
        completion: Completion::Superseded,
        need: None,
        cleared: vec![],
        gone: false,
    };
    let Some((attempts, mut ctx)) = read_row(tx, p, n)? else {
        return Ok(superseded);
    };
    if current.as_ref() != Some(&snapshot.generation) {
        // Only a configuration reload wait follows the provider into its next generation.
        if o.reload_wait
            && current.is_some()
            && clock.synced()
            && let Some(Some(at)) = &o.retry_at
            && ctx.retry_at.as_ref().is_none_or(|old| old < at)
        {
            ctx.retry_at = Some(at.clone());
            write_row(tx, p, n, attempts, &ctx, now)?;
        }
        return Ok(superseded);
    }
    let completion = o.completion.unwrap_or(Completion::Done);
    let need = snapshot
        .ctx
        .need
        .as_ref()
        .filter(|old| {
            o.clear_need_due_by
                .as_ref()
                .is_some_and(|by| old.due_at <= *by && old.due_at <= snapshot.claimed_at)
        })
        .map(|old| NeedCoverage {
            through: snapshot.ctx.version,
            same_kind: (completion == Completion::Done).then_some(old.kind),
        });
    if let Some(coverage) = need {
        ctx.clear_covered_need(coverage);
    }
    let mut cleared = Vec::new();
    if let Some(by) = &o.clear_rechecks_by {
        ctx.rechecks.retain(|d| {
            if d <= by && *d <= snapshot.claimed_at && snapshot.ctx.rechecks.binary_search(d).is_ok() {
                cleared.push(d.clone());
                false
            } else {
                true
            }
        });
        if ctx.rechecks.is_empty() {
            ctx.answered_at = None;
        }
    }
    if let Some(r) = o.retry_at.clone() {
        ctx.retry_at = r;
    }
    if let Some(e) = o.last_error.clone() {
        ctx.last_error = e;
    }
    let attempts = o.attempts.unwrap_or(attempts);
    let timing = need.and_then(|coverage| {
        let work = ctx.trace_key.take()?;
        let through = if coverage.same_kind == Some(NeedKind::AfterAnswer) {
            ctx.version
        } else {
            coverage.through
        };
        let after = ctx.trace_through.take().unwrap_or(0);
        if ctx.need.is_some() {
            ctx.trace_key = Some(work.clone());
            ctx.trace_through = Some(through);
        }
        Some(super::waterfall::Covered { work, after, through })
    });
    let gone = ctx.is_empty();
    write_row(tx, p, n, attempts, &ctx, now)?;
    if let Completion::Dropped(reason) = completion
        && (need.is_some() || !cleared.is_empty())
    {
        crate::metrics::outbox::queue_in(tx, &[reason.metric("lookup", clock.now(), 1.0)], clock)?;
    }
    Ok(AppliedClaim {
        timing,
        completion,
        need,
        cleared,
        gone,
    })
}

async fn finish(
    state: &AppState,
    provider: &str,
    name: &str,
    snapshot: &Snapshot,
    o: Outcome,
) -> anyhow::Result<()> {
    let dropped = matches!(o.completion, Some(Completion::Dropped(_)));
    let key = (provider.to_owned(), name.to_owned());
    let now = crate::util::ts(&state.lookups.now());
    let snapshot = snapshot.clone();
    let clock = state.clock.clone();
    let lookups = state.lookups.clone();
    let timing = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut applied = apply_in(&tx, &key.0, &key.1, &snapshot, &o, &now, &clock)?;
            let obsolete = lookups.queue.receipts.obsolete(&tx, Some(&key))?;
            tx.commit()?;
            let timing = applied.take_timing(&snapshot, &o, &clock);
            applied.publish(obsolete, &lookups.queue, key, &snapshot.generation);
            Ok::<_, anyhow::Error>(timing)
        })
        .await?;
    if dropped {
        crate::metrics::outbox::flush_committed(state).await;
    }
    if let Some(timing) = timing {
        timing.enqueue(state);
    }
    Ok(())
}

fn count(
    state: &AppState,
    items: &mut Vec<(String, crate::metrics::Labels, i64, f64)>,
    name: &str,
    l: &[(&str, &str)],
) {
    let _ = state;
    items.push((
        name.to_string(),
        crate::metrics::labels("", l),
        crate::util::now().as_millisecond(),
        1.0,
    ));
}

/// Works one row (module docs).
pub async fn process(state: &AppState, provider: &str, name: &str) -> anyhow::Result<()> {
    let Ok(_claim) = state
        .lookups
        .queue
        .claims
        .claim((provider.to_owned(), name.to_owned()), MAX_DISPATCHED)
    else {
        return Ok(());
    };
    let Some(snapshot) = snapshot(state, provider, name).await? else {
        return Ok(());
    };
    process_snapshot(state, provider, name, snapshot, None).await
}

/// A provider call can already have used its daily allowance. Keep the claim and its
/// captured result across a storage rollback, releasing the scheduler slots during backoff.
async fn retry_commit<T, F>(
    state: &AppState,
    slot: Option<&crate::scheduler::LightSlot>,
    write: impl Fn() -> F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    let mut delay = Duration::from_millis(100);
    loop {
        let error = match write().await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        tracing::warn!(%error, "retrying lookup reconciliation after a storage failure");
        let deadline = state.clock.instant() + delay;
        let wait = async {
            #[cfg(feature = "testkit")]
            state
                .analysis
                .paused_at(crate::logs::analysis::FailPoint::LookupCommitRetry)
                .await;
            state.clock.sleep_until(deadline).await;
        };
        let wait = async {
            if let Some(slot) = slot {
                slot.released(wait).await;
            } else {
                wait.await;
            }
        };
        tokio::select! {
            _ = state.shutdown.cancelled() => return Err(error),
            () = wait => {}
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

async fn process_snapshot(
    state: &AppState,
    provider: &str,
    name: &str,
    snapshot: Snapshot,
    slot: Option<&crate::scheduler::LightSlot>,
) -> anyhow::Result<()> {
    let model = state.lookups.model();
    // Every decision below reads the wall clock (README §2 Clocks): the row waits, unchanged,
    // and the dispatcher hands out nothing until the clock is synchronised.
    if !state.clock.synced() {
        return Ok(());
    }
    let now = state.lookups.now();
    let now_s = crate::util::ts(&now);
    let attempts = snapshot.attempts;
    let ctx = &snapshot.ctx;
    // SQLite can commit a provider change before the new client is installed. Leave its
    // work and retry budget intact, and persist the delay before releasing the claim.
    let runtime = model
        .lookup_providers
        .get(provider)
        .cloned()
        .zip(state.lookups.client(provider));
    let Some((p, client)) = runtime.filter(|(p, _)| snapshot.generation == p.cache_generation) else {
        return finish(state, provider, name, &snapshot, Outcome::reload(now)).await;
    };
    if ctx.retry_at.as_ref().is_some_and(|r| *r > now_s) {
        return Ok(());
    }
    let mut metrics = Vec::new();
    // Work due longer ago than the log retention window is dropped and counted, once the wall
    // clock can say so (README §2 Clocks).
    let window = state.settings().retention.query_logs.as_duration();
    let old = crate::queues::expiry_cutoff(now, window);
    let synced = state.clock.synced();
    let stale_need = synced && ctx.need.as_ref().is_some_and(|n| n.due_at < old);
    let stale_re = synced && ctx.rechecks.iter().any(|d| *d < old);
    if stale_need || stale_re {
        if stale_need {
            count(
                state,
                &mut metrics,
                "lookup_dropped",
                &[("provider", provider), ("reason", "too_old")],
            );
        }
        if stale_re {
            count(
                state,
                &mut metrics,
                "rechecks",
                &[("provider", provider), ("result", "dropped")],
            );
        }
        state.metrics.count(&state.metrics_db, metrics).await;
        return finish(
            state,
            provider,
            name,
            &snapshot,
            Outcome {
                completion: Some(Completion::Dropped(DropReason::TooOld)),
                clear_need_due_by: stale_need.then(|| old.clone()),
                clear_rechecks_by: stale_re.then(|| old.clone()),
                ..Outcome::default()
            },
        )
        .await;
    }
    let need_due = ctx
        .need
        .as_ref()
        .filter(|n| n.due_at <= snapshot.claimed_at)
        .cloned();
    let re_due = ctx.rechecks.first().is_some_and(|d| *d <= snapshot.claimed_at);
    if need_due.is_none() && !re_due {
        return finish(state, provider, name, &snapshot, Outcome::default()).await;
    }
    let cache = p.settings.cache;
    let today = crate::util::day_key(&now);
    let mut recheck = false;
    // A share of today's max_per_day reserved for this re-check (given back if no call is made).
    let mut reserved: Option<String> = None;
    if re_due {
        let (m2, pid, nm, c2, p2, t2) = (
            model.clone(),
            provider.to_string(),
            name.to_string(),
            ctx.clone(),
            p.clone(),
            today.clone(),
        );
        let entries = state.entries.clone();
        let skip = state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(recheck_decision(c, &entries, &m2, &pid, &p2, &nm, &c2, &t2)?)
            })
            .await?;
        let skip = match skip {
            Some(s) => Some(s),
            None => {
                // Reserve the call's share of max_per_day before making it (core.md §7).
                let (pid, t2, max) = (
                    provider.to_string(),
                    today.clone(),
                    p.settings.recheck.max_per_day,
                );
                let ok = state
                    .db
                    .write(move |c| {
                        let tx = c.transaction()?;
                        let ok = reserve_recheck(&tx, &pid, max, &t2)?;
                        tx.commit()?;
                        Ok::<_, anyhow::Error>(ok)
                    })
                    .await?;
                if ok {
                    reserved = Some(today.clone());
                    None
                } else {
                    Some(RecheckSkip::Dropped)
                }
            }
        };
        match skip {
            None => recheck = true,
            Some(s) => {
                let result = match s {
                    RecheckSkip::Skipped(_) => "skipped",
                    RecheckSkip::Dropped => "dropped",
                };
                count(
                    state,
                    &mut metrics,
                    "rechecks",
                    &[("provider", provider), ("result", result)],
                );
                state
                    .metrics
                    .count(&state.metrics_db, std::mem::take(&mut metrics))
                    .await;
                finish(
                    state,
                    provider,
                    name,
                    &snapshot,
                    Outcome {
                        completion: Some(match s {
                            RecheckSkip::Skipped("not_attached") => Completion::Superseded,
                            RecheckSkip::Skipped(_) => Completion::Dropped(DropReason::NoLongerApplies),
                            RecheckSkip::Dropped => Completion::Dropped(DropReason::DailyLimit),
                        }),
                        clear_rechecks_by: Some(now_s.clone()),
                        ..Outcome::default()
                    },
                )
                .await?;
                if need_due.is_none() {
                    return Ok(());
                }
            }
        }
    }
    if !recheck && let Some(need) = &need_due {
        // Checked again before every attempt: a live entry of the provider's current generation
        // settles the need without a call; a name no asking profile's attachment (or the
        // provider) has in scope any more, or a provider no asking profile attaches, gets none.
        let (pid, nm, m2, p2, profiles) = (
            provider.to_string(),
            name.to_string(),
            model.clone(),
            p.clone(),
            ctx.profiles.clone(),
        );
        let entries = state.entries.clone();
        let (live, skip) = state
            .db
            .read(move |c| {
                let Some(generation) = store::current_generation(c, &pid)? else {
                    return Ok::<_, anyhow::Error>((None, None));
                };
                let pv = ProviderView {
                    id: &pid,
                    generation: &generation,
                    cache: &cache,
                };
                if let Some((v, _)) = store::live_entry(c, &pv, &nm, now)? {
                    return Ok((Some(super::waterfall::cached(v)), None));
                }
                Ok((
                    None,
                    super::scope::call_skip(c, &entries, &m2, &pid, &p2, &profiles, &nm)?,
                ))
            })
            .await?;
        if let Some(status) = live.or(skip) {
            if let Some(why) = skip {
                tracing::debug!(provider, why, kind = ?need.kind, "a queued lookup makes no call");
                count(
                    state,
                    &mut metrics,
                    "lookup_dropped",
                    &[("provider", provider), ("reason", why)],
                );
                state.metrics.count(&state.metrics_db, metrics).await;
            }
            return finish(
                state,
                provider,
                name,
                &snapshot,
                Outcome {
                    observed: Some(super::waterfall::Execution::settled(status)),
                    completion: skip.map(|why| {
                        if why == "not_attached" {
                            Completion::Superseded
                        } else {
                            Completion::Dropped(DropReason::NoLongerApplies)
                        }
                    }),
                    clear_need_due_by: Some(now_s.clone()),
                    ..Outcome::default()
                },
            )
            .await;
        }
    }
    #[cfg(feature = "testkit")]
    if reserved.is_some() {
        state
            .analysis
            .paused_at(crate::logs::analysis::FailPoint::LookupReserved)
            .await;
    }
    // A client still on an older generation than the provider's row (a flush or save whose
    // reload is pending) would make a call whose result is never used: wait for the reload.
    let row_gen = retry_commit(state, slot, || {
        let pid = provider.to_string();
        state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::current_generation(c, &pid)?))
    })
    .await?;
    let moved = row_gen.as_deref() != Some(snapshot.generation.as_str())
        || client.generation().as_ref() != snapshot.generation.as_str();
    if moved || !state.clock.synced() {
        // No call used this reservation. Keep its refund with the claim until it commits.
        let mut outcome = if moved && state.clock.synced() {
            Outcome::reload(now)
        } else {
            Outcome::default()
        };
        outcome.release_recheck = reserved;
        return retry_commit(state, slot, || {
            finish(state, provider, name, &snapshot, outcome.clone())
        })
        .await;
    }
    // The call: at most one (a generation that moves on during it ends the lookup), so the
    // reservation above stands for exactly this call. A re-check always calls and its result
    // replaces the entry.
    let call_start = crate::util::ts(&state.lookups.now());
    let started = super::waterfall::tick();
    let out = client
        .lookup_queued_for_generation(name, recheck, &snapshot.generation)
        .await;
    let observed = super::waterfall::Execution::from_result(started, &out);
    let generation = out.generation.to_string();
    let now = state.lookups.now();
    // Read after the lookup: a deadline from a clock that lost its synchronisation during it is
    // never written (module docs, Clocks).
    let synced = state.clock.synced();
    let mut o = Outcome::default();
    // The reservation is kept only for a call the provider answered (made, not rejected) whose
    // result isn't discarded (module docs).
    let mut keep_reservation = false;
    let mut applied_with_verdict = false;
    o.observed = observed;
    match out.result {
        AsyncResult::Answer {
            verdict,
            obtained_at,
            detail,
            storable,
            ..
        } => {
            count(state, &mut metrics, "lookup_calls", &[("provider", provider)]);
            let v = match &verdict {
                picket_lookup::StoredVerdict::Block { .. } => picket_bundle::verdict::VerdictKind::Block,
                picket_lookup::StoredVerdict::Clean => picket_bundle::verdict::VerdictKind::Clean,
                picket_lookup::StoredVerdict::Unknown => picket_bundle::verdict::VerdictKind::Unknown,
            };
            count(
                state,
                &mut metrics,
                "lookup_verdicts",
                &[("provider", provider), ("result", store::verdict_text(v))],
            );
            // Discarded: the call spanned a generation change, or the clock lost its
            // synchronisation during it (its `obtained_at` can't be trusted).
            let mut discarded = false;
            if storable {
                let (score, reason) = match &verdict {
                    picket_lookup::StoredVerdict::Block { score, reason } => {
                        (*score, Some(reason.to_string()))
                    }
                    _ => (None, None),
                };
                let (pid, nm) = (provider.to_string(), name.to_string());
                let detail = detail.map(|d| (*d).clone());
                let block_window = state.settings().retention.lookup_blocks.as_duration();
                let obtained_at = obtained_at.min(crate::util::now());
                let (me, m2) = (state.alerts.clone(), model.clone());
                let query_window = state.settings().retention.query_logs.as_duration();
                let answer_claim = snapshot.clone();
                let decision_clock = state.clock.clone();
                let lookups = state.lookups.clone();
                let answered_at = call_start.clone();
                let refund = reserved.clone();
                let write_answer = move |c: &mut rusqlite::Connection| {
                    let tx = c.transaction()?;
                    let pv = ProviderView {
                        id: &pid,
                        generation: &generation,
                        cache: &cache,
                    };
                    // Both the original answer time and this write's clock must be trusted.
                    let clock = store::RecordClock::now(synced && decision_clock.synced(), block_window);
                    let r = store::record(
                        &tx,
                        &pv,
                        &store::Incoming {
                            name: &nm,
                            verdict: v,
                            score,
                            reason: reason.as_deref(),
                            detail: detail.as_ref(),
                            obtained_at: obtained_at.min(clock.now),
                            generation: &generation,
                            source: store::Source::Core,
                        },
                        &clock,
                    )?;
                    // The name's answers no query record holds (`super::answered`): no Block
                    // scan finds them, so the Block raises for them here.
                    let mut ch = crate::alerts::Changes::default();
                    let made_rule = if r.new_block {
                        let since = crate::util::ts(&crate::util::window_start(clock.now, query_window));
                        super::answered::raise_unrecorded_in(&tx, &me, &m2, &pid, &nm, &since, &mut ch)?
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    let done = if r.wrong_generation || r.unsynced {
                        let mut outcome = if r.wrong_generation && decision_clock.synced() {
                            Outcome::reload(lookups.now())
                        } else {
                            Outcome::default()
                        };
                        outcome.release_recheck = refund;
                        outcome
                    } else {
                        Outcome {
                            observed,
                            clear_need_due_by: Some(answered_at.clone()),
                            clear_rechecks_by: recheck.then_some(answered_at),
                            attempts: Some(0),
                            retry_at: Some(None),
                            last_error: Some(None),
                            ..Outcome::default()
                        }
                    };
                    let mut applied = apply_in(
                        &tx,
                        &pid,
                        &nm,
                        &answer_claim,
                        &done,
                        &crate::util::ts(&lookups.now()),
                        &decision_clock,
                    )?;
                    let key = (pid, nm);
                    let obsolete = lookups.queue.receipts.obsolete(&tx, Some(&key))?;
                    tx.commit()?;
                    let timing = applied.take_timing(&answer_claim, &done, &decision_clock);
                    applied.publish(obsolete, &lookups.queue, key, &answer_claim.generation);
                    me.committed(&ch);
                    Ok::<_, anyhow::Error>(Some((r, ch, made_rule, timing)))
                };
                let committed = retry_commit(state, slot, || state.db.write(write_answer.clone())).await?;
                let Some((rec, ch, made_rule, timing)) = committed else {
                    return Ok(());
                };
                applied_with_verdict = true;
                state.alerts.announce(ch);
                if made_rule {
                    crate::logs::evidence::wake_backfills(state);
                }
                if rec.new_block {
                    state.lookups.blocks_wake.notify_one();
                }
                if rec.changed && v == picket_bundle::verdict::VerdictKind::Block {
                    state.lookups.sets.block_recorded(provider);
                }
                if let Some(timing) = timing {
                    timing.enqueue(state);
                }
                discarded = rec.wrong_generation || rec.unsynced;
                if rec.unsynced {
                    #[cfg(feature = "testkit")]
                    state
                        .analysis
                        .paused_at(crate::logs::analysis::FailPoint::LookupDiscarded)
                        .await;
                    // The row stays due: the dispatcher calls again once the clock is
                    // synchronised (no wall-clock retry time is written).
                    tracing::debug!(
                        provider,
                        "a lookup result on an unsynchronised clock is discarded"
                    );
                }
            }
            if !discarded {
                keep_reservation = true;
                if recheck {
                    count(
                        state,
                        &mut metrics,
                        "rechecks",
                        &[("provider", provider), ("result", "run")],
                    );
                    if v == picket_bundle::verdict::VerdictKind::Block {
                        count(state, &mut metrics, "recheck_blocks", &[("provider", provider)]);
                    }
                }
                o.clear_need_due_by = Some(call_start.clone());
                if recheck {
                    o.clear_rechecks_by = Some(call_start.clone());
                }
                o.attempts = Some(0);
                o.retry_at = Some(None);
                o.last_error = Some(None);
            }
        }
        AsyncResult::GenerationMoved { called } => {
            // The generation moved on during the lookup: whatever it got is never used
            // (providers.md §4). The work stays; the next attempt calls under the new generation
            // with a reservation of its own. No attempt is used.
            if called {
                count(state, &mut metrics, "lookup_calls", &[("provider", provider)]);
            }
            o = Outcome::reload(now);
        }
        AsyncResult::Cached { .. } | AsyncResult::NameCheck => {
            // Unknown without a call (a name the module may not see), or a cache tier core
            // doesn't plug in: nothing to store, nothing left to do.
            o.clear_need_due_by = Some(call_start.clone());
            if recheck {
                o.clear_rechecks_by = Some(call_start.clone());
            }
        }
        AsyncResult::Error {
            kind,
            message,
            timed_out,
        } => {
            // Made and not rejected: it counts against max_per_day.
            keep_reservation = true;
            count(state, &mut metrics, "lookup_calls", &[("provider", provider)]);
            if timed_out {
                count(state, &mut metrics, "lookup_timeouts", &[("provider", provider)]);
            } else {
                count(state, &mut metrics, "lookup_errors", &[("provider", provider)]);
            }
            let _ = kind == ErrorKind::Failed;
            if let Ok(n) = crate::queues::RetryBudget(i64::from(p.settings.after_answer_max_attempts))
                .after_failure(attempts)
            {
                o.attempts = Some(n);
                let d =
                    jiff::SignedDuration::try_from(backoff(n)).unwrap_or(jiff::SignedDuration::from_secs(30));
                o.retry_at = Some(Some(crate::util::ts(&(now + d))));
            } else {
                o.completion = Some(Completion::Dropped(DropReason::Attempts));
                count(
                    state,
                    &mut metrics,
                    "lookup_dropped",
                    &[("provider", provider), ("reason", "attempts")],
                );
                if recheck {
                    count(
                        state,
                        &mut metrics,
                        "rechecks",
                        &[("provider", provider), ("result", "dropped")],
                    );
                }
                o.clear_need_due_by = Some(call_start.clone());
                if recheck {
                    o.clear_rechecks_by = Some(call_start.clone());
                }
                o.attempts = Some(0);
                o.retry_at = Some(None);
            }
            o.last_error = Some(Some(crate::util::sanitize_for_message(&message, 300)));
        }
        AsyncResult::Rejected { retry_after } => {
            // Not a failure: the provider is paused; the item waits. The call was made but
            // rejected: it doesn't count against max_per_day.
            count(state, &mut metrics, "lookup_calls", &[("provider", provider)]);
            count(state, &mut metrics, "lookup_rejected", &[("provider", provider)]);
            let d = retry_after
                .unwrap_or(picket_lookup::client::FIRST_PAUSE)
                .min(picket_lookup::client::MAX_PAUSE);
            let until =
                now + jiff::SignedDuration::try_from(d).unwrap_or(jiff::SignedDuration::from_secs(60));
            o.retry_at = Some(Some(crate::util::ts(&until)));
        }
        AsyncResult::Paused { until } | AsyncResult::BreakerOpen { until } => {
            let d = until.saturating_duration_since(tokio::time::Instant::now());
            let wall = now + jiff::SignedDuration::try_from(d).unwrap_or_default();
            o.retry_at = Some(Some(crate::util::ts(&wall)));
        }
        AsyncResult::WaitingForCapacity {
            retry_in: Some(delay),
        } => {
            // No call started. Holding the provider back before paging also leaves room
            // for other providers. In-flight slot completion wakes the dispatcher.
            let next = now + jiff::SignedDuration::try_from(delay).unwrap_or_default();
            o.retry_at = Some(Some(crate::util::ts(&next)));
        }
        // The live client slot gates dispatch. A finishing claim wakes it immediately.
        AsyncResult::WaitingForCapacity { retry_in: None } => {}
        AsyncResult::LimitsExhausted => {
            o.retry_at = Some(Some(crate::util::ts(&(now + jiff::SignedDuration::from_secs(1)))));
        }
        AsyncResult::ClockUnsynced => {
            // No call: the clock lost its synchronisation while the lookup waited for a slot or
            // a token. The row waits, unchanged, for a synchronised clock (module docs).
            tracing::debug!(
                provider,
                "a queued lookup makes no call on an unsynchronised clock"
            );
        }
        AsyncResult::Cancelled => {}
    }
    if !synced && matches!(o.retry_at, Some(Some(_))) {
        // The clock lost its synchronisation during the lookup: no deadline read from it is
        // written; the row stays due for once the clock is synchronised (module docs, Clocks).
        o.retry_at = None;
    }
    if !keep_reservation {
        o.release_recheck = reserved;
    }
    state.metrics.count(&state.metrics_db, metrics).await;
    if applied_with_verdict {
        Ok(())
    } else {
        retry_commit(state, slot, || {
            finish(state, provider, name, &snapshot, o.clone())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::edge_config::VerdictCacheSettings;

    fn db() -> (tempfile::TempDir, rusqlite::Connection) {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let c = crate::db::open_connection(&opts, 1024).unwrap();
        (d, c)
    }

    fn t(s: i64) -> Timestamp {
        Timestamp::new(1_763_700_000 + s, 0).unwrap()
    }

    /// core.md §7 Queue: a live entry settles a need at admission; needs and re-checks merge into
    /// one row per (provider, name); a retry outranks an async attachment and keeps the earlier
    /// due time; later answers add no deadlines until the last pending one has passed; a full
    /// share drops new rows only.
    #[test]
    fn admission_dedups_settles_and_keeps_deadlines() {
        let (_d, mut c) = db();
        let cache = VerdictCacheSettings::default();
        let pv = ProviderView {
            id: "q9",
            generation: "b71e4d09a2c63f58",
            cache: &cache,
        };
        let now = t(0);
        let mut room = Room::default();
        let mut full = Room {
            shares: std::collections::BTreeMap::from([("q9".to_string(), MAX_PER_PROVIDER)]),
            total: MAX_PER_PROVIDER,
        };
        let tx = c.transaction().unwrap();
        // Async attachment, then a retry: one row, retry class, the earlier due time.
        let a = admit(
            &tx,
            &pv,
            "x.example",
            &AdmitKind::Need {
                kind: NeedKind::AfterAnswer,
                due_at: t(0),
            },
            Some("kids"),
            Some("e1/10.0.0.2"),
            &mut room,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Queued);
        let a = admit(
            &tx,
            &pv,
            "x.example",
            &AdmitKind::Need {
                kind: NeedKind::Retry,
                due_at: t(15),
            },
            Some("adults"),
            None,
            &mut room,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Merged);
        let (reason, class, next): (String, i64, String) = tx
            .query_row(
                "SELECT reason, class, next_at FROM lookup_queue WHERE name = 'x.example'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((reason.as_str(), class), ("retry", 0));
        assert_eq!(next, crate::util::ts(&t(0)));
        // Re-checks: deadlines from the first answer; a later answer before the last deadline
        // adds none; one after it adds new ones.
        let dl = vec![t(86_400), t(172_800)];
        let a = admit(
            &tx,
            &pv,
            "y.example",
            &AdmitKind::Recheck {
                answered_at: t(0),
                deadlines: dl.clone(),
            },
            Some("kids"),
            None,
            &mut room,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Queued);
        let a = admit(
            &tx,
            &pv,
            "y.example",
            &AdmitKind::Recheck {
                answered_at: t(3600),
                deadlines: vec![t(90_000), t(176_400)],
            },
            Some("kids"),
            None,
            &mut room,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Unchanged);
        let (_, ctx) = read_row(&tx, "q9", "y.example").unwrap().unwrap();
        assert_eq!(ctx.rechecks, dl.iter().map(crate::util::ts).collect::<Vec<_>>());
        assert_eq!(ctx.answered_at, Some(crate::util::ts(&t(0))));
        let a = admit(
            &tx,
            &pv,
            "y.example",
            &AdmitKind::Recheck {
                answered_at: t(172_801),
                deadlines: vec![t(259_201)],
            },
            None,
            None,
            &mut room,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Merged);
        // A live verdict settles a need without a row.
        tx.execute(
            "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source)
             VALUES ('q9', 'z.example', 'clean', ?1, 'b71e4d09a2c63f58', 'edge-1')",
            [crate::util::ts(&now)],
        )
        .unwrap();
        let a = admit(
            &tx,
            &pv,
            "z.example",
            &AdmitKind::Need {
                kind: NeedKind::Retry,
                due_at: t(15),
            },
            None,
            None,
            &mut room,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Settled);
        // A full share drops a new row, but still merges into an existing one.
        let a = admit(
            &tx,
            &pv,
            "new.example",
            &AdmitKind::Need {
                kind: NeedKind::AfterAnswer,
                due_at: t(0),
            },
            None,
            None,
            &mut full,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Full);
        let a = admit(
            &tx,
            &pv,
            "y.example",
            &AdmitKind::Need {
                kind: NeedKind::AfterAnswer,
                due_at: t(0),
            },
            None,
            None,
            &mut full,
            now,
        )
        .unwrap();
        assert_eq!(a, Admitted::Merged);
        tx.commit().unwrap();
    }

    /// A batch counts the rows it adds against what is left of the provider's share and of
    /// the whole queue (#178): starting one row short of a cap, it adds one row, and every later
    /// new name is dropped while names already queued still merge.
    #[test]
    fn a_batch_counts_its_new_rows_against_both_caps() {
        let (_d, mut c) = db();
        let cache = VerdictCacheSettings::default();
        let view = |id| ProviderView {
            id,
            generation: "b71e4d09a2c63f58",
            cache: &cache,
        };
        let need = AdmitKind::Need {
            kind: NeedKind::AfterAnswer,
            due_at: t(0),
        };
        let tx = c.transaction().unwrap();
        // The provider's share: one row left.
        let mut room = Room {
            shares: std::collections::BTreeMap::from([("q9".to_string(), MAX_PER_PROVIDER - 1)]),
            total: MAX_PER_PROVIDER - 1,
        };
        let got: Vec<Admitted> = ["a.example", "b.example", "c.example", "a.example"]
            .iter()
            .map(|n| admit(&tx, &view("q9"), n, &need, Some("kids"), None, &mut room, t(0)).unwrap())
            .collect();
        assert_eq!(
            got,
            [
                Admitted::Queued,
                Admitted::Full,
                Admitted::Full,
                Admitted::Unchanged
            ]
        );
        // Another provider still has its share while the total has room.
        assert_eq!(
            admit(
                &tx,
                &view("other"),
                "a.example",
                &need,
                None,
                None,
                &mut room,
                t(0)
            )
            .unwrap(),
            Admitted::Queued
        );
        // The whole queue: one row left, across providers.
        let mut room = Room {
            shares: std::collections::BTreeMap::from([("big".to_string(), MAX_TOTAL - 1)]),
            total: MAX_TOTAL - 1,
        };
        assert_eq!(
            admit(&tx, &view("q9"), "d.example", &need, None, None, &mut room, t(0)).unwrap(),
            Admitted::Queued
        );
        assert_eq!(
            admit(
                &tx,
                &view("other"),
                "d.example",
                &need,
                None,
                None,
                &mut room,
                t(0)
            )
            .unwrap(),
            Admitted::Full
        );
        // Merging into an existing row needs no room.
        let recheck = AdmitKind::Recheck {
            answered_at: t(0),
            deadlines: vec![t(86_400)],
        };
        assert_eq!(
            admit(
                &tx,
                &view("q9"),
                "d.example",
                &recheck,
                None,
                None,
                &mut room,
                t(0)
            )
            .unwrap(),
            Admitted::Merged
        );
        let rows: i64 = tx
            .query_row("SELECT count(*) FROM lookup_queue", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 3);
        tx.commit().unwrap();
    }

    #[test]
    fn schedule_orders_needs_before_rechecks_and_honours_backoff() {
        let mut ctx = ItemCtx {
            rechecks: vec![crate::util::ts(&t(100))],
            ..ItemCtx::default()
        };
        assert_eq!(ctx.schedule().unwrap().2, "recheck");
        ctx.need = Some(Need {
            kind: NeedKind::AfterAnswer,
            due_at: crate::util::ts(&t(50)),
        });
        assert_eq!(
            ctx.schedule().unwrap(),
            (crate::util::ts(&t(50)), 1, "after_answer")
        );
        ctx.retry_at = Some(crate::util::ts(&t(500)));
        assert_eq!(ctx.schedule().unwrap().0, crate::util::ts(&t(500)));
        ctx.need = None;
        ctx.rechecks.clear();
        assert!(ctx.schedule().is_none());
    }

    /// The dispatcher's skip: a provider that isn't held has rows, read without paging.
    #[test]
    fn unheld_rows_looks_past_held_providers() {
        let (_dir, mut db) = db();
        assert!(!unheld_rows(&db, r#"["q9"]"#).unwrap(), "an empty queue");
        let now = crate::util::ts(&t(0));
        let ctx = ItemCtx {
            need: Some(Need {
                kind: NeedKind::AfterAnswer,
                due_at: now.clone(),
            }),
            ..ItemCtx::default()
        };
        let tx = db.transaction().unwrap();
        for (provider, name) in [("q8", "a.example"), ("q9", "b.example"), ("q9", "c.example")] {
            write_row(&tx, provider, name, 0, &ctx, &now).unwrap();
        }
        tx.commit().unwrap();
        assert!(unheld_rows(&db, "[]").unwrap());
        assert!(unheld_rows(&db, r#"["q9"]"#).unwrap());
        assert!(unheld_rows(&db, r#"["q8"]"#).unwrap());
        assert!(!unheld_rows(&db, r#"["q8","q9"]"#).unwrap());
    }

    #[test]
    fn stale_generation_applies_only_the_reload_delay() {
        let (_dir, mut db) = db();
        crate::lookups::store::tests::provider(&db, "q9", "new");
        let tx = db.transaction().unwrap();
        let now = crate::util::ts(&t(0));
        let retry = crate::util::ts(&t(1));
        let ctx = ItemCtx {
            need: Some(Need {
                kind: NeedKind::Retry,
                due_at: now.clone(),
            }),
            ..Default::default()
        };
        write_row(&tx, "q9", "stale.example", 2, &ctx, &now).unwrap();
        let snapshot = Snapshot {
            ctx: ctx.clone(),
            attempts: 0,
            generation: "old".into(),
            claimed_at: now.clone(),
        };
        let clock = crate::clock::Clock::default();
        clock.pin(true);
        apply_in(
            &tx,
            "q9",
            "stale.example",
            &snapshot,
            &Outcome {
                attempts: Some(3),
                retry_at: Some(Some(crate::util::ts(&t(300)))),
                ..Default::default()
            },
            &now,
            &clock,
        )
        .unwrap();
        let (attempts, row) = read_row(&tx, "q9", "stale.example").unwrap().unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(row.retry_at, None);
        let applied = apply_in(
            &tx,
            "q9",
            "stale.example",
            &snapshot,
            &Outcome {
                clear_need_due_by: Some(now.clone()),
                attempts: Some(0),
                ..Outcome::reload(t(0))
            },
            &now,
            &clock,
        )
        .unwrap();
        assert_eq!(applied.completion, Completion::Superseded);
        let (attempts, row) = read_row(&tx, "q9", "stale.example").unwrap().unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(row.need, ctx.need);
        assert_eq!(row.schedule().unwrap().0, retry);
    }

    #[test]
    fn a_claim_keeps_a_different_need_and_only_shares_success_with_its_own_kind() {
        let cache = VerdictCacheSettings::default();
        let provider = ProviderView {
            id: "q9",
            generation: "generation",
            cache: &cache,
        };
        for (incoming, result, survives) in [
            (NeedKind::AfterAnswer, Completion::Done, true),
            (NeedKind::Retry, Completion::Done, false),
            (NeedKind::Retry, Completion::Dropped(DropReason::Attempts), true),
        ] {
            let (_dir, mut db) = db();
            crate::lookups::store::tests::provider(&db, "q9", "generation");
            let tx = db.transaction().unwrap();
            let mut room = Room::default();
            let mut add = |kind, at| {
                admit(
                    &tx,
                    &provider,
                    "merge.example",
                    &AdmitKind::Need { kind, due_at: t(at) },
                    None,
                    None,
                    &mut room,
                    t(at),
                )
                .unwrap()
            };
            add(NeedKind::Retry, 0);
            let snapshot = claim_in(&tx, "q9", "merge.example", crate::util::ts(&t(0)))
                .unwrap()
                .unwrap();
            add(incoming, 15);
            add(incoming, 10);
            add(incoming, 20);
            apply_in(
                &tx,
                "q9",
                "merge.example",
                &snapshot,
                &Outcome {
                    completion: Some(result),
                    clear_need_due_by: Some(crate::util::ts(&t(0))),
                    ..Outcome::default()
                },
                &crate::util::ts(&t(20)),
                &crate::clock::Clock::default(),
            )
            .unwrap();
            let remaining = read_row(&tx, "q9", "merge.example")
                .unwrap()
                .and_then(|(_, ctx)| ctx.need);
            assert_eq!(
                remaining,
                survives.then(|| Need {
                    kind: incoming,
                    due_at: crate::util::ts(&t(10))
                })
            );
        }
    }

    #[tokio::test]
    async fn a_suppressed_recheck_observes_all_existing_deadlines_even_when_one_overlaps() {
        let (_dir, mut db) = db();
        let cache = VerdictCacheSettings::default();
        let provider = ProviderView {
            id: "q9",
            generation: "g",
            cache: &cache,
        };
        let tx = db.transaction().unwrap();
        let mut room = Room::default();
        let mut add = |at, first, last| {
            admit_with_observation(
                &tx,
                &provider,
                "example.org",
                &AdmitKind::Recheck {
                    answered_at: t(at),
                    deadlines: vec![t(first), t(last)],
                },
                None,
                None,
                &mut room,
                t(at),
                true,
                false,
            )
            .unwrap()
        };
        add(0, 10, 20);
        let joined = add(5, 20, 30);
        assert_eq!(joined.result, Admitted::Unchanged);
        let ts = |at| crate::util::ts(&t(at));
        assert_eq!(joined.rechecks, Some(vec![ts(10), ts(20)]));
        let fresh = add(20, 30, 40);
        assert_eq!(fresh.rechecks, Some(vec![ts(30), ts(40)]));
        tx.commit().unwrap();
        let receipts = super::super::receipts::Receipts::default();
        let key = ("q9".to_owned(), "example.org".to_owned());
        let receipt = receipts.register(
            key.clone(),
            "g".into(),
            None,
            joined.rechecks,
            None,
            Some(joined.result),
        );
        let mut outcome = Box::pin(receipt.wait());
        receipts.applied(
            &key,
            "g",
            None,
            &[ts(10)],
            Completion::Dropped(DropReason::Attempts),
        );
        assert!(futures_util::poll!(&mut outcome).is_pending());
        receipts.applied(&key, "g", None, &[ts(20)], Completion::Done);
        assert_eq!(outcome.await.unwrap(), Completion::Dropped(DropReason::Attempts));
    }

    #[tokio::test]
    async fn a_panic_in_apply_releases_the_claim_and_publishes_only_on_retry() {
        let (_dir, mut db) = db();
        crate::lookups::store::tests::provider(&db, "q9", "generation");
        let queue = QueueState::default();
        let key = ("q9".to_owned(), "example.org".to_owned());
        let generation = "generation".to_owned();
        let due = crate::util::ts(&t(0));
        let ctx = ItemCtx {
            need: Some(Need {
                kind: NeedKind::AfterAnswer,
                due_at: due.clone(),
            }),
            ..ItemCtx::default()
        };
        let snap = Snapshot {
            ctx: ctx.clone(),
            attempts: 0,
            generation: generation.clone(),
            claimed_at: due.clone(),
        };
        let tx = db.transaction().unwrap();
        write_row(&tx, &key.0, &key.1, 0, &ctx, &due).unwrap();
        tx.commit().unwrap();
        let receipt = queue.receipts.register(
            key.clone(),
            generation.clone(),
            None,
            None,
            Some((NeedKind::AfterAnswer, 0)),
            Some(Admitted::Queued),
        );
        let mut wait = Box::pin(receipt.wait());
        let outcome = Outcome {
            clear_need_due_by: Some(due.clone()),
            ..Outcome::default()
        };
        let clock = crate::clock::Clock::default();
        let apply =
            |tx: &Transaction<'_>| apply_in(tx, &key.0, &key.1, &snap, &outcome, &due, &clock).unwrap();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _claim = queue.claims.claim(key.clone(), 1).unwrap();
            let tx = db.transaction().unwrap();
            let _applied = apply(&tx);
            panic!("interrupted before commit");
        }));
        assert!(failed.is_err());
        assert_eq!(read_row(&db, &key.0, &key.1).unwrap().unwrap().1, ctx);
        assert!(futures_util::poll!(&mut wait).is_pending());
        let _claim = queue.claims.claim(key.clone(), 1).unwrap();
        let tx = db.transaction().unwrap();
        let applied = apply(&tx);
        tx.commit().unwrap();
        applied.publish(Vec::new(), &queue, key, &generation);
        assert_eq!(wait.await.unwrap(), Completion::Done);
    }

    #[test]
    fn backoff_doubles_to_an_hour_with_jitter() {
        for (n, base) in [(1, 30.0), (2, 60.0), (3, 120.0), (8, 3600.0), (40, 3600.0)] {
            let d = backoff(n).as_secs_f64();
            assert!(d >= base * 0.8 - 0.01 && d <= base * 1.2 + 0.01, "{n}: {d}");
        }
    }

    #[test]
    fn deadlines_follow_after_and_jitter() {
        let mut p = LookupProviderDef::default();
        p.settings.recheck.after = vec![
            picket_api::DurationStr::hours(24),
            picket_api::DurationStr::hours(48),
        ];
        p.settings.recheck.jitter = picket_api::DurationStr::hours(1);
        let d = recheck_deadlines(&p, t(0));
        assert_eq!(d.len(), 2);
        assert!(d[0] >= t(86_400) && d[0] <= t(90_000));
        assert!(d[1] >= t(172_800) && d[1] <= t(176_400));
        p.settings.recheck.enabled = false;
        assert!(recheck_deadlines(&p, t(0)).is_empty());
    }
}
