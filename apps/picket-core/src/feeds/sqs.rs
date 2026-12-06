//! The `sqs` trigger (feed-scheduling.md §7): one realtime task per enabled `sqs` feed provider
//! long-polls its AWS SQS queue (`ReceiveMessage`, `WaitTimeSeconds` 20, up to 10 messages) over
//! the AWS SDK using the feed HTTP client, with signed requests and credentials
//! going only to the queue's host (never across a redirect).
//!
//! - **A message is a nudge.** Picket keeps its id and receipt handle and discards its body and
//!   attributes. The task records the nudge
//!   (`feed_provider_state.nudged_at`) in `core.db`, then deletes the batch (`DeleteMessageBatch`),
//!   so a restart loses no nudge. The provider is due at once, or when `min_interval` allows; a
//!   check clears only the nudges recorded before it started (`feeds::check`). A message id seen
//!   in the last [`RECENT_IDS`] doesn't nudge again (SQS delivers at least once).
//! - **Pacing:** while a nudge is pending or a check of the provider runs, the task doesn't poll.
//! - **Backstop:** the provider's due time (`schedule::provider_due`) checks it `backstop` after
//!   its previous check whatever the queue says.
//! - **Errors:** a failed receive, or a failed entry in a delete reply (which can come with HTTP
//!   200), is retried after 1, 2, 4 … s, up to 5 min. A nudge that can't be recorded deletes
//!   nothing: the task backs off and the messages come back after their visibility timeout.
//!   Failed deletes are retried on their own backoff without holding up receives, at most
//!   [`MAX_PENDING_DELETES`] messages for at most [`MAX_DELETE_AGE`] each. An entry SQS says
//!   can't succeed with its receipt handle (`SenderFault`, an invalid or expired handle, as a FIFO
//!   queue's become after the visibility timeout) waits for its message to come back: a message
//!   whose delete is pending takes the fresh receipt handle it comes back with and waits for the
//!   pending backoff (no delete, receive and core.db write per loop when the queue hands it back
//!   at once). Receives failing for 1 h, or deletes failing for 1 h, raise
//!   `feed_provider_trigger_down`, resolved once both succeed again: a delete streak ends only
//!   when a delete goes through with nothing left pending (or at a task's start); an entry that
//!   can't succeed counts as a failure, and one that ages out or is dropped past the cap keeps
//!   the streak. Pending deletes live in memory, so a task's start ends a delete streak (and, for
//!   another queue, a receive streak); a trigger changed away from `sqs` or a provider disabled
//!   ends the trigger state and resolves the alert ([`super::Feeds::reload`]), after the task is
//!   stopped; a stopped task (its cancellation token cancelled) writes nothing more.
//! - **A task that ends by itself** (the stored provider no longer has its trigger: an edit not
//!   reloaded yet, a deletion) removes its own entry while it still holds its generation, and
//!   [`sync`] starts a task for an entry whose task has finished, so edits A→B→A coalesced into
//!   one reload, or a delete and re-create between reloads, never leave the queue unread. When
//!   the stored trigger is already its own again, the ending task starts its successor at once
//!   (the reload that brought it back may have run while it was still registered).
//! - **FIFO queues** (`.fifo`) are accepted: the spec's queue URL allows them, and with a delete
//!   whose receipt handle expired waiting for the message's fresh one they work as nudges. S3
//!   event notifications can't target them (an AWS restriction), SNS FIFO topics and CI jobs can.
//! - The trigger's own state (`trigger_state_json`): the queue it is for, the last receive,
//!   message and error, the message count, the failing streaks and the recent message ids.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, watch};

use jiff::Timestamp;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use super::Cause;
use crate::alerts::{Changes as AlertChanges, RaiseSpec, Severity};
use crate::config::model::Trigger;
use aws_sdk_sqs::config::Credentials;

mod client;
use crate::state::SharedState;

/// Message ids remembered against redelivery.
pub const RECENT_IDS: usize = 1000;
/// The longest retry delay after an error.
pub const MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// `WaitTimeSeconds` of a receive.
const WAIT_SECONDS: u16 = 20;
/// How often a paused task looks again (a pending nudge, a running check).
const PAUSE_TICK: Duration = Duration::from_millis(500);
/// The longest a failed delete entry is retried (policy choice): by then its receipt handle may
/// have expired, and the message comes back anyway, to be ignored by id and deleted with a fresh
/// handle.
pub const MAX_DELETE_AGE: Duration = Duration::from_secs(15 * 60);
/// The most messages kept for a delete retry; the oldest go first (README §2 Bounded).
pub const MAX_PENDING_DELETES: usize = 100;
/// Entries per `DeleteMessageBatch` (SQS's limit).
pub const DELETE_BATCH: usize = 10;

/// The running long-poll tasks, by provider.
#[derive(Default)]
pub struct Tasks {
    inner: Mutex<HashMap<String, Task>>,
    /// The next task's generation: a task that ends by itself removes its own entry only while
    /// it still holds it ([`Tasks::ended`]).
    next_gen: std::sync::atomic::AtomicU64,
    #[cfg(feature = "testkit")]
    pauses: std::sync::Mutex<Vec<(PausePoint, Pause)>>,
}

/// Test-only interleavings of reloads, syncs and poll completions.
#[cfg(feature = "testkit")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PausePoint {
    SyncRead,
    SyncWaiting,
    ReloadRead,
    ReloadWaiting,
    TaskEnding,
    TaskExited,
    BeforeDelete,
    BeforeCheckRoute,
    BeforeGithubDiscoveryRoute,
    DeleteComplete,
    PollDecision,
    ReceiveBackoff,
    RedeliveryWait(Duration),
}

#[cfg(feature = "testkit")]
type Pause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// A route revision wakes an affected poller even during receive backoff. An external
/// secret source is re-read for every network operation independently of this revision.
#[derive(PartialEq)]
struct PollSelection {
    owner: Arc<PollOwner>,
    proxy_revision: i64,
}

/// The persisted identity that owns the queue requests and their results. The route may
/// change while this owner remains active.
#[derive(PartialEq)]
pub(super) struct PollOwner {
    provider: String,
    trigger: Trigger,
    creation_gen: Option<i64>,
    trigger_gen: i64,
}

impl PollOwner {
    pub(super) fn is_current(&self, db: &rusqlite::Connection) -> anyhow::Result<bool> {
        let trigger: Option<String> = db
            .query_row(
                "SELECT f.trigger_json FROM feed_providers f
                 LEFT JOIN feed_provider_state s ON s.provider_id = f.id
                 WHERE f.id = ?1 AND f.enabled AND s.creation_gen IS ?2 AND coalesce(s.trigger_gen, 0) = ?3",
                rusqlite::params![self.provider, self.creation_gen, self.trigger_gen],
                |row| row.get(0),
            )
            .optional()?;
        let Some(trigger) = trigger else {
            return Ok(false);
        };
        Ok(serde_json::from_str::<Trigger>(&trigger)? == self.trigger)
    }
}

/// One provider's long-poll task.
struct Task {
    selection: PollSelection,
    route: watch::Sender<i64>,
    cancel: CancellationToken,
    generation: u64,
    handle: tokio::task::JoinHandle<()>,
}

impl Tasks {
    /// True while a task polls for `provider`.
    #[cfg(feature = "testkit")]
    pub async fn running(&self, provider: &str) -> bool {
        self.inner
            .lock()
            .await
            .get(provider)
            .is_some_and(|t| !t.handle.is_finished())
    }

    #[cfg(feature = "testkit")]
    pub(super) fn pause_once(
        &self,
        point: PausePoint,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, at) = tokio::sync::oneshot::channel();
        let (resume, go) = tokio::sync::oneshot::channel();
        if let Ok(mut pauses) = self.pauses.lock() {
            pauses.push((point, (reached, go)));
        }
        (at, resume)
    }

    #[cfg(feature = "testkit")]
    pub(super) async fn checkpoint(&self, point: PausePoint) {
        let pause = self.pauses.lock().ok().and_then(|mut pauses| {
            let i = pauses.iter().position(|(p, _)| *p == point)?;
            Some(pauses.remove(i).1)
        });
        if let Some((reached, resume)) = pause {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = reached.send(());
            #[expect(clippy::let_underscore_must_use, reason = "best-effort shutdown/sync wait")]
            let _ = resume.await;
        }
    }

    /// Acknowledge contention only once the competing lock request has actually queued.
    #[cfg(feature = "testkit")]
    pub(super) async fn observe_lock<F: Future>(&self, lock: F, waiting: PausePoint) -> F::Output {
        tokio::pin!(lock);
        if let std::task::Poll::Ready(guard) = futures_util::poll!(&mut lock) {
            return guard;
        }
        self.checkpoint(waiting).await;
        lock.await
    }

    /// A task that ended by itself (`poll` returned without being stopped) removes its entry if
    /// it is still the registered one, so the next [`sync`] starts another.
    async fn ended(&self, provider: &str, generation: u64) {
        let mut m = self.inner.lock().await;
        if m.get(provider).is_some_and(|t| t.generation == generation) {
            m.remove(provider);
        }
    }
}

/// Starts a task for each enabled `sqs` provider without one (or whose trigger changed, or whose
/// task ended by itself) and stops the others.
///
/// Syncs run one at a time, each reading the runtime's definitions while it holds the task map:
/// a reload and an ending task's restart ([`restart_if_back`]) can sync at once, and an older
/// sync applying what it read before a newer one would put back a task for the old trigger,
/// which ends at once (its queue isn't the stored one) and leaves no poller (feed-scheduling.md
/// §7: one task per enabled `sqs` provider). So the last sync applies the runtime's definitions
/// as they are then. Those are the newest: reloads run one at a time, each in the order it read
/// the configuration, and each loads what it read before it syncs ([`super::Feeds::reload`]).
pub async fn sync(state: &SharedState) {
    let tasks = &state.feeds.sqs;
    let lock = tasks.inner.lock();
    #[cfg(feature = "testkit")]
    let lock = tasks.observe_lock(lock, PausePoint::SyncWaiting);
    let mut m = lock.await;
    // The feeds lock is taken inside the task map's; nothing takes them the other way round.
    let wanted: HashMap<_, _> = state
        .feeds
        .with(|i| {
            i.providers
                .iter()
                .filter_map(|(id, p)| {
                    let d = p.def.as_ref()?;
                    (d.enabled && matches!(d.trigger, Trigger::Sqs { .. })).then(|| {
                        (
                            id.clone(),
                            PollSelection {
                                owner: Arc::new(PollOwner {
                                    provider: id.clone(),
                                    trigger: d.trigger.clone(),
                                    creation_gen: p.generations.route.creation_gen,
                                    trigger_gen: p.generations.trigger,
                                }),
                                proxy_revision: p.generations.route.proxy_gen,
                            },
                        )
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    #[cfg(feature = "testkit")]
    tasks.checkpoint(PausePoint::SyncRead).await;
    m.retain(|id, t| {
        // A task that ended by itself is started again below while it is wanted.
        if let Some(next) = wanted.get(id)
            && t.selection.owner == next.owner
            && !t.handle.is_finished()
        {
            if t.selection.proxy_revision != next.proxy_revision {
                t.selection.proxy_revision = next.proxy_revision;
                t.route.send_replace(next.proxy_revision);
            }
            return true;
        }
        t.cancel.cancel();
        false
    });
    for (id, selection) in wanted {
        if m.contains_key(&id) {
            continue;
        }
        let cancel = state.shutdown.child_token();
        let generation = state
            .feeds
            .sqs
            .next_gen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (route, changes) = watch::channel(selection.proxy_revision);
        let handle = spawn_poller(
            state.clone(),
            Arc::clone(&selection.owner),
            changes,
            cancel.clone(),
            generation,
        );
        m.insert(
            id,
            Task {
                selection,
                route,
                cancel,
                generation,
                handle,
            },
        );
    }
}

fn spawn_poller(
    s: SharedState,
    owner: Arc<PollOwner>,
    changes: watch::Receiver<i64>,
    cancel: CancellationToken,
    generation: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let gone = poll(s.clone(), Arc::clone(&owner), cancel.clone(), changes).await;
        if !cancel.is_cancelled() {
            #[cfg(feature = "testkit")]
            s.feeds.sqs.checkpoint(PausePoint::TaskEnding).await;
            s.feeds.sqs.ended(&owner.provider, generation).await;
            if gone {
                restart_if_back(&s, owner).await;
            }
        }
        #[cfg(feature = "testkit")]
        s.feeds.sqs.checkpoint(PausePoint::TaskExited).await;
    })
}

/// After a task ended because the stored trigger named another queue (or none), a trigger that
/// is already this one again (an edit undone before its reload) starts a task at once: the
/// reload that brought it back may have run while the ending task was still registered. Any
/// other stored trigger waits for its own reload, which starts its task.
async fn restart_if_back(state: &SharedState, owner: Arc<PollOwner>) {
    if state
        .db
        .read(move |db| owner.is_current(db))
        .await
        .unwrap_or(false)
    {
        sync(state).await;
    }
}

/// The trigger's state kept in `feed_provider_state.trigger_state_json`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct TriggerState {
    /// The queue the streaks and ids are for.
    pub queue: Option<String>,
    pub last_receive_at: Option<String>,
    pub last_message_at: Option<String>,
    /// Messages received in all.
    pub messages: u64,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
    pub receive_failing_since: Option<String>,
    pub delete_failing_since: Option<String>,
    /// The newest message ids (at most 1000).
    // The bound: RECENT_IDS (a test checks the number above).
    pub recent_ids: VecDeque<String>,
}

/// An error a reply carries, without anything the queue sent beyond its error type.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct SqsError(String);

/// The bounded fields Picket retains from an SDK message.
#[derive(Clone, Debug)]
struct MessageIds {
    id: String,
    receipt: String,
}

/// What one round of deletes left.
#[derive(Default)]
struct DeleteRound {
    /// Messages whose delete is worth retrying with the same receipt handle.
    retry: Vec<MessageIds>,
    /// Messages whose delete can't succeed with this receipt handle
    /// (a sender fault or invalid receipt): retried once they come back with a fresh one.
    stale: Vec<MessageIds>,
    /// What went wrong, if anything did.
    error: Option<String>,
}

/// One message whose delete waits for a retry.
#[derive(Clone, Debug)]
struct PendingDelete {
    /// The newest receipt handle.
    msg: MessageIds,
    /// When its delete first failed.
    since: tokio::time::Instant,
    /// False when SQS said this handle can't succeed: no retry until the message comes back with
    /// a fresh one.
    usable: bool,
}

/// Deletes waiting for a retry, in memory (after a restart their messages come back and are
/// deleted then, ignored by id).
#[derive(Default)]
struct Pending {
    entries: Vec<PendingDelete>,
    failures: u32,
    next_try: Option<tokio::time::Instant>,
}

/// What a settled round of deletes means for the delete streak (feed-scheduling.md §7 Errors:
/// "resolved once both succeed again").
#[derive(Clone, Debug, PartialEq, Eq)]
enum Streak {
    /// Every delete tried went through and nothing is pending: the streak ends.
    Ended,
    /// An entry failed (one that can't succeed with its receipt handle included).
    Failing(String),
    /// Nothing that ends or starts it: deletes still pending, or an entry that aged out or was
    /// dropped past the cap without a delete going through (its message comes back and is
    /// deleted then).
    Unchanged,
}

impl Pending {
    /// The messages to retry now: those whose receipt handle may still work, once the backoff
    /// allows.
    fn due(&self, now: tokio::time::Instant) -> Vec<MessageIds> {
        if self.next_try.is_some_and(|t| t > now) {
            return vec![];
        }
        self.entries
            .iter()
            .filter(|e| e.usable)
            .map(|e| e.msg.clone())
            .collect()
    }

    /// A received message whose delete is pending takes the fresh receipt handle it came back
    /// with and stays for the pending backoff; true when it was pending.
    fn refresh(&mut self, m: &MessageIds) -> bool {
        match self.entries.iter_mut().find(|e| e.msg.id == m.id) {
            Some(e) => {
                e.msg.receipt = m.receipt.clone();
                e.usable = true;
                true
            }
            None => false,
        }
    }

    /// Takes in a round's result for the messages it tried: deleted ones leave, failed ones stay
    /// (their first failure kept), entries past [`MAX_DELETE_AGE`] or past
    /// [`MAX_PENDING_DELETES`] go; what that means for the delete streak.
    fn settle(&mut self, tried: &[MessageIds], round: &DeleteRound, now: tokio::time::Instant) -> Streak {
        let failed: std::collections::HashSet<&str> = round
            .retry
            .iter()
            .chain(&round.stale)
            .map(|m| m.id.as_str())
            .collect();
        self.entries
            .retain(|e| failed.contains(e.msg.id.as_str()) || !tried.iter().any(|t| t.id == e.msg.id));
        for (m, usable) in round
            .retry
            .iter()
            .map(|m| (m, true))
            .chain(round.stale.iter().map(|m| (m, false)))
        {
            match self.entries.iter_mut().find(|e| e.msg.id == m.id) {
                Some(e) => {
                    e.msg.receipt = m.receipt.clone();
                    e.usable = usable;
                }
                None => self.entries.push(PendingDelete {
                    msg: m.clone(),
                    since: now,
                    usable,
                }),
            }
        }
        let before = self.entries.len();
        self.entries
            .retain(|e| now.saturating_duration_since(e.since) < MAX_DELETE_AGE);
        while self.entries.len() > MAX_PENDING_DELETES {
            self.entries.remove(0);
        }
        let gone = before - self.entries.len();
        if let Some(e) = &round.error {
            self.failures = self.failures.saturating_add(1);
            self.next_try = Some(now + backoff(self.failures));
            let mut msg = e.clone();
            if !round.stale.is_empty() {
                msg.push_str("; it is deleted when its message comes back with a fresh receipt handle");
            }
            return Streak::Failing(msg);
        }
        if self.entries.is_empty() {
            self.failures = 0;
            self.next_try = None;
            // An entry that aged out or was dropped never went through: the streak stays until a
            // delete does (feed-scheduling.md §7 Errors).
            if gone == 0 {
                return Streak::Ended;
            }
        }
        Streak::Unchanged
    }
}

/// Runs a cancellable delete round and records what it means for the delete streak.
async fn delete_messages(
    state: &SharedState,
    owner: &Arc<PollOwner>,
    queue: &str,
    cancel: &CancellationToken,
    pending: &mut Pending,
    tried: &[MessageIds],
    client: &aws_sdk_sqs::Client,
) -> Recorded {
    #[cfg(feature = "testkit")]
    state.feeds.sqs.checkpoint(PausePoint::BeforeDelete).await;
    let Some(round) = cancel
        .run_until_cancelled(client::delete_all(client, queue, tried))
        .await
    else {
        return Recorded::Gone;
    };
    #[cfg(feature = "testkit")]
    state.feeds.sqs.checkpoint(PausePoint::DeleteComplete).await;
    match pending.settle(tried, &round, state.clock.instant()) {
        Streak::Ended => record(state, owner, cancel, Event::DeleteDone).await,
        Streak::Failing(msg) => record(state, owner, cancel, Event::DeleteFailed(&msg)).await,
        Streak::Unchanged => Recorded::Stored,
    }
}

/// The next retry delay: 1, 2, 4 … s, up to 5 min.
pub fn backoff(failures: u32) -> Duration {
    crate::queues::Backoff {
        first: Duration::from_secs(1),
        cap: MAX_BACKOFF,
        jitter: false,
    }
    .delay(failures)
}

/// What one step of the task changes in the trigger's state.
enum Event<'a> {
    /// The task started for this queue: nothing is pending (deletes live in memory), so a delete
    /// streak ends; another queue's receive streak too.
    Start(&'a str),
    ReceiveOk,
    /// New message ids: a nudge (and a successful receive).
    Nudge(&'a [String]),
    ReceiveFailed(&'a str),
    /// Deletes went through with nothing left pending.
    DeleteDone,
    /// A delete entry failed.
    DeleteFailed(&'a str),
}

/// Whether [`record`] stored its event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recorded {
    Stored,
    /// The task was stopped, or the provider is gone or no longer this trigger: the task ends.
    Gone,
    /// The database refused it (the caller decides what that means: a nudge deletes nothing).
    Failed,
}

/// Applies an event to the stored trigger state, the nudge, and `feed_provider_trigger_down`
/// (in one transaction), unless the task was stopped (`cancel`).
async fn record(
    state: &SharedState,
    owner: &Arc<PollOwner>,
    cancel: &CancellationToken,
    ev: Event<'_>,
) -> Recorded {
    let now = state.clock.now();
    let provider = &owner.provider;
    let owner = Arc::clone(owner);
    let cancel = cancel.clone();
    let threshold = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::FEED_PROVIDER_TRIGGER_DOWN);
    let alerts = state.alerts.clone();

    let (ids, err, start): (Vec<String>, Option<String>, Option<String>) = match &ev {
        Event::Nudge(ids) => (ids.to_vec(), None, None),
        Event::ReceiveFailed(e) | Event::DeleteFailed(e) => (vec![], Some(e.to_string()), None),
        Event::DeleteDone => (vec![], None, None),
        Event::Start(q) => (vec![], None, Some(q.to_string())),
        Event::ReceiveOk => (vec![], None, None),
    };
    // Check completion compares this marker with check_started_at (feeds::check::run_inner).
    let nudged_at = matches!(ev, Event::Nudge(_)).then(|| state.clock.now_ts());
    let kind = match ev {
        Event::Start(_) => 4,
        Event::ReceiveOk | Event::Nudge(_) => 0,
        Event::ReceiveFailed(_) => 1,
        Event::DeleteDone => 2,
        Event::DeleteFailed(_) => 3,
    };
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            // A stopped task writes nothing (its successor, or nobody, owns the state now): the
            // writer runs one transaction at a time, and whoever stops a task cancels it before
            // it ends the trigger state (`sqs::sync` before [`trigger_left`]), so a result of a
            // request still in flight never lands after that (README §2 Alerts).
            if cancel.is_cancelled() || !owner.is_current(&tx)? {
                return Ok::<_, anyhow::Error>(false);
            }
            let p = &owner.provider;
            super::store::ensure_provider_state(&tx, p)?;
            let cur: Option<String> = tx.query_row(
                "SELECT trigger_state_json FROM feed_provider_state WHERE provider_id = ?1",
                [p],
                |r| r.get(0),
            )?;
            let mut st: TriggerState = cur.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
            let ts = crate::util::ts(&now);
            match kind {
                0 => {
                    st.last_receive_at = Some(ts.clone());
                    st.receive_failing_since = None;
                }
                1 => {
                    st.receive_failing_since.get_or_insert(ts.clone());
                }
                2 => st.delete_failing_since = None,
                3 => {
                    st.delete_failing_since.get_or_insert(ts.clone());
                }
                _ => {
                    st.delete_failing_since = None;
                    if st.queue != start {
                        // Another queue: the old one's receive streak and ids say nothing of it.
                        st.receive_failing_since = None;
                        st.recent_ids.clear();
                        st.queue = start.clone();
                    }
                }
            }
            if let Some(e) = &err {
                st.last_error = Some(crate::util::sanitize_for_message(e, 300));
                st.last_error_at = Some(ts.clone());
            }
            if let Some(nudged_at) = nudged_at {
                st.last_message_at = Some(ts.clone());
                st.messages = st.messages.saturating_add(ids.len() as u64);
                for id in &ids {
                    st.recent_ids.push_back(id.clone());
                }
                while st.recent_ids.len() > RECENT_IDS {
                    st.recent_ids.pop_front();
                }
                // The nudge is durable before the batch is deleted (feed-scheduling.md §7).
                tx.execute(
                    "UPDATE feed_provider_state SET nudged_at = ?2, due_cause = 'sqs' WHERE provider_id = ?1",
                    rusqlite::params![p, nudged_at],
                )?;
            }
            tx.execute(
                "UPDATE feed_provider_state SET trigger_state_json = ?2 WHERE provider_id = ?1",
                rusqlite::params![p, serde_json::to_string(&st)?],
            )?;
            // Receives or deletes failing for its threshold (1 h) raise the alert; both working
            // again resolve it.
            let since = [&st.receive_failing_since, &st.delete_failing_since]
                .into_iter()
                .flatten()
                .filter_map(|s| crate::util::parse_ts(s))
                .min();
            let which: Vec<&str> = [
                st.receive_failing_since.as_ref().map(|_| "receive"),
                st.delete_failing_since.as_ref().map(|_| "delete"),
            ]
            .into_iter()
            .flatten()
            .collect();
            let spec = RaiseSpec::new(
                "feed_provider_trigger_down",
                Severity::Warning,
                format!("feed_provider_trigger_down:{p}"),
                format!("Feed provider {p}: its SQS queue can't be read"),
                json!({"failing": which, "since": since.map(|s| crate::util::ts(&s)), "last_error": st.last_error}),
            )
            .feed_provider(p.clone());
            let mut ch = AlertChanges::default();
            alerts.condition_in(&tx, &spec, since, threshold, now, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok(true)
        })
        .await;
    match r {
        Ok(true) => Recorded::Stored,
        Ok(false) => Recorded::Gone,
        Err(e) => {
            tracing::warn!(provider = %provider, error = %format!("{e:#}"), "cannot record the SQS trigger's state");
            Recorded::Failed
        }
    }
}

/// Record a successful receive before any delete. Only newly seen messages wake the
/// provider, and only after their nudge is durable.
async fn record_received(
    state: &SharedState,
    owner: &Arc<PollOwner>,
    cancel: &CancellationToken,
    messages: &[MessageIds],
    seen: &VecDeque<String>,
) -> Recorded {
    let new_ids: Vec<String> = messages
        .iter()
        .filter(|message| !seen.contains(&message.id))
        .map(|message| message.id.clone())
        .collect();
    if new_ids.is_empty() {
        return record(state, owner, cancel, Event::ReceiveOk).await;
    }
    let outcome = record(state, owner, cancel, Event::Nudge(&new_ids)).await;
    if outcome == Recorded::Stored {
        tracing::info!(provider = %owner.provider, messages = new_ids.len(), "SQS nudge");
        state.feeds.want_now(&owner.provider, Cause::Sqs);
    }
    outcome
}

/// The ids already seen and whether a nudge is pending.
async fn stored(state: &SharedState, provider: &str) -> (VecDeque<String>, bool) {
    let p = provider.to_string();
    state
        .db
        .read(move |c| {
            let s = super::store::load_provider_state(c, &p)?;
            let ids = s
                .trigger_state
                .and_then(|v| serde_json::from_value::<TriggerState>(v).ok())
                .map(|t| t.recent_ids)
                .unwrap_or_default();
            Ok::<_, anyhow::Error>((ids, s.nudged_at.is_some()))
        })
        .await
        .unwrap_or_default()
}

/// The credentials: the secret access key resolved from its `${secret:name}` reference, the
/// access key id as typed or resolved from its reference.
async fn creds(state: &SharedState, t: &Trigger) -> Result<Credentials, SqsError> {
    let Trigger::Sqs {
        access_key_id,
        secret_access_key,
        ..
    } = t
    else {
        return Err(SqsError("not an sqs trigger".into()));
    };
    let v = serde_json::json!({"a": access_key_id, "s": secret_access_key});
    let names = crate::config::model::FeedProviderDef {
        config: v.clone(),
        ..Default::default()
    }
    .secret_refs();
    let values = state
        .config
        .secret_values(names)
        .await
        .map_err(|_| SqsError("the AWS keys' secrets can't be read".into()))?;
    let r = picket_lookup::secrets::resolve(&v, &values)
        .map_err(|_| SqsError("the AWS keys' secrets have no value yet".into()))?;
    let get = |k: &str| {
        r.config
            .get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let (id, key) = (get("a"), get("s"));
    if id.is_empty() || key.is_empty() {
        return Err(SqsError("the AWS keys' secrets have no value yet".into()));
    }
    Ok(Credentials::new(id, key, None, None, "picket"))
}

/// One provider's long-poll loop, until it is stopped (`cancel`) or the stored provider is no
/// longer this trigger (then `true`: [`sync`] starts it again once it is wanted).
async fn poll(
    state: SharedState,
    owner: Arc<PollOwner>,
    cancel: CancellationToken,
    mut route: watch::Receiver<i64>,
) -> bool {
    let provider = &owner.provider;
    let Trigger::Sqs { queue_url, .. } = &owner.trigger else {
        return false;
    };
    let Some((region, _, _)) = crate::config::validate::parse_queue_url(queue_url) else {
        return false;
    };
    let Some(client) = client::client(&state, Arc::clone(&owner), region) else {
        return false;
    };
    // Nothing is taken from the queue while a recovered instance's first start is unconfirmed:
    // a rollback would lose what was recorded, and the queue can't send it again (decision
    // record 0240).
    tokio::select! {
        () = state.recovery.wait_confirmed() => {}
        () = cancel.cancelled() => return false,
    }
    let mut failures = 0u32;
    let mut pending = Pending::default();
    let mut revision = *route.borrow_and_update();
    tracing::info!(provider = %provider, "SQS trigger polling");
    if record(&state, &owner, &cancel, Event::Start(queue_url)).await == Recorded::Gone {
        return true;
    }
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        // Deletes that failed are retried on their own backoff, without holding up receives (a
        // message whose delete keeps failing comes back and is ignored by id meanwhile).
        let current = *route.borrow_and_update();
        if revision != current {
            revision = current;
            failures = 0;
            pending.next_try = None;
        }
        let tried = pending.due(state.clock.instant());
        if !tried.is_empty()
            && delete_messages(&state, &owner, queue_url, &cancel, &mut pending, &tried, &client).await
                == Recorded::Gone
        {
            return true;
        }
        // Pacing: no poll while a nudge is pending or a check runs (feed-scheduling.md §7).
        #[cfg(feature = "testkit")]
        state.feeds.sqs.checkpoint(PausePoint::PollDecision).await;
        let checked = state.feeds.checked.notified();
        tokio::pin!(checked);
        checked.as_mut().enable();
        let (seen, nudged) = stored(&state, provider).await;
        if nudged || state.feeds.is_checking(provider) {
            let tick = pending.next_try.map_or(PAUSE_TICK, |t| {
                t.saturating_duration_since(state.clock.instant()).min(PAUSE_TICK)
            });
            tokio::select! {
                _ = route.changed() => {}
                () = &mut checked => {}
                () = sleep(&state, &cancel, tick.max(Duration::from_millis(50))) => {}
            }
            continue;
        }
        let r = tokio::select! {
            _ = cancel.cancelled() => return false,
            _ = route.changed() => continue,
            r = client::receive(&client, queue_url) => r,
        };
        let msgs = match r {
            Ok(messages) => messages,
            Err(e) => {
                failures += 1;
                if record(&state, &owner, &cancel, Event::ReceiveFailed(&e.to_string())).await
                    == Recorded::Gone
                {
                    return true;
                }
                sleep_receive_backoff(&state, &cancel, &mut route, backoff(failures)).await;
                continue;
            }
        };
        match record_received(&state, &owner, &cancel, &msgs, &seen).await {
            Recorded::Gone => return true,
            Recorded::Failed => {
                // Leave the messages in SQS so they can return after their visibility timeout.
                failures += 1;
                sleep_receive_backoff(&state, &cancel, &mut route, backoff(failures)).await;
                continue;
            }
            Recorded::Stored => failures = 0,
        }
        // A message whose delete is pending takes its fresh receipt handle and waits for
        // the pending backoff (feed-scheduling.md §7 Errors); the others are deleted now.
        let fresh: Vec<MessageIds> = msgs.iter().filter(|m| !pending.refresh(m)).cloned().collect();
        if !fresh.is_empty() {
            if delete_messages(&state, &owner, queue_url, &cancel, &mut pending, &fresh, &client).await
                == Recorded::Gone
            {
                return true;
            }
        } else if !msgs.is_empty() {
            // The queue handed back only messages whose delete is pending (a visibility
            // timeout shorter than the backoff): the next receive waits for their retry,
            // at most a long poll's time, so a receive and a core.db write don't loop.
            let wait = pending
                .next_try
                .map_or(Duration::ZERO, |t| {
                    t.saturating_duration_since(state.clock.instant())
                })
                .min(Duration::from_secs(u64::from(WAIT_SECONDS)));
            let deadline = state.clock.instant() + wait;
            #[cfg(feature = "testkit")]
            state.feeds.sqs.checkpoint(PausePoint::RedeliveryWait(wait)).await;
            wait_for_retry(&state, &cancel, &mut route, deadline).await;
        }
    }
}

async fn sleep(state: &SharedState, cancel: &CancellationToken, d: Duration) {
    cancel
        .run_until_cancelled(state.clock.sleep_until(state.clock.instant() + d))
        .await;
}

async fn sleep_receive_backoff(
    state: &SharedState,
    cancel: &CancellationToken,
    route: &mut watch::Receiver<i64>,
    d: Duration,
) {
    let deadline = state.clock.instant() + d;
    #[cfg(feature = "testkit")]
    state.feeds.sqs.checkpoint(PausePoint::ReceiveBackoff).await;
    wait_for_retry(state, cancel, route, deadline).await;
}

async fn wait_for_retry(
    state: &SharedState,
    cancel: &CancellationToken,
    route: &mut watch::Receiver<i64>,
    deadline: tokio::time::Instant,
) {
    tokio::select! {
        _ = cancel.cancelled() => {},
        _ = route.changed() => {},
        () = state.clock.sleep_until(deadline) => {},
    }
}

/// A provider's trigger changed away from `sqs`, or the provider was disabled (another queue's
/// task records its own start): its `feed_provider_trigger_down` resolves (`by`) and the receive
/// and delete streaks end, as nothing reads the queue any more (feed-scheduling.md §7, README §2
/// Alerts). The caller stopped the task first ([`sync`]), so nothing it had in flight lands
/// after this.
pub(crate) async fn trigger_left(state: &SharedState, provider: &str, by: &'static str) {
    let alerts = state.alerts.clone();
    let p = provider.to_string();
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let cur: Option<Option<String>> = tx
                .query_row(
                    "SELECT trigger_state_json FROM feed_provider_state WHERE provider_id = ?1",
                    [&p],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(Some(j)) = cur {
                let mut st: TriggerState = serde_json::from_str(&j).unwrap_or_default();
                st.receive_failing_since = None;
                st.delete_failing_since = None;
                tx.execute(
                    "UPDATE feed_provider_state SET trigger_state_json = ?2 WHERE provider_id = ?1",
                    rusqlite::params![p, serde_json::to_string(&st)?],
                )?;
            }
            let mut ch = AlertChanges::default();
            alerts.resolve_in(
                &tx,
                &format!("feed_provider_trigger_down:{p}"),
                Some(&json!({"by": by})),
                &mut ch,
            )?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await;
    match r {
        Ok(ch) => state.alerts.announce(ch),
        Err(e) => {
            tracing::warn!(provider = %provider, error = %format!("{e:#}"), "cannot end the SQS trigger's state")
        }
    }
}

/// The SQS trigger's status for the UI (feed-scheduling.md §6): the last receive, message and
/// error.
pub fn status_of(t: Option<&serde_json::Value>) -> Option<TriggerState> {
    t.and_then(|v| serde_json::from_value::<TriggerState>(v.clone()).ok())
        .map(|mut s| {
            s.recent_ids.clear();
            s
        })
}

/// The time a nudge was recorded, if one is pending (tests).
pub fn nudged(state: &super::store::ProviderState) -> Option<Timestamp> {
    state.nudged_at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_five_minutes() {
        let v: Vec<u64> = (1..=11).map(|f| backoff(f).as_secs()).collect();
        assert_eq!(v, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
    }

    fn m(id: &str, rh: &str) -> MessageIds {
        MessageIds {
            id: id.into(),
            receipt: rh.into(),
        }
    }

    fn ids(p: &Pending) -> Vec<&str> {
        p.entries.iter().map(|e| e.msg.id.as_str()).collect()
    }

    /// feed-scheduling.md §7 Errors: failed deletes are kept per message (the newest receipt
    /// handle), deleted ones leave, and none stays past its age or the cap.
    #[test]
    fn pending_deletes_are_bounded() {
        let t0 = tokio::time::Instant::now();
        let mut p = Pending::default();
        let tried = vec![m("a", "ra1"), m("b", "rb1"), m("c", "rc1")];
        let round = DeleteRound {
            retry: vec![m("a", "ra1")],
            stale: vec![m("b", "rb1")],
            error: Some("x".into()),
        };
        assert!(matches!(p.settle(&tried, &round, t0), Streak::Failing(_)));
        assert_eq!(ids(&p), ["a", "b"]);
        // "a" comes back with a new receipt handle and fails again: one entry, the new handle,
        // its first failure kept.
        let round = DeleteRound {
            retry: vec![m("a", "ra2")],
            error: Some("x".into()),
            ..Default::default()
        };
        p.settle(&[m("a", "ra2")], &round, t0 + Duration::from_secs(60));
        assert_eq!(ids(&p), ["a", "b"]);
        assert_eq!(p.entries[0].msg.receipt, "ra2");
        assert_eq!(p.entries[0].since, t0);
        // Past their age they go, retried or not.
        p.settle(&[m("a", "ra2")], &round, t0 + MAX_DELETE_AGE);
        assert!(p.entries.is_empty());
        // The cap: the oldest go first.
        let many: Vec<MessageIds> = (0..MAX_PENDING_DELETES + 5)
            .map(|i| m(&format!("m{i}"), "r"))
            .collect();
        let round = DeleteRound {
            retry: many.clone(),
            error: Some("x".into()),
            ..Default::default()
        };
        p.settle(&many, &round, t0);
        assert_eq!(p.entries.len(), MAX_PENDING_DELETES);
        assert_eq!(p.entries[0].msg.id, "m5");
        // A message deleted on a later round leaves; untouched ones stay.
        p.settle(&[m("m5", "r")], &DeleteRound::default(), t0);
        assert_eq!(p.entries.len(), MAX_PENDING_DELETES - 1);
        assert_eq!(p.entries[0].msg.id, "m6");
    }

    /// Q1 (feed-scheduling.md §7 Errors, core.md §9): the delete streak ends only when deletes go
    /// through with nothing pending. An entry that can't succeed with its receipt handle is a
    /// failure and waits for a fresh handle; one that ages out (or is dropped past the cap)
    /// without a delete going through keeps the streak, so a delete that always fails reaches the
    /// alert's threshold.
    #[test]
    fn a_delete_streak_ends_only_when_a_delete_goes_through() {
        let t0 = tokio::time::Instant::now();
        let mut p = Pending::default();
        // A retryable failure: failing, retried after the backoff.
        let failed = DeleteRound {
            retry: vec![m("a", "ra1")],
            error: Some("InternalError".into()),
            ..Default::default()
        };
        assert!(matches!(
            p.settle(&[m("a", "ra1")], &failed, t0),
            Streak::Failing(_)
        ));
        assert!(p.due(t0).is_empty(), "the backoff holds the retry");
        assert_eq!(p.due(t0 + backoff(1)).len(), 1);
        // It ages out still failing: nothing pending, but the streak stays.
        let t1 = t0 + MAX_DELETE_AGE;
        assert_eq!(
            p.settle(&[m("a", "ra2")], &failed, t1),
            Streak::Failing("InternalError".into())
        );
        assert!(p.entries.is_empty());
        assert_eq!(
            p.settle(&[], &DeleteRound::default(), t1),
            Streak::Ended,
            "a round that tried nothing pending and had nothing to age"
        );
        let mut p = Pending::default();
        p.settle(&[m("a", "ra1")], &failed, t0);
        // Another message's delete goes through as "a" ages out: the streak stays.
        assert_eq!(
            p.settle(&[m("b", "rb1")], &DeleteRound::default(), t1),
            Streak::Unchanged
        );
        assert!(p.entries.is_empty());
        // An entry that can't succeed with its handle: a failure, kept without a retry until its
        // message comes back with a fresh handle; that one goes through and ends the streak.
        let mut p = Pending::default();
        let stale = DeleteRound {
            stale: vec![m("c", "rc1")],
            error: Some("an entry of a delete failed (AccessDenied)".into()),
            ..Default::default()
        };
        assert!(matches!(
            p.settle(&[m("c", "rc1")], &stale, t0),
            Streak::Failing(_)
        ));
        assert_eq!(ids(&p), ["c"]);
        assert!(
            p.due(t0 + MAX_BACKOFF).is_empty(),
            "no retry with a handle that can't succeed"
        );
        assert!(p.refresh(&m("c", "rc2")), "it came back");
        assert!(!p.refresh(&m("d", "rd1")), "not pending");
        let due = p.due(t0 + backoff(1));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].receipt, "rc2", "retried with the fresh handle");
        assert_eq!(
            p.settle(&due, &DeleteRound::default(), t0 + backoff(1)),
            Streak::Ended
        );
        assert!(p.entries.is_empty() && p.next_try.is_none() && p.failures == 0);
    }
}
