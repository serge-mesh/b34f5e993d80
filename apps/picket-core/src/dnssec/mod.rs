//! Async DNSSEC validation of logged answers from core, and the cross-check of unsigned answers
//! (core.md §8).
//!
//! - **Candidates** ([`candidate`]): after ingest, the log analysis hands each batch of records
//!   to [`admit`] (light lane, never delaying ingest or the ack). Each `q` record with decision
//!   `allow` or `servfail` counts once in `dnssec_answers{edge}` and once in
//!   `dnssec_coverage{edge, class, outcome}`: at once under `edge`, `forward_zone`,
//!   `plain_upstream` or `off`, or when its check ends under the check's result. Admission is
//!   once per record: its key stays in `dnssec_admitted` until the analysis marks it analysed
//!   ([`Admission`], [`admitted`]), so a batch that runs again counts and joins nothing twice.
//! - **Queue** ([`queue`]): `dnssec_queue` in `core.db`, worked by [`start`]'s loop in the light
//!   lane. `dnssec.max_per_minute` limits the validator's network requests ([`validator::Limiter`]),
//!   not its local checks. While no member of `dnssec.group` is reachable, items that need a
//!   request wait without using an attempt. A request that fails after a member was reached
//!   (timeout, SERVFAIL, REFUSED, HTTP 403, Indeterminate) is retried with backoff (30 s → 30 min,
//!   at most 10 attempts), then the outcome is Indeterminate; a SERVFAIL candidate's query isn't
//!   retried.
//!   Items older than the retention window, or over the queue's cap, are dropped and counted.
//!   Validation and dropping by age wait until the wall clock is synchronised (README §2 Clocks:
//!   signatures are checked against it).
//! - **Validation** ([`validator`]): hickory's `DnssecDnsHandle` over an adapter that answers the
//!   logged question from the logged wire and sends every other query from core to a member of
//!   `dnssec.group` ([`resolver`], #72) with DO=1 and CD=1, through the client the cross-check
//!   shares ([`group`]).
//! - **Outcomes:** `dnssec_results{outcome}`, `dnssec_fallback`; Bogus raises `dnssec_bogus`,
//!   one per zone where validation broke, with the RFC 8914 code, hickory's proof error, the
//!   validator's upstream group and the members that answered (with their route), the names,
//!   edges and clients (each with its own group) and, as
//!   evidence (charged to the shared evidence budget), the validator's DNSKEY and DS answers and
//!   the copied records. A record that takes a known Bogus result joins that alert's names,
//!   edges, clients and groups. While candidates wait and none is validated (Secure, Insecure or
//!   Bogus) for an hour, `dnssec_unavailable`.
//! - A result needs its queue item to still exist.
//! - **Cross-check** ([`crosscheck`]): the negative check of Insecure answers and the sinkhole
//!   check, through a second resolver, raising `upstream_disagrees`.
//! - **UI** ([`api`]): `GET dnssec/queue`, `GET dnssec/results`. Results stored send the
//!   coalesced `dnssec` event, and every other change to either queue (queued, joined, retried,
//!   waiting, a cross-check ended, dropped, stamped) `dnssec_queued` (api.md §7,
//!   `web::events::DnssecQueuedEvent`), so the queue view needn't poll while its socket is open.

pub mod api;
pub mod candidate;
pub mod crosscheck;
pub mod group;
pub mod queue;
pub mod resolver;
pub mod validator;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use hickory_net::proto::dnssec::TrustAnchors;
use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use self::candidate::{Class, PartsCache};
use self::queue::{Admit, Admitted, Context, Item, Kind, RecRef};
use self::validator::{ChainCache, ChainResolver, CryptoMemo, Limiter, Outcome, Shared, Subject, Verdict};
use crate::alerts::{Changes, RaiseSpec, Severity};
use crate::logs::record::Rec;
use crate::state::{AppState, SharedState};
// Changes to the queues, for the coalesced `dnssec_queued` UI event (api.md §7).
use crate::web::events::DnssecQueuedEvent as QueueChanges;

/// The most items one turn takes.
const TURN_ITEMS: usize = 64;
/// Validations run at once.
const CONCURRENCY: usize = 4;
/// Network requests one validation makes, about (a chain not cached yet: DNSKEY and DS per zone
/// level): turns are sized to the rate with it ([`turn_items`]).
const REQUESTS_PER_ITEM: usize = 4;
/// A turn starts no new validation after this long; those running finish, and their results
/// are stored as they end.
const TURN_BUDGET: Duration = Duration::from_secs(60);
/// The loop's idle tick.
const TICK: Duration = Duration::from_secs(5);
/// How long an item waits while no member of `dnssec.group` is reachable.
const WAIT_UNREACHABLE: Duration = Duration::from_secs(30);
/// Retries of a failed request (core.md §8).
pub const MAX_ATTEMPTS: i64 = 10;
const BACKOFF_MIN: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);
/// Names one `dnssec_bogus` alert lists.
const MAX_ALERT_NAMES: usize = 100;

/// The items one turn takes at `dnssec.max_per_minute` (core.md §8: work beyond the rate waits):
/// about a minute of requests, between [`CONCURRENCY`] and [`TURN_ITEMS`]. With [`TURN_BUDGET`]
/// and results stored as each validation ends, a turn stays short at any rate, so a restart
/// loses only the validations in flight, `dnssec_unavailable` sees each result as it is
/// stored, and the turn's job time isn't hours of token waits.
pub fn turn_items(max_per_minute: u32) -> usize {
    (usize::try_from(max_per_minute).unwrap_or(usize::MAX) / REQUESTS_PER_ITEM).clamp(CONCURRENCY, TURN_ITEMS)
}

/// The backoff before attempt `attempts + 1`: 30 s doubling to 30 min, ±20 % (core.md §8).
pub fn backoff(attempts: i64) -> Duration {
    crate::queues::Backoff {
        first: BACKOFF_MIN,
        cap: BACKOFF_MAX,
        jitter: true,
    }
    .delay(u32::try_from(attempts).unwrap_or(0))
}

/// The DNSSEC runtime shared through [`AppState`].
pub struct Dnssec {
    pub cache: Arc<ChainCache>,
    pub limiter: Arc<Limiter>,
    pub memo: CryptoMemo,
    pub parts: PartsCache,
    pub crosscheck: crosscheck::Runtime,
    /// The client the audit and the cross-check share for their groups (#72).
    pub group: group::GroupClient,
    resolver: Mutex<Option<Arc<dyn ChainResolver>>>,
    anchors: Mutex<Option<Arc<TrustAnchors>>>,
    turn: tokio::sync::Mutex<()>,
    batch: Arc<crate::queues::Claims<()>>,
    pub(crate) claims: Arc<crate::queues::Claims<i64>>,
    paused: AtomicBool,
    cap: std::sync::atomic::AtomicI64,
    /// Items may wait for their stamps ([`restamp`]): set at start and by an admission while
    /// the wall clock isn't synchronised.
    unstamped: AtomicBool,
}

impl Default for Dnssec {
    fn default() -> Self {
        Self {
            cache: Arc::new(ChainCache::default()),
            limiter: Arc::new(Limiter::new(120)),
            memo: CryptoMemo::default(),
            parts: PartsCache::default(),
            crosscheck: crosscheck::Runtime::default(),
            group: group::GroupClient::default(),
            resolver: Mutex::new(None),
            anchors: Mutex::new(None),
            turn: Default::default(),
            claims: Default::default(),
            batch: Default::default(),
            paused: AtomicBool::new(false),
            cap: std::sync::atomic::AtomicI64::new(queue::QUEUE_CAP),
            unstamped: AtomicBool::new(true),
        }
    }
}

impl Dnssec {
    /// Replaces the chain resolver (tests: a local zone set).
    pub fn set_resolver(&self, r: Arc<dyn ChainResolver>) {
        if let Ok(mut g) = self.resolver.lock() {
            *g = Some(r);
        }
    }

    /// Replaces hickory's built-in root KSKs (tests: their own signed root).
    pub fn set_trust_anchors(&self, a: TrustAnchors) {
        if let Ok(mut g) = self.anchors.lock() {
            *g = Some(Arc::new(a));
        }
        self.memo.clear();
        self.cache.clear();
    }

    /// Stops (or resumes) the background loop's work (tests drive [`drain`] themselves).
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
        if !paused {
            self.claims.wake.notify_one();
        }
    }

    pub fn wake(&self) {
        self.claims.wake.notify_one();
    }

    /// The running validations and their last run time, for the queue report. Each item is
    /// claimed and started inside its batch's job, so its own wait is always about zero: the wait
    /// reported is the batch's, from its dispatch until the light lane starts it.
    pub(crate) fn running_keys(&self) -> (crate::queues::Activity, Vec<i64>) {
        let (mut activity, keys) = self.claims.running_keys();
        activity.wait_ms = self.batch.activity().wait_ms;
        (activity, keys)
    }

    /// Lowers the queue's cap (tests).
    pub fn set_queue_cap(&self, cap: i64) {
        self.cap.store(cap.max(1), Ordering::Relaxed);
    }

    fn shared(&self) -> Option<Shared> {
        let resolver = self.resolver.lock().ok()?.clone()?;
        let anchors = self
            .anchors
            .lock()
            .ok()
            .and_then(|a| a.clone())
            .unwrap_or_else(|| Arc::new(TrustAnchors::default()));
        Some(Shared {
            resolver,
            cache: self.cache.clone(),
            limiter: self.limiter.clone(),
            anchors,
        })
    }
}

/// Starts the DNSSEC and cross-check loops.
pub fn start(state: &SharedState, opts: &crate::modules::download::client::HttpOptions) {
    {
        let mut g = state.dnssec.resolver.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_none() {
            *g = Some(Arc::new(resolver::GroupResolver::new(Arc::downgrade(state))));
        }
    }
    state.dnssec.group.init(opts);
    // Validation. A turn may wait on `dnssec.max_per_minute` tokens for long (work beyond the
    // rate waits, core.md §8), so the cross-check and the monitor run in their own loops.
    tokio::spawn(crate::queues::run::<Validation>(state.clone()));
    tokio::spawn(crate::queues::run::<crosscheck::Checks>(state.clone()));
    // Queue gauges every 30 s; `dnssec_unavailable` every minute.
    let st = state.clone();
    tokio::spawn(async move {
        let mut last_unavailable: Option<tokio::time::Instant> = None;
        loop {
            if !st.dnssec.paused.load(Ordering::Relaxed)
                && last_unavailable.is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
            {
                last_unavailable = Some(tokio::time::Instant::now());
                if let Err(e) = unavailable_check(&st).await {
                    tracing::warn!(error = %format!("{e:#}"), "dnssec_unavailable check failed");
                }
            }
            tokio::select! {
                _ = st.shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    });
}

/// One metric increment: (name, labels, event time in ms, n).
type Count = (String, crate::metrics::Labels, i64, f64);

fn coverage(edge: &str, class: &str, outcome: &str, ts_ms: i64, n: f64) -> Count {
    (
        "dnssec_coverage".into(),
        crate::metrics::labels(edge, &[("class", class), ("outcome", outcome)]),
        ts_ms,
        n,
    )
}

/// The coverage counts of an item's records under `class` (`outcome` for class `fallback`).
fn coverage_of(ctx: &Context, class: &str, outcome: &str) -> Vec<Count> {
    let mut out = Vec::new();
    for (edge, bins) in &ctx.cov {
        for (bin, n) in bins {
            out.push(coverage(edge, class, outcome, *bin, *n as f64));
        }
    }
    out
}

/// The record's device, else its client address.
fn client_of(r: &Rec) -> String {
    r.device.clone().unwrap_or_else(|| r.client_ip.clone())
}

/// The records one [`admit`] took. Their keys stay in `dnssec_admitted` until the analysis has
/// marked them analysed in their partition ([`admitted`]): a batch cut off between its
/// admission and that marker runs again, and then counts, queues and joins nothing twice
/// (core.md §8: each record counts once).
#[derive(Debug, Default)]
#[must_use = "pass it to dnssec::admitted once the records are marked analysed"]
pub struct Admission {
    keys: Vec<(String, String, i64)>,
}

/// Forgets the admission keys of records now marked analysed (see [`Admission`]). A failure
/// only leaves keys that the age sweep deletes later.
pub async fn admitted(state: &SharedState, a: Admission) {
    if a.keys.is_empty() {
        return;
    }
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            {
                let mut st = tx.prepare_cached(
                    "DELETE FROM dnssec_admitted WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3",
                )?;
                for (e, b, s) in &a.keys {
                    st.execute(params![e, b, s])?;
                }
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
    if let Err(e) = r {
        tracing::warn!(error = %format!("{e:#}"), "cannot forget DNSSEC admission keys; the age sweep does");
    }
}

/// Admits the DNSSEC and cross-check candidates among `recs`, records the analysis just
/// passed over (core.md §8), and counts `dnssec_answers` and the coverage classes known now.
pub async fn admit(state: &SharedState, recs: &[Rec]) -> anyhow::Result<Admission> {
    let relevant: Vec<Rec> = recs
        .iter()
        .filter(|r| r.decision == "allow" || r.decision == "servfail")
        .cloned()
        .collect();
    if relevant.is_empty() {
        return Ok(Admission::default());
    }
    let settings = state.settings();
    let enabled = settings.dnssec.audit.enabled;
    let model = state.analysis.model(state).await?;
    let st = state.clone();
    let cap = state.dnssec.cap.load(Ordering::Relaxed);
    let recs2 = relevant.clone();
    // Classify on a read connection (published config parts; the cross-check's scope check).
    let classes: Vec<(Class, Option<Vec<std::net::IpAddr>>)> = {
        let model = model.clone();
        let cc = settings.crosscheck.clone();
        // The upstreams' block page addresses (#12: each upstream's, its preset's or its own).
        let block_page = state.config.refs().block_page_ips.clone();
        state
            .db
            .read(move |c| {
                let current = Arc::new(candidate::ConfigParts::from_model(&model));
                let mut out = Vec::with_capacity(recs2.len());
                for r in &recs2 {
                    let short = candidate::config_short(r);
                    let parts = st
                        .dnssec
                        .parts
                        .get(c, &r.edge, &short)?
                        .unwrap_or_else(|| current.clone());
                    let class = candidate::classify(r, &parts, enabled);
                    let sink = if cc.enabled && cc.sinkhole && cc.group.is_some() {
                        crosscheck::sinkhole_candidate(c, &st.entries, &model, &parts, r, &block_page)?
                    } else {
                        None
                    };
                    out.push((class, sink));
                }
                Ok::<_, anyhow::Error>(out)
            })
            .await?
    };
    let now = state.clock.now();
    let now_s = crate::util::ts(&now);
    // The dedupe windows and the items' stamps need the wall clock (README §2 Clocks): while it
    // isn't synchronised, no result is reused by its time and new items wait for their stamps.
    let synced = state.clock.synced();
    let window = settings.dnssec.dedupe_window.as_duration();
    let dedupe_from = synced.then(|| crate::util::ts(&crate::util::window_start(now, window)));
    let cc_window = settings.crosscheck.dedupe_window.as_duration();
    let cc_from = synced.then(|| crate::util::ts(&crate::util::window_start(now, cc_window)));
    let rows: Vec<(Rec, Class, Option<Vec<std::net::IpAddr>>)> = relevant
        .into_iter()
        .zip(classes)
        .map(|(r, (c, s))| (r, c, s))
        .collect();
    let alerts = state.alerts.clone();
    let group = Some(model.settings.dnssec.group.clone());
    let clock = state.clock.clone();
    let coalesced = state.events.coalesced().clone();
    let (woke, keys, ch, new_alerts) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let cx = AdmitCtx {
                alerts: &alerts,
                group: group.as_deref(),
                now,
                now_s: &now_s,
                dedupe_from: dedupe_from.as_deref(),
                cc_from: cc_from.as_deref(),
            };
            let mut acc = Admitting {
                sizes: queue::Sizes::load(&tx, cap)?,
                cc_sizes: crosscheck::Sizes::load(&tx)?,
                counts: Vec::new(),
                queued: false,
                newly: QueueChanges::default(),
                ch: Changes::default(),
                new_alerts: Vec::new(),
            };
            let mut keys: Vec<(String, String, i64)> = Vec::with_capacity(rows.len());
            for (r, class, sink) in &rows {
                // Once per record (see [`Admission`]); a key found from an earlier run is
                // released with this batch too.
                keys.push((r.edge.clone(), r.boot.clone(), r.seq));
                admit_record(&tx, &cx, r, class, sink.as_deref(), &mut acc)?;
            }
            // The counts commit with the admission markers (README §2 Restarts: a stop or a
            // failed metrics write loses none, and a batch admitted again adds none); the
            // analysis moves them to metrics.db after its own commit.
            crate::metrics::outbox::queue_in(&tx, &acc.counts, &clock)?;
            tx.commit()?;
            alerts.committed(&acc.ch);
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.dnssec_queued(&acc.newly);
            Ok::<_, anyhow::Error>((acc.queued, keys, acc.ch, acc.new_alerts))
        })
        .await?;
    if !synced {
        // Set after the commit: a re-stamp that ran meanwhile didn't see these items.
        state.dnssec.unstamped.store(true, Ordering::SeqCst);
    }
    state.alerts.announce(ch);
    start_evidence(state, new_alerts);
    if woke {
        state.dnssec.wake();
        state.dnssec.crosscheck.wake();
    }
    Ok(Admission { keys })
}

/// What every record of an admitted batch shares ([`admit`]).
struct AdmitCtx<'a> {
    alerts: &'a crate::alerts::Alerts,
    group: Option<&'a str>,
    now: Timestamp,
    now_s: &'a str,
    dedupe_from: Option<&'a str>,
    cc_from: Option<&'a str>,
}

/// What admitting a batch gathers in its transaction ([`admit`]).
struct Admitting {
    sizes: queue::Sizes,
    cc_sizes: crosscheck::Sizes,
    counts: Vec<Count>,
    /// Whether an item was queued (the validators and the cross-check wake).
    queued: bool,
    /// Items newly queued for validation and for the cross-check, and records joining a queued
    /// validation (the `dnssec_queued` UI event, api.md §7).
    newly: QueueChanges,
    ch: Changes,
    new_alerts: Vec<(i64, String)>,
}

/// Admits one record of a batch, once: its count, then its validation and cross-check items.
fn admit_record(
    tx: &rusqlite::Transaction<'_>,
    cx: &AdmitCtx<'_>,
    r: &Rec,
    class: &Class,
    sink: Option<&[std::net::IpAddr]>,
    acc: &mut Admitting,
) -> anyhow::Result<()> {
    let new = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO dnssec_admitted(edge_id, boot, seq, ts) VALUES (?1, ?2, ?3, ?4)",
        )?
        .execute(params![r.edge, r.boot, r.seq, r.ts])?;
    if new == 0 {
        return Ok(());
    }
    let ts_ms = r.time().map(|t| t.as_millisecond()).unwrap_or(0);
    acc.counts.push((
        "dnssec_answers".into(),
        crate::metrics::labels(&r.edge, &[]),
        ts_ms,
        1.0,
    ));
    let up = candidate::upstream_of(r);
    let rec = RecRef {
        edge: r.edge.clone(),
        boot: r.boot.clone(),
        seq: r.seq,
        ts: r.ts.clone(),
        client: client_of(r),
        group: up.as_ref().and_then(|u| u.group.clone()),
        profile: r.profile.clone(),
        answered: up.as_ref().and_then(candidate::UpstreamRef::answered),
    };
    let kind = match class {
        Class::NotAnswer => return Ok(()),
        Class::Unchecked(cls) => {
            acc.counts.push(coverage(&r.edge, cls, "", ts_ms, 1.0));
            None
        }
        Class::Answer => Some(Kind::Answer),
        Class::Fallback => Some(Kind::Fallback),
        Class::Servfail => Some(Kind::Servfail),
    };
    if let Some(kind) = kind {
        admit_validation(tx, cx, r, kind, &rec, ts_ms, acc)?;
    }
    if let Some(addrs) = sink {
        admit_sinkhole(tx, cx, r, addrs, &rec, acc)?;
    }
    Ok(())
}

/// Queues a record's validation, joins a queued one, or counts a known result (a Bogus one joins
/// its alert).
fn admit_validation(
    tx: &rusqlite::Transaction<'_>,
    cx: &AdmitCtx<'_>,
    r: &Rec,
    kind: Kind,
    rec: &RecRef,
    ts_ms: i64,
    acc: &mut Admitting,
) -> anyhow::Result<()> {
    let answer = kind == Kind::Answer;
    let a = Admit {
        kind,
        answer_id: r.answer_id.as_deref().filter(|_| answer),
        received_at: r.received_at.as_deref().filter(|_| answer),
        wire: r.answer_wire.as_deref().filter(|_| answer),
        qname: &r.qname,
        qtype: &r.qtype,
        rcode: &r.rcode,
        nodata: candidate::nodata(r),
        rec: rec.clone(),
        ts_ms,
    };
    match queue::admit_in(tx, &a, cx.now_s, cx.dedupe_from, &mut acc.sizes)? {
        Admitted::Queued => {
            acc.queued = true;
            acc.newly.validation += 1;
        }
        Admitted::Joined => acc.newly.joined += 1,
        Admitted::Known(o, fallback, id) => {
            if fallback {
                acc.counts
                    .push(coverage(&r.edge, "fallback", o.as_str(), ts_ms, 1.0));
            } else {
                acc.counts.push(coverage(&r.edge, o.as_str(), "", ts_ms, 1.0));
            }
            if o == Outcome::Bogus
                && let Some(n) = join_bogus_in(
                    cx.alerts,
                    tx,
                    id,
                    &r.qname,
                    &r.qtype,
                    kind,
                    rec,
                    cx.group,
                    &mut acc.ch,
                )?
            {
                acc.new_alerts.push(n);
            }
        }
        Admitted::Dropped => {
            acc.counts.push(coverage(&r.edge, "dropped", "", ts_ms, 1.0));
            acc.counts
                .push(crate::queues::DropReason::Full.metric("dnssec", cx.now, 1.0));
            acc.counts.push((
                "dnssec_dropped".into(),
                crate::metrics::labels("", &[("reason", "full")]),
                cx.now.as_millisecond(),
                1.0,
            ));
        }
    }
    Ok(())
}

/// Queues a record's sinkhole cross-check.
fn admit_sinkhole(
    tx: &rusqlite::Transaction<'_>,
    cx: &AdmitCtx<'_>,
    r: &Rec,
    addrs: &[std::net::IpAddr],
    rec: &RecRef,
    acc: &mut Admitting,
) -> anyhow::Result<()> {
    let res = crosscheck::admit_in(
        tx,
        &crosscheck::Flag {
            check: crosscheck::Check::Sinkhole,
            qname: &r.qname,
            qtype: &r.qtype,
            rcode: &r.rcode,
            addrs: addrs.to_vec(),
            rec: rec.clone(),
            carried: None,
        },
        cx.now_s,
        cx.cc_from,
        &mut acc.cc_sizes,
    )?;
    if res == crosscheck::Admitted::Queued {
        acc.queued = true;
        acc.newly.crosscheck += 1;
    }
    if res == crosscheck::Admitted::Dropped {
        acc.counts.push(crosscheck::count("sinkhole", "dropped"));
        acc.counts
            .push(crate::queues::DropReason::Full.metric("crosscheck", cx.now, 1.0));
    }
    Ok(())
}

/// Starts (or resumes) the evidence capture of `dnssec_bogus` alerts just raised: their rules
/// went in with the raise.
fn start_evidence(state: &SharedState, alerts: Vec<(i64, String)>) {
    for (id, zone) in alerts {
        let st = state.clone();
        tokio::spawn(async move {
            let rule = crate::logs::evidence::EvidenceRule {
                domain: zone,
                ..Default::default()
            };
            if let Err(e) = crate::logs::evidence::start(&st, id, rule).await {
                tracing::warn!(error = %format!("{e:#}"), alert = id, "dnssec_bogus evidence capture failed to start");
            }
        });
    }
}

/// Moves queued metric increments to metrics.db (README §2 Restarts: they were queued with the
/// effects that produced them; what fails here waits for the next flush).
async fn flush_counts(state: &SharedState) {
    if let Err(e) = crate::metrics::outbox::flush(state).await {
        tracing::warn!(error = %format!("{e:#}"), "DNSSEC counts wait in the metric outbox");
    }
}

/// Stamps the items admitted while the wall clock wasn't synchronised (README §2 Clocks), once it
/// is: before their age, their due time or `dnssec_unavailable` is decided by those stamps.
async fn restamp(state: &SharedState) -> anyhow::Result<()> {
    if !state.clock.synced() || !state.dnssec.unstamped.swap(false, Ordering::SeqCst) {
        return Ok(());
    }
    let coalesced = state.events.coalesced().clone();
    let clock = state.clock.clone();
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let now = clock.now_ts();
            let n = queue::restamp_in(&tx, &now)? + crosscheck::restamp_in(&tx, &now)?;
            tx.commit()?;
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.dnssec_queued(&QueueChanges {
                stamped: u64::try_from(n).unwrap_or(u64::MAX),
                ..QueueChanges::default()
            });
            Ok::<_, anyhow::Error>(n)
        })
        .await;
    match r {
        Ok(n) => {
            if n > 0 {
                tracing::info!(
                    items = n,
                    "DNSSEC and cross-check items admitted before the clock was synchronised are stamped now"
                );
            }
            Ok(())
        }
        Err(e) => {
            state.dnssec.unstamped.store(true, Ordering::SeqCst);
            Err(e)
        }
    }
}

/// One turn: drops items past the retention window, then validates the due items. Both wait
/// until the wall clock is synchronised (README §2 Clocks): signatures are checked against it,
/// and a drop by age can't be undone.
pub async fn turn(state: &SharedState) -> anyhow::Result<usize> {
    let settings = state.settings();
    let _turn = state.dnssec.turn.lock().await;
    state.dnssec.limiter.set_rate(settings.dnssec.max_per_minute);
    if !state.clock.synced() {
        return Ok(0);
    }
    restamp(state).await?;
    drop_old(state).await?;
    if !settings.dnssec.audit.enabled || state.scheduler.light.is_full() {
        return Ok(0);
    }
    let Some(shared) = state.dnssec.shared() else {
        return Ok(0);
    };
    let now_s = state.clock.now_ts();
    let limit = turn_items(settings.dnssec.max_per_minute);
    let items = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(queue::due(c, &now_s, limit)?))
        .await?;
    if items.is_empty() {
        return Ok(0);
    }
    // A logged answer can still validate from the memo or cached chain while no member of the
    // audit's group is reachable. Fall-backs and rows already waiting for one need a reachable
    // member.
    let items = if items
        .iter()
        .any(|it| it.waiting_upstream || it.kind != Kind::Answer)
        && !shared.resolver.available().await
    {
        let (held, ready): (Vec<_>, Vec<_>) = items
            .into_iter()
            .partition(|it| it.waiting_upstream || it.kind != Kind::Answer);
        let held = held
            .into_iter()
            .map(|it| {
                (
                    it,
                    Verdict {
                        unreachable: true,
                        ..Verdict::default()
                    },
                )
            })
            .collect();
        apply(state, held).await?;
        if ready.is_empty() {
            return Ok(0);
        }
        ready
    } else {
        items
    };
    let st = state.clone();
    let Ok(claim) = state.dnssec.batch.claim((), 1) else {
        return Ok(0);
    };
    let job = claim.spawn(&state.scheduler.light, &["dnssec"], move |_| async move {
        if !st.clock.synced() || !st.settings().dnssec.audit.enabled {
            return Ok(0);
        }
        // Results are stored as validations end, a few at a time (core.md §8); no validation
        // starts after the turn's budget, and the items left wait for the next turn.
        let started = tokio::time::Instant::now();
        let mut ended = futures_util::stream::iter(items)
            .take_while(move |_| std::future::ready(started.elapsed() < TURN_BUDGET))
            .map(|it| {
                let shared = shared.clone();
                let st = st.clone();
                async move {
                    if !st.clock.synced() || !st.settings().dnssec.audit.enabled {
                        return None;
                    }
                    let mut claim = st.dnssec.claims.claim(it.id, limit).ok()?;
                    claim.start();
                    let v = check(&st, &shared, &it).await;
                    Some((it, v, claim))
                }
            })
            .buffer_unordered(CONCURRENCY)
            .ready_chunks(CONCURRENCY);
        let mut n = 0;
        while let Some(results) = ended.next().await {
            let (results, claims): (Vec<_>, Vec<_>) = results
                .into_iter()
                .flatten()
                .map(|(item, verdict, claim)| ((item, verdict), claim))
                .unzip();
            n += results.len();
            apply(&st, results).await?;
            drop(claims);
        }
        Ok::<_, anyhow::Error>(n)
    });
    match job {
        Some(h) => h.await.map_err(|e| anyhow::anyhow!("dnssec job: {e}"))?,
        None => Ok(0),
    }
}

struct Validation;

impl crate::queues::ItemQueue for Validation {
    fn wake(state: &SharedState) -> &tokio::sync::Notify {
        &state.dnssec.claims.wake
    }
    async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
        if !state.dnssec.paused.load(Ordering::Relaxed) {
            turn(state).await?;
        }
        Ok(TICK)
    }
}

/// Runs turns until no item is due (tests).
pub async fn drain(state: &SharedState) -> anyhow::Result<usize> {
    let mut total = 0;
    for _ in 0..100 {
        let n = turn(state).await?;
        total += n;
        if n == 0 {
            break;
        }
    }
    Ok(total)
}

fn epoch(ts: Option<&str>, now: Timestamp) -> u64 {
    ts.and_then(crate::util::parse_ts)
        .map(|t| u64::try_from(t.as_second()).unwrap_or(0))
        .unwrap_or_else(|| u64::try_from(now.as_second()).unwrap_or(0))
}

/// Validates one item.
async fn check(state: &AppState, shared: &Shared, it: &Item) -> Verdict {
    let (Some(qname), Some(qtype)) = (
        validator::parse_name(&it.qname),
        validator::parse_qtype(&it.qtype),
    ) else {
        return Verdict {
            outcome: Some(Outcome::Indeterminate),
            proof: Some("the name or type can't be queried".into()),
            ..Verdict::default()
        };
    };
    let query = validator::question(&qname, qtype);
    match (it.kind, &it.wire, &it.answer_id) {
        (Kind::Answer, Some(wire), Some(id)) => {
            let t = epoch(it.received_at.as_deref(), state.clock.now());
            if let Some(v) = state.dnssec.memo.get(id, t) {
                return v;
            }
            let v = validator::validate(shared, Subject::Logged { query, wire }, t).await;
            state.dnssec.memo.put(id, &v);
            v
        }
        _ => {
            let t = u64::try_from(state.clock.now().as_second()).unwrap_or(0);
            validator::validate(shared, Subject::Fallback { query }, t).await
        }
    }
}

/// Applies a turn's verdicts.
async fn apply(state: &SharedState, results: Vec<(Item, Verdict)>) -> anyhow::Result<()> {
    let model = state.analysis.model(state).await?;
    let group = Some(model.settings.dnssec.group.clone());
    let now = state.clock.now();
    let settings = state.settings();
    let cc = settings.crosscheck.clone();
    let cc_from = crate::util::ts(&crate::util::window_start(now, cc.dedupe_window.as_duration()));
    let total_bytes = u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024;
    let alerts = state.alerts.clone();
    let st = state.clone();
    let (new_alerts, ch) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let cx = ApplyCtx {
                alerts: &alerts,
                capture: &st.analysis.capture,
                group: group.as_deref(),
                now,
                now_s: crate::util::ts(&now),
                cc: &cc,
                cc_from: &cc_from,
                total_bytes,
            };
            let mut acc = Applying {
                cc_sizes: crosscheck::Sizes::load(&tx)?,
                ch: Changes::default(),
                counts: Vec::new(),
                stored: BTreeMap::new(),
                new_alerts: Vec::new(),
                changed: QueueChanges::default(),
            };
            for (it, v) in &results {
                apply_one(&tx, &cx, it, v, &mut acc)?;
            }
            // The counts commit with the results (README §2 Restarts).
            crate::metrics::outbox::queue_in(&tx, &acc.counts, &st.clock)?;
            tx.commit()?;
            alerts.committed(&acc.ch);
            // On the writer, right after the commit (`web::events` module docs).
            st.events.coalesced().dnssec(&acc.stored);
            st.events.coalesced().dnssec_queued(&acc.changed);
            Ok::<_, anyhow::Error>((acc.new_alerts, acc.ch))
        })
        .await?;
    state.alerts.announce(ch);
    flush_counts(state).await;
    start_evidence(state, new_alerts);
    state.dnssec.crosscheck.wake();
    Ok(())
}

/// What every verdict of a batch is applied with ([`apply`]).
struct ApplyCtx<'a> {
    alerts: &'a crate::alerts::Alerts,
    capture: &'a crate::logs::evidence::Capture,
    group: Option<&'a str>,
    now: Timestamp,
    now_s: String,
    cc: &'a crate::settings::Crosscheck,
    cc_from: &'a str,
    total_bytes: u64,
}

/// What applying a batch gathers in its transaction ([`apply`]).
struct Applying {
    cc_sizes: crosscheck::Sizes,
    ch: Changes,
    counts: Vec<Count>,
    /// Results stored, by outcome (the `dnssec` UI event, api.md §7).
    stored: BTreeMap<String, u64>,
    new_alerts: Vec<(i64, String)>,
    /// Items rescheduled, and negative cross-checks newly queued (the `dnssec_queued` UI event,
    /// api.md §7: the queue view changes without a result).
    changed: QueueChanges,
}

/// Applies one verdict: its item waits for an unreachable resolver, is retried, or its result is
/// stored.
fn apply_one(
    tx: &rusqlite::Transaction<'_>,
    cx: &ApplyCtx<'_>,
    it: &Item,
    v: &Verdict,
    acc: &mut Applying,
) -> anyhow::Result<()> {
    let fallback = it.kind != Kind::Answer;
    if fallback && !v.unreachable {
        acc.counts.push((
            "dnssec_fallback".into(),
            crate::metrics::Labels::new(),
            cx.now.as_millisecond(),
            1.0,
        ));
    }
    if v.unreachable {
        let next =
            crate::util::ts(&(cx.now + jiff::SignedDuration::try_from(WAIT_UNREACHABLE).unwrap_or_default()));
        // Its `next_at` moves on, which `GET dnssec/queue` shows and orders by: a change of the
        // queue view (counted only when the item is still queued).
        if queue::reschedule_in(tx, it.id, it.attempts, &next, true)? {
            acc.changed.waiting += 1;
        }
        return Ok(());
    }
    let attempts = it.attempts + i64::from(v.retry());
    if v.retry()
        && it.kind != Kind::Servfail
        && crate::queues::RetryBudget(MAX_ATTEMPTS)
            .after_failure(it.attempts)
            .is_ok()
    {
        let next = crate::util::ts(
            &(cx.now + jiff::SignedDuration::try_from(backoff(attempts)).unwrap_or_default()),
        );
        if queue::reschedule_in(tx, it.id, attempts, &next, false)? {
            acc.changed.retried += 1;
        }
        return Ok(());
    }
    store_result(tx, cx, it, v, attempts, acc)
}

/// Stores a verdict's result: its counts, a Bogus one's alert and evidence, and an Insecure one's
/// negative cross-check.
fn store_result(
    tx: &rusqlite::Transaction<'_>,
    cx: &ApplyCtx<'_>,
    it: &Item,
    v: &Verdict,
    attempts: i64,
    acc: &mut Applying,
) -> anyhow::Result<()> {
    let outcome = if v.stale || v.failed.is_some() {
        Outcome::Indeterminate
    } else {
        v.outcome.unwrap_or(Outcome::Indeterminate)
    };
    // The group the verdict's queries went to, from the members that answered them (an edit of
    // `dnssec.group` while it ran never relabels it); the setting when none was asked (everything
    // came from the logged wire or the memo).
    let group = v
        .answered
        .first()
        .map(|a| a.group.clone())
        .or_else(|| cx.group.map(str::to_string));
    let detail = json!({
        "kind": it.kind.as_str(),
        "ede": v.ede,
        "proof": v.proof.as_deref().or(v.failed.as_deref()),
        "zone": v.zone,
        "group": group,
        "answered_by": v.answered,
        "rcode": v.rcode,
        "attempts": attempts,
        "requests": v.requests,
        "reused": v.reused,
        "edges": it.ctx.edges,
        "clients": it.ctx.clients,
        "groups": it.ctx.groups,
    });
    let Some(ctx) = queue::finish_in(tx, it, outcome, &detail, &cx.now_s)? else {
        return Ok(());
    };
    *acc.stored.entry(outcome.as_str().to_string()).or_insert(0) += 1;
    acc.counts.push((
        "dnssec_results".into(),
        crate::metrics::labels("", &[("outcome", outcome.as_str())]),
        cx.now.as_millisecond(),
        1.0,
    ));
    if it.kind != Kind::Answer {
        acc.counts.extend(coverage_of(&ctx, "fallback", outcome.as_str()));
    } else {
        acc.counts.extend(coverage_of(&ctx, outcome.as_str(), ""));
    }
    if outcome == Outcome::Bogus {
        let by = Validator {
            group: group.as_deref(),
            answered: &v.answered,
        };
        if let Some(id) = raise_bogus_in(cx.alerts, tx, it, v, &ctx, &by, &mut acc.ch)? {
            acc.new_alerts.push(id);
        }
        if let Some(key) = bogus_key(it, v) {
            add_chain_evidence_in(cx.capture, tx, &key, v, cx.total_bytes)?;
        }
    }
    // The negative cross-check takes Insecure answers that look like an upstream blocking the
    // name (core.md §8).
    if outcome == Outcome::Insecure
        && cx.cc.enabled
        && cx.cc.negative
        && cx.cc.group.is_some()
        && candidate::negative_candidate(&ctx.rcode, &it.qtype, ctx.nodata)
    {
        let res = crosscheck::admit_negative_in(tx, it, &ctx, &cx.now_s, cx.cc_from, &mut acc.cc_sizes)?;
        if res == crosscheck::Admitted::Dropped {
            acc.counts.push(crosscheck::count("negative", "dropped"));
            acc.counts
                .push(crate::queues::DropReason::Full.metric("crosscheck", cx.now, 1.0));
        }
        if res == crosscheck::Admitted::Queued {
            acc.changed.crosscheck += 1;
        }
    }
    Ok(())
}

/// The zone a Bogus verdict keys on: the broken zone, else the name (core.md §8).
fn bogus_zone(it: &Item, v: &Verdict) -> String {
    v.zone
        .clone()
        .unwrap_or_else(|| it.qname.trim_end_matches('.').to_ascii_lowercase())
}

fn bogus_key(it: &Item, v: &Verdict) -> Option<String> {
    let z = bogus_zone(it, v);
    (!z.is_empty()).then(|| format!("dnssec_bogus:{z}"))
}

/// The text of an RFC 8914 code.
pub fn ede_text(code: u16) -> &'static str {
    match code {
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        _ => "Other",
    }
}

/// Adds what `ctx` gathered to the alert's entry for (`qname`, `qtype`), or a new entry while
/// the alert lists fewer than [`MAX_ALERT_NAMES`]: its edges, clients and groups, and who
/// resolved it (each edge and client with its own group). Returns true when anything changed.
fn merge_name(names: &mut Vec<Value>, qname: &str, qtype: &str, kind: Kind, ctx: &Context) -> bool {
    let uses: Vec<Value> = ctx
        .records
        .iter()
        .map(|r| json!({"edge": r.edge, "client": r.client, "group": r.group}))
        .collect();
    let at = names.iter().position(|n| {
        n.get("name").and_then(Value::as_str) == Some(qname)
            && n.get("qtype").and_then(Value::as_str) == Some(qtype)
    });
    let Some(i) = at else {
        if names.len() >= MAX_ALERT_NAMES {
            return false;
        }
        names.push(json!({
            "name": qname,
            "qtype": qtype,
            "kind": kind.as_str(),
            "edges": ctx.edges,
            "clients": ctx.clients,
            "groups": ctx.groups,
            "resolved_by": uses,
        }));
        return true;
    };
    let Some(o) = names.get_mut(i).and_then(Value::as_object_mut) else {
        return false;
    };
    let mut changed = false;
    for (field, add) in [
        ("edges", &ctx.edges),
        ("clients", &ctx.clients),
        ("groups", &ctx.groups),
    ] {
        let mut list: Vec<Value> = o
            .get(field)
            .and_then(|x| x.as_array().cloned())
            .unwrap_or_default();
        for a in add {
            let a = Value::String(a.clone());
            if list.len() < queue::MAX_NAMED && !list.contains(&a) {
                list.push(a);
                changed = true;
            }
        }
        o.insert(field.into(), Value::Array(list));
    }
    let mut list = o
        .get("resolved_by")
        .and_then(|x| x.as_array().cloned())
        .unwrap_or_default();
    for u in uses {
        if list.len() < 50 && !list.contains(&u) {
            list.push(u);
            changed = true;
        }
    }
    o.insert("resolved_by".into(), Value::Array(list));
    changed
}

/// Every edge the alert's names list, sorted.
fn name_edges(names: &[Value]) -> Vec<String> {
    let mut e: Vec<String> = names
        .iter()
        .flat_map(|n| {
            n.get("edges")
                .and_then(|x| x.as_array().cloned())
                .unwrap_or_default()
        })
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    e.sort();
    e.dedup();
    e
}

/// A record that takes a known Bogus result (core.md §8: "a record that shares another's check
/// takes that check's result") joins that result's `dnssec_bogus` alert: its edge, client and
/// upstream group go under the name, as when a record joins a queued item, so the alert names
/// every client that resolved the name. An open alert isn't raised again (the verdict isn't new);
/// a resolved one is (core.md §9 Dedupe: the same key reopens a resolved alert), and a deleted
/// one is raised anew, from the result's verdict. Returns the alert's id and zone when its
/// evidence capture should start.
#[expect(
    clippy::too_many_arguments,
    reason = "one Bogus result joined to its alert in the caller's transaction"
)]
fn join_bogus_in(
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    result_id: i64,
    qname: &str,
    qtype: &str,
    kind: Kind,
    rec: &RecRef,
    group: Option<&str>,
    ch: &mut Changes,
) -> anyhow::Result<Option<(i64, String)>> {
    let Some(detail) = queue::result_detail_in(tx, result_id)? else {
        return Ok(None);
    };
    let zone = detail
        .get("zone")
        .and_then(Value::as_str)
        .filter(|z| !z.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| qname.trim_end_matches('.').to_ascii_lowercase());
    if zone.is_empty() {
        return Ok(None);
    }
    let key = format!("dnssec_bogus:{zone}");
    let old: Option<(String, String)> = tx
        .query_row(
            "SELECT details_json, state FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let mut ctx = Context::default();
    ctx.join(rec, 0);
    match old {
        Some((details, state)) if state == "open" => {
            let Ok(mut details) = serde_json::from_str::<Value>(&details) else {
                return Ok(None);
            };
            let Some(mut names) = details.get("names").and_then(|n| n.as_array().cloned()) else {
                return Ok(None); // a truncated alert keeps what it has
            };
            if !merge_name(&mut names, qname, qtype, kind, &ctx) {
                return Ok(None);
            }
            let edges = name_edges(&names);
            if let Some(o) = details.as_object_mut() {
                o.insert("names".into(), Value::Array(names));
                o.insert("edges".into(), json!(edges));
            }
            alerts.update_details_in(tx, &key, &details, &edges, ch)?;
            Ok(None)
        }
        _ => {
            let ede = detail
                .get("ede")
                .and_then(Value::as_u64)
                .and_then(|e| u16::try_from(e).ok());
            let proof = detail.get("proof").and_then(Value::as_str).map(str::to_string);
            let group = detail.get("group").and_then(Value::as_str).or(group);
            let answered: Vec<validator::Answered> = detail
                .get("answered_by")
                .and_then(|a| serde_json::from_value(a.clone()).ok())
                .unwrap_or_default();
            let by = Validator {
                group,
                answered: &answered,
            };
            let b = Bogus {
                zone,
                ede,
                proof,
                kind,
                qname,
                qtype,
            };
            raise_bogus_with(alerts, tx, &b, &ctx, &by, ch)
        }
    }
}

/// Who answered a verdict's queries: the audit's group and the members that answered (#72).
struct Validator<'a> {
    group: Option<&'a str>,
    answered: &'a [validator::Answered],
}

/// What a `dnssec_bogus` raise names about the verdict.
struct Bogus<'a> {
    zone: String,
    ede: Option<u16>,
    proof: Option<String>,
    kind: Kind,
    qname: &'a str,
    qtype: &'a str,
}

/// Raises `dnssec_bogus` for one Bogus verdict (one alert per broken zone; core.md §8, §9).
/// Returns the alert's id and zone when its evidence capture should start.
fn raise_bogus_in(
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    it: &Item,
    v: &Verdict,
    ctx: &Context,
    by: &Validator<'_>,
    ch: &mut Changes,
) -> anyhow::Result<Option<(i64, String)>> {
    if bogus_key(it, v).is_none() {
        return Ok(None);
    }
    let b = Bogus {
        zone: bogus_zone(it, v),
        ede: v.ede,
        proof: v.proof.clone(),
        kind: it.kind,
        qname: &it.qname,
        qtype: &it.qtype,
    };
    raise_bogus_with(alerts, tx, &b, ctx, by, ch)
}

/// [`raise_bogus_in`] from the verdict's parts (a validation's, or a stored result's).
fn raise_bogus_with(
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    b: &Bogus<'_>,
    ctx: &Context,
    by: &Validator<'_>,
    ch: &mut Changes,
) -> anyhow::Result<Option<(i64, String)>> {
    let zone = b.zone.clone();
    let key = format!("dnssec_bogus:{zone}");
    // The names the alert lists, with their edges and clients, each with its own group.
    let old: Option<String> = tx
        .query_row(
            "SELECT details_json FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |r| r.get(0),
        )
        .optional()?;
    let mut names: Vec<Value> = old
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|d| d.get("names").and_then(|n| n.as_array().cloned()))
        .unwrap_or_default();
    merge_name(&mut names, b.qname, b.qtype, b.kind, ctx);
    let edges = name_edges(&names);
    let details = json!({
        "zone": zone,
        "ede": b.ede,
        "ede_text": b.ede.map(ede_text),
        "proof": b.proof,
        "validator_group": by.group,
        // The members of the group that answered the chain and fallback queries the verdict
        // used, each with its route (#72).
        "validator_answered_by": by.answered,
        "check": if b.kind == Kind::Answer { "logged answer, with the chain from the validator group's view" } else { "the validator group's view (core's own query)" },
        "names": names,
        "edges": edges,
    });
    let title = format!(
        "DNSSEC validation failed for {}{}",
        crate::util::sanitize_for_message(&zone, 128),
        b.ede
            .map(|c| format!(" (EDE {c} {})", ede_text(c)))
            .unwrap_or_default()
    );
    // The alert's `edge` (core.md §9 record) while one edge's records raised it, none once
    // several did; keyed on the zone, so it takes no per-edge share.
    let spec = RaiseSpec::new("dnssec_bogus", Severity::Critical, key, title, details).seen_on_edges(&edges);
    // The evidence rule (records under the zone) goes in with the raise (core.md §9).
    let rule = crate::logs::evidence::EvidenceRule {
        domain: zone.clone(),
        ..Default::default()
    };
    Ok(
        crate::logs::evidence::raise_security_with_rule_in(alerts, tx, &spec, &rule, ch)?
            .map(|id| (id, zone)),
    )
}

/// Keeps the validator's DNSKEY and DS answers as the alert's evidence (source `validator`),
/// each charged to the shared evidence budget (core.md §9 `alerts.evidence_total_mib`).
fn add_chain_evidence_in(
    cap: &crate::logs::evidence::Capture,
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    v: &Verdict,
    total: u64,
) -> rusqlite::Result<()> {
    let Some(id): Option<i64> = tx
        .query_row("SELECT id FROM alerts WHERE dedupe_key = ?1", [key], |r| r.get(0))
        .optional()?
    else {
        return Ok(());
    };
    for a in &v.chain {
        let aid = format!(
            "{}:{}:{}",
            a.qtype.to_ascii_lowercase(),
            a.qname.trim_end_matches('.'),
            &blake3::hash(&a.wire).to_hex()[..16]
        );
        if !cap.add_answer_in(tx, id, &aid, "validator", &a.wire, total)? {
            break;
        }
    }
    Ok(())
}

/// Drops items older than the retention window (core.md §8), counting their records `dropped`
/// (the counts commit with the drop, README §2 Restarts).
async fn drop_old(state: &SharedState) -> anyhow::Result<()> {
    let window = state.settings().retention.query_logs.as_duration();
    let now = state.clock.now();
    let cutoff = crate::queues::expiry_cutoff(now, window);
    let clock = state.clock.clone();
    let coalesced = state.events.coalesced().clone();
    let dropped = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let items = queue::take_old_in(&tx, &cutoff, 1000)?;
            // Admission keys a stop left behind: past the window their partition is gone, so
            // the record can't be analysed again.
            tx.execute("DELETE FROM dnssec_admitted WHERE ts < ?1", [&cutoff])?;
            let mut counts: Vec<Count> = Vec::new();
            for it in &items {
                counts.extend(coverage_of(&it.ctx, "dropped", ""));
                counts.push(crate::queues::DropReason::TooOld.metric("dnssec", now, 1.0));
                counts.push((
                    "dnssec_dropped".into(),
                    crate::metrics::labels("", &[("reason", "too_old")]),
                    now.as_millisecond(),
                    1.0,
                ));
            }
            crate::metrics::outbox::queue_in(&tx, &counts, &clock)?;
            tx.commit()?;
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.dnssec_queued(&QueueChanges {
                dropped: u64::try_from(items.len()).unwrap_or(u64::MAX),
                ..QueueChanges::default()
            });
            Ok::<_, anyhow::Error>(items.len())
        })
        .await?;
    if dropped == 0 {
        return Ok(());
    }
    tracing::info!(
        items = dropped,
        "DNSSEC queue items past the retention window dropped"
    );
    flush_counts(state).await;
    Ok(())
}

/// `dnssec_unavailable` (core.md §8, §9): candidates wait and none is validated. The condition
/// holds since the later of the oldest waiting item's admission and the last validation: a
/// Secure, Insecure or Bogus result (an Indeterminate one, such as a SERVFAIL candidate whose
/// query the edge refused, validated nothing). It survives restarts and clears when the queue is
/// empty; it waits for a synchronised clock (README §2 Clocks).
pub async fn unavailable_check(state: &SharedState) -> anyhow::Result<()> {
    if !state.clock.synced() {
        return Ok(());
    }
    // Items admitted before the clock was synchronised are stamped first: their stamps then
    // were the unsynchronised clock's.
    restamp(state).await?;
    let enabled = state.settings().dnssec.audit.enabled;
    let since = state
        .db
        .read(|c| {
            let oldest: Option<String> = c.query_row(
                "SELECT min(first_seen) FROM dnssec_queue WHERE stamped = 1",
                [],
                |r| r.get(0),
            )?;
            let last: Option<String> = c.query_row(
                "SELECT max(at) FROM dnssec_results WHERE outcome IN ('secure', 'insecure', 'bogus')",
                [],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((oldest, last))
        })
        .await?;
    let now = state.clock.now();
    let held: Option<Timestamp> = match since {
        (Some(oldest), last) if enabled => {
            let o = crate::util::parse_ts(&oldest);
            let l = last.as_deref().and_then(crate::util::parse_ts);
            match (o, l) {
                (Some(o), Some(l)) => Some(o.max(l)),
                (Some(o), None) => Some(o),
                _ => None,
            }
        }
        _ => None,
    };
    let waiting = state
        .db
        .read(|c| {
            let n: i64 = c.query_row("SELECT count(*) FROM dnssec_queue", [], |r| r.get(0))?;
            Ok::<_, anyhow::Error>(n)
        })
        .await?;
    // The audit's group and its members as core asks them (#72).
    let refs = state.config.refs();
    let (group, members): (Option<String>, Vec<Value>) = match refs.dnssec.as_ref() {
        Some(g) => (
            Some(g.id.clone()),
            g.members
                .iter()
                .map(|m| {
                    json!({
                        "upstream": m.upstream, "ip": m.server.ip, "port": m.server.port,
                        "tls_host": m.server.tls_host, "route": m.route(),
                    })
                })
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    let spec = RaiseSpec::new(
        "dnssec_unavailable",
        Severity::Warning,
        "dnssec_unavailable",
        "DNSSEC validation is stalled: candidates wait and none is validated",
        json!({
            "waiting": waiting,
            "hint": "Validation fetches chains from core through the upstream group dnssec.group, over DNS over TLS or DNS over HTTPS. Check that the group holds DoT or DoH upstreams only, that core's host can reach them (core's queries pass the gateway's forward rules like any other host's), and that each member's certificate verifies against its trust store or the public roots.",
            "group": group,
            "members": members,
        }),
    );
    let threshold = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::DNSSEC_UNAVAILABLE);
    state.alerts.condition(spec, held, threshold, now).await?;
    Ok(())
}

/// Counts for the UI and tests.
pub async fn queue_depth(state: &AppState) -> anyhow::Result<i64> {
    state
        .db
        .read(|c| Ok::<_, anyhow::Error>(c.query_row("SELECT count(*) FROM dnssec_queue", [], |r| r.get(0))?))
        .await
}

/// Results by outcome (tests).
pub async fn results_by_outcome(state: &AppState) -> anyhow::Result<BTreeMap<String, i64>> {
    state
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT outcome, count(*) FROM dnssec_results GROUP BY outcome")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_thirty_minutes() {
        for (a, lo, hi) in [(1, 24, 36), (2, 48, 72), (10, 1440, 2160), (40, 1440, 2160)] {
            let b = backoff(a).as_secs();
            assert!((lo..=hi).contains(&b), "attempt {a}: {b}");
        }
    }

    #[test]
    fn ede_texts() {
        assert_eq!(ede_text(7), "Signature Expired");
        assert_eq!(ede_text(9), "DNSKEY Missing");
    }

    /// The report's wait is the batch's lane wait; running items and their keys are the items'.
    #[tokio::test(start_paused = true)]
    async fn the_reported_wait_is_the_batchs() {
        let d = Dnssec::default();
        let mut batch = d.batch.claim((), 1).unwrap();
        tokio::time::advance(Duration::from_millis(40)).await;
        batch.start();
        let mut item = d.claims.claim(7, 1).unwrap();
        item.start();
        let (activity, keys) = d.running_keys();
        assert_eq!((activity.running, activity.wait_ms, keys), (1, Some(40), vec![7]));
        assert_eq!(d.claims.activity().wait_ms, Some(0), "the item's own wait");
    }
}
