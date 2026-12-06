//! What the edges' logs give async lookups (core.md §7), applied by log ingest in one `core.db`
//! transaction before the batch is acked ([`apply`]; README §2 Restarts), so nothing an acked
//! batch carried is lost:
//!
//! - **Verdicts:** every `lookups[]` item with `obtained_at` (a provider's answer, a cache hit
//!   included) and every `lookup` record (a late answer) goes into `lookup_verdicts` under the
//!   store's rules ([`super::store`]: the generation is checked against the provider's row in this
//!   transaction), and each Block into `lookup_blocks`. `obtained_at` is clamped to core's clock.
//! - **Source (a), retries:** a `lookups[]` item with `retry: true` queues a retry while the
//!   provider's `retries` is on; its first attempt waits `after_answer_timeout_ms` + 5 s after ingest.
//! - **Source (b), async attachments:** a query allowed at ladder step 3 or later (not forwarded,
//!   not let through by a temporary allow or an allow bundle) in a profile whose attachment for a
//!   provider is `after_answer`, of a type in the provider's `scope.qtypes`, queues a lookup. Whether the
//!   name is within the attachment's and the provider's scope bundles, and whether the profile
//!   still attaches the provider, is checked before every call ([`super::queue::process`]), so
//!   an out-of-scope name never reaches the provider. Async attachments never block.
//! - **Source (c), re-checks:** the same answered queries, for every provider the profile attaches
//!   (`before_answer` or `after_answer`) with `recheck` on, add re-check deadlines ([`super::queue::admit`]).
//!   `traffic_alerts.lookup_providers` never adds a provider to a re-check.
//! - **Answers against Blocks:** a real answer (allowed, or rewritten with records) in a profile
//!   that alerts on providers is checked against their Blocks already checked in the window
//!   ([`super::answered`]); a match raises `category_answered`. A batch's answers are grouped by
//!   name: one check per (provider, name), raised once for the answers it found that the alert
//!   hasn't counted yet (the count goes up by that many; a Block's scan may have counted one
//!   already, [`super::answered::count_new`]), so many answers for one name never crowd out
//!   another's. An answer from a `check` record is in no partition: it is noted in
//!   `lookup_unrecorded` for the profile's [`super::unrecorded_alert_providers`], and raises
//!   against any Block of those providers the name has, here or whenever a Block of the name is
//!   stored later ([`super::answered::raise_unrecorded_in`], also run here for each new Block).
//!   At most [`MAX_ANSWER_NAMES`] names are checked per batch, those of both kinds each; the
//!   answers of names past it are dropped and counted (`lookup_dropped{reason=answer_checks}`).
//!   A new alert's evidence rule, with its backfill, is stored in the same transaction as the
//!   alert ([`crate::logs::evidence::raise_security_with_rule_in`]; core.md §9 Evidence), so a
//!   stop right after the commit still copies its evidence.
//!
//! **`check` records** (decision record 0042): the queries a profile's `query_log` keeps no `q` record
//! of, sent only for what its checks take. They count as `q` records here (allowed at step 3 or
//! later, a real answer, retries; [`picket_api::logs::allowed_late`] and
//! [`picket_api::logs::real_answer`], the rules the edge chose them by), with no client and no
//! verdicts (their sync lookups' verdicts stay on the edge), and share the ledger below.
//!
//! **Once per record:** re-check deadlines and answer checks are applied once for each `q` record.
//! Which records' effects are applied is kept in `lookup_ingested` (seq ranges per edge and boot),
//! written in the same transaction as the effects. A batch whose lookup step failed after its
//! records reached their partitions is resent by the edge as duplicates; their effects are
//! applied then, exactly once (README §2 Restarts), and a resend of an applied batch adds nothing.
//! Delivery is at-least-once (edge.md §11), so a boot's row is kept as long as its records can be
//! resent: until it is older than the log retention window (retention; older records are dropped
//! at decode). A batch's own boots are never evicted; only an edge with more than
//! [`MAX_LEDGER_BOOTS`] boots in the window loses its oldest rows early.
//! Everything else is idempotent (later `obtained_at` wins, Blocks are unique, the queue dedups).
//!
//! **Clocks** (README §2): with the wall clock not yet synchronised, no verdict or Block is
//! discarded for its age ([`super::store::RecordClock`]); an edge's `obtained_at` is clamped to
//! core's clock at receipt like every received timestamp (`lookup` records at decode, `lookups[]`
//! items here, in the ingest request before the ack). A first lookup queued then is due from its
//! record's time rather than core's clock (a boot clock days ahead would otherwise hold it for
//! days after the correction); the queue calls nothing before the clock is synchronised.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use jiff::Timestamp;
use picket_api::edge_config::LookupTiming;
use picket_api::logs::{CheckRecord, LookupItem, LookupRecord, LookupVerdict, QueryRecord};
use picket_bundle::verdict::VerdictKind;
use serde_json::Value;

use super::queue::{AdmitKind, Admitted, NeedKind};
use super::store::{self, ProviderView};
use crate::alerts::Changes;
use crate::config::Model;
use crate::state::AppState;

/// Distinct names whose answers one batch checks against Blocks (README §2 Bounded; module docs).
/// Policy choice: the spec gives no number; a batch holds at most a few thousand records.
pub const MAX_ANSWER_NAMES: usize = 1000;
/// Seq ranges kept per (edge, boot) in `lookup_ingested`; past it the lowest two merge (a record
/// in the gap between them then counts as applied). Policy choice.
pub const MAX_RANGES: usize = 256;
/// Boots one edge keeps in `lookup_ingested` (README §2 Bounded: boot ids come from the edge).
/// A batch holds at most 1,000 records (api.md §5), so its own boots always fit and are never
/// evicted; past the cap the rows written longest ago go first. A healthy edge has a few boots in
/// the log retention window, so rows leave by age (retention) unless an edge crash-loops through
/// thousands. Policy choice: the spec gives no number.
pub const MAX_LEDGER_BOOTS: i64 = 4096;

/// What lookups need of one `q` or `check` record.
#[derive(Clone, Debug)]
pub struct QueryInfo {
    pub waterfall: bool,
    pub ts: Timestamp,
    pub boot: String,
    pub seq: u64,
    pub profile: Option<String>,
    pub qname: String,
    pub qtype: String,
    /// Allowed at ladder step 3 or later ([`picket_api::logs::allowed_late`]).
    pub late: bool,
    /// A real answer ([`picket_api::logs::real_answer`]).
    pub answer: bool,
    /// The client address, for the queue's askers: a `q` record's (a `check` record carries none).
    pub client: Option<String>,
    pub lookups: Vec<LookupItem>,
    /// From a `check` record: no query record holds it, so no Block scan of the partitions finds
    /// its answer (module docs).
    pub unrecorded: bool,
    /// Stored now (not a duplicate of an earlier batch's record in its partition). Informational:
    /// whether the record's once-only effects are applied is `lookup_ingested`'s to say (module
    /// docs), since a duplicate may be the resend of a batch whose lookup step failed.
    pub stored: bool,
}

impl QueryInfo {
    /// A `q` record; `has_response`: its `response` decoded.
    pub fn of(q: &QueryRecord, has_response: bool) -> Self {
        let has_records =
            has_response || !q.answers.is_empty() || !q.targets.is_empty() || !q.cname.is_empty();
        Self {
            waterfall: false, // The partition writer confirms which traces it actually retained.
            ts: q.h.ts,
            boot: q.h.boot.clone(),
            seq: q.h.seq,
            profile: q.profile.clone(),
            qname: q.qname.clone(),
            qtype: q.qtype.clone(),
            late: q.allowed_late(),
            // A name that doesn't parse is checked: it can't be a private-range reverse name.
            answer: match picket_wire::QName::from_text(&q.qname) {
                Ok(n) => picket_wire::log::checked_answer(
                    q.decision,
                    q.reason.as_ref().map(|r| (r.step, r.kind)),
                    q.rcode.eq_ignore_ascii_case("NOERROR"),
                    has_records,
                    n.as_name(),
                ),
                Err(_) => picket_api::logs::real_answer(
                    q.decision,
                    q.reason.as_ref().map(|r| (r.step, r.kind)),
                    q.rcode.eq_ignore_ascii_case("NOERROR"),
                    has_records,
                ),
            },
            client: Some(q.source_addr.clone()),
            lookups: q.lookups.clone(),
            unrecorded: false,
            stored: false,
        }
    }

    /// A `check` record (module docs): its retries are `lookups[]` items asking for a retry, with
    /// no verdict.
    pub fn of_check(c: &CheckRecord) -> Self {
        Self {
            waterfall: false,
            ts: c.h.ts,
            boot: c.h.boot.clone(),
            seq: c.h.seq,
            profile: Some(c.profile.clone()),
            qname: c.qname.clone(),
            qtype: c.qtype.clone(),
            late: c.late,
            answer: c.answer,
            client: None,
            lookups: c
                .retry
                .iter()
                .map(|p| LookupItem {
                    provider: p.clone(),
                    verdict: LookupVerdict::Timeout,
                    retry: true,
                    ..LookupItem::default()
                })
                .collect(),
            unrecorded: true,
            stored: false,
        }
    }

    /// Allowed at ladder step 3 or later (core.md §7 Sources (b), (c)).
    pub fn allowed_late(&self) -> bool {
        self.late
    }

    /// A real answer (core.md §7).
    pub fn real_answer(&self) -> bool {
        self.answer
    }
}

fn verdict_of(v: LookupVerdict) -> Option<VerdictKind> {
    match v {
        LookupVerdict::Block => Some(VerdictKind::Block),
        LookupVerdict::Clean => Some(VerdictKind::Clean),
        LookupVerdict::Unknown => Some(VerdictKind::Unknown),
        LookupVerdict::Timeout | LookupVerdict::Error | LookupVerdict::Rejected => None,
    }
}

/// One verdict from the log.
struct LoggedVerdict {
    provider: String,
    name: String,
    verdict: VerdictKind,
    score: Option<f32>,
    reason: Option<String>,
    detail: Option<Value>,
    obtained_at: Timestamp,
    generation: String,
}

/// One queue admission, prepared outside the transaction.
struct Admission {
    trace_query: Option<usize>,
    provider: String,
    name: String,
    kind: AdmitKind,
    profile: Option<String>,
    asker: Option<String>,
    /// The record (its index in the batch) for an effect applied once per record (re-checks);
    /// none for an idempotent one.
    once: Option<usize>,
}

/// One real answer to check against Blocks, applied once per record.
struct AnswerCheck {
    /// The record's index in the batch.
    idx: usize,
    name: String,
    /// The record's boot, seq and time: how an alert counts it once ([`super::answered`]).
    boot: String,
    seq: i64,
    ts: String,
    /// The providers whose Blocks alert for the answer's profile.
    alerting: Vec<String>,
}

/// One real answer no query record holds (a `check` record's), applied once per record: noted
/// in `lookup_unrecorded` (module docs).
struct UnrecordedCheck {
    /// The record's index in the batch.
    idx: usize,
    name: String,
    profile: String,
    ts: String,
    /// [`super::unrecorded_alert_providers`] of its profile.
    alerting: Vec<String>,
}

/// Which `q` records' once-only effects are applied ([`apply`]; `lookup_ingested`): sorted,
/// disjoint, inclusive seq ranges per boot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    pub ranges: BTreeMap<String, Vec<(u64, u64)>>,
}

impl Ledger {
    /// True when (boot, seq)'s effects are applied.
    pub fn contains(&self, boot: &str, seq: u64) -> bool {
        self.ranges.get(boot).is_some_and(|r| {
            let i = r.partition_point(|(_, hi)| *hi < seq);
            r.get(i).is_some_and(|(lo, _)| *lo <= seq)
        })
    }

    /// Adds seqs of `boot`, merging adjacent ranges; past [`MAX_RANGES`] the lowest merge.
    pub fn add(&mut self, boot: &str, seqs: impl IntoIterator<Item = u64>) {
        let r = self.ranges.entry(boot.to_string()).or_default();
        r.extend(seqs.into_iter().map(|s| (s, s)));
        r.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(r.len());
        for (lo, hi) in r.drain(..) {
            match out.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
                _ => out.push((lo, hi)),
            }
        }
        while out.len() > MAX_RANGES {
            let second = out.remove(1);
            out[0].1 = out[0].1.max(second.1);
        }
        *r = out;
    }
}

/// Reads the ledger rows of `edge`'s `boots`.
fn read_ledger(c: &rusqlite::Connection, edge: &str, boots: &BTreeSet<&str>) -> rusqlite::Result<Ledger> {
    let mut l = Ledger::default();
    let mut st =
        c.prepare_cached("SELECT ranges_json FROM lookup_ingested WHERE edge_id = ?1 AND boot = ?2")?;
    for b in boots {
        let row: Option<String> =
            rusqlite::OptionalExtension::optional(st.query_row(rusqlite::params![edge, b], |r| r.get(0)))?;
        if let Some(j) = row {
            let v: Vec<(u64, u64)> = serde_json::from_str(&j).unwrap_or_default();
            l.ranges.insert((*b).to_string(), v);
        }
    }
    Ok(l)
}

/// Writes the ledger rows of the boots in `l` (the batch's boots) back. When that adds a row, the
/// edge keeps at most [`MAX_LEDGER_BOOTS`]: the batch's own boots, then the others written most
/// recently.
fn write_ledger(tx: &rusqlite::Transaction<'_>, edge: &str, l: &Ledger, now: &str) -> rusqlite::Result<()> {
    let mut added = false;
    for (boot, ranges) in &l.ranges {
        let json = serde_json::to_string(ranges).unwrap_or_else(|_| "[]".into());
        let n = tx.execute(
            "UPDATE lookup_ingested SET ranges_json = ?3, updated_at = ?4 WHERE edge_id = ?1 AND boot = ?2",
            rusqlite::params![edge, boot, json, now],
        )?;
        if n == 0 {
            tx.execute(
                "INSERT INTO lookup_ingested(edge_id, boot, ranges_json, updated_at) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![edge, boot, json, now],
            )?;
            added = true;
        }
    }
    if added {
        let mine: Vec<&str> = l.ranges.keys().map(String::as_str).collect();
        let others = MAX_LEDGER_BOOTS
            .saturating_sub(i64::try_from(mine.len()).unwrap_or(i64::MAX))
            .max(0);
        tx.execute(
            "DELETE FROM lookup_ingested WHERE edge_id = ?1 AND boot NOT IN (SELECT value FROM json_each(?3))
               AND boot NOT IN (SELECT boot FROM lookup_ingested WHERE edge_id = ?1
                 AND boot NOT IN (SELECT value FROM json_each(?3)) ORDER BY updated_at DESC, boot LIMIT ?2)",
            rusqlite::params![
                edge,
                others,
                serde_json::to_string(&mine).unwrap_or_else(|_| "[]".into())
            ],
        )?;
    }
    Ok(())
}

/// What [`apply`] did, for metrics and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub verdicts: usize,
    pub blocks: usize,
    pub queued: usize,
    pub settled: usize,
    pub dropped: usize,
    pub alerts: usize,
    /// `check` records applied now: not applied by an earlier attempt (a resend adds none).
    pub checks: usize,
}

/// Collects the verdicts, admissions and answer checks of one batch. `synced`: core's wall clock
/// is synchronised (module docs, Clocks).
fn prepare(
    model: &Model,
    queries: &[QueryInfo],
    records: &[LookupRecord],
    now: Timestamp,
    synced: bool,
    edge: &str,
) -> (Vec<LoggedVerdict>, Vec<Admission>) {
    let mut verdicts = Vec::new();
    let mut admissions = Vec::new();
    let clamp = |t: Timestamp| picket_api::time::clamp_to_now(t, now);
    for (idx, q) in queries.iter().enumerate() {
        let asker = q.client.as_ref().map(|c| format!("{edge}/{c}"));
        let prof = q.profile.as_ref().and_then(|p| model.profiles.get(p));
        // When a first lookup is due from: its ingest, or, before the clock is synchronised, its
        // record's time (already clamped to core's clock).
        let base = if synced { now } else { q.ts.min(now) };
        for l in &q.lookups {
            if let (Some(at), Some(v)) = (l.obtained_at, verdict_of(l.verdict))
                && model.lookup_providers.contains_key(&l.provider)
            {
                verdicts.push(LoggedVerdict {
                    provider: l.provider.clone(),
                    name: q.qname.clone(),
                    verdict: v,
                    score: l.score,
                    reason: l.reason.clone(),
                    detail: l.detail.clone(),
                    obtained_at: clamp(at),
                    generation: l.generation.clone(),
                });
            }
            if l.retry
                && let Some(p) = model.lookup_providers.get(&l.provider)
                && p.settings.retries
            {
                let wait = std::time::Duration::from_millis(u64::from(p.settings.after_answer_timeout_ms))
                    + super::queue::RETRY_GRACE;
                admissions.push(Admission {
                    trace_query: None,
                    provider: l.provider.clone(),
                    name: q.qname.clone(),
                    kind: AdmitKind::Need {
                        kind: NeedKind::Retry,
                        due_at: base
                            + jiff::SignedDuration::try_from(wait)
                                .unwrap_or(jiff::SignedDuration::from_secs(15)),
                    },
                    profile: q.profile.clone(),
                    asker: asker.clone(),
                    once: None,
                });
            }
        }
        if !q.allowed_late() {
            continue;
        }
        let Some(prof) = prof else {
            continue;
        };
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut traced_providers = 0;
        for att in &prof.edge.lookup_providers {
            if !seen.insert(att.provider.as_str()) {
                continue;
            }
            let Some(p) = model.lookup_providers.get(&att.provider) else {
                continue;
            };
            if !super::scope::calls_for(p, &q.qtype) {
                continue;
            }
            if att.timing == LookupTiming::AfterAnswer {
                traced_providers += 1;
                admissions.push(Admission {
                    trace_query: (q.waterfall && traced_providers <= picket_api::logs::MAX_TRACE_SPANS + 1)
                        .then_some(idx),
                    provider: att.provider.clone(),
                    name: q.qname.clone(),
                    kind: AdmitKind::Need {
                        kind: NeedKind::AfterAnswer,
                        due_at: base,
                    },
                    profile: q.profile.clone(),
                    asker: asker.clone(),
                    once: None,
                });
            }
            // Re-check deadlines are added once per record (module docs: the ledger decides).
            let deadlines = super::queue::recheck_deadlines(p, q.ts);
            if !deadlines.is_empty() {
                admissions.push(Admission {
                    trace_query: None,
                    provider: att.provider.clone(),
                    name: q.qname.clone(),
                    kind: AdmitKind::Recheck {
                        answered_at: q.ts,
                        deadlines,
                    },
                    profile: q.profile.clone(),
                    asker: asker.clone(),
                    once: Some(idx),
                });
            }
        }
    }
    for r in records {
        if let (Some(at), Some(v)) = (r.obtained_at, verdict_of(r.verdict))
            && model.lookup_providers.contains_key(&r.provider)
        {
            verdicts.push(LoggedVerdict {
                provider: r.provider.clone(),
                name: r.qname.clone(),
                verdict: v,
                score: r.score,
                reason: r.reason.clone(),
                detail: r.detail.clone(),
                obtained_at: clamp(at),
                generation: r.generation.clone(),
            });
        }
    }
    (verdicts, admissions)
}

/// Applies one batch's lookup work (module docs). `queries` are the batch's decoded `q` records
/// (duplicates included); `records` its `lookup` records.
pub async fn apply(
    state: &AppState,
    edge: &str,
    queries: Vec<QueryInfo>,
    records: Vec<LookupRecord>,
) -> anyhow::Result<Applied> {
    apply_batch(state, edge, queries, records, false)
        .await
        .map(|(applied, _)| applied)
}

/// Applies the same ingest transaction and returns one post-commit receipt per admission.
pub async fn apply_observed(
    state: &AppState,
    edge: &str,
    queries: Vec<QueryInfo>,
    records: Vec<LookupRecord>,
) -> anyhow::Result<(Applied, Vec<super::receipts::Receipt>)> {
    apply_batch(state, edge, queries, records, true).await
}

async fn apply_batch(
    state: &AppState,
    edge: &str,
    queries: Vec<QueryInfo>,
    records: Vec<LookupRecord>,
    observe: bool,
) -> anyhow::Result<(Applied, Vec<super::receipts::Receipt>)> {
    let model = state.lookups.model();
    // `check` records always go through the ledger, so their count leaves out a resend's.
    let has_checks = queries.iter().any(|q| q.unrecorded);
    if model.lookup_providers.is_empty() && !has_checks {
        return Ok((Applied::default(), Vec::new()));
    }
    let now = state.clock.now();
    let synced = state.clock.synced();
    let (verdicts, admissions) = prepare(&model, &queries, &records, now, synced, edge);
    // Answers to check against Blocks: real answers in profiles alerting on providers (applied
    // once per record: the ledger decides in the transaction). Those no query record holds are
    // noted in `lookup_unrecorded` instead (module docs).
    let mut answers: Vec<AnswerCheck> = Vec::new();
    let mut unrecorded: Vec<UnrecordedCheck> = Vec::new();
    for (idx, q) in queries.iter().enumerate().filter(|(_, q)| q.real_answer()) {
        let Some(prof) = q.profile.as_ref().and_then(|p| model.profiles.get(p)) else {
            continue;
        };
        if q.unrecorded {
            let alerting = super::unrecorded_alert_providers(&model, prof);
            if !alerting.is_empty() {
                unrecorded.push(UnrecordedCheck {
                    idx,
                    name: q.qname.clone(),
                    profile: prof.id.clone(),
                    ts: crate::util::ts(&q.ts),
                    alerting,
                });
            }
            continue;
        }
        let alerting = super::traffic_lookup_providers(&model, prof);
        if !alerting.is_empty() {
            answers.push(AnswerCheck {
                idx,
                name: q.qname.clone(),
                boot: q.boot.clone(),
                seq: i64::try_from(q.seq).unwrap_or(i64::MAX),
                ts: crate::util::ts(&q.ts),
                alerting,
            });
        }
    }
    if verdicts.is_empty() && admissions.is_empty() && answers.is_empty() && !has_checks {
        return Ok((Applied::default(), Vec::new()));
    }
    // Every q record of the batch, for the ledger, and whether it is the first of its (boot, seq)
    // in the batch (a batch may repeat a record).
    let is_check: Vec<bool> = queries.iter().map(|q| q.unrecorded).collect();
    let mut seqs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut seen: HashSet<(&str, u64)> = HashSet::new();
    let keys: Vec<(String, u64, bool)> = queries
        .iter()
        .map(|q| {
            seqs.entry(q.boot.clone()).or_default().push(q.seq);
            (q.boot.clone(), q.seq, seen.insert((q.boot.as_str(), q.seq)))
        })
        .collect();
    let settings = state.settings();
    let clock = store::RecordClock::now(synced, settings.retention.lookup_blocks.as_duration());
    let log_window = settings.retention.query_logs.as_duration();
    let since = crate::util::ts(&crate::util::window_start(now, log_window));
    let lookups = state.lookups.clone();
    let me = state.alerts.clone();
    let holds = state.lookups.scan_holds.clone();
    let edge_s = edge.to_string();
    let m2 = model.clone();
    let outbox_clock = state.clock.clone();
    let timing_writer = admissions
        .iter()
        .any(|a| a.trace_query.is_some())
        .then(|| super::waterfall::Writer::get(state).clone());
    let (applied, ch, admitted, blocks_changed, new_rules, dropped, receipts, publish_timings) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut out = Applied::default();
            let mut pending = Vec::new();
            let mut admitted: Vec<(String, Admitted)> = Vec::new();
            // Read on the writer, so no other admission commits until this one has moved the
            // depths (super::queue: a batch counts its new rows against what is left).
            let mut room = lookups.queue.room();
            let mut blocks_changed: BTreeSet<String> = BTreeSet::new();
            // Which records' once-only effects to apply now: the first of their (boot, seq) in the
            // batch, not applied by an earlier attempt (module docs).
            let boots: BTreeSet<&str> = seqs.keys().map(String::as_str).collect();
            let mut ledger = read_ledger(&tx, &edge_s, &boots)?;
            let once: Vec<bool> = keys
                .iter()
                .map(|(boot, seq, first)| *first && !ledger.contains(boot, *seq))
                .collect();
            let fresh = |idx: usize| once.get(idx).copied().unwrap_or(false);
            out.checks = is_check
                .iter()
                .enumerate()
                .filter(|(i, c)| **c && fresh(*i))
                .count();
            let mut ch = Changes::default();
            // Alerts that got their evidence rule (and backfill) in this transaction.
            let mut new_rules = 0usize;
            // The generation each provider has in this transaction (providers.md §4).
            let mut gens: BTreeMap<String, Option<String>> = BTreeMap::new();
            for v in &verdicts {
                let Some(p) = m2.lookup_providers.get(&v.provider) else {
                    continue;
                };
                let pv = ProviderView {
                    id: &v.provider,
                    generation: &p.cache_generation,
                    cache: &p.settings.cache,
                };
                let r = store::record(
                    &tx,
                    &pv,
                    &store::Incoming {
                        name: &v.name,
                        verdict: v.verdict,
                        score: v.score,
                        reason: v.reason.as_deref(),
                        detail: v.detail.as_ref(),
                        obtained_at: v.obtained_at,
                        generation: &v.generation,
                        source: store::Source::Edge(&edge_s),
                    },
                    &clock,
                )?;
                if r.changed {
                    out.verdicts += 1;
                }
                if r.new_block {
                    out.blocks += 1;
                }
                if r.changed && v.verdict == VerdictKind::Block {
                    blocks_changed.insert(v.provider.clone());
                }
                if r.new_block {
                    // The name's answers no query record holds (module docs).
                    let raised = super::answered::raise_unrecorded_in(
                        &tx,
                        &me,
                        &m2,
                        &v.provider,
                        &v.name,
                        &since,
                        &mut ch,
                    )?;
                    if let Some(made_rule) = raised {
                        out.alerts += 1;
                        new_rules += usize::from(made_rule);
                    }
                }
            }
            let mut trace_counts = BTreeMap::<usize, usize>::new();
            for i in admissions
                .iter()
                .filter_map(|a| a.trace_query)
                .filter(|&i| fresh(i))
            {
                *trace_counts.entry(i).or_default() += 1;
            }
            let mut budget = timing_writer
                .as_ref()
                .map_or(0, super::waterfall::Writer::link_capacity);
            trace_counts.retain(|_, n| {
                if *n > budget {
                    return false;
                }
                budget -= *n;
                true
            });
            let mut timing_links = BTreeMap::new();
            let queued = (!trace_counts.is_empty()).then(super::waterfall::tick);
            for a in &admissions {
                if a.once.is_some_and(|i| !fresh(i)) {
                    continue;
                }
                let Some(p) = m2.lookup_providers.get(&a.provider) else {
                    continue;
                };
                let generation = match gens.get(&a.provider) {
                    Some(g) => g.clone(),
                    None => {
                        let g = store::current_generation(&tx, &a.provider)?;
                        gens.insert(a.provider.clone(), g.clone());
                        g
                    }
                };
                // A detach or deletion can commit after the batch reads the model.
                let attached = super::receipts::attached(&tx, a.profile.as_deref(), &a.provider)?;
                let Some(generation) = generation.filter(|_| attached) else {
                    if observe {
                        pending.push((
                            (a.provider.clone(), a.name.clone()),
                            p.cache_generation.clone(),
                            a.profile.clone(),
                            None,
                            None,
                            None,
                        ));
                    }
                    continue;
                };
                let pv = ProviderView {
                    id: &a.provider,
                    generation: &generation,
                    cache: &p.settings.cache,
                };
                let traced = a.trace_query.filter(|i| trace_counts.contains_key(i));
                let mut admission = super::queue::admit_with_observation(
                    &tx,
                    &pv,
                    &a.name,
                    &a.kind,
                    a.profile.as_deref(),
                    a.asker.as_deref(),
                    &mut room,
                    now,
                    observe || traced.is_some(),
                    traced.is_some(),
                )?;
                let r = admission.result;
                match r {
                    Admitted::Queued | Admitted::Merged => out.queued += 1,
                    Admitted::Settled => out.settled += 1,
                    Admitted::Full => out.dropped += 1,
                    Admitted::Unchanged => {}
                }
                if observe {
                    pending.push((
                        (a.provider.clone(), a.name.clone()),
                        generation.clone(),
                        a.profile.clone(),
                        admission.rechecks.take(),
                        admission.need,
                        Some(r),
                    ));
                }
                if let Some(i) = traced {
                    timing_links
                        .entry(i)
                        .or_insert_with(|| super::waterfall::QueryLinks::new(&queries[i]))
                        .push(&a.provider, generation, admission);
                }
                admitted.push((a.provider.clone(), r));
            }
            let mut dropped: BTreeMap<String, u64> = BTreeMap::new();
            // Answers no query record holds: noted per (name, profile, edge), then raised against
            // the Blocks their names have (module docs).
            let mut unrecorded_names: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
            let mut new_rows = false;
            for a in &unrecorded {
                if !fresh(a.idx) {
                    continue;
                }
                if !unrecorded_names.contains_key(a.name.as_str())
                    && unrecorded_names.len() >= MAX_ANSWER_NAMES
                {
                    for p in &a.alerting {
                        *dropped.entry(p.clone()).or_insert(0) += 1;
                    }
                    continue;
                }
                new_rows |= super::answered::note_unrecorded_in(&tx, &a.name, &a.profile, &edge_s, &a.ts)?;
                unrecorded_names
                    .entry(a.name.as_str())
                    .or_default()
                    .extend(a.alerting.iter().map(String::as_str));
            }
            if new_rows {
                super::answered::bound_unrecorded_in(&tx)?;
            }
            for (name, providers) in &unrecorded_names {
                for p in providers {
                    let raised =
                        super::answered::raise_unrecorded_in(&tx, &me, &m2, p, name, &since, &mut ch)?;
                    if let Some(made_rule) = raised {
                        out.alerts += 1;
                        new_rules += usize::from(made_rule);
                    }
                }
            }
            // Answers grouped by name: the answers per (name, provider).
            let mut by_name: BTreeMap<&str, BTreeMap<&str, Vec<&AnswerCheck>>> = BTreeMap::new();
            for a in &answers {
                if !fresh(a.idx) {
                    continue;
                }
                if !by_name.contains_key(a.name.as_str()) && by_name.len() >= MAX_ANSWER_NAMES {
                    for p in &a.alerting {
                        *dropped.entry(p.clone()).or_insert(0) += 1;
                    }
                    continue;
                }
                let counts = by_name.entry(a.name.as_str()).or_default();
                for p in &a.alerting {
                    counts.entry(p.as_str()).or_default().push(a);
                }
            }
            for (name, counts) in &by_name {
                let alerting: Vec<String> = counts.keys().map(|p| (*p).to_string()).collect();
                for b in super::answered::blocks_for_answer(&tx, name, &alerting, &since)? {
                    // Only answers the alert hasn't counted raise it (super::answered).
                    let found: Vec<super::answered::CountedAnswer<'_>> = counts
                        .get(b.provider.as_str())
                        .into_iter()
                        .flatten()
                        .map(|a| super::answered::CountedAnswer {
                            edge: &edge_s,
                            boot: &a.boot,
                            seq: a.seq,
                            ts: a.ts.clone(),
                        })
                        .collect();
                    let n = super::answered::count_new(&tx, &b.provider, &b.name, &found, &holds)?;
                    if n == 0 {
                        continue;
                    }
                    // The alert's `edge` (core.md §9 record): the edge whose answers raised it.
                    let raised = super::answered::raise_in(&me, &tx, &m2, &b, n, 0, Some(&edge_s), &mut ch)?;
                    if let Some(made_rule) = raised {
                        new_rules += usize::from(made_rule);
                    }
                    out.alerts += 1;
                }
            }
            for (boot, s) in &seqs {
                ledger.add(boot, s.iter().copied());
            }
            write_ledger(&tx, &edge_s, &ledger, &crate::util::ts(&now))?;
            if out.dropped > 0 {
                crate::metrics::outbox::queue_in(
                    &tx,
                    &[crate::queues::DropReason::Full.metric(
                        "lookup",
                        now,
                        f64::from(u32::try_from(out.dropped)?),
                    )],
                    &outbox_clock,
                )?;
            }
            tx.commit()?;
            let receipts = pending
                .into_iter()
                .map(|(key, generation, profile, deadlines, need, result)| {
                    lookups
                        .queue
                        .receipts
                        .register(key, generation, profile, deadlines, need, result)
                })
                .collect();
            for (p, a) in &admitted {
                if *a == Admitted::Queued {
                    lookups.queue.bump(p, 1);
                }
            }
            me.committed(&ch);
            let publish_timings = timing_writer
                .zip(queued)
                .map(|(writer, queued)| writer.admissions(&edge_s, queued, timing_links));
            Ok::<_, anyhow::Error>((
                out,
                ch,
                admitted,
                blocks_changed,
                new_rules,
                dropped,
                receipts,
                publish_timings,
            ))
        })
        .await?;
    state.alerts.announce(ch);
    if applied.dropped > 0 {
        crate::metrics::outbox::flush_committed(state).await;
    }
    if new_rules > 0 {
        // The backfills read the log window: the backfill worker runs them off the ack's path.
        crate::logs::evidence::wake_backfills(state);
    }
    let mut metrics = Vec::new();
    let mut woke = false;
    for (p, a) in admitted {
        match a {
            Admitted::Full => metrics.push((
                "lookup_dropped".to_string(),
                crate::metrics::labels("", &[("provider", &p), ("reason", "full")]),
                now.as_millisecond(),
                1.0,
            )),
            Admitted::Queued | Admitted::Merged => woke = true,
            _ => {}
        }
    }
    for (p, n) in dropped {
        metrics.push((
            "lookup_dropped".to_string(),
            crate::metrics::labels("", &[("provider", &p), ("reason", "answer_checks")]),
            now.as_millisecond(),
            n as f64,
        ));
    }
    state.metrics.count(&state.metrics_db, metrics).await;
    if woke {
        state.lookups.queue.claims.wake.notify_one();
    }
    if applied.blocks > 0 {
        state.lookups.blocks_wake.notify_one();
    }
    for p in blocks_changed {
        state.lookups.sets.block_recorded(&p);
    }
    if let Some(publish) = publish_timings {
        publish.send_replace(true);
    }
    Ok((applied, receipts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(extra: serde_json::Value) -> QueryRecord {
        let mut v = serde_json::json!({"t": "q", "ts": "2026-11-13T10:22:01.123456Z", "boot": "b", "seq": 1,
            "source_addr": "10.0.0.2", "profile": "kids", "qname": "x.example", "qtype": "A", "rcode": "NOERROR",
            "decision": "allow"});
        if let (Some(m), serde_json::Value::Object(e)) = (v.as_object_mut(), extra) {
            m.extend(e);
        }
        match picket_api::logs::parse_line(&v.to_string()) {
            Ok(picket_api::logs::LogRecord::Query(q)) => *q,
            other => panic!("{other:?}"),
        }
    }

    /// core.md §7 source (b) and real answers, by picket-api's shared rules: allowed at step 3 or
    /// later; a rewrite is a real answer only with records (here a decoded `response`).
    #[test]
    fn q_records_take_the_shared_rules() {
        let i = QueryInfo::of(&rec(serde_json::json!({})), false);
        assert!(i.allowed_late() && i.real_answer() && !i.unrecorded);
        assert_eq!(i.client.as_deref(), Some("10.0.0.2"));
        let fwd = rec(serde_json::json!({"reason": {"step": 0, "kind": "forward", "stage": "query"}}));
        assert!(!QueryInfo::of(&fwd, false).allowed_late());
        assert!(QueryInfo::of(&fwd, false).real_answer());
        let rw = rec(
            serde_json::json!({"decision": "rewrite", "reason": {"step": 3, "kind": "rich", "stage": "query"}}),
        );
        assert!(!QueryInfo::of(&rw, false).real_answer());
        assert!(
            QueryInfo::of(&rw, true).real_answer(),
            "its response carried records"
        );
        let nx = rec(serde_json::json!({"rcode": "NXDOMAIN"}));
        assert!(QueryInfo::of(&nx, false).allowed_late() && !QueryInfo::of(&nx, false).real_answer());
        // Names no provider blocks: a managed name the edge answered, a private-range PTR.
        let local = rec(serde_json::json!({"reason": {"step": 0, "kind": "local", "stage": "query"}}));
        assert!(!QueryInfo::of(&local, false).real_answer());
        let ptr = rec(serde_json::json!({"qname": "1.1.168.192.in-addr.arpa", "qtype": "PTR"}));
        assert!(!QueryInfo::of(&ptr, false).real_answer());
        let public_ptr = rec(serde_json::json!({"qname": "8.8.8.8.in-addr.arpa", "qtype": "PTR"}));
        assert!(QueryInfo::of(&public_ptr, false).real_answer());
    }

    /// Decision record 0042: a `check` record is an unrecorded query with no client, whose
    /// retries are verdict-less items asking for a retry.
    #[test]
    fn check_records_carry_flags_and_retries_only() {
        let c = CheckRecord {
            h: picket_api::logs::RecordHeader {
                ts: picket_api::time::Timestamp::UNIX_EPOCH,
                boot: "b".into(),
                seq: 7,
            },
            profile: "kids".into(),
            qname: "x.example".into(),
            qtype: "A".into(),
            late: true,
            answer: false,
            retry: vec!["q9".into()],
        };
        let i = QueryInfo::of_check(&c);
        assert!(i.allowed_late() && !i.real_answer() && i.unrecorded);
        assert_eq!(i.client, None);
        assert_eq!(i.lookups.len(), 1);
        assert!(i.lookups[0].retry && i.lookups[0].obtained_at.is_none());
        assert_eq!(verdict_of(i.lookups[0].verdict), None, "no verdict to store");
    }

    /// L5 (README §2 Restarts): the ledger of applied records merges adjacent seqs, answers
    /// membership by range, keeps boots apart and stays bounded (the lowest ranges merge).
    #[test]
    fn the_ledger_holds_applied_records_as_bounded_ranges() {
        let mut l = Ledger::default();
        l.add("b1", [3, 1, 2, 7, 8]);
        assert_eq!(l.ranges["b1"], vec![(1, 3), (7, 8)]);
        assert!(l.contains("b1", 2) && l.contains("b1", 8));
        assert!(!l.contains("b1", 5) && !l.contains("b1", 9) && !l.contains("b2", 2));
        l.add("b1", [4, 5, 6]);
        assert_eq!(l.ranges["b1"], vec![(1, 8)], "a filled gap merges");
        let mut big = Ledger::default();
        big.add("b1", (0..(MAX_RANGES as u64 + 10)).map(|i| i * 10));
        let r = &big.ranges["b1"];
        assert_eq!(r.len(), MAX_RANGES);
        assert_eq!(r[0], (0, 100), "the lowest ranges merged");
        assert!(big.contains("b1", 50), "a closed gap counts as applied");
        assert!(!big.contains("b1", 2005));
        assert!(big.contains("b1", 2000));
    }

    /// U4 (README §2 Restarts and Bounded; edge.md §11): past [`MAX_LEDGER_BOOTS`] an edge keeps
    /// the batch's own boots, then the others written most recently, even when older rows look
    /// newer (the clock went back since); another edge's rows aren't touched.
    #[test]
    fn the_ledger_never_evicts_the_batch_s_own_boots() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        for i in 0..MAX_LEDGER_BOOTS {
            tx.execute(
                "INSERT INTO lookup_ingested(edge_id, boot, ranges_json, updated_at) VALUES ('e1', ?1, '[[1,1]]', ?2)",
                rusqlite::params![
                    format!("old{i:05}"),
                    format!("2099-01-01T{:02}:{:02}:{:02}.000000Z", i / 3600, (i / 60) % 60, i % 60)
                ],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO lookup_ingested(edge_id, boot, ranges_json, updated_at)
             VALUES ('e2', 'x', '[[1,1]]', '2000-01-01T00:00:00.000000Z')",
            [],
        )
        .unwrap();
        let mut l = Ledger::default();
        for b in ["new1", "new2", "new3"] {
            l.add(b, [1, 2]);
        }
        write_ledger(&tx, "e1", &l, "2026-11-24T00:00:00.000000Z").unwrap();
        let count = |sql: &str| -> i64 { tx.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(
            count("SELECT count(*) FROM lookup_ingested WHERE edge_id = 'e1'"),
            MAX_LEDGER_BOOTS
        );
        assert_eq!(
            count("SELECT count(*) FROM lookup_ingested WHERE boot IN ('new1', 'new2', 'new3')"),
            3,
            "the batch's boots stay"
        );
        assert_eq!(
            count("SELECT count(*) FROM lookup_ingested WHERE boot IN ('old00000', 'old00001', 'old00002')"),
            0,
            "the others written longest ago went"
        );
        assert_eq!(
            count("SELECT count(*) FROM lookup_ingested WHERE edge_id = 'e2'"),
            1
        );
        // A batch holds at most 1,000 records, so at most 1,000 boots: always within the cap.
        assert!(picket_api::logs::MAX_BATCH_RECORDS as i64 <= MAX_LEDGER_BOOTS);
        tx.commit().unwrap();
    }
}
