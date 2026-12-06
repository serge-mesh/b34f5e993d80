//! Core's after-answer clock is independent of the DNS listener. Links use the
//! identity of one queue row and the admission version covered by its completion.
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Instant;

use picket_bundle::verdict::VerdictKind;
use picket_lookup::{AsyncOutcome, AsyncResult, Source, StoredVerdict};
use rusqlite::{Connection, Transaction, params};
use schemars::JsonSchema;
use serde::Serialize;

use super::ingest::QueryInfo;
use super::queue::{Admission, Admitted};
use crate::clock::Clock;
use crate::queues::Completion;

// Separate process epochs are never subtracted, including across a Core restart.
static EPOCH: LazyLock<(Instant, String)> = LazyLock::new(|| (Instant::now(), picket_api::ids::new_id64()));

pub(super) fn tick() -> i64 {
    i64::try_from(EPOCH.0.elapsed().as_micros()).unwrap_or(i64::MAX)
}

fn room(tx: &Connection, edge: &str) -> rusqlite::Result<usize> {
    let (links, results, local): (usize, usize, usize) = tx.query_row(
        "SELECT (SELECT count(*) FROM lookup_trace_queries),
                (SELECT count(*) FROM lookup_trace_results),
                (SELECT count(*) FROM lookup_trace_queries WHERE edge=?1)",
        [edge],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(available(links, results, local))
}

/// An optional observation must never undo or retry a committed lookup decision.
pub(crate) fn best_effort<T>(result: rusqlite::Result<T>) -> Option<T> {
    result
        .inspect_err(|error| tracing::warn!(%error, "lookup timing unavailable"))
        .ok()
}

/// Run optional writes in their own transaction after the primary work commits.
pub(super) fn write<T>(
    db: &mut Connection,
    f: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
) -> Option<T> {
    best_effort(db.transaction().and_then(|tx| {
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }))
}

fn available(links: usize, results: usize, local: usize) -> usize {
    // Reserve a possible terminal result per link. Shared jobs write a single result.
    const TOTAL: usize = 131_072;
    const PER_EDGE: usize = 32_768;
    (TOTAL.saturating_sub(links * 2 + results) / 2).min(PER_EDGE.saturating_sub(local))
}

pub(super) fn cached(v: VerdictKind) -> &'static str {
    match v {
        VerdictKind::Clean => "cached_clean",
        VerdictKind::Block => "cached_block",
        VerdictKind::Unknown => "cached_unknown",
    }
}

// Keep the single observation worker's transactions small. A query and its
// truncation sentinel always fit together, so pressure sheds whole waterfalls.
const LINKS_PER_WRITE: usize = 128;
const _: () = assert!(picket_api::logs::MAX_TRACE_SPANS < LINKS_PER_WRITE);

pub(super) struct QueryLinks {
    boot: String,
    seq: u64,
    ts: jiff::Timestamp,
    providers: Vec<ProviderLink>,
}

struct ProviderLink {
    provider: String,
    generation: String,
    work: Option<String>,
    version: u64,
    shared: bool,
    immediate: Option<&'static str>,
}

impl QueryLinks {
    pub(super) fn new(q: &QueryInfo) -> Self {
        Self {
            boot: q.boot.clone(),
            seq: q.seq,
            ts: q.ts,
            providers: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, provider: &str, generation: String, admission: Admission) {
        let immediate = match admission.result {
            Admitted::Settled => admission.cached.map(cached),
            Admitted::Full => Some("queue_full"),
            _ => None,
        };
        self.providers.push(ProviderLink {
            provider: provider.to_owned(),
            generation,
            work: admission.trace_key,
            version: admission.need.map_or(0, |(_, v)| v),
            shared: admission.shared_need,
            immediate,
        });
    }
}

struct Admissions {
    published: tokio::sync::watch::Receiver<bool>,
    edge: String,
    queued: i64,
    queries: Vec<QueryLinks>,
}

impl Admissions {
    fn store(self, c: &mut Connection) -> rusqlite::Result<()> {
        let tx = c.transaction()?;
        let mut budget = room(&tx, &self.edge)?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT OR IGNORE INTO lookup_trace_queries(edge,boot,seq,provider,query_ts,clock_id,queued_us,work,generation,version,shared,immediate)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")?;
            for query in self.queries {
                if query.providers.len() > budget {
                    continue;
                }
                let ts = crate::util::ts(&query.ts);
                for link in query.providers {
                    budget -= insert.execute(params![
                        self.edge,
                        query.boot,
                        query.seq,
                        link.provider,
                        ts,
                        EPOCH.1,
                        self.queued,
                        link.work,
                        link.generation,
                        link.version,
                        link.shared,
                        link.immediate
                    ])?;
                }
            }
        }
        tx.commit()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Execution {
    start: Option<i64>,
    end: i64,
    status: &'static str,
    joined: bool,
}

impl Execution {
    pub(super) fn settled(status: &'static str) -> Self {
        Self {
            start: None,
            end: tick(),
            status,
            joined: false,
        }
    }

    pub(super) fn from_result(started: i64, out: &AsyncOutcome) -> Option<Self> {
        let (status, joined) = match &out.result {
            AsyncResult::Answer { verdict, source, .. } => (
                match verdict {
                    StoredVerdict::Clean => "clean",
                    StoredVerdict::Unknown => "unknown",
                    StoredVerdict::Block { .. } => "block",
                },
                *source == Source::Joined,
            ),
            AsyncResult::Cached { verdict, .. } => {
                return Some(Self::settled(match verdict {
                    StoredVerdict::Clean => "cached_clean",
                    StoredVerdict::Unknown => "cached_unknown",
                    StoredVerdict::Block { .. } => "cached_block",
                }));
            }
            AsyncResult::NameCheck => return Some(Self::settled("name_check")),
            AsyncResult::Error { timed_out, .. } => (if *timed_out { "timeout" } else { "error" }, false),
            AsyncResult::Rejected { .. } => ("rejected", false),
            _ => return None,
        };
        Some(Self {
            start: Some(started),
            end: tick(),
            status,
            joined,
        })
    }
}

/// Traced admissions covered by one terminal lookup: (after, through].
pub(super) struct Covered {
    pub work: String,
    pub after: u64,
    pub through: u64,
}

pub(super) struct Terminal {
    covered: Covered,
    generation: String,
    observation: Option<Execution>,
    status: &'static str,
    attempts: i64,
    settled: i64,
    recorded_at: jiff::Timestamp,
}

impl Terminal {
    pub(super) fn new(
        covered: Covered,
        generation: &str,
        completion: Completion,
        observation: Option<Execution>,
        attempts: i64,
        clock: &Clock,
    ) -> Self {
        let status = observation.map_or_else(
            || match completion {
                Completion::Done => "settled",
                Completion::Superseded => "superseded",
                Completion::Dropped(reason) => reason.label(),
            },
            |o| o.status,
        );
        Self {
            covered,
            generation: generation.to_owned(),
            observation,
            status,
            attempts,
            settled: tick(),
            recorded_at: clock.now(),
        }
    }

    /// Called after publishing the claim and notifying Block consumers.
    pub(super) fn enqueue(self, state: &crate::state::AppState) {
        if Writer::get(state)
            .0
            .try_send(Observation::Terminal(self))
            .is_err()
        {
            tracing::debug!("lookup completion timing queue full or closed");
        }
    }

    fn store(&self, c: &Connection) -> rusqlite::Result<()> {
        let covered = &self.covered;
        c.execute("INSERT OR IGNORE INTO lookup_trace_results(work,generation,after_version,through_version,clock_id,start_us,end_us,settled_us,attempts,outcome,joined,recorded_at)
            SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12 WHERE EXISTS (
              SELECT 1 FROM lookup_trace_queries WHERE work=?1 AND generation=?2 AND version>?3 AND version<=?4)",
            params![covered.work,self.generation,covered.after,covered.through,EPOCH.1,self.observation.and_then(|o|o.start),
              self.observation.map_or(self.settled,|o|o.end),self.settled,self.attempts,self.status,
              self.observation.is_some_and(|o|o.joined),crate::util::ts(&self.recorded_at)])?;
        Ok(())
    }
}

enum Observation {
    Admissions(Admissions),
    Terminal(Terminal),
}

#[derive(Clone)]
pub(super) struct Writer(tokio::sync::mpsc::Sender<Observation>);

impl Writer {
    pub(super) fn get(state: &crate::state::AppState) -> &Self {
        state.lookups.timing_writer.get_or_init(|| Self::start(state))
    }

    /// Bound the links staged in memory. The worker checks the durable quota.
    pub(super) fn link_capacity(&self) -> usize {
        self.0.capacity() * LINKS_PER_WRITE
    }

    /// Called from the Core writer after admission commits. No later claim can
    /// commit and enqueue its terminal result ahead of these links in the FIFO.
    pub(super) fn admissions(
        &self,
        edge: &str,
        queued: i64,
        groups: BTreeMap<usize, QueryLinks>,
    ) -> tokio::sync::watch::Sender<bool> {
        let (publish, published) = tokio::sync::watch::channel(false);
        let mut groups = groups.into_values().peekable();
        while groups.peek().is_some() {
            let Ok(slot) = self.0.try_reserve() else { break };
            let mut queries = Vec::new();
            let mut size = 0;
            while let Some(group) = groups.next_if(|g| size + g.providers.len() <= LINKS_PER_WRITE) {
                size += group.providers.len();
                queries.push(group);
            }
            slot.send(Observation::Admissions(Admissions {
                published: published.clone(),
                edge: edge.to_owned(),
                queued,
                queries,
            }));
        }
        publish
    }

    fn start(state: &crate::state::AppState) -> Self {
        let (sender, mut jobs) = tokio::sync::mpsc::channel::<Observation>(super::queue::MAX_DISPATCHED);
        let db = state.db.clone();
        #[cfg(feature = "testkit")]
        let analysis = state.analysis.clone();
        let shutdown = state.shutdown.clone();
        tokio::spawn(async move {
            while let Some(mut job) = jobs.recv().await {
                if shutdown.is_cancelled() {
                    break;
                }
                // Reserve FIFO order at commit, but let receipts, notifications and
                // primary metrics publish before asking the Core writer for any I/O.
                if let Observation::Admissions(batch) = &mut job
                    && batch.published.wait_for(|ready| *ready).await.is_err()
                {
                    continue;
                }
                #[cfg(feature = "testkit")]
                {
                    use crate::logs::analysis::FailPoint;
                    let point = match &job {
                        Observation::Admissions(_) => FailPoint::LookupAdmissionTiming,
                        Observation::Terminal(_) => FailPoint::LookupTerminalTiming,
                    };
                    analysis.paused_at(point).await;
                }
                let shutdown = shutdown.clone();
                let result = db
                    .write(move |c| {
                        if !shutdown.is_cancelled() {
                            match job {
                                Observation::Admissions(a) => a.store(c)?,
                                Observation::Terminal(t) => t.store(c)?,
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    })
                    .await;
                if let Err(error) = result {
                    tracing::warn!(%error, "lookup timing unavailable");
                }
            }
        });
        Self(sender)
    }
}

/// Delete a bounded batch from each time index, yielding the writer between batches.
pub(super) fn expire(tx: &Transaction<'_>, cutoff: &str, limit: i64) -> rusqlite::Result<usize> {
    let links = tx.execute("DELETE FROM lookup_trace_queries WHERE (edge,boot,seq,provider) IN (
        SELECT edge,boot,seq,provider FROM lookup_trace_queries WHERE query_ts < ?1 ORDER BY query_ts LIMIT ?2)",
        params![cutoff,limit])?;
    let results = tx.execute("DELETE FROM lookup_trace_results WHERE (work,generation,through_version) IN (
        SELECT work,generation,through_version FROM lookup_trace_results r WHERE recorded_at < ?1
        AND NOT EXISTS (SELECT 1 FROM lookup_trace_queries q WHERE q.work=r.work AND q.generation=r.generation AND q.version>r.after_version AND q.version<=r.through_version)
        ORDER BY recorded_at LIMIT ?2)",
        params![cutoff,limit])?;
    Ok(links.max(results))
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AsyncWaterfall {
    pub spans: Vec<AsyncLookup>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AsyncLookup {
    pub provider: String,
    pub outcome: String,
    pub shared: bool,
    pub prior_failures: i64,
    /// Microseconds from this query's first timed admission on Core. A shared call
    /// may already be running when the query joins it.
    pub queued_us: Option<i64>,
    pub start_us: Option<i64>,
    pub end_us: Option<i64>,
}

pub(crate) fn read(
    c: &Connection,
    edge: &str,
    boot: &str,
    seq: i64,
) -> rusqlite::Result<Option<AsyncWaterfall>> {
    let mut stmt = c.prepare("SELECT q.provider,q.queued_us,
        CASE WHEN r.clock_id=q.clock_id AND r.end_us>=q.queued_us THEN r.start_us END,
        CASE WHEN q.immediate IS NOT NULL THEN q.queued_us
             WHEN r.clock_id=q.clock_id THEN CASE WHEN r.end_us>=q.queued_us THEN r.end_us ELSE r.settled_us END END,
        coalesce(q.immediate,r.outcome,CASE
            WHEN p.cache_generation IS NOT q.generation THEN 'superseded'
            WHEN json_valid(w.context_json) AND json_type(w.context_json,'$.need')='object'
              AND q.version > coalesce(json_extract(w.context_json,'$.trace_through'),0)
              AND q.version <= json_extract(w.context_json,'$.version') THEN 'pending'
            ELSE 'unavailable' END),
        q.shared OR coalesce(r.joined,0), coalesce(r.attempts,0)
        FROM lookup_trace_queries q LEFT JOIN lookup_queue w ON w.trace_key=q.work
        LEFT JOIN lookup_providers p ON p.id=q.provider
        LEFT JOIN lookup_trace_results r ON r.work=q.work AND r.generation=q.generation AND r.after_version<q.version AND r.through_version=(
            SELECT min(t.through_version) FROM lookup_trace_results t WHERE t.work=q.work AND t.generation=q.generation AND t.through_version>=q.version)
        WHERE q.edge=?1 AND q.boot=?2 AND q.seq=?3 ORDER BY q.queued_us,q.provider LIMIT ?4")?;
    let limit = picket_api::logs::MAX_TRACE_SPANS;
    let mut spans = stmt
        .query_map(params![edge, boot, seq, limit + 1], |r| {
            Ok(AsyncLookup {
                provider: r.get(0)?,
                queued_us: r.get(1)?,
                start_us: r.get(2)?,
                end_us: r.get(3)?,
                outcome: r.get(4)?,
                shared: r.get(5)?,
                prior_failures: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if spans.is_empty() {
        return Ok(None);
    }
    let truncated = spans.len() > limit;
    spans.truncate(limit);
    let origin = spans.iter().filter_map(|s| s.queued_us).min();
    for s in &mut spans {
        let offset = |n: Option<i64>| n.zip(origin).and_then(|(v, z)| v.checked_sub(z));
        s.queued_us = offset(s.queued_us);
        s.start_us = offset(s.start_us);
        s.end_us = offset(s.end_us);
    }
    Ok(Some(AsyncWaterfall { spans, truncated }))
}

#[cfg(test)]
mod tests {
    use super::available;

    #[test]
    fn admission_reserves_completion_space_and_limits_each_edge() {
        assert_eq!(available(32_767, 0, 32_767), 1);
        assert_eq!(available(32_768, 0, 32_768), 0);
        assert_eq!(available(60_000, 11_070, 0), 1);
        assert_eq!(available(60_000, 11_071, 0), 0);
    }

    #[test]
    fn admission_writes_recheck_quota_and_keep_providers_together() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let options = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&options, &crate::db::schema::CORE).unwrap();
        let mut db = crate::db::open_connection(&options, 1024).unwrap();
        db.execute_batch(
            "WITH RECURSIVE seeds(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM seeds WHERE i<32767)
             INSERT INTO lookup_trace_queries(edge,boot,seq,provider,query_ts,clock_id,queued_us,generation,version,shared)
             SELECT 'e','seed',i,'p','2026-01-01','epoch',0,'g',0,0 FROM seeds",
        ).unwrap();
        let group = |seq, providers: &[&str]| QueryLinks {
            boot: "b".into(),
            seq,
            ts: jiff::Timestamp::UNIX_EPOCH,
            providers: providers
                .iter()
                .map(|p| ProviderLink {
                    provider: (*p).into(),
                    generation: "g".into(),
                    work: None,
                    version: 0,
                    shared: false,
                    immediate: Some("cached_clean"),
                })
                .collect(),
        };
        let batch = |queries| Admissions {
            published: tokio::sync::watch::channel(true).1,
            edge: "e".into(),
            queued: 0,
            queries,
        };
        batch(vec![group(1, &["p", "q"]), group(2, &["p"])])
            .store(&mut db)
            .unwrap();
        batch(vec![group(3, &["q"])]).store(&mut db).unwrap();
        assert!(read(&db, "e", "b", 1).unwrap().is_none());
        assert_eq!(read(&db, "e", "b", 2).unwrap().unwrap().spans.len(), 1);
        assert!(read(&db, "e", "b", 3).unwrap().is_none());
    }

    #[test]
    fn later_work_neither_revives_nor_supplies_a_missing_completion() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let options = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&options, &crate::db::schema::CORE).unwrap();
        let db = crate::db::open_connection(&options, 1024).unwrap();
        crate::lookups::store::tests::provider(&db, "p", "g");
        for version in 1..=2 {
            db.execute("INSERT INTO lookup_trace_queries(edge,boot,seq,provider,query_ts,clock_id,queued_us,work,generation,version,shared)
                VALUES ('e','b',?1,'p','2026-01-01','epoch',0,'w','g',?1,0)", [version]).unwrap();
        }
        db.execute(
            "INSERT INTO lookup_queue(provider_id,name,reason,first_seen,next_at,context_json,trace_key)
            VALUES ('p','example.org','after_answer','','',?1,'w')",
            [r#"{"need":{"kind":"after_answer","due_at":""},"version":2,"trace_through":1}"#],
        )
        .unwrap();
        let outcome = |seq| read(&db, "e", "b", seq).unwrap().unwrap().spans.remove(0).outcome;
        assert_eq!(outcome(1), "unavailable");
        assert_eq!(outcome(2), "pending");
        let terminal = Terminal::new(
            Covered {
                work: "w".into(),
                after: 1,
                through: 2,
            },
            "g",
            Completion::Done,
            Some(Execution::settled("clean")),
            0,
            &Clock::default(),
        );
        terminal.store(&db).unwrap();
        assert_eq!(outcome(2), "clean");
        assert_eq!(outcome(1), "unavailable");
    }

    #[test]
    fn shared_results_cover_only_the_observed_interval_and_survive_link_retention() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let options = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&options, &crate::db::schema::CORE).unwrap();
        let mut db = crate::db::open_connection(&options, 1024).unwrap();
        let tx = db.transaction().unwrap();
        for (seq, epoch, queued, day) in [
            (1, "current", 10, "2026-01-01"),
            (2, "current", 25, "2026-01-03"),
            (3, "older", 500, "2026-01-03"),
        ] {
            tx.execute("INSERT INTO lookup_trace_queries(edge,boot,seq,provider,query_ts,clock_id,queued_us,work,generation,version,shared)
                VALUES ('e','b',?1,'p',?2,?3,?4,'w','g',?1,1)",params![seq,day,epoch,queued]).unwrap();
        }
        tx.execute("INSERT INTO lookup_trace_results(work,generation,through_version,clock_id,start_us,end_us,settled_us,attempts,outcome,joined,recorded_at)
            VALUES ('w','g',3,'current',15,20,30,1,'clean',0,'2026-01-01')",[]).unwrap();
        let lookup = |seq| read(&tx, "e", "b", seq).unwrap().unwrap().spans.remove(0);
        let first = lookup(1);
        assert_eq!(
            (first.start_us, first.end_us, first.prior_failures),
            (Some(5), Some(10), 1)
        );
        let late = lookup(2);
        assert_eq!((late.start_us, late.end_us), (None, Some(5)));
        let restarted = lookup(3);
        assert_eq!(restarted.outcome, "clean");
        assert_eq!((restarted.start_us, restarted.end_us), (None, None));
        assert_eq!(expire(&tx, "2026-01-02", 1).unwrap(), 1);
        assert_eq!(expire(&tx, "2026-01-02", 1).unwrap(), 0);
        assert_eq!(lookup(2).outcome, "clean");
        while expire(&tx, "2026-01-04", 1).unwrap() != 0 {}
        assert_eq!(
            tx.query_row("SELECT count(*) FROM lookup_trace_results", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
