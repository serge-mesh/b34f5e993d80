//! Best-effort listener observations. Log ingestion never waits for this worker.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use picket_api::logs::DeliveryRecord;
use rusqlite::params;
use tokio::sync::mpsc;

use super::partition::Partition;
use super::writer::LogWriter;
use crate::state::AppState;

// Up to four waiting batches plus the one worker's current batch. Each wire batch
// already has a record limit. Bound historical file opens and yield the partition
// writer after each small group, even when the entire batch targets one hour.
const QUEUE: usize = 4;
const MAX_HOURS: usize = 4;
const CHUNK: usize = 128;

type Hours = BTreeMap<Timestamp, Vec<DeliveryRecord>>;

struct Authority {
    core: crate::db::Db,
    edge: String,
    key: String,
}

struct Batch {
    auth: Arc<Authority>,
    hours: Hours,
    metrics: Arc<crate::metrics::Metrics>,
    metrics_db: crate::db::Db,
}

enum Job {
    Store(Batch),
    #[cfg(feature = "testkit")]
    Drain(tokio::sync::oneshot::Sender<()>),
}

pub(super) struct Deliveries(mpsc::Sender<Job>);

impl Deliveries {
    pub(super) fn start(writer: LogWriter) -> Self {
        let (tx, mut rx) = mpsc::channel(QUEUE);
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    Job::Store(batch) => batch.store(&writer).await,
                    #[cfg(feature = "testkit")]
                    Job::Drain(done) => drop(done.send(())),
                }
            }
        });
        Self(tx)
    }

    /// Returns the number shed at admission. The worker accounts for later failures.
    pub(super) fn enqueue(&self, state: &AppState, edge: &str, key: &str, mut hours: Hours) -> usize {
        if hours.is_empty() {
            return 0;
        }
        let Ok(slot) = self.0.try_reserve() else {
            return hours.values().map(Vec::len).sum();
        };
        let dropped = limit_hours(&mut hours);
        slot.send(Job::Store(Batch {
            auth: Arc::new(Authority {
                core: state.db.clone(),
                edge: edge.to_owned(),
                key: key.to_owned(),
            }),
            hours,
            metrics: state.metrics.clone(),
            metrics_db: state.metrics_db.clone(),
        }));
        dropped
    }

    #[cfg(feature = "testkit")]
    pub(super) async fn drain(&self) -> anyhow::Result<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0
            .send(Job::Drain(tx))
            .await
            .map_err(|_| anyhow::anyhow!("delivery worker stopped"))?;
        Ok(rx.await?)
    }
}

fn limit_hours(hours: &mut Hours) -> usize {
    let mut dropped = 0;
    while hours.len() > MAX_HOURS {
        if let Some((_, rows)) = hours.pop_first() {
            dropped += rows.len();
        }
    }
    dropped
}

impl Batch {
    // A query clamped from a future hour keeps its original partition on retries.
    // Read those pins here so optional markers never add database work to the ACK.
    async fn pin_hours(&mut self) -> anyhow::Result<()> {
        let mut wanted = BTreeMap::<String, BTreeSet<i64>>::new();
        for d in self.hours.values().flatten() {
            wanted
                .entry(d.h.boot.clone())
                .or_default()
                .insert(i64::try_from(d.query_seq)?);
        }
        let edge = self.auth.edge.clone();
        let pins = self
            .auth
            .core
            .read(move |db| Ok::<_, anyhow::Error>(super::ingest::read_pins(db, &edge, &wanted)?))
            .await?;
        if !pins.is_empty() {
            for (hour, rows) in std::mem::take(&mut self.hours) {
                for d in rows {
                    let pin = pins
                        .get(&(d.h.boot.clone(), i64::try_from(d.query_seq)?))
                        .and_then(|s| crate::util::parse_ts(s));
                    self.hours
                        .entry(pin.map_or(hour, |h| hour.min(h)))
                        .or_default()
                        .push(d);
                }
            }
        }
        Ok(())
    }

    async fn store(mut self, writer: &LogWriter) {
        let mut dropped = if let Err(error) = self.pin_hours().await {
            tracing::warn!(%error, "could not locate delivery timings");
            std::mem::take(&mut self.hours)
                .into_values()
                .map(|rows| rows.len())
                .sum()
        } else {
            limit_hours(&mut self.hours)
        };
        for (hour, rows) in self.hours {
            let mut rows = rows.into_iter();
            while rows.len() > 0 {
                let chunk: Vec<_> = rows.by_ref().take(CHUNK).collect();
                let count = chunk.len();
                let auth = self.auth.clone();
                let result = writer
                    .with_idle_partition(hour, move |p| attach(p, &auth, &chunk))
                    .await;
                if let Err(error) = result {
                    tracing::warn!(%hour, count, %error, "dropping optional delivery timings");
                    dropped += count;
                }
            }
        }
        if dropped > 0 {
            let labels = crate::metrics::labels(&self.auth.edge, &[("reason", "store_failed")]);
            let items = vec![(
                "log_dropped".to_string(),
                labels,
                Timestamp::now().as_millisecond(),
                dropped as f64,
            )];
            self.metrics.count(&self.metrics_db, items).await;
        }
    }
}

fn attach(p: &mut Partition, auth: &Authority, rows: &[DeliveryRecord]) -> anyhow::Result<()> {
    if !p.has_column("events", "trace_json") {
        return Ok(());
    }
    let tx = p.conn.transaction()?;
    let mut changed = 0;
    {
        let mut update = tx.prepare_cached(
            "UPDATE events SET trace_json = json_set(trace_json, '$.delivery', json(?1))
             WHERE edge_id = ?2 AND boot = ?3 AND seq = ?4
               AND json_valid(trace_json) AND json_valid(timings_json)
               AND json_extract(timings_json, '$.total') <= ?5
               AND json_type(trace_json, '$.delivery') IS NULL",
        )?;
        for d in rows {
            changed += update.execute(params![
                serde_json::to_string(&d.delivery)?,
                auth.edge,
                d.h.boot,
                d.query_seq,
                d.delivery.start_us,
            ])?;
        }
    }
    if changed == 0 {
        return Ok(());
    }
    // Order matching partition writes with key replacement in core.db. The auxiliary
    // connection makes no Core changes. If its writer is busy, shed this observation.
    let mut core =
        rusqlite::Connection::open_with_flags(auth.core.path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    core.busy_timeout(Duration::from_millis(5))?;
    let authority = core.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if crate::edges::status::key_holds(&authority, &auth.edge, &auth.key)? {
        tx.commit()?;
    }
    Ok(())
}
