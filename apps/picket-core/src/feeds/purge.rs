//! Retiring a deleted feed's data (storage.md §4; feeds.md §5 "skipped on a feed's first run"),
//! so a feed created again with the same id (a preset installed again) starts clean.
//!
//! Deleting a feed writes, in the same transaction, a `feed_purges` row with a new run id *D*
//! from `feed_run_ids` (newer than every run of the deleted feed), and closes the feed's store
//! under *D* (`feed_store.closed_run`; decision 0003, Deleting a feed). No entry is rewritten:
//! every entry of a closed store is closed at *D*, so a retained bundle version that records an
//! older run *r* still replays the entries live at *r*, and a feed created again later gets a
//! store of its own. Retention removes the closed store once no version needs it.
//!
//! The store's view follows its row when the feeds runtime learns of the deletion
//! ([`close_views`], from its reload): from then on readers at the head, builds among them, see
//! none of the deleted feed's entries. Until then the entry list and the export already show
//! none (`feeds::browse::accepted`: a purge waits).
//!
//! This heavy job then, in one transaction, moves the deleted feed's runs to a tombstone feed
//! id (`<id>#<D>`, `#` is never in a feed id), so "the feed's first run", the latest applied
//! blob, a held run and the newest download of the new feed are its own; deletes its policy
//! drops, check history and scheduler state; and forgets the purge.
//!
//! The feed id stays busy from the deletion until the purge is done: a feed created again
//! meanwhile waits (its checks and runs queue behind the purge), so it never sees the deleted
//! feed's runs. A check or run of the deleted feed still in flight at the deletion stores nothing
//! (its source generation is gone, a purge waits and its store is closed:
//! `feeds::store::source_current`, the ingest's setup and final transaction), so nothing of it
//! survives the purge either. The purge is durable: a stop resumes it at the next start, where
//! the stores load closed already.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use crate::scheduler::{BoxFuture, HeavyJob, Step};
use crate::state::SharedState;
use crate::store::control;

/// The feed ids with a purge waiting, and its run id.
pub async fn pending(db: &crate::db::Db) -> Result<Vec<(String, i64)>> {
    db.read(|c| {
        let mut st = c.prepare("SELECT feed_id, run_id FROM feed_purges ORDER BY feed_id")?;
        let v = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, anyhow::Error>(v)
    })
    .await
}

/// Records, in the transaction that deletes `feed`, that its data must be retired, and closes
/// its store: nothing of it is live from the deletion on.
pub fn schedule_in(tx: &rusqlite::Transaction<'_>, feed: &str) -> Result<()> {
    let now = crate::util::now_ts();
    tx.execute(
        "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, ?2)",
        params![feed, now],
    )?;
    let run = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO feed_purges(feed_id, run_id, at) VALUES (?1, ?2, ?3)
         ON CONFLICT(feed_id) DO UPDATE SET run_id = max(run_id, excluded.run_id), at = excluded.at",
        params![feed, run, now],
    )?;
    control::close_store(tx, feed, u64::try_from(run)?)?;
    Ok(())
}

/// Gives the registry the closed view of every store whose row a deletion closed. Called on
/// the writer, so the view changes in order with every publication.
pub fn close_views(c: &rusqlite::Connection, reg: &crate::store::feed::Registry) -> Result<()> {
    for row in control::stores(c)? {
        if row.closed_run.is_none() {
            continue;
        }
        match reg.view(row.dir) {
            Some(cur) if cur.closed_run.is_none() => {
                reg.install(row.view(cur.segs.clone()));
            }
            Some(_) => {}
            // A feed deleted before its first publication has a row and no view yet: it gets
            // its closed, empty one, which the maintenance pass finds and removes the store by.
            None => {
                reg.install(row.view(Vec::new()));
            }
        }
    }
    Ok(())
}

/// The purge of one deleted feed's data; it holds the feed id busy and frees it when done.
pub struct PurgeJob {
    state: SharedState,
    feed: String,
    run: i64,
    done: bool,
}

/// How long a failed purge waits before it is tried again (the feed id stays busy meanwhile).
const RETRY: std::time::Duration = std::time::Duration::from_secs(60);

impl PurgeJob {
    pub fn new(state: SharedState, feed: &str, run: i64) -> Self {
        Self {
            state,
            feed: feed.to_string(),
            run,
            done: false,
        }
    }

    /// The final transaction: runs to the tombstone, the rest of the feed's data, the purge
    /// row.
    async fn finish(&self) -> Result<()> {
        let (feed, run) = (self.feed.clone(), self.run);
        let tomb = super::retention::tombstone(&feed, run);
        let reg = self.state.entries.registry().clone();
        self.state
            .db
            .write(move |c| {
                // The store's view is closed by now (the reload that queued this purge did
                // it); once more here, before the purge's row goes and the id is free, so no
                // reader at the head can find the deleted feed's entries after that.
                close_views(c, &reg)?;
                let tx = c.transaction()?;
                tx.execute(
                    "UPDATE feed_runs SET feed_id = ?2 WHERE feed_id = ?1 AND id < ?3",
                    params![feed, tomb, run],
                )?;
                // Only what the deleted feed left (a feed created again later is never touched).
                let at: Option<String> = tx
                    .query_row(
                        "SELECT at FROM feed_purges WHERE feed_id = ?1 AND run_id = ?2",
                        params![feed, run],
                        |r| r.get(0),
                    )
                    .optional()?;
                tx.execute(
                    "DELETE FROM policy_drops WHERE feed_id = ?1 AND first_run < ?2",
                    params![feed, run],
                )?;
                if let Some(at) = &at {
                    tx.execute(
                        "DELETE FROM feed_checks WHERE feed_id = ?1 AND t < ?2",
                        params![feed, at],
                    )?;
                    tx.execute(
                        "DELETE FROM feed_changes WHERE feed_id = ?1 AND t_seen < ?2",
                        params![feed, at],
                    )?;
                }
                // The deletion deleted the feed's state; a row now is the new feed's (its source
                // generation is newer than D: checks and runs of the deleted feed store nothing
                // once it is deleted, `feeds::store::source_current`). Anything else goes.
                tx.execute(
                    "DELETE FROM feed_state WHERE feed_id = ?1 AND coalesce(source_gen, 0) < ?2",
                    params![feed, run],
                )?;
                tx.execute(
                    "DELETE FROM feed_purges WHERE feed_id = ?1 AND run_id = ?2",
                    params![feed, run],
                )?;
                tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run])?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
    }
}

impl Drop for PurgeJob {
    fn drop(&mut self) {
        let (state, feed, run, done) = (
            self.state.clone(),
            std::mem::take(&mut self.feed),
            self.run,
            self.done,
        );
        let Ok(h) = tokio::runtime::Handle::try_current() else {
            return; // shutting down: the next start resumes the purge
        };
        if state.scheduler.heavy.is_closed() {
            return; // likewise: the lane closed at shutdown
        }
        h.spawn(async move {
            if done {
                state.feeds.purge_done(&state, &feed);
                // The bundles naming the id read it at the purge from now on (its store
                // closed): they build again (bundles.md §2; `compiler::spec::snapshot`).
                if let Ok(model) = state.config.model().await {
                    let bundles: Vec<String> = model
                        .bundles
                        .values()
                        .filter(|b| b.feeds.iter().any(|f| f.feed == feed))
                        .map(|b| b.id.clone())
                        .collect();
                    if !bundles.is_empty() {
                        state.feeds.dirty().mark(&bundles, &feed);
                    }
                }
                return;
            }
            // Failed (or dropped by a full queue): the feed id stays busy and the purge is tried
            // again, never skipped (a feed created again must not inherit a partial set).
            tokio::select! {
                _ = state.shutdown.cancelled() => {}
                _ = tokio::time::sleep(RETRY) => super::queue_purge(&state, &feed, run),
            }
        });
    }
}

impl HeavyJob for PurgeJob {
    fn kind(&self) -> &str {
        "feed_purge"
    }

    fn target(&self) -> &str {
        &self.feed
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(async move {
            self.finish().await?;
            self.done = true;
            tracing::info!(feed = %self.feed, run = self.run, "retired a deleted feed's data");
            Ok(Step::Done)
        })
    }
}
