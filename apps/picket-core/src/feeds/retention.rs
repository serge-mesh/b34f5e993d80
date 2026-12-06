//! Feed retention (storage.md §4), a hook of the hourly retention job (heavy lane, P3; clock
//! gated there), one bounded step at a time:
//!
//! - **Closed entries.** A feed's store keeps an entry a run closed for as long as a reader may
//!   ask about a run at which it was live: a run a retained bundle version or a bundle's last
//!   build records, a run a job in progress reads at, or a run inside `retention.feed_entries`.
//!   The oldest of those is the store's floor, and a fold drops the entries closed at or below
//!   it ([`super::maintain`], which also merges a store's deltas). An entry carries the time
//!   of the run that closed it, so that run's row is not needed to date it (#171).
//! - **`feed_runs`** older than `retention.feed_runs`, keeping per feed the newest, the latest
//!   applied, the latest that changed entries (`applied` or `expired`: the version browsing,
//!   export and builds read, `compiler::spec::snapshot`), the run the provider's `last` names
//!   (its newest download, held included) and the latest applied source run (a download, a save,
//!   or a re-ingest of either; never an import), the last full replacement, held runs still
//!   waiting, open runs, and every run a bundle version records with the
//!   newest applied run at or before it (a recorded expiry sweep's entries were read by that
//!   run, whose parameters name their format, `logs::replay`).
//! - **Raw downloads** (docs/decisions/0003-feed-storage.md, Raw downloads). The entries'
//!   history is in the feed's store, so a download is kept to rebuild a damaged feed
//!   ([`super::rebuild`]) and to compare the next one with, not to answer for an older run. A
//!   retained run stops naming its download ([`RELEASE_DOWNLOADS`]) unless it is the feed's
//!   head download (the latest applied source run's, which a re-ingest and a rebuild read), the
//!   last full replacement (needed to identify obsolete salvaged entries), the feed's newest
//!   download, a held run's, or one of the `retention.raw_downloads_previous`
//!   newest other downloads whose run is inside `retention.raw_downloads` or is recorded by a
//!   retained bundle version. A deleted feed's runs name none. Then the `download` and
//!   `manual_file` blobs go that no `feed_runs` row, no `manual_files` row, no pending import
//!   (`feed_imports`), no feed's last check (`feed_state`) and no row of another kind naming the
//!   same bytes names (`crate::blobs::unreferenced`).
//! - **Resolved `policy_drops`** past the resolved-warnings window (`retention.safety_findings`; a
//!   dropped rule is kept "like warninglist warnings", feeds.md §8).
//! - **Deleted feeds:** the deletion closed the feed's store and its purge moved its runs to a
//!   tombstone id (`feeds::purge`). The store goes, rows and files, once no bundle version
//!   records one of its runs ([`super::maintain`]); its runs (tombstoned) once no version
//!   records them, with its policy drops and state.
//!
//! Bundle versions record their feed runs in `bundle_versions.feed_runs_json` as an object of
//! feed id → run id (the head's `feed_runs`, bundles.md §4), and each bundle's last build in
//! `bundle_builds.feed_runs_json` (its next incremental build replays from it); the compiler
//! writes both, and both pin. Run ids are unique across feeds, so a recorded run is found by its
//! id alone.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use rusqlite::params;

use crate::retention::{CHUNK, RetentionHook};
use crate::scheduler::{BoxFuture, Step};
use crate::state::AppState;
use crate::store::feed::FeedView;

/// The feed retention hook (stateless: each step finds its own work).
pub struct FeedRetention;

/// Takes the download from the runs that no longer keep theirs (module docs): `?1` the start of
/// `retention.raw_downloads`, `?2` the recorded run ids as a JSON array, `?3`
/// `retention.raw_downloads_previous`, `?4` the most rows of one step. A run that names the
/// head download's bytes keeps naming them: that costs nothing.
const RELEASE_DOWNLOADS: &str = "
UPDATE feed_runs SET blob = NULL WHERE id IN (
  SELECT r.id FROM feed_runs r
  WHERE r.blob IS NOT NULL
    AND r.status <> 'held'
    AND NOT EXISTS (SELECT 1 FROM feed_runs_open o WHERE o.run_id = r.id)
    AND (r.feed_id NOT IN (SELECT id FROM feeds)
      OR (r.blob <> coalesce((SELECT h.blob FROM feed_runs h WHERE h.feed_id = r.feed_id AND h.status = 'accepted'
                AND h.blob IS NOT NULL AND coalesce(h.kind, 'download') <> 'import' ORDER BY h.id DESC LIMIT 1), '')
        AND r.id <> coalesce((SELECT CASE WHEN json_valid(x.params_json) THEN json_extract(x.params_json, '$.replay_from') END FROM feed_runs x
                WHERE x.feed_id = r.feed_id AND x.status = 'accepted' ORDER BY x.id DESC LIMIT 1), -1)
        AND r.id <> coalesce((SELECT max(x.id) FROM feed_runs x WHERE x.feed_id = r.feed_id
                AND x.blob IS NOT NULL AND coalesce(x.kind, 'download') <> 'import'), -1)
        AND r.id <> coalesce((SELECT max(x.id) FROM feed_runs x WHERE x.feed_id = r.feed_id
                AND coalesce(x.kind, 'download') IN ('download', 'save')), -1)
        AND ((coalesce(r.downloaded_at, r.confirmed_at, r.updated_at, '') < ?1
              AND r.id NOT IN (SELECT value FROM json_each(?2)))
          OR (SELECT count(DISTINCT x.blob) FROM feed_runs x WHERE x.feed_id = r.feed_id AND x.id > r.id
                AND x.blob IS NOT NULL AND x.blob <> r.blob
                AND x.blob <> coalesce((SELECT h.blob FROM feed_runs h WHERE h.feed_id = r.feed_id
                    AND h.status = 'accepted' AND h.blob IS NOT NULL AND coalesce(h.kind, 'download') <> 'import'
                    ORDER BY h.id DESC LIMIT 1), '')) >= ?3)))
  LIMIT ?4)";

/// What retained bundle versions record, and what each bundle's last build recorded (the run an
/// incremental build replays from: warn and browser-only bundles publish no version, and any
/// bundle's builds may fail for longer than the window): the recorded runs of each feed id.
pub struct Recorded {
    by_feed: BTreeMap<String, BTreeSet<i64>>,
}

impl Recorded {
    pub fn read(c: &rusqlite::Connection) -> rusqlite::Result<Recorded> {
        let mut by_feed: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        let mut st = c.prepare(
            "SELECT feed_runs_json FROM bundle_versions UNION ALL SELECT feed_runs_json FROM bundle_builds",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&row?) else {
                continue;
            };
            let Some(m) = v.as_object() else { continue };
            for (feed, run) in m {
                if let Some(r) = run.as_i64() {
                    by_feed.entry(feed.clone()).or_default().insert(r);
                }
            }
        }
        Ok(Recorded { by_feed })
    }

    /// Every recorded run id.
    fn ids(&self) -> BTreeSet<i64> {
        self.by_feed.values().flatten().copied().collect()
    }

    /// The recorded runs that are runs of store `v`: a run is resolved to a store by the id
    /// the feed had and the run, never by the feed id alone.
    pub fn of<'a>(&'a self, v: &'a FeedView) -> impl Iterator<Item = u64> + 'a {
        self.by_feed
            .get(&v.origin_id)
            .into_iter()
            .flatten()
            .filter(|r| v.covers(**r))
            .filter_map(|r| u64::try_from(*r).ok())
    }
}

/// Runs [`RELEASE_DOWNLOADS`] on `c` with core's download retention policy (benchmarks and tools).
#[doc(hidden)]
pub fn release_downloads(
    c: &rusqlite::Connection,
    blobs_cut: &str,
    previous: u32,
    limit: i64,
) -> Result<usize> {
    let recorded_json = serde_json::to_string(&Recorded::read(c)?.ids())?;
    Ok(c.execute(
        RELEASE_DOWNLOADS,
        params![blobs_cut, recorded_json, previous, limit],
    )?)
}

/// The tombstone id a deleted feed's runs move to (`#` is never in a feed id).
pub fn tombstone(feed: &str, purge_run: i64) -> String {
    format!("{feed}#{purge_run}")
}

impl RetentionHook for FeedRetention {
    fn name(&self) -> &str {
        "feeds"
    }

    fn step<'a>(&'a self, state: &'a AppState) -> BoxFuture<'a, Result<Step>> {
        Box::pin(async move {
            let s = state.settings();
            let now = state.clock.now();
            let cut = |d: std::time::Duration| crate::util::ts(&crate::util::window_start(now, d));
            let runs_cut = cut(s.retention.feed_runs.as_duration());
            let blobs_cut = cut(s.retention.raw_downloads.as_duration());
            let blobs_previous = s.retention.raw_downloads_previous;
            let drops_cut = cut(s.retention.safety_findings.as_duration());
            let data_dir = state.data_dir.clone();
            let more = state
                .db
                .write(move |c| {
                    let recorded_json = serde_json::to_string(&Recorded::read(c)?.ids())?;
                    let tx = c.transaction()?;
                    // Old runs, keeping what is still needed.
                    let runs_deleted = tx.execute(
                        "DELETE FROM feed_runs WHERE id IN (
                           SELECT r.id FROM feed_runs r
                           WHERE coalesce(r.downloaded_at, r.confirmed_at, r.updated_at, '') < ?1
                             AND r.id <> (SELECT max(id) FROM feed_runs x WHERE x.feed_id = r.feed_id)
                             AND r.id <> coalesce((SELECT max(id) FROM feed_runs x WHERE x.feed_id = r.feed_id AND x.status = 'accepted'), -1)
                             AND r.id <> coalesce((SELECT CASE WHEN json_valid(x.params_json) THEN json_extract(x.params_json, '$.replay_from') END FROM feed_runs x
                                   WHERE x.feed_id = r.feed_id AND x.status = 'accepted' ORDER BY x.id DESC LIMIT 1), -1)
                             AND r.id <> coalesce((SELECT max(id) FROM feed_runs x WHERE x.feed_id = r.feed_id
                                   AND x.status IN ('accepted', 'entries_expired')), -1)
                             AND r.id <> coalesce((SELECT max(id) FROM feed_runs x WHERE x.feed_id = r.feed_id
                                   AND coalesce(x.kind, 'download') IN ('download', 'save')), -1)
                             AND r.id <> coalesce((SELECT max(id) FROM feed_runs x WHERE x.feed_id = r.feed_id AND x.status = 'accepted'
                                   AND coalesce(x.kind, 'download') IN ('download', 'save', 'reingest')), -1)
                             AND r.status <> 'held'
                             AND NOT EXISTS (SELECT 1 FROM feed_runs_open o WHERE o.run_id = r.id)
                             AND r.id NOT IN (SELECT value FROM json_each(?3))
                             AND r.id NOT IN (SELECT a FROM (SELECT (SELECT max(x.id) FROM feed_runs x
                                   WHERE x.feed_id = (SELECT y.feed_id FROM feed_runs y WHERE y.id = p.value)
                                     AND x.id <= p.value AND x.status = 'accepted') AS a
                                 FROM json_each(?3) p) WHERE a IS NOT NULL)
                           LIMIT ?2)",
                        params![runs_cut, CHUNK, recorded_json],
                    )?;
                    // The downloads retained runs no longer keep, then the raw downloads and
                    // manual files nothing names: no run, manual file, import, restore or last
                    // check, nor a row of another kind naming the same bytes (`crate::blobs`
                    // Collection).
                    let released = tx.execute(
                        RELEASE_DOWNLOADS,
                        params![blobs_cut, recorded_json, blobs_previous, CHUNK],
                    )?;
                    let blobs = crate::blobs::unreferenced(
                        &tx,
                        &[crate::blobs::kind::DOWNLOAD, crate::blobs::kind::MANUAL_FILE],
                        None,
                        CHUNK,
                    )?;
                    for b in &blobs {
                        tx.execute("DELETE FROM blobs WHERE blake3 = ?1", [b])?;
                    }
                    // Resolved policy drops past their window (README §2 Bounded).
                    let drops_deleted = tx.execute(
                        "DELETE FROM policy_drops WHERE id IN (SELECT id FROM policy_drops
                           WHERE status = 'resolved' AND coalesce(resolved_at, '') < ?1 LIMIT ?2)",
                        params![drops_cut, CHUNK],
                    )?;
                    // Deleted feeds' data, once their purge has run.
                    let gone: Vec<String> = {
                        let mut st = tx.prepare(
                            "SELECT feed_id FROM (
                               SELECT DISTINCT feed_id FROM feed_runs WHERE feed_id NOT IN (SELECT id FROM feeds)
                               UNION SELECT DISTINCT feed_id FROM policy_drops WHERE feed_id NOT IN (SELECT id FROM feeds))
                             WHERE feed_id NOT IN (SELECT feed_id FROM feed_purges) LIMIT 16",
                        )?;
                        st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
                    };
                    let mut gone_rows = 0usize;
                    for feed in &gone {
                        gone_rows += tx.execute(
                            "DELETE FROM feed_runs WHERE feed_id = ?1
                               AND NOT EXISTS (SELECT 1 FROM feed_runs_open o WHERE o.run_id = feed_runs.id)
                               AND id NOT IN (SELECT value FROM json_each(?2))",
                            params![feed, recorded_json],
                        )?;
                        if crate::util::sat_i64(gone_rows) < CHUNK {
                            for t in ["policy_drops", "feed_state"] {
                                tx.execute(&format!("DELETE FROM {t} WHERE feed_id = ?1"), [feed])?;
                            }
                        }
                    }
                    tx.commit()?;
                    // The blob files go after their rows (a file without a row is harmless).
                    for b in &blobs {
                        crate::blobs::remove(&data_dir, b);
                    }
                    let more = crate::util::sat_i64(runs_deleted) >= CHUNK
                        || crate::util::sat_i64(released) >= CHUNK
                        || crate::util::sat_i64(blobs.len()) >= CHUNK
                        || crate::util::sat_i64(drops_deleted) >= CHUNK
                        || crate::util::sat_i64(gone_rows) >= CHUNK;
                    Ok::<_, anyhow::Error>(more)
                })
                .await?;
            // The stores: one step of a merge or a fold, or the next store that is due one.
            // A step that fails (a full disk, a file that cannot be read) is logged here and
            // ends the stores' part of this pass. It never ends the pass: the retention of
            // runs, downloads and blobs above is what frees disk, and goes on to its end.
            let now = state.clock.now().as_second();
            let stores = if state.feeds.maintain.resting(now) {
                false
            } else {
                match super::maintain::step(state).await {
                    Ok(more) => more,
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"),
                            "a step of the feed stores' maintenance failed; the next pass tries again");
                        state.feeds.maintain.rest(now);
                        false
                    }
                }
            };
            Ok(if more || stores { Step::More } else { Step::Done })
        })
    }
}
