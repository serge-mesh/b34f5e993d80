//! Keeping the feed stores in shape (decision 0003, Merging, folding, retention), as steps of
//! the hourly retention job ([`super::retention`]) and of the job a run queues when it leaves a
//! store with too many deltas:
//!
//! - **The floor** of a store is the oldest run a reader may still ask it about: the oldest of
//!   the runs retained bundle versions record, the runs each bundle's last build recorded, the
//!   runs jobs in progress read at, and the state before the first run inside
//!   `retention.feed_entries`.
//! - **A merge** makes one segment of a store's deltas once there are more than eight. **A
//!   fold** rewrites the store as one base, without the closed entries no reader can ask about
//!   (closed at or below the floor), once the deltas reach a quarter of the base's bytes or
//!   such entries a quarter of its records ([`crate::store::maintain::due`]).
//! - **A deleted feed's store** goes, rows and files, once no recorded run is one of its runs
//!   and no job reads it.
//! - **The scrub** (the hourly pass only, when no merge or fold is due) reads the segment
//!   checked longest ago through and compares it with the hash its row records, each segment
//!   once in [`SCRUB_EVERY`]. A file that fails, or that the device cannot read, marks its
//!   store damaged, and the feed is rebuilt ([`super::rebuild`]). A read that fails for
//!   another reason is logged and the segment comes up again after [`SCRUB_RETRY`], behind the
//!   segments that wait: one file never holds the scrub up. Once every segment is read, the
//!   bundles' key-set files are read the same way ([`scrub_key_step`]): a file that fails marks
//!   its key set damaged, and the bundle builds in full.
//!
//! A merge or a fold reads the segments of the view it started from, in bounded steps on a
//! blocking thread, and publishes by compare-and-swap on exactly those: a run that published
//! meanwhile keeps its delta after the new file. If another job replaced one of them, or a
//! reader took a run below the fold's floor meanwhile, the result is dropped and the store is
//! looked at again. Interrupted, the work leaves a file under `staging/` that the next start
//! removes. One merge or fold is in progress at a time, whoever steps it.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};

use super::retention::Recorded;
use crate::scheduler::{BoxFuture, HeavyJob, Priority, Step};
use crate::state::{AppState, SharedState};
use crate::store::control::{self, Placed, SegKind, SegRow, Temp};
use crate::store::feed::FeedView;
use crate::store::maintain::{self, Due};
use crate::store::record::Rec;
use crate::store::segment::{Scrub, SegMeta, Segment};
use crate::store::view::Rewrite;

/// Entries one step of a merge or a fold works through, so a P0 delta runs between the steps
/// (core.md §3).
const ENTRIES_PER_STEP: usize = 4 * crate::db::CHUNK_ROWS;
/// Bytes one step of the scrub reads.
const SCRUB_STEP_BYTES: u64 = 8 << 20;
/// How often the scrub reads each segment through.
pub const SCRUB_EVERY: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);
/// How long the hourly pass leaves the stores alone after a step of their maintenance failed:
/// shorter than the time between two passes, longer than one pass steps its other work.
pub const REST_AFTER_FAILURE: std::time::Duration = std::time::Duration::from_secs(600);
/// When the scrub comes back to a segment it could not read for a reason of the moment.
pub const SCRUB_RETRY: std::time::Duration = std::time::Duration::from_secs(3600);

/// The merge or fold in progress, and the segment the scrub is reading.
#[derive(Default)]
pub struct Maintain {
    work: Mutex<Option<Box<Work>>>,
    scrub: Mutex<Option<Box<Scrubbing>>>,
    key_scrub: Mutex<Option<Box<KeyScrubbing>>>,
    /// Until when (seconds) the hourly pass leaves the stores alone after a step of theirs
    /// failed.
    rest_until: Mutex<i64>,
}

impl Maintain {
    fn take(&self) -> Option<Box<Work>> {
        self.work.lock().ok().and_then(|mut w| w.take())
    }

    /// Drops the work in progress on store `dir` (its rebuild starts).
    pub(crate) fn forget_dir(&self, dir: u64) {
        if let Ok(mut w) = self.work.lock()
            && w.as_ref().is_some_and(|w| w.dir == dir)
        {
            *w = None;
        }
        if let Ok(mut s) = self.scrub.lock()
            && s.as_ref().is_some_and(|s| s.dir == dir)
        {
            *s = None;
        }
    }

    fn put(&self, work: Box<Work>) {
        if let Ok(mut w) = self.work.lock() {
            *w = Some(work);
        }
    }

    /// A step of the stores' maintenance failed at `now` (seconds): the hourly pass that
    /// stepped it leaves the stores alone for [`REST_AFTER_FAILURE`], which ends that pass's
    /// part for them and lets the next pass try again.
    pub(super) fn rest(&self, now: i64) {
        if let Ok(mut r) = self.rest_until.lock() {
            *r = now.saturating_add(crate::util::sat_i64(REST_AFTER_FAILURE.as_secs()));
        }
    }

    /// True while the hourly pass leaves the stores alone ([`Self::rest`]).
    pub(super) fn resting(&self, now: i64) -> bool {
        self.rest_until.lock().is_ok_and(|r| now < *r)
    }
}

/// A segment being read through, between two steps.
struct Scrubbing {
    dir: u64,
    feed: String,
    file: String,
    want: [u8; 32],
    /// The segment being read: damage counts while it is still the store's.
    seg: Arc<Segment>,
    scrub: Scrub,
}

/// A key-set file being read through, between two steps.
struct KeyScrubbing {
    bundle: String,
    file: String,
    want: Vec<u8>,
    kv: Arc<crate::store::kv::KvFile>,
    scrub: crate::store::kv::KvScrub,
}

/// A merge of a store's deltas or its fold, between two steps.
struct Work {
    dir: u64,
    feed: String,
    due: Due,
    /// The segments it reads, oldest first: what its publication replaces.
    old: Vec<Arc<Segment>>,
    /// What a fold keeps: the entries not closed at or below this run.
    floor: Option<u64>,
    rewrite: Rewrite,
    tmp: Temp,
}

/// The oldest run a reader may still ask store `v` about (module docs). `cut` is the start of
/// the `retention.feed_entries` window, in microseconds.
#[doc(hidden)]
pub fn floor_of(v: &FeedView, recorded: &Recorded, pinned: Option<u64>, cut: i64) -> u64 {
    // Of the runs the store's entries name, those inside the window stay above the floor: the
    // state before the first of them is the oldest that can be asked about, and an entry is
    // kept for the window after the run that closed it (0060 §6). With none inside, the floor
    // is the head: only the open entries are asked about.
    let mut floor = v.head_run;
    for run in v.segs.iter().flat_map(|s| s.runs()) {
        if run.at >= cut {
            floor = floor.min(run.id.saturating_sub(1));
        }
    }
    for run in recorded.of(v) {
        floor = floor.min(run);
    }
    if let Some(p) = pinned {
        floor = floor.min(p);
    }
    floor
}

/// The next store with a merge or a fold due, started. Deleted feeds' stores nothing names any
/// more are removed on the way.
async fn next(state: &AppState) -> Result<Option<Box<Work>>> {
    let reg = state.entries.registry().clone();
    let window = state.settings().retention.feed_entries.as_duration();
    let cut = crate::util::window_start(state.clock.now(), window).as_microsecond();
    let reg2 = reg.clone();
    // On the writer: the recorded runs are read, and a store removed, in order with the
    // commits that record runs and the publications that install views.
    let pick = state
        .db
        .write(move |c| {
            let reg = reg2;
            let recorded = Recorded::read(c)?;
            let mut gone = Vec::new();
            let mut pick = None;
            for v in reg.views() {
                let pinned = reg.pinned_floor(v.dir);
                if v.closed_run.is_some() {
                    if pinned.is_none() && recorded.of(&v).next().is_none() {
                        gone.push(v.dir);
                    }
                    continue;
                }
                if pick.is_some() || reg.is_damaged(v.dir) {
                    continue;
                }
                let floor = floor_of(&v, &recorded, pinned, cut);
                if let Some(due) = maintain::due(&v, floor) {
                    pick = Some((v, due, floor));
                }
            }
            if !gone.is_empty() {
                // A publication that removes: the rows go, then the views.
                crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                    for dir in &gone {
                        control::delete_store(tx, *dir)?;
                    }
                    let (reg, gone) = (reg.clone(), gone.clone());
                    swaps.then(move || {
                        for dir in &gone {
                            // Its files go with their last reader, its directory when it is
                            // empty (at the latest at the next start).
                            reg.remove(*dir);
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort filesystem cleanup"
                            )]
                            let _ = reg.fs().remove_dir(&reg.feed_dir(*dir));
                        }
                    });
                    Ok(crate::store::publish::Decision::Publish(()))
                })?;
                tracing::info!(stores = gone.len(), "removed deleted feeds' stores");
            }
            Ok::<_, anyhow::Error>(pick)
        })
        .await?;
    let Some((view, due, floor)) = pick else {
        return Ok(None);
    };
    let (old, floor, tag) = match due {
        // The deltas: every segment after the first.
        Due::Merge => (view.segs.get(1..).unwrap_or_default().to_vec(), None, "merge"),
        Due::Fold => (view.segs.clone(), Some(floor), "fold"),
    };
    let tmp = Temp::new(&reg, tag);
    let (fs, staging, segs, path) = (
        reg.fs().clone(),
        reg.staging(),
        old.clone(),
        tmp.path().to_path_buf(),
    );
    let rewrite = tokio::task::spawn_blocking(move || Rewrite::start(&fs, segs, &path, &staging))
        .await
        .context("starting a feed store's merge or fold stopped")?
        .map_err(|e| super::browse::failed(&reg, &view, e))?;
    Ok(Some(Box::new(Work {
        dir: view.dir,
        feed: view.feed_id.clone(),
        due,
        old,
        floor,
        rewrite,
        tmp,
    })))
}

fn file_name(seg: &Segment) -> String {
    seg.path()
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The finished file takes the place of the segments it was made of, when they are still the
/// store's (module docs).
async fn publish(state: &AppState, work: Box<Work>, meta: SegMeta) -> Result<()> {
    let reg = state.entries.registry().clone();
    let Work {
        dir,
        feed,
        due,
        old,
        floor,
        rewrite,
        tmp,
    } = *work;
    // A fold that dropped nothing leaves every run as readable as it was.
    let floor = floor.filter(|_| rewrite.dropped() > 0);
    let dropped = rewrite.dropped();
    drop(rewrite);
    let kind = match due {
        Due::Merge => SegKind::Merged,
        Due::Fold => SegKind::Base,
    };
    // A store whose every entry went has no file.
    let new: Option<(String, Placed, Arc<Segment>)> = if meta.records == 0 {
        drop(tmp);
        None
    } else {
        let seq = state.db.write(|c| control::alloc_seq(c)).await?;
        let reg = reg.clone();
        let meta = meta.clone();
        let placed = tokio::task::spawn_blocking(move || -> Result<_> {
            let file = kind.file_name(seq);
            let placed = control::place(&reg, tmp, dir, &file)?;
            let seg = reg.open_segment(
                dir,
                &file,
                crate::store::segment::Expect {
                    bytes: meta.bytes,
                    records: meta.records,
                    blake3: &meta.blake3,
                },
            )?;
            Ok((file, placed, seg))
        })
        .await
        .context("placing a feed store's file stopped")??;
        Some(placed)
    };
    let names: Vec<String> = old.iter().map(|s| file_name(s)).collect();
    let feed2 = feed.clone();
    let records = meta.records;
    let done = state
        .db
        .write(move |c| {
            // A file of the store failed a check meanwhile: its rebuild reads the files the
            // rows name now.
            if reg.is_damaged(dir) {
                return Ok(false);
            }
            // A job that reads at a run below the floor started meanwhile: what it reads stays.
            if let Some(f) = floor
                && reg.pinned_floor(dir).is_some_and(|p| p < f)
            {
                return Ok(false);
            }
            // The newest run whose changes the new file holds: the newest of the files it
            // replaces.
            let run = control::segments(c, dir)?
                .iter()
                .filter(|r| names.contains(&r.file))
                .map(|r| r.run)
                .max()
                .unwrap_or(0);
            let row = new
                .as_ref()
                .map(|(file, _, _)| SegRow::of(file.clone(), kind, run, &meta));
            let (placed, seg) = match new {
                Some((_, placed, seg)) => (vec![placed], Some(seg)),
                None => (Vec::new(), None),
            };
            // One publication (decision 0003): dropped, with its file, when the segments it
            // replaces are no longer the store's.
            let seg2 = seg.clone();
            let p = crate::store::publish::publish(c, placed, |tx, _| {
                Ok(if control::replace_segments(tx, dir, &names, row.as_ref(), floor)? {
                    crate::store::publish::Decision::Publish(())
                } else {
                    crate::store::publish::Decision::Drop(())
                })
            })?;
            if !p.published {
                return Ok(false);
            }
            // The rows and the view change together on the writer, so they say the same. The
            // commit stands whatever follows: a view that cannot be made from the one before
            // it is made from the rows, or the two would disagree until the next start and
            // every later merge of the store would be dropped.
            let next = reg
                .view(dir)
                .and_then(|cur| maintain::replaced(&cur, &old, seg2.clone(), floor));
            match next {
                Some(view) => {
                    reg.install(view);
                }
                None => {
                    tracing::warn!(feed = %feed2, "the view of a feed store did not hold the segments its rows did; it is read from the rows again");
                    control::reload(&reg, c, dir, seg.as_slice())?;
                }
            }
            Ok::<_, anyhow::Error>(true)
        })
        .await?;
    if done {
        tracing::info!(feed = %feed, kind = ?due, records, dropped, floor, "rewrote a feed's store");
    } else {
        tracing::debug!(feed = %feed, kind = ?due, "a feed store changed under its merge or fold; the result is dropped");
    }
    Ok(())
}

/// One of the files `segs` of store `dir` is lost or failed a check: the store is marked
/// damaged, which starts its rebuild, when those are still its files.
fn damaged(state: &AppState, dir: u64, feed: &str, segs: &[Arc<Segment>], e: &crate::store::StoreError) {
    if state
        .entries
        .registry()
        .found_damage_in(dir, segs, &e.to_string())
    {
        tracing::error!(feed = %feed, error = %e, "a feed store file is damaged; the feed is rebuilt");
    }
}

/// One bounded step of the scrub; `Ok(true)` while a segment is being read or another is due.
async fn scrub_step(state: &AppState) -> Result<bool> {
    let slot = &state.feeds.maintain.scrub;
    let reg = state.entries.registry().clone();
    let now = state.clock.now().as_second();
    let taken = slot.lock().ok().and_then(|mut s| s.take());
    let work = match taken {
        Some(w) => w,
        None => {
            let before = now.saturating_sub(crate::util::sat_i64(SCRUB_EVERY.as_secs()));
            let Some((dir, row)) = state
                .db
                .write(move |c| control::scrub_next(c, now, before))
                .await?
            else {
                return Ok(false);
            };
            // The file as the store's view holds it; a store that changed since the row was
            // read is looked at again by the next pass.
            let Some(view) = reg.view(dir).filter(|_| !reg.is_damaged(dir)) else {
                return Ok(false);
            };
            let Some(seg) = view.segs.iter().find(|s| file_name(s) == row.file) else {
                return Ok(false);
            };
            Box::new(Scrubbing {
                dir,
                feed: view.feed_id.clone(),
                file: row.file,
                want: row.blake3,
                seg: seg.clone(),
                scrub: Scrub::new(seg.clone()),
            })
        }
    };
    let (work, r) = tokio::task::spawn_blocking(move || {
        let mut work = work;
        let r = work.scrub.step(SCRUB_STEP_BYTES, &work.want);
        (work, r)
    })
    .await
    .context("a step of the feed stores' scrub stopped")?;
    match r {
        Ok(false) => {
            if let Ok(mut s) = slot.lock() {
                *s = Some(work);
            }
        }
        Ok(true) => {
            let Scrubbing { dir, file, .. } = *work;
            state
                .db
                .write(move |c| control::scrubbed(c, dir, &file, now))
                .await?;
        }
        Err(e) if e.is_damage() => damaged(state, work.dir, &work.feed, std::slice::from_ref(&work.seg), &e),
        Err(e) => {
            // A failure of the moment says nothing about the file: it is read again later,
            // and the segments that wait behind it are not held up.
            tracing::warn!(feed = %work.feed, file = %work.file, error = %e, "a feed store file could not be read through; it is tried again later");
            let Scrubbing { dir, file, .. } = *work;
            let again = now.saturating_sub(crate::util::sat_i64(
                SCRUB_EVERY.saturating_sub(SCRUB_RETRY).as_secs(),
            ));
            state
                .db
                .write(move |c| control::scrubbed(c, dir, &file, again.max(1)))
                .await?;
        }
    }
    Ok(true)
}

/// One bounded step of the key sets' scrub (module docs); `Ok(true)` while a file is being read
/// or another is due.
async fn scrub_key_step(state: &AppState) -> Result<bool> {
    use crate::store::keys;
    let slot = &state.feeds.maintain.key_scrub;
    let reg = state.keys.registry().clone();
    let now = state.clock.now().as_second();
    let taken = slot.lock().ok().and_then(|mut s| s.take());
    let work = match taken {
        Some(w) => w,
        None => {
            let before = now.saturating_sub(crate::util::sat_i64(SCRUB_EVERY.as_secs()));
            // A set marked damaged waits for its full build; its row says so once the mark is
            // written, and the scrub does not stop at it meanwhile.
            let skip: Vec<String> = reg.damaged().into_iter().map(|(b, _)| b).collect();
            let Some((bundle, _, row)) = state.db.read(move |c| keys::scrub_next(c, before, &skip)).await?
            else {
                return Ok(false);
            };
            // The file as the key set's view holds it; a key set that changed since the row was
            // read is looked at again by the next pass.
            let view = reg.view(&bundle);
            let Some(kv) = view
                .files()
                .find(|f| {
                    f.path()
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy() == row.file.as_str())
                })
                .filter(|_| !reg.is_damaged(&bundle))
                .cloned()
            else {
                return Ok(false);
            };
            Box::new(KeyScrubbing {
                want: row.hash(),
                file: row.file,
                bundle,
                scrub: crate::store::kv::KvScrub::new(kv.clone()),
                kv,
            })
        }
    };
    let (work, r) = tokio::task::spawn_blocking(move || {
        let mut work = work;
        let r = work.scrub.step(SCRUB_STEP_BYTES, &work.want);
        (work, r)
    })
    .await
    .context("a step of the key sets' scrub stopped")?;
    let at = match r {
        Ok(false) => {
            if let Ok(mut s) = slot.lock() {
                *s = Some(work);
            }
            return Ok(true);
        }
        Ok(true) => now,
        Err(e) if e.is_damage() => {
            reg.found_damage_in(&work.bundle, work.kv.path(), &e);
            return Ok(true);
        }
        Err(e) => {
            tracing::warn!(bundle = %work.bundle, file = %work.file, error = %e, "a key-set file could not be read through; it is tried again later");
            now.saturating_sub(crate::util::sat_i64(
                SCRUB_EVERY.saturating_sub(SCRUB_RETRY).as_secs(),
            ))
            .max(1)
        }
    };
    let KeyScrubbing { bundle, file, .. } = *work;
    state
        .db
        .write(move |c| keys::scrubbed(c, &bundle, &file, at))
        .await?;
    Ok(true)
}

/// One bounded step of the stores' maintenance, as the hourly pass does it: a merge or a fold
/// first, the scrub when none is due (the feed stores' segments, then the key sets' files).
/// `Ok(true)` while there is more to do.
pub async fn step(state: &AppState) -> Result<bool> {
    crate::scheduler::report_phase("Merge or fold store segments");
    if step_with(state, ENTRIES_PER_STEP).await? {
        return Ok(true);
    }
    crate::scheduler::report_phase("Scrub feed store segments");
    if scrub_step(state).await? {
        return Ok(true);
    }
    crate::scheduler::report_phase("Scrub key-set files");
    scrub_key_step(state).await
}

/// One step of a merge or a fold, of at most `entries` entries (tests stop one between two
/// steps); `Ok(true)` while there is more to do.
#[doc(hidden)]
pub async fn step_with(state: &AppState, entries: usize) -> Result<bool> {
    let slot = &state.feeds.maintain;
    let work = match slot.take() {
        Some(w) => w,
        None => match next(state).await? {
            Some(w) => w,
            None => return Ok(false),
        },
    };
    let floor = work.floor;
    let (work, r) = tokio::task::spawn_blocking(move || {
        let mut work = work;
        let mut all = |_: &Rec| true;
        let mut above = maintain::kept_above(floor.unwrap_or(0));
        let keep: &mut dyn FnMut(&Rec) -> bool = if floor.is_some() { &mut above } else { &mut all };
        let r = work.rewrite.step(entries, keep);
        (work, r)
    })
    .await
    .context("a step of a feed store's merge or fold stopped")?;
    match r {
        Ok(None) => slot.put(work),
        Ok(Some(meta)) => publish(state, work, meta).await?,
        // A damaged file: the store waits for its rebuild and is passed over from here on.
        Err(e) if e.is_damage() => damaged(state, work.dir, &work.feed, &work.old, &e),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("the store of feed {}", work.feed))),
    }
    Ok(true)
}

/// Queues the stores' maintenance when `view`, just published, has more deltas than a store
/// keeps: the merge does not wait for the hourly pass.
pub fn after_publish(state: &SharedState, view: &FeedView) {
    if view.segs.len() > maintain::MAX_DELTAS + 1 {
        let job = Box::new(MaintainJob { state: state.clone() });
        let _ = state.scheduler.heavy.submit(Priority::P3, job);
    }
}

/// The stores' merges and folds as a job of its own: steps until none is due.
struct MaintainJob {
    state: SharedState,
}

impl HeavyJob for MaintainJob {
    fn phase(&self) -> Option<&str> {
        Some("Merge or fold store segments")
    }
    fn kind(&self) -> &str {
        "feed_store_maintenance"
    }

    fn target(&self) -> &str {
        ""
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(async move {
            Ok(if step_with(&self.state, ENTRIES_PER_STEP).await? {
                Step::More
            } else {
                Step::Done
            })
        })
    }
}
