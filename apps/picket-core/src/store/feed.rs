//! A feed's store as readers see it (decision 0003, Views and readers; 0060).
//!
//! A [`FeedView`] is immutable: the opened segments of one store with its head, floor and
//! closing run, its open-entry counts and its listing runs, all from one publication. A reader
//! clones the `Arc` once and takes everything from it, so the segment list and the counts never
//! come from two moments.
//!
//! The [`Registry`] holds the current view of every store. A publication installs the next view
//! after its transaction has committed; a file the new view no longer names is unlinked when the
//! last reader of the old one is gone ([`Segment::doom`]). The registry also keeps the runs that
//! jobs in progress read at ([`Registry::pin`]): they hold a store's floor, so a fold cannot drop
//! what such a job still asks about.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use picket_rules::RuleType;

use super::Result;
use super::fs::FsRef;
use super::record::{Rec, RunRef, Seen, type_code};
use super::segment::{Expect, Gate, Segment};

/// Memory the key filters of all open segments may take.
pub const FILTER_CAP: usize = 64 << 20;
/// File handles kept open while nothing reads them.
pub const IDLE_HANDLES: usize = 512;

/// The run that reads a store's open entries, whatever its newest run is (`entries::HEAD`).
pub const HEAD: i64 = i64::MAX;

/// A value per rule type, indexed by the type's store code.
pub type PerType<T> = [T; 3];

/// The index of a rule type in a [`PerType`].
pub fn type_index(t: RuleType) -> usize {
    usize::from(type_code(t))
}

/// One store at one publication.
#[derive(Clone, Debug)]
pub struct FeedView {
    /// The store's directory number: its identity.
    pub dir: u64,
    /// The feed; its tombstone id once it is deleted.
    pub feed_id: String,
    /// The id the feed had while it lived: what bundle versions recorded.
    pub origin_id: String,
    /// The segments, oldest first: the newest record of an entry wins.
    pub segs: Vec<Arc<Segment>>,
    /// The first run that changed the store (0: none yet).
    pub first_run: u64,
    /// The newest run published to the store.
    pub head_run: u64,
    /// Runs below this one cannot be read any more (a fold dropped what they would need, or a
    /// rebuild replaced the history).
    pub floor_run: u64,
    /// The run that deleted the feed: nothing is live from it on.
    pub closed_run: Option<u64>,
    /// Open entries per rule type.
    pub open: PerType<u64>,
    /// The newest full listing of each rule type while it was in aggregate mode: what a
    /// record last seen by "every listing" was last seen by (0060 §4).
    pub listed: PerType<Option<RunRef>>,
    /// The earliest dropped mark among the open entries of each rule type, in microseconds:
    /// whether an expiry sweep has anything to close.
    pub dropped_min: PerType<Option<i64>>,
}

impl FeedView {
    /// A store with no run yet.
    pub fn empty(dir: u64, feed_id: &str) -> FeedView {
        FeedView {
            dir,
            feed_id: feed_id.to_string(),
            origin_id: feed_id.to_string(),
            segs: Vec::new(),
            first_run: 0,
            head_run: 0,
            floor_run: 0,
            closed_run: None,
            open: [0; 3],
            listed: [None; 3],
            dropped_min: [None; 3],
        }
    }

    /// True when the store is the one that answers for the feed at `run`: the live store for
    /// [`HEAD`], else the one whose runs include it.
    pub fn covers(&self, run: i64) -> bool {
        if run == HEAD {
            return self.closed_run.is_none();
        }
        let Ok(run) = u64::try_from(run) else {
            return false;
        };
        self.first_run != 0 && self.first_run <= run && self.closed_run.is_none_or(|c| run < c)
    }

    /// True when a covered run can still be read.
    pub fn readable(&self, run: i64) -> bool {
        run == HEAD || u64::try_from(run).is_ok_and(|r| r >= self.floor_run)
    }

    /// True when `rec` (in its newest state) is live at `run`.
    pub fn live(&self, rec: &Rec, run: i64) -> bool {
        if run == HEAD {
            return self.closed_run.is_none() && rec.is_open();
        }
        let Ok(run) = u64::try_from(run) else {
            return false;
        };
        self.closed_run.is_none_or(|c| run < c) && rec.live_at(run)
    }

    /// The last run that listed `rec`.
    pub fn last_seen(&self, rec: &Rec) -> RunRef {
        match rec.seen {
            Seen::First => rec.first_run,
            Seen::Run(r) => r,
            Seen::Every => self.listed[type_index(rec.rule_type)].unwrap_or(rec.first_run),
        }
    }

    /// Open entries of every type.
    pub fn open_total(&self) -> u64 {
        self.open.iter().fold(0u64, |a, b| a.saturating_add(*b))
    }

    /// Bytes of the store's files.
    pub fn bytes(&self) -> u64 {
        self.segs
            .iter()
            .fold(0u64, |a, s| a.saturating_add(s.meta().bytes))
    }
}

#[derive(Default)]
struct Inner {
    views: BTreeMap<u64, Arc<FeedView>>,
    /// The stores that had or have each feed id, by directory number.
    by_origin: HashMap<String, BTreeSet<u64>>,
    /// Runs that jobs in progress read at, per store, with how many hold each.
    pins: HashMap<u64, BTreeMap<u64, usize>>,
    /// Stores with a file that failed a check, and what failed: they wait for a rebuild.
    damaged: BTreeMap<u64, String>,
    /// Monotonic count of times each store has been newly marked damaged (never cleared on repair),
    /// so pinned readers detect a damage-mark + repair cycle that occurred between two calls.
    damage_marks: HashMap<u64, u64>,
}

/// The current view of every feed store.
pub struct Registry {
    fs: FsRef,
    root: PathBuf,
    gate: Arc<Gate>,
    inner: Mutex<Inner>,
    /// Monotonic counter bumped whenever any store's damaged status changes so readers can skip
    /// acquiring `inner` on every hot-path lookup when no damage has been reported.
    damage_gen: AtomicU64,
    /// Called when a store is newly marked damaged ([`Registry::on_damage`]).
    damage_hook: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Registry {
    /// A registry for the store under the data directory `root`, with no view yet.
    pub fn new(fs: FsRef, root: &Path) -> Arc<Registry> {
        Arc::new(Registry {
            fs,
            root: root.to_path_buf(),
            gate: Gate::new(FILTER_CAP, IDLE_HANDLES),
            inner: Mutex::new(Inner::default()),
            damage_gen: AtomicU64::new(0),
            damage_hook: std::sync::OnceLock::new(),
        })
    }

    /// Sets what is called, once per store, when a store is marked damaged: whoever rebuilds
    /// it. Only the first call counts. `f` runs on the thread that found the damage and must
    /// not block.
    pub fn on_damage(&self, f: impl Fn() + Send + Sync + 'static) {
        #[expect(clippy::let_underscore_must_use, reason = "OnceLock: first setter wins")]
        let _ = self.damage_hook.set(Box::new(f));
    }

    pub fn fs(&self) -> &FsRef {
        &self.fs
    }

    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    /// Where files being written, sort runs and spools go.
    pub fn staging(&self) -> PathBuf {
        self.root.join("staging")
    }

    /// The directory `feeds/` (and the key sets' `bundles/`) is under.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The directory that holds every feed store.
    pub fn feeds_root(&self) -> PathBuf {
        self.root.join("feeds")
    }

    /// The directory of store `dir`.
    pub fn feed_dir(&self, dir: u64) -> PathBuf {
        self.feeds_root().join(dir.to_string())
    }

    /// Opens a segment of store `dir` by its file name, checked against its row.
    pub fn open_segment(&self, dir: u64, file: &str, expect: Expect<'_>) -> Result<Arc<Segment>> {
        Segment::open_with(
            &self.fs,
            &self.feed_dir(dir).join(file),
            Some(expect),
            Some(&self.gate),
        )
    }

    /// Makes `view` the store's current view. Segments the new view no longer names are
    /// unlinked once their last reader is gone.
    pub fn install(&self, view: FeedView) -> Arc<FeedView> {
        let view = Arc::new(view);
        let mut inner = lock(&self.inner);
        inner
            .by_origin
            .entry(view.origin_id.clone())
            .or_default()
            .insert(view.dir);
        if let Some(old) = inner.views.insert(view.dir, view.clone()) {
            for seg in &old.segs {
                if !view.segs.iter().any(|s| Arc::ptr_eq(s, seg)) {
                    seg.doom();
                }
            }
        }
        view
    }

    /// Forgets store `dir` (retention removed it): its files go with their last reader.
    pub fn remove(&self, dir: u64) {
        let mut inner = lock(&self.inner);
        if let Some(old) = inner.views.remove(&dir) {
            for seg in &old.segs {
                seg.doom();
            }
            if let Some(dirs) = inner.by_origin.get_mut(&old.origin_id) {
                dirs.remove(&dir);
                if dirs.is_empty() {
                    inner.by_origin.remove(&old.origin_id);
                }
            }
        }
        inner.pins.remove(&dir);
        if inner.damaged.remove(&dir).is_some() {
            self.damage_gen.fetch_add(1, Ordering::Release);
        }
    }

    /// The current view of store `dir`.
    pub fn view(&self, dir: u64) -> Option<Arc<FeedView>> {
        lock(&self.inner).views.get(&dir).cloned()
    }

    /// Every store's current view, by directory number.
    pub fn views(&self) -> Vec<Arc<FeedView>> {
        lock(&self.inner).views.values().cloned().collect()
    }

    /// The store that answers for feed `feed` at `run`: the live one for [`HEAD`], else the one
    /// whose runs include it, a deleted feed's among them. `None` when no store does (the feed
    /// has no run yet, or the run falls between a deleted feed and the one created after it).
    pub fn resolve(&self, feed: &str, run: i64) -> Option<Arc<FeedView>> {
        self.resolve_with_damage(feed, run).map(|(v, _, _)| v)
    }

    /// Atomically resolves `feed` at `run` together with `(is_damaged, damage_mark_count)` under
    /// a single registry lock so persistent readers cannot race a damage-mark + repair cycle.
    pub fn resolve_with_damage(&self, feed: &str, run: i64) -> Option<(Arc<FeedView>, bool, u64)> {
        let inner = lock(&self.inner);
        let dirs = inner.by_origin.get(feed)?;
        let view = dirs
            .iter()
            .rev()
            .filter_map(|d| inner.views.get(d))
            .find(|v| v.covers(run))?
            .clone();
        let damaged = inner.damaged.contains_key(&view.dir);
        let marks = inner.damage_marks.get(&view.dir).copied().unwrap_or(0);
        Some((view, damaged, marks))
    }

    /// The live store of feed `feed`, when it has one.
    pub fn live(&self, feed: &str) -> Option<Arc<FeedView>> {
        self.resolve(feed, HEAD)
    }

    /// Every store that has or had feed id `feed`, oldest first.
    pub fn stores_of(&self, feed: &str) -> Vec<Arc<FeedView>> {
        let inner = lock(&self.inner);
        inner
            .by_origin
            .get(feed)
            .into_iter()
            .flatten()
            .filter_map(|d| inner.views.get(d))
            .cloned()
            .collect()
    }

    /// The run to read each of `feeds` at now, with the pin that keeps those runs readable:
    /// the head run of the feed's live store (0 for a feed with no run yet), or the run that
    /// closed a deleted feed's store with the id when that is newer, so a feed created again
    /// under the id never shows the deleted one's entries. The runs are read and pinned under
    /// one lock: no fold computes a floor between the two.
    pub fn snapshot<'a>(
        self: &Arc<Self>,
        feeds: impl IntoIterator<Item = &'a str>,
    ) -> (BTreeMap<String, i64>, PinGuard) {
        let mut inner = lock(&self.inner);
        let mut runs = BTreeMap::new();
        let mut pairs = Vec::new();
        for feed in feeds {
            let mut run = 0u64;
            let stores = inner.by_origin.get(feed).into_iter().flatten();
            for v in stores.filter_map(|d| inner.views.get(d)) {
                match v.closed_run {
                    Some(closed) => run = run.max(closed),
                    None => {
                        run = run.max(v.head_run);
                        if v.head_run > 0 {
                            pairs.push((v.dir, v.head_run));
                        }
                    }
                }
            }
            runs.insert(feed.to_string(), i64::try_from(run).unwrap_or(i64::MAX - 1));
        }
        for (dir, run) in &pairs {
            *inner.pins.entry(*dir).or_default().entry(*run).or_insert(0) += 1;
        }
        (
            runs,
            PinGuard {
                reg: Arc::downgrade(self),
                pairs,
            },
        )
    }

    /// Holds the given (store, run) pairs readable until the returned pin is dropped.
    pub fn pin(self: &Arc<Self>, pairs: Vec<(u64, u64)>) -> PinGuard {
        let mut inner = lock(&self.inner);
        for (dir, run) in &pairs {
            *inner.pins.entry(*dir).or_default().entry(*run).or_insert(0) += 1;
        }
        PinGuard {
            reg: Arc::downgrade(self),
            pairs,
        }
    }

    /// The oldest run of store `dir` a job in progress reads at.
    pub fn pinned_floor(&self, dir: u64) -> Option<u64> {
        lock(&self.inner)
            .pins
            .get(&dir)
            .and_then(|runs| runs.keys().next().copied())
    }

    /// Marks store `dir` damaged by `why`: it waits for a rebuild. True when it was whole
    /// until now.
    pub fn mark_damaged(&self, dir: u64, why: &str) -> bool {
        let new = {
            let mut inner = lock(&self.inner);
            match inner.damaged.entry(dir) {
                std::collections::btree_map::Entry::Occupied(_) => false,
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(why.to_string());
                    let marks = inner.damage_marks.entry(dir).or_insert(0);
                    *marks = marks.saturating_add(1);
                    self.damage_gen.fetch_add(1, Ordering::Release);
                    true
                }
            }
        };
        if new && let Some(f) = self.damage_hook.get() {
            f();
        }
        new
    }

    /// A reader of view `v` met a lost or damaged file (`why`): the store is marked damaged
    /// when the files `v` reads are still the store's. True when that marked it.
    pub fn found_damage(&self, v: &FeedView, why: &str) -> bool {
        self.found_damage_in(v.dir, &v.segs, why)
    }

    /// [`Self::found_damage`] for a reader of the segments `segs` of store `dir`. The store is
    /// marked only when every one of them is in its view now: a reader that started before a
    /// rebuild, a fold or a merge replaced files (a long export, a build, a merge, a scrub) may
    /// have met the damage in a file that is gone, and a rebuild over whole files would move
    /// the store's floor for nothing. Damage that is still there is met again by whoever reads
    /// the store's files as they are now.
    pub fn found_damage_in(&self, dir: u64, segs: &[Arc<Segment>], why: &str) -> bool {
        let current = self
            .view(dir)
            .is_some_and(|cur| segs.iter().all(|s| cur.segs.iter().any(|c| Arc::ptr_eq(c, s))));
        current && self.mark_damaged(dir, why)
    }

    /// Why store `dir` waits for a rebuild, when it does.
    pub fn damage(&self, dir: u64) -> Option<String> {
        lock(&self.inner).damaged.get(&dir).cloned()
    }

    /// The store is whole again.
    pub fn clear_damaged(&self, dir: u64) {
        if lock(&self.inner).damaged.remove(&dir).is_some() {
            self.damage_gen.fetch_add(1, Ordering::Release);
        }
    }

    /// Monotonic generation bumped whenever any store's damaged flag changes.
    pub fn damage_gen(&self) -> u64 {
        self.damage_gen.load(Ordering::Acquire)
    }

    /// Monotonic count of times store `dir` has been marked damaged (never reset on repair).
    pub fn damage_mark_count(&self, dir: u64) -> u64 {
        lock(&self.inner).damage_marks.get(&dir).copied().unwrap_or(0)
    }

    /// True while store `dir` waits for a rebuild.
    pub fn is_damaged(&self, dir: u64) -> bool {
        lock(&self.inner).damaged.contains_key(&dir)
    }

    /// The stores marked damaged.
    pub fn damaged(&self) -> Vec<u64> {
        lock(&self.inner).damaged.keys().copied().collect()
    }
}

/// Keeps runs readable while it lives ([`Registry::pin`]).
pub struct PinGuard {
    reg: Weak<Registry>,
    pairs: Vec<(u64, u64)>,
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        let Some(reg) = self.reg.upgrade() else {
            return;
        };
        let mut inner = lock(&reg.inner);
        for (dir, run) in &self.pairs {
            if let Some(runs) = inner.pins.get_mut(dir) {
                if let Some(n) = runs.get_mut(run) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        runs.remove(run);
                    }
                }
                if runs.is_empty() {
                    inner.pins.remove(dir);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::tests::{name, run};
    use super::super::segment::tests::{mem, write};
    use super::*;

    fn seg(reg: &Registry, dir: u64, file: &str, recs: Vec<Rec>) -> Arc<Segment> {
        reg.fs().create_dir_all(&reg.feed_dir(dir)).unwrap();
        let path = reg.feed_dir(dir).join(file);
        let meta = write(reg.fs(), path.to_str().unwrap(), recs);
        reg.open_segment(
            dir,
            file,
            Expect {
                bytes: meta.bytes,
                records: meta.records,
                blake3: &meta.blake3,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_feed_and_a_run_name_one_store() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        // A feed deleted at run 20 and created again: its first run is 31.
        let mut old = FeedView::empty(1, "f#20");
        old.origin_id = "f".into();
        (old.first_run, old.head_run, old.closed_run) = (4, 12, Some(20));
        let mut new = FeedView::empty(2, "f");
        (new.first_run, new.head_run) = (31, 40);
        reg.install(old);
        reg.install(new);
        reg.install(FeedView::empty(3, "fresh"));

        let dir = |run: i64| reg.resolve("f", run).map(|v| v.dir);
        assert_eq!(dir(3), None);
        assert_eq!(dir(4), Some(1));
        assert_eq!(dir(19), Some(1));
        // From the deletion to the new feed's first run nothing answers: nothing is live.
        assert_eq!(dir(20), None);
        assert_eq!(dir(30), None);
        assert_eq!(dir(31), Some(2));
        assert_eq!(dir(1000), Some(2));
        assert_eq!(dir(HEAD), Some(2));
        assert_eq!(reg.live("f").map(|v| v.dir), Some(2));
        assert_eq!(reg.resolve("f#20", HEAD).map(|v| v.dir), None);
        // A store without a run answers for the head only, with nothing.
        assert_eq!(reg.resolve("fresh", HEAD).map(|v| v.dir), Some(3));
        assert_eq!(reg.resolve("fresh", 5).map(|v| v.dir), None);
        assert_eq!(reg.resolve("absent", HEAD).map(|v| v.dir), None);

        reg.remove(1);
        assert_eq!(dir(10), None);
        assert_eq!(dir(HEAD), Some(2));
    }

    #[test]
    fn damage_counts_while_the_reader_reads_the_stores_files() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        let base = seg(&reg, 1, "1-b.seg", vec![name(1, "a.example", 4)]);
        let delta = seg(&reg, 1, "2-d.seg", vec![name(2, "b.example", 5)]);
        let mut v = FeedView::empty(1, "f");
        v.segs = vec![base.clone(), delta.clone()];
        let old = reg.install(v.clone());
        // A run published a delta since: the reader's files are all still the store's.
        let later = seg(&reg, 1, "3-d.seg", vec![name(3, "c.example", 6)]);
        v.segs.push(later.clone());
        reg.install(v.clone());
        assert!(reg.found_damage(&old, "a block"));
        assert_eq!(reg.damage(1).as_deref(), Some("a block"));
        // Marked once.
        assert!(!reg.found_damage(&old, "another"));
        reg.clear_damaged(1);

        // A rebuild (or a fold) replaced every file the reader holds: what it met is gone.
        let rebuilt = seg(&reg, 1, "4-b.seg", vec![name(1, "a.example", 4)]);
        v.segs = vec![rebuilt.clone()];
        let now = reg.install(v.clone());
        assert!(!reg.found_damage(&old, "a block of a file that is gone"));
        assert!(!reg.found_damage_in(1, std::slice::from_ref(&delta), "a scrub of a merged delta"));
        assert!(!reg.is_damaged(1));
        // The files as they are now count, and a store without a view has none.
        assert!(!reg.found_damage_in(2, std::slice::from_ref(&rebuilt), "no such store"));
        assert!(reg.found_damage(&now, "a block of the new base"));
        assert!(reg.is_damaged(1));
    }

    #[test]
    fn a_view_says_what_is_live_and_when_it_was_last_seen() {
        let mut v = FeedView::empty(1, "f");
        (v.first_run, v.head_run, v.floor_run) = (4, 12, 6);
        v.listed[type_index(RuleType::Dns)] = Some(run(11));
        let mut open = name(1, "a.example", 4);
        let mut closed = name(2, "b.example", 5);
        closed.removed = Some(run(9));
        assert!(v.live(&open, HEAD) && v.live(&open, 4) && !v.live(&open, 3));
        assert!(v.live(&closed, 8) && !v.live(&closed, 9) && !v.live(&closed, HEAD));
        assert!(!v.live(&open, -1));
        assert!(v.readable(6) && v.readable(HEAD) && !v.readable(5));

        assert_eq!(v.last_seen(&open), run(4));
        open.seen = Seen::Every;
        assert_eq!(v.last_seen(&open), run(11));
        open.seen = Seen::Run(run(7));
        assert_eq!(v.last_seen(&open), run(7));

        // A deleted feed: nothing is live from its closing run on, the head included.
        v.closed_run = Some(10);
        open.seen = Seen::First;
        assert!(v.live(&open, 9) && !v.live(&open, 10) && !v.live(&open, HEAD));
        assert!(!v.covers(HEAD) && v.covers(9) && !v.covers(10));
    }

    #[test]
    fn a_replaced_segment_goes_with_its_last_reader() {
        let (fs, m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        let a = seg(&reg, 1, "1-b.seg", vec![name(1, "a.example", 4)]);
        let b = seg(&reg, 1, "2-d.seg", vec![name(2, "b.example", 5)]);
        let mut v = FeedView::empty(1, "f");
        v.segs = vec![a.clone(), b];
        let first = reg.install(v.clone());
        // A fold replaced both files by one; a reader still holds the first view.
        let c = seg(&reg, 1, "3-b.seg", vec![name(1, "a.example", 4)]);
        v.segs = vec![c];
        reg.install(v);
        drop(a);
        assert_eq!(m.files().len(), 3, "the old view still reads its files");
        drop(first);
        let left: Vec<String> = m
            .files()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["3-b.seg"]);
        reg.remove(1);
        assert!(m.files().is_empty());
    }

    #[test]
    fn pins_hold_the_oldest_run_until_they_are_dropped() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        assert_eq!(reg.pinned_floor(1), None);
        let a = reg.pin(vec![(1, 7), (2, 3)]);
        let b = reg.pin(vec![(1, 5)]);
        let c = reg.pin(vec![(1, 7)]);
        assert_eq!(reg.pinned_floor(1), Some(5));
        drop(b);
        assert_eq!(reg.pinned_floor(1), Some(7));
        drop(a);
        assert_eq!((reg.pinned_floor(1), reg.pinned_floor(2)), (Some(7), None));
        drop(c);
        assert_eq!(reg.pinned_floor(1), None);
    }

    #[test]
    fn filters_and_idle_handles_stay_within_the_gate() {
        let (fs, _m) = mem();
        fs.create_dir_all(Path::new("/d/x")).unwrap();
        // Room for two one-block filters and two idle handles.
        let gate = Gate::new(2 * 64 + 10, 2);
        let mut segs = Vec::new();
        for i in 0..5u64 {
            let path = format!("/d/x/{i}.seg");
            write(&fs, &path, vec![name(i + 1, &format!("h{i}.example"), 4)]);
            segs.push(Segment::open_with(&fs, Path::new(&path), None, Some(&gate)).unwrap());
        }
        assert_eq!(gate.open_handles(), 2);
        for s in &segs {
            let key = s.by_id(s.meta().min_id).unwrap().unwrap().key;
            assert!(
                s.filter()
                    .unwrap()
                    .may_contain(super::super::filter::key_hash(key.as_bytes()))
            );
            assert!(gate.filter_bytes() <= 2 * 64 + 10);
            assert!(gate.open_handles() <= 2);
        }
        // The two used last keep theirs; an older one loads again on demand.
        assert!(segs[4].filter_loaded() && segs[3].filter_loaded() && !segs[0].filter_loaded());
        segs[0].filter().unwrap();
        assert!(segs[0].filter_loaded() && segs[4].filter_loaded() && !segs[3].filter_loaded());
    }
}
