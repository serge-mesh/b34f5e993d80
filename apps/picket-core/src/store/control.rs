//! The control rows of the feed stores in `core.db` (decision 0003, Control store), and the two
//! steps of a publication that touch files without a transaction: placing a finished file, and
//! building the views from the rows at start-up.
//!
//! Every function that writes takes the connection of the transaction it is part of: the caller
//! owns the transaction, so a run's rows commit with whatever else its final transaction writes.
//! The view is swapped by the caller right after its commit, while it still holds the writer,
//! so views are installed in the order their transactions committed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::StoreError;
use super::feed::{FeedView, PerType, Registry};
use super::fs::FsRef;
use super::record::RunRef;
use super::segment::{Expect, SegMeta, Segment};

fn int(v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| anyhow!("number {v} does not fit a store row"))
}

fn nat(v: i64) -> Result<u64> {
    u64::try_from(v).map_err(|_| anyhow!("negative number {v} in a store row"))
}

/// A value per rule type as a row holds it.
#[derive(Serialize, Deserialize, Default)]
struct ByType<T> {
    #[serde(default)]
    dns: T,
    #[serde(default)]
    ip: T,
    #[serde(default)]
    browser: T,
}

impl<T> ByType<T> {
    fn of(v: PerType<T>) -> ByType<T> {
        let [dns, ip, browser] = v;
        ByType { dns, ip, browser }
    }

    fn per_type(self) -> PerType<T> {
        [self.dns, self.ip, self.browser]
    }
}

fn to_json<T: Serialize>(v: PerType<T>) -> Result<String> {
    Ok(serde_json::to_string(&ByType::of(v))?)
}

fn from_json<T: for<'de> Deserialize<'de> + Default>(text: &str) -> Result<PerType<T>> {
    let v: ByType<T> = serde_json::from_str(text).context("a store row's per-type value")?;
    Ok(v.per_type())
}

/// Takes `n` numbers from a counter table (one row, `next`); returns the first. Numbers start
/// at 1 and are never handed out twice.
fn take(c: &Connection, table: &str, n: u64) -> Result<u64> {
    let n = int(n)?;
    let first: Option<i64> = c
        .query_row(
            &format!("UPDATE {table} SET next = next + ?1 RETURNING next - ?1"),
            [n],
            |r| r.get(0),
        )
        .optional()?;
    match first {
        Some(v) => nat(v),
        None => {
            c.execute(&format!("INSERT INTO {table}(next) VALUES (?1)"), [1 + n])?;
            Ok(1)
        }
    }
}

/// The next directory or file number.
pub fn alloc_seq(c: &Connection) -> Result<u64> {
    take(c, "store_seq", 1)
}

/// Takes `n` directory or file numbers; returns the first.
pub fn alloc_seqs(c: &Connection, n: u64) -> Result<u64> {
    take(c, "store_seq", n)
}

/// Reserves `n` entry ids; returns the first. A run that fails afterwards leaves a gap.
pub fn reserve_ids(c: &Connection, n: u64) -> Result<u64> {
    take(c, "entry_ids", n)
}

/// What a segment file is to its store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegKind {
    /// Every entry the store has: a first run, a fold, a rebuild.
    Base,
    /// The records one run changed.
    Delta,
    /// Several deltas as one.
    Merged,
}

impl SegKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SegKind::Base => "base",
            SegKind::Delta => "delta",
            SegKind::Merged => "merged",
        }
    }

    fn parse(s: &str) -> Option<SegKind> {
        Some(match s {
            "base" => SegKind::Base,
            "delta" => SegKind::Delta,
            "merged" => SegKind::Merged,
            _ => return None,
        })
    }

    /// The name of file number `seq` of this kind. The letter is for people; nothing parses it.
    pub fn file_name(self, seq: u64) -> String {
        let letter = match self {
            SegKind::Base => 'b',
            SegKind::Delta => 'd',
            SegKind::Merged => 'm',
        };
        format!("{seq}-{letter}.seg")
    }
}

/// One row of `feed_segments`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegRow {
    pub file: String,
    pub kind: SegKind,
    /// The newest run whose changes the file holds.
    pub run: u64,
    pub records: u64,
    pub open: u64,
    pub closed: u64,
    pub min_id: u64,
    pub max_id: u64,
    pub max_first_run: u64,
    pub max_removed_run: u64,
    pub bytes: u64,
    pub blake3: [u8; 32],
}

impl SegRow {
    /// The row of a file just written.
    pub fn of(file: String, kind: SegKind, run: u64, m: &SegMeta) -> SegRow {
        SegRow {
            file,
            kind,
            run,
            records: m.records,
            open: m.open,
            closed: m.closed,
            min_id: m.min_id,
            max_id: m.max_id,
            max_first_run: m.max_first_run,
            max_removed_run: m.max_removed_run,
            bytes: m.bytes,
            blake3: m.blake3,
        }
    }

    /// What the file must be for an open to accept it.
    pub fn expect(&self) -> Expect<'_> {
        Expect {
            bytes: self.bytes,
            records: self.records,
            blake3: &self.blake3,
        }
    }
}

/// One row of `feed_store`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRow {
    pub dir: u64,
    pub feed_id: String,
    pub origin_id: String,
    pub first_run: u64,
    pub head_run: u64,
    pub floor_run: u64,
    pub closed_run: Option<u64>,
    pub open: PerType<u64>,
    pub listed: PerType<Option<RunRef>>,
    pub dropped_min: PerType<Option<i64>>,
    /// Why the store waits for a rebuild, when it does.
    pub damaged: Option<String>,
}

impl StoreRow {
    /// The view this row makes with its opened segments (oldest first).
    pub fn view(&self, segs: Vec<Arc<Segment>>) -> FeedView {
        FeedView {
            dir: self.dir,
            feed_id: self.feed_id.clone(),
            origin_id: self.origin_id.clone(),
            segs,
            first_run: self.first_run,
            head_run: self.head_run,
            floor_run: self.floor_run,
            closed_run: self.closed_run,
            open: self.open,
            listed: self.listed,
            dropped_min: self.dropped_min,
        }
    }
}

const STORE_COLUMNS: &str = "dir, feed_id, origin_id, first_run, head_run, floor_run, closed_run, open_by_type, \
     listed_json, dropped_min_json, damaged";

fn store_row(r: &Row<'_>) -> Result<StoreRow> {
    let listed: PerType<Option<(u64, i64)>> = from_json(&r.get::<_, String>(8)?)?;
    Ok(StoreRow {
        dir: nat(r.get(0)?)?,
        feed_id: r.get(1)?,
        origin_id: r.get(2)?,
        first_run: nat(r.get(3)?)?,
        head_run: nat(r.get(4)?)?,
        floor_run: nat(r.get(5)?)?,
        closed_run: r.get::<_, Option<i64>>(6)?.map(nat).transpose()?,
        open: from_json(&r.get::<_, String>(7)?)?,
        listed: listed.map(|l| l.map(|(id, at)| RunRef { id, at })),
        dropped_min: from_json(&r.get::<_, String>(9)?)?,
        damaged: r.get(10)?,
    })
}

fn one_store(c: &Connection, cond: &str, p: &[&dyn rusqlite::ToSql]) -> Result<Option<StoreRow>> {
    let mut st = c.prepare_cached(&format!("SELECT {STORE_COLUMNS} FROM feed_store WHERE {cond}"))?;
    let mut rows = st.query(p)?;
    match rows.next()? {
        Some(r) => Ok(Some(store_row(r)?)),
        None => Ok(None),
    }
}

/// The row of store `dir`.
pub fn store(c: &Connection, dir: u64) -> Result<Option<StoreRow>> {
    one_store(c, "dir = ?1", &[&int(dir)?])
}

/// The live store of feed `feed_id`: a deleted feed's store has its tombstone id.
pub fn live_store(c: &Connection, feed_id: &str) -> Result<Option<StoreRow>> {
    one_store(c, "feed_id = ?1 AND closed_run IS NULL", &[&feed_id])
}

/// Every store, by directory number.
pub fn stores(c: &Connection) -> Result<Vec<StoreRow>> {
    let mut st = c.prepare_cached(&format!("SELECT {STORE_COLUMNS} FROM feed_store ORDER BY dir"))?;
    let mut rows = st.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(store_row(r)?);
    }
    Ok(out)
}

/// Creates the store of feed `feed_id`, which has none (it is new, or its last one was closed
/// with its deletion): a new directory number and an empty row.
pub fn create_store(c: &Connection, feed_id: &str) -> Result<StoreRow> {
    let dir = alloc_seq(c)?;
    c.execute(
        "INSERT INTO feed_store(dir, feed_id, origin_id) VALUES (?1, ?2, ?2)",
        params![int(dir)?, feed_id],
    )?;
    store(c, dir)?.context("the store just created")
}

/// The live store of feed `feed_id`, created when the feed has none yet.
pub fn ensure_store(c: &Connection, feed_id: &str) -> Result<StoreRow> {
    match live_store(c, feed_id)? {
        Some(row) => Ok(row),
        None => create_store(c, feed_id),
    }
}

/// The segments of store `dir`, oldest first.
pub fn segments(c: &Connection, dir: u64) -> Result<Vec<SegRow>> {
    Ok(positions(c, dir)?.into_iter().map(|(_, row)| row).collect())
}

fn positions(c: &Connection, dir: u64) -> Result<Vec<(i64, SegRow)>> {
    let mut st = c.prepare_cached(
        "SELECT position, file, kind, run, records, open, closed, min_id, max_id, max_first_run, max_removed_run,
                bytes, blake3
         FROM feed_segments WHERE dir = ?1 ORDER BY position",
    )?;
    let mut rows = st.query([int(dir)?])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let kind: String = r.get(2)?;
        let hash: Vec<u8> = r.get(12)?;
        out.push((
            r.get(0)?,
            SegRow {
                file: r.get(1)?,
                kind: SegKind::parse(&kind).with_context(|| format!("segment kind {kind}"))?,
                run: nat(r.get(3)?)?,
                records: nat(r.get(4)?)?,
                open: nat(r.get(5)?)?,
                closed: nat(r.get(6)?)?,
                min_id: nat(r.get(7)?)?,
                max_id: nat(r.get(8)?)?,
                max_first_run: nat(r.get(9)?)?,
                max_removed_run: nat(r.get(10)?)?,
                bytes: nat(r.get(11)?)?,
                blake3: <[u8; 32]>::try_from(hash.as_slice())
                    .map_err(|_| anyhow!("a segment hash of {} bytes", hash.len()))?,
            },
        ));
    }
    Ok(out)
}

fn insert_segment(c: &Connection, dir: u64, position: i64, s: &SegRow) -> Result<()> {
    // Its writer hashed the file as it wrote it: checked now, for the scrub.
    c.execute(
        "INSERT INTO feed_segments(dir, position, file, kind, run, records, open, closed, min_id, max_id,
                max_first_run, max_removed_run, bytes, blake3, checked_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            int(dir)?,
            position,
            s.file,
            s.kind.as_str(),
            int(s.run)?,
            int(s.records)?,
            int(s.open)?,
            int(s.closed)?,
            int(s.min_id)?,
            int(s.max_id)?,
            int(s.max_first_run)?,
            int(s.max_removed_run)?,
            int(s.bytes)?,
            &s.blake3[..],
            // Not seen by a scrub yet: `scrub_next` gives it its first time.
            0,
        ],
    )?;
    Ok(())
}

/// The segment a scrub reads next: the one checked longest ago, when that was before `before`
/// (seconds), of a store that is not waiting for a rebuild. A segment written since the last
/// call is new to the scrub: it counts as whole at `now` (it was synced and read back when it
/// was published), so every time in `checked_at` is the caller's clock's.
pub fn scrub_next(c: &Connection, now: i64, before: i64) -> Result<Option<(u64, SegRow)>> {
    c.execute(
        "UPDATE feed_segments SET checked_at = ?1 WHERE checked_at = 0",
        [now.max(1)],
    )?;
    let found: Option<(i64, String)> = c
        .query_row(
            "SELECT s.dir, s.file FROM feed_segments s JOIN feed_store f ON f.dir = s.dir
             WHERE s.checked_at < ?1 AND f.damaged IS NULL ORDER BY s.checked_at, s.dir, s.position LIMIT 1",
            [before],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((dir, file)) = found else {
        return Ok(None);
    };
    let dir = nat(dir)?;
    Ok(segments(c, dir)?
        .into_iter()
        .find(|s| s.file == file)
        .map(|s| (dir, s)))
}

/// A scrub read segment `file` of store `dir` through at `at` (seconds) and it is whole.
pub fn scrubbed(c: &Connection, dir: u64, file: &str, at: i64) -> Result<()> {
    c.execute(
        "UPDATE feed_segments SET checked_at = ?3 WHERE dir = ?1 AND file = ?2",
        params![int(dir)?, file, at],
    )?;
    Ok(())
}

/// The store's state after a publication that changes its entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The run published.
    pub run: u64,
    pub open: PerType<u64>,
    pub listed: PerType<Option<RunRef>>,
    pub dropped_min: PerType<Option<i64>>,
}

fn write_head(c: &Connection, dir: u64, h: &Head, rebuilt: bool) -> Result<()> {
    let open_total = h.open.iter().fold(0u64, |a, b| a.saturating_add(*b));
    let listed = h.listed.map(|l| l.map(|r| (r.id, r.at)));
    // A rebuild replaces the history: runs before it cannot be read any more, and the store is
    // whole again.
    let rebuild = if rebuilt {
        ", floor_run = ?2, damaged = NULL"
    } else {
        ""
    };
    c.execute(
        &format!(
            "UPDATE feed_store SET head_run = ?2, first_run = CASE first_run WHEN 0 THEN ?2 ELSE first_run END,
                 open_entries = ?3, open_by_type = ?4, listed_json = ?5, dropped_min_json = ?6{rebuild}
             WHERE dir = ?1"
        ),
        params![
            int(dir)?,
            int(h.run)?,
            int(open_total)?,
            to_json(h.open)?,
            to_json(listed)?,
            to_json(h.dropped_min)?,
        ],
    )?;
    Ok(())
}

/// Records an applied run: its delta (none when the run changed no record) after the store's
/// segments, and the store's new head. `read_head` is the head run of the view the run joined
/// against: a store that moved on, was closed with its feed, or waits for a rebuild fails the
/// run, which has published nothing. Returns the row as it is now.
pub fn publish_run(
    c: &Connection,
    dir: u64,
    read_head: u64,
    seg: Option<&SegRow>,
    head: &Head,
) -> Result<StoreRow> {
    let row = store(c, dir)?.with_context(|| format!("feed store {dir} is gone"))?;
    if row.closed_run.is_some() {
        bail!("the feed was deleted while its run worked");
    }
    if row.head_run != read_head {
        bail!("the feed's entries changed while its run worked");
    }
    if let Some(why) = &row.damaged {
        bail!("the feed's store waits for a rebuild: {why}");
    }
    if head.run <= row.head_run {
        bail!(
            "run {} is not newer than the store's head {}",
            head.run,
            row.head_run
        );
    }
    if let Some(s) = seg {
        let next: i64 = c.query_row(
            "SELECT coalesce(max(position), 0) + 1 FROM feed_segments WHERE dir = ?1",
            [int(dir)?],
            |r| r.get(0),
        )?;
        insert_segment(c, dir, next, s)?;
    }
    write_head(c, dir, head, false)?;
    store(c, dir)?.context("the store just published to")
}

/// Records a rebuild: `base` (none when the feed has no entry left) replaces every segment, the
/// head is the rebuild's, and the floor moves to it.
pub fn publish_rebuild(c: &Connection, dir: u64, base: Option<&SegRow>, head: &Head) -> Result<StoreRow> {
    let row = store(c, dir)?.with_context(|| format!("feed store {dir} is gone"))?;
    if row.closed_run.is_some() {
        bail!("the feed was deleted while its rebuild worked");
    }
    c.execute("DELETE FROM feed_segments WHERE dir = ?1", [int(dir)?])?;
    if let Some(s) = base {
        insert_segment(c, dir, 1, s)?;
    }
    write_head(c, dir, head, true)?;
    store(c, dir)?.context("the store just rebuilt")
}

/// Test support: `base` (none when there is no entry) becomes the store's only segment and
/// `head` its head, as a rebuild would write them, with the floor left where it is and the
/// store's first run set to `first_run`.
#[cfg(any(test, feature = "testkit"))]
pub fn put_base(
    c: &Connection,
    dir: u64,
    base: Option<&SegRow>,
    head: &Head,
    first_run: u64,
) -> Result<StoreRow> {
    c.execute("DELETE FROM feed_segments WHERE dir = ?1", [int(dir)?])?;
    if let Some(s) = base {
        insert_segment(c, dir, 1, s)?;
    }
    write_head(c, dir, head, false)?;
    c.execute(
        "UPDATE feed_store SET first_run = ?2 WHERE dir = ?1",
        params![int(dir)?, int(first_run)?],
    )?;
    store(c, dir)?.context("the store just written")
}

/// Replaces the segments `old` (file names, as a merge or a fold read them, oldest first) by
/// `new`, at the place of the first, and raises the store's floor to `floor` when a fold dropped
/// what runs below it would need. True when done; false when one of them is no longer among
/// the store's segments (another job replaced it): nothing is written and the caller drops its
/// file. Segments published after the job started stay after the new one.
pub fn replace_segments(
    c: &Connection,
    dir: u64,
    old: &[String],
    new: Option<&SegRow>,
    floor: Option<u64>,
) -> Result<bool> {
    let rows = positions(c, dir)?;
    let Some(first) = old.first() else {
        return Ok(false);
    };
    let Some(start) = rows.iter().position(|(_, r)| r.file == *first) else {
        return Ok(false);
    };
    // The same files, in the same order, with nothing between them.
    let Some(have) = rows.get(start..start + old.len()) else {
        return Ok(false);
    };
    if have.iter().zip(old).any(|((_, r), f)| r.file != *f) {
        return Ok(false);
    }
    let (Some((lo, _)), Some((hi, _))) = (have.first(), have.last()) else {
        return Ok(false);
    };
    c.execute(
        "DELETE FROM feed_segments WHERE dir = ?1 AND position BETWEEN ?2 AND ?3",
        params![int(dir)?, lo, hi],
    )?;
    if let Some(s) = new {
        insert_segment(c, dir, *lo, s)?;
    }
    if let Some(f) = floor {
        c.execute(
            "UPDATE feed_store SET floor_run = max(floor_run, ?2) WHERE dir = ?1",
            params![int(dir)?, int(f)?],
        )?;
    }
    Ok(true)
}

/// Closes the live store of feed `feed_id` with the feed's deletion: nothing is live from
/// `run` on, and the id is free for a feed created under it (the store keeps the tombstone id
/// `<id>#<run>`). No entry is rewritten. Returns the row as it is now; `None` when the feed
/// had no store.
pub fn close_store(c: &Connection, feed_id: &str, run: u64) -> Result<Option<StoreRow>> {
    let Some(row) = live_store(c, feed_id)? else {
        return Ok(None);
    };
    c.execute(
        "UPDATE feed_store SET closed_run = ?2, feed_id = ?3 WHERE dir = ?1",
        params![int(row.dir)?, int(run)?, format!("{feed_id}#{run}")],
    )?;
    store(c, row.dir)
}

/// Removes the rows of store `dir` (retention: nothing records one of its runs any more). The
/// caller then takes its view out of the registry, which unlinks its files.
pub fn delete_store(c: &Connection, dir: u64) -> Result<()> {
    c.execute("DELETE FROM feed_segments WHERE dir = ?1", [int(dir)?])?;
    c.execute("DELETE FROM feed_store WHERE dir = ?1", [int(dir)?])?;
    Ok(())
}

/// Marks store `dir` as waiting for a rebuild, or (with `None`) as whole.
pub fn set_damaged(c: &Connection, dir: u64, why: Option<&str>) -> Result<()> {
    c.execute(
        "UPDATE feed_store SET damaged = ?2 WHERE dir = ?1",
        params![int(dir)?, why],
    )?;
    Ok(())
}

// --- files -----------------------------------------------------------------------------------

/// A file under `staging/` on its way into a store. Dropped before it is placed (its writer
/// failed, or a step after it did), it is removed.
pub struct Temp {
    fs: FsRef,
    path: PathBuf,
    placed: bool,
}

impl Temp {
    /// A new name under `staging/` for a file of kind `tag`.
    pub fn new(reg: &Registry, tag: &str) -> Temp {
        Temp::at(reg.fs(), reg.staging().join(super::sort::temp_name(tag)))
    }

    /// The file at `path`, written or about to be.
    pub fn at(fs: &FsRef, path: PathBuf) -> Temp {
        Temp {
            fs: fs.clone(),
            path,
            placed: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        if !self.placed
            && let Err(e) = self.fs.unlink(&self.path)
        {
            tracing::warn!(error = %e, path = %self.path.display(), "removing a temporary store file");
        }
    }
}

/// A file in a store's directory that no row names yet. Dropped before [`Placed::keep`] (the
/// publishing transaction failed, or never ran), it is removed; a crash leaves it to the
/// start-up sweep.
pub struct Placed {
    fs: FsRef,
    path: PathBuf,
    kept: bool,
    /// The store's directory held no file before this one: it goes with the file when the
    /// file is not kept (a store removed while a merge of it was in flight).
    alone: bool,
}

impl Placed {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A committed row names the file: it stays.
    pub fn keep(mut self) {
        self.kept = true;
    }

    /// The file is placed by the same publication as `first`, into the same directory: when
    /// that directory held no file before `first`, it goes with whichever of the two is
    /// removed last (each tries, and only an empty directory goes).
    pub fn share_dir(&mut self, first: &Placed) {
        if first.alone && self.path.parent() == first.path.parent() {
            self.alone = true;
        }
    }
}

impl Drop for Placed {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        if let Err(e) = self.fs.unlink(&self.path) {
            tracing::warn!(error = %e, path = %self.path.display(), "removing an unpublished store file");
        } else if self.alone
            && let Some(dir) = self.path.parent()
        {
            // Only an empty directory goes.
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.fs.remove_dir(dir);
        }
    }
}

/// Moves the finished file `from` (under `staging/`, synced) into store `dir` as `file` and
/// makes the move durable, so the transaction that names the file never commits before the
/// file is on disk.
pub fn place(reg: &Registry, from: Temp, dir: u64, file: &str) -> super::Result<Placed> {
    place_at(reg.fs(), &reg.feeds_root(), &reg.feed_dir(dir), from, file)
}

/// [`place`] into directory `to_dir` under `root` (a feed store's under `feeds/`, a key set's
/// under `bundles/`).
pub fn place_at(fs: &FsRef, root: &Path, to_dir: &Path, mut from: Temp, file: &str) -> super::Result<Placed> {
    let to = to_dir.join(file);
    if fs.file_len(&to)?.is_some() {
        return super::misuse(format!("store file {file} exists"));
    }
    let alone = fs.list(to_dir)?.is_empty();
    fs.create_dir_all(to_dir)?;
    // A directory created just now is an entry of its parent.
    fs.sync_dir(root)?;
    fs.rename(from.path(), &to)?;
    from.placed = true;
    let placed = Placed {
        fs: fs.clone(),
        path: to,
        kept: false,
        alone,
    };
    fs.sync_dir(to_dir)?;
    Ok(placed)
}

/// The view of store `dir` made again from its rows and installed, so that the two say the
/// same: for a publication whose commit went through and whose next view could not be made
/// from the one before it. A segment the current view or `known` holds stays the object it is;
/// any other is opened.
pub fn reload(reg: &Registry, c: &Connection, dir: u64, known: &[Arc<Segment>]) -> Result<Arc<FeedView>> {
    let row = store(c, dir)?.context("a feed store without its row")?;
    let cur = reg.view(dir);
    let mut segs = Vec::new();
    for s in segments(c, dir)? {
        let have = cur.iter().flat_map(|v| v.segs.iter()).chain(known).find(|seg| {
            seg.path()
                .file_name()
                .is_some_and(|n| n.to_string_lossy() == s.file.as_str())
        });
        segs.push(match have {
            Some(seg) => seg.clone(),
            None => reg
                .open_segment(dir, &s.file, s.expect())
                .with_context(|| format!("feed store {dir}: {}", s.file))?,
        });
    }
    Ok(reg.install(row.view(segs)))
}

/// A store that could not be loaded whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Damage {
    pub dir: u64,
    pub feed_id: String,
    pub why: String,
}

/// Start-up (decision 0003): builds the view of every store from its rows, and removes every
/// file under `feeds/` that no row names. A store with a segment whose content is lost (it is
/// missing, has another length, does not load, or the device cannot read it) is installed
/// without segments, marked damaged in its row and in the registry, and returned: it waits for
/// its rebuild. So is one whose file says it is of another format: the schema has had this
/// format only, so a row never names a file written in another, and a few changed bytes in
/// the magic are damage like any other. Only a failure that says nothing about the file (no
/// handle, no memory, no permission) fails the start, which is then tried again.
pub fn load(reg: &Registry, c: &Connection) -> Result<Vec<Damage>> {
    let fs = reg.fs();
    // The store's two directories are entries of the data directory.
    let root = reg.feeds_root();
    fs.create_dir_all(&root)?;
    fs.create_dir_all(&reg.staging())?;
    if let Some(data) = root.parent() {
        fs.sync_dir(data)?;
    }
    let mut damaged = Vec::new();
    let mut named: Vec<(u64, Vec<String>)> = Vec::new();
    for row in stores(c)? {
        let segs = segments(c, row.dir)?;
        let mut why = row.damaged.clone();
        let mut opened = Vec::with_capacity(segs.len());
        if why.is_none() {
            for s in &segs {
                match reg.open_segment(row.dir, &s.file, s.expect()) {
                    Ok(seg) => opened.push(seg),
                    Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        why = Some(format!("{}: missing", s.file));
                        break;
                    }
                    Err(e) if e.is_damage() || matches!(e, StoreError::Unsupported(_)) => {
                        why = Some(format!("{}: {e}", s.file));
                        break;
                    }
                    Err(e) => return Err(e).with_context(|| format!("feed store {}: {}", row.dir, s.file)),
                }
            }
        }
        if let Some(why) = why {
            opened.clear();
            if row.damaged.is_none() {
                set_damaged(c, row.dir, Some(&why))?;
            }
            reg.mark_damaged(row.dir, &why);
            damaged.push(Damage {
                dir: row.dir,
                feed_id: row.feed_id.clone(),
                why,
            });
        }
        named.push((row.dir, segs.into_iter().map(|s| s.file).collect()));
        reg.install(row.view(opened));
    }
    // Files no row names: what an interrupted run, merge, fold or deletion left. What cannot
    // be removed like one of those (a directory inside a store's, something under `feeds/`
    // that is neither a store's directory nor a file) is nothing a reader is led to: it stays,
    // with a warning, and the start goes on.
    let left = |path: &Path, e: std::io::Error| {
        tracing::warn!(path = %path.display(), error = %e, "cannot remove what no feed store names");
    };
    for name in fs.list(&root)? {
        let dir_path = root.join(&name);
        let keep = name
            .parse::<u64>()
            .ok()
            .and_then(|d| named.iter().find(|(dir, _)| *dir == d));
        // A plain file lists as nothing here.
        for file in fs.list(&dir_path).unwrap_or_default() {
            if keep.is_none_or(|(_, files)| !files.contains(&file)) {
                let path = dir_path.join(&file);
                if let Err(e) = fs.unlink(&path) {
                    left(&path, e);
                }
            }
        }
        if keep.is_some() {
            fs.sync_dir(&dir_path)?;
        } else if fs.remove_dir(&dir_path).is_err()
            && let Err(e) = fs.unlink(&dir_path)
        {
            left(&dir_path, e);
        }
    }
    fs.sync_dir(&root)?;
    Ok(damaged)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::record::tests::{name, run};
    use super::super::segment::tests::{mem, write};
    use super::*;

    /// A database with `core.db`'s tables.
    pub(crate) fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(crate::db::schema::CORE.sql).unwrap();
        c
    }

    /// Writes a segment of `recs` and places it as file `file` of store `dir`.
    pub(crate) fn placed(
        reg: &Registry,
        dir: u64,
        file: &str,
        kind: SegKind,
        at: u64,
        recs: Vec<super::super::record::Rec>,
    ) -> SegRow {
        let staged = reg.staging().join(format!("t-{file}"));
        let meta = write(reg.fs(), &staged.to_string_lossy(), recs);
        place(reg, Temp::at(reg.fs(), staged), dir, file).unwrap().keep();
        SegRow::of(file.to_string(), kind, at, &meta)
    }

    fn head(at: u64, open: u64) -> Head {
        Head {
            run: at,
            open: [open, 0, 0],
            listed: [Some(run(at)), None, None],
            dropped_min: [None, Some(5), None],
        }
    }

    #[test]
    fn a_start_takes_a_lost_file_for_damage_and_a_failed_read_for_a_failure() {
        use super::super::fs::{Fault, Op};
        let (fs, m) = mem();
        let c = db();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        load(&reg, &c).unwrap();
        let first = ensure_store(&c, "first").unwrap().dir;
        let other = ensure_store(&c, "other").unwrap().dir;
        for (dir, file) in [(first, "10-b.seg"), (other, "11-b.seg")] {
            let seg = placed(&reg, dir, file, SegKind::Base, 4, vec![name(1, "a.example", 4)]);
            publish_run(&c, dir, 0, Some(&seg), &head(4, 1)).unwrap();
        }
        // Three bytes of the magic changed: the file now says it is of another format version.
        // No row ever named a file of another format, so this is damage like any other.
        let path = Path::new("/d/feeds").join(other.to_string()).join("11-b.seg");
        let mut bytes = m.read(&path).unwrap();
        bytes[5..8].copy_from_slice(b"907");
        m.overwrite(&path, &bytes);
        m.count_only(&[Op::Read]);

        // A read that fails for a reason of the moment fails the start, and marks nothing.
        m.fail_at(0, Fault::Error);
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        assert!(load(&reg, &c).is_err());
        m.heal();
        assert_eq!(store(&c, first).unwrap().unwrap().damaged, None);

        // Bytes the device cannot read are the file's loss: the start goes on, and both
        // stores wait for their rebuild.
        m.fail_at(0, Fault::Device);
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let damaged = load(&reg, &c).unwrap();
        m.heal();
        let dirs: Vec<u64> = damaged.iter().map(|d| d.dir).collect();
        assert_eq!(dirs, [first, other]);
        assert!(damaged[1].why.contains("unsupported"), "{}", damaged[1].why);
        assert_eq!(reg.damaged(), [first, other]);
        assert!(store(&c, other).unwrap().unwrap().damaged.is_some());
    }

    #[test]
    fn a_start_goes_on_past_what_is_not_a_stores_under_feeds() {
        let tmp = tempfile::tempdir().unwrap();
        let fs: FsRef = Arc::new(super::super::fs::RealFs);
        let reg = Registry::new(fs.clone(), tmp.path());
        let c = db();
        load(&reg, &c).unwrap();
        let kept = ensure_store(&c, "kept").unwrap().dir;
        let seg = placed(
            &reg,
            kept,
            "10-b.seg",
            SegKind::Base,
            4,
            vec![name(1, "a.example", 4)],
        );
        publish_run(&c, kept, 0, Some(&seg), &head(4, 1)).unwrap();
        // A plain file under `feeds/`, a directory inside a store's, and one inside a directory
        // no row names.
        let feeds = tmp.path().join("feeds");
        std::fs::write(feeds.join("notes.txt"), b"stray").unwrap();
        std::fs::create_dir_all(feeds.join(kept.to_string()).join("lost+found")).unwrap();
        std::fs::create_dir_all(feeds.join("77").join("inner")).unwrap();
        std::fs::write(feeds.join("77").join("1-b.seg"), b"left over").unwrap();

        let reg = Registry::new(fs, tmp.path());
        assert!(load(&reg, &c).unwrap().is_empty());
        assert_eq!(reg.live("kept").unwrap().segs.len(), 1);
        assert!(!feeds.join("notes.txt").exists(), "a stray file goes");
        assert!(!feeds.join("77").join("1-b.seg").exists(), "an unnamed file goes");
        // What cannot be removed like a file stays, and stops nothing.
        assert!(feeds.join(kept.to_string()).join("lost+found").exists());
        assert!(feeds.join("77").join("inner").exists());
    }

    #[test]
    fn a_file_that_is_not_kept_takes_the_directory_it_made_with_it() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let staged = |file: &str| {
            let path = reg.staging().join(file);
            write(reg.fs(), &path.to_string_lossy(), vec![name(1, "a.example", 4)]);
            Temp::at(reg.fs(), path)
        };
        // Store 7 has no directory (removed under a merge in flight): the file
        // placed there makes it again, and it goes with the file.
        let placed = place(&reg, staged("t1"), 7, "10-m.seg").unwrap();
        assert_eq!(fs.list(&reg.feeds_root()).unwrap(), ["7"]);
        drop(placed);
        assert!(fs.list(&reg.feeds_root()).unwrap().is_empty());
        // A directory that holds another file stays.
        place(&reg, staged("t2"), 7, "11-b.seg").unwrap().keep();
        drop(place(&reg, staged("t3"), 7, "12-d.seg").unwrap());
        assert_eq!(fs.list(&reg.feed_dir(7)).unwrap(), ["11-b.seg"]);
    }

    #[test]
    fn a_new_segment_is_due_a_scrub_from_when_the_scrub_first_saw_it() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        let c = db();
        let dir = ensure_store(&c, "f").unwrap().dir;
        let seg = placed(
            &reg,
            dir,
            "10-b.seg",
            SegKind::Base,
            4,
            vec![name(1, "a.example", 4)],
        );
        publish_run(&c, dir, 0, Some(&seg), &head(4, 1)).unwrap();
        // Whatever the wall clock says, the times are the caller's: seen at 1000, due a week
        // (here: 500) on.
        assert_eq!(scrub_next(&c, 1000, 500).unwrap(), None);
        assert_eq!(scrub_next(&c, 1400, 900).unwrap(), None);
        let due = scrub_next(&c, 1600, 1100).unwrap().unwrap();
        assert_eq!((due.0, due.1.file.as_str()), (dir, "10-b.seg"));
        scrubbed(&c, dir, "10-b.seg", 1600).unwrap();
        assert_eq!(scrub_next(&c, 1700, 1200).unwrap(), None);
    }

    #[test]
    fn a_view_is_made_again_from_the_rows() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        let c = db();
        let dir = ensure_store(&c, "f").unwrap().dir;
        let base = placed(
            &reg,
            dir,
            "10-b.seg",
            SegKind::Base,
            4,
            vec![name(1, "a.example", 4)],
        );
        publish_run(&c, dir, 0, Some(&base), &head(4, 1)).unwrap();
        let delta = placed(
            &reg,
            dir,
            "11-d.seg",
            SegKind::Delta,
            5,
            vec![name(2, "b.example", 5)],
        );
        let row = publish_run(&c, dir, 4, Some(&delta), &head(5, 2)).unwrap();
        // The view fell behind its rows: it holds the base only.
        let first = reg.open_segment(dir, "10-b.seg", base.expect()).unwrap();
        reg.install(StoreRow { head_run: 4, ..row }.view(vec![first.clone()]));
        let view = reload(&reg, &c, dir, &[]).unwrap();
        assert_eq!((view.segs.len(), view.head_run), (2, 5));
        assert!(
            Arc::ptr_eq(&view.segs[0], &first),
            "an open segment stays the object it is"
        );
        assert!(Arc::ptr_eq(&reg.view(dir).unwrap(), &view));
    }

    #[test]
    fn counters_start_at_one_and_never_repeat() {
        let c = db();
        assert_eq!(alloc_seq(&c).unwrap(), 1);
        assert_eq!(alloc_seq(&c).unwrap(), 2);
        assert_eq!(reserve_ids(&c, 10).unwrap(), 1);
        assert_eq!(reserve_ids(&c, 0).unwrap(), 11);
        assert_eq!(reserve_ids(&c, 3).unwrap(), 11);
        assert_eq!(reserve_ids(&c, 1).unwrap(), 14);
        assert_eq!(alloc_seq(&c).unwrap(), 3);
    }

    #[test]
    fn a_run_publishes_against_the_head_it_read() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        let c = db();
        let row = ensure_store(&c, "f").unwrap();
        assert_eq!(ensure_store(&c, "f").unwrap(), row);
        assert_eq!((row.first_run, row.head_run, row.open), (0, 0, [0; 3]));

        let seg = placed(
            &reg,
            row.dir,
            "2-d.seg",
            SegKind::Delta,
            7,
            vec![name(1, "a.example", 7)],
        );
        let after = publish_run(&c, row.dir, 0, Some(&seg), &head(7, 1)).unwrap();
        assert_eq!((after.first_run, after.head_run, after.open), (7, 7, [1, 0, 0]));
        assert_eq!(after.listed, [Some(run(7)), None, None]);
        assert_eq!(after.dropped_min, [None, Some(5), None]);
        assert_eq!(segments(&c, row.dir).unwrap(), [seg]);

        // A run that read the store before that one published has nothing to stand on; one
        // that changes no record only moves the head.
        assert!(publish_run(&c, row.dir, 0, None, &head(8, 1)).is_err());
        let after = publish_run(&c, row.dir, 7, None, &head(9, 1)).unwrap();
        assert_eq!((after.first_run, after.head_run), (7, 9));
        assert!(publish_run(&c, row.dir, 9, None, &head(9, 1)).is_err());
        assert_eq!(segments(&c, row.dir).unwrap().len(), 1);

        // Deleted: the id is free, the old store answers under its tombstone id, and a run
        // that was working on it fails.
        let closed = close_store(&c, "f", 12).unwrap().unwrap();
        assert_eq!(
            (closed.feed_id.as_str(), closed.origin_id.as_str()),
            ("f#12", "f")
        );
        assert_eq!(closed.closed_run, Some(12));
        assert!(live_store(&c, "f").unwrap().is_none());
        assert!(publish_run(&c, row.dir, 9, None, &head(13, 1)).is_err());
        let again = ensure_store(&c, "f").unwrap();
        assert_ne!(again.dir, row.dir);
        assert_eq!(stores(&c).unwrap().len(), 2);
        assert_eq!(close_store(&c, "absent", 13).unwrap(), None);

        delete_store(&c, row.dir).unwrap();
        assert_eq!(stores(&c).unwrap(), [again]);
        assert!(segments(&c, row.dir).unwrap().is_empty());
    }

    #[test]
    fn a_merge_replaces_exactly_the_segments_it_read() {
        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));
        let c = db();
        let dir = ensure_store(&c, "f").unwrap().dir;
        let mut at = 0;
        let mut rows = Vec::new();
        for (i, file) in ["2-b.seg", "3-d.seg", "4-d.seg", "5-d.seg"]
            .into_iter()
            .enumerate()
        {
            let n = 4 + i as u64;
            let kind = if i == 0 { SegKind::Base } else { SegKind::Delta };
            let seg = placed(&reg, dir, file, kind, n, vec![name(n, "a.example", n)]);
            publish_run(&c, dir, at, Some(&seg), &head(n, 1)).unwrap();
            at = n;
            rows.push(seg);
        }
        let files = |c: &Connection| -> Vec<String> {
            segments(c, dir).unwrap().into_iter().map(|s| s.file).collect()
        };
        let merged = placed(
            &reg,
            dir,
            "6-m.seg",
            SegKind::Merged,
            6,
            vec![name(5, "a.example", 5)],
        );
        // Not the store's segments in this order, or with one missing: nothing happens.
        let old = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!replace_segments(&c, dir, &old(&["4-d.seg", "3-d.seg"]), Some(&merged), None).unwrap());
        assert!(!replace_segments(&c, dir, &old(&["3-d.seg", "5-d.seg"]), Some(&merged), None).unwrap());
        assert!(!replace_segments(&c, dir, &old(&["3-d.seg", "9-d.seg"]), Some(&merged), None).unwrap());
        assert!(!replace_segments(&c, dir, &[], Some(&merged), None).unwrap());
        assert_eq!(files(&c), ["2-b.seg", "3-d.seg", "4-d.seg", "5-d.seg"]);

        // The two older deltas become one; the delta published since stays after it.
        assert!(replace_segments(&c, dir, &old(&["3-d.seg", "4-d.seg"]), Some(&merged), None).unwrap());
        assert_eq!(files(&c), ["2-b.seg", "6-m.seg", "5-d.seg"]);
        assert!(!replace_segments(&c, dir, &old(&["3-d.seg", "4-d.seg"]), Some(&merged), None).unwrap());
        // A run still appends at the end.
        let seg = placed(
            &reg,
            dir,
            "7-d.seg",
            SegKind::Delta,
            8,
            vec![name(8, "b.example", 8)],
        );
        publish_run(&c, dir, at, Some(&seg), &head(8, 2)).unwrap();
        assert_eq!(files(&c), ["2-b.seg", "6-m.seg", "5-d.seg", "7-d.seg"]);

        // A fold of everything it read raises the floor, never lowers it.
        let base = placed(
            &reg,
            dir,
            "8-b.seg",
            SegKind::Base,
            7,
            vec![name(5, "a.example", 5)],
        );
        assert!(
            replace_segments(
                &c,
                dir,
                &old(&["2-b.seg", "6-m.seg", "5-d.seg"]),
                Some(&base),
                Some(6)
            )
            .unwrap()
        );
        assert_eq!(files(&c), ["8-b.seg", "7-d.seg"]);
        assert_eq!(store(&c, dir).unwrap().unwrap().floor_run, 6);
        assert!(replace_segments(&c, dir, &old(&["7-d.seg"]), None, Some(3)).unwrap());
        assert_eq!(files(&c), ["8-b.seg"]);
        assert_eq!(store(&c, dir).unwrap().unwrap().floor_run, 6);

        // A rebuild replaces everything and moves the floor to itself.
        set_damaged(&c, dir, Some("8-b.seg: checksum")).unwrap();
        assert!(publish_run(&c, dir, 8, None, &head(9, 2)).is_err());
        let rebuilt = placed(
            &reg,
            dir,
            "9-b.seg",
            SegKind::Base,
            10,
            vec![name(5, "a.example", 5)],
        );
        let row = publish_rebuild(&c, dir, Some(&rebuilt), &head(10, 1)).unwrap();
        assert_eq!((row.head_run, row.floor_run, row.first_run), (10, 10, 4));
        assert_eq!(row.damaged, None);
        assert_eq!(files(&c), ["9-b.seg"]);
    }

    #[test]
    fn start_up_builds_the_views_and_removes_what_no_row_names() {
        let (fs, m) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let c = db();
        let good = ensure_store(&c, "good").unwrap().dir;
        let bad = ensure_store(&c, "bad").unwrap().dir;
        let short = ensure_store(&c, "short").unwrap().dir;
        for (dir, file) in [(good, "10-b.seg"), (bad, "11-b.seg"), (short, "12-b.seg")] {
            let seg = placed(&reg, dir, file, SegKind::Base, 4, vec![name(1, "a.example", 4)]);
            publish_run(&c, dir, 0, Some(&seg), &head(4, 1)).unwrap();
        }
        // A second delta of `good`, published; a file of an interrupted run; the directory of
        // a store whose rows are gone; a segment that is missing; one cut short.
        let seg = placed(
            &reg,
            good,
            "13-d.seg",
            SegKind::Delta,
            5,
            vec![name(2, "b.example", 5)],
        );
        publish_run(&c, good, 4, Some(&seg), &head(5, 2)).unwrap();
        placed(
            &reg,
            good,
            "14-d.seg",
            SegKind::Delta,
            6,
            vec![name(3, "c.example", 6)],
        );
        placed(
            &reg,
            99,
            "15-b.seg",
            SegKind::Base,
            4,
            vec![name(1, "a.example", 4)],
        );
        fs.unlink(
            Path::new("/d/feeds")
                .join(bad.to_string())
                .join("11-b.seg")
                .as_path(),
        )
        .unwrap();
        let cut = Path::new("/d/feeds").join(short.to_string()).join("12-b.seg");
        let bytes = m.read(&cut).unwrap();
        m.overwrite(&cut, &bytes[..bytes.len() - 7]);

        let damaged = load(&reg, &c).unwrap();
        let why: Vec<(u64, &str)> = damaged.iter().map(|d| (d.dir, d.feed_id.as_str())).collect();
        assert_eq!(why, [(bad, "bad"), (short, "short")]);
        assert_eq!(reg.damaged(), [bad, short]);
        assert!(store(&c, bad).unwrap().unwrap().damaged.is_some());
        assert_eq!(store(&c, good).unwrap().unwrap().damaged, None);

        let view = reg.live("good").unwrap();
        assert_eq!((view.segs.len(), view.head_run, view.open), (2, 5, [2, 0, 0]));
        assert_eq!(view.listed, [Some(run(5)), None, None]);
        // A damaged store has a view, with nothing to read from: its readers are told.
        assert!(reg.live("bad").unwrap().segs.is_empty());

        let mut left: Vec<String> = m
            .files()
            .iter()
            .map(|p| p.strip_prefix("/d/feeds").unwrap().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                format!("{good}/10-b.seg"),
                format!("{good}/13-d.seg"),
                format!("{short}/12-b.seg")
            ]
        );
        // A second start finds the mark in the row and nothing else to do.
        let reg = Registry::new(fs, Path::new("/d"));
        assert_eq!(load(&reg, &c).unwrap().len(), 2);
        assert_eq!(reg.live("good").unwrap().segs.len(), 2);
    }
}
