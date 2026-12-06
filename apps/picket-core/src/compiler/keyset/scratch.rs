//! A build's work tables (decision 0060 §8): a disposable SQLite file per build under
//! `staging/`, so that what a build keeps while it runs (its changed keys, its ops or a fresh
//! build's staged keys, the head keys of the shards it rebuilds, its IP rules and new runs, a
//! re-rank's order) never grows `core.db`. Nothing in it is durable: it is opened with neither a
//! journal nor syncs, removed when the build ends (committed, failed, cancelled, or its
//! bundle retired), and every one left by a stop is removed at start. Each build
//! has a file of its own, named once per process: two builds of different bundles never share
//! one.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "testkit"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::Connection;

use super::work::{BuildWork, PREFIX};
use crate::store::fs::FsRef;

/// The SQLite work tables still created lazily for `ipfold` and `tier`.
const WORK_DB_SCHEMA: &str = r#"
CREATE TABLE bundle_build_ip_rules (
    bundle_id TEXT NOT NULL,
    fam INTEGER NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    entry_id INTEGER NOT NULL,
    feed_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    line_no INTEGER NOT NULL,
    rule_type TEXT NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    flags INTEGER NOT NULL,
    value_json TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY (bundle_id, fam, "first", "last", entry_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_rank (
    bundle_id TEXT NOT NULL,
    rkey BLOB NOT NULL,
    hash128 BLOB NOT NULL,
    r TEXT NOT NULL,
    PRIMARY KEY (bundle_id, rkey, hash128)
) STRICT, WITHOUT ROWID;
"#;

/// Full legacy SQL work-table schema retained for the `#[cfg(test)]` `SqlKeys` differential oracle.
#[cfg(test)]
pub(crate) const SCHEMA: &str = r#"
CREATE TABLE bundle_build_keys (
    bundle_id TEXT NOT NULL,
    key TEXT NOT NULL,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_ops (
    bundle_id TEXT NOT NULL,
    key TEXT NOT NULL,
    hash128 BLOB NOT NULL,
    old_part TEXT,
    old_shard INTEGER,
    old_value INTEGER,
    new_part TEXT,
    new_shard INTEGER,
    new_value INTEGER,
    tier TEXT,
    rank_at TEXT,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_build_ops_new ON bundle_build_ops(bundle_id, new_part, new_shard, key);
CREATE INDEX bundle_build_ops_old ON bundle_build_ops(bundle_id, old_part, old_shard, key);

CREATE TABLE bundle_build_fresh (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    hash128 BLOB NOT NULL,
    key TEXT NOT NULL,
    value INTEGER NOT NULL,
    tier TEXT,
    rank_at TEXT,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_build_fresh_shard ON bundle_build_fresh(bundle_id, part, shard, key);

-- The head keys of the shards the build rebuilds as bases, staged in one pass over the head
-- (bundle_build_based: which shards are), so that each base step reads its own.
CREATE TABLE bundle_build_base (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    key TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, part, shard, key)
) STRICT, WITHOUT ROWID;
CREATE TABLE bundle_build_based (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, part, shard)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_ip_rules (
    bundle_id TEXT NOT NULL,
    fam INTEGER NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    entry_id INTEGER NOT NULL,
    feed_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    line_no INTEGER NOT NULL,
    rule_type TEXT NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    flags INTEGER NOT NULL,
    value_json TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY (bundle_id, fam, "first", "last", entry_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_ip_runs (
    bundle_id TEXT NOT NULL,
    ip_shard TEXT NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, ip_shard, "first")
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_rank (
    bundle_id TEXT NOT NULL,
    rkey BLOB NOT NULL,
    hash128 BLOB NOT NULL,
    r TEXT NOT NULL,
    PRIMARY KEY (bundle_id, rkey, hash128)
) STRICT, WITHOUT ROWID;
"#;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One build's work file.
pub struct WorkDb {
    conn: Mutex<Option<Connection>>,
    path: PathBuf,
}

impl std::fmt::Debug for WorkDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkDb")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl WorkDb {
    pub(crate) fn create_at(path: PathBuf) -> Result<WorkDb> {
        let conn = match Connection::open(&path) {
            Ok(c) => c,
            Err(e) => {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                let _ = std::fs::remove_file(&path);
                return Err(e).with_context(|| format!("creating {}", path.display()));
            }
        };
        // From here the file goes with the `WorkDb`, also when its setup fails (a full disk):
        // a retry does not leave one more behind.
        let w = WorkDb {
            conn: Mutex::new(Some(conn)),
            path,
        };
        w.with(|conn| {
            // Only this build opens the file. Keep its lock between changed-key and ancestor
            // lookups so SQLite need not lock and reread the header for every query.
            let _: String = conn.query_row("PRAGMA locking_mode = EXCLUSIVE", [], |r| r.get(0))?;
            // A pragma that sets a value answers with it.
            let _: String = conn.query_row("PRAGMA journal_mode = OFF", [], |r| r.get(0))?;
            conn.execute_batch(
                "PRAGMA synchronous = OFF; PRAGMA temp_store = FILE; PRAGMA cache_size = -8192;",
            )?;
            conn.execute_batch(WORK_DB_SCHEMA)?;
            Ok(())
        })?;
        Ok(w)
    }

    /// Runs `f` with the work file's connection (one caller at a time).
    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let g = lock(&self.conn);
        match g.as_ref() {
            Some(c) => {
                crate::store::stats::inc_workdb_query();
                f(c)
            }
            None => anyhow::bail!("a build's work file is closed"),
        }
    }

    /// The file's size.
    pub fn bytes(&self) -> u64 {
        std::fs::metadata(&self.path).map_or(0, |m| m.len())
    }
}

impl Drop for WorkDb {
    fn drop(&mut self) {
        *lock(&self.conn) = None;
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot remove a build's work file");
        }
    }
}

/// The work state of the builds running now, by bundle.
#[derive(Clone, Debug)]
pub struct Scratch {
    dir: PathBuf,
    fs: FsRef,
    reg_staging: PathBuf,
    open: Arc<Mutex<HashMap<String, Arc<BuildWork>>>>,
    #[cfg(any(test, feature = "testkit"))]
    changed_limit: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "testkit"))]
    ops_limit: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "testkit"))]
    ip_runs_limit: Arc<AtomicUsize>,
}

impl Scratch {
    /// The work files under `dir` (`<data dir>/staging`) and `reg_staging` on `fs`; those a stop
    /// left are removed.
    pub fn new_on(dir: &Path, fs: FsRef, reg_staging: PathBuf) -> Scratch {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(PREFIX) {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        if let Ok(names) = fs.list(&reg_staging) {
            for name in names {
                if name.starts_with(PREFIX) {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                    let _ = fs.unlink(&reg_staging.join(name));
                }
            }
        }
        Scratch {
            dir: dir.to_path_buf(),
            fs,
            reg_staging,
            open: Arc::default(),
            #[cfg(any(test, feature = "testkit"))]
            changed_limit: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "testkit"))]
            ops_limit: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "testkit"))]
            ip_runs_limit: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The work files under `dir` (`<data dir>/staging`) on the real filesystem; those a stop
    /// left are removed.
    pub fn new(dir: &Path) -> Scratch {
        let fs: FsRef = Arc::new(crate::store::fs::RealFs);
        Self::new_on(dir, fs, dir.to_path_buf())
    }

    #[cfg(any(test, feature = "testkit"))]
    pub fn set_test_limits(&self, changed_limit: usize, ops_limit: usize) {
        self.changed_limit.store(changed_limit, Ordering::Relaxed);
        self.ops_limit.store(ops_limit, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "testkit"))]
    pub fn set_ip_runs_limit(&self, ip_runs_limit: usize) {
        self.ip_runs_limit.store(ip_runs_limit, Ordering::Relaxed);
    }

    /// The file-backed build work of `bundle`'s build, created on first use.
    pub(crate) fn work_of(&self, bundle: &str) -> Arc<BuildWork> {
        let mut open = lock(&self.open);
        if let Some(w) = open.get(bundle) {
            return w.clone();
        }
        #[cfg(any(test, feature = "testkit"))]
        let w = {
            let cl = self.changed_limit.load(Ordering::Relaxed);
            let ol = self.ops_limit.load(Ordering::Relaxed);
            let il = self.ip_runs_limit.load(Ordering::Relaxed);
            if cl > 0 || ol > 0 || il > 0 {
                Arc::new(BuildWork::with_limits(
                    bundle,
                    self.fs.clone(),
                    self.reg_staging.clone(),
                    self.dir.clone(),
                    if cl > 0 {
                        cl
                    } else {
                        super::work::DEFAULT_CHANGED_MEM_BYTES
                    },
                    if ol > 0 {
                        ol
                    } else {
                        super::work::DEFAULT_OPS_MEM_BYTES
                    },
                    if il > 0 {
                        il
                    } else {
                        super::work::DEFAULT_IP_RUNS_MEM_LIMIT
                    },
                ))
            } else {
                Arc::new(BuildWork::new(
                    bundle,
                    self.fs.clone(),
                    self.reg_staging.clone(),
                    self.dir.clone(),
                ))
            }
        };
        #[cfg(not(any(test, feature = "testkit")))]
        let w = Arc::new(BuildWork::new(
            bundle,
            self.fs.clone(),
            self.reg_staging.clone(),
            self.dir.clone(),
        ));
        open.insert(bundle.to_string(), w.clone());
        w
    }

    /// The file-backed build work of `bundle`'s build if it has one.
    pub(crate) fn existing_work(&self, bundle: &str) -> Option<Arc<BuildWork>> {
        lock(&self.open).get(bundle).cloned()
    }

    /// The SQLite work file of `bundle`'s build, lazily created on first use.
    pub fn get(&self, bundle: &str) -> Result<Arc<WorkDb>> {
        self.work_of(bundle).sql_db()
    }

    /// The SQLite work file of `bundle`'s build if one has already been created (never creates one).
    pub fn existing(&self, bundle: &str) -> Option<Arc<WorkDb>> {
        self.existing_work(bundle).and_then(|w| w.existing_sql_db())
    }

    /// The build of `bundle` ended: its work files go (once nothing uses them).
    pub fn end(&self, bundle: &str) {
        lock(&self.open).remove(bundle);
    }

    /// Every work file goes.
    pub fn end_all(&self) {
        lock(&self.open).clear();
    }

    /// Active builds with work state now.
    pub fn len(&self) -> usize {
        lock(&self.open).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_build_has_a_work_file_of_its_own_until_it_ends() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("keyset-scratch-1-1.tmp"), b"left by a stop").unwrap();
        let s = Scratch::new(tmp.path());
        assert!(!tmp.path().join("keyset-scratch-1-1.tmp").exists());
        let a = s.get("a").unwrap();
        let b = s.get("b").unwrap();
        assert_ne!(a.path, b.path);
        assert_eq!(s.get("a").unwrap().path, a.path);
        a.with(|c| {
            c.execute(
                "INSERT INTO bundle_build_rank VALUES ('a', X'01', X'02', '2026-01-01T00:00:00Z')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let path = a.path.clone();
        s.end("a");
        assert!(path.exists(), "a step still using it keeps it");
        drop(a);
        assert!(!path.exists());
        // `existing` on a fresh work state never creates a SQLite work file on disk.
        let _w = s.work_of("lazy");
        assert!(s.existing("lazy").is_none());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
        s.end("lazy");
        // A new build starts empty.
        let n: i64 = s
            .get("a")
            .unwrap()
            .with(|c| Ok(c.query_row("SELECT count(*) FROM bundle_build_rank", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(n, 0);
        drop(b);
        s.end_all();
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn startup_sweeps_leftover_scratch_on_registry_fs() {
        use crate::store::fs::{Fs, MemFs};
        let tmp = tempfile::tempdir().unwrap();
        let mem = MemFs::new();
        let reg_staging = PathBuf::from("/d/staging");
        mem.create_dir_all(&reg_staging).unwrap();
        let leftover = reg_staging.join("keyset-scratch-fresh-99-0.tmp");
        let mut f = mem.create(&leftover).unwrap();
        f.write_all(b"partial").unwrap();
        f.sync().unwrap();
        let keep = reg_staging.join("unrelated.tmp");
        let mut f2 = mem.create(&keep).unwrap();
        f2.write_all(b"keep").unwrap();
        f2.sync().unwrap();
        let fs: FsRef = Arc::new(mem.clone());
        let _s = Scratch::new_on(tmp.path(), fs, reg_staging);
        assert!(mem.read(&leftover).is_none(), "scratch file swept on startup");
        assert!(mem.read(&keep).is_some(), "unrelated staging file untouched");
    }
}
