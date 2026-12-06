//! Installing an accepted candidate, and rolling one back (decision record 0240), at start under
//! the data directory's lock, before any database is open.
//!
//! An instance's state is the set of [`ITEMS`] in the data directory. An install moves the
//! current ones into `recovery/previous/<op>` ([`Step::Park`]), then the candidate's into the
//! data directory ([`Step::Place`]); a rollback moves the installed ones into
//! `recovery/failed/<op>` ([`Step::Unplace`]), then the parked ones back ([`Step::Unpark`]).
//! Every move is a rename within the data directory's file system, and the step is recorded in
//! `state.json` before it starts. A step that stops part-way is run again at the next start: an
//! item already moved isn't there to move again, so the sets never mix. The marker never leaves
//! the data directory (every start needs one): it is rewritten in place, its previous content
//! kept beside the parked state.
//!
//! Before anything moves, [`carry`] writes into the candidate what stays with the instance being
//! replaced (decision record 0240, What stays local), and gives it a new dataset id.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::OptionalExtension;

use super::{
    Operation, Phase, Step, archive, candidate_dir, ensure_private_dir, exists, failed_dir, previous_dir,
    remove_any,
};
use crate::instance::MARKER;

/// What a recovery swaps: everything of an instance's state in the data directory but the marker
/// (rewritten in place). A candidate holds the first ones; the logs, `metrics.db` and the
/// browser lists start empty after an install (decision record 0240, What a backup holds).
pub const ITEMS: &[&str] = &[
    "core.db",
    "core.db-wal",
    "core.db-shm",
    "core.db-journal",
    crate::config::secrets::SECRETS_KEY_FILE,
    crate::identity::IDENTITY_DIR,
    crate::lanca::LANCA_DIR,
    crate::blobs::BLOBS_DIR,
    "feeds",
    "bundles",
    "metrics.db",
    "metrics.db-wal",
    "metrics.db-shm",
    "metrics.db-journal",
    "lists",
    "logs",
];

/// The edges' own state: what each edge reported or was asked to do, which the edge itself still
/// holds whatever the backup says (decision record 0240, Edges). Carried for every edge both
/// instances have, with the same id and key.
pub const EDGE_TABLES: &[&str] = &[
    "edge_status",
    "edge_keys",
    "edge_boots",
    "edge_requests",
    "temp_allows",
    "edge_grants",
];

/// Moves every item of `from` that exists into `to` (a directory that exists: the data
/// directory, which may be reached through a symlink, or one [`durable_dir`] made). An item at
/// both ends is an error: only a step this module didn't run could have put it there.
fn move_items(from: &Path, to: &Path) -> Result<()> {
    for item in ITEMS {
        let a = from.join(item);
        if !exists(&a)? {
            continue;
        }
        let b = to.join(item);
        if exists(&b)? {
            bail!("{} and {} both exist", a.display(), b.display());
        }
        fs::rename(&a, &b).with_context(|| format!("move {} to {}", a.display(), b.display()))?;
    }
    crate::util::fsync_dir(from)?;
    crate::util::fsync_dir(to)?;
    Ok(())
}

/// Rewrites the data directory's marker with the one in `from` (a copy: `from` keeps it).
/// Creates a parked or failed instance's directory (`recovery/previous/<op>`,
/// `recovery/failed/<op>`) and makes its name durable up to the data directory, also when an
/// interrupted step had made it: the step recorded next depends on it.
fn durable_dir(data_dir: &Path, dir: &Path) -> Result<()> {
    ensure_private_dir(dir)?;
    if let Some(kind) = dir.parent() {
        crate::util::fsync_dir(kind)?;
    }
    crate::util::fsync_dir(&super::dir(data_dir))?;
    crate::util::fsync_dir(data_dir)
}

fn put_marker(from: &Path, data_dir: &Path) -> Result<()> {
    let bytes =
        fs::read(from.join(MARKER)).with_context(|| format!("read {}", from.join(MARKER).display()))?;
    serde_json::from_slice::<crate::instance::Marker>(&bytes).context("the marker is unreadable")?;
    crate::util::write_atomic(&data_dir.join(MARKER), &bytes, 0o640)
}

fn keep_marker(data_dir: &Path, to: &Path) -> Result<()> {
    let bytes = fs::read(data_dir.join(MARKER)).context("read the marker")?;
    crate::util::write_atomic(&to.join(MARKER), &bytes, 0o600)
}

/// Installs `op`'s candidate (module docs), persisting each step through `persist`; `op` ends
/// `starting`. On an error before [`Step::Park`] began, nothing moved.
pub fn install(
    data_dir: &Path,
    op: &mut Operation,
    persist: &mut dyn FnMut(&Operation) -> Result<()>,
) -> Result<()> {
    let cand = candidate_dir(data_dir, &op.id).join(archive::DATA);
    let prev = previous_dir(data_dir, &op.id);
    if op.phase == Phase::Accepted {
        let dataset = carry(data_dir, &cand.join("core.db"))?;
        op.dataset = Some(dataset);
        // An earlier recovery's parked state stays until this one is confirmed
        // (`confirm_start`): a failed install never loses it.
        op.set(Phase::Installing);
        op.step = Some(Step::Park);
        persist(op)?;
    }
    if op.step == Some(Step::Park) {
        durable_dir(data_dir, &prev)?;
        keep_marker(data_dir, &prev)?;
        move_items(data_dir, &prev)?;
        op.step = Some(Step::Place);
        persist(op)?;
    }
    if op.step == Some(Step::Place) {
        move_items(&cand, data_dir)?;
        put_marker(&cand, data_dir)?;
        op.step = None;
        op.installed_at = Some(crate::util::now_ts());
        op.set(Phase::Starting);
        persist(op)?;
        if let Err(e) = remove_any(&candidate_dir(data_dir, &op.id)) {
            tracing::warn!(error = %format!("{e:#}"), "cannot remove the installed candidate's leftovers");
        }
    }
    Ok(())
}

/// Swaps the installed state of `op` back for the parked one (module docs); `op` ends `failed`.
pub fn roll_back(
    data_dir: &Path,
    op: &mut Operation,
    persist: &mut dyn FnMut(&Operation) -> Result<()>,
) -> Result<()> {
    let failed = failed_dir(data_dir, &op.id);
    let prev = previous_dir(data_dir, &op.id);
    if op.phase == Phase::Starting {
        op.set(Phase::RollingBack);
        op.step = Some(Step::Unplace);
        persist(op)?;
    }
    if op.step == Some(Step::Unplace) {
        durable_dir(data_dir, &failed)?;
        keep_marker(data_dir, &failed)?;
        move_items(data_dir, &failed)?;
        op.step = Some(Step::Unpark);
        persist(op)?;
    }
    // A park that failed before it made its directory moved nothing, and one that stopped before
    // it kept the marker left the live marker: either way only what was parked comes back.
    if op.step == Some(Step::Unpark) {
        if exists(&prev)? {
            move_items(&prev, data_dir)?;
            if exists(&prev.join(MARKER))? {
                put_marker(&prev, data_dir)?;
            }
        }
        op.step = None;
        op.dataset = None;
        op.set(Phase::Failed);
        persist(op)?;
        if let Err(e) = remove_any(&prev) {
            tracing::warn!(error = %format!("{e:#}"), "cannot remove the emptied parked state");
        }
    }
    Ok(())
}

/// A table's rows, each value in column order.
type Rows = Vec<Vec<rusqlite::types::Value>>;

/// What stays local, as read from the current database (`cur`): its admin account, its edges'
/// ids and keys, and each of [`EDGE_TABLES`] (each row led by its `edge_id`).
struct Local {
    account: Rows,
    edges: Rows,
    tables: Vec<(&'static str, Rows)>,
}

fn rows(c: &rusqlite::Connection, sql: &str) -> rusqlite::Result<Rows> {
    let mut st = c.prepare(sql)?;
    let n = st.column_count();
    st.query_map([], |r| (0..n).map(|i| r.get(i)).collect())?
        .collect()
}

/// Reads only `cur`, into memory: the edges' own state is a few rows per edge.
fn read_local(c: &rusqlite::Connection) -> rusqlite::Result<Local> {
    Ok(Local {
        account: rows(c, "SELECT * FROM cur.ui_account")?,
        edges: rows(c, "SELECT id, key_sha256 FROM cur.edges")?,
        tables: EDGE_TABLES
            .iter()
            .map(|t| Ok((*t, rows(c, &format!("SELECT edge_id, * FROM cur.\"{t}\""))?)))
            .collect::<rusqlite::Result<_>>()?,
    })
}

fn insert(c: &rusqlite::Connection, table: &str, row: &[rusqlite::types::Value]) -> rusqlite::Result<()> {
    let marks = vec!["?"; row.len()].join(", ");
    c.execute(
        &format!("INSERT INTO main.\"{table}\" VALUES ({marks})"),
        rusqlite::params_from_iter(row),
    )?;
    Ok(())
}

/// Copies what stays local from the attached current database (`cur`): its admin account, when it
/// has one, and the edges' own state for edges whose id and key match (module docs).
fn carry_local(c: &rusqlite::Connection) -> Result<()> {
    // 1. Only `cur` is read here: an error is the current core.db that can't be read, and
    //    nothing is carried.
    let local = match read_local(c) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "the current core.db can't be read; nothing is carried into the recovered instance");
            return Ok(());
        }
    };
    // 2. Only the candidate (`main`) from here: any error fails the install (nothing moved yet).
    if !local.account.is_empty() {
        c.execute("DELETE FROM main.ui_account", [])
            .context("carry the admin account into the candidate")?;
        for row in &local.account {
            insert(c, "ui_account", row).context("carry the admin account into the candidate")?;
        }
    }
    // Edges are few: compared as SQLite values.
    let mut same = Vec::new();
    for e in &local.edges {
        let found = c
            .query_row(
                "SELECT 1 FROM main.edges WHERE id = ?1 AND key_sha256 = ?2",
                rusqlite::params_from_iter(e),
                |_| Ok(()),
            )
            .optional()
            .context("read the candidate's edges")?;
        if found.is_some() {
            same.push(e[0].clone());
        }
    }
    for (t, rows) in &local.tables {
        for id in &same {
            c.execute(&format!("DELETE FROM main.\"{t}\" WHERE edge_id = ?1"), [id])
                .with_context(|| format!("carry {t} into the candidate"))?;
        }
        for row in rows.iter().filter(|r| same.contains(&r[0])) {
            insert(c, t, &row[1..]).with_context(|| format!("carry {t} into the candidate"))?;
        }
    }
    Ok(())
}

/// Writes into the candidate's `core.db` at `cand_db` what stays with the instance being
/// replaced (decision record 0240, What stays local), from the data directory's `core.db` when
/// there is one, and a new dataset id; returns that id. Run again after an interruption, it
/// writes the same rows: each table is replaced, not added to.
///
/// - The admin password (`ui_account`): whoever recovers is signed in with it. Sessions live in
///   memory only, so none survives the restart either way.
/// - The edges' own state ([`EDGE_TABLES`]) of every edge both have with the same id and key.
/// - No named version shows when it was applied until the edge reports it again: every
///   `edge_named` row is named anew, with no activation.
///
/// A current `core.db` that can't be read (a damaged instance: the recovery is its remedy)
/// carries nothing, with a warning.
pub fn carry(data_dir: &Path, cand_db: &Path) -> Result<String> {
    let mut c = rusqlite::Connection::open(cand_db).with_context(|| format!("open {}", cand_db.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    let current = data_dir.join("core.db");
    let attached = exists(&current)?
        && match c
            .execute("ATTACH DATABASE ?1 AS cur", [current.to_string_lossy()])
            .and_then(|_| {
                let v: i64 = c.query_row("PRAGMA cur.user_version", [], |r| r.get(0))?;
                let w: i64 = c.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
                Ok(v == w)
            }) {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!(
                    "the current core.db has another schema version; nothing is carried into the recovered instance"
                );
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "the current core.db can't be read; nothing is carried into the recovered instance");
                false
            }
        };
    let now = crate::util::now_ts();
    let dataset = super::new_dataset_id();
    let tx = c.transaction()?;
    if attached {
        // A current core.db that can't be read past its first page (the damage a recovery may be
        // the remedy for) carries nothing, and the recovery goes on; a failed write to the
        // candidate fails the install before anything moved.
        carry_local(&tx)?;
    }
    tx.execute("UPDATE edge_named SET active_at = NULL, named_at = ?1", [&now])?;
    tx.execute("DELETE FROM dataset", [])?;
    tx.execute(
        "INSERT INTO dataset(id, since, source) VALUES (?1, ?2, 'recovery')",
        rusqlite::params![dataset, now],
    )?;
    tx.commit()?;
    if attached {
        c.execute("DETACH DATABASE cur", [])?;
    }
    Ok(dataset)
}
