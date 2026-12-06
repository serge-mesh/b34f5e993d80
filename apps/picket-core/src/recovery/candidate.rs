//! Validating a candidate (decision record 0240, Validation): everything is checked before core
//! stops, so a refused backup changes nothing.
//!
//! 1. The archive, as it is unpacked ([`archive::unpack`]): its bounds, each entry's type and
//!    path, duplicates, the manifest's format and schema version, and room on the data disk for
//!    what the manifest says it holds.
//! 2. Each listed file against the manifest's size and BLAKE3.
//! 3. `core.db`, opened defensively: `integrity_check`, its schema exactly this release's (every
//!    table, index and trigger, so an archive can't bring SQL of its own), then every file the
//!    database names (blobs, feed segments, key-set files) present with the size and hash its
//!    row records, and no file it doesn't name.
//! 4. The marker and the manifest name the same instance; core's identity key is its
//!    certificate's and is the one the manifest names; the LAN CA's key is its root's, and that
//!    root is the one `lanca_roots` holds (none in an instance that never started: core records
//!    it at its first start); every stored secret opens with `secrets.key`.
//! 5. The configuration as this release reads it: every module a provider names is in this
//!    build, and no reference dangles.

use std::fs;
use std::path::Path;

use anyhow::Context;
use rusqlite::{Connection, OpenFlags, params};

use super::archive::{self, Kind, Limits, Manifest, Refusal, Unpacked};

fn invalid(m: impl Into<String>) -> Refusal {
    Refusal::Invalid(m.into())
}

/// Unpacks `archive_path` into `out` and checks it (module docs); the manifest of an acceptable
/// candidate. `room(n)` fails when `n` more bytes would leave the data disk short of its margin.
pub fn validate(
    archive_path: &Path,
    out: &Path,
    limits: &Limits,
    modules: &crate::modules::Catalogues,
    room: archive::Room<'_>,
) -> Result<Manifest, Refusal> {
    super::remove_any(out)?;
    let index_path = out.with_extension("index.db");
    super::remove_any(&index_path)?;
    let r = validate_in(archive_path, out, &index_path, limits, modules, room);
    #[expect(clippy::let_underscore_must_use, reason = "best-effort removal of scratch")]
    let _ = super::remove_any(&index_path);
    r
}

fn validate_in(
    archive_path: &Path,
    out: &Path,
    index_path: &Path,
    limits: &Limits,
    modules: &crate::modules::Catalogues,
    room: archive::Room<'_>,
) -> Result<Manifest, Refusal> {
    if let Some(p) = out.parent() {
        super::ensure_private_dir(p)?;
    }
    // What was unpacked, by kind: checked against the rows that name each file.
    let index = Connection::open(index_path).context("open the candidate's index")?;
    index
        .execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
             CREATE TABLE files (rel TEXT PRIMARY KEY, kind TEXT NOT NULL, dir INTEGER, name TEXT,
                                 size INTEGER NOT NULL, blake3 BLOB NOT NULL);
             BEGIN;",
        )
        .context("create the candidate's index")?;
    let mut add = |u: &Unpacked| -> Result<(), Refusal> {
        let (kind, dir, name) = match &u.kind {
            Kind::Listed => ("listed", None, None),
            Kind::Blob(b) => ("blob", None, Some(b.as_str())),
            Kind::BlobGz(b) => ("blob_gz", None, Some(b.as_str())),
            Kind::Segment(d, f) => ("segment", Some(*d), Some(f.as_str())),
            Kind::KeySetFile(d, f) => ("key_set_file", Some(*d), Some(f.as_str())),
        };
        let dir = dir.map(crate::util::sat_i64);
        index
            .execute(
                "INSERT INTO files(rel, kind, dir, name, size, blake3) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    u.rel,
                    kind,
                    dir,
                    name,
                    crate::util::sat_i64(u.size),
                    u.blake3.as_slice()
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    invalid(format!("data/{} is in the backup twice", u.rel))
                }
                e => Refusal::Other(e.into()),
            })?;
        Ok(())
    };
    let manifest = archive::unpack(archive_path, out, limits, room, &mut add)?;
    index
        .execute_batch("COMMIT; CREATE INDEX files_by_name ON files(kind, name, dir);")
        .context("index the candidate")?;
    let data = out.join(archive::DATA);

    // 2. The listed files.
    for f in &manifest.files {
        let got: Option<(i64, Vec<u8>)> = index
            .query_row(
                "SELECT size, blake3 FROM files WHERE rel = ?1 AND kind = 'listed'",
                [&f.path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match got {
            Some((size, b3)) if crate::util::nonneg(size) == f.size && hex::encode(&b3) == f.blake3 => {}
            Some(_) => return Err(invalid(format!("data/{} doesn't match the manifest", f.path))),
            None => return Err(invalid(format!("the backup has no data/{}", f.path))),
        }
    }
    let listed: i64 = index.query_row("SELECT count(*) FROM files WHERE kind = 'listed'", [], |r| {
        r.get(0)
    })?;
    if crate::util::nonneg(listed) != manifest.files.len() as u64 {
        return Err(invalid("the backup holds files its manifest doesn't list"));
    }

    // 3. core.db.
    let db = data.join("core.db");
    let c = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("open the backup's core.db")?;
    c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .context("open the backup's core.db defensively")?;
    c.execute_batch("PRAGMA trusted_schema = OFF")
        .context("open the backup's core.db defensively")?;
    let check: Vec<String> = {
        let mut st = c
            .prepare("PRAGMA integrity_check(20)")
            .map_err(|e| invalid(format!("the backup's core.db is damaged: {e}")))?;
        st.query_map([], |r| r.get(0))
            .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
            .map_err(|e| invalid(format!("the backup's core.db is damaged: {e}")))?
    };
    if check != ["ok"] {
        return Err(invalid(format!(
            "the backup's core.db is damaged: {}",
            check.join("; ")
        )));
    }
    same_schema(&c)?;
    index_rows(&c, index_path)?;

    // 4. The instance and its keys.
    let marker: crate::instance::Marker =
        serde_json::from_slice(&fs::read(data.join(crate::instance::MARKER))?)
            .map_err(|e| invalid(format!("the backup's marker is unreadable: {e}")))?;
    if marker.format < 1 || marker.instance_id.is_empty() || marker.instance_id != manifest.instance_id {
        return Err(invalid(
            "the backup's marker doesn't name the instance its manifest names",
        ));
    }
    let identity = crate::identity::Identity::load(&data.join(crate::identity::IDENTITY_DIR))
        .map_err(|e| invalid(format!("the backup's identity is unusable: {e:#}")))?;
    if identity.fingerprint != manifest.fingerprint {
        return Err(invalid("the backup's identity isn't the one its manifest names"));
    }
    let lanca = crate::lanca::LanCa::load(&data.join(crate::lanca::LANCA_DIR))
        .map_err(|e| invalid(format!("the backup's LAN CA is unusable: {e:#}")))?;
    let roots: Vec<String> = {
        let mut st = c.prepare("SELECT fingerprint FROM lanca_roots")?;
        st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
    };
    if lanca.fingerprint() != manifest.lanca_fingerprint {
        return Err(invalid("the backup's LAN CA isn't the one its manifest names"));
    }
    if !roots.is_empty() && roots != [lanca.fingerprint()] {
        return Err(invalid(
            "the backup's LAN CA files aren't the root its database holds",
        ));
    }
    let key = crate::config::SecretsKey::load(&data)
        .map_err(|e| invalid(format!("the backup's secrets.key is unusable: {e:#}")))?;
    {
        // At most what core stores for its longest value (a format byte, a 24-byte nonce, the
        // value and a 16-byte tag), checked before the value is read.
        let max = i64::try_from(crate::config::secrets::MAX_SECRET_LEN + 1 + 24 + 16).unwrap_or(i64::MAX);
        let mut st = c.prepare("SELECT name, length(value_enc), CASE WHEN length(value_enc) <= ?1 THEN value_enc END FROM secrets")?;
        let mut rows = st.query([max])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            let len: Option<i64> = r.get(1)?;
            if len.is_some_and(|n| n > max) {
                return Err(invalid(format!(
                    "the backup's secret {name} is larger than core stores one"
                )));
            }
            let stored: Vec<u8> = r.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default();
            crate::config::secrets::open(key.as_ref(), &name, &stored).map_err(|_| {
                invalid(format!(
                    "the backup's secret {name} doesn't open with its secrets.key: the key isn't the one the secrets were stored with"
                ))
            })?;
        }
    }

    // 5. The configuration.
    let model = crate::config::store::load_selected(&c, None, modules)
        .map_err(|e| invalid(format!("the backup's configuration doesn't load: {e:#}")))?;
    let problems: Vec<String> = crate::config::validate::model_issues(&model)
        .into_iter()
        .filter(|i| {
            i.severity == crate::config::validate::Severity::Error
                && (i.code.starts_with("unknown_") || i.code == "bad_config")
        })
        .map(|i| format!("{} {}: {}", i.entity, i.id, i.message))
        .collect();
    if !problems.is_empty() {
        return Err(invalid(format!(
            "this picket-core can't run the backup's configuration: {}",
            problems.into_iter().take(10).collect::<Vec<_>>().join("; ")
        )));
    }
    drop(c);
    // A single file from here: the start opens it in WAL mode.
    Ok(manifest)
}

/// The database's tables, indexes, triggers and views are exactly this release's.
fn same_schema(c: &Connection) -> Result<(), Refusal> {
    let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if v != i64::from(crate::db::schema::CORE.version) {
        return Err(invalid(format!(
            "the backup's core.db has schema version {v}; this picket-core restores version {} only",
            crate::db::schema::CORE.version
        )));
    }
    let mut want = Connection::open_in_memory().context("an in-memory database")?;
    crate::db::schema::create(&mut want, &crate::db::schema::CORE)?;
    let objects = |c: &Connection| -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
        let mut st = c.prepare(
            // SQLite's own objects only: in LIKE, `_` would match any character.
            "SELECT type, name, sql FROM sqlite_master WHERE lower(substr(name, 1, 7)) != 'sqlite_'
             ORDER BY type, name",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
    };
    if objects(c)? != objects(&want)? {
        return Err(invalid("the backup's core.db doesn't have this release's schema"));
    }
    Ok(())
}

/// Every file `core.db` names was unpacked with the size and hash its row records, and nothing
/// else was ([`archive::Kind`]).
fn index_rows(c: &Connection, index_path: &Path) -> Result<(), Refusal> {
    c.execute("ATTACH DATABASE ?1 AS idx", [index_path.to_string_lossy()])?;
    let first = |sql: &str| -> Result<Option<String>, Refusal> {
        let mut st = c.prepare(sql)?;
        let mut rows = st.query([])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get(0)?),
            None => None,
        })
    };
    // Each blob in one form at least (a feed file's gzip form is checked by its text), each form
    // the size the row records.
    if let Some(b) = first(
        "SELECT b.blake3 FROM blobs b
         WHERE NOT EXISTS (SELECT 1 FROM idx.files f WHERE f.kind IN ('blob', 'blob_gz') AND f.name = b.blake3)
            OR EXISTS (SELECT 1 FROM idx.files f WHERE f.kind IN ('blob', 'blob_gz') AND f.name = b.blake3
                       AND f.size != b.size)
         LIMIT 1",
    )? {
        return Err(invalid(format!("the backup lacks blob {b}, or holds it at another size")));
    }
    // A blob of any kind but a feed file's is kept as its plain file, which edges are served.
    if let Some(b) = first(
        "SELECT b.blake3 FROM blobs b
         WHERE b.kind NOT IN ('download', 'manual_file')
           AND NOT EXISTS (SELECT 1 FROM idx.files f WHERE f.kind = 'blob' AND f.name = b.blake3)
         LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup holds blob {b} only in its gzip form"
        )));
    }
    if let Some(f) = first(
        "SELECT f.rel FROM idx.files f LEFT JOIN blobs b ON b.blake3 = f.name
         WHERE f.kind IN ('blob', 'blob_gz') AND b.blake3 IS NULL LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup holds data/{f}, which its database doesn't name"
        )));
    }
    if let Some(s) = first(
        "SELECT s.dir || '/' || s.file FROM feed_segments s JOIN feed_store st ON st.dir = s.dir
         LEFT JOIN idx.files f ON f.kind = 'segment' AND f.dir = s.dir AND f.name = s.file
         WHERE st.damaged IS NULL AND (f.rel IS NULL OR f.size != s.bytes OR f.blake3 != s.blake3) LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup lacks feed segment {s}, or holds another file under its name"
        )));
    }
    if let Some(f) = first(
        "SELECT f.rel FROM idx.files f
         WHERE f.kind = 'segment' AND NOT EXISTS (
             SELECT 1 FROM feed_segments s JOIN feed_store st ON st.dir = s.dir
             WHERE s.dir = f.dir AND s.file = f.name AND st.damaged IS NULL) LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup holds data/{f}, which its database doesn't name"
        )));
    }
    // Key-set files: named in each row's JSON list.
    let mut named = std::collections::HashSet::new();
    {
        let mut st = c.prepare("SELECT dir, files_json FROM bundle_store WHERE damaged IS NULL")?;
        let mut rows = st.query([])?;
        let mut look = c.prepare(
            "SELECT size, blake3 FROM idx.files WHERE kind = 'key_set_file' AND dir = ?1 AND name = ?2",
        )?;
        while let Some(r) = rows.next()? {
            let dir: i64 = r.get(0)?;
            let files: Vec<crate::store::keys::FileRow> = serde_json::from_str(&r.get::<_, String>(1)?)
                .map_err(|e| invalid(format!("a bundle_store row of the backup is unreadable: {e}")))?;
            for f in files {
                let got: Option<(i64, Vec<u8>)> = look
                    .query_row(params![dir, f.file], |r| Ok((r.get(0)?, r.get(1)?)))
                    .ok();
                match got {
                    Some((size, b3))
                        if crate::util::nonneg(size) == f.bytes && hex::encode(&b3) == f.blake3 => {}
                    _ => {
                        return Err(invalid(format!(
                            "the backup lacks key-set file bundles/{dir}/{}, or holds another file under its name",
                            f.file
                        )));
                    }
                }
                named.insert((dir, f.file));
            }
        }
    }
    let mut st = c.prepare("SELECT dir, name, rel FROM idx.files WHERE kind = 'key_set_file'")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let key: (i64, String) = (r.get(0)?, r.get(1)?);
        if !named.contains(&key) {
            let rel: String = r.get(2)?;
            return Err(invalid(format!(
                "the backup holds data/{rel}, which its database doesn't name"
            )));
        }
    }
    drop(rows);
    drop(st);
    c.execute("DETACH DATABASE idx", [])?;
    Ok(())
}

impl From<rusqlite::Error> for Refusal {
    fn from(e: rusqlite::Error) -> Self {
        Refusal::Other(e.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every object but SQLite's own is compared: one whose name only looks like SQLite's (a
    /// trigger named `sqliteXtrigger`) is refused.
    #[test]
    fn an_extra_object_is_refused_whatever_its_name() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        same_schema(&c).unwrap();
        c.execute_batch("CREATE TRIGGER sqliteXtrigger AFTER INSERT ON ui_account BEGIN SELECT 1; END;")
            .unwrap();
        assert!(matches!(same_schema(&c), Err(Refusal::Invalid(_))));
    }
}
