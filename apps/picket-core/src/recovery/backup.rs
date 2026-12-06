//! Taking an instance backup (decision record 0240, What a backup holds): a snapshot of the
//! instance under `recovery/work/<id>`, then its archive ([`super::archive`]).
//!
//! **Consistency without stopping core.** `VACUUM INTO` copies `core.db` as one read
//! transaction sees it. Every other file the snapshot holds is named by a row of that copy and
//! never changes once named: a blob's name is its hash, and a feed segment or key-set file is
//! written whole and fsynced before the row naming it commits, and never written again (decision
//! records 0003, 0060). So a hard link to each named file, taken after the copy, has the bytes
//! the row describes, unless a later change has already removed the file (a newer publication,
//! blob retention). Then the snapshot is taken again ([`MAX_ATTEMPTS`]). The links cost no space
//! until core removes the originals; the archive is streamed from them and they go when it ends.
//!
//! The LAN CA's files are copied while the caller holds the rotation lock (a rotation's commit
//! and its files change together), and the managed web certificate's under its own lock.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use super::archive::{self, FileSum, Manifest, Source};
use super::ensure_private_dir;

/// Tables the snapshot holds empty: they follow the query logs and `metrics.db`, which a backup
/// leaves out (progress through hourly partitions by rowid, analysis waiting on records, metric
/// increments for `metrics.db`), and the browser lists, rebuilt at start. A recovered instance
/// starts with empty logs and metrics, as a new one does.
pub const CLEARED: &[&str] = &[
    "log_progress",
    "retro_progress",
    "retro_values",
    "trial_pending",
    "metric_outbox",
    "log_clamped",
    "dnssec_admitted",
    "cold_share_state",
    "activation_query_bounds",
    "activation_windows",
    "edge_events",
    "browser_lists",
    // A build's work table, emptied at start anyway: what it marks as pending goes below.
    "bundle_build_blobs",
];

/// Positions in the left-out logs that rows the snapshot keeps hold, reset in the snapshot: an
/// alert's evidence backfill (the partitions' rowids it still copies) and a running tier dry
/// run's place in the partitions it replays, which starts again.
const RESET: &[&str] = &[
    "UPDATE alert_evidence_rules SET backfill_json = NULL",
    "UPDATE tier_dry_runs SET progress_json = NULL WHERE status = 'running'",
];

/// What a backup leaves out, as the manifest says it.
pub const EXCLUDED: &[&str] = &[
    "query logs (logs/) and the progress of the work that reads them",
    "metrics (metrics.db)",
    "browser lists (lists/), rebuilt at start",
    "temporary and staged files (tmp/, staging/) and earlier recoveries (recovery/)",
    "the first admin password file (initial-password)",
];

/// Snapshots taken before giving up when files keep going away under them.
pub const MAX_ATTEMPTS: u32 = 5;

/// Where a snapshot reads the instance.
#[derive(Clone)]
pub struct Origin {
    pub data_dir: PathBuf,
    /// The directory `feeds/` and `bundles/` are under (the data directory, but for tests'
    /// fault-injecting stores).
    pub store_root: PathBuf,
    /// The running core, whose web-certificate lock is held while the managed web
    /// certificate's files are copied (`None` offline).
    pub core: Option<crate::state::SharedState>,
}

/// A snapshot under `recovery/work/<id>`: removed when dropped.
pub struct Snapshot {
    pub dir: PathBuf,
    pub manifest: Manifest,
    pub sources: Vec<Source>,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Err(e) = super::remove_any(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %format!("{e:#}"), "cannot remove a backup's snapshot");
        }
    }
}

impl Snapshot {
    /// The archive's bytes, written to `out`: the compressed size.
    pub fn write<W: std::io::Write>(&self, out: W) -> Result<u64> {
        archive::compress(&self.manifest, self.sources.clone(), out)
    }

    /// The bytes the snapshot added to the data disk (its copy of `core.db`; the links share
    /// their files).
    pub fn copied_bytes(&self) -> u64 {
        self.sources
            .iter()
            .find(|s| s.rel == "core.db")
            .map_or(0, |s| s.size)
    }
}

/// A file a snapshot row names went away before it was linked: take the snapshot again.
#[derive(Debug, thiserror::Error)]
#[error("{0} went away while the backup was taken")]
struct Gone(String);

/// Takes a snapshot of the instance at `from` (module docs), trying again while named files go
/// away under it.
pub fn snapshot(from: &Origin) -> Result<Snapshot> {
    let mut last = None;
    for _ in 0..MAX_ATTEMPTS {
        match snapshot_once(from) {
            Ok(s) => return Ok(s),
            Err(e) if e.downcast_ref::<Gone>().is_some() => {
                tracing::info!(error = %format!("{e:#}"), "a file of the backup's snapshot went away; taking it again");
                last = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last
        .unwrap_or_else(|| anyhow!("no attempt"))
        .context("the instance kept changing while the backup was taken; try again"))
}

fn snapshot_once(from: &Origin) -> Result<Snapshot> {
    let id = format!("b-{}", crate::util::random_hex(8));
    let dir = super::work_dir(&from.data_dir).join(&id);
    let data = dir.join(archive::DATA);
    ensure_private_dir(&data)?;
    // From here the directory goes with the snapshot, also on an error.
    let mut snap = Snapshot {
        dir,
        manifest: Manifest::default(),
        sources: Vec::new(),
    };
    let db = data.join("core.db");
    {
        let opts = crate::db::DbOptions::core(&from.data_dir);
        let c = crate::db::open_connection(&opts, 2048)?;
        c.execute("VACUUM INTO ?1", [db.to_string_lossy()])
            .context("snapshot core.db")?;
    }
    let (blob_files, mut links) = named_files(&db, &from.store_root)?;
    // Each file as a recovery bounds it (`archive::Sized`): a blob's gzip form also at its
    // text's size (the row's `size`).
    let mut sized: Vec<archive::Sized> = links.iter().map(|l| archive::Sized::plain(&l.0, l.2)).collect();
    // A blob is in the store as its plain file, a feed file's gzip form, or both (`blobs`
    // module docs): each form that is there goes, and one must be.
    for (b3, text) in blob_files {
        for form in blob_forms(&from.data_dir, &b3)? {
            let text = form.0.ends_with(".gz").then_some(text);
            sized.push(archive::Sized {
                rel: form.0.clone(),
                size: form.2,
                text,
            });
            links.push(form);
        }
    }
    linkable(&sized, &archive::Limits::default())?;
    let (mut blobs, mut segments, mut key_files) = (0u64, 0u64, 0u64);
    for (rel, src, size) in links {
        let dst = data.join(&rel);
        if let Some(p) = dst.parent() {
            ensure_private_dir(p)?;
        }
        link_or_copy(&src, &dst, &rel)?;
        let got = fs::metadata(&dst)?.len();
        if got != size {
            return Err(anyhow!("{rel} is {got} bytes; its row says {size}"));
        }
        match rel.split('/').next() {
            Some("blobs") => blobs += 1,
            Some("feeds") => segments += 1,
            _ => key_files += 1,
        }
        snap.sources.push(Source { rel, path: dst, size });
    }
    // The listed files: the marker and the key material.
    let mut listed = vec!["core.db".to_string()];
    for rel in archive::REQUIRED.iter().filter(|r| **r != "core.db") {
        copy_file(&from.data_dir, &data, rel)?;
        listed.push((*rel).to_string());
    }
    {
        let _web = from.core.as_ref().map(|s| s.lanca_rt.web_cert_lock());
        for rel in archive::OPTIONAL {
            match fs::symlink_metadata(from.data_dir.join(rel)) {
                Ok(m) if m.is_file() => {
                    copy_file(&from.data_dir, &data, rel)?;
                    listed.push((*rel).to_string());
                }
                _ => {}
            }
        }
    }
    let mut files = Vec::new();
    for rel in &listed {
        let p = data.join(rel);
        let (size, blake3) = hash_file(&p)?;
        files.push(FileSum {
            path: rel.clone(),
            size,
            blake3,
        });
        snap.sources.push(Source {
            rel: rel.clone(),
            path: p,
            size,
        });
    }
    sized.extend(files.iter().map(|f| archive::Sized::plain(&f.path, f.size)));
    // Never a backup this release would refuse to recover by its bounds.
    archive::within_limits(&sized, &archive::Limits::default())?;
    let marker: crate::instance::Marker =
        serde_json::from_slice(&fs::read(data.join(crate::instance::MARKER))?)
            .context("the marker is unreadable")?;
    let fingerprint = crate::identity::fingerprint_from_cert_file(&data.join(crate::identity::IDENTITY_DIR))?;
    let lanca = crate::lanca::LanCa::load(&data.join(crate::lanca::LANCA_DIR))?;
    same_lanca_root(&data.join("core.db"), &lanca.fingerprint())?;
    snap.manifest = Manifest {
        format: archive::FORMAT.into(),
        format_version: archive::FORMAT_VERSION,
        created_at: crate::util::now_ts(),
        core_version: picket_api::release_version().into(),
        core_schema: crate::db::schema::CORE.version,
        instance_id: marker.instance_id,
        fingerprint,
        lanca_fingerprint: lanca.fingerprint(),
        entries: snap.sources.len() as u64,
        bytes: snap.sources.iter().map(|s| s.size).sum(),
        blobs,
        feed_segments: segments,
        key_set_files: key_files,
        files,
        excluded: EXCLUDED.iter().map(|s| (*s).to_string()).collect(),
    };
    Ok(snap)
}

/// Refuses, before anything is linked, files a recovery would refuse (`archive::within_limits`),
/// with every listed file counted too (the optional ones as if there).
fn linkable(sized: &[archive::Sized], limits: &archive::Limits) -> Result<()> {
    let n = (sized.len() + archive::REQUIRED.len() + archive::OPTIONAL.len()) as u64;
    if n >= limits.entries {
        return Err(anyhow!(
            "the instance holds at least {n} files; a backup holds at most {}",
            limits.entries.saturating_sub(1)
        ));
    }
    archive::within_limits(sized, limits)
}

/// The LAN CA files are the root the snapshot's database holds (none before core's first start).
/// Online, the rotation lock keeps them together; offline, a core stopped during a rotation left
/// them apart until its next start finishes it.
fn same_lanca_root(db: &Path, fingerprint: &str) -> Result<()> {
    let c = rusqlite::Connection::open(db)?;
    let roots = c
        .prepare("SELECT fingerprint FROM lanca_roots")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    if !roots.is_empty() && roots != [fingerprint] {
        return Err(anyhow!(
            "the LAN CA files aren't the root core.db holds, as after a stop during a LAN CA \
             rotation: start core once, so it finishes the rotation, then back up again"
        ));
    }
    Ok(())
}

/// A file the snapshot names: its path in the backup, where it is, and the size its row records.
type Link = (String, PathBuf, u64);

/// A blob the snapshot names: its hash and its row's size (a feed file's text's).
type BlobRow = (String, u64);

/// Clears the snapshot's progress tables ([`CLEARED`], [`RESET`]) and reads what it names: its blobs, and
/// the files of its feed and key-set stores that aren't damaged.
fn named_files(db: &Path, store_root: &Path) -> Result<(Vec<BlobRow>, Vec<Link>)> {
    let c = rusqlite::Connection::open(db)?;
    for t in CLEARED {
        c.execute(&format!("DELETE FROM \"{t}\""), [])
            .with_context(|| format!("clear {t} in the snapshot"))?;
    }
    for sql in RESET {
        c.execute(sql, [])
            .with_context(|| format!("reset in the snapshot: {sql}"))?;
    }
    // Blobs no row names: a build's pending ones (registered before their files are written, so
    // a file may not be there yet) and what retention would collect. A recovered instance needs
    // none of them.
    c.execute(
        &format!(
            "DELETE FROM blobs WHERE blake3 IN (SELECT b.blake3 FROM blobs b WHERE {})",
            crate::blobs::unreferenced_sql("b")
        ),
        [],
    )
    .context("drop the blobs nothing names from the snapshot")?;
    // One file, no journal beside it.
    c.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    // An instance with more files than a backup holds is refused before any is listed: each row
    // names at least one file (a blob up to two, its plain and gzip forms), so the lists are
    // within twice the bound, and `linkable` counts every file before any is linked.
    let files: i64 = c.query_row(
        "SELECT (SELECT count(*) FROM blobs)
              + (SELECT count(*) FROM feed_segments s JOIN feed_store f ON f.dir = s.dir WHERE f.damaged IS NULL)
              + (SELECT coalesce(sum(json_array_length(files_json)), 0) FROM bundle_store WHERE damaged IS NULL)",
        [],
        |r| r.get(0),
    )?;
    let most = archive::Limits::default().entries;
    if crate::util::nonneg(files) >= most {
        return Err(anyhow!(
            "the instance holds {files} files; a backup holds at most {}",
            most.saturating_sub(1)
        ));
    }
    let blobs = c
        .prepare("SELECT blake3, size FROM blobs")?
        .query_map([], |r| Ok((r.get(0)?, crate::util::nonneg(r.get(1)?))))?
        .collect::<rusqlite::Result<Vec<BlobRow>>>()?;
    // A damaged store's files may be missing: its row makes the recovered instance rebuild
    // it, as this one does.
    let mut links = c
        .prepare(
            "SELECT s.dir, s.file, s.bytes FROM feed_segments s JOIN feed_store f ON f.dir = s.dir
             WHERE f.damaged IS NULL",
        )?
        .query_map([], |r| {
            let rel = format!("feeds/{}/{}", r.get::<_, i64>(0)?, r.get::<_, String>(1)?);
            Ok((rel.clone(), store_root.join(&rel), crate::util::nonneg(r.get(2)?)))
        })?
        .collect::<rusqlite::Result<Vec<Link>>>()?;
    let mut st = c.prepare("SELECT dir, files_json FROM bundle_store WHERE damaged IS NULL")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let dir: i64 = r.get(0)?;
        let files: Vec<crate::store::keys::FileRow> =
            serde_json::from_str(&r.get::<_, String>(1)?).context("a bundle_store row's files")?;
        for f in files {
            let rel = format!("bundles/{dir}/{}", f.file);
            links.push((rel.clone(), store_root.join(&rel), f.bytes));
        }
    }
    Ok((blobs, links))
}

/// The forms of blob `b3` in the store: its plain file, its gzip form, or both; at least one.
fn blob_forms(data_dir: &Path, b3: &str) -> Result<Vec<Link>> {
    let rel = format!("{}/{}/{b3}", crate::blobs::BLOBS_DIR, b3.get(..2).unwrap_or("xx"));
    let mut found = Vec::new();
    for (rel, p) in [
        (rel.clone(), crate::blobs::path(data_dir, b3)?),
        (format!("{rel}.gz"), crate::blobs::gz_path(data_dir, b3)?),
    ] {
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => found.push((rel, p, m.len())),
            Ok(_) => return Err(anyhow!("{} isn't a file", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
        }
    }
    if found.is_empty() {
        return Err(Gone(rel).into());
    }
    Ok(found)
}

/// Links `src` into the snapshot (a copy on another file system, or where links aren't
/// allowed); a file that has gone is [`Gone`].
fn link_or_copy(src: &Path, dst: &Path, rel: &str) -> Result<()> {
    match fs::hard_link(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Gone(rel.to_string()).into()),
        // Another file system (tests' stores) or no links allowed: a copy.
        Err(_) => match fs::copy(src, dst) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Gone(rel.to_string()).into()),
            Err(e) => Err(e).with_context(|| format!("copy {}", src.display())),
        },
    }
}

fn copy_file(from: &Path, to: &Path, rel: &str) -> Result<()> {
    let dst = to.join(rel);
    if let Some(p) = dst.parent() {
        ensure_private_dir(p)?;
    }
    fs::copy(from.join(rel), &dst).with_context(|| format!("copy {rel}"))?;
    Ok(())
}

/// A file's size and BLAKE3 (hex).
pub fn hash_file(p: &Path) -> Result<(u64, String)> {
    let mut h = blake3::Hasher::new();
    let f = fs::File::open(p).with_context(|| format!("open {}", p.display()))?;
    let n = std::io::copy(&mut std::io::BufReader::with_capacity(256 * 1024, f), &mut h)?;
    Ok((n, h.finalize().to_hex().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each form of a blob counts, with the listed files always there: an instance at the
    /// bound is refused before anything is linked.
    #[test]
    fn every_blob_form_counts_before_anything_is_linked() {
        let sized: Vec<archive::Sized> = (0..3)
            .flat_map(|i| {
                let rel = format!("blobs/aa/{i:064x}");
                [
                    archive::Sized::plain(&rel, 10),
                    archive::Sized {
                        rel: format!("{rel}.gz"),
                        size: 5,
                        text: Some(10),
                    },
                ]
            })
            .collect();
        let at = (sized.len() + archive::REQUIRED.len() + archive::OPTIONAL.len()) as u64;
        let limits = |entries| archive::Limits {
            entries,
            ..archive::Limits::default()
        };
        let e = linkable(&sized, &limits(at)).unwrap_err();
        assert!(e.to_string().contains(&format!("at least {at} files")), "{e:#}");
        linkable(&sized, &limits(at + 1)).unwrap();
    }
}
