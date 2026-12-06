//! Production compiler benchmark driver (`storage-bench prod-build`): drives the real
//! `picket_core::run::open_headless`, `IngestJob`, and `BuildJob` step-by-step against any
//! generated or HaGeZi workload, recording per-subphase timings, `StoreStats` deltas, memory/disk,
//! and full canonical key/tier/run + `answers_digest` parity verification between incremental and
//! full builds.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use picket_bundle::Head;
use picket_bundle::head::RICH;
use picket_bundle::rich::RichSegment;
use picket_bundle::value::Value as BundleValue;
use picket_core::blobs;
use picket_core::compiler::build::BuildJob;
use picket_core::config::Actor;
use picket_core::config::model::EntityKind;
use picket_core::config::store::Op;
use picket_core::db::Db;
use picket_core::feeds::JobGuard;
use picket_core::feeds::ingest::{DownloadInput, IngestJob, Work};
use picket_core::instance::{self, DataDirLock, InitOptions};
use picket_core::run::{StartOptions, open_headless_locked};
use picket_core::scheduler::{HeavyJob, Step};
use picket_core::state::SharedState;
use picket_core::store::stats::StoreStats;
use picket_rules::compile::Part;
use rusqlite::OptionalExtension;
use serde::Serialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::Args;
use crate::measure::{self, Phase, PhaseControl, TxnLog};
use crate::model::{BundleSpec, FeedFormat, run_time_us};
use crate::workload::{Workload, rev_path};

/// Where `prod-build` puts its Core instance inside `--dir`, the benchmark's scratch directory
/// ([`crate::scratch`]).
pub const CORE_DIR: &str = "core";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CanonicalDigest {
    pub head_id: String,
    pub answers_digest: String,
    pub keys_count: u64,
    pub keys_digest: String,
    pub runs_count: u64,
    pub runs_digest: String,
}

/// `prod-build`'s directories, locked.
pub struct ProdDir {
    /// `--dir`'s lock, held for the whole run: no other benchmark resets it meanwhile.
    pub scratch: DataDirLock,
    /// The Core instance's lock, for [`open_headless_locked`].
    pub core: DataDirLock,
}

/// Prepares `root` for a fresh `prod-build` run: locks it and checks it is the benchmark's,
/// empties it in place ([`crate::scratch::prepare`]), and initializes a Core instance in
/// [`CORE_DIR`] under that instance's own lock, returned so it goes into
/// [`open_headless_locked`] without a gap.
///
/// The benchmark's marker is in `root`, never in the instance's directory (which `init` wants
/// empty), so it stays there throughout: a reset or an `init` cut off part-way leaves a
/// directory the next run still recognizes as its own and cleans (#64).
pub fn prepare_prod_dir(root: &Path) -> Result<ProdDir> {
    let scratch = crate::scratch::prepare(root, crate::scratch::Open::Fresh)?;
    let data_dir = root.join(CORE_DIR);
    std::fs::create_dir(&data_dir).with_context(|| format!("create {}", data_dir.display()))?;
    let core = instance::lock_data_dir(&data_dir).map_err(|e| anyhow!("lock {}: {e}", data_dir.display()))?;
    instance::init_locked(
        &InitOptions {
            data_dir,
            ..InitOptions::default()
        },
        &core,
    )
    .map_err(|e| anyhow!("instance::init failed: {e}"))?;
    Ok(ProdDir { scratch, core })
}

/// Planned phase list for `prod-build`, truncated at `stop_after` when provided.
pub fn planned_phases(revs: usize, stop_after: Option<&str>) -> Result<Vec<String>> {
    let mut planned = vec!["import".to_string(), "build-fresh".to_string()];
    for rev in 1..=revs {
        planned.push(format!("update-{rev}"));
        planned.push(format!("build-{rev}"));
    }
    planned.push("build-full".to_string());
    if let Some(stop) = stop_after {
        let Some(pos) = planned.iter().position(|p| p == stop) else {
            bail!("unknown --stop-after phase {stop:?} (expected one of {planned:?})");
        };
        planned.truncate(pos + 1);
    }
    Ok(planned)
}

fn select_bundles(w: &Workload, filter: Option<&str>) -> Result<Vec<BundleSpec>> {
    let Some(raw) = filter else {
        return Ok(w.bundles.clone());
    };
    let mut selected = Vec::new();
    for name in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(spec) = w.bundles.iter().find(|b| b.id == name) else {
            let known: Vec<&str> = w.bundles.iter().map(|b| b.id.as_str()).collect();
            bail!("unknown bundle {name:?} in --bundles (available: {known:?})");
        };
        if !selected.iter().any(|b: &BundleSpec| b.id == spec.id) {
            selected.push(spec.clone());
        }
    }
    if selected.is_empty() {
        bail!("--bundles must name at least one bundle");
    }
    Ok(selected)
}

fn hash_and_gzip_source(
    src: &Path,
    dst: &Path,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
) -> Result<(String, u64)> {
    use std::io::Write;
    let mut input = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    let out = std::io::BufWriter::with_capacity(
        64 * 1024,
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .with_context(|| format!("create {}", dst.display()))?,
    );
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    let res = (|| -> Result<()> {
        loop {
            crate::progress::check_deadlines(phase_deadline, run_deadline)?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            enc.write_all(&buf[..n])?;
            size += u64::try_from(n)?;
        }
        let out = enc.finish()?;
        let f = out
            .into_inner()
            .map_err(|e| anyhow!("gzip flush: {}", e.into_error()))?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(dst);
        return Err(e);
    }
    Ok((hasher.finalize().to_hex().to_string(), size))
}

/// The digests [`canonical_rich_set`] keeps: 32 bytes per rule and per set, however large the
/// rules' JSON is and however many sets share a rule.
#[derive(Default)]
struct RichDigests {
    rules: HashMap<u32, [u8; 32]>,
    sets: HashMap<u32, [u8; 32]>,
}

/// Rich set `idx`'s canonical digest: the hash of its rules' sorted digests, each rule's the hash
/// of its JSON (explicit rewrite order fields included). Sorting makes it independent of the
/// `RichBuilder` rule ids a build happened to assign. Each rule is serialized and hashed once,
/// and each set digested once, for the whole walk (#64).
fn canonical_rich_set(rich: &RichSegment, cache: &mut RichDigests, idx: u32) -> Result<[u8; 32]> {
    if let Some(d) = cache.sets.get(&idx) {
        return Ok(*d);
    }
    if !rich.has_set(idx) {
        bail!("unknown rich set index {idx}");
    }
    let mut rules: Vec<[u8; 32]> = Vec::with_capacity(rich.set(idx).len());
    for &rid in rich.set(idx) {
        let d = match cache.rules.get(&rid) {
            Some(d) => *d,
            None => {
                let r = rich
                    .rule(rid)
                    .ok_or_else(|| anyhow!("rich set {idx} references unknown rule id {rid}"))?;
                let d = *blake3::hash(&serde_json::to_vec(&r.to_rich_rule())?).as_bytes();
                cache.rules.insert(rid, d);
                d
            }
        };
        rules.push(d);
    }
    rules.sort_unstable();
    let mut h = blake3::Hasher::new();
    h.update(&(rules.len() as u64).to_le_bytes());
    for d in &rules {
        h.update(d);
    }
    let d = *h.finalize().as_bytes();
    cache.sets.insert(idx, d);
    Ok(d)
}

/// Computes the full canonical digest of `bundle`'s committed head: every `(key, part, flags,
/// resolved rich set, tier)` from `KeySetView::walk("")`, every `(shard, first, last, flags,
/// resolved rich set)` from `KeySetView::all_runs()`, plus the head's `answers_digest`.
fn canonical_digest(
    state: &SharedState,
    bundle: &str,
    head_id: &str,
    run_deadline: Option<Instant>,
) -> Result<CanonicalDigest> {
    crate::progress::check_deadlines(None, run_deadline)?;
    let head_path = blobs::path(&state.data_dir, head_id)?;
    let head_bytes =
        std::fs::read(&head_path).with_context(|| format!("read head blob {head_id} for {bundle}"))?;
    let head = Head::from_bytes(&head_bytes).map_err(|e| anyhow!("parse head {head_id}: {e}"))?;
    let rich_id = head
        .segment(RICH)
        .ok_or_else(|| anyhow!("head {head_id} missing rich.json"))?;
    let rich_bytes = std::fs::read(blobs::path(&state.data_dir, rich_id)?)
        .with_context(|| format!("read rich blob {rich_id}"))?;
    let rich = RichSegment::from_bytes(&rich_bytes).map_err(|e| anyhow!("parse rich.json {rich_id}: {e}"))?;
    let mut rich_cache = RichDigests::default();

    let view = state.keys.registry().view(bundle);
    let mut kw = view
        .walk("")
        .map_err(|e| anyhow!("walk keyset for {bundle}: {e}"))?;
    let mut kh = blake3::Hasher::new();
    let mut keys_count = 0u64;
    while let Some((key, rec)) = kw.pull().map_err(|e| anyhow!("pull keyset for {bundle}: {e}"))? {
        keys_count += 1;
        if keys_count.is_multiple_of(8192) {
            crate::progress::check_deadlines(None, run_deadline)?;
        }
        kh.update(&(key.len() as u32).to_le_bytes());
        kh.update(key.as_bytes());
        let part_byte = match rec.part {
            Part::Hot => 0u8,
            Part::Cold => 1u8,
        };
        kh.update(&[part_byte]);
        let val = BundleValue::from_stored(rec.value);
        kh.update(&val.flags().bits().to_le_bytes());
        if let Some(ridx) = val.rich_idx() {
            kh.update(&[1]);
            kh.update(&canonical_rich_set(&rich, &mut rich_cache, ridx)?);
        } else {
            kh.update(&[0]);
        }
        match &rec.tier {
            Some(t) => {
                kh.update(&[1]);
                kh.update(&(t.len() as u32).to_le_bytes());
                kh.update(t.as_bytes());
            }
            None => {
                kh.update(&[0]);
            }
        }
    }

    let mut rw = view
        .all_runs()
        .map_err(|e| anyhow!("walk ip runs for {bundle}: {e}"))?;
    let mut rh = blake3::Hasher::new();
    let mut runs_count = 0u64;
    while let Some((shard, run)) = rw.pull().map_err(|e| anyhow!("pull ip run for {bundle}: {e}"))? {
        runs_count += 1;
        if runs_count.is_multiple_of(4096) {
            crate::progress::check_deadlines(None, run_deadline)?;
        }
        rh.update(&shard.code().to_le_bytes());
        rh.update(&run.first.to_be_bytes());
        rh.update(&run.last.to_be_bytes());
        rh.update(&run.value.flags().bits().to_le_bytes());
        if let Some(ridx) = run.value.rich_idx() {
            rh.update(&[1]);
            rh.update(&canonical_rich_set(&rich, &mut rich_cache, ridx)?);
        } else {
            rh.update(&[0]);
        }
    }

    Ok(CanonicalDigest {
        head_id: head_id.to_string(),
        answers_digest: head.answers_digest,
        keys_count,
        keys_digest: kh.finalize().to_hex().to_string(),
        runs_count,
        runs_digest: rh.finalize().to_hex().to_string(),
    })
}

async fn setup_entities(state: &SharedState, w: &Workload, bundles: &[BundleSpec]) -> Result<()> {
    for f in &w.feeds {
        let fmt = match f.spec.format {
            FeedFormat::Adblock => "adblock",
            FeedFormat::Hosts => "hosts",
            FeedFormat::Plain => "plain",
        };
        let mode = if f.spec.aggregate {
            json!({ "mode": "aggregate", "expire_after": "30d" })
        } else {
            json!({ "mode": "replace" })
        };
        let body = json!({
            "id": f.spec.id,
            "name": f.spec.id,
            "format": fmt,
            "modes": {
                "dns": mode,
                "ip": mode,
                "browser": { "mode": "drop" },
            },
            "update_gates": {
                "min_entries": null,
                "max_entries": null,
                "max_change_ratio": 1.0,
                "min_change_allowance": 1000000,
                "max_parse_error_ratio": 1.0,
                "reject_drop_ratio": null,
                "reject_drop_min_entries": 100000000,
            }
        });
        state
            .config
            .apply(EntityKind::Feed, Op::Create(body), Actor::cli(), None)
            .await
            .map_err(|e| anyhow!("create feed {}: {e}", f.spec.id))?;
    }
    for b in bundles {
        let feeds: Vec<Value> = b.feeds.iter().map(|f| json!({ "feed": f })).collect();
        let body = json!({
            "id": b.id,
            "name": b.id,
            "purpose": "block",
            "feeds": feeds,
            "max_shard_keys": b.max_shard_keys,
        });
        state
            .config
            .apply(EntityKind::Bundle, Op::Create(body), Actor::cli(), None)
            .await
            .map_err(|e| anyhow!("create bundle {}: {e}", b.id))?;
    }
    Ok(())
}

async fn ingest_one(
    state: &SharedState,
    feed_id: &str,
    path: &Path,
    rev: usize,
    run_seq: i64,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
) -> Result<Value> {
    let data_dir = state.data_dir.clone();
    let src = path.to_path_buf();
    let tmp_name = format!("prod-dl-{feed_id}-r{rev}-{run_seq}.gz");
    let (b3, size) = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
        let staging = data_dir.join("staging");
        std::fs::create_dir_all(&staging)?;
        let tmp = staging.join(tmp_name);
        let (b3, size) = hash_and_gzip_source(&src, &tmp, phase_deadline, run_deadline)?;
        if !blobs::has_text(&data_dir, &b3) {
            blobs::place_text(&data_dir, &b3, &tmp)?;
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok((b3, size))
    })
    .await
    .map_err(|e| anyhow!("gzip task join: {e}"))??;
    let b3_reg = b3.clone();
    let feed_gen = feed_id.to_string();
    let source_gen: Option<i64> = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            blobs::register(&tx, &b3_reg, blobs::kind::DOWNLOAD, size)?;
            let sgen: Option<i64> = tx
                .query_row(
                    "SELECT source_gen FROM feed_state WHERE feed_id = ?1",
                    [&feed_gen],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            tx.commit()?;
            Ok::<_, anyhow::Error>(sgen)
        })
        .await?;

    let ts = jiff::Timestamp::from_microsecond(run_time_us(run_seq))?;
    let input = DownloadInput {
        blob: b3,
        version: format!("r{rev}"),
        updated_at: ts,
        downloaded_at: ts,
        state: Value::Null,
        source_gen,
        trigger_cron: false,
    };
    let mut job = IngestJob::new(
        state.clone(),
        feed_id,
        Work::Download(input),
        JobGuard::new(state.clone(), feed_id),
    );
    let t = Instant::now();
    let mut steps = 0u64;
    while job.step().await? == Step::More {
        steps += 1;
        crate::progress::add_units(1);
        crate::progress::checkpoint()?;
    }
    let elapsed_ms = t.elapsed().as_millis() as u64;
    let feed = feed_id.to_string();
    let run_status: Option<(i64, String)> = state
        .db
        .read(move |c| {
            let mut st = c.prepare_cached(
                "SELECT id, status FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
            )?;
            let row = st.query_row([&feed], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            Ok::<_, anyhow::Error>(row)
        })
        .await?;
    let (run_id, status) = run_status.ok_or_else(|| anyhow!("ingest {feed_id}: no feed_runs row"))?;
    if status != "applied" && status != "accepted" {
        bail!("ingest {feed_id} r{rev} ended with status {status:?} (run {run_id})");
    }
    Ok(json!({
        "feed": feed_id,
        "rev": rev,
        "run_id": run_id,
        "status": status,
        "steps": steps,
        "elapsed_ms": elapsed_ms,
    }))
}

struct BuildOutcome {
    info: Value,
    head_id: String,
    mode: &'static str,
    delta_keys: u64,
}

async fn build_one(state: &SharedState, bundle_id: &str) -> Result<BuildOutcome> {
    let s0 = StoreStats::snapshot();
    let t_total = Instant::now();
    let mut job = BuildJob::new(state.clone(), bundle_id);
    let mut mode: Option<&'static str> = None;
    let mut subphases_us: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut subphase_steps: BTreeMap<&'static str, u64> = BTreeMap::new();
    loop {
        let ph = job.phase_name();
        let t = Instant::now();
        let step = job.step().await?;
        let us = t.elapsed().as_micros() as u64;
        *subphases_us.entry(ph).or_insert(0) += us;
        *subphase_steps.entry(ph).or_insert(0) += 1;
        if mode.is_none() {
            mode = job.mode_name();
        }
        crate::progress::add_units(1);
        if step == Step::Done {
            break;
        }
        crate::progress::checkpoint()?;
    }
    let elapsed_ms = t_total.elapsed().as_millis() as u64;
    let stats_delta = StoreStats::snapshot().since(s0);
    let b = bundle_id.to_string();
    let row = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(c, &b)?))
        .await?
        .ok_or_else(|| anyhow!("build {bundle_id}: missing bundle_builds row"))?;
    if row.status != "ok" {
        bail!("build {bundle_id} failed with status {:?}", row.status);
    }
    let head_id = row
        .head_id
        .ok_or_else(|| anyhow!("build {bundle_id}: missing head_id"))?;
    let mode_str = mode.unwrap_or("unknown");
    let stat_u64 = |k: &str| row.stats.as_ref().and_then(|v| v[k].as_u64()).unwrap_or(0);
    let delta_keys = stat_u64("keys_added")
        .saturating_add(stat_u64("keys_deleted"))
        .saturating_add(stat_u64("keys_changed"))
        .saturating_add(stat_u64("moves"));
    let subphases_ms: BTreeMap<&'static str, u64> =
        subphases_us.into_iter().map(|(k, us)| (k, us / 1000)).collect();
    let info = json!({
        "bundle": bundle_id,
        "mode": mode_str,
        "elapsed_ms": elapsed_ms,
        "head_id": head_id,
        "subphases_ms": subphases_ms,
        "subphase_steps": subphase_steps,
        "build_stats": row.stats,
        "store_stats": stats_delta,
    });
    Ok(BuildOutcome {
        info,
        head_id,
        mode: mode_str,
        delta_keys,
    })
}

/// A bundle's latest head and the mode of the build that published it.
#[derive(Clone, Debug, Serialize)]
struct BuiltHead {
    head_id: String,
    mode: &'static str,
}

/// The head `build-full` rebuilds in full and compares with, digested.
struct Baseline {
    /// The mode of the build that published it: only an `incremental` one makes the comparison
    /// an incremental-parity check. `build-fresh`'s head (no revision touched the bundle) is
    /// compared with a second full build instead (#64).
    mode: &'static str,
    digest: CanonicalDigest,
}

/// What `build-full` checks, by its baseline's mode.
fn parity_check(baseline_mode: &str) -> &'static str {
    match baseline_mode {
        "incremental" => "incremental_vs_full",
        "fresh" | "full" => "full_vs_full",
        _ => "unknown_vs_full",
    }
}

fn check_full_parity(
    bundle: &str,
    baseline: &Baseline,
    full: &CanonicalDigest,
    full_mode: &str,
    full_delta_keys: u64,
) -> (bool, Value) {
    let base = &baseline.digest;
    let digest_eq = base.keys_count == full.keys_count
        && base.keys_digest == full.keys_digest
        && base.runs_count == full.runs_count
        && base.runs_digest == full.runs_digest
        && base.answers_digest == full.answers_digest;
    let mode_ok = full_mode == "full";
    let delta_ok = full_delta_keys == 0;
    let matches = digest_eq && mode_ok && delta_ok;
    let payload = json!({
        "bundle": bundle,
        "check": parity_check(baseline.mode),
        "baseline_mode": baseline.mode,
        "mode": full_mode,
        "delta_keys": full_delta_keys,
        "matches": matches,
        "baseline": base,
        "full": full,
    });
    (matches, payload)
}

/// How often the DB probe writes.
const PROBE_EVERY: Duration = Duration::from_millis(20);

/// Times each Core write ([`picket_core::db::Db::time_writes`]) into `txns`: how long it held the
/// writer, as the other layouts time their transactions. The probe writes untimed: it is
/// measured as the probe.
fn txn_timer(txns: TxnLog) -> picket_core::db::WriteTimer {
    Arc::new(move |d| txns.record_elapsed(d))
}

/// Contention probe routed through Core's own serialized `Db` writer channel so it measures real
/// write-queue latency without opening an unsupported second SQLite writer connection against
/// Core's `BEGIN DEFERRED` transactions.
struct DbProbe {
    stop: CancellationToken,
    samples: Arc<Mutex<Vec<u64>>>,
    failed: Arc<AtomicU64>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl DbProbe {
    /// Starts probing. A phase starts it with its measured work, after the samplers' first
    /// reads, and stops it ([`Self::stop`]) the moment that work returns (#64).
    fn start(rt: &tokio::runtime::Runtime, db: Db, every: Duration) -> DbProbe {
        let stop = CancellationToken::new();
        let samples = Arc::new(Mutex::new(Vec::new()));
        let failed = Arc::new(AtomicU64::new(0));
        let (s, v, f) = (stop.clone(), samples.clone(), failed.clone());
        let handle = rt.spawn(async move {
            let mut n = 0i64;
            loop {
                tokio::select! {
                    biased;
                    () = s.cancelled() => break,
                    () = tokio::time::sleep(every) => {}
                }
                n += 1;
                let t = Instant::now();
                let val = n;
                match db
                    .write_untimed(move |c| {
                        c.execute("INSERT INTO probe(n) VALUES (?1)", [val])
                            .map_err(anyhow::Error::from)
                    })
                    .await
                {
                    Ok(_) => v.lock().unwrap().push(t.elapsed().as_micros() as u64),
                    Err(_) => {
                        f.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        DbProbe {
            stop,
            samples,
            failed,
            handle: Some(handle),
        }
    }

    /// Stops the probe's writes without waiting for it: a sleeping probe ends at once, one
    /// mid-write after that write. [`Self::finish`] collects them after.
    fn stop(&self) {
        self.stop.cancel();
    }

    fn finish(mut self, rt: &tokio::runtime::Runtime) -> (measure::Dist, u64) {
        self.stop.cancel();
        if let Some(h) = self.handle.take() {
            let _ = rt.block_on(h);
        }
        let mut v = std::mem::take(&mut *self.samples.lock().unwrap());
        (measure::dist(&mut v), self.failed.load(Ordering::Relaxed))
    }
}

impl Drop for DbProbe {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

struct ProdOpts {
    wdir: PathBuf,
    root: PathBuf,
    /// The Core instance in `root` ([`CORE_DIR`]): what the phases measure.
    data_dir: PathBuf,
    out: PathBuf,
    workload: Workload,
    selected_bundles: Vec<BundleSpec>,
    full_planned: Vec<String>,
    planned: Vec<String>,
    stopped_early: bool,
    phase_timeout: Option<Duration>,
    run_deadline: Option<Instant>,
    progress_every: Option<Duration>,
    probe_enabled: bool,
    allow_partial: bool,
}

fn parse_prod_opts(args: &Args) -> Result<ProdOpts> {
    let wdir = args.path("workload")?;
    let root = args.path("dir")?;
    let out = args.path("out")?;
    let workload = Workload::load(&wdir)?;
    let selected_bundles = select_bundles(&workload, args.opt("bundles"))?;
    let stop = args.opt("stop-after").map(str::to_string);
    let full_planned = planned_phases(workload.revisions.len(), None)?;
    let planned = planned_phases(workload.revisions.len(), stop.as_deref())?;
    let stopped_early = planned.len() < full_planned.len();
    let phase_timeout = crate::progress::validate_timeout(
        args.opt("phase-timeout-secs")
            .map(|v| v.parse::<u64>().context("--phase-timeout-secs"))
            .transpose()?
            .map(Duration::from_secs),
        "--phase-timeout-secs",
    )?;
    let run_deadline = args
        .opt("timeout-secs")
        .map(|v| v.parse::<u64>().context("--timeout-secs"))
        .transpose()?
        .map(|s| crate::progress::checked_deadline(Duration::from_secs(s), "--timeout-secs"))
        .transpose()?;
    let progress_every = args
        .opt("progress-secs")
        .map(|v| v.parse::<u64>().context("--progress-secs"))
        .transpose()?
        .filter(|&s| s > 0)
        .map(Duration::from_secs);
    Ok(ProdOpts {
        wdir,
        data_dir: root.join(CORE_DIR),
        root,
        out,
        workload,
        selected_bundles,
        full_planned,
        planned,
        stopped_early,
        phase_timeout,
        run_deadline,
        progress_every,
        probe_enabled: !args.flag("no-probe"),
        allow_partial: args.flag("allow-partial"),
    })
}

type BuildRecord = (String, String, &'static str, u64);

struct ProdRunner<'a> {
    opts: &'a ProdOpts,
    rt: &'a tokio::runtime::Runtime,
    state: &'a SharedState,
    txns: TxnLog,
    run_seq: i64,
    latest_heads: BTreeMap<String, BuiltHead>,
    full_parity: Option<Value>,
    /// The check that failed ([`parity_check`]), if one did.
    parity_failed: Option<&'static str>,
}

impl<'a> ProdRunner<'a> {
    fn make_ctrl(&self) -> PhaseControl {
        PhaseControl {
            probe: false,
            phase_deadline: self
                .opts
                .phase_timeout
                .and_then(|d| Instant::now().checked_add(d)),
            run_deadline: self.opts.run_deadline,
            progress_every: self.opts.progress_every,
            quiet: true,
        }
    }

    fn finish_probe(&self, db_probe: Option<DbProbe>, phase: &mut Phase) {
        if let Some(p) = db_probe {
            let (dist, failed) = p.finish(self.rt);
            phase.probe = dist;
            phase.probe_failed = failed;
        }
        if let Some(obj) = phase.detail.as_object_mut() {
            obj.insert("probe_enabled".to_string(), json!(self.opts.probe_enabled));
        }
    }

    fn run_ingest_phase(&mut self, ph_name: &str) -> Result<measure::ControlledOut<()>> {
        let rev: usize = if ph_name == "import" {
            0
        } else {
            ph_name
                .strip_prefix("update-")
                .ok_or_else(|| anyhow!("bad update phase {ph_name}"))?
                .parse()?
        };
        let feeds: Vec<_> = self
            .opts
            .workload
            .feeds
            .iter()
            .filter_map(|f| rev_path(&self.opts.wdir, f, rev).map(|p| (f.spec.id.clone(), p)))
            .collect();
        let ctrl = self.make_ctrl();
        let probe_enabled = self.opts.probe_enabled;
        let mut db_probe: Option<Option<DbProbe>> = None;
        let run_seq = &mut self.run_seq;
        let state = self.state;
        let rt = self.rt;
        let phase_deadline = ctrl.phase_deadline;
        let run_deadline = ctrl.run_deadline;
        // Accumulate committed feed ingests outside the fallible closure so a mid-phase timeout
        // still retains already-committed runs in the report.
        let mut items = Vec::new();
        let mut res =
            measure::phase_controlled(&self.opts.data_dir, None, &self.txns, ph_name, ctrl, || {
                // Started with the measured work, after the samplers' first reads (#64).
                let probe =
                    db_probe.insert(probe_enabled.then(|| DbProbe::start(rt, state.db.clone(), PROBE_EVERY)));
                let r = rt.block_on(async {
                    for (fid, path) in &feeds {
                        *run_seq += 1;
                        crate::progress::set_stage(format!("feed={fid}"), "steps");
                        crate::progress::checkpoint()?;
                        items.push(
                            ingest_one(state, fid, path, rev, *run_seq, phase_deadline, run_deadline).await?,
                        );
                    }
                    Ok(((), json!({ "feeds": feeds.len() })))
                });
                // Stopped the moment the work returns: no probe write lands in the teardown.
                if let Some(p) = probe {
                    p.stop();
                }
                r
            })?;
        if let Some(obj) = res.phase.detail.as_object_mut() {
            obj.entry("feeds".to_string())
                .or_insert_with(|| json!(feeds.len()));
            obj.insert("ingests".to_string(), json!(items));
        }
        self.finish_probe(db_probe.flatten(), &mut res.phase);
        self.check_post_teardown_deadline(&mut res);
        measure::print_phase(&res.phase);
        Ok(res)
    }

    fn target_bundles_for_phase(&self, ph_name: &str) -> Result<Vec<BundleSpec>> {
        if ph_name == "build-fresh" {
            return Ok(self.opts.selected_bundles.clone());
        }
        if ph_name == "build-full" {
            return Ok(self.opts.selected_bundles.iter().take(1).cloned().collect());
        }
        let rev: usize = ph_name
            .strip_prefix("build-")
            .ok_or_else(|| anyhow!("bad build phase {ph_name}"))?
            .parse()?;
        Ok(self
            .opts
            .selected_bundles
            .iter()
            .filter(|b| {
                self.opts
                    .workload
                    .feeds
                    .iter()
                    .any(|f| b.feeds.contains(&f.spec.id) && rev_path(&self.opts.wdir, f, rev).is_some())
            })
            .cloned()
            .collect())
    }

    fn prepare_full_parity(&self, target_bundles: &[BundleSpec]) -> Result<Option<Baseline>> {
        crate::progress::check_deadlines(None, self.opts.run_deadline)?;
        let Some(b) = target_bundles.first() else {
            return Ok(None);
        };
        let pre_full_digest = match self.latest_heads.get(&b.id) {
            Some(prev) => Some(Baseline {
                mode: prev.mode,
                digest: canonical_digest(self.state, &b.id, &prev.head_id, self.opts.run_deadline)?,
            }),
            None => None,
        };
        crate::progress::check_deadlines(None, self.opts.run_deadline)?;
        // Force `Mode::Full` by clearing the stored definition hash on `bundle_builds`.
        let bid = b.id.clone();
        self.rt.block_on(self.state.db.write(move |c| {
            c.execute(
                "UPDATE bundle_builds SET definition_hash = '' WHERE bundle_id = ?1",
                [&bid],
            )?;
            Ok::<_, anyhow::Error>(())
        }))?;
        Ok(pre_full_digest)
    }

    fn record_build_outcomes(
        &mut self,
        is_full: bool,
        baseline: Option<&Baseline>,
        outcomes: Vec<BuildRecord>,
    ) -> Result<()> {
        for (bid, head_id, mode, _) in &outcomes {
            self.latest_heads.insert(
                bid.clone(),
                BuiltHead {
                    head_id: head_id.clone(),
                    mode,
                },
            );
        }
        for (bid, head_id, mode, delta_keys) in outcomes {
            if is_full && let Some(base) = baseline {
                let dig = canonical_digest(self.state, &bid, &head_id, self.opts.run_deadline)?;
                let (matches, payload) = check_full_parity(&bid, base, &dig, mode, delta_keys);
                if !matches {
                    self.parity_failed = Some(parity_check(base.mode));
                    eprintln!(
                        "  [PARITY MISMATCH] bundle={bid} mode={mode} delta_keys={delta_keys}: {} baseline != full (baseline={:?}, full={dig:?})",
                        base.mode, base.digest
                    );
                }
                self.full_parity = Some(payload);
            }
        }
        Ok(())
    }

    fn make_timed_out_phase(&self, ph_name: &str, err: &anyhow::Error) -> measure::ControlledOut<()> {
        let disk_after = measure::disk(&self.opts.data_dir);
        let phase = Phase {
            name: ph_name.to_string(),
            status: "timed_out".to_string(),
            elapsed_ms: 0,
            written_bytes: 0,
            wchar_bytes: 0,
            peak_rss_bytes: measure::rss(),
            disk_after_total: measure::total(&disk_after),
            disk_after: disk_after.clone(),
            disk_peak_total: measure::total(&disk_after),
            disk_peak: disk_after,
            txn: measure::Dist::default(),
            probe: measure::Dist::default(),
            probe_failed: 0,
            detail: json!({
                "timeout_reason": format!("{err:#}"),
                "probe_enabled": self.opts.probe_enabled,
            }),
        };
        measure::print_phase(&phase);
        measure::ControlledOut {
            value: None,
            phase,
            timed_out: true,
        }
    }

    fn mark_parity_timeout(&self, res: &mut measure::ControlledOut<()>, err: &anyhow::Error) {
        res.timed_out = true;
        res.phase.status = "timed_out".to_string();
        if let Some(obj) = res.phase.detail.as_object_mut() {
            obj.insert("parity_timeout".to_string(), json!(format!("{err:#}")));
            obj.entry("timeout_reason".to_string())
                .or_insert_with(|| json!(format!("{err:#}")));
        }
    }

    fn check_post_teardown_deadline(&self, res: &mut measure::ControlledOut<()>) {
        if res.timed_out {
            return;
        }
        if let Err(err) = crate::progress::check_deadlines(None, self.opts.run_deadline) {
            res.timed_out = true;
            res.phase.status = "timed_out".to_string();
            if let Some(obj) = res.phase.detail.as_object_mut() {
                obj.insert("overrun".to_string(), json!(true));
                obj.entry("timeout_reason".to_string())
                    .or_insert_with(|| json!(format!("{err:#}")));
            }
        }
    }

    fn run_build_phase(&mut self, ph_name: &str) -> Result<measure::ControlledOut<()>> {
        let is_full = ph_name == "build-full";
        let target_bundles = self.target_bundles_for_phase(ph_name)?;
        // Compute the incremental canonical digest OUTSIDE the timed `phase_controlled` window
        // AND BEFORE starting the phase deadline so untimed parity cannot shrink `phase_timeout`.
        let pre_full_digest = if is_full {
            match self.prepare_full_parity(&target_bundles) {
                Ok(d) => d,
                Err(err) if crate::progress::is_timeout(&err) => {
                    return Ok(self.make_timed_out_phase(ph_name, &err));
                }
                Err(err) => return Err(err),
            }
        } else {
            None
        };
        let ctrl = self.make_ctrl();
        let probe_enabled = self.opts.probe_enabled;
        let mut db_probe: Option<Option<DbProbe>> = None;
        let state = self.state;
        let rt = self.rt;
        // Accumulate committed bundle heads and measurements outside the fallible closure so a
        // mid-phase timeout preserves every bundle that already committed.
        let mut per_bundle = Vec::new();
        let mut outcomes = Vec::new();
        let mut res =
            measure::phase_controlled(&self.opts.data_dir, None, &self.txns, ph_name, ctrl, || {
                // Started with the measured work, after the samplers' first reads (#64).
                let probe =
                    db_probe.insert(probe_enabled.then(|| DbProbe::start(rt, state.db.clone(), PROBE_EVERY)));
                let r = rt.block_on(async {
                    for b in &target_bundles {
                        crate::progress::set_stage(format!("bundle={}", b.id), "steps");
                        crate::progress::checkpoint()?;
                        let out = build_one(state, &b.id).await?;
                        per_bundle.push(out.info);
                        outcomes.push((b.id.clone(), out.head_id, out.mode, out.delta_keys));
                    }
                    Ok(((), json!({ "bundles": target_bundles.len() })))
                });
                // Stopped the moment the work returns: no probe write lands in the teardown.
                if let Some(p) = probe {
                    p.stop();
                }
                r
            })?;
        if let Some(obj) = res.phase.detail.as_object_mut() {
            obj.entry("bundles".to_string())
                .or_insert_with(|| json!(target_bundles.len()));
            obj.insert("per_bundle".to_string(), json!(per_bundle));
        }
        self.finish_probe(db_probe.flatten(), &mut res.phase);
        self.check_post_teardown_deadline(&mut res);
        if !outcomes.is_empty() {
            let parity_res = self.record_build_outcomes(is_full, pre_full_digest.as_ref(), outcomes);
            match parity_res {
                Ok(()) => {
                    if is_full
                        && let Err(err) = crate::progress::check_deadlines(None, self.opts.run_deadline)
                    {
                        self.mark_parity_timeout(&mut res, &err);
                    }
                }
                Err(err) if crate::progress::is_timeout(&err) => {
                    self.mark_parity_timeout(&mut res, &err);
                }
                Err(err) => return Err(err),
            }
        }
        measure::print_phase(&res.phase);
        Ok(res)
    }

    fn execute_all(&mut self) -> Result<(Vec<Phase>, Vec<String>, Option<String>)> {
        let mut phases = Vec::new();
        let mut completed_phases = Vec::new();
        let mut timed_out_phase = None;
        for ph_name in &self.opts.planned {
            let (phase, timed_out) = if ph_name == "import" || ph_name.starts_with("update-") {
                let res = self.run_ingest_phase(ph_name)?;
                (res.phase, res.timed_out)
            } else if ph_name == "build-fresh" || ph_name.starts_with("build-") {
                let res = self.run_build_phase(ph_name)?;
                (res.phase, res.timed_out)
            } else {
                continue;
            };
            phases.push(phase);
            if timed_out {
                timed_out_phase = Some(ph_name.clone());
                break;
            }
            completed_phases.push(ph_name.clone());
        }
        Ok((phases, completed_phases, timed_out_phase))
    }
}

pub fn run(args: &Args) -> Result<()> {
    // 1. Validate workload, bundle selection, and flags BEFORE touching `--dir`.
    let opts = parse_prod_opts(args)?;

    // 2. Safely prepare the scratch directory and the Core instance in it. `--dir` stays locked
    // until the run ends (`_scratch` drops after `state`).
    let ProdDir {
        scratch: _scratch,
        core: core_lock,
    } = prepare_prod_dir(&opts.root)?;

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let shutdown = CancellationToken::new();
    // Dropped on every way out of this function (an error included), closing the heavy lane
    // so a queued job's hold on the state does not keep the instance locked (#64).
    let state = rt
        .block_on(open_headless_locked(
            &opts.data_dir,
            shutdown.clone(),
            StartOptions {
                disk_watch: false,
                clock_synced: Some(true),
                ..StartOptions::default()
            },
            core_lock,
        ))
        .map_err(|e| anyhow!("open_headless_locked: {e}"))?;
    let txns = TxnLog::default();
    state.db.time_writes(Some(txn_timer(txns.clone())));
    if opts.probe_enabled {
        rt.block_on(state.db.write(|c| {
            c.execute_batch("CREATE TABLE IF NOT EXISTS probe (n INTEGER) STRICT;")?;
            Ok::<_, anyhow::Error>(())
        }))?;
    }
    state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    rt.block_on(setup_entities(&state, &opts.workload, &opts.selected_bundles))?;

    let total = Instant::now();
    eprintln!(
        "prod-build on {} ({} bundles, {})",
        opts.workload.name,
        opts.selected_bundles.len(),
        opts.root.display()
    );

    let mut runner = ProdRunner {
        opts: &opts,
        rt: &rt,
        state: &state,
        txns,
        run_seq: 0,
        latest_heads: BTreeMap::new(),
        full_parity: None,
        parity_failed: None,
    };
    let (phases, completed_phases, timed_out_phase) = runner.execute_all()?;
    let aborted = timed_out_phase.is_some();
    let omitted_phases: Vec<String> = opts
        .full_planned
        .iter()
        .filter(|p| !completed_phases.contains(p) && timed_out_phase.as_deref() != Some(p.as_str()))
        .cloned()
        .collect();
    let status = if aborted {
        "timed_out"
    } else if opts.stopped_early {
        "stopped_early"
    } else {
        "completed"
    };
    let report = json!({
        "kind": "prod-build",
        "workload": opts.workload.name,
        "workload_description": opts.workload.description,
        "source_bytes": opts.workload.source_bytes,
        "bundles": opts.selected_bundles.iter().map(|b| &b.id).collect::<Vec<_>>(),
        "status": status,
        "completed_phases": completed_phases,
        "timed_out_phase": timed_out_phase,
        "omitted_phases": omitted_phases,
        "probe_enabled": opts.probe_enabled,
        "host": measure::host(&opts.root),
        "total_ms": total.elapsed().as_millis() as u64,
        "phases": phases,
        "heads": runner.latest_heads,
        "full_parity": runner.full_parity,
    });
    if let Some(d) = opts.out.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&opts.out, serde_json::to_vec_pretty(&report)?)?;
    eprintln!(
        "prod-build: {status} in {:.1}s → {}",
        total.elapsed().as_secs_f64(),
        opts.out.display()
    );
    let parity_failed = runner.parity_failed;
    shutdown.cancel();
    drop(state);
    drop(rt);

    if let Some(check) = parity_failed {
        bail!("prod-build canonical parity check failed ({check})");
    }
    if aborted && !opts.allow_partial {
        bail!(
            "prod-build timed out in phase {}",
            timed_out_phase.as_deref().unwrap_or("?")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_prod_dir_protects_live_core_and_non_benchmark_dirs() {
        use crate::scratch::MARKER;
        // 1. Non-empty directory without the marker is refused and left intact.
        let non_empty = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-non-empty"));
        std::fs::create_dir_all(&non_empty).unwrap();
        let keep = non_empty.join("important.txt");
        std::fs::write(&keep, b"do-not-delete").unwrap();
        let err = prepare_prod_dir(&non_empty).err().unwrap();
        assert!(err.to_string().contains(MARKER), "{err}");
        assert_eq!(std::fs::read(&keep).unwrap(), b"do-not-delete");

        // 2. A live Core instance is explicitly refused.
        std::fs::write(non_empty.join(instance::MARKER), b"{}").unwrap();
        let err = prepare_prod_dir(&non_empty).err().unwrap();
        assert!(err.to_string().contains("live Core instance"), "{err}");
        assert_eq!(std::fs::read(&keep).unwrap(), b"do-not-delete");
        std::fs::remove_dir_all(&non_empty).unwrap();

        // 3. A missing directory becomes the benchmark's, with the instance in `core/`, and can
        // be prepared again.
        let fresh = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-fresh"));
        let dirs = prepare_prod_dir(&fresh).unwrap();
        assert!(std::fs::symlink_metadata(fresh.join(MARKER)).unwrap().is_file());
        assert!(
            std::fs::symlink_metadata(fresh.join(CORE_DIR).join(instance::MARKER))
                .unwrap()
                .is_file()
        );
        drop(dirs);
        drop(prepare_prod_dir(&fresh).unwrap());
        std::fs::remove_dir_all(&fresh).unwrap();
    }

    /// #64: a run stopped between the instance's marker and anything after it (or in the middle
    /// of the reset) leaves the benchmark's marker in place: the next run cleans and starts over
    /// instead of taking the directory for a live Core instance.
    #[test]
    fn prepare_prod_dir_recovers_an_interrupted_reset_or_init() {
        use crate::scratch::MARKER;
        let root = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-interrupted"));
        drop(prepare_prod_dir(&root).unwrap());
        // As an `init` cut off part-way leaves it: an init file, some of its databases.
        let core = root.join(CORE_DIR);
        std::fs::remove_dir_all(&core).unwrap();
        std::fs::create_dir(&core).unwrap();
        std::fs::write(core.join(instance::INIT_FILE), b"{}").unwrap();
        std::fs::write(core.join("core.db"), b"partial").unwrap();
        std::fs::write(root.join("stray.tmp"), b"x").unwrap();
        let dirs = prepare_prod_dir(&root).unwrap();
        assert!(std::fs::symlink_metadata(root.join(MARKER)).unwrap().is_file());
        assert!(std::fs::symlink_metadata(root.join("stray.tmp")).is_err());
        assert!(std::fs::symlink_metadata(core.join(instance::INIT_FILE)).is_err());
        assert!(instance::require_marker(&core).is_ok());
        drop(dirs);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// #64: the probe writes only while it runs, wakes at once when stopped, and its writes are
    /// not among the timed Core writes (`txn`).
    #[test]
    fn the_probe_stops_at_once_and_is_not_timed_as_a_core_write() {
        let tmp = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-probe"));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut opts = picket_core::db::DbOptions::core(&tmp);
        opts.path = tmp.join("probe.db");
        let db = Db::open(opts).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(db.write(|c| {
            c.execute_batch("CREATE TABLE probe (n INTEGER) STRICT;")?;
            Ok::<_, anyhow::Error>(())
        }))
        .unwrap();
        let txns = TxnLog::default();
        db.time_writes(Some(txn_timer(txns.clone())));
        let rows = || {
            rt.block_on(db.read(|c| {
                Ok::<i64, anyhow::Error>(c.query_row("SELECT count(*) FROM probe", [], |r| r.get(0))?)
            }))
            .unwrap()
        };

        // A long interval: a stop must not wait it out.
        let idle = DbProbe::start(&rt, db.clone(), Duration::from_secs(60));
        let t = Instant::now();
        idle.stop();
        let (dist, failed) = idle.finish(&rt);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert_eq!((dist.n, failed), (0, 0));

        let probe = DbProbe::start(&rt, db.clone(), Duration::from_millis(1));
        let until = Instant::now() + Duration::from_secs(30);
        while rows() < 5 {
            assert!(
                Instant::now() < until,
                "the probe wrote {} rows and failed {} writes in 30s",
                rows(),
                probe.failed.load(Ordering::Relaxed)
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        rt.block_on(db.write(|c| {
            c.execute("INSERT INTO probe(n) VALUES (-1)", [])?;
            Ok::<_, anyhow::Error>(())
        }))
        .unwrap();
        probe.stop();
        let (dist, failed) = probe.finish(&rt);
        assert_eq!(failed, 0);
        let after = rows();
        assert_eq!(
            after,
            i64::try_from(dist.n).unwrap() + 1,
            "every probe write was sampled"
        );
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(rows(), after, "no probe write after it stopped");
        assert_eq!(txns.take().len(), 1, "only the Core write was timed");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn planned_phases_truncates_at_stop_after() {
        let full = planned_phases(3, None).unwrap();
        assert_eq!(
            full,
            vec![
                "import",
                "build-fresh",
                "update-1",
                "build-1",
                "update-2",
                "build-2",
                "update-3",
                "build-3",
                "build-full"
            ]
        );
        let stopped = planned_phases(3, Some("build-1")).unwrap();
        assert_eq!(stopped, vec!["import", "build-fresh", "update-1", "build-1"]);
        assert!(planned_phases(3, Some("no-such-phase")).is_err());
    }

    #[test]
    fn prod_build_smoke_verifies_full_parity() {
        let _serial = crate::progress::test_serial_lock();
        let base = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-smoke"));
        let wl = base.join("workload");
        let dir = base.join("store");
        let out = base.join("report.json");
        crate::workload::generate(&wl, 4, 149, 1000).unwrap();

        let mut opts = HashMap::new();
        opts.insert("workload".into(), wl.display().to_string());
        opts.insert("dir".into(), dir.display().to_string());
        opts.insert("out".into(), out.display().to_string());
        opts.insert("bundles".into(), "all".into());
        let args = Args {
            cmd: "prod-build".into(),
            opts,
            flags: std::collections::HashSet::new(),
            rest: Vec::new(),
        };
        run(&args).unwrap();
        // Every lock is released once the run returns, the instance's included (#64): the
        // directory is prepared again at once.
        drop(prepare_prod_dir(&dir).unwrap());

        let report: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(report["status"], "completed");
        assert_eq!(report["full_parity"]["matches"], true);
        assert_eq!(report["full_parity"]["mode"], "full");
        assert_eq!(report["full_parity"]["check"], "incremental_vs_full");
        assert_eq!(report["full_parity"]["baseline_mode"], "incremental");
        assert_eq!(report["heads"]["all"]["mode"], "full");
        // Core's writes are timed (#64); the probe's own are not among them.
        let txns: u64 = report["phases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ph| ph["txn"]["n"].as_u64().unwrap())
            .sum();
        assert!(txns > 0, "no Core write was timed");
        assert_eq!(report["full_parity"]["delta_keys"], 0);
        for ph in report["phases"].as_array().unwrap() {
            assert_eq!(ph["probe_failed"], 0, "probe should never hit SQLITE_BUSY: {ph}");
            assert_eq!(
                ph["detail"]["probe_enabled"], true,
                "probe_enabled must reflect DbProbe: {ph}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_prod_dir_rejects_empty_path_and_active_lock() {
        // 1. Empty path must fail without touching or writing the marker in cwd.
        let err = prepare_prod_dir(Path::new("")).err().unwrap();
        assert!(err.to_string().contains("must not be empty"), "{err}");
        assert!(
            std::fs::symlink_metadata(crate::scratch::MARKER).is_err(),
            "empty --dir must never write the marker into the current working directory"
        );

        // 2. An active lock on the benchmark's directory prevents wiping any file.
        let active = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-active-lock"));
        let held = prepare_prod_dir(&active).unwrap();
        let kept = active.join("keep-while-running.dat");
        std::fs::write(&kept, b"live-instance-state").unwrap();
        let err = prepare_prod_dir(&active).err().unwrap();
        assert!(err.to_string().contains("lock"), "expected lock failure: {err}");
        assert_eq!(
            std::fs::read(&kept).unwrap(),
            b"live-instance-state",
            "active locked benchmark dir must not lose any files"
        );
        assert!(
            std::fs::symlink_metadata(active.join(CORE_DIR).join("core.db")).is_ok(),
            "core.db must survive refused concurrent prepare_prod_dir"
        );
        drop(held);
        let _ = std::fs::remove_dir_all(&active);
    }

    #[test]
    fn canonical_rich_set_is_intern_order_independent_and_rejects_unknown_idx() {
        use picket_bundle::rich::RichBuilder;
        use picket_rules::Flags;
        use picket_rules::rule::RichRule;

        let r_a = RichRule {
            flags: Flags::B_EXACT | Flags::B_SUBS,
            ..RichRule::default()
        };
        let r_b = RichRule {
            flags: Flags::IMP_A_EXACT,
            ..RichRule::default()
        };

        let mut b1 = RichBuilder::new();
        b1.rule(&r_a);
        b1.rule(&r_b);
        let s1 = b1.set(&[r_a.clone(), r_b.clone()]);
        let only_a = b1.set(std::slice::from_ref(&r_a));
        let seg1 = RichSegment::from_bytes(&b1.to_bytes().unwrap()).unwrap();

        let mut b2 = RichBuilder::new();
        // Opposite interning order assigns opposite rule IDs.
        b2.rule(&r_b);
        b2.rule(&r_a);
        let s2 = b2.set(&[r_b, r_a]);
        let seg2 = RichSegment::from_bytes(&b2.to_bytes().unwrap()).unwrap();

        let mut c1 = RichDigests::default();
        let mut c2 = RichDigests::default();
        assert_eq!(
            canonical_rich_set(&seg1, &mut c1, s1).unwrap(),
            canonical_rich_set(&seg2, &mut c2, s2).unwrap(),
            "canonical rich set digest must not depend on internal rule ID numbering"
        );
        assert!(
            canonical_rich_set(&seg1, &mut c1, 9999).is_err(),
            "unknown rich set index must error instead of resolving to []"
        );
        // A set sharing a rule reuses its digest: one fixed-size digest per rule and per set.
        assert_ne!(
            canonical_rich_set(&seg1, &mut c1, only_a).unwrap(),
            canonical_rich_set(&seg1, &mut c1, s1).unwrap()
        );
        assert_eq!((c1.rules.len(), c1.sets.len()), (2, 2));
    }

    #[test]
    fn check_full_parity_detects_digest_mode_and_delta_mismatches() {
        let base = CanonicalDigest {
            head_id: "h1".into(),
            answers_digest: "d1".into(),
            keys_count: 10,
            keys_digest: "k1".into(),
            runs_count: 2,
            runs_digest: "r1".into(),
        };
        let inc = Baseline {
            mode: "incremental",
            digest: base.clone(),
        };
        assert!(check_full_parity("all", &inc, &base, "full", 0).0);
        assert!(!check_full_parity("all", &inc, &base, "incremental", 0).0);
        assert!(!check_full_parity("all", &inc, &base, "full", 1).0);
        let mut diff = base.clone();
        diff.keys_digest = "k2".into();
        assert!(!check_full_parity("all", &inc, &diff, "full", 0).0);
        assert_eq!(
            check_full_parity("all", &inc, &base, "full", 0).1["check"],
            "incremental_vs_full"
        );
    }

    /// #64: a `build-full` whose baseline came from a full build (no revision touched the
    /// bundle, so its head is `build-fresh`'s) is never reported as incremental parity.
    #[test]
    fn a_full_baseline_is_not_reported_as_incremental_parity() {
        let digest = CanonicalDigest {
            head_id: "h1".into(),
            answers_digest: "d1".into(),
            keys_count: 1,
            keys_digest: "k1".into(),
            runs_count: 0,
            runs_digest: "r1".into(),
        };
        for mode in ["fresh", "full"] {
            let base = Baseline {
                mode,
                digest: digest.clone(),
            };
            let (matches, payload) = check_full_parity("all", &base, &digest, "full", 0);
            assert!(matches);
            assert_eq!(payload["check"], "full_vs_full");
            assert_eq!(payload["baseline_mode"], mode);
            assert!(payload.get("incremental").is_none(), "{payload}");
        }
    }
}
