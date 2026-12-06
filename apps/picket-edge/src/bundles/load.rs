//! Building one part of a bundle head off the hot path (bundles.md §6 "Loading", "Overlay per
//! shard"; §7 "Distribution"): fetch what the edge lacks, verify it, and build the part in a
//! blocking thread.
//!
//! Per shard (hot, cold or IP): if the edge holds that base and the deltas it has applied start
//! the head's chain, only the rest of the chain is fetched and applied on top of the part it
//! holds; otherwise the head's base plus its whole chain. A part whose base and chain are the
//! head's is moved to the head as it is (`in_head`). The set checksum is checked after the chain
//! ([`picket_bundle::reader::LoadError::NeedBase`] on a mismatch: the base is fetched).
//!
//! **RAM** (edge.md §17; #153 §5.3): every object is capped by the edge's budgets and by what the
//! step's [`Allowance`] has left before it is fetched ([`store::Caps`]), and every part is built
//! within the allowance: the files it reads, the deltas it decodes, its staged changes and
//! overlay rebuild are charged as they are allocated, so a head that understates its parts fails
//! with `verify` before the peak passes the budget. A built part over its head's `ram` by more than
//! [`picket_bundle::alloc::tolerance`] fails with `verify` too. A chain streams to disk and is
//! applied one delta at a time, one overlay rebuild per run, a run closing once its deltas list
//! [`CHAIN_RUN`] decompressed bytes (an edge that keeps no files holds a run's files in memory). Each delta is read within
//! its head's listing (`size`, `raw`, `ops`, `seq`): one whose compressed or decompressed size
//! passes [`store::Caps::delta`] is refused before it is fetched, and its decoded ops are refused
//! before they are allocated when they would pass what the allowance has left. A manifest must be
//! for the shard and part the head names it for. A shard falling back to its base after a chain fails re-checks the allowance for
//! the whole base before it fetches anything.

use std::sync::Arc;

use crate::desired::Desired;
use picket_api::edge_api::keys;
use picket_bundle::alloc::{Allowance, Held, tolerance};
use picket_bundle::delta::{DeltaInput, DeltaSource};
use picket_bundle::head::{
    COLD_BF8, COLD_IDX, COLD_PAGES, DOMAINS_BF8, DOMAINS_FST, DeltaRef, Head, IpShardRef, Manifest, PATTERNS,
    RICH, ShardRef,
};
use picket_bundle::matcher::{Bundle, Cold, ColdPart, LoadedParts};
use picket_bundle::overrides::{OVERRIDES, OverridesPart, OverridesRef};
use picket_bundle::page::{PAGE_SIZE, PageReader};
use picket_bundle::reader::{
    ColdBaseBlobs, ColdShard, HotBaseBlobs, HotShard, IpShard, LoadError, PatternsPart,
    load_rich_within_cached,
};
use picket_bundle::rich::RichSegment;

use super::pages::Owner;
use super::store::{self, Caps, MAX_MANIFEST, StepError, Tree};
use super::{BundleManager, FitCandidate, ServingPeak};
use crate::edge::Edge;

/// The deltas fetched and applied together (one overlay rebuild per run), by the decompressed
/// bytes their head lists (`raw`): a run closes once its deltas list this many, so a delta bigger
/// than this is a run of its own. Core's `scratch` hints count the files of a run by the same
/// figure ([`picket_bundle::alloc::CHAIN_RUN`], [`picket_bundle::alloc::run_files_bytes`]).
pub const CHAIN_RUN: usize = 4 << 20;
const _: () = assert!(CHAIN_RUN as u64 == picket_bundle::alloc::CHAIN_RUN);

/// A parsed head and its id.
#[derive(Debug)]
pub struct HeadInfo {
    pub id: Arc<str>,
    pub head: Head,
    /// The size of the head file it was parsed from (what the head cache counts).
    pub bytes: usize,
}

fn load_err(stage: &'static str, what: &str, e: LoadError) -> StepError {
    match e {
        // Core sent a file that doesn't verify or parse: retried (core may serve a good copy).
        // A build past the step's allowance is a head understating its parts (#153 §5.3).
        LoadError::Head(_)
        | LoadError::Fst(_)
        | LoadError::Filter(_)
        | LoadError::Ips(_)
        | LoadError::Overrides(_)
        | LoadError::Allowance(_)
        | LoadError::Delta(picket_bundle::delta::DeltaError::OverAllowance(_)) => {
            StepError::retry("verify", format!("{what}: {e}"))
        }
        other => StepError::retry(stage, format!("{what}: {other}")),
    }
}

/// True for a build stopped at the step's allowance: by a charge, or by a delta's decoded ops
/// refused before they were reserved.
fn over_allowance(e: &LoadError) -> bool {
    matches!(
        e,
        LoadError::Allowance(_) | LoadError::Delta(picket_bundle::delta::DeltaError::OverAllowance(_))
    )
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, StepError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| StepError::retry("load", crate::diag::cap(e)))
}

/// What a loader needs for one bundle head.
pub struct Loader<'a> {
    pub edge: &'a Edge,
    pub mgr: &'a BundleManager,
    pub bundle: &'a str,
    pub head: &'a HeadInfo,
    /// The largest objects this edge reads into memory.
    pub caps: Caps,
    /// What the step may still allocate (#153 §5.3).
    pub allowance: Allowance,
}

/// A delta's bytes, charged to the step's allowance while they are held, with the reference its
/// head lists it by (read within it).
struct Charged {
    bytes: Vec<u8>,
    listed: DeltaRef,
    _held: Held,
}

impl DeltaSource for Charged {
    fn input(&self) -> DeltaInput<'_> {
        DeltaInput::listed(&self.bytes, &self.listed)
    }
}

/// One delta of a run: where it is, the reference its head lists it by, the most it may read,
/// and, for one fetched into memory (an edge that keeps no files), the charge its bytes have held
/// since the fetch.
type RunItem = (store::Local, DeltaRef, u64, Option<Held>);

/// A run of a chain's deltas, read one at a time (blocking), each verified and charged while it
/// is held: one already in memory keeps the charge its fetch took, one on disk is charged as it
/// is read.
fn read_run(run: Vec<RunItem>, allowance: Allowance) -> impl Iterator<Item = Result<Charged, LoadError>> {
    run.into_iter().map(move |(local, listed, max, fetched)| {
        let held = match fetched {
            Some(h) => h,
            None => allowance.hold(max, "a delta file")?,
        };
        let bytes = store::read_verified(local, &listed.blake3, max).map_err(LoadError::Mismatch)?;
        Ok(Charged {
            bytes,
            listed,
            _held: held,
        })
    })
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Refuses a built part holding more than its head's `ram` claims, past the verify tolerance
/// (#153 §5.3).
pub fn check_ram(what: &str, held: usize, ram: u64) -> Result<(), StepError> {
    let held = u64::try_from(held).unwrap_or(u64::MAX);
    if held > ram.saturating_add(tolerance(ram)) {
        return Err(StepError::retry(
            "verify",
            format!("{what} holds {held} bytes; its head claims {ram}"),
        ));
    }
    Ok(())
}

/// Checks a shard manifest is for the slot the head names it in.
fn check_manifest(
    m: &Manifest,
    part: picket_bundle::head::PartKind,
    shard: u32,
    what: &str,
) -> Result<(), StepError> {
    if m.part != part || m.shard != shard {
        return Err(StepError::retry(
            "verify",
            format!("{what}: the manifest is for {:?} shard {}", m.part, m.shard),
        ));
    }
    Ok(())
}

impl Loader<'_> {
    /// Charges `bytes` for `what` until the guard drops.
    fn hold(&self, bytes: u64, what: &str) -> Result<Held, StepError> {
        self.allowance
            .hold(bytes, what)
            .map_err(|e| StepError::retry("verify", e.to_string()))
    }

    /// The most a fetch may read: `max`, within what the allowance has left (#153 §5.3).
    fn bound(&self, max: u64, what: &str) -> Result<u64, StepError> {
        let left = self.allowance.remaining();
        if max > left && max != MAX_MANIFEST {
            return Err(StepError::retry(
                "verify",
                format!(
                    "{what} needs {max} bytes, past the {} left of this step's allowance",
                    left
                ),
            ));
        }
        Ok(max.min(left))
    }

    /// At most `max`, within what the allowance has left: the cap of a fetch nothing reserved
    /// for ahead.
    fn cap(&self, max: u64) -> u64 {
        max.min(self.allowance.remaining())
    }

    /// Fetches blob `id` (at most `max` bytes: a size reserved ahead, or a [`Self::cap`]).
    async fn hot_blob(&self, id: &str, max: u64) -> Result<Vec<u8>, StepError> {
        let read = store::hot_read_roots(self.edge);
        let write = store::hot_write_root(self.edge);
        store::fetch_bytes(
            self.edge,
            &read,
            write.as_deref(),
            Tree::Hot,
            self.bundle,
            id,
            &store::blob_key(id),
            max,
        )
        .await
    }

    async fn cold_blob(&self, id: &str, max: u64) -> Result<Vec<u8>, StepError> {
        let root = store::cold_root(self.edge)
            .ok_or_else(|| StepError::retry("fetch", "no usable SSD for cold parts"))?;
        store::fetch_bytes(
            self.edge,
            std::slice::from_ref(&root),
            Some(&root),
            Tree::Cold,
            self.bundle,
            id,
            &store::blob_key(id),
            max,
        )
        .await
    }

    /// Re-plans a shard falling back to its base after its chain failed (#153 §5.4): the base
    /// and chain must fit what the allowance has left before anything is fetched.
    fn replan_base(&self, what: &str, ram: u64, scratch: u64) -> Result<(), StepError> {
        let need = ram.saturating_add(scratch).saturating_add(tolerance(ram));
        let left = self.allowance.remaining();
        if need > left {
            return Err(StepError::retry(
                "budget",
                format!("{what}: loading its base needs {need} bytes, {left} left within the budget"),
            ));
        }
        Ok(())
    }

    /// Applies the deltas of `chain` after `after_seq` to `start`, a run at a time: a run closes
    /// once its deltas list [`CHAIN_RUN`] decompressed bytes (each delta's listed compressed and
    /// decompressed sizes capped by the overlay budget before it is fetched). `Ok(Err(_))`: the
    /// chain doesn't apply (the caller may fall back to the base).
    ///
    /// An edge that keeps no files holds each run's deltas in memory until they are applied:
    /// those bytes are charged from the fetch on. Each run after the first builds a new overlay in
    /// place of the one the run before built and charged (`overlay` gives its bytes): that charge
    /// is refunded once the run is done, so the allowance holds one overlay of the chain, not one
    /// per run.
    #[allow(
        clippy::too_many_arguments,
        reason = "the chain, where it starts, and how each run applies"
    )]
    async fn apply_chain<S, F>(
        &self,
        chain: &[DeltaRef],
        after_seq: u64,
        cold: bool,
        start: S,
        overlay: fn(&S) -> usize,
        apply: F,
    ) -> Result<Result<S, LoadError>, StepError>
    where
        S: Send + 'static,
        F: Fn(S, Vec<RunItem>, Allowance) -> Result<S, LoadError> + Send + Sync + Clone + 'static,
    {
        let run_bytes = u64::try_from(self.mgr.tuning.chain_run.max(1)).unwrap_or(u64::MAX);
        let mut cur = start;
        let mut first = true;
        let mut run: Vec<RunItem> = Vec::new();
        // The decompressed bytes the run's head lists for it.
        let mut listed = 0u64;
        let todo: Vec<&DeltaRef> = chain.iter().filter(|d| d.seq > after_seq).collect();
        for (i, d) in todo.iter().enumerate() {
            if d.size > self.caps.delta || d.raw > self.caps.delta {
                return Err(StepError::retry(
                    "verify",
                    format!(
                        "delta {} is {} bytes ({} decompressed), more than this edge's overlays \
                         could hold",
                        d.seq, d.size, d.raw
                    ),
                ));
            }
            let max = self.bound(d.size.max(1), &format!("delta {}", d.seq))?;
            let local = if cold {
                let root = store::cold_root(self.edge)
                    .ok_or_else(|| StepError::retry("fetch", "no usable SSD for cold parts"))?;
                store::fetch_local(
                    self.edge,
                    std::slice::from_ref(&root),
                    Some(&root),
                    Tree::Cold,
                    self.bundle,
                    &d.blake3,
                    &store::blob_key(&d.blake3),
                    max,
                )
                .await?
            } else {
                let read = store::hot_read_roots(self.edge);
                let write = store::hot_write_root(self.edge);
                store::fetch_local(
                    self.edge,
                    &read,
                    write.as_deref(),
                    Tree::Hot,
                    self.bundle,
                    &d.blake3,
                    &store::blob_key(&d.blake3),
                    max,
                )
                .await?
            };
            let fetched = match &local {
                store::Local::Bytes(b) => {
                    Some(self.hold(to_u64(b.len()), &format!("delta {} in memory", d.seq))?)
                }
                store::Local::Path(_) => None,
            };
            run.push((local, (*d).clone(), max, fetched));
            listed = listed.saturating_add(d.raw);
            if listed >= run_bytes || i + 1 == todo.len() {
                let f = apply.clone();
                let batch = std::mem::take(&mut run);
                listed = 0;
                let a = self.allowance.clone();
                // What the run before built and charged: replaced by this run's result (or let
                // go, when this run fails).
                let replaced = if first { 0 } else { to_u64(overlay(&cur)) };
                first = false;
                let r = blocking(move || {
                    let r = f(cur, batch, a.clone());
                    a.refund(replaced);
                    r
                })
                .await?;
                match r {
                    Ok(s) => cur = s,
                    Err(e) => return Ok(Err(e)),
                }
            }
        }
        Ok(Ok(cur))
    }

    /// The head's `rich.json`, shared by every part of this head.
    pub async fn rich(&self) -> Result<Arc<RichSegment>, StepError> {
        let id = self
            .head
            .head
            .segment(RICH)
            .ok_or_else(|| StepError::retry("verify", "head names no rich.json"))?
            .to_owned();
        if let Some(r) = self.mgr.cached_rich(&id) {
            return Ok(r);
        }
        let bytes = self.hot_blob(&id, self.cap(self.caps.file)).await?;
        let held = self.hold(u64::try_from(bytes.len()).unwrap_or(u64::MAX), "rich.json")?;
        let (id2, a, entities) = (id.clone(), self.allowance.clone(), self.mgr.entity_cache());
        let r = blocking(move || load_rich_within_cached(&id2, &bytes, &a, Some(&entities)))
            .await?
            .map_err(|e| load_err("load", "rich.json", e))?;
        drop(held);
        check_ram(
            "rich.json",
            r.memory_usage(),
            self.head.head.segment_hint(RICH).ram,
        )?;
        self.mgr.cache_rich(&id, &r);
        Ok(r)
    }

    /// Keeps this head's `overrides.bin` on disk (#153 §3.8): a later activation may need it for
    /// a layer after core has dropped it. A fast-path activation finds it there already, being
    /// the file every participating head names. Nothing is kept on an edge that keeps no files
    /// (its memory-only window); a file that can't be had now is reported and left: the
    /// activation that needs it attaches no layer.
    pub async fn keep_overrides(&self) {
        let Some(o) = &self.head.head.overrides else {
            return;
        };
        let Some(write) = store::hot_write_root(self.edge) else {
            return;
        };
        let read = store::hot_read_roots(self.edge);
        if let Err(e) = store::fetch_local(
            self.edge,
            &read,
            Some(&write),
            Tree::Hot,
            self.bundle,
            &o.blob,
            &store::blob_key(&o.blob),
            o.size.clamp(1, self.caps.file),
        )
        .await
        {
            tracing::warn!(
                "bundle {} head {}: {OVERRIDES} not kept: {e}",
                self.bundle,
                picket_api::ids::short_id(&self.head.id)
            );
        }
    }

    /// Head `head`'s `overrides.bin` (its entry `o`) for the layer (#153 §3.2), within the step's
    /// allowance and checked against its `ram`. From the local copy kept at that head's
    /// activation ([`Self::keep_overrides`]), else from core.
    pub async fn overrides(&self, head: &Arc<str>, o: &OverridesRef) -> Result<OverridesPart, StepError> {
        let what = format!("{OVERRIDES} of head {}", picket_api::ids::short_id(head));
        let max = self.bound(o.size.max(1), &what)?;
        let bytes = self.hot_blob(&o.blob, max.min(self.caps.file)).await?;
        let held = self.hold(to_u64(bytes.len()), &what)?;
        let (h, entry, seed, a, entities) = (
            Arc::clone(head),
            o.clone(),
            self.head.head.hash_seed,
            self.allowance.clone(),
            self.mgr.entity_cache(),
        );
        // Held to the entry's claims too (`pattern_cost`, `entities`), which the planner's
        // `layer_fits` trusted: a file that isn't what its head says fails `verify`.
        let part =
            blocking(move || OverridesPart::load_within_cached(h, &entry, &bytes, seed, &a, Some(&entities)))
                .await?
                .map_err(|e| load_err("load", &what, e))?;
        drop(held);
        check_ram(&what, part.memory_usage(), o.ram)?;
        Ok(part)
    }

    /// The layer's new parts (#153 §3.2): each head's `overrides.bin` ([`Self::overrides`]).
    pub async fn layer(&self, heads: &[(Arc<str>, OverridesRef)]) -> Result<Vec<OverridesPart>, StepError> {
        let mut out = Vec::with_capacity(heads.len());
        for (h, o) in heads {
            out.push(self.overrides(h, o).await?);
        }
        Ok(out)
    }

    /// The patterns segment as a part of this head, moving `reuse` when it holds the same
    /// `patterns.bin`.
    pub async fn patterns(
        &self,
        rich: &Arc<RichSegment>,
        reuse: Option<(&PatternsPart, &str)>,
    ) -> Result<PatternsPart, StepError> {
        let id = self
            .head
            .head
            .segment(PATTERNS)
            .ok_or_else(|| StepError::retry("verify", "head names no patterns.bin"))?
            .to_owned();
        if let Some((p, held_id)) = reuse
            && held_id == id
            && let Ok(moved) = p.in_head(Arc::clone(&self.head.id), Arc::clone(rich))
        {
            return Ok(moved);
        }
        let bytes = self.hot_blob(&id, self.cap(self.caps.file)).await?;
        let held = self.hold(u64::try_from(bytes.len()).unwrap_or(u64::MAX), "patterns.bin")?;
        let head = Arc::clone(&self.head.id);
        let rich = Arc::clone(rich);
        let a = self.allowance.clone();
        let p = blocking(move || {
            PatternsPart::load_within(
                head,
                &id,
                &bytes,
                picket_bundle::patterns::DEFAULT_BUDGET,
                rich,
                &a,
            )
        })
        .await?
        .map_err(|e| load_err("load", "patterns.bin", e))?;
        drop(held);
        check_ram(
            "patterns.bin",
            p.patterns.memory_usage(),
            self.head.head.segment_hint(PATTERNS).ram,
        )?;
        Ok(p)
    }

    /// True when `seq` starts a part of `r`'s chain (the base, or one of its deltas).
    fn continues(r_base_seq: u64, chain: &[DeltaRef], seq: u64) -> bool {
        seq == r_base_seq || chain.iter().any(|d| d.seq == seq)
    }

    /// Hot shard `r` as a part of this head.
    pub async fn hot(
        &self,
        r: &ShardRef,
        reuse: Option<&Arc<HotShard>>,
        rich: &Arc<RichSegment>,
    ) -> Result<Arc<HotShard>, StepError> {
        let what = format!("shards/{}", r.shard);
        let (head, rich2, want) = (Arc::clone(&self.head.id), Arc::clone(rich), r.checksum);
        let step = move |s: HotShard, run: Vec<RunItem>, a: Allowance| {
            s.apply_chain(
                read_run(run, a.clone()),
                Arc::clone(&head),
                Arc::clone(&rich2),
                &a,
            )
        };
        if let Some(p) = reuse.filter(|p| p.base_id() == r.base && p.number == r.shard) {
            if p.seq() == r.seq && p.checksum() == r.checksum {
                if let Ok(m) = p.in_head(Arc::clone(&self.head.id), Arc::clone(rich)) {
                    return Ok(Arc::new(m));
                }
            } else if p.seq() < r.seq && Self::continues(r.base_seq, &r.deltas, p.seq()) {
                let res = self
                    .apply_chain(
                        &r.deltas,
                        p.seq(),
                        false,
                        HotShard::clone(p),
                        HotShard::overlay_bytes,
                        step.clone(),
                    )
                    .await?
                    .and_then(|s| {
                        if s.checksum() == want {
                            Ok(s)
                        } else {
                            // Let go: the overlay the chain built no longer counts.
                            self.allowance.refund(to_u64(s.overlay_bytes()));
                            Err(LoadError::NeedBase("checksum after the chain".into()))
                        }
                    });
                match res {
                    Ok(s) => {
                        check_ram(&what, s.memory_usage(), r.ram)?;
                        return Ok(Arc::new(s));
                    }
                    // Past the allowance: a base would need more, never less.
                    Err(e) if over_allowance(&e) => return Err(load_err("load", &what, e)),
                    Err(e) => tracing::info!(
                        "bundle {} {what}: applying the rest of the chain failed ({e}); loading its base",
                        self.bundle
                    ),
                }
                self.replan_base(&what, r.ram, r.scratch)?;
            }
        }
        let manifest = self.hot_blob(&r.base, self.cap(MAX_MANIFEST)).await?;
        let manifest_held = self.hold(u64::try_from(manifest.len()).unwrap_or(u64::MAX), "a manifest")?;
        let m = Manifest::from_bytes(&manifest)
            .map_err(|e| StepError::retry("verify", format!("{what}: {e}")))?;
        check_manifest(&m, picket_bundle::head::PartKind::Hot, r.shard, &what)?;
        let fst_ref = m
            .file(DOMAINS_FST)
            .ok_or_else(|| StepError::retry("verify", format!("{what}: no domains.fst")))?
            .clone();
        let bf_ref = m
            .file(DOMAINS_BF8)
            .ok_or_else(|| StepError::retry("verify", format!("{what}: no domains.bf8")))?
            .clone();
        if fst_ref.size.saturating_add(bf_ref.size) > self.caps.file {
            return Err(StepError::retry(
                "verify",
                format!("{what}: its files are larger than the bundle budget"),
            ));
        }
        // The FST file becomes the FST (it stays charged); the filter file is copied.
        self.hold(
            self.bound(fst_ref.size, &format!("{what} domains.fst"))?,
            "domains.fst",
        )?
        .keep();
        let fst = self.hot_blob(&fst_ref.blake3, fst_ref.size.max(1)).await?;
        let bf8_held = self.hold(
            self.bound(bf_ref.size, &format!("{what} domains.bf8"))?,
            "domains.bf8",
        )?;
        let bf8 = self.hot_blob(&bf_ref.blake3, bf_ref.size.max(1)).await?;
        let (bundle, head, seed, base_seq, base, rich2, a) = (
            self.bundle.to_owned(),
            Arc::clone(&self.head.id),
            self.head.head.hash_seed,
            r.base_seq,
            r.base.clone(),
            Arc::clone(rich),
            self.allowance.clone(),
        );
        let s = blocking(move || {
            HotShard::load_within(
                &bundle,
                head,
                seed,
                base_seq,
                HotBaseBlobs {
                    base_id: &base,
                    manifest: &manifest,
                    fst,
                    bf8: &bf8,
                },
                rich2,
                &a,
            )
        })
        .await?
        .map_err(|e| load_err("load", &what, e))?;
        drop((bf8_held, manifest_held));
        let s = self
            .apply_chain(&r.deltas, r.base_seq, false, s, HotShard::overlay_bytes, step)
            .await?
            .and_then(|s| {
                if s.checksum() == want {
                    Ok(s)
                } else {
                    Err(LoadError::NeedBase("checksum after the chain".into()))
                }
            })
            .map_err(|e| load_err("load", &what, e))?;
        check_ram(&what, s.memory_usage(), r.ram)?;
        Ok(Arc::new(s))
    }

    /// IP shard `r` as a part of this head.
    pub async fn ip(
        &self,
        r: &IpShardRef,
        reuse: Option<&Arc<IpShard>>,
        rich: &Arc<RichSegment>,
    ) -> Result<Arc<IpShard>, StepError> {
        let what = format!("ip_shards/{}", r.ip_shard);
        let (head, rich2, want) = (Arc::clone(&self.head.id), Arc::clone(rich), r.checksum);
        let step = move |s: IpShard, run: Vec<RunItem>, a: Allowance| {
            s.apply_chain(
                read_run(run, a.clone()),
                Arc::clone(&head),
                Arc::clone(&rich2),
                &a,
            )
        };
        if let Some(p) = reuse.filter(|p| p.base_id() == r.base && p.id == r.ip_shard) {
            if p.seq() == r.seq && p.checksum() == r.checksum {
                if let Ok(m) = p.in_head(Arc::clone(&self.head.id), Arc::clone(rich)) {
                    return Ok(Arc::new(m));
                }
            } else if p.seq() < r.seq && Self::continues(r.base_seq, &r.deltas, p.seq()) {
                let res = self
                    .apply_chain(
                        &r.deltas,
                        p.seq(),
                        false,
                        IpShard::clone(p),
                        IpShard::overlay_bytes,
                        step.clone(),
                    )
                    .await?;
                match res {
                    Ok(s) if s.checksum() == want => {
                        check_ram(&what, s.memory_usage(), r.ram)?;
                        return Ok(Arc::new(s));
                    }
                    // Let go: the range table the chain built no longer counts.
                    Ok(s) => self.allowance.refund(to_u64(s.overlay_bytes())),
                    // Past the allowance: a base would need more, never less.
                    Err(e) if over_allowance(&e) => return Err(load_err("load", &what, e)),
                    Err(_) => {}
                }
                self.replan_base(&what, r.ram, r.scratch)?;
            }
        }
        let bytes = self.hot_blob(&r.base, self.cap(self.caps.file)).await?;
        let held = self.hold(u64::try_from(bytes.len()).unwrap_or(u64::MAX), "ips.bin")?;
        let (bundle, head, base_seq, base, rich2, sid, a) = (
            self.bundle.to_owned(),
            Arc::clone(&self.head.id),
            r.base_seq,
            r.base.clone(),
            Arc::clone(rich),
            r.ip_shard,
            self.allowance.clone(),
        );
        let s = blocking(move || {
            let s = IpShard::load_within(&bundle, head, &base, base_seq, &bytes, rich2, &a)?;
            if s.id != sid {
                return Err(LoadError::Mismatch("ips.bin is for another shard".into()));
            }
            Ok(s)
        })
        .await?
        .map_err(|e| load_err("load", &what, e))?;
        drop(held);
        let s = self
            .apply_chain(&r.deltas, r.base_seq, false, s, IpShard::overlay_bytes, step)
            .await?
            .and_then(|s| {
                if s.checksum() == want {
                    Ok(s)
                } else {
                    Err(LoadError::NeedBase("checksum after the chain".into()))
                }
            })
            .map_err(|e| load_err("load", &what, e))?;
        check_ram(&what, s.memory_usage(), r.ram)?;
        Ok(Arc::new(s))
    }

    /// Cold shard `r` as a part of this head: its filter, directory and overlay in RAM, its page file on the
    /// SSD (fetched straight to disk and verified by streaming BLAKE3).
    pub async fn cold(
        &self,
        r: &ShardRef,
        reuse: Option<&Arc<ColdShard>>,
    ) -> Result<Arc<ColdShard>, StepError> {
        let what = format!("cold_shards/{}", r.shard);
        let reader: Arc<dyn PageReader> = self.mgr.pages.clone();
        let want = r.checksum;
        let rd = Arc::clone(&reader);
        let step = move |s: ColdShard, run: Vec<RunItem>, a: Allowance| {
            s.apply_chain(read_run(run, a.clone()), &*rd, &a)
        };
        if let Some(p) =
            reuse.filter(|p| p.base_id() == r.base && p.number == r.shard && p.moving_from.is_none())
        {
            if p.seq() == r.seq && p.checksum() == r.checksum {
                return Ok(Arc::new(p.in_head(Arc::clone(&self.head.id))));
            } else if p.seq() < r.seq && Self::continues(r.base_seq, &r.deltas, p.seq()) {
                let head = Arc::clone(&self.head.id);
                let res = self
                    .apply_chain(
                        &r.deltas,
                        p.seq(),
                        true,
                        ColdShard::clone(p),
                        ColdShard::overlay_bytes,
                        step.clone(),
                    )
                    .await?
                    .map(|s| s.in_head(head))
                    .and_then(|s| {
                        if s.checksum() == want {
                            Ok(s)
                        } else {
                            // Let go: the overlay the chain built no longer counts.
                            self.allowance.refund(to_u64(s.overlay_bytes()));
                            Err(LoadError::NeedBase("checksum after the chain".into()))
                        }
                    });
                match res {
                    Ok(s) => {
                        check_ram(&what, s.memory_usage(), r.ram)?;
                        return Ok(Arc::new(s));
                    }
                    Err(LoadError::Page(e)) if e.needs_refetch() => {
                        self.mgr.request_refetch(p.pages_file());
                        return Err(StepError::retry("load", format!("{what}: {e}")));
                    }
                    // Past the allowance: a base would need more, never less.
                    Err(e) if over_allowance(&e) => return Err(load_err("load", &what, e)),
                    Err(_) => {}
                }
                self.replan_base(&what, r.ram, r.scratch)?;
            }
        }
        let root = store::cold_root(self.edge)
            .ok_or_else(|| StepError::retry("fetch", "no usable SSD for cold parts"))?;
        let manifest = self.cold_blob(&r.base, self.cap(MAX_MANIFEST)).await?;
        let manifest_held = self.hold(u64::try_from(manifest.len()).unwrap_or(u64::MAX), "a manifest")?;
        let m = Manifest::from_bytes(&manifest)
            .map_err(|e| StepError::retry("verify", format!("{what}: {e}")))?;
        check_manifest(&m, picket_bundle::head::PartKind::Cold, r.shard, &what)?;
        let bf_ref = m
            .file(COLD_BF8)
            .ok_or_else(|| StepError::retry("verify", format!("{what}: no cold.bf8")))?
            .clone();
        let pages_ref = m
            .file(COLD_PAGES)
            .ok_or_else(|| StepError::retry("verify", format!("{what}: no cold.pages")))?
            .clone();
        let idx_ref = m
            .file(COLD_IDX)
            .ok_or_else(|| StepError::retry("verify", format!("{what}: no cold.idx")))?;
        if bf_ref.size.saturating_add(idx_ref.size) > self.caps.file {
            return Err(StepError::retry(
                "verify",
                format!("{what}: cold filter and directory exceed the bundle budget"),
            ));
        }
        // cold.idx becomes the directory (it stays charged); the filter file is copied.
        self.hold(self.bound(idx_ref.size, &format!("{what} cold.idx"))?, "cold.idx")?
            .keep();
        let index = self.cold_blob(&idx_ref.blake3, idx_ref.size.max(1)).await?;
        let bf8_held = self.hold(
            self.bound(bf_ref.size, &format!("{what} cold.bf8"))?
                .saturating_add(PAGE_SIZE as u64),
            "cold.bf8",
        )?;
        let bf8 = self.cold_blob(&bf_ref.blake3, bf_ref.size.max(1)).await?;
        let path = store::blob_path(&root, Tree::Cold, self.bundle, &pages_ref.blake3);
        let verified = self.mgr.page_verified(&pages_ref.blake3);
        store::ensure_page_file(
            self.edge,
            &path,
            &pages_ref.blake3,
            &store::blob_key(&pages_ref.blake3),
            Some(pages_ref.size),
            verified,
        )
        .await?;
        self.mgr.mark_page_verified(&pages_ref.blake3);
        // With the manifest's length: a file found on the fast path above may be cut short.
        self.mgr.pages.register(
            &pages_ref.blake3,
            path,
            Owner::Bundle(self.bundle.into()),
            Some(pages_ref.size),
        );
        let (bundle, head, seed, base_seq, base, pid, rd, a) = (
            self.bundle.to_owned(),
            Arc::clone(&self.head.id),
            self.head.head.hash_seed,
            r.base_seq,
            r.base.clone(),
            pages_ref.blake3.clone(),
            Arc::clone(&reader),
            self.allowance.clone(),
        );
        let base_shard = blocking(move || {
            let mut hdr = [0u8; PAGE_SIZE];
            rd.read_page(&pid, 0, &mut hdr)
                .map_err(|e| LoadError::Page(picket_bundle::page::PageError::from_read(&e)))?;
            ColdShard::load_within(
                &bundle,
                head,
                seed,
                base_seq,
                ColdBaseBlobs {
                    base_id: &base,
                    manifest: &manifest,
                    bf8: &bf8,
                    index,
                },
                &hdr,
                &a,
            )
        })
        .await?;
        drop((bf8_held, manifest_held));
        let res = match base_shard {
            Ok(s) => {
                self.apply_chain(&r.deltas, r.base_seq, true, s, ColdShard::overlay_bytes, step)
                    .await?
            }
            Err(e) => Err(e),
        }
        .and_then(|s| {
            if s.checksum() == want {
                Ok(s)
            } else {
                Err(LoadError::NeedBase("checksum after the chain".into()))
            }
        });
        match res {
            Ok(s) => {
                check_ram(&what, s.memory_usage(), r.ram)?;
                Ok(Arc::new(s))
            }
            Err(LoadError::Page(e)) if e.needs_refetch() => {
                // A page failing its checksum while the chain reads it: delete and fetch the file
                // again (bundles.md §4 "Reading").
                self.mgr.request_refetch(&pages_ref.blake3);
                Err(StepError::retry("load", format!("{what}: {e}")))
            }
            Err(e) => Err(load_err("load", &what, e)),
        }
    }

    /// Every cold shard of this head, as a cold part (no previous half).
    pub async fn cold_part(&self) -> Result<Cold, StepError> {
        let h = &self.head.head;
        if !h.has_cold() {
            return Ok(Cold::None);
        }
        let mut shards = Vec::with_capacity(h.cold_shards.len());
        for r in &h.cold_shards {
            shards.push(self.cold(r, None).await?);
        }
        let part = ColdPart::new(&h.cold_shard_dir, shards, None)
            .map_err(|e| StepError::retry("verify", format!("cold part: {e}")))?;
        Ok(Cold::Loaded(Arc::new(part)))
    }

    /// The whole head, every part loaded (a new bundle, a start from disk, or a head whose
    /// format changed), within the allowance [`admit_whole`] gave. The cold part only when `cold`
    /// (a usable SSD). Each part is held to its `ram` hint, and the overlays built so far to
    /// `overlay_room` (what `overlay_budget_mib` leaves the bundle): a head past it stops at the
    /// part that passes it, before the rest is fetched. The caller's check on the assembled
    /// bundle's actual size is the guard.
    pub async fn whole(&self, cold: bool, overlay_room: usize) -> Result<Bundle, StepError> {
        self.keep_overrides().await;
        let rich = self.rich().await?;
        let patterns = self.patterns(&rich, None).await?;
        let h = &self.head.head;
        let mut overlays = 0usize;
        let mut count = |what: String, bytes: usize| {
            overlays = overlays.saturating_add(bytes);
            if overlays > overlay_room {
                return Err(StepError::permanent(
                    "budget",
                    format!(
                        "{what}: the head's overlays take {overlays} bytes by this part, past the \
                         {overlay_room} bytes overlay_budget_mib leaves this bundle"
                    ),
                ));
            }
            Ok(())
        };
        let mut hot = Vec::with_capacity(h.shards.len());
        for r in &h.shards {
            let s = self.hot(r, None, &rich).await?;
            count(format!("shards/{}", r.shard), s.overlay_bytes())?;
            hot.push(s);
        }
        let mut ip = Vec::with_capacity(h.ip_shards.len());
        for r in &h.ip_shards {
            let s = self.ip(r, None, &rich).await?;
            count(format!("ip_shards/{}", r.ip_shard), s.overlay_bytes())?;
            ip.push(s);
        }
        let cold = if cold && h.has_cold() {
            let mut shards = Vec::with_capacity(h.cold_shards.len());
            for r in &h.cold_shards {
                let s = self.cold(r, None).await?;
                count(format!("cold_shards/{}", r.shard), s.overlay_bytes())?;
                shards.push(s);
            }
            let part = ColdPart::new(&h.cold_shard_dir, shards, None)
                .map_err(|e| StepError::retry("verify", format!("cold part: {e}")))?;
            Cold::Loaded(Arc::new(part))
        } else {
            Cold::None
        };
        Bundle::assemble(
            h,
            Arc::clone(&self.head.id),
            LoadedParts {
                hot,
                cold,
                ip,
                patterns,
            },
        )
        .map_err(|e| StepError::retry("load", format!("assembling the bundle: {e}")))
    }
}

/// Admits a whole head of `bundle` before anything of it is fetched (#153 §5.2 "Whole-head
/// loads"): the sum of its parts' `ram`, plus the largest `scratch` and the verify tolerance, must
/// fit beside what stays resident, the version it replaces included while the running config
/// names it (#70). When memory is short, room is made from bundles nothing runs with first
/// ([`BundleManager::fit_bytes`]). Returns the allowance its build gets: the budget less what is
/// resident once room is made.
pub async fn admit_whole(
    edge: &Edge,
    mgr: &BundleManager,
    cfg: &Desired,
    bundle: &str,
    head: &HeadInfo,
    cold: bool,
) -> Result<Allowance, StepError> {
    let (ram, scratch, margin) = super::plan::whole_cost(&head.head, cold);
    let to = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    mgr.fit_bytes(
        edge,
        cfg,
        bundle,
        FitCandidate::WholeHint {
            ram: to(ram),
            transient: to(scratch.saturating_add(margin)),
        },
        0,
        ServingPeak::Whole,
    )
    .await
    .map_err(|e| StepError {
        reason: format!(
            "{} (head {} needs {} MiB, {} MiB more while it loads)",
            e.reason,
            picket_api::ids::short_id(&head.id),
            ram.div_ceil(1 << 20),
            scratch.saturating_add(margin).div_ceil(1 << 20)
        ),
        ..e
    })?;
    let budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(1 << 20);
    Ok(Allowance::new(
        u64::try_from(budget.saturating_sub(mgr.resident(edge))).unwrap_or(u64::MAX),
    ))
}

/// Fetches and parses a bundle head (`bundles/<bundle>/heads/<id>.json`), verifying its id.
pub async fn fetch_head(edge: &Edge, bundle: &str, id: &str) -> Result<HeadInfo, StepError> {
    let read = store::hot_read_roots(edge);
    let write = store::hot_write_root(edge);
    let bytes = store::fetch_bytes(
        edge,
        &read,
        write.as_deref(),
        Tree::Hot,
        bundle,
        id,
        &keys::bundle_head(bundle, id),
        store::MAX_HEAD,
    )
    .await?;
    // The bytes are the ones `id` names (`fetch_bytes` verified them), so a head that doesn't
    // parse never will: fetching it again returns the same bytes. Refused until core names
    // another head (#119).
    let head = Head::from_bytes(&bytes).map_err(|e| {
        StepError::permanent(
            "parse",
            format!(
                "head {} verifies but can't be read: {e}",
                picket_api::ids::short_id(id)
            ),
        )
    })?;
    if head.bundle != bundle {
        return Err(StepError::permanent(
            "verify",
            format!(
                "head {} is for bundle {:?}",
                picket_api::ids::short_id(id),
                crate::diag::truncate(&head.bundle, 64)
            ),
        ));
    }
    Ok(HeadInfo {
        id: id.into(),
        head,
        bytes: bytes.len(),
    })
}
