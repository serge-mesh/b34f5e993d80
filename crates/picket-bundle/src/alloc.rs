//! What each part allocates, and the allowance a build is held to (#153 §5.1, §5.3).
//!
//! **Hints.** Core writes every part's `ram` (the bytes the built part holds) and `scratch` (the
//! transient peak while it is built) into the head. Each figure comes from the function the reader
//! allocates through, called on counts core already has, so `ram` equals the part's
//! `memory_usage` on the edge:
//! - a filter holds its fingerprints: the file less its [`crate::filter::PREFIX_LEN`] header, plus
//!   the struct ([`filter_bytes`]);
//! - an FST holds its file ([`fst_bytes`]); a cold directory holds `cold.idx` ([`cold_dir_bytes`]);
//! - a key overlay holds [`crate::overlay::table_bytes`] of its live entries and their key bytes;
//! - an IP overlay holds one native tuple per run ([`ip_overlay_bytes`]); an IP base what
//!   [`crate::ips::IpBase::memory_usage`] reports;
//! - `patterns.bin` holds [`crate::patterns::PatternSegment::memory_usage`]; `rich.json` its
//!   charged bytes ([`crate::rich::RichSegment::memory_usage`]).
//!
//! `scratch` is an upper bound, not an exact figure, on what the edge charges a build beyond the
//! part's `ram`: the input files held while a base loads; then, for a chain, the files of one run
//! ([`run_files_bytes`]: an edge that keeps no files holds a run's deltas from their fetch), one
//! delta's decoded ops (allocated once, at its exact size, and admitted against the allowance
//! before it is: [`key_ops_bytes`], [`range_ops_bytes`]), the staged changes, and the overlay the
//! run before built, still charged while a run after the first rebuilds on top of it. The rebuild
//! itself allocates only the new table, which is the part's own (`ram`). The decoders' fixed
//! buffers (the gzip window, a line or a row) are left out.
//!
//! **The allowance.** An edge builds each step within what its budget has left after the planned
//! resident memory ([`Allowance`]). The readers charge it as they allocate and fail as soon as an
//! allocation would pass it, so a head that understates its parts can't raise the peak past the
//! budget; a built part over its `ram` by more than [`tolerance`] is refused too (the edge checks
//! that, as a `verify` failure).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// How far a built part may pass its `ram` hint: 1%, at least 4 KiB (#153 §5.3).
pub fn tolerance(ram: u64) -> u64 {
    (ram / 100).max(4096)
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The bytes a loaded filter holds for a `domains.bf8` or `cold.bf8` of `file_len` bytes.
pub fn filter_bytes(file_len: u64) -> u64 {
    if file_len == 0 {
        return 0;
    }
    file_len
        .saturating_sub(to_u64(crate::filter::PREFIX_LEN))
        .saturating_add(to_u64(std::mem::size_of::<crate::filter::KeyFilter>()))
}

/// The bytes a loaded `domains.fst` of `file_len` bytes holds (the file itself).
pub fn fst_bytes(file_len: u64) -> u64 {
    file_len
}

/// The bytes a cold shard's separator directory holds for a `cold.idx` of `file_len` bytes.
pub fn cold_dir_bytes(file_len: u64) -> u64 {
    file_len
}

/// The bytes a hot shard's base holds: filter and FST.
pub fn hot_base_bytes(fst_len: u64, bf8_len: u64) -> u64 {
    fst_bytes(fst_len).saturating_add(filter_bytes(bf8_len))
}

/// The bytes a cold shard's base holds in RAM: filter and directory.
pub fn cold_base_bytes(bf8_len: u64, idx_len: u64) -> u64 {
    filter_bytes(bf8_len).saturating_add(cold_dir_bytes(idx_len))
}

/// The bytes a key overlay of `entries` live entries holding `key_bytes` of keys takes.
pub fn key_overlay_bytes(entries: u64, key_bytes: u64) -> u64 {
    let n = usize::try_from(entries).unwrap_or(usize::MAX);
    let k = usize::try_from(key_bytes).unwrap_or(usize::MAX);
    to_u64(crate::overlay::table_bytes(n, k))
}

/// The bytes one IP overlay run takes: a native `(u32, u32, u64)` (16) or `(u128, u128, u64)`
/// (48) tuple.
pub fn ip_run_bytes(v4: bool) -> u64 {
    if v4 {
        to_u64(std::mem::size_of::<(u32, u32, u64)>())
    } else {
        to_u64(std::mem::size_of::<(u128, u128, u64)>())
    }
}

/// The bytes an IP overlay of `runs` runs takes.
pub fn ip_overlay_bytes(v4: bool, runs: u64) -> u64 {
    runs.saturating_mul(ip_run_bytes(v4))
}

/// An upper bound on what the staged changes of a key chain hold for `entries` keys holding
/// `key_bytes` ([`crate::overlay::KeyStage::staged_bytes`]), at their height: each delta grows
/// the table and the arena once, exactly ([`crate::overlay::KeyStage::reserve`]), and the old
/// ones live while the contents move, so at most twice the slots of a compact table and twice
/// the keys (8 bytes at least).
pub fn key_stage_bytes(entries: u64, key_bytes: u64) -> u64 {
    key_overlay_bytes(entries, 0)
        .saturating_mul(2)
        .saturating_add(key_bytes.saturating_mul(2))
        .saturating_add(8)
}

/// An upper bound on what the staged intervals of an IP chain hold for `runs` intervals
/// ([`crate::overlay::range_staged_bytes`]).
pub fn ip_stage_bytes(v4: bool, runs: u64) -> u64 {
    to_u64(crate::overlay::range_staged_bytes(
        v4,
        usize::try_from(runs).unwrap_or(usize::MAX),
    ))
}

/// The decompressed bytes after which a run of a chain closes: the edge applies a chain a run at
/// a time, one overlay rebuild per run (the edge's `bundles::load::CHAIN_RUN`).
pub const CHAIN_RUN: u64 = 4 << 20;

/// The most delta file bytes one run of a chain holds at once, from each delta's file size and
/// listed decompressed size in chain order. An edge that keeps no files holds each of a run's
/// deltas from its fetch until it is staged, and a run closes once its deltas list [`CHAIN_RUN`]
/// decompressed bytes. A run can start at any delta (a continuation, or the run after one), and a
/// run closing sooner (an edge tuned to shorter runs) is a prefix of the one starting at the same
/// delta, so this is the largest such window. An edge that keeps files reads one at a time, which
/// this bounds too.
pub fn run_files_bytes(files: &[(u64, u64)]) -> u64 {
    let mut most = 0u64;
    for start in 0..files.len() {
        let (mut raw, mut size) = (0u64, 0u64);
        for &(s, r) in files.iter().skip(start) {
            size = size.saturating_add(s.max(1));
            raw = raw.saturating_add(r);
            if raw >= CHAIN_RUN {
                break;
            }
        }
        most = most.max(size);
    }
    most
}

/// The bytes the edge holds while it parses an IP base of `file_len` bytes: its largest size for
/// the file (each 40-byte IPv6 run takes 48), charged before it is parsed.
pub fn ip_base_parse_bytes(file_len: u64) -> u64 {
    file_len
        .saturating_mul(6)
        .checked_div(5)
        .unwrap_or(0)
        .saturating_add(4096)
}

/// The bytes a decoded hot or cold delta of `ops` ops and `key_bytes` of keys holds: its key
/// arena and its op table, each reserved once from the counts in its header
/// ([`crate::delta::KeyOps::memory_usage`]). Front coding lets a 3-byte row carry a 253-byte
/// key, so this is not bounded by the delta's decompressed size; the decoder admits it against
/// the allowance before it reserves it.
pub fn key_ops_bytes(ops: u64, key_bytes: u64) -> u64 {
    let op = to_u64(std::mem::size_of::<crate::delta::KeyOp<crate::delta::KeySpan>>());
    key_bytes.saturating_add(ops.saturating_mul(op))
}

/// The bytes a decoded IP delta of `ops` ops holds: its op table, reserved once from the counts
/// in its header.
pub fn range_ops_bytes(ops: u64) -> u64 {
    ops.saturating_mul(to_u64(std::mem::size_of::<crate::delta::RangeOp>()))
}

/// The most a decoded verdict delta of `ops` ops, `key_bytes` of names and `raw` decompressed
/// bytes holds: its name arena and entry table, reserved once from its header's counts, and its
/// records' reasons (copied out of the decompressed bytes, so at most `raw` of them).
pub fn verdict_ops_bytes(ops: u64, key_bytes: u64, raw: u64) -> u64 {
    let entry = to_u64(std::mem::size_of::<(
        crate::delta::KeySpan,
        Option<crate::verdict::VerdictRecord>,
    )>());
    key_bytes
        .saturating_add(ops.saturating_mul(entry))
        .saturating_add(raw)
}

/// A hint pair: what a part holds and the transient peak of building it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub ram: u64,
    pub scratch: u64,
}

/// The cost of a hot or cold shard base with no deltas, from its manifest's size and its files'
/// sizes by name: the filter, FST and directory it holds; the manifest and filter file (copied
/// into the filter), plus a cold base's header page, while it loads.
pub fn base_cost<'a>(manifest_len: u64, files: impl IntoIterator<Item = (&'a str, u64)>) -> Cost {
    use crate::head::{COLD_BF8, COLD_IDX, DOMAINS_BF8, DOMAINS_FST};
    let mut c = Cost {
        ram: 0,
        scratch: manifest_len,
    };
    for (name, len) in files {
        match name {
            DOMAINS_FST => c.ram = c.ram.saturating_add(fst_bytes(len)),
            DOMAINS_BF8 => {
                c.ram = c.ram.saturating_add(filter_bytes(len));
                c.scratch = c.scratch.saturating_add(len);
            }
            COLD_BF8 => {
                c.ram = c.ram.saturating_add(filter_bytes(len));
                c.scratch = c
                    .scratch
                    .saturating_add(len)
                    .saturating_add(to_u64(crate::page::PAGE_SIZE));
            }
            COLD_IDX => c.ram = c.ram.saturating_add(cold_dir_bytes(len)),
            _ => {}
        }
    }
    c
}

/// The cost of a hot or cold shard: its `base` with the chain `live` has read, whose overlay
/// ends at its live entries. The base's inputs are freed before the chain applies. Each run holds
/// the staged changes and, after the first, the overlay the run before built (still charged).
/// While the run stages, the edge also holds the run's files and one delta's decoded ops; its
/// rebuild then holds the new table instead. Each run's table has at most the chain's live
/// entries (a key's entry stays once touched), so the new table is within the overlay `ram`
/// counts, the one before it within one more table, and the files and ops need only what passes
/// that overlay: it isn't allocated until the run's rebuild.
pub fn key_chain_cost(base: Cost, live: &KeyLive) -> Cost {
    let (entries, key_bytes) = (live.entries(), live.key_bytes());
    let table = key_overlay_bytes(entries, key_bytes);
    let chain = match live.files.len() {
        0 => 0,
        n => {
            let before = if n > 1 { table } else { 0 };
            let staging = run_files_bytes(&live.files).saturating_add(live.largest_ops);
            before
                .saturating_add(key_stage_bytes(entries, key_bytes))
                .saturating_add(staging.saturating_sub(table))
        }
    };
    Cost {
        ram: base.ram.saturating_add(table),
        scratch: base.scratch.max(chain),
    }
}

/// The cost of an IP shard base: what the parsed base holds; while it loads, its file and what
/// its parse is charged ([`ip_base_parse_bytes`]).
pub fn ip_base_cost(bytes: &[u8]) -> Result<Cost, crate::ips::IpsError> {
    let b = crate::ips::IpBase::from_bytes(bytes)?;
    let len = to_u64(bytes.len());
    Ok(Cost {
        ram: to_u64(b.memory_usage()),
        scratch: len.saturating_add(ip_base_parse_bytes(len)),
    })
}

/// The cost of an IP shard: its `base` with the chain `live` has read, whose overlay ends at its
/// live runs. As for [`key_chain_cost`], each run holds the staged intervals and the table the
/// run before built; while it stages, its files and one delta's ops; then the new table. Unlike
/// keys, runs can merge, so a run's table is bounded by the most runs after any delta of the
/// chain, not the last, and its staged intervals by the most after any op, mid-delta included
/// ([`RangeLive::peak_runs`]); what passes the last table `ram` counts is scratch.
pub fn ip_chain_cost(base: Cost, v4: bool, live: &RangeLive) -> Cost {
    let table = ip_overlay_bytes(v4, live.runs());
    let most = ip_overlay_bytes(v4, live.most_runs());
    let chain = match live.files.len() {
        0 => 0,
        n => {
            let before = if n > 1 { most } else { 0 };
            let staging = run_files_bytes(&live.files).saturating_add(live.largest_ops);
            before
                .saturating_add(ip_stage_bytes(v4, live.peak_runs()))
                .saturating_add(staging.max(most).saturating_sub(table))
        }
    };
    Cost {
        ram: base.ram.saturating_add(table),
        scratch: base.scratch.max(chain),
    }
}

/// The cost of `rich.json`: what the parsed segment holds, and its file plus any transient parse
/// peak above the resident size while it parses.
pub fn rich_cost(bytes: &[u8]) -> Result<Cost, crate::rich::RichError> {
    let (ram, peak) = crate::rich::RichSegment::measure_cost(bytes)?;
    Ok(Cost {
        ram: to_u64(ram),
        scratch: to_u64(bytes.len().saturating_add(peak.saturating_sub(ram))),
    })
}

/// The cost of `patterns.bin`: what the segment holds loaded as the edge loads it (within
/// [`crate::patterns::DEFAULT_BUDGET`]), and its file plus that again while the automata build.
pub fn patterns_cost(bytes: &[u8]) -> Result<Cost, crate::patterns::PatternsError> {
    let seg = crate::patterns::PatternSegment::from_bytes(bytes, crate::patterns::DEFAULT_BUDGET)?;
    let ram = to_u64(seg.memory_usage());
    Ok(Cost {
        ram,
        scratch: to_u64(bytes.len()).saturating_add(ram),
    })
}

/// The live entries of a key overlay built from a chain (#153 §5.1): each distinct key the
/// chain touches holds one entry, an upsert or a tombstone, whatever later deltas do to it. It
/// also keeps what the edge charges the chain's deltas: each one's file size and listed
/// decompressed size (its runs), and the largest decoded ops of one.
#[derive(Clone, Debug, Default)]
pub struct KeyLive {
    keys: std::collections::HashSet<Vec<u8>>,
    key_bytes: u64,
    files: Vec<(u64, u64)>,
    largest_ops: u64,
}

impl KeyLive {
    /// Counts one key the chain touches.
    pub fn add_key(&mut self, key: &[u8]) {
        if !self.keys.contains(key) {
            self.key_bytes = self.key_bytes.saturating_add(to_u64(key.len()));
            self.keys.insert(key.to_vec());
        }
    }

    /// Counts every key a hot or cold delta touches, read as the edge reads it (within its
    /// head's listing), and what the edge charges it: its file and its decoded ops.
    pub fn add_delta(&mut self, input: crate::delta::DeltaInput<'_>) -> Result<(), crate::delta::DeltaError> {
        let raw = input.raw()?;
        let d = crate::delta::read_key_input(input)?;
        let decoded = key_ops_bytes(to_u64(d.ops.len()), to_u64(d.ops.key_bytes()));
        self.largest_ops = self.largest_ops.max(decoded);
        self.files.push((to_u64(input.bytes().len()), raw));
        for op in d.ops.iter() {
            self.add_key(op.key());
        }
        Ok(())
    }

    pub fn entries(&self) -> u64 {
        to_u64(self.keys.len())
    }

    pub fn key_bytes(&self) -> u64 {
        self.key_bytes
    }
}

/// The runs of an IP overlay built from a chain (#153 §5.1): each delta paints its deletes, then
/// its upserts, over an interval map, cutting what they overlap, as
/// [`crate::overlay::RangeStage`] does; a delete inside a run leaves its two ends. After each
/// delta the map holds as many runs as the table the edge builds there, so it also keeps the
/// most runs after any delta: what a run's table is bounded by. It also keeps the most runs
/// after any single op: a delta's deletes can add or split many runs that its upserts then
/// merge into one, and the edge's staged intervals hold that peak mid-delta, so they are
/// bounded by it (a run starting later in the chain stages a subset of these intervals). And,
/// as [`KeyLive`] does, each delta's file size and listed decompressed size, and the largest
/// decoded ops of one.
#[derive(Clone, Debug, Default)]
pub struct RangeLive {
    /// First address → last address; disjoint.
    staged: std::collections::BTreeMap<u128, u128>,
    most: u64,
    peak: u64,
    files: Vec<(u64, u64)>,
    largest_ops: u64,
}

impl RangeLive {
    fn paint(&mut self, f: u128, l: u128) {
        if let Some((&s, &e)) = self.staged.range(..f).next_back()
            && e >= f
        {
            self.staged.insert(s, f.saturating_sub(1));
            if e > l {
                self.staged.insert(l.saturating_add(1), e);
            }
        }
        // One at a time, as the edge does: a part kept past `l` starts outside `f..=l`.
        while let Some(k) = self.staged.range(f..=l).next().map(|(k, _)| *k) {
            if let Some(e) = self.staged.remove(&k)
                && e > l
            {
                self.staged.insert(l.saturating_add(1), e);
            }
        }
        self.staged.insert(f, l);
        self.peak = self.peak.max(self.runs());
    }

    /// Paints one delta's ops: deletes, then upserts.
    pub fn add_ops(&mut self, ops: &[crate::delta::RangeOp]) {
        use crate::delta::RangeOp;
        for op in ops {
            if let RangeOp::Delete { first, last } = *op {
                self.paint(first, last);
            }
        }
        for op in ops {
            if let RangeOp::Upsert { first, last, .. } = *op {
                self.paint(first, last);
            }
        }
        self.most = self.most.max(self.runs());
    }

    /// Paints an IP delta, read as the edge reads it (within its head's listing), and counts
    /// what the edge charges it: its file and its decoded ops.
    pub fn add_delta(&mut self, input: crate::delta::DeltaInput<'_>) -> Result<(), crate::delta::DeltaError> {
        let raw = input.raw()?;
        let d = crate::delta::read_range_input(input)?;
        self.largest_ops = self.largest_ops.max(range_ops_bytes(to_u64(d.ops.capacity())));
        self.files.push((to_u64(input.bytes().len()), raw));
        self.add_ops(&d.ops);
        Ok(())
    }

    /// The runs after the last delta.
    pub fn runs(&self) -> u64 {
        to_u64(self.staged.len())
    }

    /// The most runs after any delta of the chain.
    pub fn most_runs(&self) -> u64 {
        self.most
    }

    /// The most runs after any op of the chain, mid-delta included: what the staged intervals
    /// are bounded by.
    pub fn peak_runs(&self) -> u64 {
        self.peak
    }
}

/// A blob by id, for the cost helpers below.
pub type Blobs<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

/// Why a part's cost couldn't be worked out from its blobs.
#[derive(Debug, thiserror::Error)]
pub enum CostError {
    #[error("blob {0} is missing")]
    Missing(String),
    #[error(transparent)]
    Head(#[from] crate::head::HeadError),
    #[error(transparent)]
    Delta(#[from] crate::delta::DeltaError),
    #[error(transparent)]
    Ips(#[from] crate::ips::IpsError),
    #[error("segment: {0}")]
    Segment(String),
}

fn blob(get: Blobs<'_>, id: &str) -> Result<Vec<u8>, CostError> {
    get(id).ok_or_else(|| CostError::Missing(id.to_owned()))
}

/// The cost of a hot or cold shard reference from its manifest and delta blobs (tests, tools and
/// core's recomputation of a chain).
pub fn shard_cost(r: &crate::head::ShardRef, get: Blobs<'_>) -> Result<Cost, CostError> {
    let manifest = blob(get, &r.base)?;
    let m = crate::head::Manifest::from_bytes(&manifest)?;
    let base = base_cost(
        to_u64(manifest.len()),
        m.files.iter().map(|(n, f)| (n.as_str(), f.size)),
    );
    let mut live = KeyLive::default();
    for d in &r.deltas {
        live.add_delta(crate::delta::DeltaInput::listed(&blob(get, &d.blake3)?, d))?;
    }
    Ok(key_chain_cost(base, &live))
}

/// The cost of an IP shard reference from its base and delta blobs.
pub fn ip_shard_cost(r: &crate::head::IpShardRef, get: Blobs<'_>) -> Result<Cost, CostError> {
    let base = ip_base_cost(&blob(get, &r.base)?)?;
    let mut live = RangeLive::default();
    for d in &r.deltas {
        live.add_delta(crate::delta::DeltaInput::listed(&blob(get, &d.blake3)?, d))?;
    }
    Ok(ip_chain_cost(base, r.ip_shard.is_v4(), &live))
}

/// Recomputes every hint of `head` from its blobs: each hot, cold and IP shard's and each
/// segment's (tests and tools that build a head's chains by hand).
pub fn rehint(head: &mut crate::head::Head, get: Blobs<'_>) -> Result<(), CostError> {
    for r in head.shards.iter_mut().chain(head.cold_shards.iter_mut()) {
        let c = shard_cost(r, get)?;
        r.ram = c.ram;
        r.scratch = c.scratch;
    }
    for r in &mut head.ip_shards {
        let c = ip_shard_cost(r, get)?;
        r.ram = c.ram;
        r.scratch = c.scratch;
    }
    let ids: Vec<(String, String)> = head
        .segments
        .iter()
        .map(|(n, id)| (n.clone(), id.clone()))
        .collect();
    for (name, id) in ids {
        let bytes = blob(get, &id)?;
        let c = match name.as_str() {
            crate::head::PATTERNS => patterns_cost(&bytes).map_err(|e| CostError::Segment(e.to_string()))?,
            crate::head::RICH => rich_cost(&bytes).map_err(|e| CostError::Segment(e.to_string()))?,
            _ => continue,
        };
        head.segment_hints.insert(
            name,
            crate::head::Hint {
                ram: c.ram,
                scratch: c.scratch,
            },
        );
    }
    Ok(())
}

/// Why an allocation was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{what} needs {need} bytes, past the {limit}-byte allowance for this step ({used} used)")]
pub struct AllowanceError {
    pub what: String,
    pub need: u64,
    pub used: u64,
    pub limit: u64,
}

#[derive(Debug)]
struct Inner {
    limit: u64,
    used: AtomicU64,
    peak: AtomicU64,
}

/// The bytes one step may still allocate (#153 §5.3): the budget less the planned resident memory.
/// Shared by the threads building the step's parts; cloning shares it.
#[derive(Clone, Debug)]
pub struct Allowance(Arc<Inner>);

impl Allowance {
    pub fn new(limit: u64) -> Allowance {
        Allowance(Arc::new(Inner {
            limit,
            used: AtomicU64::new(0),
            peak: AtomicU64::new(0),
        }))
    }

    /// No limit (a caller with no budget to hold to: tests, core).
    pub fn unlimited() -> Allowance {
        Allowance::new(u64::MAX)
    }

    pub fn limit(&self) -> u64 {
        self.0.limit
    }

    /// Bytes charged now.
    pub fn used(&self) -> u64 {
        self.0.used.load(Ordering::Relaxed)
    }

    /// The most bytes charged at once.
    pub fn peak(&self) -> u64 {
        self.0.peak.load(Ordering::Relaxed)
    }

    /// Bytes still free.
    pub fn remaining(&self) -> u64 {
        self.0.limit.saturating_sub(self.used())
    }

    /// Charges `bytes` for `what`, or refuses when the total would pass the limit.
    pub fn charge(&self, bytes: u64, what: &str) -> Result<(), AllowanceError> {
        let mut cur = self.used();
        loop {
            let next = cur.saturating_add(bytes);
            if next > self.0.limit {
                return Err(AllowanceError {
                    what: what.to_owned(),
                    need: bytes,
                    used: cur,
                    limit: self.0.limit,
                });
            }
            match self
                .0
                .used
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    self.0.peak.fetch_max(next, Ordering::Relaxed);
                    return Ok(());
                }
                Err(now) => cur = now,
            }
        }
    }

    /// Gives back `bytes` charged earlier (a transient allocation freed).
    pub fn refund(&self, bytes: u64) {
        let mut cur = self.used();
        loop {
            match self.0.used.compare_exchange_weak(
                cur,
                cur.saturating_sub(bytes),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(now) => cur = now,
            }
        }
    }

    /// Charges `bytes` until the guard drops.
    pub fn hold(&self, bytes: u64, what: &str) -> Result<Held, AllowanceError> {
        self.charge(bytes, what)?;
        Ok(Held {
            allowance: self.clone(),
            bytes,
        })
    }
}

/// A transient charge, refunded on drop.
#[derive(Debug)]
pub struct Held {
    allowance: Allowance,
    bytes: u64,
}

impl Held {
    /// Keeps the charge past the guard (the bytes became part of what was built).
    pub fn keep(mut self) {
        self.bytes = 0;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.allowance.refund(self.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerance_floor_and_percent() {
        assert_eq!(tolerance(0), 4096);
        assert_eq!(tolerance(100_000), 4096);
        assert_eq!(tolerance(10_000_000), 100_000);
    }

    #[test]
    fn allowance_charges_refunds_and_refuses() {
        let a = Allowance::new(100);
        a.charge(60, "x").unwrap();
        let e = a.charge(41, "y").unwrap_err();
        assert_eq!((e.need, e.used, e.limit), (41, 60, 100));
        {
            let _h = a.hold(40, "z").unwrap();
            assert_eq!(a.used(), 100);
        }
        assert_eq!(a.used(), 60);
        a.hold(10, "k").unwrap().keep();
        assert_eq!(a.used(), 70);
        a.refund(70);
        assert_eq!((a.used(), a.peak()), (0, 100));
    }

    #[test]
    fn sizes_match_the_readers() {
        assert_eq!(key_overlay_bytes(0, 0), 0);
        assert_eq!(ip_run_bytes(true), 16);
        assert_eq!(ip_run_bytes(false), 48);
        assert_eq!(filter_bytes(0), 0);
    }
}
