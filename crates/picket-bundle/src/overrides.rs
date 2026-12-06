//! `overrides.bin`, `answers_digest` and `has_answers` (#153 §6.6): what an activation layer needs
//! from a head, and what tells two heads' answers apart.
//!
//! **`overrides.bin`** holds a head's allow items, the items a layer adds while the bundle's parts
//! swap one by one (§3.2):
//! - the allow keys, each with only its allow bits (`A_*`, `IMP_A_*`) and the index of its
//!   allow-kind rich rules;
//! - those rich rules, in the `rich.json` form, with the `$denyallow` entities they and their
//!   `unless` suppressors name (and no others);
//! - the admitted allow patterns (`Free` or `Resident`), in bundle order;
//! - the IP allow runs, IPv4 and IPv6 apart, adjacent runs with the same allow value merged.
//!
//! An allow-kind rich rule has an allow level and no answer: `@@…$dnsrewrite` and host mappings
//! are answers, never in the layer. The file is canonical: keys sorted, rules within a key sorted
//! by their JSON, sets interned in input order, runs merged; so a block-only edit leaves it, and
//! its id (the BLAKE3 of its bytes), unchanged, and equal ids mean equal override sets.
//!
//! ```text
//! magic "PKTOVRD\0" · codec u32 (1) · hash_seed u64
//! keys u32 · per key: len u16, key, value u64           (sorted, distinct)
//! v4 u32   · per run: first u32, last u32, value u64    (sorted, disjoint)
//! v6 u32   · per run: first u128, last u128, value u64  (sorted, disjoint)
//! rich u32 · rich.json bytes (0: none)
//! patterns u32 · patterns.bin bytes (0: none)
//! ```
//!
//! The reader ([`OverridesPart::load_within`]) refuses anything that could add more than an allow:
//! a value with another bit, a rich rule that isn't allow-kind (a block bit beside its allow bits
//! included: its top level would be the block's), a pattern with a block level, an index naming no
//! set, and a rule naming an entity the file doesn't carry. `rich.rs` would read that rule as
//! matching nothing, which for an `unless` suppressor drops the allow from the layer. It also
//! refuses a file that isn't what its head entry claims (its id, size, `pattern_cost` and
//! `entities`), since [`layer_fits`] bounds a layer by those claims before anything is fetched.
//!
//! The file has no cap of its own on keys or runs (#153 §6.7): a large allowlist in a block bundle
//! makes a large file, which core publishes with a `bundle_guardrail` warning, and an edge holds
//! it only within the step's allowance and the bundle budget. The keys load as one sorted table
//! (an arena and its offsets) searched by bisection, the runs as sorted vectors.
//!
//! **`answers_digest`** is the BLAKE3 of everything that decides an answer: each answer rule
//! (`$dnsrewrite`, `@@…$dnsrewrite`, host mappings) with its key, pattern or IP run and its
//! conditions, its stored order (ranks among the bundle's answer rules, [`picket_rules::order::ranked`]),
//! its `unless` suppressors, and the expansions of the entities they name. **`has_answers`**, from
//! the same pass, says a block bundle's head holds any answer item. Both are computed over the
//! compiled rules after admission and entity refusal: [`OverridesBuilder`] takes the same items in
//! core's incremental build and in [`crate::compile::build`].

use std::collections::BTreeSet;
use std::sync::Arc;

use picket_rules::Flags;
use picket_rules::entity::{EntityTable, MAX_ENTITIES_PER_BUNDLE};
use picket_rules::matcher::BundlePurpose;
use picket_rules::rule::RichRule;

use crate::alloc::Allowance;
use crate::bytes::{ByteReader, object_id, to_hex};
use crate::ips::IpShardId;
use crate::patterns::{DEFAULT_BUDGET, PatternAdmit, PatternInput, PatternSegment};
use crate::reader::LoadError;
use crate::rich::{EntityCache, RichBuilder, RichSegment, check_rich_idx};
use crate::value::Value;
use crate::writer::{Blob, WriteError};

/// The file's name in a head and in the edge's stores.
pub const OVERRIDES: &str = "overrides.bin";
/// The file's magic.
pub const MAGIC: [u8; 8] = *b"PKTOVRD\0";
/// The codec this module writes and reads.
pub const CODEC: u32 = 1;

/// The bits an override key or run may carry.
const ALLOW_BITS: Flags = Flags(Flags::ALL_ALLOW.0 | Flags::HAS_RICH.0);
/// Bytes a loaded IPv4 / IPv6 run takes.
const V4_RUN: usize = std::mem::size_of::<(u32, u32, u64)>();
const V6_RUN: usize = std::mem::size_of::<(u128, u128, u64)>();

/// True for an allow-kind rich rule: an allow level, no block level and no answer. A rule mixing
/// allow and block bits (`A_EXACT|IMP_B_EXACT`, or `A_SUBS|B_EXACT` at the exact name) would
/// decide by its block bit wherever it is the higher level, so it is no allow.
pub fn is_allow_rule(r: &RichRule) -> bool {
    r.flags.intersects(Flags::ALL_ALLOW)
        && !r.flags.intersects(Flags::ALL_BLOCK)
        && r.dnsrewrite.is_none()
        && r.hosts_ip.is_none()
}

/// True for an answer rule: a `$dnsrewrite` (an exception's too) or a host mapping.
pub fn is_answer_rule(r: &RichRule) -> bool {
    r.dnsrewrite.is_some() || r.hosts_ip.is_some()
}

fn entity_prefixes(r: &RichRule) -> impl Iterator<Item = &str> {
    r.denyallow_entities
        .iter()
        .chain(r.unless.iter().flat_map(|s| s.denyallow_entities.iter()))
        .map(|e| e.prefix.as_str())
}

/// One item's rules, each with its JSON, sorted and distinct by it.
type Canon = Vec<(Vec<u8>, RichRule)>;

/// Rules as sorted, distinct JSON texts (the canonical order of one item's rules).
fn canonical(rules: &[&RichRule]) -> Canon {
    // Each rule as it reads back from its JSON (entities by prefix), so interning compares what
    // is written, whether or not the caller's rules are linked.
    let mut v: Vec<(Vec<u8>, RichRule)> = rules
        .iter()
        .map(|r| {
            let json = serde_json::to_vec(r).unwrap_or_default();
            let back = serde_json::from_slice(&json).unwrap_or_else(|_| (*r).clone());
            (json, back)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v.dedup_by(|a, b| a.0 == b.0);
    v
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
}

/// The head's `overrides` entry (#153 §5.1, §6.6): the blob, its size, what it costs an edge, and
/// what it takes of the layer's pattern and entity budget.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OverridesRef {
    pub blob: String,
    pub size: u64,
    /// The bytes the loaded part holds ([`OverridesPart::memory_usage`]).
    pub ram: u64,
    /// The transient peak while it loads.
    pub scratch: u64,
    /// The cost of its admitted patterns against [`DEFAULT_BUDGET`].
    pub pattern_cost: u64,
    /// The entities its rich rules name.
    pub entities: u32,
}

/// One run being merged with its neighbours.
#[derive(Clone)]
struct Pending<A> {
    first: A,
    last: A,
    key: Vec<u8>,
}

/// Merges adjacent runs with equal keys, handing each merged run to `out`.
struct Merger<A> {
    cur: Option<Pending<A>>,
}

impl<A: Copy + PartialEq> Merger<A> {
    fn new() -> Self {
        Merger { cur: None }
    }

    fn push(
        &mut self,
        first: A,
        last: A,
        key: Vec<u8>,
        next: impl Fn(A) -> Option<A>,
        out: &mut impl FnMut(Pending<A>),
    ) {
        if let Some(c) = self.cur.as_mut()
            && c.key == key
            && next(c.last) == Some(first)
        {
            c.last = last;
            return;
        }
        if let Some(c) = self.cur.replace(Pending { first, last, key }) {
            out(c);
        }
    }

    fn finish(&mut self, out: &mut impl FnMut(Pending<A>)) {
        if let Some(c) = self.cur.take() {
            out(c);
        }
    }
}

/// What [`OverridesBuilder::finish`] produced.
#[derive(Clone, Debug)]
pub struct BuiltOverrides {
    /// The file and its head entry; `None` for an allow bundle, whose heads carry no layer.
    pub file: Option<(Blob, OverridesRef)>,
    pub answers_digest: String,
    pub has_answers: bool,
}

/// Builds `overrides.bin`, `answers_digest` and `has_answers` from a head's compiled items: keys in
/// ascending order, then patterns in bundle order, then IP runs in ascending order (IPv4 first).
/// Each item comes with the rules of its rich set (none for a plain one).
pub struct OverridesBuilder {
    purpose: BundlePurpose,
    seed: u64,
    entities: EntityTable,
    keys: Vec<(Vec<u8>, u64)>,
    rich: RichBuilder,
    patterns: Vec<PatternInput>,
    used: BTreeSet<String>,
    v4: Vec<(u32, u32, u64)>,
    v6: Vec<(u128, u128, u64)>,
    v4_allow: Merger<u128>,
    v6_allow: Merger<u128>,
    v4_answer: Merger<u128>,
    v6_answer: Merger<u128>,
    digest: blake3::Hasher,
    answer_entities: BTreeSet<String>,
    has_answers: bool,
}

impl OverridesBuilder {
    /// A builder for a bundle of `purpose` hashing keys with `hash_seed`, whose rules link against
    /// `entities` (the bundle's table).
    pub fn new(purpose: BundlePurpose, hash_seed: u64, entities: &EntityTable) -> OverridesBuilder {
        let mut digest = blake3::Hasher::new();
        digest.update(b"picket answers 1\n");
        OverridesBuilder {
            purpose,
            seed: hash_seed,
            entities: entities.clone(),
            keys: Vec::new(),
            rich: RichBuilder::new(),
            patterns: Vec::new(),
            used: BTreeSet::new(),
            v4: Vec::new(),
            v6: Vec::new(),
            v4_allow: Merger::new(),
            v6_allow: Merger::new(),
            v4_answer: Merger::new(),
            v6_answer: Merger::new(),
            digest,
            answer_entities: BTreeSet::new(),
            has_answers: false,
        }
    }

    /// One answer item into the digest: its kind, what it is on, and its rules.
    fn answer(&mut self, kind: &[u8], on: &[u8], rules: &[(Vec<u8>, RichRule)]) {
        if rules.is_empty() {
            return;
        }
        if self.purpose == BundlePurpose::Block {
            self.has_answers = true;
        }
        let d = &mut self.digest;
        d.update(kind);
        d.update(&u64::try_from(on.len()).unwrap_or(u64::MAX).to_le_bytes());
        d.update(on);
        d.update(&u64::try_from(rules.len()).unwrap_or(u64::MAX).to_le_bytes());
        for (json, r) in rules {
            d.update(&u64::try_from(json.len()).unwrap_or(u64::MAX).to_le_bytes());
            d.update(json);
            self.answer_entities.extend(entity_prefixes(r).map(str::to_owned));
        }
    }

    /// The allow-kind rules interned as a set of the file's `rich.json`.
    fn allow_set(&mut self, rules: &[(Vec<u8>, RichRule)]) -> Option<u32> {
        if rules.is_empty() {
            return None;
        }
        let rs: Vec<RichRule> = rules.iter().map(|(_, r)| r.clone()).collect();
        for r in &rs {
            self.used.extend(entity_prefixes(r).map(str::to_owned));
        }
        Some(self.rich.set(&rs))
    }

    fn split<'r>(rules: impl IntoIterator<Item = &'r RichRule>) -> (Canon, Canon) {
        let rules: Vec<&RichRule> = rules.into_iter().collect();
        let allow: Vec<&RichRule> = rules.iter().copied().filter(|r| is_allow_rule(r)).collect();
        let answer: Vec<&RichRule> = rules.iter().copied().filter(|r| is_answer_rule(r)).collect();
        (canonical(&allow), canonical(&answer))
    }

    fn allow_value(&mut self, flags: Flags, allow: &[(Vec<u8>, RichRule)]) -> Option<u64> {
        let bits = flags.and(Flags::ALL_ALLOW);
        let set = self.allow_set(allow);
        match set {
            Some(s) => Some(Value::new(bits | Flags::HAS_RICH, s).0),
            None if !bits.is_empty() => Some(Value::flags_only(bits).0),
            None => None,
        }
    }

    /// A key (reversed name or IP literal key) with its value and the rules of its rich set.
    /// Keys come in ascending order.
    pub fn key<'r>(&mut self, key: &[u8], value: Value, rules: impl IntoIterator<Item = &'r RichRule>) {
        let (allow, answer) = Self::split(rules);
        self.answer(b"key", key, &answer);
        if self.purpose == BundlePurpose::Allow {
            return;
        }
        if let Some(v) = self.allow_value(value.levels(), &allow) {
            self.keys.push((key.to_vec(), v));
        }
    }

    /// A pattern, in bundle order: only an admitted one counts.
    pub fn pattern(&mut self, p: &PatternInput) {
        if !matches!(p.admit, PatternAdmit::Resident { .. } | PatternAdmit::Free) {
            return;
        }
        let rules: Vec<&RichRule> = p.spec.rich.iter().collect();
        let (allow, answer) = Self::split(rules);
        self.answer(b"pattern", p.spec.source.as_bytes(), &answer);
        if self.purpose == BundlePurpose::Allow {
            return;
        }
        let plain = p.spec.flags.and(Flags::ALL_ALLOW);
        let set = self.allow_set(&allow);
        let (flags, rich_set) = match set {
            Some(s) => (Flags::HAS_RICH, Some(s)),
            None if !plain.is_empty() && p.spec.rich.is_none() => (plain, None),
            None => return,
        };
        let mut spec = p.spec.clone();
        spec.flags = flags;
        if let (Some(r), Some((_, a))) = (spec.rich.as_mut(), allow.first()) {
            *r = a.clone();
        }
        self.patterns.push(PatternInput {
            spec,
            rich_set,
            admit: p.admit,
        });
    }

    /// An IP run of `shard` with the rules of its rich set. Runs come in ascending order, IPv4
    /// first.
    pub fn run<'r>(
        &mut self,
        shard: IpShardId,
        first: u128,
        last: u128,
        value: Value,
        rules: impl IntoIterator<Item = &'r RichRule>,
    ) {
        let (allow, answer) = Self::split(rules);
        let v4 = shard.is_v4();
        let next = |a: u128| a.checked_add(1);
        // Answer runs: adjacent ones with the same rules are one item, however block edits cut
        // them.
        if !answer.is_empty() {
            if self.purpose == BundlePurpose::Block {
                self.has_answers = true;
            }
            for (_, r) in &answer {
                self.answer_entities.extend(entity_prefixes(r).map(str::to_owned));
            }
        }
        let answer_key: Vec<u8> = answer
            .iter()
            .flat_map(|(j, _)| j.iter().copied().chain([0u8]))
            .collect();
        let mut done: Vec<Pending<u128>> = Vec::new();
        {
            let mut out = |p: Pending<u128>| done.push(p);
            let m = if v4 {
                &mut self.v4_answer
            } else {
                &mut self.v6_answer
            };
            if answer.is_empty() {
                m.finish(&mut out);
            } else {
                m.push(first, last, answer_key, next, &mut out);
            }
        }
        for p in done {
            self.flush_answer_run(v4, p);
        }
        if self.purpose == BundlePurpose::Allow {
            return;
        }
        let allow_value = self.allow_value(value.levels(), &allow);
        let mut runs: Vec<Pending<u128>> = Vec::new();
        {
            let mut out = |p: Pending<u128>| runs.push(p);
            let m = if v4 {
                &mut self.v4_allow
            } else {
                &mut self.v6_allow
            };
            match allow_value {
                Some(v) => m.push(first, last, v.to_le_bytes().to_vec(), next, &mut out),
                None => m.finish(&mut out),
            }
        }
        for p in runs {
            self.flush_allow_run(v4, p);
        }
    }

    fn flush_answer_run(&mut self, v4: bool, p: Pending<u128>) {
        let d = &mut self.digest;
        d.update(if v4 { b"run4" } else { b"run6" });
        d.update(&p.first.to_le_bytes());
        d.update(&p.last.to_le_bytes());
        d.update(&u64::try_from(p.key.len()).unwrap_or(u64::MAX).to_le_bytes());
        d.update(&p.key);
    }

    fn flush_allow_run(&mut self, v4: bool, p: Pending<u128>) {
        let mut b = [0u8; 8];
        for (d, s) in b.iter_mut().zip(p.key.iter()) {
            *d = *s;
        }
        let value = u64::from_le_bytes(b);
        if v4 {
            if let (Ok(f), Ok(l)) = (u32::try_from(p.first), u32::try_from(p.last)) {
                self.v4.push((f, l, value));
            }
        } else {
            self.v6.push((p.first, p.last, value));
        }
    }

    /// The file, its head entry, the digest and `has_answers`.
    pub fn finish(mut self) -> Result<BuiltOverrides, WriteError> {
        // The runs still open.
        let mut answers: Vec<(bool, Pending<u128>)> = Vec::new();
        self.v4_answer.finish(&mut |p| answers.push((true, p)));
        self.v6_answer.finish(&mut |p| answers.push((false, p)));
        for (v4, p) in answers {
            self.flush_answer_run(v4, p);
        }
        let mut allows: Vec<(bool, Pending<u128>)> = Vec::new();
        self.v4_allow.finish(&mut |p| allows.push((true, p)));
        self.v6_allow.finish(&mut |p| allows.push((false, p)));
        for (v4, p) in allows {
            self.flush_allow_run(v4, p);
        }
        // The entities the answer rules name, expanded.
        let mut answer_table = EntityTable::default();
        for p in &self.answer_entities {
            if let Some(e) = self.entities.get(p) {
                answer_table.insert(e);
            }
        }
        self.digest.update(b"entities");
        self.digest
            .update(&serde_json::to_vec(&answer_table).unwrap_or_default());
        let answers_digest = to_hex(self.digest.finalize().as_bytes());
        if self.purpose == BundlePurpose::Allow {
            return Ok(BuiltOverrides {
                file: None,
                answers_digest,
                has_answers: false,
            });
        }
        // The file: the entities its own rules name.
        let mut table = EntityTable::default();
        for p in &self.used {
            if let Some(e) = self.entities.get(p) {
                table.insert(e);
            }
        }
        self.rich.set_entities(table);
        let rich = if self.rich.slots() == (0, 0) {
            Vec::new()
        } else {
            self.rich.to_bytes()?
        };
        let patterns = if self.patterns.is_empty() {
            Vec::new()
        } else {
            crate::patterns::build(&self.patterns, DEFAULT_BUDGET)?.bytes
        };
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&CODEC.to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        put_len(&mut out, self.keys.len());
        for (k, v) in &self.keys {
            out.extend_from_slice(&u16::try_from(k.len()).unwrap_or(u16::MAX).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&v.to_le_bytes());
        }
        put_len(&mut out, self.v4.len());
        for (f, l, v) in &self.v4 {
            out.extend_from_slice(&f.to_le_bytes());
            out.extend_from_slice(&l.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        put_len(&mut out, self.v6.len());
        for (f, l, v) in &self.v6 {
            out.extend_from_slice(&f.to_le_bytes());
            out.extend_from_slice(&l.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        put_len(&mut out, rich.len());
        out.extend_from_slice(&rich);
        put_len(&mut out, patterns.len());
        out.extend_from_slice(&patterns);
        // The entry as the reader measures the file, so an edge's checks of it hold by
        // construction. No cap of the reader's stops it: a large file is published, with core's
        // guardrail, and an edge loads it only within its budget (#153 §6.7).
        let entry = overrides_entry(&out, self.seed).map_err(|e| WriteError::Overrides(e.to_string()))?;
        let blob = Blob::new(out);
        Ok(BuiltOverrides {
            file: Some((blob, entry)),
            answers_digest,
            has_answers: self.has_answers,
        })
    }
}

/// A head's overrides and answers from what it holds: its keys in ascending order, its pattern
/// inputs in bundle order and its runs by shard, their rich indices naming sets of `rich` (the
/// head's `rich.json` as built, whose entity table the rules link against).
pub fn overrides_of<'k>(
    purpose: BundlePurpose,
    hash_seed: u64,
    rich: &RichBuilder,
    keys: impl IntoIterator<Item = (&'k [u8], Value)>,
    patterns: &[PatternInput],
    runs: &std::collections::BTreeMap<IpShardId, Vec<crate::ips::Run>>,
) -> Result<BuiltOverrides, WriteError> {
    let mut ob = OverridesBuilder::new(purpose, hash_seed, rich.entities());
    for (k, v) in keys {
        ob.key(
            k,
            v,
            v.rich_idx().map(|i| rich.set_rules(i)).into_iter().flatten(),
        );
    }
    for p in patterns {
        ob.pattern(p);
    }
    for (id, rs) in runs {
        for r in rs {
            let rules = r
                .value
                .rich_idx()
                .map(|i| rich.set_rules(i))
                .into_iter()
                .flatten();
            ob.run(*id, r.first, r.last, r.value, rules);
        }
    }
    ob.finish()
}

/// `overrides.bin`'s head entry, as the reader measures the file: its id and size, what the
/// loaded part holds (`ram`), its file plus the patterns' own building while it loads
/// (`scratch`), and what it takes of a layer's pattern and entity budget.
pub fn overrides_entry(bytes: &[u8], hash_seed: u64) -> Result<OverridesRef, LoadError> {
    let id = object_id(bytes);
    // Measured as read, even with a rule naming an entity the file doesn't carry (which the
    // edge refuses): the figures are what the file would cost.
    let (p, rich_peak_above_ram) = OverridesPart::load(
        Arc::from("cost"),
        &id,
        bytes,
        hash_seed,
        &Allowance::unlimited(),
        None,
        true,
    )?;
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let patterns = u64::try_from(p.data.patterns.memory_usage()).unwrap_or(u64::MAX);
    let rich_peak = u64::try_from(rich_peak_above_ram).unwrap_or(u64::MAX);
    Ok(OverridesRef {
        blob: id,
        size: len,
        ram: u64::try_from(p.memory_usage()).unwrap_or(u64::MAX),
        scratch: len.saturating_add(patterns.max(rich_peak)),
        pattern_cost: p.pattern_cost(),
        entities: p.entities(),
    })
}

/// The allow keys of a loaded `overrides.bin`: one arena of the keys in ascending order, the end
/// of each, and its value, searched by bisection. Unlike an overlay it has no entry cap: what
/// bounds it is the step's allowance, charged before it is built.
#[derive(Debug, Default)]
struct KeyTable {
    arena: Vec<u8>,
    ends: Vec<u32>,
    values: Vec<u64>,
}

/// Bytes a key takes in the table beside its own: its end and its value.
const KEY_ENTRY: usize = std::mem::size_of::<u32>() + std::mem::size_of::<u64>();

impl KeyTable {
    fn len(&self) -> usize {
        self.values.len()
    }

    fn key(&self, i: usize) -> &[u8] {
        let start = match i.checked_sub(1) {
            Some(p) => self.ends.get(p).copied().unwrap_or(0),
            None => 0,
        };
        let end = self.ends.get(i).copied().unwrap_or(start);
        let (s, e) = (
            usize::try_from(start).unwrap_or(usize::MAX),
            usize::try_from(end).unwrap_or(usize::MAX),
        );
        self.arena.get(s..e).unwrap_or(&[])
    }

    fn get(&self, key: &[u8]) -> Option<u64> {
        let (mut lo, mut hi) = (0usize, self.len());
        while lo < hi {
            let mid = lo.midpoint(hi);
            match self.key(mid).cmp(key) {
                // `mid < hi <= len`, so this can't overflow.
                std::cmp::Ordering::Less => lo = mid.saturating_add(1),
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return self.values.get(mid).copied(),
            }
        }
        None
    }

    fn memory_usage(&self) -> usize {
        self.arena
            .capacity()
            .saturating_add(self.ends.capacity().saturating_mul(4))
            .saturating_add(self.values.capacity().saturating_mul(8))
    }
}

/// An IPv4 allow run: first address, last address, value.
pub type V4Run = (u32, u32, u64);
/// An IPv6 allow run: first address, last address, value.
pub type V6Run = (u128, u128, u64);

/// A loaded `overrides.bin`.
#[derive(Debug)]
pub struct OverridesData {
    keys: KeyTable,
    v4: Vec<(u32, u32, u64)>,
    v6: Vec<(u128, u128, u64)>,
    rich: RichSegment,
    patterns: PatternSegment,
    /// The admission cost of its patterns, as written.
    pattern_cost: u64,
    /// The entities its rich rules name (their `unless` suppressors included), each once.
    entities: u32,
    memory: usize,
}

/// One head's overrides in a layer: the head it names and its loaded file (shared, by blob, with
/// another head's that has the same file).
#[derive(Clone, Debug)]
pub struct OverridesPart {
    pub head: Arc<str>,
    pub blob: Arc<str>,
    data: Arc<OverridesData>,
}

fn bad(what: &str) -> LoadError {
    LoadError::Overrides(what.to_string())
}

fn check_value(v: u64, rich: &RichSegment) -> Result<(), LoadError> {
    let value = Value(v);
    if v & !Value::DEFINED != 0 || !ALLOW_BITS.contains(value.flags()) {
        return Err(bad("a value carries more than allow bits"));
    }
    if value.levels().is_empty() && value.rich_idx().is_none() {
        return Err(bad("a value allows nothing"));
    }
    check_rich_idx(value.rich_idx(), rich).map_err(LoadError::Overrides)
}

impl OverridesPart {
    /// Parses and checks `overrides.bin` against its head entry `entry` (keys hashed with
    /// `hash_seed`) within a step's allowance (#153 §5.3): each table is charged before it is
    /// built, and what the part holds stays charged. A file that isn't what the entry claims (its
    /// id, size, `pattern_cost` or `entities`, which [`layer_fits`] trusted) is refused.
    pub fn load_within(
        head: Arc<str>,
        entry: &OverridesRef,
        bytes: &[u8],
        hash_seed: u64,
        allowance: &Allowance,
    ) -> Result<OverridesPart, LoadError> {
        Self::load_within_cached(head, entry, bytes, hash_seed, allowance, None)
    }

    /// [`OverridesPart::load_within`] reusing compiled entity tries from `cache` when present.
    pub fn load_within_cached(
        head: Arc<str>,
        entry: &OverridesRef,
        bytes: &[u8],
        hash_seed: u64,
        allowance: &Allowance,
        cache: Option<&EntityCache>,
    ) -> Result<OverridesPart, LoadError> {
        let (p, _) = Self::load(head, &entry.blob, bytes, hash_seed, allowance, cache, false)?;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size != entry.size {
            return Err(bad(&format!(
                "{size} bytes, where its head entry claims {}",
                entry.size
            )));
        }
        if p.pattern_cost() != entry.pattern_cost {
            return Err(bad(&format!(
                "its patterns cost {}, where its head entry claims {}",
                p.pattern_cost(),
                entry.pattern_cost
            )));
        }
        if p.entities() != entry.entities {
            return Err(bad(&format!(
                "its rules name {} entities, where its head entry claims {}",
                p.entities(),
                entry.entities
            )));
        }
        Ok(p)
    }

    /// [`OverridesPart::load_within`] of blob `id` without a head entry to hold it to: every check
    /// but the claims (tools, fuzzing, and the entry's own measure).
    pub fn parse_within(
        head: Arc<str>,
        id: &str,
        bytes: &[u8],
        hash_seed: u64,
        allowance: &Allowance,
    ) -> Result<OverridesPart, LoadError> {
        Self::load(head, id, bytes, hash_seed, allowance, None, false).map(|(p, _)| p)
    }

    fn load(
        head: Arc<str>,
        id: &str,
        bytes: &[u8],
        hash_seed: u64,
        allowance: &Allowance,
        cache: Option<&EntityCache>,
        unlinked_ok: bool,
    ) -> Result<(OverridesPart, usize), LoadError> {
        crate::head::verify_blob(bytes, id)?;
        let mut r = ByteReader::new(bytes);
        let t = |_| bad("truncated");
        if r.array::<8>().map_err(t)? != MAGIC {
            return Err(bad("not an overrides file"));
        }
        let codec = r.u32().map_err(t)?;
        if codec != CODEC {
            return Err(bad(&format!("codec {codec} is not supported")));
        }
        if r.u64().map_err(t)? != hash_seed {
            return Err(bad("for another hash seed"));
        }
        // Keys: each at least 11 bytes. A first pass checks them and sums their bytes without
        // holding anything; the table is charged whole before it is built.
        let n = usize::try_from(r.u32().map_err(t)?).map_err(|_| bad("too many keys"))?;
        if n > r.remaining() / 11 {
            return Err(bad("too many keys"));
        }
        let keys_at = r.position();
        let mut key_bytes = 0usize;
        {
            let mut prev: Option<&[u8]> = None;
            for _ in 0..n {
                let len = usize::from(r.u16().map_err(t)?);
                let k = r.bytes(len).map_err(t)?;
                r.u64().map_err(t)?;
                if !crate::delta::valid_key(k) {
                    return Err(bad("a key isn't a valid key"));
                }
                if prev.is_some_and(|p| p >= k) {
                    return Err(bad("keys out of order"));
                }
                prev = Some(k);
                key_bytes = key_bytes.saturating_add(k.len());
            }
        }
        if u32::try_from(key_bytes).is_err() {
            return Err(bad("too many key bytes"));
        }
        allowance.charge(
            u64::try_from(n.saturating_mul(KEY_ENTRY).saturating_add(key_bytes)).unwrap_or(u64::MAX),
            "overrides.bin keys",
        )?;
        let mut keys = KeyTable {
            arena: Vec::with_capacity(key_bytes),
            ends: Vec::with_capacity(n),
            values: Vec::with_capacity(n),
        };
        {
            let mut kr = ByteReader::new(bytes.get(keys_at..).unwrap_or(&[]));
            for _ in 0..n {
                let len = usize::from(kr.u16().map_err(t)?);
                keys.arena.extend_from_slice(kr.bytes(len).map_err(t)?);
                keys.ends
                    .push(u32::try_from(keys.arena.len()).map_err(|_| bad("too many key bytes"))?);
                keys.values.push(kr.u64().map_err(t)?);
            }
        }
        let runs4 = usize::try_from(r.u32().map_err(t)?).map_err(|_| bad("too many runs"))?;
        if runs4 > r.remaining() / 16 {
            return Err(bad("too many runs"));
        }
        allowance.charge(
            u64::try_from(runs4.saturating_mul(V4_RUN)).unwrap_or(u64::MAX),
            "overrides.bin IPv4 runs",
        )?;
        let mut v4: Vec<(u32, u32, u64)> = Vec::with_capacity(runs4);
        for _ in 0..runs4 {
            let (f, l, v) = (r.u32().map_err(t)?, r.u32().map_err(t)?, r.u64().map_err(t)?);
            if f > l || v4.last().is_some_and(|&(_, pl, _)| pl >= f) {
                return Err(bad("IPv4 runs out of order"));
            }
            v4.push((f, l, v));
        }
        let runs6 = usize::try_from(r.u32().map_err(t)?).map_err(|_| bad("too many runs"))?;
        if runs6 > r.remaining() / 40 {
            return Err(bad("too many runs"));
        }
        allowance.charge(
            u64::try_from(runs6.saturating_mul(V6_RUN)).unwrap_or(u64::MAX),
            "overrides.bin IPv6 runs",
        )?;
        let mut v6: Vec<(u128, u128, u64)> = Vec::with_capacity(runs6);
        for _ in 0..runs6 {
            let (f, l, v) = (r.u128().map_err(t)?, r.u128().map_err(t)?, r.u64().map_err(t)?);
            if f > l || v6.last().is_some_and(|&(_, pl, _)| pl >= f) {
                return Err(bad("IPv6 runs out of order"));
            }
            v6.push((f, l, v));
        }
        let rich_len = usize::try_from(r.u32().map_err(t)?).map_err(|_| bad("rich.json"))?;
        let rich_bytes = r.bytes(rich_len).map_err(t)?;
        let (rich, rich_peak_above_ram) = if rich_bytes.is_empty() {
            (RichSegment::empty(), 0usize)
        } else {
            let limit = usize::try_from(allowance.remaining()).unwrap_or(usize::MAX);
            let (s, peak) = RichSegment::from_bytes_within_cached_with_peak(rich_bytes, limit, cache)?;
            let peak_above = if unlinked_ok {
                peak.saturating_sub(s.memory_usage())
            } else {
                0
            };
            allowance.charge(
                u64::try_from(s.memory_usage()).unwrap_or(u64::MAX),
                "overrides.bin rich rules",
            )?;
            (s, peak_above)
        };
        if rich.unlinked() > 0 && !unlinked_ok {
            return Err(bad(&format!(
                "{} rich rules name an entity the file doesn't carry",
                rich.unlinked()
            )));
        }
        let mut named: BTreeSet<&str> = BTreeSet::new();
        for i in 0..rich.rule_count() {
            let Some(x) = rich.rule(u32::try_from(i).unwrap_or(u32::MAX)) else {
                continue;
            };
            if !x.is_allow_rule() {
                return Err(bad("a rich rule isn't an allow"));
            }
            x.for_each_entity_prefix(|p| {
                named.insert(p);
            });
        }
        let entities = u32::try_from(named.len()).unwrap_or(u32::MAX);
        drop(named);
        let pat_len = usize::try_from(r.u32().map_err(t)?).map_err(|_| bad("patterns.bin"))?;
        let pat_bytes = r.bytes(pat_len).map_err(t)?;
        if r.remaining() != 0 {
            return Err(bad("trailing bytes"));
        }
        let patterns = if pat_bytes.is_empty() {
            PatternSegment::empty()
        } else {
            let p = PatternSegment::from_bytes(pat_bytes, DEFAULT_BUDGET)?;
            allowance.charge(
                u64::try_from(p.memory_usage()).unwrap_or(u64::MAX),
                "overrides.bin patterns",
            )?;
            p
        };
        if patterns.over_budget() > 0 {
            return Err(bad("patterns past the budget"));
        }
        for i in 0..patterns.len() {
            let Some(p) = patterns.get(u32::try_from(i).unwrap_or(u32::MAX)) else {
                continue;
            };
            let f = p.flags();
            if !ALLOW_BITS.contains(f) || (f.and(Flags::ALL_ALLOW).is_empty() && p.rich_set().is_none()) {
                return Err(bad("a pattern isn't an allow"));
            }
        }
        check_rich_idx(patterns.max_rich_idx(), &rich).map_err(LoadError::Overrides)?;
        for v in &keys.values {
            check_value(*v, &rich)?;
        }
        for (_, _, v) in &v4 {
            check_value(*v, &rich)?;
        }
        for (_, _, v) in &v6 {
            check_value(*v, &rich)?;
        }
        let pattern_cost = u64::try_from(patterns.cost()).unwrap_or(u64::MAX);
        let memory = keys
            .memory_usage()
            .saturating_add(v4.capacity().saturating_mul(V4_RUN))
            .saturating_add(v6.capacity().saturating_mul(V6_RUN))
            .saturating_add(rich.memory_usage())
            .saturating_add(patterns.memory_usage());
        Ok((
            OverridesPart {
                head,
                blob: Arc::from(id),
                data: Arc::new(OverridesData {
                    keys,
                    v4,
                    v6,
                    rich,
                    patterns,
                    pattern_cost,
                    entities,
                    memory,
                }),
            },
            rich_peak_above_ram,
        ))
    }

    /// The same file as head `head`'s overrides.
    pub fn for_head(&self, head: Arc<str>) -> OverridesPart {
        OverridesPart {
            head,
            blob: Arc::clone(&self.blob),
            data: Arc::clone(&self.data),
        }
    }

    /// The bytes the loaded file holds.
    pub fn memory_usage(&self) -> usize {
        self.data.memory
    }

    /// The allocation this part holds, by address with its bytes (shared parts count once).
    pub fn allocation(&self) -> (*const (), usize) {
        (Arc::as_ptr(&self.data).cast(), self.data.memory)
    }

    /// Adds this part's allocations (tables + embedded rich segment's own buffers under the
    /// `OverridesData` pointer, plus each shared entity prefix and trie under its own `Arc`
    /// pointer) to `seen` so keys can never collide regardless of struct field layout and shared
    /// entity tries count once across parts.
    pub fn allocations(&self, seen: &mut std::collections::HashMap<*const (), usize>) {
        Self::allocations_of(&self.data, seen);
    }

    /// Same as [`OverridesPart::allocations`] from a live [`Arc<OverridesData>`] (e.g. upgraded
    /// from [`OverridesPart::weak`] for lingering accounting).
    pub fn allocations_of(data: &Arc<OverridesData>, seen: &mut std::collections::HashMap<*const (), usize>) {
        let own = data
            .memory
            .saturating_sub(data.rich.memory_usage())
            .saturating_add(data.rich.own_memory_usage());
        seen.insert(Arc::as_ptr(data).cast(), own);
        data.rich.entity_allocations(seen);
    }

    /// The allocation this part holds, held weakly: alive while any bundle or query holds the
    /// part (the config swap counts a dropped layer as lingering until it is freed).
    pub fn weak(&self) -> std::sync::Weak<OverridesData> {
        Arc::downgrade(&self.data)
    }

    /// The value of `key`, when it is an allow key.
    pub fn get(&self, key: &[u8]) -> Option<Value> {
        self.data.keys.get(key).map(Value)
    }

    /// The admission cost of its patterns, as written (its head entry's `pattern_cost`).
    pub fn pattern_cost(&self) -> u64 {
        self.data.pattern_cost
    }

    /// The entities its rich rules name, each once (its head entry's `entities`).
    pub fn entities(&self) -> u32 {
        self.data.entities
    }

    /// The value of an address's allow run.
    pub fn get_ip(&self, ip: std::net::IpAddr) -> Option<Value> {
        match ip {
            std::net::IpAddr::V4(a) => crate::ips::range_get(&self.data.v4, u32::from(a)).map(Value),
            std::net::IpAddr::V6(a) => crate::ips::range_get(&self.data.v6, u128::from(a)).map(Value),
        }
    }

    /// The allow-kind rich rules.
    pub fn rich(&self) -> &RichSegment {
        &self.data.rich
    }

    /// The allow patterns.
    pub fn patterns(&self) -> &PatternSegment {
        &self.data.patterns
    }

    /// Allow keys held.
    pub fn key_count(&self) -> usize {
        self.data.keys.len()
    }

    /// Allow runs held (IPv4, IPv6).
    pub fn run_counts(&self) -> (usize, usize) {
        (self.data.v4.len(), self.data.v6.len())
    }

    /// The allow runs as (first, last, value), IPv4 and IPv6 (tests, tools and fuzzing).
    pub fn runs(&self) -> (&[V4Run], &[V6Run]) {
        (&self.data.v4, &self.data.v6)
    }

    /// Every allow key and its value, in ascending order (tests and tools).
    pub fn keys(&self) -> Vec<(Vec<u8>, Value)> {
        let k = &self.data.keys;
        (0..k.len())
            .map(|i| (k.key(i).to_vec(), Value(k.values.get(i).copied().unwrap_or(0))))
            .collect()
    }
}

/// The bound a layer's parts share (#153 §5.2): their patterns' costs within the pattern
/// admission limit of [`DEFAULT_BUDGET`], their entities within the per-bundle cap.
pub fn layer_fits(entries: &[&OverridesRef]) -> Result<(), String> {
    let cost = entries.iter().fold(0u64, |n, e| n.saturating_add(e.pattern_cost));
    let limit =
        u64::try_from(picket_rules::matcher::pattern_admission_limit(DEFAULT_BUDGET)).unwrap_or(u64::MAX);
    if cost > limit {
        return Err(format!(
            "its patterns cost {cost} bytes, past the {limit} a layer may hold"
        ));
    }
    let ents = entries
        .iter()
        .fold(0u64, |n, e| n.saturating_add(u64::from(e.entities)));
    let cap = u64::try_from(MAX_ENTITIES_PER_BUNDLE).unwrap_or(u64::MAX);
    if ents > cap {
        return Err(format!(
            "its rules name {ents} entities, past the {cap} a layer may hold"
        ));
    }
    Ok(())
}
