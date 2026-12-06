//! `rich.json` (bundles.md §4): the bundle's modifier rules (`$dnstype`, `$client`, `$ctag`,
//! `$denyallow`, `$dnsrewrite`, conditionally `$badfilter`ed rules) and host-IP mappings.
//!
//! ```jsonc
//! {"format": 1,
//!  "entities": [{"prefix": "tracker", "rules": [...]}],   // EntityExpander::table(), once
//!  "rules": [RichRule, ...],                               // distinct rules
//!  "sets": [[0, 3], [1], ...]}                             // a key's, run's or pattern's rules
//! ```
//!
//! A key, IP run or pattern with `HAS_RICH` carries a `rich_idx` naming one set. Each
//! `$dnsrewrite` rule carries `order`, urlfilter's matched-rule order, which orders a query's
//! rewrites ([`picket_rules::order::sequence`]). `$denyallow` entities are written once, in
//! `entities`; rules reference them by prefix and the reader links them into compact flat lookup
//! tries. A rule whose entity isn't in the table stays unexpanded: a block or rewrite naming it
//! applies to nothing (fail safe), and the reader counts it ([`RichSegment::unlinked`]).
//!
//! **In-memory layout (#67):** a loaded [`RichSegment`] stores all rules in one flat byte arena
//! (`rule_data` + `rule_offsets`), all sets in a flat CSR array (`set_ends` + `set_elems`), and
//! only the distinct [`PublicSuffixTrie`] lookup tries referenced by at least one rule. Evaluation
//! ([`RichRuleRef::conditions_match`]) reads directly from the byte arena without heap
//! allocations. Across `rich.json` updates, an optional [`EntityCache`] reuses live entity tries
//! (and skips re-parsing unchanged `"entities"` sections) via weak references.
//!
//! **Indices are stable** (bundles.md §6 "Each active part reads rich rules from the `rich.json` of
//! its own head"; edge.md §13; review round 1, B6). A head moves the parts it leaves unchanged to
//! itself, and they then read the new head's `rich.json` with the indices they were written with.
//! So every build but a whole-bundle one (every shard, IP shard and segment rebuilt in the same
//! head: a new bundle or a format change) starts from the previous head's segment
//! ([`RichBuilder::from_previous`]): incremental builds and per-shard compaction alike. A live
//! rule or set keeps its index for as long as anything references it; dead ones are reclaimed by
//! [`RichBuilder::retain_sets`], which empties them, and later builds reuse their slots (lowest
//! first). That is safe because a part only moves to a head unchanged, so everything it references
//! is live there; parts still from an older head read that head's segment. Each part checks at
//! load, and when it moves to a head, that every index it holds names a set of the segment it reads
//! (`LoadError`, never a silent "no rules").
//!
//! **Limits** (README §2 "Bounded", "Untrusted input"; edge.md §17; B8; review round 2, CR1):
//! the reader parses under a memory budget ([`MAX_RICH_MEMORY`]) that every allocation of the
//! parsed segment and its transient parse scratch is charged to as it is made. It also counts
//! rules, sets, set elements, entities and each entity's suffix rules while parsing. So a file of
//! millions of tiny items is refused once the budget or a count is spent, before it costs more,
//! and [`RichSegment::memory_usage`] reports the memory the parsed segment really holds, not the
//! JSON's length. The writer refuses to write a segment the reader would refuse
//! ([`RichBuilder::to_bytes`] parses its output as the reader does).

mod codec;
mod parse;

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use picket_rules::Flags;
use picket_rules::entity::{EntityExpansion, EntityTable, MAX_ENTITIES_PER_BUNDLE, trie_memory_usage};
use picket_rules::mem::{alloc_bytes, hash_map_bytes, string_bytes, vec_bytes};
use picket_rules::modifiers::{ClientCond, DnsTypeCond, NameSemantics, QueryCtx, TagCond};
use picket_rules::name::RuleName;
use picket_rules::order::MatchOrder;
use picket_rules::psl::PublicSuffixTrie;
use picket_rules::rewrite::{DnsRewrite, RewriteValue};
use picket_rules::rule::{RichRule, Suppressor};
use serde::Serialize;
use smallvec::SmallVec;

pub use self::codec::DnsRewriteRef;
use self::codec::{
    BIT_CLIENT, BIT_CTAG, BIT_DENYALLOW, BIT_DNSREWRITE, BIT_DNSTYPE, BIT_ENTITIES, BIT_HOSTS_V4,
    BIT_HOSTS_V6, BIT_UNEXPANDED_OWN, BIT_UNEXPANDED_UNLESS, EntitySlot, conditions_match, decode_rich_rule,
    decoded_rich_rule_heap_bytes, for_each_entity_prefix, read_dnsrewrite, read_dnsrewrite_ref, read_header,
    read_hosts_ip, read_order, rules_eq,
};
pub use self::parse::EntityCache;
use crate::charge::LIMITS;

const FORMAT: u32 = 1;

/// Largest `rich.json` the reader accepts.
pub const MAX_RICH_BYTES: usize = 64 * 1024 * 1024;
/// Most memory a parsed `rich.json` may hold: 96 MiB, a quarter of the default
/// `bundle_budget_mib` (edge.md §17). Policy bound (owner to confirm).
pub const MAX_RICH_MEMORY: usize = 96 * 1024 * 1024;
/// Most rules: 128 Ki. bundles.md §2 warns from 10k host-IP mappings. Policy bound (owner to confirm).
pub const MAX_RULES: usize = 128 * 1024;
/// Most sets.
pub const MAX_SETS: usize = 256 * 1024;
/// Most rules in one set.
pub const MAX_SET_LEN: usize = 65_536;
/// Most set elements in all.
pub const MAX_SET_ELEMENTS: usize = 1024 * 1024;
/// Longest suffix rule an entity may carry: a name of at most 253 bytes with its `*.` or `!`.
pub const MAX_SUFFIX_RULE: usize = 256;

/// Heap bytes of an `Arc<str>` allocation (16-byte refcount header + UTF-8 bytes, glibc rounded).
pub(super) fn arc_str_bytes(s: &str) -> usize {
    alloc_bytes(16usize.saturating_add(s.len()))
}

/// Heap bytes of the `Arc<RichSegment>` outer allocation (16-byte refcount header + `RichSegment`).
pub(super) fn rich_arc_shell() -> usize {
    alloc_bytes(16usize.saturating_add(std::mem::size_of::<RichSegment>()))
}

/// Why a `rich.json` is refused.
#[derive(Debug, thiserror::Error)]
pub enum RichError {
    #[error("rich.json is larger than {MAX_RICH_BYTES} bytes")]
    TooLarge,
    #[error("rich.json: {0}")]
    Json(serde_json::Error),
    #[error("rich.json format {0} is not supported")]
    Format(u32),
    #[error("{LIMITS}")]
    Limits,
    #[error("set {0} names a rule that doesn't exist")]
    Index(usize),
}

impl From<serde_json::Error> for RichError {
    fn from(e: serde_json::Error) -> Self {
        if e.is_data() && e.to_string().starts_with(LIMITS) {
            RichError::Limits
        } else {
            RichError::Json(e)
        }
    }
}

#[derive(Serialize)]
struct RichFileOut<'a> {
    format: u32,
    entities: &'a EntityTable,
    rules: &'a [RichRule],
    sets: &'a [Vec<u32>],
}

/// Builds a `rich.json`: interns rules and sets so each is written once, keeping every index it
/// was seeded with (see the module docs).
#[derive(Default)]
pub struct RichBuilder {
    rules: Vec<RichRule>,
    rule_index: HashMap<RichRule, u32>,
    sets: Vec<Vec<u32>>,
    set_index: HashMap<Vec<u32>, u32>,
    entities: EntityTable,
    /// Reclaimed slots, reused lowest first.
    free_rules: BTreeSet<u32>,
    free_sets: BTreeSet<u32>,
}

/// Heap bytes owned exclusively by one materialized [`RichRule`] (excluding shared entity tries
/// already charged in [`EntityTable`]).
fn rich_rule_heap_bytes(r: &RichRule) -> usize {
    fn dnstype_bytes(c: &DnsTypeCond) -> usize {
        vec_bytes::<u16>(c.permitted.capacity()).saturating_add(vec_bytes::<u16>(c.restricted.capacity()))
    }
    fn str_vec_bytes(v: &[String], cap: usize) -> usize {
        v.iter().fold(vec_bytes::<String>(cap), |acc, s| {
            acc.saturating_add(string_bytes(s, s.capacity()))
        })
    }
    fn client_bytes(c: &ClientCond) -> usize {
        str_vec_bytes(&c.permitted.names, c.permitted.names.capacity())
            .saturating_add(str_vec_bytes(&c.permitted.nets, c.permitted.nets.capacity()))
            .saturating_add(str_vec_bytes(&c.restricted.names, c.restricted.names.capacity()))
            .saturating_add(str_vec_bytes(&c.restricted.nets, c.restricted.nets.capacity()))
    }
    fn tag_bytes(c: &TagCond) -> usize {
        str_vec_bytes(&c.permitted, c.permitted.capacity())
            .saturating_add(str_vec_bytes(&c.restricted, c.restricted.capacity()))
    }
    fn denyallow_bytes(v: &[RuleName], cap: usize) -> usize {
        v.iter().fold(vec_bytes::<RuleName>(cap), |acc, n| {
            acc.saturating_add(string_bytes(n.as_str(), n.as_str().len()))
        })
    }
    fn entities_bytes(v: &[EntityExpansion], cap: usize) -> usize {
        v.iter().fold(vec_bytes::<EntityExpansion>(cap), |acc, e| {
            acc.saturating_add(string_bytes(&e.prefix, e.prefix.capacity()))
        })
    }
    fn rewrite_bytes(rw: &DnsRewrite) -> usize {
        let mut total = rw.cname.as_ref().map_or(0, |c| string_bytes(c, c.capacity()));
        if let Some(val) = &rw.value {
            total = total.saturating_add(match val {
                RewriteValue::Ip(_) => 0,
                RewriteValue::Text(s) | RewriteValue::Ptr(s) => string_bytes(s, s.capacity()),
                RewriteValue::Mx { exchange, .. } => string_bytes(exchange, exchange.capacity()),
                RewriteValue::Srv { target, .. } => string_bytes(target, target.capacity()),
                RewriteValue::Svcb { target, params, .. } => params.iter().fold(
                    string_bytes(target, target.capacity())
                        .saturating_add(vec_bytes::<(String, String)>(params.capacity())),
                    |acc, (k, v)| {
                        acc.saturating_add(string_bytes(k, k.capacity()))
                            .saturating_add(string_bytes(v, v.capacity()))
                    },
                ),
            });
        }
        total
    }

    let mut total = 0usize;
    if let Some(c) = &r.dnstype {
        total = total.saturating_add(dnstype_bytes(c));
    }
    if let Some(c) = &r.client {
        total = total.saturating_add(client_bytes(c));
    }
    if let Some(c) = &r.ctag {
        total = total.saturating_add(tag_bytes(c));
    }
    total = total
        .saturating_add(denyallow_bytes(&r.denyallow, r.denyallow.capacity()))
        .saturating_add(entities_bytes(
            &r.denyallow_entities,
            r.denyallow_entities.capacity(),
        ));
    if let Some(rw) = &r.dnsrewrite {
        total = total.saturating_add(rewrite_bytes(rw));
    }
    total = total.saturating_add(vec_bytes::<Suppressor>(r.unless.capacity()));
    for s in &r.unless {
        if let Some(c) = &s.dnstype {
            total = total.saturating_add(dnstype_bytes(c));
        }
        total = total
            .saturating_add(denyallow_bytes(&s.denyallow, s.denyallow.capacity()))
            .saturating_add(entities_bytes(
                &s.denyallow_entities,
                s.denyallow_entities.capacity(),
            ));
    }
    total
}

fn insert_free_slot(
    free: &mut BTreeSet<u32>,
    idx: u32,
    budget: &crate::charge::Budget,
) -> Result<(), RichError> {
    // Rust `BTreeSet<u32>` allocates a ~160 B leaf node on first insert and splits at ~6 entries.
    let node_charge = if free.is_empty() { alloc_bytes(160) } else { 32 };
    budget
        .charge::<serde_json::Error>(node_charge)
        .map_err(|_| RichError::Limits)?;
    free.insert(idx);
    Ok(())
}

fn charge_map_insert<K: Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    key: K,
    val: V,
    map_charged: &mut usize,
    budget: &crate::charge::Budget,
) -> Result<(), RichError> {
    let next_map = parse::projected_hash_map_bytes(map, true);
    if next_map > *map_charged {
        budget
            .charge::<serde_json::Error>(next_map)
            .map_err(|_| RichError::Limits)?;
        budget.refund(*map_charged);
        *map_charged = next_map;
    }
    map.insert(key, val);
    let actual_map = hash_map_bytes(map);
    if actual_map > *map_charged {
        budget
            .charge::<serde_json::Error>(actual_map.saturating_sub(*map_charged))
            .map_err(|_| RichError::Limits)?;
    } else {
        budget.refund(map_charged.saturating_sub(actual_map));
    }
    *map_charged = actual_map;
    Ok(())
}

impl RichBuilder {
    /// A builder for a whole-bundle build, where every part is rebuilt in the same head (a new
    /// bundle, or a format change): indices start from zero.
    pub fn new() -> RichBuilder {
        RichBuilder::default()
    }

    /// A builder seeded with the previous head's `rich.json`, for every other build (incremental,
    /// or a per-shard compaction): every rule and set keeps its index, so the `rich_idx` of keys
    /// and runs the build doesn't touch stays valid against the new segment. Empty slots (from
    /// [`RichBuilder::retain_sets`]) are reused before the arrays grow.
    pub fn from_previous(data: &[u8]) -> Result<RichBuilder, RichError> {
        let out = parse::load(data, MAX_RICH_MEMORY, None, true)?;
        let budget = out.budget;
        let charge = |bytes: usize| {
            budget
                .charge::<serde_json::Error>(bytes)
                .map_err(|_| RichError::Limits)
        };
        let entities = out.table.unwrap_or_default();
        let seg = out.segment;
        let mut b = RichBuilder {
            entities,
            ..RichBuilder::default()
        };
        // A reclaimed rule slot is an empty rule no set names (an empty rule a set does name keeps
        // its slot, so reuse can't change that set).
        let rule_count = seg.rule_count();
        let named_bytes = vec_bytes::<bool>(rule_count);
        charge(named_bytes)?;
        let mut named = Vec::new();
        named.reserve_exact(rule_count);
        named.resize(rule_count, false);
        for s_idx in 0..seg.set_count() {
            let s_u32 = u32::try_from(s_idx).unwrap_or(u32::MAX);
            for &r_idx in seg.set(s_u32) {
                if let Some(slot) = usize::try_from(r_idx).ok().and_then(|i| named.get_mut(i)) {
                    *slot = true;
                }
            }
        }
        // Linked rules, so a rule the compiler interns again (entities expanded) compares equal.
        charge(vec_bytes::<RichRule>(rule_count))?;
        b.rules.reserve_exact(rule_count);
        let mut rule_map_charged = 0usize;
        for i in 0..rule_count {
            let idx = u32::try_from(i).unwrap_or(u32::MAX);
            let rr = seg.rule(idx);
            let pre_heap = rr
                .and_then(|v| decoded_rich_rule_heap_bytes(v.bytes, v.entities))
                .unwrap_or(0);
            charge(pre_heap)?;
            let r = rr
                .and_then(|v| v.to_rich_rule_with_table(&b.entities))
                .unwrap_or_default();
            let actual_heap = rich_rule_heap_bytes(&r);
            if actual_heap > pre_heap {
                charge(actual_heap.saturating_sub(pre_heap))?;
            } else {
                budget.refund(pre_heap.saturating_sub(actual_heap));
            }
            let is_named = named.get(i).copied().unwrap_or(false);
            if r == RichRule::default() && !is_named {
                insert_free_slot(&mut b.free_rules, idx, &budget)?;
            } else if !b.rule_index.contains_key(&r) {
                charge(actual_heap)?;
                charge_map_insert(&mut b.rule_index, r.clone(), idx, &mut rule_map_charged, &budget)?;
            }
            b.rules.push(r);
        }
        drop(named);
        budget.refund(named_bytes);

        let set_count = seg.set_count();
        charge(vec_bytes::<Vec<u32>>(set_count))?;
        b.sets.reserve_exact(set_count);
        let mut set_map_charged = 0usize;
        for i in 0..set_count {
            let idx = u32::try_from(i).unwrap_or(u32::MAX);
            let slice = seg.set(idx);
            let s_bytes = vec_bytes::<u32>(slice.len());
            charge(s_bytes)?;
            let mut s = Vec::new();
            s.reserve_exact(slice.len());
            s.extend_from_slice(slice);
            if s.is_empty() {
                insert_free_slot(&mut b.free_sets, idx, &budget)?;
            } else if !b.set_index.contains_key(&s) {
                charge(s_bytes)?;
                let mut cloned = Vec::new();
                cloned.reserve_exact(s.len());
                cloned.extend_from_slice(&s);
                charge_map_insert(&mut b.set_index, cloned, idx, &mut set_map_charged, &budget)?;
            }
            b.sets.push(s);
        }
        Ok(b)
    }

    /// Sets the entity table: the compiler's [`picket_rules::entity::EntityExpander::table`] for
    /// the bundle's current rules. For an incremental build too: a rule an unchanged key still
    /// references is a current rule, so its entities are in the table, and entities no current rule
    /// names are dropped, so churn never piles up past the entity cap (bundles.md §2 incremental
    /// equivalence; review round 1, B5).
    pub fn set_entities(&mut self, table: EntityTable) {
        self.entities = table;
    }

    /// Interns one rule.
    pub fn rule(&mut self, r: &RichRule) -> u32 {
        if let Some(&i) = self.rule_index.get(r) {
            return i;
        }
        let i = match self.free_rules.pop_first() {
            Some(i) => {
                if let Some(slot) = usize::try_from(i).ok().and_then(|i| self.rules.get_mut(i)) {
                    *slot = r.clone();
                }
                i
            }
            None => {
                let i = u32::try_from(self.rules.len()).unwrap_or(u32::MAX);
                self.rules.push(r.clone());
                i
            }
        };
        self.rule_index.insert(r.clone(), i);
        i
    }

    /// Interns a set of rules (order doesn't matter: rewrites are ordered by their `order`).
    pub fn set(&mut self, rules: &[RichRule]) -> u32 {
        let mut ids: Vec<u32> = rules.iter().map(|r| self.rule(r)).collect();
        ids.sort_unstable();
        ids.dedup();
        if let Some(&i) = self.set_index.get(&ids) {
            return i;
        }
        let i = match self.free_sets.pop_first() {
            Some(i) => {
                if let Some(slot) = usize::try_from(i).ok().and_then(|i| self.sets.get_mut(i)) {
                    *slot = ids.clone();
                }
                i
            }
            None => {
                let i = u32::try_from(self.sets.len()).unwrap_or(u32::MAX);
                self.sets.push(ids.clone());
                i
            }
        };
        self.set_index.insert(ids, i);
        i
    }

    /// Reclaims every set not in `live` (the sets the new head's keys, runs and patterns
    /// reference, unchanged ones included) and every rule no live set names: they are written
    /// empty, keep their index, and later interning reuses their slots. Live indices never change.
    pub fn retain_sets(&mut self, live: &BTreeSet<u32>) {
        let mut live_rules: BTreeSet<u32> = BTreeSet::new();
        for (i, s) in self.sets.iter_mut().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            if live.contains(&i) {
                live_rules.extend(s.iter().copied());
            } else if !s.is_empty() {
                self.set_index.remove(s);
                s.clear();
                self.free_sets.insert(i);
            }
        }
        for (i, r) in self.rules.iter_mut().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            if !live_rules.contains(&i) && !self.free_rules.contains(&i) {
                self.rule_index.remove(r);
                *r = RichRule::default();
                self.free_rules.insert(i);
            }
        }
    }

    /// The rules of set `idx` (none for an unknown or reclaimed set).
    pub fn set_rules(&self, idx: u32) -> impl Iterator<Item = &RichRule> + '_ {
        usize::try_from(idx)
            .ok()
            .and_then(|i| self.sets.get(i))
            .into_iter()
            .flatten()
            .filter_map(|&r| usize::try_from(r).ok().and_then(|r| self.rules.get(r)))
    }

    /// The entity table the segment carries.
    pub fn entities(&self) -> &EntityTable {
        &self.entities
    }

    /// Rules interned (live ones; reclaimed slots don't count).
    pub fn rule_count(&self) -> usize {
        self.rules.len().saturating_sub(self.free_rules.len())
    }

    /// Slots in the rule and set arrays (live and reclaimed).
    pub fn slots(&self) -> (usize, usize) {
        (self.rules.len(), self.sets.len())
    }

    /// The `rich.json` bytes, or [`RichError::Limits`] when the reader would refuse them.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RichError> {
        let elements: usize = self.sets.iter().map(Vec::len).sum();
        if self.rules.len() > MAX_RULES
            || self.sets.len() > MAX_SETS
            || elements > MAX_SET_ELEMENTS
            || self.sets.iter().any(|s| s.len() > MAX_SET_LEN)
        {
            return Err(RichError::Limits);
        }
        let b = serde_json::to_vec(&RichFileOut {
            format: FORMAT,
            entities: &self.entities,
            rules: &self.rules,
            sets: &self.sets,
        })?;
        if b.len() > MAX_RICH_BYTES {
            return Err(RichError::TooLarge);
        }
        // Verified via `RichBuilder::from_previous` (which enforces `MAX_RICH_MEMORY` across both
        // the parsed segment + `EntityTable` and the materialized builder maps) so any segment the
        // writer accepts can load on the edge and seed the next incremental build (review round 2,
        // CR1).
        let _ = RichBuilder::from_previous(&b)?;
        Ok(b)
    }
}

/// A borrowed view of one rule inside a [`RichSegment`]'s flat byte arena.
#[derive(Clone, Copy)]
pub struct RichRuleRef<'a> {
    bytes: &'a [u8],
    entities: &'a [EntitySlot],
}

impl<'a> RichRuleRef<'a> {
    /// Level bits (`_EXACT`/`_SUBS`).
    pub fn flags(self) -> Flags {
        read_header(self.bytes).0
    }

    fn present(self) -> u16 {
        read_header(self.bytes).1
    }

    pub fn has_dnstype(self) -> bool {
        self.present() & BIT_DNSTYPE != 0
    }

    pub fn has_ctag(self) -> bool {
        self.present() & BIT_CTAG != 0
    }

    pub fn has_client(self) -> bool {
        self.present() & BIT_CLIENT != 0
    }

    pub fn has_denyallow(self) -> bool {
        self.present() & (BIT_DENYALLOW | BIT_ENTITIES) != 0
    }

    pub fn has_dnsrewrite(self) -> bool {
        self.present() & BIT_DNSREWRITE != 0
    }

    pub fn has_hosts_ip(self) -> bool {
        self.present() & (BIT_HOSTS_V4 | BIT_HOSTS_V6) != 0
    }

    /// True when the rule (or any `$badfilter` suppressor) names an entity not in the segment's
    /// entity table.
    pub fn has_unexpanded_entity(self) -> bool {
        self.present() & (BIT_UNEXPANDED_OWN | BIT_UNEXPANDED_UNLESS) != 0
    }

    /// True for an allow-kind rich rule: an allow level, no block level and no answer
    /// (`overrides.bin` invariant).
    pub fn is_allow_rule(self) -> bool {
        let f = self.flags();
        f.intersects(Flags::ALL_ALLOW)
            && !f.intersects(Flags::ALL_BLOCK)
            && !self.has_dnsrewrite()
            && !self.has_hosts_ip()
    }

    /// urlfilter's specifier count (attribution rank only, rules.md §4).
    pub fn specifiers(self) -> u32 {
        let f = self.flags();
        let p = self.present();
        let imp = f.intersects(Flags(
            Flags::IMP_B_EXACT.0 | Flags::IMP_B_SUBS.0 | Flags::IMP_A_EXACT.0 | Flags::IMP_A_SUBS.0,
        ));
        u32::from(imp)
            .saturating_add(u32::from(p & BIT_DNSTYPE != 0))
            .saturating_add(u32::from(p & BIT_CTAG != 0))
            .saturating_add(u32::from(p & BIT_CLIENT != 0))
            .saturating_add(u32::from(p & (BIT_DENYALLOW | BIT_ENTITIES) != 0))
    }

    /// A host mapping's address, if present.
    pub fn hosts_ip(self) -> Option<IpAddr> {
        read_hosts_ip(self.bytes, self.present())
    }

    /// urlfilter's filing order of a `$dnsrewrite` rule, if present.
    pub fn order(self) -> Option<MatchOrder> {
        read_order(self.bytes, self.present())
    }

    /// The `$dnsrewrite` payload, decoded on demand when a rewrite matches.
    pub fn dnsrewrite(self) -> Option<DnsRewrite> {
        read_dnsrewrite(self.bytes, self.present())
    }

    /// Borrowed zero-allocation view of a `$dnsrewrite` payload for exception cancellation.
    pub fn dnsrewrite_ref(self) -> Option<DnsRewriteRef<'a>> {
        read_dnsrewrite_ref(self.bytes, self.present())
    }

    /// Zero-allocation condition evaluation against one DNS query.
    pub fn conditions_match(
        self,
        labels: &[&[u8]],
        text: &str,
        ctx: &QueryCtx<'_>,
        sem: NameSemantics,
    ) -> bool {
        conditions_match(self.bytes, self.entities, labels, text, ctx, sem)
    }

    /// Visits every `$denyallow` entity prefix named by this rule or its `unless` suppressors.
    pub fn for_each_entity_prefix(self, f: impl FnMut(&'a str)) {
        for_each_entity_prefix(self.bytes, self.entities, f);
    }

    /// Materialises an owned [`RichRule`] (tests, attribution and `RichBuilder::from_previous`).
    pub fn to_rich_rule(self) -> RichRule {
        decode_rich_rule(self.bytes, self.entities, None).unwrap_or_default()
    }

    fn to_rich_rule_with_table(self, table: &EntityTable) -> Option<RichRule> {
        decode_rich_rule(self.bytes, self.entities, Some(table))
    }
}

impl PartialEq for RichRuleRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        if std::ptr::eq(self.bytes.as_ptr(), other.bytes.as_ptr())
            && self.bytes.len() == other.bytes.len()
            && std::ptr::eq(self.entities.as_ptr(), other.entities.as_ptr())
            && self.entities.len() == other.entities.len()
        {
            return true;
        }
        rules_eq(self.bytes, self.entities, other.bytes, other.entities)
    }
}

impl Eq for RichRuleRef<'_> {}

impl PartialEq<RichRule> for RichRuleRef<'_> {
    fn eq(&self, other: &RichRule) -> bool {
        self.to_rich_rule() == *other
    }
}

impl fmt::Debug for RichRuleRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_rich_rule().fmt(f)
    }
}

/// A loaded `rich.json` stored in flat arenas (64 bytes inline so `Arc<RichSegment>` stays
/// compact even on 1-rule segments).
#[derive(Debug, Default)]
pub struct RichSegment {
    rule_count: u32,
    set_count: u32,
    unlinked: u32,
    memory: u32,
    /// Packed `u32` index: `[rule_offsets (rule_count - 1) | set_ends (set_count - 1) | set_elems]`.
    index: Box<[u32]>,
    rule_data: Box<[u8]>,
    entities: Box<[EntitySlot]>,
}

const _: () = assert!(std::mem::size_of::<RichSegment>() <= 64);

impl RichSegment {
    /// An empty segment (a bundle without rich rules).
    pub fn empty() -> RichSegment {
        RichSegment::default()
    }

    /// Parses, checks and links a `rich.json` (within the module docs' limits).
    pub fn from_bytes(data: &[u8]) -> Result<RichSegment, RichError> {
        parse::load(data, MAX_RICH_MEMORY, None, false).map(|o| o.segment)
    }

    /// [`RichSegment::from_bytes`] with its memory budget cut to `limit` bytes (#153 §5.3: what
    /// the step's allowance has left).
    pub fn from_bytes_within(data: &[u8], limit: usize) -> Result<RichSegment, RichError> {
        parse::load(data, limit, None, false).map(|o| o.segment)
    }

    /// [`RichSegment::from_bytes_within`] reusing compiled entity tries from `cache` when present.
    pub fn from_bytes_within_cached(
        data: &[u8],
        limit: usize,
        cache: Option<&EntityCache>,
    ) -> Result<RichSegment, RichError> {
        parse::load(data, limit, cache, false).map(|o| o.segment)
    }

    pub(crate) fn from_bytes_within_cached_with_peak(
        data: &[u8],
        limit: usize,
        cache: Option<&EntityCache>,
    ) -> Result<(RichSegment, usize), RichError> {
        parse::load(data, limit, cache, false).map(|o| (o.segment, o.peak_memory))
    }

    /// Parses `data` without a cache and returns `(resident_ram, parse_peak_memory)` for head
    /// hints (`alloc::rich_cost` and `overrides_entry`).
    pub fn measure_cost(data: &[u8]) -> Result<(usize, usize), RichError> {
        let out = parse::load(data, MAX_RICH_MEMORY, None, false)?;
        Ok((out.segment.memory_usage(), out.peak_memory))
    }

    fn rule_offsets_slice(&self) -> &[u32] {
        let len = usize::try_from(self.rule_count.saturating_sub(1)).unwrap_or(0);
        self.index.get(..len).unwrap_or(&[])
    }

    fn set_ends_slice(&self) -> &[u32] {
        let off = usize::try_from(self.rule_count.saturating_sub(1)).unwrap_or(0);
        let len = usize::try_from(self.set_count.saturating_sub(1)).unwrap_or(0);
        self.index.get(off..off.saturating_add(len)).unwrap_or(&[])
    }

    fn set_elems_slice(&self) -> &[u32] {
        let off = usize::try_from(self.rule_count.saturating_sub(1))
            .unwrap_or(0)
            .saturating_add(usize::try_from(self.set_count.saturating_sub(1)).unwrap_or(0));
        self.index.get(off..).unwrap_or(&[])
    }

    /// Bytes owned exclusively by this segment (its `Arc` shell, flat index, rule arena and
    /// entity slot array), excluding shared `Arc<str>` prefixes and `Arc<PublicSuffixTrie>`s.
    pub(crate) fn own_memory_usage(&self) -> usize {
        if self.rule_count == 0 && self.set_count == 0 && self.entities.is_empty() {
            return 0;
        }
        rich_arc_shell()
            .saturating_add(vec_bytes::<u32>(self.index.len()))
            .saturating_add(vec_bytes::<u8>(self.rule_data.len()))
            .saturating_add(vec_bytes::<EntitySlot>(self.entities.len()))
    }

    /// Adds only this segment's shared entity prefix and trie allocations to `seen` (used when
    /// the segment itself is embedded inline in another allocation such as `OverridesData`).
    pub(crate) fn entity_allocations(&self, seen: &mut HashMap<*const (), usize>) {
        for e in &self.entities {
            seen.insert(e.prefix.as_ptr().cast(), arc_str_bytes(&e.prefix));
            seen.insert(Arc::as_ptr(&e.list).cast(), trie_memory_usage(&e.list));
        }
    }

    pub(super) fn compute_memory(&self) -> usize {
        let mut total = self.own_memory_usage();
        let mut seen_prefix: SmallVec<[*const u8; MAX_ENTITIES_PER_BUNDLE]> = SmallVec::new();
        let mut seen_trie: SmallVec<[*const PublicSuffixTrie; MAX_ENTITIES_PER_BUNDLE]> = SmallVec::new();
        for e in &self.entities {
            let p_ptr = e.prefix.as_ptr();
            if !seen_prefix.contains(&p_ptr) {
                seen_prefix.push(p_ptr);
                total = total.saturating_add(arc_str_bytes(&e.prefix));
            }
            let t_ptr = Arc::as_ptr(&e.list);
            if !seen_trie.contains(&t_ptr) {
                seen_trie.push(t_ptr);
                total = total.saturating_add(trie_memory_usage(&e.list));
            }
        }
        total
    }

    /// Adds this segment's own allocation plus each shared entity prefix and trie allocation to
    /// `seen` by pointer address so shared entity tries across bundles, overrides and staged
    /// revisions count once in [`crate::matcher::Bundle::memory_of`].
    pub fn allocations(&self, seen: &mut HashMap<*const (), usize>) {
        let own = self.own_memory_usage();
        if own == 0 {
            return;
        }
        seen.insert(std::ptr::from_ref(self).cast(), own);
        self.entity_allocations(seen);
    }

    /// The rules of set `idx` (empty for an unknown set; parts check their indices against
    /// [`RichSegment::set_count`] when they load or move, so a lookup never meets one).
    pub fn set(&self, idx: u32) -> &[u32] {
        let Ok(i) = usize::try_from(idx) else {
            return &[];
        };
        let sc = self.set_count();
        if i >= sc {
            return &[];
        }
        let ends = self.set_ends_slice();
        let elems = self.set_elems_slice();
        let start = if i == 0 {
            0usize
        } else {
            usize::try_from(ends.get(i.saturating_sub(1)).copied().unwrap_or(0)).unwrap_or(0)
        };
        let end = if i.saturating_add(1) < sc {
            usize::try_from(ends.get(i).copied().unwrap_or(0)).unwrap_or(elems.len())
        } else {
            elems.len()
        };
        elems.get(start..end).unwrap_or(&[])
    }

    /// True when `idx` names a set.
    pub fn has_set(&self, idx: u32) -> bool {
        usize::try_from(idx).is_ok_and(|i| i < self.set_count())
    }

    /// Rule `idx` as a zero-allocation borrowed view into the flat arena.
    pub fn rule(&self, idx: u32) -> Option<RichRuleRef<'_>> {
        let i = usize::try_from(idx).ok()?;
        let rc = self.rule_count();
        if i >= rc {
            return None;
        }
        let offsets = self.rule_offsets_slice();
        let start = if i == 0 {
            0usize
        } else {
            usize::try_from(offsets.get(i.saturating_sub(1)).copied().unwrap_or(0)).ok()?
        };
        let end = if i.saturating_add(1) < rc {
            usize::try_from(offsets.get(i).copied().unwrap_or(0)).ok()?
        } else {
            self.rule_data.len()
        };
        let bytes = self.rule_data.get(start..end)?;
        Some(RichRuleRef {
            bytes,
            entities: &self.entities,
        })
    }

    /// Rules naming an entity the table doesn't carry (they fail safe).
    pub fn unlinked(&self) -> usize {
        usize::try_from(self.unlinked).unwrap_or(0)
    }

    /// Rules held.
    pub fn rule_count(&self) -> usize {
        usize::try_from(self.rule_count).unwrap_or(0)
    }

    /// Sets held.
    pub fn set_count(&self) -> usize {
        usize::try_from(self.set_count).unwrap_or(0)
    }

    /// Bytes held by the parsed segment: its `Arc` shell, flat arenas, entity prefixes and linked
    /// entity tries, each shared trie counted once (see the module docs).
    pub fn memory_usage(&self) -> usize {
        usize::try_from(self.memory).unwrap_or(0)
    }
}

/// Checks that a part's largest rich index names a set of `rich` (review round 1, B6).
pub fn check_rich_idx(max: Option<u32>, rich: &RichSegment) -> Result<(), String> {
    match max {
        Some(i) if !rich.has_set(i) => Err(format!(
            "rich_idx {i} is out of range for a rich.json of {} sets",
            rich.set_count()
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_rules::Flags;
    use picket_rules::entity::{EntityExpansion, MAX_EXPANSION_RULES};
    use picket_rules::modifiers::DnsTypeCond;
    use picket_rules::psl::SuffixRule;

    fn rr(t: &str) -> RichRule {
        RichRule {
            flags: Flags::B_EXACT,
            dnstype: DnsTypeCond::parse(t),
            ..RichRule::default()
        }
    }

    #[test]
    fn interning_and_roundtrip() {
        let mut b = RichBuilder::new();
        let s1 = b.set(&[rr("A"), rr("AAAA")]);
        let s2 = b.set(&[rr("AAAA"), rr("A"), rr("A")]);
        assert_eq!(s1, s2);
        let s3 = b.set(&[rr("MX")]);
        assert_ne!(s1, s3);
        assert_eq!(b.rule_count(), 3);
        let seg = RichSegment::from_bytes(&b.to_bytes().unwrap()).unwrap();
        assert_eq!(seg.set(s1).len(), 2);
        assert_eq!(seg.rule(seg.set(s3)[0]).unwrap().to_rich_rule(), rr("MX"));
        assert!(seg.set(99).is_empty());
        assert_eq!(seg.unlinked(), 0);
    }

    #[test]
    fn refusals() {
        assert!(RichSegment::from_bytes(b"{\"format\":2}").is_err());
        assert!(matches!(
            RichSegment::from_bytes(b"{\"format\":1,\"rules\":[],\"sets\":[[0]]}"),
            Err(RichError::Index(0))
        ));
        assert!(RichSegment::from_bytes(b"[").is_err());
        // An entity missing from the table: counted, and the rule fails safe.
        let seg = RichSegment::from_bytes(
            br#"{"format":1,"rules":[{"flags":3,"denyallow_entities":[{"prefix":"tracker"}]}],"sets":[[0]]}"#,
        )
        .unwrap();
        assert_eq!(seg.unlinked(), 1);
        assert!(seg.rule(0).unwrap().has_unexpanded_entity());
    }

    /// Rules before entities in JSON still link cleanly, and unused entities are dropped from RAM.
    #[test]
    fn rules_before_entities_and_unused_entities() {
        let doc = br#"{"format":1,"rules":[{"flags":3,"denyallow_entities":[{"prefix":"used"}]}],"entities":[{"prefix":"unused","rules":[{"rule":"com","icann":true}]},{"prefix":"used","rules":[{"rule":"com","icann":true}]}],"sets":[[0]]}"#;
        let seg = RichSegment::from_bytes(doc).unwrap();
        assert_eq!(seg.unlinked(), 0);
        assert_eq!(seg.entities.len(), 1);
        assert_eq!(&*seg.entities[0].prefix, "used");
        let r = seg.rule(0).unwrap();
        assert!(!r.has_unexpanded_entity());
        let ctx = QueryCtx {
            qtype: 1,
            ..Default::default()
        };
        assert!(!r.conditions_match(&[b"used", b"com"], "used.com", &ctx, NameSemantics::Labels));
        assert!(r.conditions_match(&[b"other", b"com"], "other.com", &ctx, NameSemantics::Labels));
    }

    /// EntityCache reuses compiled tries across `rich.json` updates (both raw-section fast path
    /// and per-entity fallback).
    #[test]
    fn entity_cache_reuses_tries_across_updates() {
        let cache = EntityCache::new();
        let make = |extra_rule: &str, second_entity: bool| {
            let mut t = EntityTable::default();
            let rules = vec![
                SuffixRule {
                    rule: "com".into(),
                    icann: true,
                },
                SuffixRule {
                    rule: "co.uk".into(),
                    icann: true,
                },
            ];
            t.insert(&EntityExpansion::from_parts("e1".into(), rules.clone()));
            if second_entity {
                t.insert(&EntityExpansion::from_parts("e2".into(), rules));
            }
            let mut b = RichBuilder::new();
            b.set_entities(t);
            let mut r1 = RichRule {
                flags: Flags::B_EXACT,
                denyallow_entities: vec![EntityExpansion::unexpanded("e1")],
                ..RichRule::default()
            };
            let _ = b.set(&[r1.clone()]);
            if second_entity {
                r1.denyallow_entities = vec![EntityExpansion::unexpanded("e2")];
                let _ = b.set(&[r1]);
            }
            let _ = b.set(&[rr(extra_rule)]);
            b.to_bytes().unwrap()
        };

        let bytes_v1 = make("A", true);
        let seg1 = RichSegment::from_bytes_within_cached(&bytes_v1, MAX_RICH_MEMORY, Some(&cache)).unwrap();
        // Within a single segment, e1 and e2 have identical rules and share one PublicSuffixList.
        assert_eq!(seg1.entities.len(), 2);
        assert!(Arc::ptr_eq(&seg1.entities[0].list, &seg1.entities[1].list));

        // Update 1: only a rule changes; raw entities section hits cache and shares the Arc.
        let bytes_v2 = make("AAAA", true);
        let seg2 = RichSegment::from_bytes_within_cached(&bytes_v2, MAX_RICH_MEMORY, Some(&cache)).unwrap();
        assert!(Arc::ptr_eq(&seg1.entities[0].list, &seg2.entities[0].list));
        assert_eq!(
            seg2.memory_usage(),
            RichSegment::from_bytes(&bytes_v2).unwrap().memory_usage()
        );

        // Update 2: entity list changes (e2 removed), raw section misses, per-entity cache hits for e1.
        let bytes_v3 = make("MX", false);
        let seg3 = RichSegment::from_bytes_within_cached(&bytes_v3, MAX_RICH_MEMORY, Some(&cache)).unwrap();
        assert!(Arc::ptr_eq(&seg1.entities[0].list, &seg3.entities[0].list));
        assert_eq!(
            seg3.memory_usage(),
            RichSegment::from_bytes(&bytes_v3).unwrap().memory_usage()
        );
    }

    /// Review round 1, B8 (a): counts and tight memory budgets are enforced while parsing, and
    /// the reported memory reflects the compact flat arenas rather than JSON bytes.
    #[test]
    fn limits_while_parsing_and_true_memory() {
        let doc = |rules: usize, sets: &str| {
            let mut s = String::from("{\"format\":1,\"rules\":[");
            for i in 0..rules {
                if i > 0 {
                    s.push(',');
                }
                s.push_str("{\"flags\":1}");
            }
            s.push_str("],\"sets\":");
            s.push_str(sets);
            s.push('}');
            s.into_bytes()
        };
        let d = doc(1000, "[[0],[1,2]]");
        let ok = RichSegment::from_bytes(&d).unwrap();
        // Flat storage holds 1,000 header-only rules (4 B each) + 999 u32 offsets (~4 KB) + tiny sets.
        assert!(ok.memory_usage() >= 8_000, "{}", ok.memory_usage());
        assert!(ok.memory_usage() < d.len(), "{}", ok.memory_usage());
        // A tight limit below the flat segment's size refuses while parsing.
        assert!(matches!(
            RichSegment::from_bytes_within(&d, 4_096),
            Err(RichError::Limits)
        ));
        assert!(matches!(
            RichSegment::from_bytes(&doc(MAX_RULES + 1, "[]")),
            Err(RichError::Limits)
        ));
        let big_set = format!("[[{}]]", vec!["0"; MAX_SET_LEN + 1].join(","));
        assert!(matches!(
            RichSegment::from_bytes(&doc(1, &big_set)),
            Err(RichError::Limits)
        ));
        let many = format!("[{}]", vec!["[0]"; MAX_SETS + 1].join(","));
        assert!(matches!(
            RichSegment::from_bytes(&doc(1, &many)),
            Err(RichError::Limits)
        ));
        let elems = format!(
            "[{}]",
            vec![vec!["0"; 60_000].join(","); 18]
                .iter()
                .map(|s| format!("[{s}]"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(matches!(
            RichSegment::from_bytes(&doc(1, &elems)),
            Err(RichError::Limits)
        ));
        // The writer refuses what the reader would.
        let mut b = RichBuilder::new();
        for i in 0..=MAX_RULES {
            b.rule(&RichRule {
                flags: Flags(1),
                order: Some(picket_rules::order::MatchOrder {
                    gram: None,
                    seq: i as u32,
                }),
                ..RichRule::default()
            });
        }
        assert!(matches!(b.to_bytes(), Err(RichError::Limits)));
    }

    /// Review round 2, CR1: the writer parses its output as the reader does, so it refuses a
    /// segment the reader would (here an entity whose suffix rule is longer than any name); and
    /// the reader stops an entity past its rule cap while parsing.
    #[test]
    fn writer_refuses_what_the_reader_refuses() {
        let mut t = EntityTable::default();
        t.insert(&EntityExpansion::from_parts(
            "tracker".into(),
            vec![SuffixRule {
                rule: "a".repeat(MAX_SUFFIX_RULE + 1),
                icann: true,
            }],
        ));
        let mut b = RichBuilder::new();
        b.set(&[rr("A")]);
        b.set_entities(t);
        assert!(b.to_bytes().is_err());
        let rules = vec!["{\"rule\":\"a\"}"; MAX_EXPANSION_RULES + 1].join(",");
        let doc = format!("{{\"format\":1,\"entities\":[{{\"prefix\":\"x\",\"rules\":[{rules}]}}]}}");
        let e = RichSegment::from_bytes(doc.as_bytes()).unwrap_err();
        assert!(e.to_string().contains("suffix rules"), "{e}");
    }

    /// Review round 1, B6: reclaimed slots keep every live index and are reused, so a long run of
    /// incremental builds doesn't grow the segment.
    #[test]
    fn retain_keeps_live_indices_and_reuses_slots() {
        let mut b = RichBuilder::new();
        let keep = b.set(&[rr("A")]);
        let dead = b.set(&[rr("MX"), rr("TXT")]);
        let both = b.set(&[rr("A"), rr("AAAA")]);
        let bytes = b.to_bytes().unwrap();
        let mut b = RichBuilder::from_previous(&bytes).unwrap();
        b.retain_sets(&[keep, both].into_iter().collect());
        assert_eq!(b.rule_count(), 2, "MX and TXT are reclaimed");
        let seg = RichSegment::from_bytes(&b.to_bytes().unwrap()).unwrap();
        assert!(seg.set(dead).is_empty());
        assert_eq!(seg.rule(seg.set(keep)[0]).unwrap().to_rich_rule(), rr("A"));
        // Next build: the indices hold, reclaimed slots are reused before the arrays grow.
        let mut b = RichBuilder::from_previous(&b.to_bytes().unwrap()).unwrap();
        assert_eq!(b.set(&[rr("A")]), keep);
        assert_eq!(b.set(&[rr("A"), rr("AAAA")]), both);
        let new = b.set(&[rr("CNAME"), rr("HTTPS")]);
        assert_eq!(new, dead, "the reclaimed set slot");
        assert_eq!(b.slots(), (4, 3), "no growth");
        let seg = RichSegment::from_bytes(&b.to_bytes().unwrap()).unwrap();
        let mut got: Vec<RichRule> = seg
            .set(new)
            .iter()
            .map(|&i| seg.rule(i).unwrap().to_rich_rule())
            .collect();
        got.sort_by_key(|r| format!("{r:?}"));
        let mut want = [rr("CNAME"), rr("HTTPS")];
        want.sort_by_key(|r| format!("{r:?}"));
        assert_eq!(got, want);
        assert_eq!(seg.rule(seg.set(keep)[0]).unwrap().to_rich_rule(), rr("A"));
        // Range checks.
        assert!(check_rich_idx(Some(2), &seg).is_ok());
        assert!(check_rich_idx(Some(3), &seg).is_err());
        assert!(check_rich_idx(None, &RichSegment::empty()).is_ok());
    }

    #[test]
    fn rich_rule_ref_full_field_parity_and_relink() {
        use picket_rules::QueryCtx;
        use picket_rules::modifiers::{ClientCond, NameSemantics, TagCond};
        use picket_rules::name::RuleName;
        use picket_rules::order::MatchOrder;
        use picket_rules::rewrite::{DnsRewrite, RewriteValue};
        use picket_rules::rule::Suppressor;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let mut table = EntityTable::default();
        table.insert(&EntityExpansion::from_parts(
            "google".into(),
            vec![
                SuffixRule {
                    rule: "com".into(),
                    icann: true,
                },
                SuffixRule {
                    rule: "co.uk".into(),
                    icann: true,
                },
            ],
        ));
        table.insert(&EntityExpansion::from_parts(
            "unused".into(),
            vec![SuffixRule {
                rule: "org".into(),
                icann: true,
            }],
        ));

        let full_rule = RichRule {
            flags: Flags::B_EXACT | Flags::B_SUBS | Flags::IMP_B_EXACT,
            dnstype: DnsTypeCond::parse("A|AAAA|~TXT"),
            client: ClientCond::parse("192.168.1.0/24|2001:db8::/32|~alice"),
            ctag: TagCond::parse("device_phone|~os_windows"),
            denyallow: vec![RuleName::parse("safe.example").unwrap()],
            denyallow_entities: vec![EntityExpansion::unexpanded("google")],
            dnsrewrite: Some(DnsRewrite {
                rcode: 0,
                rrtype: 65,
                value: Some(RewriteValue::Svcb {
                    priority: 1,
                    target: "svc.example.".into(),
                    params: vec![("alpn".into(), "h3,h2".into())],
                }),
                cname: None,
            }),
            hosts_ip: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            order: Some(MatchOrder {
                gram: Some(*b"abcde"),
                seq: 42,
            }),
            unless: vec![Suppressor {
                dnstype: DnsTypeCond::parse("MX"),
                denyallow: vec![RuleName::parse("allow.example").unwrap()],
                denyallow_entities: vec![EntityExpansion::unexpanded("google")],
            }],
        };
        let v4_rule = RichRule {
            flags: Flags::B_EXACT,
            hosts_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            dnsrewrite: Some(DnsRewrite {
                rcode: 3,
                rrtype: 0,
                value: None,
                cname: None,
            }),
            ..RichRule::default()
        };

        let mut b = RichBuilder::new();
        b.set_entities(table);
        let s0 = b.set(&[full_rule.clone(), v4_rule.clone()]);
        let bytes = b.to_bytes().unwrap();

        let cache = EntityCache::new();
        let seg1 = RichSegment::from_bytes_within_cached(&bytes, MAX_RICH_MEMORY, Some(&cache)).unwrap();
        let seg2 = RichSegment::from_bytes_within_cached(&bytes, MAX_RICH_MEMORY, Some(&cache)).unwrap();
        assert_eq!(seg1.set(s0).len(), 2);
        let r0 = seg1.rule(seg1.set(s0)[0]).unwrap();
        let r0_b = seg2.rule(seg2.set(s0)[0]).unwrap();
        assert_eq!(r0, r0_b);
        assert_eq!(r0.to_rich_rule().hosts_ip, full_rule.hosts_ip);
        assert_eq!(r0.hosts_ip(), full_rule.hosts_ip);
        assert_eq!(r0.order(), full_rule.order);
        assert_eq!(r0.dnsrewrite(), full_rule.dnsrewrite);
        assert_eq!(r0.specifiers(), 5);

        let r1 = seg1.rule(seg1.set(s0)[1]).unwrap();
        assert_eq!(r1.hosts_ip(), v4_rule.hosts_ip);
        assert_eq!(r1.dnsrewrite(), v4_rule.dnsrewrite);

        // Conditions evaluation parity against materialized RichRule.
        let tags = ["device_phone"];
        let ctx_a = QueryCtx {
            qtype: 1, // A
            client_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
            client_names: &[],
            client_tags: &tags,
        };
        let mat = r0.to_rich_rule();
        for sem in [NameSemantics::Labels, NameSemantics::Text] {
            let ads_labels: &[&[u8]] = &[b"ads", b"example"];
            assert_eq!(
                r0.conditions_match(ads_labels, "ads.example", &ctx_a, sem),
                mat.conditions_match(ads_labels, "ads.example", &ctx_a, sem)
            );
            assert!(r0.conditions_match(ads_labels, "ads.example", &ctx_a, sem));

            let g_labels: &[&[u8]] = &[b"google", b"co", b"uk"];
            assert!(!r0.conditions_match(g_labels, "google.co.uk", &ctx_a, sem));
            assert_eq!(
                r0.conditions_match(g_labels, "google.co.uk", &ctx_a, sem),
                mat.conditions_match(g_labels, "google.co.uk", &ctx_a, sem)
            );

            let ctx_mx = QueryCtx {
                qtype: 15, // MX
                ..ctx_a
            };
            assert!(!r0.conditions_match(ads_labels, "ads.example", &ctx_mx, sem));
        }

        // Out-of-order JSON ("rules" before "entities") with multiple rules + mixed linked/unlinked
        // entities exercises in-place relinking and offset updates.
        let ooo = br#"{"format":1,"rules":[{"flags":1,"denyallow_entities":[{"prefix":"google"},{"prefix":"missing"}]},{"flags":1,"unless":[{"denyallow_entities":[{"prefix":"google"}]}]},{"flags":1,"hosts_ip":"1.2.3.4"}],"sets":[[0,1,2]],"entities":[{"prefix":"google","rules":[{"rule":"com","icann":true}]}]}"#;
        let seg_ooo = RichSegment::from_bytes(ooo).unwrap();
        assert_eq!(seg_ooo.unlinked(), 1);
        assert_eq!(seg_ooo.rule_count(), 3);
        let o0 = seg_ooo.rule(0).unwrap();
        assert!(o0.has_unexpanded_entity());
        let o1 = seg_ooo.rule(1).unwrap();
        assert!(!o1.has_unexpanded_entity());
        let o2 = seg_ooo.rule(2).unwrap();
        assert_eq!(o2.hosts_ip(), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        let ctx_plain = QueryCtx {
            qtype: 1,
            ..QueryCtx::default()
        };
        let com_labels: &[&[u8]] = &[b"google", b"com"];
        assert!(!o0.conditions_match(com_labels, "google.com", &ctx_plain, NameSemantics::Labels));
        assert!(o1.conditions_match(com_labels, "google.com", &ctx_plain, NameSemantics::Labels));
        let other_labels: &[&[u8]] = &[b"other", b"net"];
        assert!(!o1.conditions_match(other_labels, "other.net", &ctx_plain, NameSemantics::Labels));
    }

    #[test]
    fn entity_cache_metadata_never_exceeds_cap() {
        let cache = EntityCache::new();
        let mut live = Vec::new();
        for i in 0..400usize {
            let prefix = format!("ent{i:04}");
            let rule = format!("s{i:04}.example");
            let json = format!(
                r#"{{"format":1,"entities":[{{"prefix":"{prefix}","rules":[{{"rule":"{rule}","icann":true}}]}}],"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"{prefix}"}}]}}],"sets":[[0]]}}"#
            );
            let seg = RichSegment::from_bytes_within_cached(json.as_bytes(), MAX_RICH_MEMORY, Some(&cache))
                .unwrap();
            assert!(
                cache.metadata_bytes() <= 64 * 1024,
                "cache metadata {} exceeded 64 KiB cap at iter {i}",
                cache.metadata_bytes()
            );
            live.push(seg);
        }
        drop(live);
        // Trigger prune on next insert; stale maps shrink back down.
        let one = br#"{"format":1,"entities":[{"prefix":"last","rules":[{"rule":"com","icann":true}]}],"rules":[{"flags":1,"denyallow_entities":[{"prefix":"last"}]}],"sets":[[0]]}"#;
        let _seg = RichSegment::from_bytes_within_cached(one, MAX_RICH_MEMORY, Some(&cache)).unwrap();
        assert!(cache.metadata_bytes() <= 4096);
    }

    #[test]
    fn warm_raw_section_tail_handles_variants_and_rejections() {
        let cache = EntityCache::new();
        let ent = r#"[{"prefix":"google","rules":[{"rule":"com","icann":true}]}]"#;
        let seed = format!(
            r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"google"}}]}}],"sets":[[0]]}}"#
        );
        let held =
            RichSegment::from_bytes_within_cached(seed.as_bytes(), MAX_RICH_MEMORY, Some(&cache)).unwrap();

        // Valid tail with unknown primitive/object fields and empty rules/sets.
        let valid_variants = [
            format!(r#"{{"format":1,"entities":{ent}}}"#),
            format!(
                r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"google"}}]}}],"extra_num":123,"extra_bool":true,"extra_null":null,"extra_obj":{{"a":[1,2]}},"sets":[[0]]}}"#
            ),
            format!(
                r#"{{"format":1,"entities":{ent},"sets":[],"rules":[{{"flags":1,"denyallow":["UPPER.EXAMPLE."],"denyallow_entities":[{{"prefix":"google"}}]}}]}}"#
            ),
        ];
        for v in &valid_variants {
            let cold = RichSegment::from_bytes_within_cached(v.as_bytes(), MAX_RICH_MEMORY, None).unwrap();
            let warm =
                RichSegment::from_bytes_within_cached(v.as_bytes(), MAX_RICH_MEMORY, Some(&cache)).unwrap();
            assert_eq!(cold.rule_count(), warm.rule_count());
            assert_eq!(cold.set_count(), warm.set_count());
            assert_eq!(cold.memory_usage(), warm.memory_usage());
        }

        // Malformed / duplicate-field tails must be rejected just like cold parse.
        let invalid_variants = [
            format!(r#"{{"format":1,"entities":{ent},}}"#),
            format!(r#"{{"format":1,"entities":{ent}}} trailing"#),
            format!(r#"{{"format":1,"entities":{ent},"rules":[],"entities":[]}}"#),
            format!(r#"{{"format":1,"entities":{ent},"rules":[],"format":1}}"#),
            format!(
                r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow":["{}"]}}]}}"#,
                "A".repeat(400)
            ),
        ];
        for v in &invalid_variants {
            assert!(
                RichSegment::from_bytes_within_cached(v.as_bytes(), MAX_RICH_MEMORY, None).is_err(),
                "cold should reject {v}"
            );
            assert!(
                RichSegment::from_bytes_within_cached(v.as_bytes(), MAX_RICH_MEMORY, Some(&cache)).is_err(),
                "warm should reject {v}"
            );
        }
        drop(held);
    }

    #[test]
    fn dnsrewrite_ref_cancels_matches_owned_rewrite_exceptions() {
        use picket_rules::rewrite::{RewriteCandidate, apply_rewrite_exceptions_by, parse_dnsrewrite};

        let samples = [
            ("", false, false),
            ("", true, true),
            ("", false, true),
            ("1.2.3.4", false, false),
            ("1.2.3.4", true, false),
            ("1.2.3.4", false, true),
            ("1.2.3.4", true, true),
            ("2001:db8::1", false, false),
            ("2001:db8::1", false, true),
            ("NXDOMAIN;;", false, false),
            ("NXDOMAIN;;", false, true),
            ("REFUSED;;", false, true),
            ("cname.example", false, false),
            ("cname.example", false, true),
            ("NOERROR;TXT;hello world", false, false),
            ("NOERROR;TXT;hello world", false, true),
            ("NOERROR;PTR;host.example.", false, false),
            ("NOERROR;PTR;host.example.", false, true),
            ("NOERROR;MX;10 mail.example", false, false),
            ("NOERROR;MX;10 mail.example", false, true),
            ("NOERROR;SRV;10 20 80 srv.example", false, false),
            ("NOERROR;SRV;10 20 80 srv.example", false, true),
            ("NOERROR;HTTPS;1 . alpn=h2", false, false),
            ("NOERROR;HTTPS;1 . alpn=h2", false, true),
        ];

        let mut b = RichBuilder::new();
        for &(spec, imp, exc) in &samples {
            let flags = match (imp, exc) {
                (false, false) => Flags::B_EXACT,
                (true, false) => Flags::IMP_B_EXACT,
                (false, true) => Flags::A_EXACT,
                (true, true) => Flags::IMP_A_EXACT,
            };
            let rw = if spec.is_empty() {
                picket_rules::rewrite::DnsRewrite::default()
            } else {
                parse_dnsrewrite(spec).unwrap_or_else(|| panic!("valid dnsrewrite: {spec}"))
            };
            let r = RichRule {
                flags,
                dnsrewrite: Some(rw),
                ..RichRule::default()
            };
            b.set(&[r]);
        }
        let bytes = b.to_bytes().unwrap();
        let seg = RichSegment::from_bytes(&bytes).unwrap();

        let is_important = |f: Flags| f.intersects(Flags::IMP_B_EXACT.union(Flags::IMP_A_EXACT));
        let owned: Vec<(picket_rules::rewrite::DnsRewrite, bool, bool)> = (0..samples.len())
            .map(|i| {
                let r = seg.rule(i as u32).unwrap();
                let f = r.flags();
                (
                    r.dnsrewrite().unwrap(),
                    is_important(f),
                    f.intersects(Flags::ALL_ALLOW),
                )
            })
            .collect();
        let refs: Vec<(DnsRewriteRef<'_>, bool, bool)> = (0..samples.len())
            .map(|i| {
                let r = seg.rule(i as u32).unwrap();
                let f = r.flags();
                (
                    r.dnsrewrite_ref().unwrap(),
                    is_important(f),
                    f.intersects(Flags::ALL_ALLOW),
                )
            })
            .collect();

        // Pairwise parity against `picket_rules::rewrite::apply_rewrite_exceptions_by`.
        for (ei, &(exc_ref, exc_imp, exc_is_allow)) in refs.iter().enumerate() {
            if !exc_is_allow {
                continue;
            }
            assert_eq!(exc_ref.is_empty(), owned[ei].0.is_empty());
            for (ni, &(nr_ref, nr_imp, nr_is_allow)) in refs.iter().enumerate() {
                if nr_is_allow {
                    continue;
                }
                let cands = [
                    RewriteCandidate {
                        rewrite: &owned[ni].0,
                        important: owned[ni].1,
                        exception: false,
                    },
                    RewriteCandidate {
                        rewrite: &owned[ei].0,
                        important: owned[ei].1,
                        exception: true,
                    },
                ];
                let (left, _) = apply_rewrite_exceptions_by(&cands);
                let expected_cancelled = left.is_empty();
                let got_cancelled = if exc_ref.is_empty() {
                    exc_imp || !nr_imp
                } else {
                    exc_ref.cancels(&nr_ref, exc_imp, nr_imp)
                };
                assert_eq!(
                    got_cancelled, expected_cancelled,
                    "mismatch for exc={:?} vs nr={:?}",
                    samples[ei], samples[ni]
                );
            }
        }
    }

    #[test]
    fn cold_escaped_string_scratch_is_charged_and_warm_exact_budget_falls_back() {
        let cache = EntityCache::new();
        let ent = r#"[{"prefix":"alpha","rules":[{"rule":"com","icann":true}]},{"prefix":"beta","rules":[{"rule":"org","icann":true}]}]"#;

        // First segment references both entities and stays alive so the raw entities section is
        // cached warm in `EntityCache`.
        let seg1_json = format!(
            r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"alpha"}},{{"prefix":"beta"}}]}}],"sets":[[0]]}}"#
        );
        let held = RichSegment::from_bytes_within_cached(seg1_json.as_bytes(), MAX_RICH_MEMORY, Some(&cache))
            .unwrap();

        // Second segment has the same raw entities section followed immediately by `"rules"` (so
        // it hits `lookup_raw_section`), omits `"beta"`, and carries a large escaped string in an
        // unknown top-level field `"ignored"` that `IgnoredAny` skips without allocating scratch.
        let escaped = r#"\""#.repeat(4096);
        let seg2_json = format!(
            r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"alpha"}}]}}],"sets":[[0]],"ignored":"{escaped}"}}"#
        );
        let plain_json = format!(
            r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"alpha"}}]}}],"sets":[[0]]}}"#
        );

        assert!(
            cache.has_raw_section_hit(seg2_json.as_bytes()),
            "seg2 must hit the warm raw-section cache"
        );
        let (ram_ignored, peak_ignored) = RichSegment::measure_cost(seg2_json.as_bytes()).unwrap();
        let (_ram_plain, peak_plain) = RichSegment::measure_cost(plain_json.as_bytes()).unwrap();
        // Unknown top-level fields skipped by `IgnoredAny` must not inflate unescape scratch.
        assert_eq!(
            peak_ignored, peak_plain,
            "ignored top-level escaped string must not charge decoder scratch"
        );

        // Warm cached load at the exact uncached `peak` budget must succeed.
        let warm = RichSegment::from_bytes_within_cached(seg2_json.as_bytes(), peak_ignored, Some(&cache))
            .expect("warm load at exact uncached peak budget must succeed");
        assert_eq!(warm.memory_usage(), ram_ignored);

        // Also test an escaped string in a recognized field (`dnsrewrite.value.text`) with a large
        // plain prefix followed by an escape, which actually drives `serde_json`'s internal
        // unescape `scratch` buffer through an initial `extend_from_slice` + doubling `push`.
        let plain_prefix = "a".repeat(8192);
        let rec_escaped = format!(
            r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"alpha"}}],"dnsrewrite":{{"rcode":0,"rrtype":16,"value":{{"text":"{plain_prefix}\""}}}}}}],"sets":[[0]]}}"#
        );
        let rec_plain = format!(
            r#"{{"format":1,"entities":{ent},"rules":[{{"flags":1,"denyallow_entities":[{{"prefix":"alpha"}}],"dnsrewrite":{{"rcode":0,"rrtype":16,"value":{{"text":"{plain_prefix}a"}}}}}}],"sets":[[0]]}}"#
        );
        assert!(
            cache.has_raw_section_hit(rec_escaped.as_bytes()),
            "rec_escaped must hit the warm raw-section cache"
        );
        let (rec_ram, rec_peak_esc) = RichSegment::measure_cost(rec_escaped.as_bytes()).unwrap();
        let (_rec_ram_p, rec_peak_plain) = RichSegment::measure_cost(rec_plain.as_bytes()).unwrap();
        assert!(
            rec_peak_esc >= rec_peak_plain + 3 * 8192,
            "recognized escaped field peak {rec_peak_esc} must cover 2x Vec growth + realloc overlap over plain peak {rec_peak_plain}"
        );
        let warm_rec =
            RichSegment::from_bytes_within_cached(rec_escaped.as_bytes(), rec_peak_esc, Some(&cache))
                .expect("warm load of recognized escaped field at exact peak succeeds");
        assert_eq!(warm_rec.memory_usage(), rec_ram);
        drop(held);
    }

    #[test]
    fn entity_cache_allocations_dedups_prefixes_with_live_segments() {
        let cache = EntityCache::new();
        let json = br#"{"format":1,"entities":[{"prefix":"sharedprefix","rules":[{"rule":"com","icann":true}]}],"rules":[{"flags":1,"denyallow_entities":[{"prefix":"sharedprefix"}]}],"sets":[[0]]}"#;
        let seg = RichSegment::from_bytes_within_cached(json, MAX_RICH_MEMORY, Some(&cache)).unwrap();

        let mut seen = HashMap::new();
        seg.allocations(&mut seen);
        let seg_sum: usize = seen.values().sum();
        assert_eq!(seg_sum, seg.memory_usage());

        // Inserting cache allocations into the same map must not double-count the shared `Arc<str>` prefix.
        let tables_only = cache.allocations(&mut seen);
        let combined: usize = seen.values().sum::<usize>().saturating_add(tables_only);
        assert!(
            combined < seg.memory_usage() + cache.metadata_bytes(),
            "shared prefix must be counted once: combined={combined}, sum={}",
            seg.memory_usage() + cache.metadata_bytes()
        );
        assert_eq!(seen.values().sum::<usize>(), seg_sum);
    }
}
