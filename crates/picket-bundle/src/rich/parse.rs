//! Streaming, memory-bounded JSON parser for `rich.json` and cross-update [`EntityCache`].
//!
//! Rules stream directly into compact flat byte storage ([`super::codec`]) via reusable scratch
//! buffers whose every allocation and reallocation overlap is charged to [`Budget`] before
//! reserving. Entities stream into a reusable [`PslTrieBuilder`] with fallible per-allocation
//! budget enforcement, deduplicate identical rule sets by BLAKE3 hash within a segment, and
//! optionally reuse live [`PublicSuffixTrie`]s across `rich.json` updates via [`EntityCache`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use picket_rules::Flags;
use picket_rules::entity::{
    EntityExpansion, EntityTable, MAX_ENTITIES_PER_BUNDLE, MAX_EXPANSION_RULES, trie_memory_usage,
};
use picket_rules::mem::{alloc_bytes, hash_map_bytes, string_bytes, vec_bytes};
use picket_rules::name::{MAX_NAME_LEN, NameError, RuleName};
use picket_rules::order::MatchOrder;
use picket_rules::psl::{PslTrieBuilder, PublicSuffixList, PublicSuffixTrie, SuffixRule, TrieBudget};
use picket_rules::rewrite::DnsRewrite;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use smallvec::SmallVec;

use super::codec::{
    BIT_CLIENT, BIT_CTAG, BIT_DENYALLOW, BIT_DNSREWRITE, BIT_DNSTYPE, BIT_ENTITIES, BIT_HOSTS_V4,
    BIT_HOSTS_V6, BIT_ORDER, BIT_UNEXPANDED_OWN, BIT_UNEXPANDED_UNLESS, BIT_UNLESS, EntitySlot,
    SUPP_DENYALLOW, SUPP_DNSTYPE, SUPP_ENTITIES, UNLINKED_SLOT, encode_dnsrewrite, encoded_dnsrewrite_len,
    put_str, put_varint, relink_out_of_order, remap_entity_slots_in_place, varint_len,
};
use super::{
    FORMAT, MAX_RICH_BYTES, MAX_RICH_MEMORY, MAX_RULES, MAX_SET_ELEMENTS, MAX_SET_LEN, MAX_SETS,
    MAX_SUFFIX_RULE, RichError, RichSegment, arc_str_bytes, rich_arc_shell,
};
use crate::charge::{Budget, Charge, LIMITS};

/// Canonical prefix written by `RichFileOut` when `entities` precedes `rules`.
const RAW_ENTITIES_PREFIX: &[u8] = b"{\"format\":1,\"entities\":";
/// Same prefix with the opening `[` of the entities array.
const RAW_ENTITIES_ARRAY_PREFIX: &[u8] = b"{\"format\":1,\"entities\":[";
/// Cap on cached weak entries per map.
const MAX_CACHE_ENTRIES: usize = 256;
/// Byte budget on retained metadata in [`EntityCache`].
const MAX_CACHE_META_BYTES: usize = 64 * 1024;
/// Skip caching raw-section metadata for a single section larger than this.
const MAX_SINGLE_SECTION_META_BYTES: usize = 4 * 1024;
/// Scratch buffers in `RuleDraft`/`SuppScratch` larger than this after one rule are freed.
const DRAFT_RETAIN_CAP: usize = 4096;

type EntitySlotBuf = SmallVec<[EntitySlot; MAX_ENTITIES_PER_BUNDLE]>;
type CachedSection = Vec<(Arc<str>, Weak<PublicSuffixTrie>)>;

/// Weak cache of compiled [`PublicSuffixTrie`] lookup structures shared across `rich.json` updates.
///
/// Entries hold only [`Weak`] trie pointers: once every [`RichSegment`] referencing an entity
/// drops, its trie is freed immediately and stale entries are pruned on the next insert. Cache
/// metadata is strictly bounded by `MAX_CACHE_META_BYTES` and reported via
/// [`EntityCache::metadata_bytes`].
#[derive(Debug, Default)]
pub struct EntityCache {
    inner: Mutex<EntityCacheInner>,
}

#[derive(Debug, Default)]
struct EntityCacheInner {
    /// Per-entity tries keyed by BLAKE3 of the canonical `(icann, rule)` stream.
    by_rules_hash: HashMap<[u8; 32], Weak<PublicSuffixTrie>>,
    /// Validated raw `"entities":[...]` JSON array slices keyed by `(byte_len, blake3(slice))`.
    by_raw_section: HashMap<(usize, [u8; 32]), CachedSection>,
}

pub(super) fn projected_hash_map_bytes<K, V>(map: &HashMap<K, V>, adding: bool) -> usize {
    let cap = if adding && map.len() >= map.capacity() {
        map.capacity().saturating_add(1)
    } else {
        map.capacity()
    };
    if cap == 0 {
        return 0;
    }
    let buckets = if cap < 4 {
        4
    } else if cap < 8 {
        8
    } else {
        cap.saturating_mul(8).div_ceil(7).next_power_of_two()
    };
    let entry = std::mem::size_of::<(K, V)>();
    alloc_bytes(buckets.saturating_mul(entry.saturating_add(1)).saturating_add(16))
}

impl EntityCacheInner {
    fn section_meta_bytes(entries: &[(Arc<str>, Weak<PublicSuffixTrie>)], cap: usize) -> usize {
        entries.iter().fold(
            vec_bytes::<(Arc<str>, Weak<PublicSuffixTrie>)>(cap),
            |acc, (p, _)| acc.saturating_add(arc_str_bytes(p)),
        )
    }

    fn meta_bytes(&self) -> usize {
        let mut total =
            hash_map_bytes(&self.by_rules_hash).saturating_add(hash_map_bytes(&self.by_raw_section));
        for entries in self.by_raw_section.values() {
            total = total.saturating_add(Self::section_meta_bytes(entries, entries.capacity()));
        }
        total
    }

    fn prune_dead(&mut self) {
        self.by_rules_hash.retain(|_, w| w.strong_count() > 0);
        if self.by_rules_hash.is_empty() {
            self.by_rules_hash = HashMap::new();
        }
        self.by_raw_section
            .retain(|_, v| v.iter().all(|(_, w)| w.strong_count() > 0));
        if self.by_raw_section.is_empty() {
            self.by_raw_section = HashMap::new();
        }
    }
}

impl EntityCache {
    pub fn new() -> EntityCache {
        EntityCache::default()
    }

    /// Bytes currently held by the cache's own lookup maps and retained prefix metadata (bounded
    /// by `MAX_CACHE_META_BYTES`).
    pub fn metadata_bytes(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.meta_bytes()
    }

    /// Adds each retained prefix `Arc<str>` allocation in the cache to `seen` by pointer address
    /// (so prefixes shared with live [`RichSegment`]s count once) and returns the cache's own
    /// non-shared map and entry-vector bytes.
    pub fn allocations(&self, seen: &mut HashMap<*const (), usize>) -> usize {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut own = hash_map_bytes(&g.by_rules_hash).saturating_add(hash_map_bytes(&g.by_raw_section));
        for entries in g.by_raw_section.values() {
            own = own.saturating_add(vec_bytes::<(Arc<str>, Weak<PublicSuffixTrie>)>(
                entries.capacity(),
            ));
            for (prefix, _) in entries {
                seen.insert(prefix.as_ptr().cast(), arc_str_bytes(prefix));
            }
        }
        own
    }

    fn get_list(&self, hash: &[u8; 32]) -> Option<Arc<PublicSuffixTrie>> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.by_rules_hash.get(hash).and_then(Weak::upgrade)
    }

    fn insert_list(&self, hash: [u8; 32], list: &Arc<PublicSuffixTrie>) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.prune_dead();
        let adding = !g.by_rules_hash.contains_key(&hash);
        let projected = g
            .meta_bytes()
            .saturating_sub(hash_map_bytes(&g.by_rules_hash))
            .saturating_add(projected_hash_map_bytes(&g.by_rules_hash, adding));
        if (adding && g.by_rules_hash.len() >= MAX_CACHE_ENTRIES) || projected > MAX_CACHE_META_BYTES {
            g.by_rules_hash = HashMap::new();
            let after_reset = g
                .meta_bytes()
                .saturating_add(projected_hash_map_bytes(&g.by_rules_hash, true));
            if after_reset > MAX_CACHE_META_BYTES {
                return;
            }
        }
        g.by_rules_hash.insert(hash, Arc::downgrade(list));
        if g.meta_bytes() > MAX_CACHE_META_BYTES {
            g.by_rules_hash = HashMap::new();
        }
    }

    #[cfg(test)]
    pub(super) fn has_raw_section_hit(&self, data: &[u8]) -> bool {
        self.lookup_raw_section(data).is_some()
    }

    /// Checks whether `data` starts with `{"format":1,"entities":[...]` whose raw `[...]` slice
    /// was already fully validated and whose live tries are still resident.
    ///
    /// Probes cached lengths in O(1) by checking that `data[end - 1] == b']'` and `data[end..]`
    /// begins with a top-level canonical field boundary (`,"rules":`, `,"sets":`, or final `}`),
    /// avoiding a multi-megabyte byte scan and avoiding hashing overlapping non-boundary prefixes.
    /// Upgrades live slots into a stack-allocated buffer (zero heap allocations) so the caller can
    /// charge [`Budget`] before accepting them.
    fn lookup_raw_section(&self, data: &[u8]) -> Option<(usize, usize, EntitySlotBuf)> {
        if !data.starts_with(RAW_ENTITIES_ARRAY_PREFIX) {
            return None;
        }
        let start = RAW_ENTITIES_PREFIX.len();
        let mut candidate_end: Option<usize> = None;
        {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if g.by_raw_section.is_empty() {
                return None;
            }
            for &(len, _) in g.by_raw_section.keys() {
                let Some(end) = start.checked_add(len) else {
                    continue;
                };
                if end == 0 || data.get(end.saturating_sub(1)) != Some(&b']') {
                    continue;
                }
                let tail = data.get(end..).unwrap_or(&[]);
                let at_top_boundary =
                    tail.starts_with(b",\"rules\":") || tail.starts_with(b",\"sets\":") || tail == b"}";
                if at_top_boundary {
                    candidate_end = Some(end);
                    break;
                }
            }
        }
        let end = candidate_end?;
        let slice = data.get(start..end)?;
        let hash = *blake3::hash(slice).as_bytes();
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = g.by_raw_section.get(&(slice.len(), hash))?;
        let mut slots = EntitySlotBuf::new();
        for (prefix, weak) in entries {
            let list = weak.upgrade()?;
            slots.push(EntitySlot {
                prefix: Arc::clone(prefix),
                list,
            });
        }
        let pre_mem = entity_slots_memory(&slots);
        Some((end, pre_mem, slots))
    }

    fn insert_raw_section(&self, len: usize, hash: [u8; 32], slots: &[EntitySlot]) {
        let entry_meta = slots.iter().fold(
            vec_bytes::<(Arc<str>, Weak<PublicSuffixTrie>)>(slots.len()),
            |acc, e| acc.saturating_add(arc_str_bytes(&e.prefix)),
        );
        if entry_meta > MAX_SINGLE_SECTION_META_BYTES {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.prune_dead();
        let key = (len, hash);
        let adding = !g.by_raw_section.contains_key(&key);
        let old_entry = g
            .by_raw_section
            .get(&key)
            .map_or(0, |v| EntityCacheInner::section_meta_bytes(v, v.capacity()));
        let projected = g
            .meta_bytes()
            .saturating_sub(hash_map_bytes(&g.by_raw_section))
            .saturating_sub(old_entry)
            .saturating_add(projected_hash_map_bytes(&g.by_raw_section, adding))
            .saturating_add(entry_meta);
        if (adding && g.by_raw_section.len() >= MAX_CACHE_ENTRIES) || projected > MAX_CACHE_META_BYTES {
            g.by_raw_section = HashMap::new();
            let after_reset = g
                .meta_bytes()
                .saturating_add(projected_hash_map_bytes(&g.by_raw_section, true))
                .saturating_add(entry_meta);
            if after_reset > MAX_CACHE_META_BYTES {
                return;
            }
        }
        let mut entries = Vec::new();
        entries.reserve_exact(slots.len());
        for e in slots {
            entries.push((Arc::clone(&e.prefix), Arc::downgrade(&e.list)));
        }
        g.by_raw_section.insert(key, entries);
        if g.meta_bytes() > MAX_CACHE_META_BYTES {
            g.by_raw_section = HashMap::new();
        }
    }
}

/// Finds the byte index right after the matching `]` for a JSON array starting at `start`.
fn find_validated_array_end(data: &[u8], start: usize) -> Option<usize> {
    if data.get(start) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut i = start;
    while let Some(&b) = data.get(i) {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' => depth = depth.saturating_add(1),
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i.saturating_add(1));
                    }
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    None
}

pub(super) struct LoadOutcome {
    pub(super) segment: RichSegment,
    pub(super) table: Option<EntityTable>,
    pub(super) peak_memory: usize,
    pub(super) budget: Budget,
}

fn limits<E: de::Error>() -> E {
    E::custom(LIMITS)
}

/// Reserves room for `extra` items with 1.5× growth past 16 KiB, charging the new allocation
/// BEFORE reserving and refunding the previous allocation AFTER so `Budget` enforces the limit
/// and records the simultaneous realloc overlap peak accurately.
fn reserve_charged<T, E: de::Error>(v: &mut Vec<T>, extra: usize, b: &Budget) -> Result<(), E> {
    if v.capacity().saturating_sub(v.len()) >= extra {
        return Ok(());
    }
    let before = vec_bytes::<T>(v.capacity());
    let needed = v.len().saturating_add(extra);
    let elem = std::mem::size_of::<T>().max(1);
    let cur = v.capacity();
    let next_cap = if cur == 0 {
        needed
    } else if cur.saturating_mul(elem) < 16 * 1024 {
        cur.saturating_mul(2).max(needed)
    } else {
        cur.saturating_add(cur / 2).max(needed)
    };
    let next_bytes = vec_bytes::<T>(next_cap);
    b.charge::<E>(next_bytes)?;
    v.reserve_exact(next_cap.saturating_sub(v.len()));
    b.refund(before);
    let actual = vec_bytes::<T>(v.capacity());
    if actual > next_bytes {
        b.charge::<E>(actual.saturating_sub(next_bytes))?;
    } else {
        b.refund(next_bytes.saturating_sub(actual));
    }
    Ok(())
}

fn push_charged<T, E: de::Error>(v: &mut Vec<T>, x: T, b: &Budget) -> Result<(), E> {
    reserve_charged(v, 1, b)?;
    v.push(x);
    Ok(())
}

fn trim_vec<T>(v: &mut Vec<T>, max_bytes: usize, b: &Budget) {
    let cur = vec_bytes::<T>(v.capacity());
    if cur > max_bytes {
        *v = Vec::new();
        b.refund(cur);
    }
}

/// Converts a charged `Vec<T>` into an exact-size `Box<[T]>`, charging any brief shrinking copy
/// before reallocating and refunding the old buffer afterward.
fn into_boxed_charged<T>(mut v: Vec<T>, b: &Budget) -> Result<Box<[T]>, RichError> {
    if v.is_empty() {
        let before = vec_bytes::<T>(v.capacity());
        drop(v);
        b.refund(before);
        return Ok(Box::default());
    }
    let before = vec_bytes::<T>(v.capacity());
    let exact = vec_bytes::<T>(v.len());
    if v.len() == v.capacity() {
        return Ok(v.into_boxed_slice());
    }
    b.charge::<serde_json::Error>(exact)
        .map_err(|_| RichError::Limits)?;
    v.shrink_to_fit();
    let boxed = v.into_boxed_slice();
    b.refund(before);
    Ok(boxed)
}

fn entity_slots_own_memory(slots: &[EntitySlot]) -> usize {
    let mut total = vec_bytes::<EntitySlot>(slots.len());
    let mut seen_prefix: SmallVec<[*const u8; MAX_ENTITIES_PER_BUNDLE]> = SmallVec::new();
    for e in slots {
        let p_ptr = e.prefix.as_ptr();
        if !seen_prefix.contains(&p_ptr) {
            seen_prefix.push(p_ptr);
            total = total.saturating_add(arc_str_bytes(&e.prefix));
        }
    }
    total
}

fn entity_slots_memory(slots: &[EntitySlot]) -> usize {
    let mut total = entity_slots_own_memory(slots);
    let mut seen_trie: SmallVec<[*const PublicSuffixTrie; MAX_ENTITIES_PER_BUNDLE]> = SmallVec::new();
    for e in slots {
        let t_ptr = Arc::as_ptr(&e.list);
        if !seen_trie.contains(&t_ptr) {
            seen_trie.push(t_ptr);
            total = total.saturating_add(trie_memory_usage(&e.list));
        }
    }
    total
}

struct BudgetTrieAdapter<'b>(&'b Budget);

impl TrieBudget for BudgetTrieAdapter<'_> {
    type Error = ();
    fn charge(&mut self, bytes: usize) -> Result<(), ()> {
        self.0.charge::<serde_json::Error>(bytes).map_err(|_| ())
    }
    fn refund(&mut self, bytes: usize) {
        self.0.refund(bytes);
    }
}

fn skip_json_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = s.get(1..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    s
}

/// Returns the maximum raw byte length of any backslash-escaped JSON string inside the single
/// JSON value at the start of `s` (0 when no string needs unescaping), without allocating.
/// Stops at the end of that single value so callers passing a slice prefix never scan past it.
fn max_escaped_string_in_value(s: &[u8]) -> usize {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut max_escaped = 0usize;
    while let Some(&b) = s.get(i) {
        match b {
            b'"' => {
                let start = i;
                i = i.saturating_add(1);
                let mut has_escape = false;
                let mut escaped = false;
                while let Some(&c) = s.get(i) {
                    i = i.saturating_add(1);
                    if escaped {
                        escaped = false;
                    } else if c == b'\\' {
                        has_escape = true;
                        escaped = true;
                    } else if c == b'"' {
                        break;
                    }
                }
                if has_escape {
                    max_escaped = max_escaped.max(i.saturating_sub(start));
                }
                if depth == 0 {
                    return max_escaped;
                }
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                i = i.saturating_add(1);
            }
            b'}' | b']' => {
                if depth == 0 {
                    return max_escaped;
                }
                depth = depth.saturating_sub(1);
                i = i.saturating_add(1);
                if depth == 0 {
                    return max_escaped;
                }
            }
            b',' | b':' if depth == 0 => return max_escaped,
            _ => i = i.saturating_add(1),
        }
    }
    max_escaped
}

/// Advances past one JSON value starting at `s[0]`, returning its byte length in `s`.
fn skip_json_value(s: &[u8]) -> usize {
    let mut i = 0usize;
    let mut depth = 0usize;
    while let Some(&b) = s.get(i) {
        match b {
            b'"' => {
                i = i.saturating_add(1);
                let mut escaped = false;
                while let Some(&c) = s.get(i) {
                    i = i.saturating_add(1);
                    if escaped {
                        escaped = false;
                    } else if c == b'\\' {
                        escaped = true;
                    } else if c == b'"' {
                        break;
                    }
                }
                if depth == 0 {
                    return i;
                }
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                i = i.saturating_add(1);
            }
            b'}' | b']' => {
                if depth == 0 {
                    return i;
                }
                depth = depth.saturating_sub(1);
                i = i.saturating_add(1);
                if depth == 0 {
                    return i;
                }
            }
            b',' | b':' if depth == 0 => return i,
            _ if depth == 0 && b.is_ascii_whitespace() => return i,
            _ => i = i.saturating_add(1),
        }
    }
    i
}

/// Scans a top-level `rich.json` object without allocating and returns the maximum raw length of
/// any backslash-escaped JSON string that `serde_json::Deserializer::from_slice` may unescape into
/// its internal scratch buffer (top-level keys, `"entities"`, `"rules"`, or any escaped key's
/// value). Escaped strings inside ignored unknown top-level fields (skipped by `IgnoredAny` via
/// `SliceRead::ignore_str` with zero scratch allocation) are excluded.
fn max_escaped_string_in_rich_object(data: &[u8]) -> usize {
    if !data.contains(&b'\\') {
        return 0;
    }
    let mut rest = skip_json_ws(data);
    if rest.first().copied() != Some(b'{') {
        return max_escaped_string_in_value(rest);
    }
    rest = skip_json_ws(rest.get(1..).unwrap_or(&[]));
    let mut max_escaped = 0usize;
    while let Some(&b) = rest.first() {
        if b == b'}' {
            break;
        }
        if b != b'"' {
            return max_escaped;
        }
        let key_len = skip_json_value(rest);
        let key_raw = rest.get(..key_len).unwrap_or(&[]);
        let key_has_escape = key_raw.contains(&b'\\');
        if key_has_escape {
            max_escaped = max_escaped.max(key_len);
        }
        let recognized = key_has_escape || key_raw == b"\"entities\"" || key_raw == b"\"rules\"";
        rest = skip_json_ws(rest.get(key_len..).unwrap_or(&[]));
        if rest.first().copied() != Some(b':') {
            return max_escaped;
        }
        rest = skip_json_ws(rest.get(1..).unwrap_or(&[]));
        if recognized {
            max_escaped = max_escaped.max(max_escaped_string_in_value(rest));
        }
        let val_len = skip_json_value(rest);
        if val_len == 0 {
            break;
        }
        rest = skip_json_ws(rest.get(val_len..).unwrap_or(&[]));
        if rest.first().copied() == Some(b',') {
            rest = skip_json_ws(rest.get(1..).unwrap_or(&[]));
        } else {
            break;
        }
    }
    max_escaped
}

/// Upper bound on `serde_json::Deserializer::from_slice`'s internal unescape `Vec<u8>` scratch
/// buffer for a maximum raw escaped string length `raw` (0 when unescaped).
///
/// Covers worst-case `Vec` growth plus reallocation overlap: an initial plain prefix can reserve
/// `raw` bytes and a subsequent escape push can double capacity to `2 * raw`, with old (`<= raw`)
/// and new (`<= 2 * raw`) buffers briefly coexisting during `realloc`.
fn scratch_bytes_for_raw(raw: usize) -> usize {
    if raw == 0 {
        return 0;
    }
    let cap = raw.saturating_mul(2).max(8);
    vec_bytes::<u8>(cap).saturating_add(vec_bytes::<u8>(raw))
}

fn escaped_scratch_bytes(s: &[u8]) -> usize {
    scratch_bytes_for_raw(max_escaped_string_in_value(s))
}

fn deserialize_warm_key<'a>(rest: &'a [u8], budget: &Budget) -> Result<(FileField, &'a [u8]), RichError> {
    if rest.first().copied() != Some(b'"') {
        return Err(RichError::Json(serde_json::Error::custom(
            "expected field name in rich.json object",
        )));
    }
    let scratch = escaped_scratch_bytes(rest);
    if scratch > 0 {
        budget
            .charge::<serde_json::Error>(scratch)
            .map_err(|_| RichError::Limits)?;
    }
    let res = (|| -> Result<(FileField, &'a [u8]), RichError> {
        let mut key_de = serde_json::Deserializer::from_slice(rest);
        let field = FileField::deserialize(&mut key_de)?;
        let key_off = key_de.into_iter::<de::IgnoredAny>().byte_offset();
        Ok((field, skip_json_ws(rest.get(key_off..).unwrap_or(&[]))))
    })();
    if scratch > 0 {
        budget.refund(scratch);
    }
    res
}

fn deserialize_warm_value<'a>(
    field: FileField,
    rest: &'a [u8],
    entities: &[EntitySlot],
    entity_used: &mut [bool; MAX_ENTITIES_PER_BUNDLE],
    rules: &mut Option<ParsedRules>,
    sets: &mut Option<(usize, Vec<u32>, Vec<u32>)>,
    budget: &Budget,
) -> Result<&'a [u8], RichError> {
    // `IgnoredAny` skips unknown values via `SliceRead::ignore_str` without using `scratch`.
    let scratch = if matches!(field, FileField::Other) {
        0
    } else {
        escaped_scratch_bytes(rest)
    };
    if scratch > 0 {
        budget
            .charge::<serde_json::Error>(scratch)
            .map_err(|_| RichError::Limits)?;
    }
    let res = (|| -> Result<&'a [u8], RichError> {
        let mut val_de = serde_json::Deserializer::from_slice(rest);
        match field {
            FileField::Rules if rules.is_none() => {
                *rules = Some(
                    RulesSeed {
                        budget,
                        entities,
                        entity_used,
                    }
                    .deserialize(&mut val_de)?,
                );
            }
            FileField::Sets if sets.is_none() => {
                *sets = Some(SetsSeed(budget).deserialize(&mut val_de)?);
            }
            FileField::Other => {
                let _ = de::IgnoredAny::deserialize(&mut val_de)?;
            }
            _ => {
                return Err(RichError::Json(serde_json::Error::custom(
                    "rich.json repeats a field",
                )));
            }
        }
        let val_off = val_de.into_iter::<de::IgnoredAny>().byte_offset();
        Ok(skip_json_ws(rest.get(val_off..).unwrap_or(&[])))
    })();
    if scratch > 0 {
        budget.refund(scratch);
    }
    res
}

fn parse_warm_tail(tail: &[u8], entities: EntitySlotBuf, budget: &Budget) -> Result<ParsedFile, RichError> {
    let mut rest = skip_json_ws(tail);
    let mut rules: Option<ParsedRules> = None;
    let mut sets: Option<(usize, Vec<u32>, Vec<u32>)> = None;
    let mut entity_used = [false; MAX_ENTITIES_PER_BUNDLE];

    loop {
        match rest.first().copied() {
            Some(b'}') => {
                rest = skip_json_ws(rest.get(1..).unwrap_or(&[]));
                if !rest.is_empty() {
                    return Err(RichError::Json(serde_json::Error::custom(
                        "trailing characters after rich.json object",
                    )));
                }
                break;
            }
            Some(b',') => {
                rest = skip_json_ws(rest.get(1..).unwrap_or(&[]));
                let (field, after_key) = deserialize_warm_key(rest, budget)?;
                if after_key.first().copied() != Some(b':') {
                    return Err(RichError::Json(serde_json::Error::custom(
                        "expected ':' after field name in rich.json",
                    )));
                }
                rest = skip_json_ws(after_key.get(1..).unwrap_or(&[]));
                rest = deserialize_warm_value(
                    field,
                    rest,
                    &entities,
                    &mut entity_used,
                    &mut rules,
                    &mut sets,
                    budget,
                )?;
            }
            _ => {
                return Err(RichError::Json(serde_json::Error::custom(
                    "expected ',' or '}' in rich.json object",
                )));
            }
        }
    }

    let pr = rules.unwrap_or_default();
    let (set_count, set_ends, set_elems) = sets.unwrap_or((0, Vec::new(), Vec::new()));
    Ok(ParsedFile {
        format: FORMAT,
        entities,
        table: None,
        rule_count: pr.count,
        rule_offsets: pr.offsets,
        rule_data: pr.data,
        set_count,
        set_ends,
        set_elems,
        unlinked: pr.unlinked,
        entity_used,
        needs_relink: false,
    })
}

fn maybe_cache_raw_section(
    data: &[u8],
    entities: &[EntitySlot],
    raw_cache_hit: bool,
    keep_rules: bool,
    cache: Option<&EntityCache>,
) {
    if raw_cache_hit || keep_rules || entities.is_empty() {
        return;
    }
    let Some(c) = cache else {
        return;
    };
    if !data.starts_with(RAW_ENTITIES_ARRAY_PREFIX) {
        return;
    }
    if let Some(end) = find_validated_array_end(data, RAW_ENTITIES_PREFIX.len())
        && let Some(slice) = data.get(RAW_ENTITIES_PREFIX.len()..end)
    {
        let hash = *blake3::hash(slice).as_bytes();
        c.insert_raw_section(slice.len(), hash, entities);
    }
}

/// Drops entities no rule referenced in-place using stack arrays (zero heap allocations).
/// When `keep_rules` is true, `parsed.table` still owns every parsed trie, so only the dropped
/// slot array / `Arc<str>` prefix overhead is refunded.
fn prune_unused_entities(
    entities: &mut EntitySlotBuf,
    used: &[bool; MAX_ENTITIES_PER_BUNDLE],
    rule_data: &mut [u8],
    rule_offsets: &[u32],
    rule_count: usize,
    keep_rules: bool,
    budget: &Budget,
) {
    let ent_len = entities.len();
    let Some(used_slice) = used.get(..ent_len) else {
        return;
    };
    if ent_len == 0 || used_slice.iter().all(|&x| x) {
        return;
    }
    let measure = |s: &[EntitySlot]| {
        if keep_rules {
            entity_slots_own_memory(s)
        } else {
            entity_slots_memory(s)
        }
    };
    let before_ent_mem = measure(entities);
    if used_slice.iter().all(|&x| !x) {
        entities.clear();
    } else {
        let mut remap = [UNLINKED_SLOT; MAX_ENTITIES_PER_BUNDLE];
        let mut next_idx = 0u16;
        for (old, &is_used) in used_slice.iter().enumerate() {
            if is_used {
                if let Some(r) = remap.get_mut(old) {
                    *r = next_idx;
                }
                next_idx = next_idx.saturating_add(1);
            }
        }
        remap_entity_slots_in_place(rule_data, rule_offsets, rule_count, &remap);
        let mut idx = 0usize;
        entities.retain(|_| {
            let keep = used.get(idx).copied().unwrap_or(false);
            idx = idx.saturating_add(1);
            keep
        });
    }
    let after_ent_mem = measure(entities);
    budget.refund(before_ent_mem.saturating_sub(after_ent_mem));
}

/// Packs `rule_offsets`, `set_ends` and `set_elems` into one contiguous `Box<[u32]>`.
fn pack_index(
    rule_offsets: Vec<u32>,
    set_ends: Vec<u32>,
    set_elems: Vec<u32>,
    budget: &Budget,
) -> Result<Box<[u32]>, RichError> {
    let old_mem = vec_bytes::<u32>(rule_offsets.capacity())
        .saturating_add(vec_bytes::<u32>(set_ends.capacity()))
        .saturating_add(vec_bytes::<u32>(set_elems.capacity()));
    let total_index = rule_offsets
        .len()
        .saturating_add(set_ends.len())
        .saturating_add(set_elems.len());
    if total_index == 0 {
        drop(rule_offsets);
        drop(set_ends);
        drop(set_elems);
        budget.refund(old_mem);
        return Ok(Box::default());
    }
    let idx_bytes = vec_bytes::<u32>(total_index);
    budget
        .charge::<serde_json::Error>(idx_bytes)
        .map_err(|_| RichError::Limits)?;
    let mut idx_vec = Vec::new();
    idx_vec.reserve_exact(total_index);
    idx_vec.extend_from_slice(&rule_offsets);
    idx_vec.extend_from_slice(&set_ends);
    idx_vec.extend_from_slice(&set_elems);
    drop(rule_offsets);
    drop(set_ends);
    drop(set_elems);
    budget.refund(old_mem);
    Ok(idx_vec.into_boxed_slice())
}

fn parse_cold_slice(
    data: &[u8],
    cache: Option<&EntityCache>,
    keep_rules: bool,
    budget: &Budget,
) -> Result<ParsedFile, RichError> {
    let scratch = scratch_bytes_for_raw(max_escaped_string_in_rich_object(data));
    if scratch > 0 {
        budget
            .charge::<serde_json::Error>(scratch)
            .map_err(|_| RichError::Limits)?;
    }
    let res = (|| -> Result<ParsedFile, RichError> {
        let mut de = serde_json::Deserializer::from_slice(data);
        let out = FileSeed {
            budget,
            cache,
            keep_rules,
        }
        .deserialize(&mut de)?;
        de.end()?;
        drop(de);
        Ok(out)
    })();
    if scratch > 0 {
        budget.refund(scratch);
    }
    res
}

/// Parses, checks, links and measures a `rich.json` segment.
pub(super) fn load(
    data: &[u8],
    limit: usize,
    cache: Option<&EntityCache>,
    keep_rules: bool,
) -> Result<LoadOutcome, RichError> {
    match load_once(data, limit, cache, keep_rules) {
        Err(RichError::Limits) if cache.is_some() && !keep_rules => {
            // If a cached/warm path hits a tight allowance (e.g. a cached unused entity or
            // differing peak timing), drop it and retry cleanly with a fresh uncached budget so
            // caching can never fail an activation that uncached loading accepts.
            load_once(data, limit, None, false)
        }
        other => other,
    }
}

fn load_once(
    data: &[u8],
    limit: usize,
    cache: Option<&EntityCache>,
    keep_rules: bool,
) -> Result<LoadOutcome, RichError> {
    if data.len() > MAX_RICH_BYTES {
        return Err(RichError::TooLarge);
    }
    let effective_limit = limit.min(MAX_RICH_MEMORY);
    let budget = Budget::new(effective_limit);
    let mut raw_cache_hit = false;

    let parsed = if !keep_rules
        && let Some(c) = cache
        && let Some((end, pre_mem, preloaded)) = c.lookup_raw_section(data)
    {
        raw_cache_hit = true;
        budget
            .charge::<serde_json::Error>(pre_mem)
            .map_err(|_| RichError::Limits)?;
        let tail = data.get(end..).unwrap_or(&[]);
        parse_warm_tail(tail, preloaded, &budget)?
    } else {
        parse_cold_slice(data, cache, keep_rules, &budget)?
    };

    if parsed.format != FORMAT {
        return Err(RichError::Format(parsed.format));
    }
    check_set_indices(
        parsed.set_count,
        &parsed.set_ends,
        &parsed.set_elems,
        parsed.rule_count,
    )?;

    let mut rule_offsets = parsed.rule_offsets;
    let mut rule_data = parsed.rule_data;
    let mut entities = parsed.entities;
    let mut unlinked = parsed.unlinked;
    let mut used = parsed.entity_used;

    if parsed.needs_relink && !entities.is_empty() {
        let (relinked_unlinked, relinked_used) =
            relink_out_of_order(&mut rule_offsets, &mut rule_data, parsed.rule_count, &entities);
        unlinked = relinked_unlinked;
        used = relinked_used;
    }

    // Record the raw entities section in the cache BEFORE pruning unused entries (all entries must
    // stay live for a later raw-section hit; unused ones naturally become dead Weak pointers).
    maybe_cache_raw_section(data, &entities, raw_cache_hit, keep_rules, cache);

    prune_unused_entities(
        &mut entities,
        &used,
        &mut rule_data,
        &rule_offsets,
        parsed.rule_count,
        keep_rules,
        &budget,
    );

    let is_non_empty = parsed.rule_count > 0 || parsed.set_count > 0 || !entities.is_empty();
    if is_non_empty {
        budget
            .charge::<serde_json::Error>(rich_arc_shell())
            .map_err(|_| RichError::Limits)?;
    }

    let index = pack_index(rule_offsets, parsed.set_ends, parsed.set_elems, &budget)?;
    let rule_data = into_boxed_charged(rule_data, &budget)?;
    let entities_box: Box<[EntitySlot]> = if entities.is_empty() {
        Box::default()
    } else {
        // `entity_slots_memory` already charged `vec_bytes::<EntitySlot>(entities.len())`.
        let mut v = Vec::new();
        v.reserve_exact(entities.len());
        v.extend(entities);
        v.into_boxed_slice()
    };

    let mut seg = RichSegment {
        rule_count: u32::try_from(parsed.rule_count).map_err(|_| RichError::Limits)?,
        set_count: u32::try_from(parsed.set_count).map_err(|_| RichError::Limits)?,
        unlinked: u32::try_from(unlinked).map_err(|_| RichError::Limits)?,
        memory: 0,
        index,
        rule_data,
        entities: entities_box,
    };
    let mem = seg.compute_memory();
    seg.memory = u32::try_from(mem).map_err(|_| RichError::Limits)?;
    let peak_memory = budget.peak().max(mem);
    Ok(LoadOutcome {
        segment: seg,
        table: parsed.table,
        peak_memory,
        budget,
    })
}

fn check_set_indices(
    set_count: usize,
    set_ends: &[u32],
    set_elems: &[u32],
    rule_count: usize,
) -> Result<(), RichError> {
    let mut start = 0usize;
    for i in 0..set_count {
        let end = if i.saturating_add(1) < set_count {
            usize::try_from(set_ends.get(i).copied().unwrap_or(0)).unwrap_or(set_elems.len())
        } else {
            set_elems.len()
        };
        let slice = set_elems.get(start..end).unwrap_or(&[]);
        if slice
            .iter()
            .any(|&r| usize::try_from(r).map_or(true, |idx| idx >= rule_count))
        {
            return Err(RichError::Index(i));
        }
        start = end;
    }
    Ok(())
}

struct ParsedFile {
    format: u32,
    entities: EntitySlotBuf,
    table: Option<EntityTable>,
    rule_count: usize,
    rule_offsets: Vec<u32>,
    rule_data: Vec<u8>,
    set_count: usize,
    set_ends: Vec<u32>,
    set_elems: Vec<u32>,
    unlinked: usize,
    entity_used: [bool; MAX_ENTITIES_PER_BUNDLE],
    needs_relink: bool,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum FileField {
    Format,
    Entities,
    Rules,
    Sets,
    #[serde(other)]
    Other,
}

struct FileSeed<'b> {
    budget: &'b Budget,
    cache: Option<&'b EntityCache>,
    keep_rules: bool,
}

impl<'de> DeserializeSeed<'de> for FileSeed<'_> {
    type Value = ParsedFile;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<ParsedFile, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FileSeed<'_> {
    type Value = ParsedFile;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rich.json object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ParsedFile, A::Error> {
        let b = self.budget;
        let mut format = None;
        let mut entities: Option<EntitySlotBuf> = None;
        let mut table: Option<EntityTable> = None;
        let mut rules: Option<ParsedRules> = None;
        let mut sets: Option<(usize, Vec<u32>, Vec<u32>)> = None;
        let mut entity_used = [false; MAX_ENTITIES_PER_BUNDLE];
        let mut needs_relink = false;

        while let Some(k) = map.next_key::<FileField>()? {
            match k {
                FileField::Format if format.is_none() => format = Some(map.next_value::<u32>()?),
                FileField::Entities if entities.is_none() => {
                    let (slots, tbl) = map.next_value_seed(EntitiesSeed {
                        budget: b,
                        cache: self.cache,
                        keep_rules: self.keep_rules,
                    })?;
                    entities = Some(slots);
                    table = tbl;
                }
                FileField::Rules if rules.is_none() => {
                    let known_entities = entities.as_deref().unwrap_or(&[]);
                    if entities.is_none() {
                        needs_relink = true;
                    }
                    rules = Some(map.next_value_seed(RulesSeed {
                        budget: b,
                        entities: known_entities,
                        entity_used: &mut entity_used,
                    })?);
                }
                FileField::Sets if sets.is_none() => {
                    sets = Some(map.next_value_seed(SetsSeed(b))?);
                }
                FileField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("rich.json repeats a field")),
            }
        }
        let format = format.ok_or_else(|| de::Error::missing_field("format"))?;
        let pr = rules.unwrap_or_default();
        let (set_count, set_ends, set_elems) = sets.unwrap_or((0, Vec::new(), Vec::new()));
        Ok(ParsedFile {
            format,
            entities: entities.unwrap_or_default(),
            table: if self.keep_rules {
                Some(table.unwrap_or_default())
            } else {
                None
            },
            rule_count: pr.count,
            rule_offsets: pr.offsets,
            rule_data: pr.data,
            set_count,
            set_ends,
            set_elems,
            unlinked: pr.unlinked,
            entity_used,
            needs_relink,
        })
    }
}

// ============================================================================
// Entities streaming parser
// ============================================================================

struct EntitiesSeed<'b> {
    budget: &'b Budget,
    cache: Option<&'b EntityCache>,
    keep_rules: bool,
}

impl<'de> DeserializeSeed<'de> for EntitiesSeed<'_> {
    type Value = (EntitySlotBuf, Option<EntityTable>);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

#[derive(Default)]
struct RawRulesScratch {
    bytes: Vec<u8>,
    meta: Vec<(u32, u16, bool)>,
}

impl RawRulesScratch {
    fn clear(&mut self) {
        self.bytes.clear();
        self.meta.clear();
    }

    fn current_bytes(&self) -> usize {
        vec_bytes::<u8>(self.bytes.capacity())
            .saturating_add(vec_bytes::<(u32, u16, bool)>(self.meta.capacity()))
    }

    fn iter(&self) -> impl Iterator<Item = (&str, bool)> + '_ {
        self.meta.iter().map(|&(off, len, icann)| {
            let s = usize::try_from(off).unwrap_or(0);
            let e = s.saturating_add(usize::from(len));
            let text = self
                .bytes
                .get(s..e)
                .and_then(|raw| std::str::from_utf8(raw).ok())
                .unwrap_or("");
            (text, icann)
        })
    }
}

struct RawGuard<'b> {
    budget: &'b Budget,
    raw: RawRulesScratch,
}

impl Drop for RawGuard<'_> {
    fn drop(&mut self) {
        self.budget.refund(self.raw.current_bytes());
    }
}

struct BuilderGuard<'b> {
    budget: &'b Budget,
    builder: PslTrieBuilder,
}

impl Drop for BuilderGuard<'_> {
    fn drop(&mut self) {
        let mut tb = BudgetTrieAdapter(self.budget);
        self.builder.refund_all(&mut tb);
    }
}

impl<'de> Visitor<'de> for EntitiesSeed<'_> {
    type Value = (EntitySlotBuf, Option<EntityTable>);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of entities")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let b = self.budget;
        let mut slots = EntitySlotBuf::new();
        let mut table = self.keep_rules.then(EntityTable::default);
        let mut seen_lists: SmallVec<[([u8; 32], Arc<PublicSuffixTrie>); MAX_ENTITIES_PER_BUNDLE]> =
            SmallVec::new();
        let mut raw_guard = RawGuard {
            budget: b,
            raw: RawRulesScratch::default(),
        };
        let mut builder_guard = BuilderGuard {
            budget: b,
            builder: PslTrieBuilder::new(),
        };
        let mut slots_vec_charged = 0usize;

        while let Some((prefix, rules_hash)) = seq.next_element_seed(EntitySeed {
            budget: b,
            raw: &mut raw_guard.raw,
        })? {
            if slots.len() >= MAX_ENTITIES_PER_BUNDLE {
                return Err(de::Error::custom(format!(
                    "more than {MAX_ENTITIES_PER_BUNDLE} entities"
                )));
            }
            if slots.iter().any(|e| e.prefix == prefix) {
                return Err(de::Error::custom(format!("entity {prefix:?} listed twice")));
            }
            let trie = if self.keep_rules {
                let mut tb = BudgetTrieAdapter(b);
                let rule_count = raw_guard.raw.meta.len();
                b.charge::<A::Error>(vec_bytes::<SuffixRule>(rule_count))?;
                let mut rules = Vec::new();
                rules.reserve_exact(rule_count);
                for (r, icann) in raw_guard.raw.iter() {
                    b.charge::<A::Error>(string_bytes(r, r.len()))?;
                    rules.push(SuffixRule {
                        rule: r.to_owned(),
                        icann,
                    });
                    builder_guard
                        .builder
                        .try_push(r, icann, &mut tb)
                        .map_err(|()| limits::<A::Error>())?;
                }
                let built_trie = builder_guard
                    .builder
                    .try_finish(&mut tb)
                    .map_err(|()| limits::<A::Error>())?;
                let trie_arc_shell =
                    alloc_bytes(16usize.saturating_add(std::mem::size_of::<PublicSuffixTrie>()));
                b.charge::<A::Error>(trie_arc_shell)?;
                let trie = Arc::new(built_trie);
                let list_arc_shell =
                    alloc_bytes(16usize.saturating_add(std::mem::size_of::<PublicSuffixList>()));
                b.charge::<A::Error>(list_arc_shell)?;
                let list = Arc::new(PublicSuffixList::from_parts(rules, Arc::clone(&trie)));
                if let Some(t) = table.as_mut() {
                    // `EntityTable::insert` clones `prefix` into both the `BTreeMap` key and the
                    // stored `EntityExpansion` while the temporary `EntityExpansion` is still live.
                    let prefix_buf = string_bytes(&prefix, prefix.len());
                    let btree_node = alloc_bytes(128usize.saturating_add(
                        12usize.saturating_mul(std::mem::size_of::<(String, EntityExpansion)>()),
                    ));
                    let peak_bytes = prefix_buf.saturating_mul(3).saturating_add(btree_node);
                    b.charge::<A::Error>(peak_bytes)?;
                    let tmp = EntityExpansion::from_list(prefix.to_string(), list);
                    t.insert(&tmp);
                    drop(tmp);
                    b.refund(prefix_buf);
                }
                trie
            } else if let Some((_, shared)) = seen_lists.iter().find(|(h, _)| *h == rules_hash) {
                Arc::clone(shared)
            } else if let Some(cached) = self.cache.and_then(|c| c.get_list(&rules_hash)) {
                b.charge::<A::Error>(trie_memory_usage(&cached))?;
                seen_lists.push((rules_hash, Arc::clone(&cached)));
                cached
            } else {
                let mut tb = BudgetTrieAdapter(b);
                for (r, icann) in raw_guard.raw.iter() {
                    builder_guard
                        .builder
                        .try_push(r, icann, &mut tb)
                        .map_err(|()| limits::<A::Error>())?;
                }
                let built_trie = builder_guard
                    .builder
                    .try_finish(&mut tb)
                    .map_err(|()| limits::<A::Error>())?;
                let arc_shell = alloc_bytes(16usize.saturating_add(std::mem::size_of::<PublicSuffixTrie>()));
                b.charge::<A::Error>(arc_shell)?;
                let built = Arc::new(built_trie);
                seen_lists.push((rules_hash, Arc::clone(&built)));
                if let Some(c) = self.cache {
                    c.insert_list(rules_hash, &built);
                }
                built
            };
            let next_slots_mem = vec_bytes::<EntitySlot>(slots.len().saturating_add(1));
            if next_slots_mem > slots_vec_charged {
                b.charge::<A::Error>(next_slots_mem.saturating_sub(slots_vec_charged))?;
                slots_vec_charged = next_slots_mem;
            }
            slots.push(EntitySlot { prefix, list: trie });
        }
        Ok((slots, table))
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum EntityField {
    Prefix,
    Rules,
    #[serde(other)]
    Other,
}

struct ArcStrSeed<'b>(&'b Budget);

impl<'de> DeserializeSeed<'de> for ArcStrSeed<'_> {
    type Value = Arc<str>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Arc<str>, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for ArcStrSeed<'_> {
    type Value = Arc<str>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Arc<str>, E> {
        self.0.charge::<E>(arc_str_bytes(v))?;
        Ok(Arc::<str>::from(v))
    }
}

struct EntitySeed<'a, 'b> {
    budget: &'b Budget,
    raw: &'a mut RawRulesScratch,
}

impl<'de> DeserializeSeed<'de> for EntitySeed<'_, '_> {
    type Value = (Arc<str>, [u8; 32]);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EntitySeed<'_, '_> {
    type Value = (Arc<str>, [u8; 32]);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an entity")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let b = self.budget;
        let (mut prefix, mut rules_hash) = (None, None);
        while let Some(k) = map.next_key::<EntityField>()? {
            match k {
                EntityField::Prefix if prefix.is_none() => {
                    prefix = Some(map.next_value_seed(ArcStrSeed(b))?);
                }
                EntityField::Rules if rules_hash.is_none() => {
                    self.raw.clear();
                    rules_hash = Some(map.next_value_seed(SuffixRulesSeed {
                        budget: b,
                        raw: self.raw,
                    })?);
                }
                EntityField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("an entity repeats a field")),
            }
        }
        let prefix = prefix.ok_or_else(|| de::Error::missing_field("prefix"))?;
        let rules_hash = rules_hash.ok_or_else(|| de::Error::missing_field("rules"))?;
        Ok((prefix, rules_hash))
    }
}

struct SuffixRulesSeed<'a, 'b> {
    budget: &'b Budget,
    raw: &'a mut RawRulesScratch,
}

impl<'de> DeserializeSeed<'de> for SuffixRulesSeed<'_, '_> {
    type Value = [u8; 32];
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<[u8; 32], D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SuffixRulesSeed<'_, '_> {
    type Value = [u8; 32];
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of suffix rules")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; 32], A::Error> {
        let mut hasher = blake3::Hasher::new();
        while seq
            .next_element_seed(SuffixRuleItemSeed {
                budget: self.budget,
                raw: self.raw,
                hasher: &mut hasher,
            })?
            .is_some()
        {}
        Ok(*hasher.finalize().as_bytes())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum SuffixRuleField {
    Rule,
    Icann,
    #[serde(other)]
    Other,
}

struct SuffixRuleItemSeed<'a, 'b> {
    budget: &'b Budget,
    raw: &'a mut RawRulesScratch,
    hasher: &'a mut blake3::Hasher,
}

impl<'de> DeserializeSeed<'de> for SuffixRuleItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SuffixRuleItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suffix rule")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.raw.meta.len() >= MAX_EXPANSION_RULES {
            return Err(de::Error::custom(format!(
                "an entity carries more than {MAX_EXPANSION_RULES} suffix rules"
            )));
        }
        let mut rule_span: Option<(u32, u16)> = None;
        let mut icann: Option<bool> = None;
        while let Some(k) = map.next_key::<SuffixRuleField>()? {
            match k {
                SuffixRuleField::Rule if rule_span.is_none() => {
                    let off = u32::try_from(self.raw.bytes.len()).map_err(|_| limits::<A::Error>())?;
                    let len = map.next_value_seed(AppendSuffixStrSeed {
                        budget: self.budget,
                        out: &mut self.raw.bytes,
                    })?;
                    rule_span = Some((off, len));
                }
                SuffixRuleField::Icann if icann.is_none() => {
                    icann = Some(map.next_value::<bool>()?);
                }
                SuffixRuleField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("a suffix rule repeats a field")),
            }
        }
        let (off, len) = rule_span.ok_or_else(|| de::Error::missing_field("rule"))?;
        let icann = icann.unwrap_or(false);
        push_charged(&mut self.raw.meta, (off, len, icann), self.budget)?;
        let s = usize::try_from(off).unwrap_or(0);
        let e = s.saturating_add(usize::from(len));
        let text = self.raw.bytes.get(s..e).unwrap_or(&[]);
        self.hasher.update(&[u8::from(icann)]);
        self.hasher.update(&len.to_le_bytes());
        self.hasher.update(text);
        Ok(())
    }
}

struct AppendSuffixStrSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut Vec<u8>,
}

impl<'de> DeserializeSeed<'de> for AppendSuffixStrSeed<'_, '_> {
    type Value = u16;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<u16, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for AppendSuffixStrSeed<'_, '_> {
    type Value = u16;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suffix rule string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<u16, E> {
        if v.is_empty() || v.len() > MAX_SUFFIX_RULE {
            return Err(E::custom("a suffix rule is empty or too long"));
        }
        reserve_charged(self.out, v.len(), self.budget)?;
        self.out.extend_from_slice(v.as_bytes());
        u16::try_from(v.len()).map_err(|_| E::custom("a suffix rule is empty or too long"))
    }
}

// ============================================================================
// Rules streaming parser (zero per-rule heap allocations, exact scratch budgets)
// ============================================================================

#[derive(Default)]
struct ParsedRules {
    count: usize,
    offsets: Vec<u32>,
    data: Vec<u8>,
    unlinked: usize,
}

#[derive(Default)]
struct StrListBuf {
    count: usize,
    bytes: Vec<u8>,
}

impl StrListBuf {
    fn clear(&mut self) {
        self.count = 0;
        self.bytes.clear();
    }

    fn trim(&mut self, b: &Budget) {
        trim_vec(&mut self.bytes, DRAFT_RETAIN_CAP, b);
    }

    fn mem(&self) -> usize {
        vec_bytes::<u8>(self.bytes.capacity())
    }
}

#[derive(Default)]
struct RuleDraft {
    flags: Option<Flags>,
    present: u16,
    hosts_ip: Option<IpAddr>,
    order: Option<MatchOrder>,
    dnstype_perm: Vec<u16>,
    dnstype_rest: Vec<u16>,
    ctag_perm: StrListBuf,
    ctag_rest: StrListBuf,
    client_perm_names: StrListBuf,
    client_perm_nets: StrListBuf,
    client_rest_names: StrListBuf,
    client_rest_nets: StrListBuf,
    denyallow: StrListBuf,
    entities_count: usize,
    entities_bytes: Vec<u8>,
    unless_count: usize,
    unless_bytes: Vec<u8>,
    dnsrewrite_bytes: Vec<u8>,
}

impl RuleDraft {
    fn clear(&mut self) {
        self.flags = None;
        self.present = 0;
        self.hosts_ip = None;
        self.order = None;
        self.dnstype_perm.clear();
        self.dnstype_rest.clear();
        self.ctag_perm.clear();
        self.ctag_rest.clear();
        self.client_perm_names.clear();
        self.client_perm_nets.clear();
        self.client_rest_names.clear();
        self.client_rest_nets.clear();
        self.denyallow.clear();
        self.entities_count = 0;
        self.entities_bytes.clear();
        self.unless_count = 0;
        self.unless_bytes.clear();
        self.dnsrewrite_bytes.clear();
    }

    fn trim_large_buffers(&mut self, b: &Budget) {
        trim_vec(&mut self.dnstype_perm, DRAFT_RETAIN_CAP, b);
        trim_vec(&mut self.dnstype_rest, DRAFT_RETAIN_CAP, b);
        self.ctag_perm.trim(b);
        self.ctag_rest.trim(b);
        self.client_perm_names.trim(b);
        self.client_perm_nets.trim(b);
        self.client_rest_names.trim(b);
        self.client_rest_nets.trim(b);
        self.denyallow.trim(b);
        trim_vec(&mut self.entities_bytes, DRAFT_RETAIN_CAP, b);
        trim_vec(&mut self.unless_bytes, DRAFT_RETAIN_CAP, b);
        trim_vec(&mut self.dnsrewrite_bytes, DRAFT_RETAIN_CAP, b);
    }

    fn scratch_bytes(&self) -> usize {
        vec_bytes::<u16>(self.dnstype_perm.capacity())
            .saturating_add(vec_bytes::<u16>(self.dnstype_rest.capacity()))
            .saturating_add(self.ctag_perm.mem())
            .saturating_add(self.ctag_rest.mem())
            .saturating_add(self.client_perm_names.mem())
            .saturating_add(self.client_perm_nets.mem())
            .saturating_add(self.client_rest_names.mem())
            .saturating_add(self.client_rest_nets.mem())
            .saturating_add(self.denyallow.mem())
            .saturating_add(vec_bytes::<u8>(self.entities_bytes.capacity()))
            .saturating_add(vec_bytes::<u8>(self.unless_bytes.capacity()))
            .saturating_add(vec_bytes::<u8>(self.dnsrewrite_bytes.capacity()))
    }

    fn present_mask(&self) -> u16 {
        let mut present = self.present;
        if let Some(ip) = self.hosts_ip {
            match ip {
                IpAddr::V4(_) => present |= BIT_HOSTS_V4,
                IpAddr::V6(_) => present |= BIT_HOSTS_V6,
            }
        }
        if self.order.is_some() {
            present |= BIT_ORDER;
        }
        if self.denyallow.count > 0 {
            present |= BIT_DENYALLOW;
        }
        if self.entities_count > 0 {
            present |= BIT_ENTITIES;
        }
        if self.unless_count > 0 {
            present |= BIT_UNLESS;
        }
        present
    }

    fn encoded_len(&self, present: u16) -> usize {
        let mut exact = 4usize; // flags (2) + present (2)
        if let Some(ip) = self.hosts_ip {
            exact = exact.saturating_add(match ip {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 16,
            });
        }
        if let Some(o) = self.order {
            exact = exact
                .saturating_add(1)
                .saturating_add(o.gram.map_or(0, |g| g.len()))
                .saturating_add(std::mem::size_of_val(&o.seq));
        }
        if present & BIT_DNSTYPE != 0 {
            exact = exact
                .saturating_add(varint_len(self.dnstype_perm.len()))
                .saturating_add(varint_len(self.dnstype_rest.len()))
                .saturating_add(self.dnstype_perm.len().saturating_mul(2))
                .saturating_add(self.dnstype_rest.len().saturating_mul(2));
        }
        if present & BIT_CTAG != 0 {
            exact = exact
                .saturating_add(varint_len(self.ctag_perm.count))
                .saturating_add(varint_len(self.ctag_rest.count))
                .saturating_add(self.ctag_perm.bytes.len())
                .saturating_add(self.ctag_rest.bytes.len());
        }
        if present & BIT_CLIENT != 0 {
            exact = exact
                .saturating_add(varint_len(self.client_perm_names.count))
                .saturating_add(varint_len(self.client_perm_nets.count))
                .saturating_add(varint_len(self.client_rest_names.count))
                .saturating_add(varint_len(self.client_rest_nets.count))
                .saturating_add(self.client_perm_names.bytes.len())
                .saturating_add(self.client_perm_nets.bytes.len())
                .saturating_add(self.client_rest_names.bytes.len())
                .saturating_add(self.client_rest_nets.bytes.len());
        }
        if present & BIT_DENYALLOW != 0 {
            exact = exact
                .saturating_add(varint_len(self.denyallow.count))
                .saturating_add(self.denyallow.bytes.len());
        }
        if present & BIT_ENTITIES != 0 {
            exact = exact
                .saturating_add(varint_len(self.entities_count))
                .saturating_add(self.entities_bytes.len());
        }
        if present & BIT_UNLESS != 0 {
            exact = exact
                .saturating_add(varint_len(self.unless_count))
                .saturating_add(self.unless_bytes.len());
        }
        if present & BIT_DNSREWRITE != 0 {
            exact = exact.saturating_add(self.dnsrewrite_bytes.len());
        }
        exact
    }

    fn write_to<E: de::Error>(&self, out: &mut Vec<u8>, b: &Budget) -> Result<(), E> {
        let flags = self.flags.ok_or_else(|| de::Error::missing_field("flags"))?;
        let present = self.present_mask();
        let exact = self.encoded_len(present);
        reserve_charged(out, exact, b)?;
        let start_len = out.len();

        out.extend_from_slice(&flags.bits().to_le_bytes());
        out.extend_from_slice(&present.to_le_bytes());
        if let Some(ip) = self.hosts_ip {
            match ip {
                IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
                IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
            }
        }
        if let Some(o) = self.order {
            match o.gram {
                Some(g) => {
                    out.push(1);
                    out.extend_from_slice(&g);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&o.seq.to_le_bytes());
        }
        if present & BIT_DNSTYPE != 0 {
            put_varint(out, self.dnstype_perm.len());
            put_varint(out, self.dnstype_rest.len());
            for &t in &self.dnstype_perm {
                out.extend_from_slice(&t.to_le_bytes());
            }
            for &t in &self.dnstype_rest {
                out.extend_from_slice(&t.to_le_bytes());
            }
        }
        if present & BIT_CTAG != 0 {
            put_varint(out, self.ctag_perm.count);
            put_varint(out, self.ctag_rest.count);
            out.extend_from_slice(&self.ctag_perm.bytes);
            out.extend_from_slice(&self.ctag_rest.bytes);
        }
        if present & BIT_CLIENT != 0 {
            put_varint(out, self.client_perm_names.count);
            put_varint(out, self.client_perm_nets.count);
            put_varint(out, self.client_rest_names.count);
            put_varint(out, self.client_rest_nets.count);
            out.extend_from_slice(&self.client_perm_names.bytes);
            out.extend_from_slice(&self.client_perm_nets.bytes);
            out.extend_from_slice(&self.client_rest_names.bytes);
            out.extend_from_slice(&self.client_rest_nets.bytes);
        }
        if present & BIT_DENYALLOW != 0 {
            put_varint(out, self.denyallow.count);
            out.extend_from_slice(&self.denyallow.bytes);
        }
        if present & BIT_ENTITIES != 0 {
            put_varint(out, self.entities_count);
            out.extend_from_slice(&self.entities_bytes);
        }
        if present & BIT_UNLESS != 0 {
            put_varint(out, self.unless_count);
            out.extend_from_slice(&self.unless_bytes);
        }
        if present & BIT_DNSREWRITE != 0 {
            out.extend_from_slice(&self.dnsrewrite_bytes);
        }
        debug_assert_eq!(out.len().saturating_sub(start_len), exact);
        Ok(())
    }
}

struct DraftGuard<'b> {
    budget: &'b Budget,
    draft: RuleDraft,
    supp: SuppScratch,
}

impl Drop for DraftGuard<'_> {
    fn drop(&mut self) {
        self.budget
            .refund(self.draft.scratch_bytes().saturating_add(self.supp.mem()));
    }
}

struct RulesSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
}

impl<'de> DeserializeSeed<'de> for RulesSeed<'_, '_> {
    type Value = ParsedRules;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<ParsedRules, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for RulesSeed<'_, '_> {
    type Value = ParsedRules;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of rules")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ParsedRules, A::Error> {
        let b = self.budget;
        let mut out = ParsedRules::default();
        let mut guard = DraftGuard {
            budget: b,
            draft: RuleDraft::default(),
            supp: SuppScratch::default(),
        };

        while seq
            .next_element_seed(RuleItemSeed {
                budget: b,
                entities: self.entities,
                entity_used: self.entity_used,
                draft: &mut guard.draft,
                supp_scratch: &mut guard.supp,
            })?
            .is_some()
        {
            if out.count >= MAX_RULES {
                return Err(limits());
            }
            if out.count > 0 {
                let off = u32::try_from(out.data.len()).map_err(|_| limits::<A::Error>())?;
                push_charged(&mut out.offsets, off, b)?;
            }
            guard.draft.write_to::<A::Error>(&mut out.data, b)?;
            if guard.draft.present & (BIT_UNEXPANDED_OWN | BIT_UNEXPANDED_UNLESS) != 0 {
                out.unlinked = out.unlinked.saturating_add(1);
            }
            out.count = out.count.saturating_add(1);
            guard.draft.clear();
            guard.draft.trim_large_buffers(b);
            guard.supp.trim_large_buffers(b);
        }
        Ok(out)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum RuleField {
    Flags,
    Dnstype,
    Client,
    Ctag,
    Denyallow,
    DenyallowEntities,
    Dnsrewrite,
    HostsIp,
    Order,
    Unless,
    #[serde(other)]
    Other,
}

struct RuleItemSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
    draft: &'a mut RuleDraft,
    supp_scratch: &'a mut SuppScratch,
}

impl<'de> DeserializeSeed<'de> for RuleItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RuleItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rich rule")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.draft.clear();
        let b = self.budget;
        let mut seen_dnstype = false;
        let mut seen_client = false;
        let mut seen_ctag = false;
        let mut seen_denyallow = false;
        let mut seen_entities = false;
        let mut seen_dnsrewrite = false;
        let mut seen_hosts_ip = false;
        let mut seen_order = false;
        let mut seen_unless = false;

        while let Some(k) = map.next_key::<RuleField>()? {
            match k {
                RuleField::Flags if self.draft.flags.is_none() => {
                    self.draft.flags = Some(map.next_value::<Flags>()?);
                }
                RuleField::Dnstype if !seen_dnstype => {
                    seen_dnstype = true;
                    if map
                        .next_value_seed(OptSeed(DnsTypeSeed {
                            budget: b,
                            perm: &mut self.draft.dnstype_perm,
                            rest: &mut self.draft.dnstype_rest,
                        }))?
                        .is_some()
                    {
                        self.draft.present |= BIT_DNSTYPE;
                    }
                }
                RuleField::Client if !seen_client => {
                    seen_client = true;
                    if map
                        .next_value_seed(OptSeed(ClientSeed {
                            budget: b,
                            perm_names: &mut self.draft.client_perm_names,
                            perm_nets: &mut self.draft.client_perm_nets,
                            rest_names: &mut self.draft.client_rest_names,
                            rest_nets: &mut self.draft.client_rest_nets,
                        }))?
                        .is_some()
                    {
                        self.draft.present |= BIT_CLIENT;
                    }
                }
                RuleField::Ctag if !seen_ctag => {
                    seen_ctag = true;
                    if map
                        .next_value_seed(OptSeed(TagSeed {
                            budget: b,
                            perm: &mut self.draft.ctag_perm,
                            rest: &mut self.draft.ctag_rest,
                        }))?
                        .is_some()
                    {
                        self.draft.present |= BIT_CTAG;
                    }
                }
                RuleField::Denyallow if !seen_denyallow => {
                    seen_denyallow = true;
                    map.next_value_seed(DenyallowSeed {
                        budget: b,
                        out: &mut self.draft.denyallow,
                    })?;
                }
                RuleField::DenyallowEntities if !seen_entities => {
                    seen_entities = true;
                    let (count, unexp) = map.next_value_seed(EntityRefsSeed {
                        budget: b,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: &mut self.draft.entities_bytes,
                    })?;
                    self.draft.entities_count = count;
                    if unexp {
                        self.draft.present |= BIT_UNEXPANDED_OWN;
                    }
                }
                RuleField::Dnsrewrite if !seen_dnsrewrite => {
                    seen_dnsrewrite = true;
                    let before = b.used();
                    let rw = map.next_value_seed(Charge::<Option<DnsRewrite>>::new(b))?;
                    let rw_charge = b.used().saturating_sub(before);
                    if let Some(rw) = rw {
                        self.draft.present |= BIT_DNSREWRITE;
                        let need = encoded_dnsrewrite_len(&rw);
                        if let Err(e) =
                            reserve_charged::<u8, A::Error>(&mut self.draft.dnsrewrite_bytes, need, b)
                        {
                            drop(rw);
                            b.refund(rw_charge);
                            return Err(e);
                        }
                        encode_dnsrewrite(&mut self.draft.dnsrewrite_bytes, &rw);
                        drop(rw);
                    }
                    b.refund(rw_charge);
                }
                RuleField::HostsIp if !seen_hosts_ip => {
                    seen_hosts_ip = true;
                    self.draft.hosts_ip = map.next_value::<Option<IpAddr>>()?;
                }
                RuleField::Order if !seen_order => {
                    seen_order = true;
                    self.draft.order = map.next_value::<Option<MatchOrder>>()?;
                }
                RuleField::Unless if !seen_unless => {
                    seen_unless = true;
                    let (count, unexp) = map.next_value_seed(UnlessSeed {
                        budget: b,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: &mut self.draft.unless_bytes,
                        scratch: self.supp_scratch,
                    })?;
                    self.draft.unless_count = count;
                    if unexp {
                        self.draft.present |= BIT_UNEXPANDED_UNLESS;
                    }
                }
                RuleField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("a rich rule repeats a field")),
            }
        }
        if self.draft.flags.is_none() {
            return Err(de::Error::missing_field("flags"));
        }
        Ok(())
    }
}

/// Deserializes `Option<T>` using a seed for `T` so JSON `null` produces `None`.
struct OptSeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for OptSeed<S> {
    type Value = Option<S::Value>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Option<S::Value>, D::Error> {
        d.deserialize_option(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for OptSeed<S> {
    type Value = Option<S::Value>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an optional value")
    }
    fn visit_none<E: de::Error>(self) -> Result<Option<S::Value>, E> {
        Ok(None)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Option<S::Value>, E> {
        Ok(None)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Option<S::Value>, D::Error> {
        self.0.deserialize(d).map(Some)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum SideField {
    Permitted,
    Restricted,
    #[serde(other)]
    Other,
}

struct U16ListSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut Vec<u16>,
}

impl<'de> DeserializeSeed<'de> for U16ListSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for U16ListSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of u16")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(v) = seq.next_element::<u16>()? {
            push_charged(self.out, v, self.budget)?;
        }
        Ok(())
    }
}

struct DnsTypeSeed<'a, 'b> {
    budget: &'b Budget,
    perm: &'a mut Vec<u16>,
    rest: &'a mut Vec<u16>,
}

impl<'de> DeserializeSeed<'de> for DnsTypeSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for DnsTypeSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a dnstype condition")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sp, mut sr) = (false, false);
        while let Some(k) = map.next_key::<SideField>()? {
            match k {
                SideField::Permitted if !sp => {
                    sp = true;
                    map.next_value_seed(U16ListSeed {
                        budget: self.budget,
                        out: self.perm,
                    })?;
                }
                SideField::Restricted if !sr => {
                    sr = true;
                    map.next_value_seed(U16ListSeed {
                        budget: self.budget,
                        out: self.rest,
                    })?;
                }
                SideField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("dnstype repeats a field")),
            }
        }
        Ok(())
    }
}

struct StrListSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for StrListSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for StrListSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of strings")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(AppendStrSeed {
                budget: self.budget,
                out: self.out,
            })?
            .is_some()
        {}
        Ok(())
    }
}

struct AppendStrSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for AppendStrSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for AppendStrSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        let need = v.len().saturating_add(10);
        reserve_charged(&mut self.out.bytes, need, self.budget)?;
        put_str(&mut self.out.bytes, v);
        self.out.count = self.out.count.saturating_add(1);
        Ok(())
    }
}

struct TagSeed<'a, 'b> {
    budget: &'b Budget,
    perm: &'a mut StrListBuf,
    rest: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for TagSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TagSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a ctag condition")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sp, mut sr) = (false, false);
        while let Some(k) = map.next_key::<SideField>()? {
            match k {
                SideField::Permitted if !sp => {
                    sp = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.perm,
                    })?;
                }
                SideField::Restricted if !sr => {
                    sr = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.rest,
                    })?;
                }
                SideField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("ctag repeats a field")),
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum ClientSetField {
    Names,
    Nets,
    #[serde(other)]
    Other,
}

struct ClientSetSeed<'a, 'b> {
    budget: &'b Budget,
    names: &'a mut StrListBuf,
    nets: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for ClientSetSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ClientSetSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a client set")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sn, mut sr) = (false, false);
        while let Some(k) = map.next_key::<ClientSetField>()? {
            match k {
                ClientSetField::Names if !sn => {
                    sn = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.names,
                    })?;
                }
                ClientSetField::Nets if !sr => {
                    sr = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.nets,
                    })?;
                }
                ClientSetField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("client set repeats a field")),
            }
        }
        Ok(())
    }
}

struct ClientSeed<'a, 'b> {
    budget: &'b Budget,
    perm_names: &'a mut StrListBuf,
    perm_nets: &'a mut StrListBuf,
    rest_names: &'a mut StrListBuf,
    rest_nets: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for ClientSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ClientSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a client condition")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sp, mut sr) = (false, false);
        while let Some(k) = map.next_key::<SideField>()? {
            match k {
                SideField::Permitted if !sp => {
                    sp = true;
                    map.next_value_seed(ClientSetSeed {
                        budget: self.budget,
                        names: self.perm_names,
                        nets: self.perm_nets,
                    })?;
                }
                SideField::Restricted if !sr => {
                    sr = true;
                    map.next_value_seed(ClientSetSeed {
                        budget: self.budget,
                        names: self.rest_names,
                        nets: self.rest_nets,
                    })?;
                }
                SideField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("client repeats a field")),
            }
        }
        Ok(())
    }
}

struct DenyallowSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for DenyallowSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for DenyallowSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of denyallow names")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(RuleNameItemSeed {
                budget: self.budget,
                out: self.out,
            })?
            .is_some()
        {}
        Ok(())
    }
}

struct RuleNameItemSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for RuleNameItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for RuleNameItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rule name")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        let ascii_no_ace = v.is_ascii()
            && !v.split('.').any(|l| {
                l.as_bytes()
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"xn--"))
            });
        if ascii_no_ace {
            let max_with_dot = MAX_NAME_LEN.saturating_add(1);
            if v.len() > max_with_dot || (v.len() == max_with_dot && !v.ends_with('.')) {
                return Err(de::Error::custom(NameError::TooLong));
            }
            if v.bytes().any(|b| b.is_ascii_uppercase()) {
                let mut lower = [0u8; MAX_NAME_LEN + 1];
                if let Some(dst) = lower.get_mut(..v.len()) {
                    for (d, &s) in dst.iter_mut().zip(v.as_bytes()) {
                        *d = s.to_ascii_lowercase();
                    }
                }
                let s =
                    std::str::from_utf8(lower.get(..v.len()).unwrap_or(&[])).map_err(de::Error::custom)?;
                let norm = RuleName::parse_cow(s).map_err(de::Error::custom)?;
                let need = varint_len(norm.len()).saturating_add(norm.len());
                reserve_charged(&mut self.out.bytes, need, self.budget)?;
                put_str(&mut self.out.bytes, &norm);
                self.out.count = self.out.count.saturating_add(1);
                return Ok(());
            }
            let norm = RuleName::parse_cow(v).map_err(de::Error::custom)?;
            let need = varint_len(norm.len()).saturating_add(norm.len());
            reserve_charged(&mut self.out.bytes, need, self.budget)?;
            put_str(&mut self.out.bytes, &norm);
            self.out.count = self.out.count.saturating_add(1);
            return Ok(());
        }
        let label_count = v.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']).count();
        let label_vecs = vec_bytes::<&str>(label_count.max(1).next_power_of_two()).saturating_mul(2);
        let str_scratch = alloc_bytes(v.len().saturating_mul(4).max(512));
        let temp_charge = label_vecs.saturating_add(str_scratch);
        self.budget.charge::<E>(temp_charge)?;
        let res = (|| -> Result<(), E> {
            let norm = RuleName::parse_cow(v).map_err(de::Error::custom)?;
            let need = varint_len(norm.len()).saturating_add(norm.len());
            reserve_charged(&mut self.out.bytes, need, self.budget)?;
            put_str(&mut self.out.bytes, &norm);
            self.out.count = self.out.count.saturating_add(1);
            Ok(())
        })();
        self.budget.refund(temp_charge);
        res
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum EntityRefField {
    Prefix,
    #[serde(other)]
    Other,
}

struct EntityRefsSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
    out: &'a mut Vec<u8>,
}

impl<'de> DeserializeSeed<'de> for EntityRefsSeed<'_, '_> {
    type Value = (usize, bool);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(usize, bool), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EntityRefsSeed<'_, '_> {
    type Value = (usize, bool);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of entity references")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(usize, bool), A::Error> {
        let mut count = 0usize;
        let mut any_unexpanded = false;
        while let Some(unexp) = seq.next_element_seed(EntityRefItemSeed {
            budget: self.budget,
            entities: self.entities,
            entity_used: self.entity_used,
            out: self.out,
        })? {
            count = count.saturating_add(1);
            any_unexpanded |= unexp;
        }
        Ok((count, any_unexpanded))
    }
}

struct EntityRefItemSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
    out: &'a mut Vec<u8>,
}

impl<'de> DeserializeSeed<'de> for EntityRefItemSeed<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EntityRefItemSeed<'_, '_> {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an entity reference")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut unexp: Option<bool> = None;
        while let Some(k) = map.next_key::<EntityRefField>()? {
            match k {
                EntityRefField::Prefix if unexp.is_none() => {
                    unexp = Some(map.next_value_seed(EntityPrefixResolveSeed {
                        budget: self.budget,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: self.out,
                    })?);
                }
                EntityRefField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("entity reference repeats prefix")),
            }
        }
        unexp.ok_or_else(|| de::Error::missing_field("prefix"))
    }
}

struct EntityPrefixResolveSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
    out: &'a mut Vec<u8>,
}

impl<'de> DeserializeSeed<'de> for EntityPrefixResolveSeed<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for EntityPrefixResolveSeed<'_, '_> {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an entity prefix")
    }
    fn visit_str<E: de::Error>(self, prefix: &str) -> Result<bool, E> {
        let found = self.entities.iter().position(|e| &*e.prefix == prefix);
        let need = match found {
            Some(_) => 2,
            None => 2usize.saturating_add(10).saturating_add(prefix.len()),
        };
        reserve_charged(self.out, need, self.budget)?;
        match found {
            Some(idx) => {
                if let Some(u) = self.entity_used.get_mut(idx) {
                    *u = true;
                }
                let slot = u16::try_from(idx).unwrap_or(UNLINKED_SLOT);
                self.out.extend_from_slice(&slot.to_le_bytes());
                Ok(false)
            }
            None => {
                self.out.extend_from_slice(&UNLINKED_SLOT.to_le_bytes());
                put_str(self.out, prefix);
                Ok(true)
            }
        }
    }
}

// ============================================================================
// Suppressors (`unless`) streaming parser
// ============================================================================

#[derive(Default)]
struct SuppScratch {
    dnstype_perm: Vec<u16>,
    dnstype_rest: Vec<u16>,
    denyallow: StrListBuf,
    entities_count: usize,
    entities_bytes: Vec<u8>,
}

impl SuppScratch {
    fn clear(&mut self) {
        self.dnstype_perm.clear();
        self.dnstype_rest.clear();
        self.denyallow.clear();
        self.entities_count = 0;
        self.entities_bytes.clear();
    }

    fn mem(&self) -> usize {
        vec_bytes::<u16>(self.dnstype_perm.capacity())
            .saturating_add(vec_bytes::<u16>(self.dnstype_rest.capacity()))
            .saturating_add(self.denyallow.mem())
            .saturating_add(vec_bytes::<u8>(self.entities_bytes.capacity()))
    }

    fn trim_large_buffers(&mut self, b: &Budget) {
        trim_vec(&mut self.dnstype_perm, DRAFT_RETAIN_CAP, b);
        trim_vec(&mut self.dnstype_rest, DRAFT_RETAIN_CAP, b);
        self.denyallow.trim(b);
        trim_vec(&mut self.entities_bytes, DRAFT_RETAIN_CAP, b);
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum SuppField {
    Dnstype,
    Denyallow,
    DenyallowEntities,
    #[serde(other)]
    Other,
}

struct UnlessSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
    out: &'a mut Vec<u8>,
    scratch: &'a mut SuppScratch,
}

impl<'de> DeserializeSeed<'de> for UnlessSeed<'_, '_> {
    type Value = (usize, bool);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(usize, bool), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for UnlessSeed<'_, '_> {
    type Value = (usize, bool);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of suppressors")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(usize, bool), A::Error> {
        let mut count = 0usize;
        let mut any_unexp = false;
        while let Some(unexp) = seq.next_element_seed(SuppItemSeed {
            budget: self.budget,
            entities: self.entities,
            entity_used: self.entity_used,
            out: self.out,
            scratch: self.scratch,
        })? {
            count = count.saturating_add(1);
            any_unexp |= unexp;
        }
        Ok((count, any_unexp))
    }
}

struct SuppItemSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool; MAX_ENTITIES_PER_BUNDLE],
    out: &'a mut Vec<u8>,
    scratch: &'a mut SuppScratch,
}

impl<'de> DeserializeSeed<'de> for SuppItemSeed<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SuppItemSeed<'_, '_> {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suppressor")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        self.scratch.clear();
        let b = self.budget;
        let (mut seen_dt, mut seen_da, mut seen_ent) = (false, false, false);
        let mut mask = 0u8;
        let mut unexp = false;
        while let Some(k) = map.next_key::<SuppField>()? {
            match k {
                SuppField::Dnstype if !seen_dt => {
                    seen_dt = true;
                    if map
                        .next_value_seed(OptSeed(DnsTypeSeed {
                            budget: b,
                            perm: &mut self.scratch.dnstype_perm,
                            rest: &mut self.scratch.dnstype_rest,
                        }))?
                        .is_some()
                    {
                        mask |= SUPP_DNSTYPE;
                    }
                }
                SuppField::Denyallow if !seen_da => {
                    seen_da = true;
                    map.next_value_seed(DenyallowSeed {
                        budget: b,
                        out: &mut self.scratch.denyallow,
                    })?;
                }
                SuppField::DenyallowEntities if !seen_ent => {
                    seen_ent = true;
                    let (count, u) = map.next_value_seed(EntityRefsSeed {
                        budget: b,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: &mut self.scratch.entities_bytes,
                    })?;
                    self.scratch.entities_count = count;
                    unexp = u;
                }
                SuppField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("suppressor repeats a field")),
            }
        }
        if self.scratch.denyallow.count > 0 {
            mask |= SUPP_DENYALLOW;
        }
        if self.scratch.entities_count > 0 {
            mask |= SUPP_ENTITIES;
        }
        let mut exact = 1usize; // mask
        if mask & SUPP_DNSTYPE != 0 {
            exact = exact
                .saturating_add(varint_len(self.scratch.dnstype_perm.len()))
                .saturating_add(varint_len(self.scratch.dnstype_rest.len()))
                .saturating_add(self.scratch.dnstype_perm.len().saturating_mul(2))
                .saturating_add(self.scratch.dnstype_rest.len().saturating_mul(2));
        }
        if mask & SUPP_DENYALLOW != 0 {
            exact = exact
                .saturating_add(varint_len(self.scratch.denyallow.count))
                .saturating_add(self.scratch.denyallow.bytes.len());
        }
        if mask & SUPP_ENTITIES != 0 {
            exact = exact
                .saturating_add(varint_len(self.scratch.entities_count))
                .saturating_add(self.scratch.entities_bytes.len());
        }
        reserve_charged(self.out, exact, b)?;
        let start_len = self.out.len();
        self.out.push(mask);
        if mask & SUPP_DNSTYPE != 0 {
            put_varint(self.out, self.scratch.dnstype_perm.len());
            put_varint(self.out, self.scratch.dnstype_rest.len());
            for &t in &self.scratch.dnstype_perm {
                self.out.extend_from_slice(&t.to_le_bytes());
            }
            for &t in &self.scratch.dnstype_rest {
                self.out.extend_from_slice(&t.to_le_bytes());
            }
        }
        if mask & SUPP_DENYALLOW != 0 {
            put_varint(self.out, self.scratch.denyallow.count);
            self.out.extend_from_slice(&self.scratch.denyallow.bytes);
        }
        if mask & SUPP_ENTITIES != 0 {
            put_varint(self.out, self.scratch.entities_count);
            self.out.extend_from_slice(&self.scratch.entities_bytes);
        }
        debug_assert_eq!(self.out.len().saturating_sub(start_len), exact);
        Ok(unexp)
    }
}

// ============================================================================
// Sets streaming parser (flat CSR)
// ============================================================================

struct SetsSeed<'b>(&'b Budget);

impl<'de> DeserializeSeed<'de> for SetsSeed<'_> {
    type Value = (usize, Vec<u32>, Vec<u32>);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SetsSeed<'_> {
    type Value = (usize, Vec<u32>, Vec<u32>);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of sets")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let b = self.0;
        let mut left = MAX_SET_ELEMENTS;
        let mut count = 0usize;
        let mut ends: Vec<u32> = Vec::new();
        let mut elems: Vec<u32> = Vec::new();
        while seq
            .next_element_seed(SetItemSeed {
                left: &mut left,
                budget: b,
                elems: &mut elems,
                first: count == 0,
                ends: &mut ends,
            })?
            .is_some()
        {
            if count >= MAX_SETS {
                return Err(limits());
            }
            count = count.saturating_add(1);
        }
        Ok((count, ends, elems))
    }
}

struct SetItemSeed<'a, 'b> {
    left: &'a mut usize,
    budget: &'b Budget,
    elems: &'a mut Vec<u32>,
    first: bool,
    ends: &'a mut Vec<u32>,
}

impl<'de> DeserializeSeed<'de> for SetItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SetItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a set of rule indices")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if !self.first {
            let prev_end = u32::try_from(self.elems.len()).map_err(|_| limits::<A::Error>())?;
            push_charged(self.ends, prev_end, self.budget)?;
        }
        let mut len = 0usize;
        while let Some(x) = seq.next_element::<u32>()? {
            if len >= MAX_SET_LEN || *self.left == 0 {
                return Err(limits());
            }
            len = len.saturating_add(1);
            *self.left = self.left.saturating_sub(1);
            push_charged(self.elems, x, self.budget)?;
        }
        Ok(())
    }
}
