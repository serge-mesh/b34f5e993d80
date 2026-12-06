//! The public suffix list, read the way urlfilter reads it (review round 1, R3): `$denyallow`
//! entities (`tracker.*`) match `tracker.` followed by the name's public suffix, which urlfilter
//! takes from `golang.org/x/net/publicsuffix`. [`PublicSuffixTrie::public_suffix`] is a port of
//! that package's `PublicSuffix`, quirks included: the longest matching rule wins, `*.d` makes
//! every label below `d` a suffix, `!e.d` is an exception, a name no rule covers has its last
//! label as suffix, and `icann` reports the section of the deciding trie node (a node only implied
//! by a longer rule counts as ICANN).
//!
//! [`PublicSuffixTrie`] is the compact lookup-only flat trie (12 B/node + contiguous label arena)
//! held on the edge for expanded entities; [`PublicSuffixList`] pairs a [`PublicSuffixTrie`] with
//! its serializable [`SuffixRule`] vector for core compilation, rule iteration and
//! [`PublicSuffixList::is_public_suffix`].

use std::cmp::Ordering;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::mem::{alloc_bytes, string_bytes, vec_bytes};

/// One rule of the list: its text as listed (A-labels, `*.` and `!` prefixes kept) and section.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SuffixRule {
    pub rule: String,
    /// In the ICANN section (as opposed to the private one).
    #[serde(default, skip_serializing_if = "is_false")]
    pub icann: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum NodeType {
    ParentOnly = 0,
    Normal = 1,
    Exception = 2,
}

const CHILD_COUNT_MASK: u32 = 0x00FF_FFFF;
const NODE_TYPE_SHIFT: u32 = 24;
const NODE_TYPE_MASK: u32 = 0b11 << NODE_TYPE_SHIFT;
const ICANN_BIT: u32 = 1 << 26;
const WILDCARD_BIT: u32 = 1 << 27;

const BUILD_ICANN_BIT: u8 = 1 << 2;
const BUILD_WILDCARD_BIT: u8 = 1 << 3;
const BUILD_TYPE_MASK: u8 = 0b11;

/// One node of the compact flat lookup trie (12 bytes; no per-node heap allocations).
///
/// Children of each node occupy a contiguous slice `nodes[child_start..child_start + child_count]`
/// sorted ascending by their label bytes in `labels`. Each node's label is the slice
/// `labels[label_off..next_label_off]` (with `labels.len()` for the last node).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlatNode {
    label_off: u32,
    child_start: u32,
    meta: u32,
}

impl FlatNode {
    fn new(label_off: u32, child_start: u32, child_count: u32, build_flags: u8) -> FlatNode {
        let nt = u32::from(build_flags & BUILD_TYPE_MASK) << NODE_TYPE_SHIFT;
        let icann = if build_flags & BUILD_ICANN_BIT != 0 {
            ICANN_BIT
        } else {
            0
        };
        let wildcard = if build_flags & BUILD_WILDCARD_BIT != 0 {
            WILDCARD_BIT
        } else {
            0
        };
        FlatNode {
            label_off,
            child_start,
            meta: (child_count & CHILD_COUNT_MASK) | nt | icann | wildcard,
        }
    }

    fn child_count(self) -> usize {
        usize::try_from(self.meta & CHILD_COUNT_MASK).unwrap_or(0)
    }

    fn node_type(self) -> NodeType {
        match (self.meta & NODE_TYPE_MASK) >> NODE_TYPE_SHIFT {
            1 => NodeType::Normal,
            2 => NodeType::Exception,
            _ => NodeType::ParentOnly,
        }
    }

    fn icann(self) -> bool {
        self.meta & ICANN_BIT != 0
    }

    fn wildcard(self) -> bool {
        self.meta & WILDCARD_BIT != 0
    }
}

#[derive(Clone, Copy, Debug)]
struct BuildNode {
    parent: u32,
    label_off: u32,
    label_len: u32,
    flags: u8,
}

impl BuildNode {
    fn new(parent: u32, label_off: u32, label_len: u32) -> BuildNode {
        BuildNode {
            parent,
            label_off,
            label_len,
            // ParentOnly (0), icann = true, wildcard = false (matches x/net's implied nodes).
            flags: BUILD_ICANN_BIT,
        }
    }

    fn node_type(self) -> NodeType {
        match self.flags & BUILD_TYPE_MASK {
            1 => NodeType::Normal,
            2 => NodeType::Exception,
            _ => NodeType::ParentOnly,
        }
    }

    fn set_node_type(&mut self, nt: NodeType) {
        self.flags = (self.flags & !BUILD_TYPE_MASK) | (nt as u8);
    }

    fn set_icann(&mut self, icann: bool) {
        if icann {
            self.flags |= BUILD_ICANN_BIT;
        } else {
            self.flags &= !BUILD_ICANN_BIT;
        }
    }

    fn set_wildcard(&mut self, wildcard: bool) {
        if wildcard {
            self.flags |= BUILD_WILDCARD_BIT;
        } else {
            self.flags &= !BUILD_WILDCARD_BIT;
        }
    }
}

fn label_hash(parent: u32, label: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(parent);
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
    for &b in label {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

fn trie_digest(nodes: &[FlatNode], labels: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&u64::try_from(nodes.len()).unwrap_or(u64::MAX).to_le_bytes());
    for n in nodes {
        mix(&n.label_off.to_le_bytes());
        mix(&n.child_start.to_le_bytes());
        mix(&n.meta.to_le_bytes());
    }
    mix(&u64::try_from(labels.len()).unwrap_or(u64::MAX).to_le_bytes());
    mix(labels);
    h
}

/// Memory-accounting hook for fallible [`PslTrieBuilder`] construction.
///
/// Every buffer allocation and reallocation overlap (including hash-table replacement and final
/// compacted trie arrays) is charged BEFORE reserving/allocating and refunded AFTER release.
pub trait TrieBudget {
    type Error;
    fn charge(&mut self, bytes: usize) -> Result<(), Self::Error>;
    fn refund(&mut self, bytes: usize);
}

struct NoBudget;

impl TrieBudget for NoBudget {
    type Error = std::convert::Infallible;
    fn charge(&mut self, _bytes: usize) -> Result<(), Self::Error> {
        Ok(())
    }
    fn refund(&mut self, _bytes: usize) {}
}

fn reserve_vec_budgeted<T, B: TrieBudget>(
    v: &mut Vec<T>,
    extra: usize,
    budget: &mut B,
    charged: &mut usize,
) -> Result<(), B::Error> {
    if v.capacity().saturating_sub(v.len()) >= extra {
        return Ok(());
    }
    let before = vec_bytes::<T>(v.capacity());
    let needed = v.len().saturating_add(extra);
    let elem = std::mem::size_of::<T>().max(1);
    let cur = v.capacity();
    let target = if cur == 0 {
        needed.max(4)
    } else if cur.saturating_mul(elem) < 16 * 1024 {
        cur.saturating_mul(2).max(needed)
    } else {
        cur.saturating_add(cur / 2).max(needed)
    };
    let next_bytes = vec_bytes::<T>(target);
    budget.charge(next_bytes)?;
    v.reserve_exact(target.saturating_sub(v.len()));
    budget.refund(before);
    *charged = charged.saturating_sub(before).saturating_add(next_bytes);
    let actual = vec_bytes::<T>(v.capacity());
    if actual > next_bytes {
        let extra_bytes = actual.saturating_sub(next_bytes);
        budget.charge(extra_bytes)?;
        *charged = charged.saturating_add(extra_bytes);
    } else {
        let diff = next_bytes.saturating_sub(actual);
        budget.refund(diff);
        *charged = charged.saturating_sub(diff);
    }
    Ok(())
}

/// Reusable scratch builder for a flat [`PublicSuffixTrie`]: avoids per-node `HashMap`s and
/// per-rule allocations when streaming entities from `rich.json`, and charges every allocation
/// before it happens when used via [`PslTrieBuilder::try_push`] / [`PslTrieBuilder::try_finish`].
#[derive(Debug, Default)]
pub struct PslTrieBuilder {
    nodes: Vec<BuildNode>,
    labels: Vec<u8>,
    /// Open-addressing index from `(parent, label)` to child node index (`0` = empty slot, since
    /// the root is always index `0` and never a child).
    table: Vec<u32>,
    rule_count: u32,
    counts: Vec<u32>,
    starts: Vec<u32>,
    cursor: Vec<u32>,
    order: Vec<u32>,
    charged: usize,
}

impl PslTrieBuilder {
    pub fn new() -> PslTrieBuilder {
        PslTrieBuilder::default()
    }

    /// Resets the builder for another list while retaining its scratch buffers.
    pub fn reset(&mut self) {
        self.nodes.clear();
        self.labels.clear();
        self.table.fill(0);
        self.rule_count = 0;
    }

    /// Refunds all currently charged scratch buffer bytes to `budget`.
    pub fn refund_all<B: TrieBudget>(&mut self, budget: &mut B) {
        if self.charged > 0 {
            budget.refund(self.charged);
            self.charged = 0;
        }
    }

    /// Heap bytes currently held by the builder's scratch buffers.
    pub fn scratch_bytes(&self) -> usize {
        vec_bytes::<BuildNode>(self.nodes.capacity())
            .saturating_add(vec_bytes::<u8>(self.labels.capacity()))
            .saturating_add(vec_bytes::<u32>(self.table.capacity()))
            .saturating_add(vec_bytes::<u32>(self.counts.capacity()))
            .saturating_add(vec_bytes::<u32>(self.starts.capacity()))
            .saturating_add(vec_bytes::<u32>(self.cursor.capacity()))
            .saturating_add(vec_bytes::<u32>(self.order.capacity()))
    }

    fn node_label(&self, idx: usize) -> &[u8] {
        let Some(node) = self.nodes.get(idx) else {
            return &[];
        };
        let start = usize::try_from(node.label_off).unwrap_or(self.labels.len());
        let len = usize::try_from(node.label_len).unwrap_or(0);
        self.labels.get(start..start.saturating_add(len)).unwrap_or(&[])
    }

    fn ensure_table_capacity_budgeted<B: TrieBudget>(&mut self, budget: &mut B) -> Result<(), B::Error> {
        let needed = self.nodes.len();
        if !self.table.is_empty() && needed.saturating_mul(4) < self.table.len().saturating_mul(3) {
            return Ok(());
        }
        let old_bytes = vec_bytes::<u32>(self.table.capacity());
        let new_cap = if self.table.is_empty() {
            64usize
        } else {
            self.table.len().saturating_mul(2)
        };
        let new_bytes = vec_bytes::<u32>(new_cap);
        budget.charge(new_bytes)?;
        let mut table = Vec::new();
        table.reserve_exact(new_cap);
        table.resize(new_cap, 0u32);
        let actual = vec_bytes::<u32>(table.capacity());
        if actual > new_bytes {
            budget.charge(actual.saturating_sub(new_bytes))?;
        } else {
            budget.refund(new_bytes.saturating_sub(actual));
        }
        let mask = new_cap.saturating_sub(1);
        for idx in 1..self.nodes.len() {
            let Some(node) = self.nodes.get(idx) else {
                continue;
            };
            let start = usize::try_from(node.label_off).unwrap_or(self.labels.len());
            let len = usize::try_from(node.label_len).unwrap_or(0);
            let label = self.labels.get(start..start.saturating_add(len)).unwrap_or(&[]);
            let mut slot = usize::try_from(label_hash(node.parent, label) & (mask as u64)).unwrap_or(0);
            while let Some(entry) = table.get_mut(slot) {
                if *entry == 0 {
                    *entry = u32::try_from(idx).unwrap_or(u32::MAX);
                    break;
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
        let old = std::mem::replace(&mut self.table, table);
        drop(old);
        budget.refund(old_bytes);
        self.charged = self.charged.saturating_sub(old_bytes).saturating_add(actual);
        Ok(())
    }

    fn get_or_insert_child_budgeted<B: TrieBudget>(
        &mut self,
        parent: u32,
        label: &[u8],
        budget: &mut B,
    ) -> Result<u32, B::Error> {
        self.ensure_table_capacity_budgeted(budget)?;
        let mask = self.table.len().saturating_sub(1);
        let h = label_hash(parent, label);
        let mut slot = usize::try_from(h & (mask as u64)).unwrap_or(0);
        loop {
            let existing = self.table.get(slot).copied().unwrap_or(0);
            if existing == 0 {
                reserve_vec_budgeted(&mut self.labels, label.len(), budget, &mut self.charged)?;
                reserve_vec_budgeted(&mut self.nodes, 1, budget, &mut self.charged)?;
                let off = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
                let len = u32::try_from(label.len()).unwrap_or(u32::MAX);
                self.labels.extend_from_slice(label);
                let idx = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
                self.nodes.push(BuildNode::new(parent, off, len));
                if let Some(entry) = self.table.get_mut(slot) {
                    *entry = idx;
                }
                return Ok(idx);
            }
            let idx = usize::try_from(existing).unwrap_or(0);
            if self.nodes.get(idx).is_some_and(|n| n.parent == parent) && self.node_label(idx) == label {
                return Ok(existing);
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    /// Inserts one suffix rule into the trie under construction, charging any scratch growth to
    /// `budget` before allocating.
    pub fn try_push<B: TrieBudget>(
        &mut self,
        rule: &str,
        icann: bool,
        budget: &mut B,
    ) -> Result<(), B::Error> {
        if self.nodes.is_empty() {
            reserve_vec_budgeted(&mut self.nodes, 1, budget, &mut self.charged)?;
            self.nodes.push(BuildNode::new(0, 0, 0));
        }
        self.rule_count = self.rule_count.saturating_add(1);
        let (body, nt, wildcard) = if let Some(b) = rule.strip_prefix("*.") {
            (b, NodeType::ParentOnly, true)
        } else if let Some(b) = rule.strip_prefix('!') {
            (b, NodeType::Exception, false)
        } else {
            (rule, NodeType::Normal, false)
        };
        let mut node = 0u32;
        for label in body.rsplit('.') {
            node = self.get_or_insert_child_budgeted(node, label.as_bytes(), budget)?;
        }
        if let Some(cur) = self.nodes.get_mut(usize::try_from(node).unwrap_or(0)) {
            if wildcard {
                cur.set_wildcard(true);
            } else if cur.node_type() == NodeType::ParentOnly {
                cur.set_node_type(nt);
            }
            if !icann {
                cur.set_icann(false);
            }
        }
        Ok(())
    }

    /// Infallible version of [`PslTrieBuilder::try_push`].
    pub fn push(&mut self, rule: &str, icann: bool) {
        let mut nb = NoBudget;
        let _ = self.try_push(rule, icann, &mut nb);
    }

    /// Finalises the trie into a compact lookup-only [`PublicSuffixTrie`] and resets the builder
    /// for reuse. Every temporary compaction array and the returned trie's own allocations are
    /// charged to `budget` before allocation; ownership of the returned trie's charge passes to
    /// the caller (while the builder's reusable scratch remains tracked in `self` until
    /// [`PslTrieBuilder::refund_all`]).
    pub fn try_finish<B: TrieBudget>(&mut self, budget: &mut B) -> Result<PublicSuffixTrie, B::Error> {
        if self.nodes.is_empty() {
            reserve_vec_budgeted(&mut self.nodes, 1, budget, &mut self.charged)?;
            self.nodes.push(BuildNode::new(0, 0, 0));
        }
        let n = self.nodes.len();
        self.counts.clear();
        reserve_vec_budgeted(&mut self.counts, n, budget, &mut self.charged)?;
        self.counts.resize(n, 0);
        for node in self.nodes.iter().skip(1) {
            if let Some(c) = usize::try_from(node.parent)
                .ok()
                .and_then(|p| self.counts.get_mut(p))
            {
                *c = c.saturating_add(1);
            }
        }
        self.starts.clear();
        reserve_vec_budgeted(&mut self.starts, n, budget, &mut self.charged)?;
        self.starts.resize(n, 0);
        let mut offset = 1u32;
        for (i, &c) in self.counts.iter().enumerate() {
            if let Some(s) = self.starts.get_mut(i) {
                *s = offset;
            }
            offset = offset.saturating_add(c);
        }
        self.cursor.clear();
        reserve_vec_budgeted(&mut self.cursor, n, budget, &mut self.charged)?;
        self.cursor.extend_from_slice(&self.starts);
        self.order.clear();
        reserve_vec_budgeted(&mut self.order, n, budget, &mut self.charged)?;
        self.order.resize(n, 0);
        for (idx, node) in self.nodes.iter().enumerate().skip(1) {
            if let Some(pos) = usize::try_from(node.parent)
                .ok()
                .and_then(|p| self.cursor.get_mut(p))
            {
                let dst = usize::try_from(*pos).unwrap_or(usize::MAX);
                if let Some(slot) = self.order.get_mut(dst) {
                    *slot = u32::try_from(idx).unwrap_or(u32::MAX);
                }
                *pos = pos.saturating_add(1);
            }
        }
        for p in 0..n {
            let count = usize::try_from(self.counts.get(p).copied().unwrap_or(0)).unwrap_or(0);
            if count <= 1 {
                continue;
            }
            let start = usize::try_from(self.starts.get(p).copied().unwrap_or(0)).unwrap_or(0);
            let end = start.saturating_add(count).min(self.order.len());
            if let Some(slice) = self.order.get_mut(start..end) {
                let nodes = &self.nodes;
                let labels = &self.labels;
                slice.sort_unstable_by(|&a, &b| {
                    let la = usize::try_from(a)
                        .ok()
                        .and_then(|i| nodes.get(i))
                        .and_then(|nd| {
                            let s = usize::try_from(nd.label_off).ok()?;
                            let l = usize::try_from(nd.label_len).ok()?;
                            labels.get(s..s.saturating_add(l))
                        })
                        .unwrap_or(&[]);
                    let lb = usize::try_from(b)
                        .ok()
                        .and_then(|i| nodes.get(i))
                        .and_then(|nd| {
                            let s = usize::try_from(nd.label_off).ok()?;
                            let l = usize::try_from(nd.label_len).ok()?;
                            labels.get(s..s.saturating_add(l))
                        })
                        .unwrap_or(&[]);
                    la.cmp(lb)
                });
            }
        }
        let final_nodes_bytes = vec_bytes::<FlatNode>(n);
        let final_labels_bytes = vec_bytes::<u8>(self.labels.len());
        let final_total = final_nodes_bytes.saturating_add(final_labels_bytes);
        budget.charge(final_total)?;
        let mut final_nodes = Vec::new();
        final_nodes.reserve_exact(n);
        let mut final_labels = Vec::new();
        final_labels.reserve_exact(self.labels.len());
        for &old_id in &self.order {
            let idx = usize::try_from(old_id).unwrap_or(0);
            let label_off = u32::try_from(final_labels.len()).unwrap_or(u32::MAX);
            final_labels.extend_from_slice(self.node_label(idx));
            let child_start = self.starts.get(idx).copied().unwrap_or(0);
            let child_count = self.counts.get(idx).copied().unwrap_or(0);
            let flags = self.nodes.get(idx).map_or(BUILD_ICANN_BIT, |nd| nd.flags);
            final_nodes.push(FlatNode::new(label_off, child_start, child_count, flags));
        }
        let nodes_box = final_nodes.into_boxed_slice();
        let labels_box = final_labels.into_boxed_slice();
        let digest = trie_digest(&nodes_box, &labels_box);
        let rule_count = self.rule_count;
        self.reset();
        Ok(PublicSuffixTrie {
            rule_count,
            nodes: nodes_box,
            labels: labels_box,
            trie_digest: digest,
        })
    }

    /// Infallible version of [`PslTrieBuilder::try_finish`].
    pub fn finish(&mut self) -> PublicSuffixTrie {
        let mut nb = NoBudget;
        match self.try_finish(&mut nb) {
            Ok(t) => t,
            Err(never) => match never {},
        }
    }
}

fn cmp_trie_vs_wire_label(trie_label: &[u8], wire_label: &[u8]) -> Ordering {
    for (&a, &b) in trie_label.iter().zip(wire_label.iter()) {
        let c = a.cmp(&b.to_ascii_lowercase());
        if c != Ordering::Equal {
            return c;
        }
    }
    trie_label.len().cmp(&wire_label.len())
}

/// True when wire labels spell a Go-parseable IP address without a `%` zone (zero heap
/// allocations), including IPv4 (`192.0.2.1`), IPv6 (`::1`), and IPv4-mapped/embedded IPv6
/// (`::ffff:192.0.2.1`).
fn labels_are_go_ip(tail: &[&[u8]]) -> bool {
    if let &[l] = tail {
        if !(l.contains(&b':') || l.contains(&b'.')) || l.contains(&b'%') || l.len() > 64 {
            return false;
        }
        let Ok(s) = std::str::from_utf8(l) else {
            return false;
        };
        return crate::ip::parse_go_ip(s).is_some();
    }
    if let &[first, b1, b2, b3] = tail {
        let is_octet = |l: &[u8]| !l.is_empty() && l.len() <= 3 && l.iter().all(u8::is_ascii_digit);
        if !is_octet(b1) || !is_octet(b2) || !is_octet(b3) {
            return false;
        }
        if first.is_empty() || first.contains(&b'%') || !(is_octet(first) || first.contains(&b':')) {
            return false;
        }
        let mut buf = [0u8; 64];
        let mut pos = 0usize;
        for (i, &l) in tail.iter().enumerate() {
            if i > 0 {
                let Some(slot) = buf.get_mut(pos) else {
                    return false;
                };
                *slot = b'.';
                pos = pos.saturating_add(1);
            }
            let Some(dst) = buf.get_mut(pos..pos.saturating_add(l.len())) else {
                return false;
            };
            dst.copy_from_slice(l);
            pos = pos.saturating_add(l.len());
        }
        let Ok(s) = std::str::from_utf8(buf.get(..pos).unwrap_or(&[])) else {
            return false;
        };
        return crate::ip::parse_go_ip(s).is_some();
    }
    false
}

/// Compact lookup-only public suffix trie (12 B/node + contiguous label arena).
///
/// Used by edge `RichSegment` entity slots and `EntityCache` where serializable rule lists and
/// [`PublicSuffixList::is_public_suffix`] are not needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicSuffixTrie {
    rule_count: u32,
    nodes: Box<[FlatNode]>,
    labels: Box<[u8]>,
    trie_digest: u64,
}

impl PublicSuffixTrie {
    /// Builds a compact lookup-only trie from `(rule, icann)` pairs.
    pub fn from_rules<'a>(rules: impl IntoIterator<Item = (&'a str, bool)>) -> PublicSuffixTrie {
        let mut b = PslTrieBuilder::new();
        for (rule, icann) in rules {
            b.push(rule, icann);
        }
        b.finish()
    }

    /// Number of suffix rules this trie was built from.
    pub fn len(&self) -> usize {
        usize::try_from(self.rule_count).unwrap_or(0)
    }

    /// True for an empty trie.
    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    /// Nodes of the lookup trie (the root and one per distinct label path).
    pub fn trie_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Deterministic 64-bit digest of the compiled lookup trie.
    pub fn trie_digest(&self) -> u64 {
        self.trie_digest
    }

    /// True when both tries compile to the exact same lookup structure.
    pub fn trie_eq(&self, other: &Self) -> bool {
        self.trie_digest == other.trie_digest && self.nodes == other.nodes && self.labels == other.labels
    }

    /// Heap bytes the trie's own arrays hold (`FlatNode` array + label byte arena).
    pub fn memory_usage(&self) -> usize {
        vec_bytes::<FlatNode>(self.nodes.len()).saturating_add(vec_bytes::<u8>(self.labels.len()))
    }

    /// Heap bytes held by one `Arc<PublicSuffixTrie>` (its `Arc` allocation plus its arrays).
    pub fn arc_memory_usage(&self) -> usize {
        alloc_bytes(16usize.saturating_add(std::mem::size_of::<PublicSuffixTrie>()))
            .saturating_add(self.memory_usage())
    }

    fn node_label(&self, idx: usize) -> &[u8] {
        let Some(node) = self.nodes.get(idx) else {
            return &[];
        };
        let start = usize::try_from(node.label_off).unwrap_or(self.labels.len());
        let end = self
            .nodes
            .get(idx.saturating_add(1))
            .map_or(self.labels.len(), |n| {
                usize::try_from(n.label_off).unwrap_or(self.labels.len())
            });
        self.labels.get(start..end).unwrap_or(&[])
    }

    fn find_child(&self, start: usize, count: usize, label: &[u8]) -> Option<usize> {
        let end = start.saturating_add(count).min(self.nodes.len());
        if start >= end {
            return None;
        }
        if end.saturating_sub(start) <= 8 {
            for idx in start..end {
                if self.node_label(idx) == label {
                    return Some(idx);
                }
            }
            return None;
        }
        let (mut lo, mut hi) = (start, end);
        while lo < hi {
            let mid = lo.midpoint(hi);
            match self.node_label(mid).cmp(label) {
                Ordering::Less => lo = mid.saturating_add(1),
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    fn find_child_ascii_ci(&self, start: usize, count: usize, wire_label: &[u8]) -> Option<usize> {
        let end = start.saturating_add(count).min(self.nodes.len());
        if start >= end {
            return None;
        }
        if end.saturating_sub(start) <= 8 {
            for idx in start..end {
                if cmp_trie_vs_wire_label(self.node_label(idx), wire_label) == Ordering::Equal {
                    return Some(idx);
                }
            }
            return None;
        }
        let (mut lo, mut hi) = (start, end);
        while lo < hi {
            let mid = lo.midpoint(hi);
            match cmp_trie_vs_wire_label(self.node_label(mid), wire_label) {
                Ordering::Less => lo = mid.saturating_add(1),
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// `golang.org/x/net/publicsuffix.PublicSuffix` on a lowercased name (dotted text, as urlfilter
    /// passes the request host): the public suffix (a suffix of `domain`) and whether the deciding
    /// rule is in the ICANN section. An IP address is its own suffix, not ICANN.
    pub fn public_suffix<'a>(&self, domain: &'a str) -> (&'a str, bool) {
        if crate::ip::parse_go_ip(domain).is_some() && !domain.contains('%') {
            return (domain, false);
        }
        let mut s = domain;
        let mut suffix = domain.len();
        let mut icann_node = false;
        let mut wildcard = false;
        let mut icann = false;
        let mut node = 0usize;
        loop {
            let dot = s.rfind('.');
            let after_dot = dot.map_or(0, |d| d.saturating_add(1));
            if wildcard {
                icann = icann_node;
                suffix = after_dot;
            }
            let Some(&cur) = self.nodes.get(node) else { break };
            let child_count = cur.child_count();
            if child_count == 0 {
                break;
            }
            let label = s.get(after_dot..).unwrap_or("").as_bytes();
            let start = usize::try_from(cur.child_start).unwrap_or(self.nodes.len());
            let Some(f) = self.find_child(start, child_count, label) else {
                break;
            };
            let Some(&found) = self.nodes.get(f) else { break };
            icann_node = found.icann();
            match found.node_type() {
                NodeType::Normal => suffix = after_dot,
                NodeType::Exception => {
                    suffix = s.len().saturating_add(1);
                    break;
                }
                NodeType::ParentOnly => {}
            }
            wildcard = found.wildcard();
            if !wildcard {
                icann = icann_node;
            }
            node = f;
            match dot {
                None => break,
                Some(d) => s = s.get(..d).unwrap_or(""),
            }
        }
        if suffix == domain.len() {
            // No rule matched: the prevailing rule is "*".
            let start = domain.rfind('.').map_or(0, |d| d.saturating_add(1));
            return (domain.get(start..).unwrap_or(""), icann);
        }
        (domain.get(suffix.min(domain.len())..).unwrap_or(""), icann)
    }

    /// Zero-allocation [`PublicSuffixTrie::public_suffix`] directly on wire labels that hold no
    /// `.` byte (most specific label first): returns `(suffix_label_count, icann)`.
    ///
    /// Matches `public_suffix(&tail.join("."))` on ASCII-lowercased labels (returning `(0, icann)`
    /// when the suffix string would be empty).
    pub fn public_suffix_labels(&self, tail: &[&[u8]]) -> (usize, bool) {
        if tail.is_empty() {
            return (0, false);
        }
        if labels_are_go_ip(tail) {
            return (tail.len(), false);
        }
        let mut matched: Option<usize> = None;
        let mut icann_node = false;
        let mut wildcard = false;
        let mut icann = false;
        let mut node = 0usize;
        for depth in 1..=tail.len() {
            let Some(&label) = tail.get(tail.len().saturating_sub(depth)) else {
                break;
            };
            if wildcard {
                icann = icann_node;
                matched = Some(depth);
            }
            let Some(&cur) = self.nodes.get(node) else { break };
            let child_count = cur.child_count();
            if child_count == 0 {
                break;
            }
            let start = usize::try_from(cur.child_start).unwrap_or(self.nodes.len());
            let Some(f) = self.find_child_ascii_ci(start, child_count, label) else {
                break;
            };
            let Some(&found) = self.nodes.get(f) else { break };
            icann_node = found.icann();
            match found.node_type() {
                NodeType::Normal => matched = Some(depth),
                NodeType::Exception => {
                    matched = Some(depth.saturating_sub(1));
                    break;
                }
                NodeType::ParentOnly => {}
            }
            wildcard = found.wildcard();
            if !wildcard {
                icann = icann_node;
            }
            node = f;
        }
        match matched {
            None => {
                // Prevailing rule is "*": last label (empty if the last label itself is empty).
                if tail.last().is_some_and(|l| l.is_empty()) {
                    (0, icann)
                } else {
                    (1, icann)
                }
            }
            Some(count) => (count, icann),
        }
    }
}

/// A parsed public suffix list with both its serializable [`SuffixRule`] list and its compact
/// [`PublicSuffixTrie`].
#[derive(Clone, Debug)]
pub struct PublicSuffixList {
    rules: Vec<SuffixRule>,
    trie: Arc<PublicSuffixTrie>,
}

impl PublicSuffixList {
    /// Parses a `public_suffix_list.dat` file (ICANN and private sections).
    pub fn parse(text: &str) -> PublicSuffixList {
        let mut rules = Vec::new();
        let mut icann = false;
        for line in text.lines() {
            let line = line.trim();
            if line.contains("===BEGIN ICANN DOMAINS===") {
                icann = true;
                continue;
            }
            if line.contains("===END ICANN DOMAINS===") {
                icann = false;
                continue;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let rule = line.split_whitespace().next().unwrap_or("");
            if rule.is_empty() {
                continue;
            }
            let (prefix, body) = if let Some(b) = rule.strip_prefix("*.") {
                ("*.", b)
            } else if let Some(b) = rule.strip_prefix('!') {
                ("!", b)
            } else {
                ("", rule)
            };
            let Ok(ascii) = idna::domain_to_ascii(body) else {
                continue;
            };
            rules.push(SuffixRule {
                rule: format!("{prefix}{ascii}"),
                icann,
            });
        }
        PublicSuffixList::from_rules(rules)
    }

    /// Builds the list from rules (as [`PublicSuffixList::rules`] gives them), in order.
    pub fn from_rules(rules: Vec<SuffixRule>) -> PublicSuffixList {
        let mut b = PslTrieBuilder::new();
        for r in &rules {
            b.push(&r.rule, r.icann);
        }
        let trie = Arc::new(b.finish());
        PublicSuffixList { rules, trie }
    }

    /// Builds a [`PublicSuffixList`] from already-retained rules and a pre-built
    /// [`PublicSuffixTrie`] (used by budgeted streaming parsers).
    pub fn from_parts(rules: Vec<SuffixRule>, trie: Arc<PublicSuffixTrie>) -> PublicSuffixList {
        PublicSuffixList { rules, trie }
    }

    /// The compiled lookup trie.
    pub fn trie(&self) -> &PublicSuffixTrie {
        &self.trie
    }

    /// The shared compiled lookup trie.
    pub fn trie_arc(&self) -> &Arc<PublicSuffixTrie> {
        &self.trie
    }

    /// The rules, in list order.
    pub fn rules(&self) -> &[SuffixRule] {
        &self.rules
    }

    /// Number of rules this list was built from.
    pub fn len(&self) -> usize {
        self.trie.len()
    }

    /// Deterministic 64-bit digest of the compiled lookup trie.
    pub fn trie_digest(&self) -> u64 {
        self.trie.trie_digest()
    }

    /// True when both lists compile to the exact same lookup trie.
    pub fn trie_eq(&self, other: &Self) -> bool {
        self.trie.trie_eq(&other.trie)
    }

    /// Heap bytes the list holds: its compact lookup trie plus its rules and their text.
    pub fn memory_usage(&self) -> usize {
        let rules = self
            .rules
            .iter()
            .fold(vec_bytes::<SuffixRule>(self.rules.capacity()), |a, r| {
                a.saturating_add(string_bytes(&r.rule, r.rule.capacity()))
            });
        self.trie.arc_memory_usage().saturating_add(rules)
    }

    /// Nodes of the lookup trie (the root and one per distinct label path).
    pub fn trie_nodes(&self) -> usize {
        self.trie.trie_nodes()
    }

    /// True for an empty list.
    pub fn is_empty(&self) -> bool {
        self.trie.is_empty()
    }

    /// [`PublicSuffixTrie::public_suffix`].
    pub fn public_suffix<'a>(&self, domain: &'a str) -> (&'a str, bool) {
        self.trie.public_suffix(domain)
    }

    /// [`PublicSuffixTrie::public_suffix_labels`].
    pub fn public_suffix_labels(&self, tail: &[&[u8]]) -> (usize, bool) {
        self.trie.public_suffix_labels(tail)
    }

    /// True when `name` (normalised, dotted) is a public suffix by the ICANN or private rules,
    /// private-section wildcards excluded: the compiler's guardrail (bundles.md §2).
    pub fn is_public_suffix(&self, name: &str) -> bool {
        let (ps, _) = self.trie.public_suffix(name);
        if ps != name {
            return false;
        }
        // A private wildcard's children don't count.
        let parent = name.split_once('.').map(|(_, p)| p).unwrap_or("");
        !self
            .rules
            .iter()
            .any(|r| !r.icann && r.rule.strip_prefix("*.") == Some(parent))
            || self.rules.iter().any(|r| r.rule == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "// ===BEGIN ICANN DOMAINS===\ncom\nnet\nuk\nco.uk\n*.ck\n!www.ck\njp\nkawasaki.jp\n*.kawasaki.jp\n!city.kawasaki.jp\nрф\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nblogspot.com\n*.compute.example.com\nq.r.blogspot.com\n// ===END PRIVATE DOMAINS===\n";

    #[test]
    fn as_x_net() {
        let l = PublicSuffixList::parse(LIST);
        let ps = |d: &'static str| l.public_suffix(d);
        assert_eq!(ps("example.com"), ("com", true));
        assert_eq!(ps("a.b.example.co.uk"), ("co.uk", true));
        assert_eq!(ps("foo.co.ck"), ("co.ck", true));
        assert_eq!(ps("www.ck"), ("ck", true));
        assert_eq!(ps("a.www.ck"), ("ck", true));
        assert_eq!(ps("x.blogspot.com"), ("blogspot.com", false));
        assert_eq!(ps("blogspot.com"), ("blogspot.com", false));
        assert_eq!(ps("tracker.zzz"), ("zzz", false));
        assert_eq!(ps("a.city.kawasaki.jp"), ("kawasaki.jp", true));
        assert_eq!(ps("a.b.kawasaki.jp"), ("b.kawasaki.jp", true));
        assert_eq!(ps("x.xn--p1ai"), ("xn--p1ai", true));
        assert_eq!(ps("1.2.3.4"), ("1.2.3.4", false));
        // x/net: a node only implied by a longer rule counts as ICANN.
        assert_eq!(ps("t.r.blogspot.com"), ("blogspot.com", true));
        assert_eq!(ps("a.b.compute.example.com"), ("b.compute.example.com", false));
        assert!(l.is_public_suffix("co.uk"));
        assert!(l.is_public_suffix("blogspot.com"));
        assert!(!l.is_public_suffix("example.com"));
        assert!(
            !l.is_public_suffix("b.compute.example.com"),
            "private wildcard child"
        );

        // Lookup-only trie matches full list on every query (both text and zero-alloc wire labels)
        // and uses less memory than the full list.
        let lo = PublicSuffixTrie::from_rules(l.rules().iter().map(|r| (r.rule.as_str(), r.icann)));
        assert_eq!(lo.len(), l.len());
        assert!(lo.trie_eq(l.trie()));
        assert_eq!(lo.trie_digest(), l.trie_digest());
        assert!(lo.memory_usage() < l.memory_usage());
        for d in [
            "example.com",
            "a.b.example.co.uk",
            "foo.co.ck",
            "www.ck",
            "a.www.ck",
            "x.blogspot.com",
            "blogspot.com",
            "tracker.zzz",
            "a.city.kawasaki.jp",
            "a.b.kawasaki.jp",
            "x.xn--p1ai",
            "1.2.3.4",
            "::1",
            "t.r.blogspot.com",
            "a.b.compute.example.com",
        ] {
            let (want_ps, want_icann) = l.public_suffix(d);
            assert_eq!(lo.public_suffix(d), (want_ps, want_icann), "{d}");
            let upper = d.to_ascii_uppercase();
            let labels: Vec<&[u8]> = upper.split('.').map(str::as_bytes).collect();
            let want_count = if want_ps.is_empty() {
                0
            } else {
                want_ps.split('.').count()
            };
            assert_eq!(
                lo.public_suffix_labels(&labels),
                (want_count, want_icann),
                "labels {d}"
            );
        }
    }

    #[test]
    fn builder_enforces_budget_before_allocating_deep_rule() {
        struct CapBudget {
            used: usize,
            peak: usize,
            limit: usize,
        }
        impl TrieBudget for CapBudget {
            type Error = ();
            fn charge(&mut self, bytes: usize) -> Result<(), ()> {
                let next = self.used.checked_add(bytes).ok_or(())?;
                if next > self.limit {
                    return Err(());
                }
                self.used = next;
                self.peak = self.peak.max(next);
                Ok(())
            }
            fn refund(&mut self, bytes: usize) {
                self.used = self.used.saturating_sub(bytes);
            }
        }
        // A single rule with 120 distinct labels creates 121 trie nodes.
        let deep: String = (0..120).map(|i| format!("l{i}")).collect::<Vec<_>>().join(".");
        let mut b = PslTrieBuilder::new();
        let mut tight = CapBudget {
            used: 0,
            peak: 0,
            limit: 1024,
        };
        assert!(b.try_push(&deep, true, &mut tight).is_err());
        b.refund_all(&mut tight);
        assert_eq!(tight.used, 0);

        let mut b2 = PslTrieBuilder::new();
        let mut ample = CapBudget {
            used: 0,
            peak: 0,
            limit: 64 * 1024,
        };
        b2.try_push(&deep, true, &mut ample).unwrap();
        let trie = b2.try_finish(&mut ample).unwrap();
        b2.refund_all(&mut ample);
        assert_eq!(ample.used, trie.memory_usage());
        assert!(ample.peak >= trie.memory_usage());
        assert_eq!(trie.trie_nodes(), 121);
    }

    #[test]
    fn ipv4_mapped_ipv6_and_private_then_icann_parity() {
        // Private rule followed by duplicate ICANN rule stays private (matches `node.icann &= r.icann`).
        let psl = PublicSuffixList::from_rules(vec![
            SuffixRule {
                rule: "co.uk".into(),
                icann: false,
            },
            SuffixRule {
                rule: "co.uk".into(),
                icann: true,
            },
            SuffixRule {
                rule: "com".into(),
                icann: true,
            },
        ]);
        assert_eq!(psl.public_suffix("a.co.uk"), ("co.uk", false));
        assert_eq!(psl.trie().public_suffix_labels(&[b"a", b"co", b"uk"]), (2, false));
        // IPv4-mapped and IPv4-embedded IPv6 addresses match full text vs label parity.
        for addr in ["::ffff:192.0.2.1", "2001:db8::192.0.2.1", "192.0.2.1", "::1"] {
            let (ps, icann) = psl.public_suffix(addr);
            assert_eq!((ps, icann), (addr, false), "text {addr}");
            let labels: Vec<&[u8]> = addr.split('.').map(str::as_bytes).collect();
            assert_eq!(
                psl.trie().public_suffix_labels(&labels),
                (labels.len(), false),
                "labels {addr}"
            );
        }
    }
}
