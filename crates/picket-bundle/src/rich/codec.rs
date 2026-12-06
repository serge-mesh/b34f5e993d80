//! Compact binary rule encoding and zero-allocation evaluation for [`super::RichSegment`].
//!
//! Each rule occupies one contiguous slice in `RichSegment::rule_data`:
//! - 2-byte LE `flags` ([`Flags`])
//! - 2-byte LE `present` bitmask (which optional fields follow, plus precomputed unexpanded-entity
//!   bits for O(1) fail-safe checks)
//! - present fields only, in fixed order: `hosts_ip`, `order`, `dnstype`, `ctag`, `client`,
//!   `denyallow`, `denyallow_entities`, `unless`, `dnsrewrite`.
//!
//! Linked `$denyallow` entities are stored as 2-byte indices into `RichSegment::entities` rather
//! than per-rule `String` + `Arc` allocations; unlinked entities keep their prefix inline so
//! round-trip decoding and inspection stay lossless.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use picket_rules::Flags;
use picket_rules::entity::{EntityExpansion, EntityTable, MAX_ENTITIES_PER_BUNDLE, entity_covers_trie};
use picket_rules::ip::{canonical_ip, is_go_ip_string};
use picket_rules::mem::{string_bytes, vec_bytes};
use picket_rules::modifiers::{
    ClientCond, ClientSet, DnsTypeCond, NameSemantics, QueryCtx, TagCond, client_net_matches,
};
use picket_rules::name::{RuleName, labels_within_str, text_within};
use picket_rules::order::{GRAM, MatchOrder};
use picket_rules::psl::PublicSuffixTrie;
use picket_rules::rewrite::{DnsRewrite, RewriteValue};
use picket_rules::rule::{RichRule, Suppressor};

/// Slot sentinel for an entity reference whose prefix was not found in the segment's entity table.
pub(super) const UNLINKED_SLOT: u16 = u16::MAX;

pub(super) const BIT_DNSTYPE: u16 = 1 << 0;
pub(super) const BIT_CLIENT: u16 = 1 << 1;
pub(super) const BIT_CTAG: u16 = 1 << 2;
pub(super) const BIT_DENYALLOW: u16 = 1 << 3;
pub(super) const BIT_ENTITIES: u16 = 1 << 4;
pub(super) const BIT_DNSREWRITE: u16 = 1 << 5;
pub(super) const BIT_HOSTS_V4: u16 = 1 << 6;
pub(super) const BIT_HOSTS_V6: u16 = 1 << 7;
pub(super) const BIT_ORDER: u16 = 1 << 8;
pub(super) const BIT_UNLESS: u16 = 1 << 9;
pub(super) const BIT_UNEXPANDED_OWN: u16 = 1 << 10;
pub(super) const BIT_UNEXPANDED_UNLESS: u16 = 1 << 11;

pub(super) const SUPP_DNSTYPE: u8 = 1 << 0;
pub(super) const SUPP_DENYALLOW: u8 = 1 << 1;
pub(super) const SUPP_ENTITIES: u8 = 1 << 2;

const RW_NONE: u8 = 0;
const RW_IPV4: u8 = 1;
const RW_IPV6: u8 = 2;
const RW_TEXT: u8 = 3;
const RW_PTR: u8 = 4;
const RW_MX: u8 = 5;
const RW_SRV: u8 = 6;
const RW_SVCB: u8 = 7;
const RW_KIND_MASK: u8 = 0x0f;
const RW_HAS_CNAME: u8 = 1 << 4;

const HEADER_LEN: usize = 4;

/// One linked `$denyallow` entity held by a [`super::RichSegment`].
#[derive(Clone, Debug)]
pub(super) struct EntitySlot {
    pub(super) prefix: Arc<str>,
    pub(super) list: Arc<PublicSuffixTrie>,
}

pub(super) fn varint_len(mut v: usize) -> usize {
    let mut n = 1usize;
    while v >= 0x80 {
        v >>= 7;
        n = n.saturating_add(1);
    }
    n
}

pub(super) fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let low = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v == 0 {
            out.push(low);
            break;
        }
        out.push(low | 0x80);
    }
}

pub(super) fn put_str(out: &mut Vec<u8>, s: &str) {
    put_varint(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

pub(super) fn encoded_dnsrewrite_len(rw: &DnsRewrite) -> usize {
    let str_len = |s: &str| varint_len(s.len()).saturating_add(s.len());
    let mut n = 5usize; // rcode (2) + rrtype (2) + flags (1)
    n = n.saturating_add(match &rw.value {
        None => 0,
        Some(RewriteValue::Ip(IpAddr::V4(_))) => 4,
        Some(RewriteValue::Ip(IpAddr::V6(_))) => 16,
        Some(RewriteValue::Text(t)) => str_len(t),
        Some(RewriteValue::Ptr(p)) => str_len(p),
        Some(RewriteValue::Mx { exchange, .. }) => 2usize.saturating_add(str_len(exchange)),
        Some(RewriteValue::Srv { target, .. }) => 6usize.saturating_add(str_len(target)),
        Some(RewriteValue::Svcb { target, params, .. }) => {
            let mut m = 2usize
                .saturating_add(str_len(target))
                .saturating_add(varint_len(params.len()));
            for (k, v) in params {
                m = m.saturating_add(str_len(k)).saturating_add(str_len(v));
            }
            m
        }
    });
    if let Some(c) = &rw.cname {
        n = n.saturating_add(str_len(c));
    }
    n
}

pub(super) fn encode_dnsrewrite(out: &mut Vec<u8>, rw: &DnsRewrite) {
    out.extend_from_slice(&rw.rcode.to_le_bytes());
    out.extend_from_slice(&rw.rrtype.to_le_bytes());
    let kind = match &rw.value {
        None => RW_NONE,
        Some(RewriteValue::Ip(IpAddr::V4(_))) => RW_IPV4,
        Some(RewriteValue::Ip(IpAddr::V6(_))) => RW_IPV6,
        Some(RewriteValue::Text(_)) => RW_TEXT,
        Some(RewriteValue::Ptr(_)) => RW_PTR,
        Some(RewriteValue::Mx { .. }) => RW_MX,
        Some(RewriteValue::Srv { .. }) => RW_SRV,
        Some(RewriteValue::Svcb { .. }) => RW_SVCB,
    };
    let flags = kind | if rw.cname.is_some() { RW_HAS_CNAME } else { 0 };
    out.push(flags);
    match &rw.value {
        None => {}
        Some(RewriteValue::Ip(IpAddr::V4(ip))) => out.extend_from_slice(&ip.octets()),
        Some(RewriteValue::Ip(IpAddr::V6(ip))) => out.extend_from_slice(&ip.octets()),
        Some(RewriteValue::Text(t)) => put_str(out, t),
        Some(RewriteValue::Ptr(p)) => put_str(out, p),
        Some(RewriteValue::Mx { preference, exchange }) => {
            out.extend_from_slice(&preference.to_le_bytes());
            put_str(out, exchange);
        }
        Some(RewriteValue::Srv {
            priority,
            weight,
            port,
            target,
        }) => {
            out.extend_from_slice(&priority.to_le_bytes());
            out.extend_from_slice(&weight.to_le_bytes());
            out.extend_from_slice(&port.to_le_bytes());
            put_str(out, target);
        }
        Some(RewriteValue::Svcb {
            priority,
            target,
            params,
        }) => {
            out.extend_from_slice(&priority.to_le_bytes());
            put_str(out, target);
            put_varint(out, params.len());
            for (k, v) in params {
                put_str(out, k);
                put_str(out, v);
            }
        }
    }
    if let Some(c) = &rw.cname {
        put_str(out, c);
    }
}

pub(super) struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(super) fn u8(&mut self) -> Option<u8> {
        let &b = self.bytes.get(self.pos)?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        let b: [u8; 2] = self
            .bytes
            .get(self.pos..self.pos.saturating_add(2))?
            .try_into()
            .ok()?;
        self.pos = self.pos.saturating_add(2);
        Some(u16::from_le_bytes(b))
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self
            .bytes
            .get(self.pos..self.pos.saturating_add(4))?
            .try_into()
            .ok()?;
        self.pos = self.pos.saturating_add(4);
        Some(u32::from_le_bytes(b))
    }

    pub(super) fn varint(&mut self) -> Option<usize> {
        let mut out = 0usize;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            let part = usize::from(b & 0x7f).checked_shl(shift)?;
            out |= part;
            if b & 0x80 == 0 {
                return Some(out);
            }
            shift = shift.saturating_add(7);
            if shift >= usize::BITS {
                return None;
            }
        }
    }

    pub(super) fn slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    pub(super) fn str(&mut self) -> Option<&'a str> {
        let len = self.varint()?;
        let raw = self.slice(len)?;
        std::str::from_utf8(raw).ok()
    }

    fn skip_str(&mut self) -> Option<()> {
        let len = self.varint()?;
        let _ = self.slice(len)?;
        Some(())
    }

    fn skip_str_list(&mut self, n: usize) -> Option<()> {
        for _ in 0..n {
            self.skip_str()?;
        }
        Some(())
    }

    fn skip_dnstype(&mut self) -> Option<()> {
        let p = self.varint()?;
        let r = self.varint()?;
        let _ = self.slice(p.saturating_add(r).saturating_mul(2))?;
        Some(())
    }

    fn skip_ctag(&mut self) -> Option<()> {
        let p = self.varint()?;
        let r = self.varint()?;
        self.skip_str_list(p)?;
        self.skip_str_list(r)
    }

    fn skip_client(&mut self) -> Option<()> {
        let pn = self.varint()?;
        let pr = self.varint()?;
        let rn = self.varint()?;
        let rr = self.varint()?;
        self.skip_str_list(pn)?;
        self.skip_str_list(pr)?;
        self.skip_str_list(rn)?;
        self.skip_str_list(rr)
    }

    fn skip_denyallow(&mut self) -> Option<()> {
        let n = self.varint()?;
        self.skip_str_list(n)
    }

    fn skip_entities(&mut self) -> Option<()> {
        let n = self.varint()?;
        for _ in 0..n {
            if self.u16()? == UNLINKED_SLOT {
                self.skip_str()?;
            }
        }
        Some(())
    }

    fn skip_unless(&mut self) -> Option<()> {
        let n = self.varint()?;
        for _ in 0..n {
            let mask = self.u8()?;
            if mask & SUPP_DNSTYPE != 0 {
                self.skip_dnstype()?;
            }
            if mask & SUPP_DENYALLOW != 0 {
                self.skip_denyallow()?;
            }
            if mask & SUPP_ENTITIES != 0 {
                self.skip_entities()?;
            }
        }
        Some(())
    }
}

pub(super) fn read_header(bytes: &[u8]) -> (Flags, u16) {
    let flags = bytes
        .get(0..2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(Flags::NONE, |b| Flags(u16::from_le_bytes(b)));
    let present = bytes
        .get(2..4)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_le_bytes);
    (flags, present)
}

pub(super) fn read_hosts_ip(bytes: &[u8], present: u16) -> Option<IpAddr> {
    if present & BIT_HOSTS_V4 != 0 {
        let b: [u8; 4] = bytes.get(HEADER_LEN..HEADER_LEN + 4)?.try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(b)))
    } else if present & BIT_HOSTS_V6 != 0 {
        let b: [u8; 16] = bytes.get(HEADER_LEN..HEADER_LEN + 16)?.try_into().ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(b)))
    } else {
        None
    }
}

fn after_hosts_ip(present: u16) -> usize {
    if present & BIT_HOSTS_V4 != 0 {
        HEADER_LEN + 4
    } else if present & BIT_HOSTS_V6 != 0 {
        HEADER_LEN + 16
    } else {
        HEADER_LEN
    }
}

pub(super) fn read_order(bytes: &[u8], present: u16) -> Option<MatchOrder> {
    if present & BIT_ORDER == 0 {
        return None;
    }
    let mut c = Cursor {
        bytes,
        pos: after_hosts_ip(present),
    };
    let has_gram = c.u8()?;
    let gram = if has_gram != 0 {
        let g: [u8; GRAM] = c.slice(GRAM)?.try_into().ok()?;
        Some(g)
    } else {
        None
    };
    let seq = c.u32()?;
    Some(MatchOrder { gram, seq })
}

fn cursor_at_conditions(bytes: &[u8], present: u16) -> Option<Cursor<'_>> {
    let mut c = Cursor {
        bytes,
        pos: after_hosts_ip(present),
    };
    if present & BIT_ORDER != 0 {
        let has_gram = c.u8()?;
        if has_gram != 0 {
            let _ = c.slice(GRAM)?;
        }
        let _ = c.u32()?;
    }
    Some(c)
}

fn eval_dnstype(c: &mut Cursor<'_>, qtype: u16) -> Option<bool> {
    let p = c.varint()?;
    let r = c.varint()?;
    let perm_raw = c.slice(p.saturating_mul(2))?;
    let rest_raw = c.slice(r.saturating_mul(2))?;
    for &chunk in rest_raw.as_chunks::<2>().0 {
        if u16::from_le_bytes(chunk) == qtype {
            return Some(false);
        }
    }
    if p == 0 {
        return Some(true);
    }
    for &chunk in perm_raw.as_chunks::<2>().0 {
        if u16::from_le_bytes(chunk) == qtype {
            return Some(true);
        }
    }
    Some(false)
}

fn eval_ctag(c: &mut Cursor<'_>, tags: &[&str]) -> Option<bool> {
    let p = c.varint()?;
    let r = c.varint()?;
    let mut perm_matched = p == 0;
    for _ in 0..p {
        let s = c.str()?;
        if !perm_matched && tags.contains(&s) {
            perm_matched = true;
        }
    }
    let mut rest_matched = false;
    for _ in 0..r {
        let s = c.str()?;
        if !rest_matched && tags.contains(&s) {
            rest_matched = true;
        }
    }
    Some(!rest_matched && perm_matched)
}

fn eval_client_side(
    c: &mut Cursor<'_>,
    names_n: usize,
    nets_n: usize,
    ctx: &QueryCtx<'_>,
    canon_ip: Option<IpAddr>,
) -> Option<bool> {
    let mut matched = false;
    for _ in 0..names_n {
        let s = c.str()?;
        if !matched && ctx.client_names.contains(&s) {
            matched = true;
        }
    }
    for _ in 0..nets_n {
        let s = c.str()?;
        if !matched
            && let Some(ip) = canon_ip
            && client_net_matches(s, ip)
        {
            matched = true;
        }
    }
    Some(matched)
}

fn eval_client(c: &mut Cursor<'_>, ctx: &QueryCtx<'_>) -> Option<bool> {
    let pn = c.varint()?;
    let pr = c.varint()?;
    let rn = c.varint()?;
    let rr = c.varint()?;
    let canon = ctx.client_ip.map(canonical_ip);
    let perm_empty = pn == 0 && pr == 0;
    let perm_hit = eval_client_side(c, pn, pr, ctx, canon)?;
    let rest_hit = eval_client_side(c, rn, rr, ctx, canon)?;
    Some(!rest_hit && (perm_empty || perm_hit))
}

fn cursor_at_entities(bytes: &[u8], present: u16) -> Option<Cursor<'_>> {
    let mut c = cursor_at_conditions(bytes, present)?;
    if present & BIT_DNSTYPE != 0 {
        c.skip_dnstype()?;
    }
    if present & BIT_CTAG != 0 {
        c.skip_ctag()?;
    }
    if present & BIT_CLIENT != 0 {
        c.skip_client()?;
    }
    if present & BIT_DENYALLOW != 0 {
        c.skip_denyallow()?;
    }
    Some(c)
}

fn skip_supp_pre_entities(c: &mut Cursor<'_>, mask: u8) -> Option<()> {
    if mask & SUPP_DNSTYPE != 0 {
        c.skip_dnstype()?;
    }
    if mask & SUPP_DENYALLOW != 0 {
        c.skip_denyallow()?;
    }
    Some(())
}

fn eval_denyallow_names(
    c: &mut Cursor<'_>,
    labels: &[&[u8]],
    text: &str,
    sem: NameSemantics,
    early_exit: bool,
) -> Option<bool> {
    let n = c.varint()?;
    let mut blocked = false;
    for _ in 0..n {
        let d = c.str()?;
        if !blocked {
            blocked = match sem {
                NameSemantics::Labels => labels_within_str(labels, d),
                NameSemantics::Text => text_within(text, d),
            };
            if blocked && early_exit {
                return Some(true);
            }
        }
    }
    Some(blocked)
}

fn eval_denyallow_entities(
    c: &mut Cursor<'_>,
    entities: &[EntitySlot],
    labels: &[&[u8]],
    text: &str,
    sem: NameSemantics,
    early_exit: bool,
) -> Option<bool> {
    let n = c.varint()?;
    let mut covered = false;
    for _ in 0..n {
        let slot = c.u16()?;
        if slot == UNLINKED_SLOT {
            c.skip_str()?;
        } else if !covered
            && let Some(e) = entities.get(usize::from(slot))
            && entity_covers_trie(&e.prefix, labels, text, sem, &e.list)
        {
            if early_exit {
                return Some(true);
            }
            covered = true;
        }
    }
    Some(covered)
}

fn eval_suppressor(
    c: &mut Cursor<'_>,
    entities: &[EntitySlot],
    labels: &[&[u8]],
    text: &str,
    ctx: &QueryCtx<'_>,
    sem: NameSemantics,
    more_suppressors: bool,
) -> Option<bool> {
    let mask = c.u8()?;
    let mut ok = true;
    if mask & SUPP_DNSTYPE != 0 {
        ok = eval_dnstype(c, ctx.qtype)?;
    }
    let has_da = mask & (SUPP_DENYALLOW | SUPP_ENTITIES) != 0;
    if ok && has_da && is_go_ip_string(text) {
        ok = false;
    }
    if mask & SUPP_DENYALLOW != 0 {
        if ok {
            if eval_denyallow_names(c, labels, text, sem, !more_suppressors)? {
                ok = false;
                if !more_suppressors {
                    return Some(false);
                }
            }
        } else if more_suppressors {
            c.skip_denyallow()?;
        } else {
            return Some(false);
        }
    }
    if mask & SUPP_ENTITIES != 0 {
        if ok {
            if eval_denyallow_entities(c, entities, labels, text, sem, !more_suppressors)? {
                ok = false;
            }
        } else if more_suppressors {
            c.skip_entities()?;
        }
    }
    Some(ok)
}

pub(super) fn conditions_match(
    bytes: &[u8],
    entities: &[EntitySlot],
    labels: &[&[u8]],
    text: &str,
    ctx: &QueryCtx<'_>,
    sem: NameSemantics,
) -> bool {
    let (flags, present) = read_header(bytes);
    if !flags.intersects(Flags::ALL_ALLOW) && (present & BIT_UNEXPANDED_OWN != 0) {
        return false;
    }
    let Some(mut c) = cursor_at_conditions(bytes, present) else {
        return false;
    };
    if present & BIT_DNSTYPE != 0 && !eval_dnstype(&mut c, ctx.qtype).unwrap_or(false) {
        return false;
    }
    if present & BIT_CTAG != 0 && !eval_ctag(&mut c, ctx.client_tags).unwrap_or(false) {
        return false;
    }
    if present & BIT_CLIENT != 0 && !eval_client(&mut c, ctx).unwrap_or(false) {
        return false;
    }
    if present & (BIT_DENYALLOW | BIT_ENTITIES) != 0 {
        if is_go_ip_string(text) {
            return false;
        }
        if present & BIT_DENYALLOW != 0
            && eval_denyallow_names(&mut c, labels, text, sem, true).unwrap_or(true)
        {
            return false;
        }
        if present & BIT_ENTITIES != 0
            && eval_denyallow_entities(&mut c, entities, labels, text, sem, true).unwrap_or(true)
        {
            return false;
        }
    }
    if present & BIT_UNLESS != 0 {
        let Some(n) = c.varint() else {
            return false;
        };
        for i in 0..n {
            let more = i.saturating_add(1) < n;
            if eval_suppressor(&mut c, entities, labels, text, ctx, sem, more).unwrap_or(false) {
                return false;
            }
        }
    }
    true
}

fn decode_dnsrewrite(c: &mut Cursor<'_>) -> Option<DnsRewrite> {
    let rcode = c.u16()?;
    let rrtype = c.u16()?;
    let rw_flags = c.u8()?;
    let value = match rw_flags & RW_KIND_MASK {
        RW_NONE => None,
        RW_IPV4 => {
            let b: [u8; 4] = c.slice(4)?.try_into().ok()?;
            Some(RewriteValue::Ip(IpAddr::V4(Ipv4Addr::from(b))))
        }
        RW_IPV6 => {
            let b: [u8; 16] = c.slice(16)?.try_into().ok()?;
            Some(RewriteValue::Ip(IpAddr::V6(Ipv6Addr::from(b))))
        }
        RW_TEXT => Some(RewriteValue::Text(c.str()?.to_owned())),
        RW_PTR => Some(RewriteValue::Ptr(c.str()?.to_owned())),
        RW_MX => Some(RewriteValue::Mx {
            preference: c.u16()?,
            exchange: c.str()?.to_owned(),
        }),
        RW_SRV => Some(RewriteValue::Srv {
            priority: c.u16()?,
            weight: c.u16()?,
            port: c.u16()?,
            target: c.str()?.to_owned(),
        }),
        RW_SVCB => {
            let priority = c.u16()?;
            let target = c.str()?.to_owned();
            let n = c.varint()?;
            let mut params = Vec::with_capacity(n);
            for _ in 0..n {
                params.push((c.str()?.to_owned(), c.str()?.to_owned()));
            }
            Some(RewriteValue::Svcb {
                priority,
                target,
                params,
            })
        }
        _ => return None,
    };
    let cname = if rw_flags & RW_HAS_CNAME != 0 {
        Some(c.str()?.to_owned())
    } else {
        None
    };
    Some(DnsRewrite {
        rcode,
        rrtype,
        value,
        cname,
    })
}

/// Zero-allocation borrowed view of an encoded `$dnsrewrite` payload for exception cancellation
/// before materializing owned [`DnsRewrite`] values.
#[derive(Clone, Copy, Debug)]
pub struct DnsRewriteRef<'a> {
    rcode: u16,
    rrtype: u16,
    kind: u8,
    value_bytes: &'a [u8],
    cname: Option<&'a str>,
}

impl DnsRewriteRef<'_> {
    /// True for the empty `$dnsrewrite` (`NOERROR;;` / bare `$dnsrewrite`).
    pub fn is_empty(&self) -> bool {
        self.rcode == 0 && self.rrtype == 0 && self.kind == RW_NONE && self.cname.is_none()
    }

    /// Zero-allocation equivalent of `picket_rules::rewrite::exception_cancels`.
    pub fn cancels(&self, nr: &DnsRewriteRef<'_>, exc_important: bool, nr_important: bool) -> bool {
        if !exc_important && nr_important {
            return false;
        }
        if let Some(ec) = self.cname {
            return nr.cname == Some(ec);
        }
        if nr.rcode == self.rcode {
            if self.rcode != picket_rules::rrtype::rcodes::NOERROR {
                return true;
            }
            if nr.rrtype == self.rrtype {
                return nr.kind == self.kind
                    && matches!(self.kind, RW_NONE | RW_IPV4 | RW_IPV6 | RW_TEXT | RW_PTR)
                    && nr.value_bytes == self.value_bytes;
            }
        }
        false
    }
}

fn decode_dnsrewrite_ref<'a>(c: &mut Cursor<'a>) -> Option<DnsRewriteRef<'a>> {
    let rcode = c.u16()?;
    let rrtype = c.u16()?;
    let rw_flags = c.u8()?;
    let kind = rw_flags & RW_KIND_MASK;
    let value_bytes = match kind {
        RW_NONE => &[][..],
        RW_IPV4 => c.slice(4)?,
        RW_IPV6 => c.slice(16)?,
        RW_TEXT | RW_PTR => c.str()?.as_bytes(),
        RW_MX => {
            let _ = c.u16()?;
            let _ = c.str()?;
            &[][..]
        }
        RW_SRV => {
            let _ = c.slice(6)?;
            let _ = c.str()?;
            &[][..]
        }
        RW_SVCB => {
            let _ = c.u16()?;
            let _ = c.str()?;
            let n = c.varint()?;
            for _ in 0..n {
                let _ = c.str()?;
                let _ = c.str()?;
            }
            &[][..]
        }
        _ => return None,
    };
    let cname = if rw_flags & RW_HAS_CNAME != 0 {
        Some(c.str()?)
    } else {
        None
    };
    Some(DnsRewriteRef {
        rcode,
        rrtype,
        kind,
        value_bytes,
        cname,
    })
}

pub(super) fn read_dnsrewrite_ref(bytes: &[u8], present: u16) -> Option<DnsRewriteRef<'_>> {
    if present & BIT_DNSREWRITE == 0 {
        return None;
    }
    let mut c = cursor_at_entities(bytes, present)?;
    if present & BIT_ENTITIES != 0 {
        c.skip_entities()?;
    }
    if present & BIT_UNLESS != 0 {
        c.skip_unless()?;
    }
    decode_dnsrewrite_ref(&mut c)
}

pub(super) fn read_dnsrewrite(bytes: &[u8], present: u16) -> Option<DnsRewrite> {
    if present & BIT_DNSREWRITE == 0 {
        return None;
    }
    let mut c = cursor_at_entities(bytes, present)?;
    if present & BIT_ENTITIES != 0 {
        c.skip_entities()?;
    }
    if present & BIT_UNLESS != 0 {
        c.skip_unless()?;
    }
    decode_dnsrewrite(&mut c)
}

pub(super) fn for_each_entity_prefix<'a>(
    bytes: &'a [u8],
    entities: &'a [EntitySlot],
    mut f: impl FnMut(&'a str),
) {
    let (_, present) = read_header(bytes);
    if present & (BIT_ENTITIES | BIT_UNLESS) == 0 {
        return;
    }
    let Some(mut c) = cursor_at_entities(bytes, present) else {
        return;
    };
    if present & BIT_ENTITIES != 0 && visit_entity_list(&mut c, entities, &mut f).is_none() {
        return;
    }
    if present & BIT_UNLESS != 0 {
        let Some(n) = c.varint() else {
            return;
        };
        for _ in 0..n {
            let Some(mask) = c.u8() else {
                return;
            };
            if skip_supp_pre_entities(&mut c, mask).is_none() {
                return;
            }
            if mask & SUPP_ENTITIES != 0 && visit_entity_list(&mut c, entities, &mut f).is_none() {
                return;
            }
        }
    }
}

fn visit_entity_list<'a>(
    c: &mut Cursor<'a>,
    entities: &'a [EntitySlot],
    f: &mut impl FnMut(&'a str),
) -> Option<()> {
    let n = c.varint()?;
    for _ in 0..n {
        let slot = c.u16()?;
        if slot == UNLINKED_SLOT {
            f(c.str()?);
        } else if let Some(e) = entities.get(usize::from(slot)) {
            f(&e.prefix);
        }
    }
    Some(())
}

fn decoded_dnstype_bytes(c: &mut Cursor<'_>) -> Option<usize> {
    let p = c.varint()?;
    let r = c.varint()?;
    let _ = c.slice(p.checked_add(r)?.checked_mul(2)?)?;
    Some(vec_bytes::<u16>(p).saturating_add(vec_bytes::<u16>(r)))
}

fn decoded_str_vec_bytes(c: &mut Cursor<'_>, n: usize) -> Option<usize> {
    let mut total = vec_bytes::<String>(n);
    for _ in 0..n {
        let s = c.str()?;
        total = total.saturating_add(string_bytes(s, s.len()));
    }
    Some(total)
}

fn decoded_denyallow_bytes(c: &mut Cursor<'_>) -> Option<usize> {
    let n = c.varint()?;
    let mut total = vec_bytes::<RuleName>(n);
    for _ in 0..n {
        let s = c.str()?;
        total = total.saturating_add(string_bytes(s, s.len()));
    }
    Some(total)
}

fn decoded_entities_bytes(c: &mut Cursor<'_>, entities: &[EntitySlot]) -> Option<usize> {
    let n = c.varint()?;
    let mut total = vec_bytes::<EntityExpansion>(n);
    for _ in 0..n {
        let slot = c.u16()?;
        let prefix = if slot == UNLINKED_SLOT {
            c.str()?
        } else {
            &entities.get(usize::from(slot))?.prefix
        };
        total = total.saturating_add(string_bytes(prefix, prefix.len()));
    }
    Some(total)
}

fn decoded_dnsrewrite_bytes(c: &mut Cursor<'_>) -> Option<usize> {
    let _ = c.u16()?;
    let _ = c.u16()?;
    let rw_flags = c.u8()?;
    let mut total = match rw_flags & RW_KIND_MASK {
        RW_NONE => 0,
        RW_IPV4 => {
            let _ = c.slice(4)?;
            0
        }
        RW_IPV6 => {
            let _ = c.slice(16)?;
            0
        }
        RW_TEXT | RW_PTR => {
            let s = c.str()?;
            string_bytes(s, s.len())
        }
        RW_MX => {
            let _ = c.u16()?;
            let s = c.str()?;
            string_bytes(s, s.len())
        }
        RW_SRV => {
            let _ = c.slice(6)?;
            let s = c.str()?;
            string_bytes(s, s.len())
        }
        RW_SVCB => {
            let _ = c.u16()?;
            let target = c.str()?;
            let n = c.varint()?;
            let mut m = string_bytes(target, target.len()).saturating_add(vec_bytes::<(String, String)>(n));
            for _ in 0..n {
                let k = c.str()?;
                let v = c.str()?;
                m = m
                    .saturating_add(string_bytes(k, k.len()))
                    .saturating_add(string_bytes(v, v.len()));
            }
            m
        }
        _ => return None,
    };
    if rw_flags & RW_HAS_CNAME != 0 {
        let s = c.str()?;
        total = total.saturating_add(string_bytes(s, s.len()));
    }
    Some(total)
}

fn decoded_unless_bytes(c: &mut Cursor<'_>, entities: &[EntitySlot]) -> Option<usize> {
    let n = c.varint()?;
    let mut total = vec_bytes::<Suppressor>(n);
    for _ in 0..n {
        let mask = c.u8()?;
        if mask & SUPP_DNSTYPE != 0 {
            total = total.saturating_add(decoded_dnstype_bytes(c)?);
        }
        if mask & SUPP_DENYALLOW != 0 {
            total = total.saturating_add(decoded_denyallow_bytes(c)?);
        }
        if mask & SUPP_ENTITIES != 0 {
            total = total.saturating_add(decoded_entities_bytes(c, entities)?);
        }
    }
    Some(total)
}

/// Exact heap bytes that [`decode_rich_rule`] will allocate for one encoded rule (zero heap
/// allocations), so [`super::RichBuilder::from_previous`] can charge the full materialized size
/// before decoding.
pub(super) fn decoded_rich_rule_heap_bytes(bytes: &[u8], entities: &[EntitySlot]) -> Option<usize> {
    let (_, present) = read_header(bytes);
    let mut c = cursor_at_conditions(bytes, present)?;
    let mut total = 0usize;
    if present & BIT_DNSTYPE != 0 {
        total = total.saturating_add(decoded_dnstype_bytes(&mut c)?);
    }
    if present & BIT_CTAG != 0 {
        let p = c.varint()?;
        let r = c.varint()?;
        total = total
            .saturating_add(decoded_str_vec_bytes(&mut c, p)?)
            .saturating_add(decoded_str_vec_bytes(&mut c, r)?);
    }
    if present & BIT_CLIENT != 0 {
        let pn = c.varint()?;
        let pr = c.varint()?;
        let rn = c.varint()?;
        let rr = c.varint()?;
        total = total
            .saturating_add(decoded_str_vec_bytes(&mut c, pn)?)
            .saturating_add(decoded_str_vec_bytes(&mut c, pr)?)
            .saturating_add(decoded_str_vec_bytes(&mut c, rn)?)
            .saturating_add(decoded_str_vec_bytes(&mut c, rr)?);
    }
    if present & BIT_DENYALLOW != 0 {
        total = total.saturating_add(decoded_denyallow_bytes(&mut c)?);
    }
    if present & BIT_ENTITIES != 0 {
        total = total.saturating_add(decoded_entities_bytes(&mut c, entities)?);
    }
    if present & BIT_UNLESS != 0 {
        total = total.saturating_add(decoded_unless_bytes(&mut c, entities)?);
    }
    if present & BIT_DNSREWRITE != 0 {
        total = total.saturating_add(decoded_dnsrewrite_bytes(&mut c)?);
    }
    Some(total)
}

fn decode_dnstype(c: &mut Cursor<'_>) -> Option<DnsTypeCond> {
    let p = c.varint()?;
    let r = c.varint()?;
    let mut permitted = Vec::with_capacity(p);
    for _ in 0..p {
        permitted.push(c.u16()?);
    }
    let mut restricted = Vec::with_capacity(r);
    for _ in 0..r {
        restricted.push(c.u16()?);
    }
    Some(DnsTypeCond {
        permitted,
        restricted,
    })
}

fn decode_str_vec(c: &mut Cursor<'_>, n: usize) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(c.str()?.to_owned());
    }
    Some(out)
}

fn decode_denyallow(c: &mut Cursor<'_>) -> Option<Vec<RuleName>> {
    let n = c.varint()?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(RuleName::parse(c.str()?).ok()?);
    }
    Some(out)
}

fn decode_entities(
    c: &mut Cursor<'_>,
    entities: &[EntitySlot],
    table: Option<&EntityTable>,
) -> Option<Vec<EntityExpansion>> {
    let n = c.varint()?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let slot = c.u16()?;
        if slot == UNLINKED_SLOT {
            out.push(EntityExpansion::unexpanded(c.str()?));
        } else {
            let e = entities.get(usize::from(slot))?;
            if let Some(t) = table
                && let Some(full) = t.get(&e.prefix)
            {
                out.push(full.clone());
            } else {
                out.push(EntityExpansion::from_trie(
                    e.prefix.to_string(),
                    Arc::clone(&e.list),
                ));
            }
        }
    }
    Some(out)
}

pub(super) fn decode_rich_rule(
    bytes: &[u8],
    entities: &[EntitySlot],
    table: Option<&EntityTable>,
) -> Option<RichRule> {
    let (flags, present) = read_header(bytes);
    let hosts_ip = read_hosts_ip(bytes, present);
    let order = read_order(bytes, present);
    let mut c = cursor_at_conditions(bytes, present)?;
    let dnstype = if present & BIT_DNSTYPE != 0 {
        Some(decode_dnstype(&mut c)?)
    } else {
        None
    };
    let ctag = if present & BIT_CTAG != 0 {
        let p = c.varint()?;
        let r = c.varint()?;
        Some(TagCond {
            permitted: decode_str_vec(&mut c, p)?,
            restricted: decode_str_vec(&mut c, r)?,
        })
    } else {
        None
    };
    let client = if present & BIT_CLIENT != 0 {
        let pn = c.varint()?;
        let pr = c.varint()?;
        let rn = c.varint()?;
        let rr = c.varint()?;
        Some(ClientCond {
            permitted: ClientSet {
                names: decode_str_vec(&mut c, pn)?,
                nets: decode_str_vec(&mut c, pr)?,
            },
            restricted: ClientSet {
                names: decode_str_vec(&mut c, rn)?,
                nets: decode_str_vec(&mut c, rr)?,
            },
        })
    } else {
        None
    };
    let denyallow = if present & BIT_DENYALLOW != 0 {
        decode_denyallow(&mut c)?
    } else {
        Vec::new()
    };
    let denyallow_entities = if present & BIT_ENTITIES != 0 {
        decode_entities(&mut c, entities, table)?
    } else {
        Vec::new()
    };
    let unless = if present & BIT_UNLESS != 0 {
        let n = c.varint()?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let mask = c.u8()?;
            let s_dt = if mask & SUPP_DNSTYPE != 0 {
                Some(decode_dnstype(&mut c)?)
            } else {
                None
            };
            let s_da = if mask & SUPP_DENYALLOW != 0 {
                decode_denyallow(&mut c)?
            } else {
                Vec::new()
            };
            let s_ent = if mask & SUPP_ENTITIES != 0 {
                decode_entities(&mut c, entities, table)?
            } else {
                Vec::new()
            };
            out.push(Suppressor {
                dnstype: s_dt,
                denyallow: s_da,
                denyallow_entities: s_ent,
            });
        }
        out
    } else {
        Vec::new()
    };
    let dnsrewrite = if present & BIT_DNSREWRITE != 0 {
        Some(decode_dnsrewrite(&mut c)?)
    } else {
        None
    };
    Some(RichRule {
        flags,
        dnstype,
        client,
        ctag,
        denyallow,
        denyallow_entities,
        dnsrewrite,
        hosts_ip,
        order,
        unless,
    })
}

fn entity_lists_eq(
    ca: &mut Cursor<'_>,
    ea: &[EntitySlot],
    cb: &mut Cursor<'_>,
    eb: &[EntitySlot],
) -> Option<bool> {
    let na = ca.varint()?;
    let nb = cb.varint()?;
    if na != nb {
        return Some(false);
    }
    for _ in 0..na {
        let sa = ca.u16()?;
        let sb = cb.u16()?;
        match (sa == UNLINKED_SLOT, sb == UNLINKED_SLOT) {
            (true, true) => {
                if ca.str()? != cb.str()? {
                    return Some(false);
                }
            }
            (false, false) => {
                let a = ea.get(usize::from(sa))?;
                let b = eb.get(usize::from(sb))?;
                if a.prefix != b.prefix || !(Arc::ptr_eq(&a.list, &b.list) || a.list.trie_eq(&b.list)) {
                    return Some(false);
                }
            }
            _ => return Some(false),
        }
    }
    Some(true)
}

/// Zero-allocation semantic equality between two encoded rules, possibly from different segments.
pub(super) fn rules_eq(a: &[u8], ea: &[EntitySlot], b: &[u8], eb: &[EntitySlot]) -> bool {
    let (fa, pa) = read_header(a);
    let (fb, pb) = read_header(b);
    if fa != fb || pa != pb {
        return false;
    }
    if pa & (BIT_ENTITIES | BIT_UNLESS) == 0 {
        return a == b;
    }
    let (Some(mut ca), Some(mut cb)) = (cursor_at_entities(a, pa), cursor_at_entities(b, pb)) else {
        return false;
    };
    if a.get(..ca.pos) != b.get(..cb.pos) {
        return false;
    }
    if pa & BIT_ENTITIES != 0 && !entity_lists_eq(&mut ca, ea, &mut cb, eb).unwrap_or(false) {
        return false;
    }
    if pa & BIT_UNLESS != 0 {
        let (Some(na), Some(nb)) = (ca.varint(), cb.varint()) else {
            return false;
        };
        if na != nb {
            return false;
        }
        for _ in 0..na {
            let (Some(ma), Some(mb)) = (ca.u8(), cb.u8()) else {
                return false;
            };
            if ma != mb {
                return false;
            }
            let sa = ca.pos;
            let sb = cb.pos;
            if skip_supp_pre_entities(&mut ca, ma).is_none() || skip_supp_pre_entities(&mut cb, mb).is_none()
            {
                return false;
            }
            if a.get(sa..ca.pos) != b.get(sb..cb.pos) {
                return false;
            }
            if ma & SUPP_ENTITIES != 0 && !entity_lists_eq(&mut ca, ea, &mut cb, eb).unwrap_or(false) {
                return false;
            }
        }
    }
    a.get(ca.pos..) == b.get(cb.pos..)
}

/// Remaps linked entity slots directly in-place with zero temporary allocations when unused
/// entities are pruned from `RichSegment::entities`.
pub(super) fn remap_entity_slots_in_place(
    rule_data: &mut [u8],
    rule_offsets: &[u32],
    rule_count: usize,
    remap: &[u16],
) {
    for i in 0..rule_count {
        let start = if i == 0 {
            0usize
        } else {
            usize::try_from(rule_offsets.get(i.saturating_sub(1)).copied().unwrap_or(0)).unwrap_or(0)
        };
        let end = if i.saturating_add(1) < rule_count {
            usize::try_from(rule_offsets.get(i).copied().unwrap_or(0)).unwrap_or(rule_data.len())
        } else {
            rule_data.len()
        };
        let Some(slice) = rule_data.get_mut(start..end) else {
            continue;
        };
        let (_, present) = read_header(slice);
        if present & (BIT_ENTITIES | BIT_UNLESS) == 0 {
            continue;
        }
        let Some(mut pos) = cursor_at_entities(slice, present).map(|c| c.pos) else {
            continue;
        };
        if present & BIT_ENTITIES != 0 {
            let Some(next) = remap_entity_list_in_place(slice, pos, remap) else {
                continue;
            };
            pos = next;
        }
        if present & BIT_UNLESS != 0 {
            let Some((n, next)) = read_varint_at(slice, pos, slice.len()) else {
                continue;
            };
            pos = next;
            for _ in 0..n {
                let Some(&mask) = slice.get(pos) else {
                    break;
                };
                pos = pos.saturating_add(1);
                let Some(after_conds) = ({
                    let mut c = Cursor { bytes: slice, pos };
                    skip_supp_pre_entities(&mut c, mask).map(|()| c.pos)
                }) else {
                    break;
                };
                pos = after_conds;
                if mask & SUPP_ENTITIES != 0 {
                    let Some(next_pos) = remap_entity_list_in_place(slice, pos, remap) else {
                        break;
                    };
                    pos = next_pos;
                }
            }
        }
    }
}

fn remap_entity_list_in_place(buf: &mut [u8], pos: usize, remap: &[u16]) -> Option<usize> {
    let (n, mut cur) = read_varint_at(buf, pos, buf.len())?;
    for _ in 0..n {
        let slot_bytes: [u8; 2] = buf.get(cur..cur.saturating_add(2))?.try_into().ok()?;
        let slot = u16::from_le_bytes(slot_bytes);
        if slot == UNLINKED_SLOT {
            let (len, str_start) = read_varint_at(buf, cur.saturating_add(2), buf.len())?;
            cur = str_start.checked_add(len)?;
        } else {
            if let Some(&new_slot) = remap.get(usize::from(slot))
                && let Some(dst) = buf.get_mut(cur..cur.saturating_add(2))
            {
                dst.copy_from_slice(&new_slot.to_le_bytes());
            }
            cur = cur.saturating_add(2);
        }
    }
    Some(cur)
}

fn copy_slice_within(buf: &mut [u8], src_start: usize, src_end: usize, dst: usize) -> usize {
    if dst != src_start && src_start < src_end {
        buf.copy_within(src_start..src_end, dst);
    }
    dst.saturating_add(src_end.saturating_sub(src_start))
}

fn relink_suppressors_in_place(
    buf: &mut [u8],
    mut r: usize,
    end: usize,
    mut w: usize,
    entities: &[EntitySlot],
    used: &mut [bool],
) -> (usize, usize, bool) {
    let Some((n, next_r)) = read_varint_at(buf, r, end) else {
        return (r, w, false);
    };
    w = copy_slice_within(buf, r, next_r, w);
    r = next_r;
    let mut had_unexp = false;
    for _ in 0..n {
        let Some(&mask) = buf.get(r) else {
            break;
        };
        if let Some(dst) = buf.get_mut(w) {
            *dst = mask;
        }
        r = r.saturating_add(1);
        w = w.saturating_add(1);
        let Some(after_conds) = ({
            let mut c = Cursor {
                bytes: buf.get(r..end).unwrap_or(&[]),
                pos: 0,
            };
            skip_supp_pre_entities(&mut c, mask).map(|()| r.saturating_add(c.pos))
        }) else {
            break;
        };
        w = copy_slice_within(buf, r, after_conds, w);
        r = after_conds;
        if mask & SUPP_ENTITIES != 0 {
            let (new_r, new_w, unexp) = relink_entity_list_in_place(buf, r, end, w, entities, used);
            r = new_r;
            w = new_w;
            had_unexp |= unexp;
        }
    }
    (r, w, had_unexp)
}

fn relink_one_rule_in_place(
    buf: &mut [u8],
    start: usize,
    end: usize,
    mut w: usize,
    entities: &[EntitySlot],
    used: &mut [bool],
) -> (usize, bool) {
    let Some(slice) = buf.get(start..end) else {
        return (w, false);
    };
    let (flags, present) = read_header(slice);
    if present & (BIT_ENTITIES | BIT_UNLESS) == 0 {
        return (copy_slice_within(buf, start, end, w), false);
    }
    let Some(prefix_end_rel) = cursor_at_entities(slice, present).map(|c| c.pos) else {
        return (copy_slice_within(buf, start, end, w), false);
    };
    let header_at = w;
    let mut new_present = present & !(BIT_UNEXPANDED_OWN | BIT_UNEXPANDED_UNLESS);
    let prefix_end = start.saturating_add(prefix_end_rel);
    w = copy_slice_within(buf, start, prefix_end, w);
    let mut r = prefix_end;
    let mut rule_unlinked = false;
    if present & BIT_ENTITIES != 0 {
        let (new_r, new_w, had_unexp) = relink_entity_list_in_place(buf, r, end, w, entities, used);
        r = new_r;
        w = new_w;
        if had_unexp {
            new_present |= BIT_UNEXPANDED_OWN;
            rule_unlinked = true;
        }
    }
    if present & BIT_UNLESS != 0 {
        let (new_r, new_w, had_unexp) = relink_suppressors_in_place(buf, r, end, w, entities, used);
        r = new_r;
        w = new_w;
        if had_unexp {
            new_present |= BIT_UNEXPANDED_UNLESS;
            rule_unlinked = true;
        }
    }
    w = copy_slice_within(buf, r, end, w);
    if let Some(dst) = buf.get_mut(header_at..header_at.saturating_add(2)) {
        dst.copy_from_slice(&flags.bits().to_le_bytes());
    }
    if let Some(dst) = buf.get_mut(header_at.saturating_add(2)..header_at.saturating_add(HEADER_LEN)) {
        dst.copy_from_slice(&new_present.to_le_bytes());
    }
    (w, rule_unlinked)
}

/// Re-encodes rules whose `"rules"` array appeared before `"entities"` in JSON so inline unlinked
/// entity references resolve against `entities`. Rewrites `rule_data` in place (relinking only
/// replaces `[UNLINKED_SLOT][len][prefix]` with `[slot]`, so each rule stays `<=` its input size).
/// Returns `(unlinked_rules, used_flags)`.
pub(super) fn relink_out_of_order(
    rule_offsets: &mut [u32],
    rule_data: &mut Vec<u8>,
    rule_count: usize,
    entities: &[EntitySlot],
) -> (usize, [bool; MAX_ENTITIES_PER_BUNDLE]) {
    let mut used = [false; MAX_ENTITIES_PER_BUNDLE];
    let mut unlinked = 0usize;
    let orig_len = rule_data.len();
    let mut w = 0usize;
    let mut prev_end = 0usize;
    for i in 0..rule_count {
        let start = prev_end;
        let end = if i.saturating_add(1) < rule_count {
            usize::try_from(rule_offsets.get(i).copied().unwrap_or(0)).unwrap_or(orig_len)
        } else {
            orig_len
        };
        prev_end = end;
        if i > 0
            && let Some(slot) = rule_offsets.get_mut(i.saturating_sub(1))
        {
            *slot = u32::try_from(w).unwrap_or(u32::MAX);
        }
        let (next_w, rule_unlinked) = relink_one_rule_in_place(rule_data, start, end, w, entities, &mut used);
        w = next_w;
        if rule_unlinked {
            unlinked = unlinked.saturating_add(1);
        }
    }
    rule_data.truncate(w);
    (unlinked, used)
}

fn read_varint_at(buf: &[u8], r: usize, end: usize) -> Option<(usize, usize)> {
    let mut c = Cursor {
        bytes: buf.get(r..end)?,
        pos: 0,
    };
    let val = c.varint()?;
    Some((val, r.saturating_add(c.pos)))
}

fn relink_entity_list_in_place(
    buf: &mut [u8],
    mut r: usize,
    end: usize,
    mut w: usize,
    entities: &[EntitySlot],
    used: &mut [bool],
) -> (usize, usize, bool) {
    let Some((n, next_r)) = read_varint_at(buf, r, end) else {
        return (r, w, false);
    };
    if w != r {
        buf.copy_within(r..next_r, w);
    }
    w = w.saturating_add(next_r.saturating_sub(r));
    r = next_r;
    let mut any_unlinked = false;
    for _ in 0..n {
        let entry_start = r;
        let Some(&[lo, hi]) = buf.get(r..r.saturating_add(2)) else {
            break;
        };
        let slot = u16::from_le_bytes([lo, hi]);
        r = r.saturating_add(2);
        if slot == UNLINKED_SLOT {
            let Some((len, str_start)) = read_varint_at(buf, r, end) else {
                break;
            };
            let str_end = str_start.saturating_add(len);
            let Some(prefix_bytes) = buf.get(str_start..str_end) else {
                break;
            };
            r = str_end;
            if let Some(idx) = entities.iter().position(|e| e.prefix.as_bytes() == prefix_bytes) {
                if let Some(u) = used.get_mut(idx) {
                    *u = true;
                }
                let s = u16::try_from(idx).unwrap_or(UNLINKED_SLOT);
                if let Some(dst) = buf.get_mut(w..w.saturating_add(2)) {
                    dst.copy_from_slice(&s.to_le_bytes());
                }
                w = w.saturating_add(2);
            } else {
                any_unlinked = true;
                if w != entry_start {
                    buf.copy_within(entry_start..str_end, w);
                }
                w = w.saturating_add(str_end.saturating_sub(entry_start));
            }
        } else {
            if let Some(u) = used.get_mut(usize::from(slot)) {
                *u = true;
            }
            if w != entry_start {
                buf.copy_within(entry_start..r, w);
            }
            w = w.saturating_add(2);
        }
    }
    (r, w, any_unlinked)
}
