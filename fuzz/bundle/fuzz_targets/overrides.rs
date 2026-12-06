//! overrides.bin (#153 §6.6) as an edge's activation layer reads it: arbitrary bytes under their
//! own blob id and hash seed (so the reader gets past both checks), within a small allowance set
//! by the input's first two bytes. Nothing panics, nothing past the allowance stays charged, and
//! whatever loads can add nothing but allows: every key, run and pattern carries only allow bits,
//! and every rich rule is allow-kind (no block bit, no answer) with every entity it and its
//! `unless` suppressors name carried by the file. A file holds to its own measured claims
//! (`pattern_cost`, `entities`, size) and is refused under any other.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use picket_bundle::alloc::Allowance;
use picket_bundle::overrides::{OverridesPart, OverridesRef};
use picket_bundle::value::Value;
use picket_rules::Flags;

/// The bits a key, run or pattern of the layer may carry.
const ALLOW_BITS: Flags = Flags(Flags::ALL_ALLOW.bits() | Flags::HAS_RICH.bits());

fn allow_only(v: u64) {
    let v = Value(v);
    assert!(ALLOW_BITS.contains(v.flags()), "{v:?}");
    assert!(!v.levels().is_empty() || v.rich_idx().is_some(), "{v:?}");
}

fuzz_target!(|data: &[u8]| {
    let Some((limit, file)) = data.split_first_chunk::<2>() else {
        return;
    };
    if file.len() > 4 << 20 {
        return;
    }
    // At most 4 MiB: small enough that most inputs meet the allowance while they load.
    let limit = u64::from(u16::from_le_bytes(*limit)) * 64;
    let seed = file
        .get(12..20)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes);
    let id = picket_bundle::bytes::object_id(file);
    let allowance = Allowance::new(limit);
    let parsed = OverridesPart::parse_within(Arc::from("fuzz"), &id, file, seed, &allowance);
    assert!(allowance.used() <= limit);
    let Ok(p) = parsed else {
        return;
    };
    assert_eq!(
        allowance.used(),
        p.memory_usage() as u64,
        "what it holds stays charged"
    );
    for (_, v) in p.keys() {
        allow_only(v.0);
    }
    let (v4, v6) = p.runs();
    for &(_, _, v) in v4 {
        allow_only(v);
    }
    for &(_, _, v) in v6 {
        allow_only(v);
    }
    let rich = p.rich();
    assert_eq!(rich.unlinked(), 0);
    for i in 0..rich.rule_count() {
        let Some(r) = rich.rule(i as u32) else {
            continue;
        };
        assert!(r.is_allow_rule(), "{r:?}");
        assert!(!r.flags().intersects(Flags::ALL_BLOCK), "{r:?}");
        assert!(!r.has_dnsrewrite() && !r.has_hosts_ip(), "{r:?}");
        assert!(!r.has_unexpanded_entity(), "{r:?}");
    }
    let patterns = p.patterns();
    for i in 0..patterns.len() {
        if let Some(pat) = patterns.get(i as u32) {
            assert!(ALLOW_BITS.contains(pat.flags()), "{pat:?}");
        }
    }
    let _ = p.get(b"example.a");
    let _ = p.get_ip(std::net::Ipv4Addr::new(192, 0, 2, 1).into());
    // Its own claims hold; any other is refused.
    let entry = OverridesRef {
        blob: id,
        size: file.len() as u64,
        ram: p.memory_usage() as u64,
        scratch: 0,
        pattern_cost: p.pattern_cost(),
        entities: p.entities(),
    };
    let load = |e: &OverridesRef| {
        OverridesPart::load_within(Arc::from("fuzz"), e, file, seed, &Allowance::unlimited())
    };
    assert!(load(&entry).is_ok(), "its own claims");
    let mut other = entry.clone();
    other.pattern_cost = other.pattern_cost.wrapping_add(1);
    assert!(load(&other).is_err(), "another pattern cost");
    let mut other = entry;
    other.entities = other.entities.wrapping_add(1);
    assert!(load(&other).is_err(), "another entity count");
});
