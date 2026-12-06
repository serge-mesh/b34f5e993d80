//! `overrides.bin`, `answers_digest`, `has_answers` and the activation layer (#153 §3.2, §6.6).
//!
//! The file holds a head's allow items and nothing else; a block-only edit leaves it, the digest
//! and every answer rule's order key unchanged (rewrites that can overlap too); the digest moves
//! with any answer change; `has_answers` is true on a block head holding any answer item; the
//! reader refuses what could add more than an allow, an unlinked entity included. A layer of the
//! participating heads' overrides keeps an exception deciding while the part holding it swaps.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::sync::Arc;

use common::*;
use picket_api::logs::BundleVersion;
use picket_bundle::alloc::Allowance;
use picket_bundle::compile::{BuildOptions, BuiltBundle, CompileOptions, build, compile_rules};
use picket_bundle::head::{DOMAINS_BF8, DOMAINS_FST, Manifest, RICH};
use picket_bundle::matcher::{Bundle, PartId};
use picket_bundle::overrides::{OverridesPart, layer_fits};
use picket_bundle::reader::{HotBaseBlobs, HotShard, LoadError, load_rich};
use picket_rules::Flags;
use picket_rules::compile::Part;
use picket_rules::matcher::{BundlePurpose, Outcome};
use picket_rules::psl::PublicSuffixList;

/// Rules from adblock lines, and from plain-list lines (IP ranges, as a plain feed gives them).
fn rules_of(lines: &[&str]) -> Vec<picket_rules::Rule> {
    let (plain, adblock): (Vec<&str>, Vec<&str>) = lines.iter().partition(|l| l.starts_with("plain:"));
    let mut out = parse_rules(&adblock.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let cfg = picket_rules::formats::ParseConfig::new(
        picket_rules::formats::Format::Plain,
        picket_rules::formats::DomainsAs::Exact,
        picket_api::time::Timestamp::now(),
    );
    let text: Vec<&str> = plain.iter().map(|l| l.trim_start_matches("plain:")).collect();
    picket_rules::formats::parse_lines(text.join("\n").as_bytes(), &cfg, |e| out.push(e.rule)).unwrap();
    out
}

fn built_with(
    lines: &[&str],
    purpose: BundlePurpose,
    psl: Option<&PublicSuffixList>,
    part_of: Option<PartOf<'_>>,
) -> BuiltBundle {
    let rules = rules_of(lines);
    let c = compile_rules(&rules, &CompileOptions::new(purpose, psl));
    let mut o = BuildOptions::new("ovr", purpose);
    o.part_of = part_of;
    build(&c, &o).unwrap()
}

fn built(lines: &[&str]) -> BuiltBundle {
    built_with(lines, BundlePurpose::Block, Some(psl()), None)
}

fn id(b: &BuiltBundle) -> Arc<str> {
    b.head_blob.id.as_str().into()
}

fn overrides(b: &BuiltBundle) -> Result<OverridesPart, LoadError> {
    let o = b.head.overrides.as_ref().unwrap();
    OverridesPart::load_within(
        id(b),
        o,
        &b.blobs[&o.blob],
        b.head.hash_seed,
        &Allowance::unlimited(),
    )
}

fn keys(p: &OverridesPart) -> Vec<String> {
    p.keys()
        .into_iter()
        .map(|(k, v)| format!("{}={:#x}", String::from_utf8(k).unwrap(), v.0))
        .collect()
}

/// The stored order of every rewrite rule, by key.
fn rewrite_orders(lines: &[&str]) -> Vec<(String, String)> {
    let rules = rules_of(lines);
    let c = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, Some(psl())));
    let mut out = Vec::new();
    for (k, v) in &c.keys {
        for r in &v.rich {
            if let Some(o) = r.order {
                out.push((k.clone(), format!("{o:?} {:?}", r.dnsrewrite)));
            }
        }
    }
    for p in &c.patterns {
        if let Some(o) = p.spec.rich.as_ref().and_then(|r| r.order) {
            out.push((p.spec.source.clone(), format!("{o:?}")));
        }
    }
    out.sort();
    out
}

#[test]
fn overrides_hold_only_the_allow_items() {
    let b = built(&[
        "||ads.example^",
        "@@||ok.ads.example^",
        "@@||kid.example^$client=kid",
        "||imp.example^$important",
        "@@||imp.example^$important",
        "@@/^banner7\\./",
        "/^banner[0-9]+\\./",
        "@@||1.2.3.5^",
        "||1.2.3.4^",
        "||rw.example^$dnsrewrite=192.0.2.7",
        "@@||rw.example^$dnsrewrite",
        "192.0.2.10 mapped.example",
    ]);
    let p = overrides(&b).unwrap();
    let k = keys(&p);
    assert_eq!(
        k,
        vec![
            "5.3.2.1=0xc".to_string(),
            "example.ads.ok=0xc".to_string(),
            "example.imp=0xcc".to_string(),
            "example.kid=0x100".to_string(),
        ],
        "allow bits and allow rich rules only: no block, rewrite, `@@…$dnsrewrite` or mapping"
    );
    assert_eq!(p.run_counts(), (1, 0), "one IPv4 allow run");
    assert!(p.get_ip("1.2.3.5".parse().unwrap()).is_some());
    assert!(
        p.get_ip("1.2.3.4".parse().unwrap()).is_none(),
        "a block run isn't an override"
    );
    assert_eq!(p.patterns().len(), 1, "the allow pattern only");
    assert_eq!(p.patterns().get(0).unwrap().source(), "/^banner7\\./");
    assert_eq!(p.rich().rule_count(), 1, "the `$client` exception");
    let o = b.head.overrides.as_ref().unwrap();
    assert_eq!(o.size, b.blobs[&o.blob].len() as u64);
    assert_eq!(o.ram, p.memory_usage() as u64, "the hint is what the part holds");
    assert!(o.pattern_cost > 0 && o.entities == 0);
    assert!(b.head.has_answers);
    // A head without any allow item still has its (empty) overrides, so equal ids mean equal sets.
    let none = built(&["||ads.example^"]);
    let p = overrides(&none).unwrap();
    assert!(p.keys().is_empty() && p.patterns().is_empty() && p.run_counts() == (0, 0));
    assert!(!none.head.has_answers);
}

#[test]
fn a_block_only_edit_leaves_the_overrides_digest_and_order_keys() {
    // Rewrites that can overlap (a subdomain rule, a pattern, two on one key): urlfilter's exact
    // filing orders them, and block lines added above and between them shift its raw seqs.
    let base = vec![
        "@@||ok.ads.example^",
        "||q.example^$dnsrewrite=192.0.2.1",
        "||q.example^$dnsrewrite=NOERROR;CNAME;self.q.example",
        "||sub.q.example^$dnsrewrite=192.0.2.2",
        "/^q[0-9]+\\.example/$dnsrewrite=192.0.2.3",
        "@@||sub.q.example^$dnsrewrite=192.0.2.2",
        "192.0.2.10 mapped.example",
        "||9.9.9.9^$dnsrewrite=NXDOMAIN;;",
        "@@||1.2.3.5^",
        "@@/^banner7\\./",
    ];
    let mut edited = vec![
        "||blk0.example^",
        "/^blkpat[0-9]+\\./",
        "||blk00.example^$important",
    ];
    for (i, l) in base.iter().enumerate() {
        edited.push(l);
        if i % 2 == 0 {
            edited.push(["||blk1.example^", "||q.example^$dnstype=AAAA", "||blk2.example^"][i % 3]);
        }
    }
    // Block ranges that cut the IP allow and answer runs.
    edited.extend([
        "plain:1.2.3.0/24",
        "plain:9.9.9.0/24",
        "||ads.example^",
        "||q.example^",
    ]);
    let a = built(&base);
    let b = built(&edited);
    let (oa, ob) = (
        a.head.overrides.as_ref().unwrap(),
        b.head.overrides.as_ref().unwrap(),
    );
    assert_eq!(oa.blob, ob.blob, "overrides.bin");
    assert_eq!(a.head.answers_digest, b.head.answers_digest, "answers_digest");
    assert_eq!(
        rewrite_orders(&base),
        rewrite_orders(&edited),
        "every stored order key"
    );
    assert!(a.head.has_answers && b.head.has_answers);
    // urlfilter's raw filing does move: the ranks are what keeps the keys.
    let raw = |lines: &[&str]| {
        let rules = rules_of(lines);
        picket_rules::order::urlfilter_order(&rules)
            .into_iter()
            .zip(&rules)
            .filter(|(_, r)| r.is_rewrite())
            .map(|(o, _)| o)
            .collect::<Vec<_>>()
    };
    assert_ne!(raw(&base), raw(&edited), "the edit shifts the raw seqs");
    // The ranges did cut the runs: the edited head holds more of them.
    let runs = |b: &BuiltBundle| b.runs.values().map(Vec::len).sum::<usize>();
    assert!(runs(&b) > runs(&a), "{} runs, then {}", runs(&a), runs(&b));
}

#[test]
fn answer_and_allow_changes_move_what_they_should() {
    let base = [
        "||q.example^$dnsrewrite=192.0.2.1",
        "@@||ok.example^",
        "||ads.example^",
    ];
    let digest = |l: &[&str]| built(l).head.answers_digest;
    let blob = |l: &[&str]| built(l).head.overrides.unwrap().blob;
    let d0 = digest(&base);
    // Answers: a target, an added mapping, an answer exception, an IP rewrite, an order swap.
    assert_ne!(
        d0,
        digest(&[
            "||q.example^$dnsrewrite=192.0.2.9",
            "@@||ok.example^",
            "||ads.example^"
        ])
    );
    assert_ne!(d0, digest(&[base[0], base[1], base[2], "192.0.2.10 m.example"]));
    assert_ne!(
        d0,
        digest(&[base[0], base[1], base[2], "@@||q.example^$dnsrewrite"])
    );
    assert_ne!(
        d0,
        digest(&[base[0], base[1], base[2], "||9.9.9.9^$dnsrewrite=NXDOMAIN;;"])
    );
    let two = [
        "||q.example^$dnsrewrite=192.0.2.1",
        "||q.example^$dnsrewrite=192.0.2.2",
    ];
    assert_ne!(
        digest(&two),
        digest(&[two[1], two[0]]),
        "the order of two rewrites"
    );
    // Allows move the overrides, not the digest.
    let more = [base[0], base[1], base[2], "@@||more.example^"];
    assert_eq!(d0, digest(&more));
    assert_ne!(blob(&base), blob(&more));
    let less = [base[0], base[2]];
    assert_ne!(blob(&base), blob(&less), "a removed allow moves the id too");
}

#[test]
fn has_answers_is_true_on_every_block_head_holding_an_answer() {
    let has = |l: &[&str], purpose: BundlePurpose| built_with(l, purpose, Some(psl()), None).head.has_answers;
    let b = BundlePurpose::Block;
    assert!(!has(&["||ads.example^", "@@||ok.example^"], b));
    assert!(has(&["||rw.example^$dnsrewrite=192.0.2.1"], b));
    assert!(has(&["@@||rw.example^$dnsrewrite"], b), "an answer exception");
    assert!(has(&["192.0.2.10 mapped.example"], b), "a host mapping");
    assert!(
        has(&["||9.9.9.9^$dnsrewrite=NXDOMAIN;;"], b),
        "an IP-literal rewrite"
    );
    assert!(
        has(&["/^rw[0-9]\\./$dnsrewrite=192.0.2.1"], b),
        "a pattern rewrite"
    );
    assert!(
        has(&["||rw.example^$dnsrewrite=192.0.2.1,dnstype=AAAA"], b),
        "a conditional rewrite"
    );
    // Allow and scope heads have none, though their digests are computed.
    let rw = ["||rw.example^$dnsrewrite=192.0.2.1"];
    let allow = built_with(&rw, BundlePurpose::Allow, Some(psl()), None);
    assert!(!allow.head.has_answers && allow.head.overrides.is_none());
    let scope = built_with(&rw, BundlePurpose::LookupScope, Some(psl()), None);
    assert!(!scope.head.has_answers && scope.head.overrides.is_some());
    assert_ne!(
        scope.head.answers_digest,
        built_with(&["||x.example^"], BundlePurpose::LookupScope, Some(psl()), None)
            .head
            .answers_digest
    );
}

#[test]
fn an_unlinked_entity_is_refused() {
    let lines = ["||ads.example^", "@@||x.example^$denyallow=tracker.*"];
    // Without a suffix list the entity isn't expanded: the head's own table lacks it.
    let b = built_with(&lines, BundlePurpose::Block, None, None);
    match overrides(&b) {
        Err(LoadError::Overrides(e)) => assert!(e.contains("entity"), "{e}"),
        other => panic!("an unlinked entity must be refused: {other:?}"),
    }
    // Expanded, the file carries the entity and loads.
    let b = built_with(&lines, BundlePurpose::Block, Some(psl()), None);
    let p = overrides(&b).unwrap();
    assert_eq!(b.head.overrides.as_ref().unwrap().entities, 1);
    assert_eq!(p.rich().unlinked(), 0);
}

/// `overrides.bin` from parts, as the writer lays it out.
fn encode(seed: u64, keys: &[(&str, u64)], v4: &[(u32, u32, u64)], rich: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&picket_bundle::overrides::MAGIC);
    out.extend_from_slice(&picket_bundle::overrides::CODEC.to_le_bytes());
    out.extend_from_slice(&seed.to_le_bytes());
    out.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for (k, v) in keys {
        out.extend_from_slice(&(k.len() as u16).to_le_bytes());
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&(v4.len() as u32).to_le_bytes());
    for (f, l, v) in v4 {
        out.extend_from_slice(&f.to_le_bytes());
        out.extend_from_slice(&l.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(rich.len() as u32).to_le_bytes());
    out.extend_from_slice(rich);
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[test]
fn crafted_files_that_could_add_more_than_an_allow_are_refused() {
    let load = |bytes: &[u8], seed: u64| {
        let id = picket_bundle::bytes::object_id(bytes);
        OverridesPart::parse_within("h".into(), &id, bytes, seed, &Allowance::unlimited())
    };
    let a = Flags::A_EXACT.bits() as u64;
    load(&encode(7, &[("example.a", a)], &[], &[]), 7).unwrap();
    let refused = |bytes: Vec<u8>, seed: u64, why: &str| {
        assert!(
            matches!(load(&bytes, seed), Err(LoadError::Overrides(_))),
            "{why}"
        );
    };
    refused(encode(7, &[("example.a", a)], &[], &[]), 8, "another hash seed");
    refused(
        encode(7, &[("example.a", Flags::B_EXACT.bits() as u64)], &[], &[]),
        7,
        "a block bit",
    );
    refused(
        encode(7, &[("example.a", 0)], &[], &[]),
        7,
        "a value allowing nothing",
    );
    refused(
        encode(7, &[("example.b", a), ("example.a", a)], &[], &[]),
        7,
        "keys out of order",
    );
    refused(encode(7, &[], &[(5, 4, a)], &[]), 7, "a run backwards");
    refused(
        encode(7, &[], &[(1, 1, Flags::IMP_B_EXACT.bits() as u64)], &[]),
        7,
        "an important block run",
    );
    let rich_idx = (Flags::HAS_RICH.bits() as u64) | (3 << 16);
    refused(
        encode(7, &[("example.a", rich_idx)], &[], &[]),
        7,
        "a rich index naming no set",
    );
    // A rich rule that isn't an allow.
    let mut rb = picket_bundle::rich::RichBuilder::new();
    let block = picket_rules::rule::RichRule {
        flags: Flags::B_EXACT,
        ..Default::default()
    };
    let set = rb.set(&[block]);
    let rich = rb.to_bytes().unwrap();
    let v = (Flags::HAS_RICH.bits() as u64) | (u64::from(set) << 16);
    refused(encode(7, &[("example.a", v)], &[], &rich), 7, "a block rich rule");
    // A rich rule mixing allow and block bits: its top level is the block's wherever both apply
    // (`IMP_B` over `A`; `B_EXACT` at the name, where `A_SUBS` doesn't apply).
    for mixed in [
        Flags::A_EXACT.union(Flags::IMP_B_EXACT),
        Flags::A_SUBS.union(Flags::B_EXACT),
        Flags::IMP_A_SUBS.union(Flags::IMP_B_EXACT),
    ] {
        let r = picket_rules::rule::RichRule {
            flags: mixed,
            ..Default::default()
        };
        assert!(!picket_bundle::overrides::is_allow_rule(&r), "{mixed:?}");
        let mut rb = picket_bundle::rich::RichBuilder::new();
        let set = rb.set(&[r]);
        let rich = rb.to_bytes().unwrap();
        let v = (Flags::HAS_RICH.bits() as u64) | (u64::from(set) << 16);
        refused(
            encode(7, &[("example.a", v)], &[], &rich),
            7,
            &format!("a rich rule mixing allow and block bits ({mixed:?})"),
        );
    }
    let mut trailing = encode(7, &[("example.a", a)], &[], &[]);
    trailing.push(0);
    refused(trailing, 7, "trailing bytes");
    let ok = encode(7, &[("example.a", a)], &[], &[]);
    assert!(
        matches!(
            OverridesPart::parse_within("h".into(), &"0".repeat(64), &ok, 7, &Allowance::unlimited()),
            Err(LoadError::Head(_))
        ),
        "a file that isn't its id"
    );
    // Within an allowance: a part past it fails while it loads, the key table charged before it
    // is built.
    let big: Vec<String> = (0..2000).map(|i| format!("example.k{i:05}")).collect();
    let ks: Vec<(&str, u64)> = big.iter().map(|k| (k.as_str(), a)).collect();
    let bytes = encode(7, &ks, &[], &[]);
    let id = picket_bundle::bytes::object_id(&bytes);
    let small = Allowance::new(4096);
    assert!(matches!(
        OverridesPart::parse_within("h".into(), &id, &bytes, 7, &small),
        Err(LoadError::Allowance(_))
    ));
    assert_eq!(
        small.used(),
        0,
        "refused at the key table's charge, before any table is built"
    );
}

/// #153 step 5 review, 9: a file is held to its head entry's claims, which `layer_fits` trusted
/// before anything was fetched.
#[test]
fn a_file_that_isnt_what_its_entry_claims_is_refused() {
    let b = built(&["@@/^banner7\\./", "@@||x.example^$denyallow=tracker.*"]);
    let o = b.head.overrides.clone().unwrap();
    assert!(o.pattern_cost > 0 && o.entities == 1, "{o:?}");
    overrides(&b).unwrap();
    let bytes = &b.blobs[&o.blob];
    let load = |e: &picket_bundle::overrides::OverridesRef| {
        OverridesPart::load_within(id(&b), e, bytes, b.head.hash_seed, &Allowance::unlimited())
    };
    let p = load(&o).unwrap();
    assert_eq!((p.pattern_cost(), p.entities()), (o.pattern_cost, o.entities));
    for (what, e) in [
        ("an understated pattern cost", {
            let mut e = o.clone();
            e.pattern_cost -= 1;
            e
        }),
        ("an understated entity count", {
            let mut e = o.clone();
            e.entities = 0;
            e
        }),
        ("another size", {
            let mut e = o.clone();
            e.size += 1;
            e
        }),
    ] {
        match load(&e) {
            Err(LoadError::Overrides(m)) => assert!(m.contains("claims"), "{what}: {m}"),
            other => panic!("{what}: {other:?}"),
        }
    }
}

/// #153 step 5 review, 2: a block bundle's allow keys and IP runs past the overlay's entry cap
/// (1 Mi) still make a file the reader loads: the step's allowance bounds it, not a cap of its
/// own.
#[test]
fn a_file_past_the_overlay_entry_cap_builds_and_loads() {
    use picket_bundle::ips::IpShardId;
    use picket_bundle::overrides::OverridesBuilder;
    use picket_bundle::value::Value;
    let n: u32 = (1 << 20) + 1;
    let mut ob = OverridesBuilder::new(BundlePurpose::Block, 7, &Default::default());
    let allow = Value::flags_only(Flags::A_EXACT);
    for i in 0..n {
        ob.key(format!("example.k{i:07}").as_bytes(), allow, []);
    }
    // Runs with a gap between each, so none merges with its neighbour.
    for i in 0..n {
        let a = 2 * u128::from(i);
        ob.run(IpShardId::of(true, a), a, a, allow, []);
    }
    let built = ob.finish().expect("a file past the cap is written");
    let (blob, entry) = built.file.expect("a block bundle's file");
    let p = OverridesPart::load_within("h".into(), &entry, &blob.bytes, 7, &Allowance::unlimited())
        .expect("and loads");
    assert_eq!(p.key_count(), n as usize);
    assert_eq!(p.run_counts(), (n as usize, 0));
    assert_eq!(p.memory_usage() as u64, entry.ram);
    assert_eq!(p.get(b"example.k1048576"), Some(allow));
    assert_eq!(p.get(b"example.k0000000"), Some(allow));
    assert_eq!(p.get(b"example.k1048577"), None);
    assert!(p.get_ip(std::net::Ipv4Addr::from(2 * (n - 1)).into()).is_some());
    assert!(p.get_ip(std::net::Ipv4Addr::from(1).into()).is_none());
    // An allowance smaller than the file's tables refuses it while it loads.
    assert!(matches!(
        OverridesPart::load_within("h".into(), &entry, &blob.bytes, 7, &Allowance::new(entry.ram / 2)),
        Err(LoadError::Allowance(_))
    ));
}

#[test]
fn layer_budgets_add_up() {
    let b = built(&["@@/^banner7\\./", "@@||x.example^$denyallow=tracker.*"]);
    let o = b.head.overrides.clone().unwrap();
    layer_fits(&[&o, &o]).unwrap();
    let mut many = o.clone();
    many.entities = 5;
    assert!(
        layer_fits(&[&many, &many]).is_err(),
        "entities past the per-bundle cap"
    );
    let mut costly = o;
    costly.pattern_cost = (picket_bundle::patterns::DEFAULT_BUDGET / 2) as u64;
    assert!(
        layer_fits(&[&costly, &costly]).is_err(),
        "patterns past the admission limit"
    );
}

/// Hot shard `n` of a built head, loaded as that head's part.
fn hot_shard(b: &BuiltBundle, n: u32) -> Arc<HotShard> {
    let s = b.head.shard(n).unwrap();
    let manifest = &b.blobs[&s.base];
    let m = Manifest::from_bytes(manifest).unwrap();
    let rich = load_rich(
        b.head.segment(RICH).unwrap(),
        &b.blobs[b.head.segment(RICH).unwrap()],
    )
    .unwrap();
    Arc::new(
        HotShard::load(
            &b.head.bundle,
            id(b),
            b.head.hash_seed,
            0,
            HotBaseBlobs {
                base_id: &s.base,
                manifest,
                fst: b.blobs[&m.file(DOMAINS_FST).unwrap().blake3].clone(),
                bf8: &b.blobs[&m.file(DOMAINS_BF8).unwrap().blake3],
            },
            rich,
        )
        .unwrap(),
    )
}

fn outcome(b: &Bundle, pages: &picket_bundle::page::MemPages, q: &Query) -> Outcome {
    bundle_decision(b, pages, q).outcome
}

/// The reported case (#153 §3.1, a92d0bd): cold `||parent^` and hot `@@||shop.parent^`, both
/// removed. After the hot swap, the old cold block survives through the union until the settle;
/// the layer of both heads' overrides keeps the exception deciding. The addition direction too.
#[test]
fn the_layer_keeps_an_exception_deciding_while_its_part_swaps() {
    let cold = |k: &str, _: Flags| {
        if k == "example.parent" {
            Part::Cold
        } else {
            Part::Hot
        }
    };
    let with = [
        "||parent.example^",
        "@@||shop.parent.example^",
        "||other.example^",
    ];
    let without = ["||other.example^"];
    let shop = Query::name("shop.parent.example");
    for (from, to) in [(&with[..], &without[..]), (&without[..], &with[..])] {
        let old = built_with(from, BundlePurpose::Block, Some(psl()), Some(&cold));
        let new = built_with(to, BundlePurpose::Block, Some(psl()), Some(&cold));
        let (b0, pages) = load(&old.head, &old.blobs);
        let mut pages = pages;
        for (k, v) in pages_for(&new.head, &new.blobs).files {
            pages.files.insert(k, v);
        }
        assert_ne!(outcome(&b0, &pages, &shop), Outcome::Block);
        let parts = vec![overrides(&old).unwrap(), overrides(&new).unwrap()];
        let step = b0.with_head(&new.head, id(&new)).unwrap();
        // The exposed state: the hot part from one head, the cold block from the other.
        let exposed = |b: &Bundle| -> Bundle {
            if from.len() > to.len() {
                // Removal: the new hot shard (no exception) over the old cold block.
                b.with_hot(
                    &new.head.shard_dir,
                    vec![hot_shard(&new, new.head.shards[0].shard)],
                )
                .unwrap()
            } else {
                // Addition: the new cold block (upserted first) under the old hot part.
                let (nb, _) = load(&new.head, &new.blobs);
                b.with_cold(nb.cold().clone())
            }
        };
        let bare = exposed(&step);
        assert_eq!(
            outcome(&bare, &pages, &shop),
            Outcome::Block,
            "without a layer the bug shows"
        );
        let layered = exposed(&step.with_overrides(parts.clone()).unwrap());
        let d = bundle_decision(&layered, &pages, &shop);
        assert_eq!(
            d.outcome,
            Outcome::Exception,
            "with the layer the exception decides"
        );
        assert!(matches!(
            d.reason.as_ref().unwrap().part,
            PartId::Overrides(_) | PartId::Shard(_)
        ));
        assert_eq!(
            outcome(&layered, &pages, &Query::name("parent.example")),
            Outcome::Block
        );
        assert_eq!(
            outcome(&layered, &pages, &Query::name("other.example")),
            Outcome::Block
        );
        // `versions` names the heads the layer holds; the config swap drops it.
        match layered.versions() {
            BundleVersion::Parts(p) => assert_eq!(
                p.transition,
                vec![
                    picket_api::ids::short_id(&old.head_blob.id).to_string(),
                    picket_api::ids::short_id(&new.head_blob.id).to_string()
                ]
            ),
            v => panic!("a layered bundle lists its parts: {v:?}"),
        }
        let dropped = layered.without_overrides();
        assert!(dropped.layer().is_empty());
        assert_eq!(outcome(&dropped, &pages, &shop), Outcome::Block);
        // The layer counts in memory_usage, not in overlay_bytes.
        assert!(layered.memory_usage() > dropped.memory_usage());
        assert_eq!(layered.overlay_bytes(), dropped.overlay_bytes());
    }
}

#[test]
fn layer_patterns_runs_and_rich_rules_decide_and_turn_the_fast_path_off() {
    let old = built(&[
        "||192.0.2.8^",
        "||192.0.2.9^",
        "/^banner[0-9]+\\./",
        "||kid.example^",
    ]);
    let new = built(&[
        "||192.0.2.8^",
        "||192.0.2.9^",
        "@@||192.0.2.9^",
        "/^banner[0-9]+\\./",
        "@@/^banner7\\./",
        "||kid.example^",
        "@@||kid.example^$client=kid",
    ]);
    let (b0, pages) = load(&old.head, &old.blobs);
    let ip = Query::ip("192.0.2.9".parse().unwrap());
    let banner = Query::name("banner7.example.net");
    let mut kid = Query::name("kid.example");
    kid.client_name = Some("kid".into());
    let step = b0.with_head(&new.head, id(&new)).unwrap();
    for q in [&ip, &banner, &kid] {
        assert_eq!(
            outcome(&step, &pages, q),
            Outcome::Block,
            "{q:?} before the layer"
        );
    }
    let layered = step.with_overrides(vec![overrides(&new).unwrap()]).unwrap();
    for q in [&ip, &banner, &kid] {
        let d = bundle_decision(&layered, &pages, q);
        assert_eq!(d.outcome, Outcome::Exception, "{q:?} under the layer");
        assert_eq!(d.reason.as_ref().unwrap().part, PartId::Overrides(0));
    }
    // A set hit no longer blocks at once: the layer's allow beats it.
    assert_eq!(
        outcome(&layered, &pages, &Query::ip("192.0.2.8".parse().unwrap())),
        Outcome::Block
    );
    // The reason's key reads the layer part's pattern.
    let d = bundle_decision(&layered, &pages, &banner);
    let labels: Vec<&[u8]> = vec![b"banner7", b"example", b"net"];
    assert_eq!(d.reason.unwrap().key_text(&layered, &labels), "/^banner7\\./");
    // Without the head's record, a part can't join the layer.
    let stranger = built(&["@@||x.example^"]);
    assert!(b0.with_overrides(vec![overrides(&stranger).unwrap()]).is_err());
    // A head the layer holds keeps one part.
    let twice = layered.with_overrides(vec![overrides(&new).unwrap()]).unwrap();
    assert_eq!(twice.layer().len(), 1);
}

/// Phase 1 (#153 §3.5) attaches the layer before the head step: the target's file joins under
/// the target's record, added for it, while the bundle still serves the old head; the head step
/// keeps the layer; taking it back (a revert of phase 1) leaves the bundle as it was, the
/// target's record gone with it.
#[test]
fn phase_one_attaches_the_targets_file_before_the_head_step() {
    let old = built(&["||kid.example^", "||shop.example^", "@@||ok.shop.example^"]);
    let new = built(&["||kid.example^", "@@||ok.kid.example^", "||shop.example^"]);
    let (b0, pages) = load(&old.head, &old.blobs);
    let kid = Query::name("ok.kid.example");
    let shop = Query::name("ok.shop.example");
    assert_eq!(outcome(&b0, &pages, &kid), Outcome::Block);
    // The target's file needs the target's record.
    assert!(b0.with_overrides(vec![overrides(&new).unwrap()]).is_err());
    let layered = b0
        .with_layer_of(
            &new.head,
            id(&new),
            vec![overrides(&old).unwrap(), overrides(&new).unwrap()],
        )
        .unwrap();
    assert_eq!(layered.head(), b0.head(), "the head step hasn't run");
    assert_eq!(layered.layer().len(), 2);
    assert!(layered.head_meta(&id(&new)).is_some());
    assert_eq!(outcome(&layered, &pages, &kid), Outcome::Exception);
    assert_eq!(outcome(&layered, &pages, &shop), Outcome::Exception);
    match layered.versions() {
        BundleVersion::Parts(p) => assert_eq!(p.transition.len(), 2),
        v => panic!("a layered bundle lists its parts: {v:?}"),
    }
    // Recorded once, whichever way it came.
    let again = layered
        .with_layer_of(&new.head, id(&new), vec![overrides(&new).unwrap()])
        .unwrap();
    assert_eq!(again.layer().len(), 2);
    // The head step keeps the layer.
    let stepped = layered.with_head(&new.head, id(&new)).unwrap();
    assert_eq!(stepped.layer().len(), 2);
    assert_eq!(outcome(&stepped, &pages, &shop), Outcome::Exception);
    // Taken back: as it was, the target's record gone with the layer.
    let back = layered.keeping_layer(&[]);
    assert!(back.layer().is_empty());
    assert!(back.head_meta(&id(&new)).is_none());
    assert_eq!(back.versions(), b0.versions());
    assert_eq!(back.memory_usage(), b0.memory_usage());
    assert_eq!(outcome(&back, &pages, &kid), Outcome::Block);
    // No part of the target's file joins: its record isn't kept.
    let old_only = b0
        .with_layer_of(&new.head, id(&new), vec![overrides(&old).unwrap()])
        .unwrap();
    assert!(old_only.head_meta(&id(&new)).is_none());
    // Another bundle's head is refused.
    let c = compile_rules(
        &rules_of(&["@@||x.example^"]),
        &CompileOptions::new(BundlePurpose::Block, Some(psl())),
    );
    let other = build(&c, &BuildOptions::new("other", BundlePurpose::Block)).unwrap();
    assert!(b0.with_layer_of(&other.head, id(&other), Vec::new()).is_err());
}

/// Union mode (#153 §3.5): the retained version counts once beside the one it ran with, every
/// part they share once, and leaving union mode gives back exactly what only it holds.
#[test]
fn a_retained_version_counts_only_what_it_no_longer_shares() {
    let old = built(&["||a.example^", "||b.example^", "@@||ok.b.example^"]);
    let new = built(&["||a.example^", "||c.example^"]);
    let (o, _) = load(&old.head, &old.blobs);
    let (n, _) = load(&new.head, &new.blobs);
    let o = Arc::new(o);
    let union = n.with_previous(Arc::clone(&o));
    assert!(Arc::ptr_eq(union.previous().unwrap(), &o));
    assert_eq!(union.memory_usage(), Bundle::memory_of([&n, &*o]));
    assert_eq!(union.previous_bytes(), union.memory_usage() - n.memory_usage());
    assert_eq!(union.without_previous().memory_usage(), n.memory_usage());
    assert!(union.without_previous().previous().is_none());
    // A retained version holds no retained version of its own.
    let again = n.with_previous(Arc::new(union.clone()));
    assert!(again.previous().unwrap().previous().is_none());
    // The version it retains is what the ladder asks when this one doesn't match.
    let pages = picket_bundle::page::MemPages::default();
    let b = Query::name("b.example");
    assert_eq!(
        bundle_decision(union.previous().unwrap(), &pages, &b).outcome,
        Outcome::Block
    );
    assert_eq!(bundle_decision(&union, &pages, &b).outcome, Outcome::None);
    assert_eq!(n.previous_bytes(), 0);
    assert_eq!(n.transient_bytes(), 0);
    assert_eq!(union.transient_bytes(), union.previous_bytes());
}

#[test]
fn transient_bytes_counts_shared_layer_and_previous_accurately() {
    let old = built(&["||a.example^", "@@||ok.a.example^"]);
    let (base, _) = load(&old.head, &old.blobs);
    let ov = overrides(&old).expect("load overrides");

    let layered = base
        .with_layer_of(&old.head, id(&old), vec![ov])
        .expect("attach layer");
    // Retain `layered` as `previous` on a bundle that also carries the exact same `OverridesPart`
    // in its own layer: removing only one leaves the shared `OverridesPart` live in the other,
    // while removing both at config swap frees it.
    let both = layered.with_previous(Arc::new(layered.clone()));
    let expected = both.memory_usage() - both.without_overrides().without_previous().memory_usage();
    assert!(expected > 0);
    assert_eq!(both.transient_bytes(), expected);
}

#[test]
fn overrides_allocations_sum_matches_memory_usage_and_dedups_entities() {
    use picket_bundle::rich::EntityCache;
    use std::collections::HashMap;

    let b1 = built(&[
        "||block.example^",
        "@@||ok.example^",
        "@@||192.0.2.1^",
        "@@||allow.example^$denyallow=google.*",
    ]);
    let b2 = built(&[
        "||other.example^",
        "@@||ok2.example^",
        "@@||allow2.example^$denyallow=google.*",
    ]);

    let cache = EntityCache::new();
    let o1 = b1.head.overrides.as_ref().expect("b1 overrides");
    let o2 = b2.head.overrides.as_ref().expect("b2 overrides");
    let ov1 = OverridesPart::load_within_cached(
        id(&b1),
        o1,
        &b1.blobs[&o1.blob],
        b1.head.hash_seed,
        &Allowance::unlimited(),
        Some(&cache),
    )
    .expect("load ov1");
    let ov2 = OverridesPart::load_within_cached(
        id(&b2),
        o2,
        &b2.blobs[&o2.blob],
        b2.head.hash_seed,
        &Allowance::unlimited(),
        Some(&cache),
    )
    .expect("load ov2");

    // `OverridesPart::allocations` must account for every byte of `memory_usage()` without
    // pointer-key collision between `Arc<OverridesData>` and its embedded `RichSegment`.
    let mut seen1 = HashMap::new();
    ov1.allocations(&mut seen1);
    assert_eq!(seen1.values().sum::<usize>(), ov1.memory_usage());

    // Two `OverridesPart`s sharing a cached entity trie count that trie once in their union.
    let mut combined = HashMap::new();
    ov1.allocations(&mut combined);
    ov2.allocations(&mut combined);
    let union_bytes: usize = combined.values().sum();
    assert!(
        union_bytes < ov1.memory_usage() + ov2.memory_usage(),
        "shared entity trie must be deduplicated: union {union_bytes}, sum {}",
        ov1.memory_usage() + ov2.memory_usage()
    );
}
