//! The heads' `ram` hints equal what the edge's parts hold (#153 §5.1, §5.5): every part kind of
//! a from-scratch build and of a chain built on it, at boundary sizes (empty, one entry, a
//! capacity step of the overlay table).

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

use common::*;
use picket_bundle::alloc::{Allowance, CHAIN_RUN, Held, KeyLive, RangeLive, key_overlay_bytes, tolerance};
use picket_bundle::compile::{BuildOptions, BuiltBundle, CompileOptions, build, compile_rules};
use picket_bundle::delta::{DeltaInput, DeltaSource};
use picket_bundle::head::{DeltaRef, Head, PATTERNS, RICH};
use picket_bundle::matcher::{Bundle, Cold};
use picket_bundle::reader::{HotShard, IpShard, LoadError};
use picket_rules::Flags;
use picket_rules::compile::Part;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
use picket_rules::matcher::BundlePurpose;

/// Compiles `lines`: adblock rules, and bare CIDR ranges as a plain list holds them (the form
/// that compiles to IP runs).
fn rules(lines: &[String]) -> picket_bundle::compile::Compiled {
    let cidr = |l: &String| l.contains('/') && !l.contains(['|', '$']);
    let (ranges, adblock): (Vec<String>, Vec<String>) = lines.iter().cloned().partition(cidr);
    let mut parsed = parse_rules(&adblock);
    let cfg = ParseConfig::new(
        Format::Plain,
        DomainsAs::Exact,
        picket_api::time::Timestamp::now(),
    );
    parse_lines(ranges.join("\n").as_bytes(), &cfg, |e| parsed.push(e.rule)).unwrap();
    compile_rules(&parsed, &CompileOptions::new(BundlePurpose::Block, Some(psl())))
}

fn names(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("||n{i}.example^")).collect()
}

fn with_extras(base: &[String], extra: &[&str]) -> Vec<String> {
    let mut v = base.to_vec();
    v.extend(extra.iter().map(|s| (*s).to_string()));
    v
}

/// Every part of `b` against the hints of `h`: exactly equal.
fn check(h: &Head, b: &Bundle) {
    for s in b.hot_shards() {
        let r = h.shard(s.number).unwrap();
        assert_eq!(s.memory_usage() as u64, r.ram, "hot shard {}", s.number);
    }
    if let Cold::Loaded(c) = b.cold() {
        for s in c.shards() {
            let r = h.cold_shard(s.number).unwrap();
            assert_eq!(s.memory_usage() as u64, r.ram, "cold shard {}", s.number);
        }
    }
    for s in b.ip_shards() {
        let r = h.ip_shard(s.id).unwrap();
        assert_eq!(s.memory_usage() as u64, r.ram, "ip shard {}", s.id);
    }
    assert_eq!(
        b.patterns().patterns.memory_usage() as u64,
        h.segment_hint(PATTERNS).ram,
        "patterns.bin"
    );
    assert_eq!(
        b.patterns().rich.memory_usage() as u64,
        h.segment_hint(RICH).ram,
        "rich.json"
    );
}

#[test]
fn fresh_builds_match_at_boundary_sizes() {
    let mixed = |k: &str, _f: Flags| {
        if k.contains("cold") { Part::Cold } else { Part::Hot }
    };
    for n in [0usize, 1, 7, 300] {
        let mut lines = names(0..n);
        lines.extend([
            "||cold-a.example^".to_string(),
            "1.2.3.0/24$client=x".to_string(),
            "||1.2.3.4^".to_string(),
            "2001:db8::/32".to_string(),
            "/ads[0-9]+/".to_string(),
        ]);
        let mut o = BuildOptions::new("hints", BundlePurpose::Block);
        o.part_of = Some(&mixed);
        o.max_shard_keys = 128;
        let built = build(&rules(&lines), &o).unwrap();
        let (b, _) = load(&built.head, &built.blobs);
        check(&built.head, &b);
    }
}

#[test]
fn chains_match_after_overwrites_and_deletes() {
    let v1 = names(0..20);
    let b1 = {
        let mut o = BuildOptions::new("hints", BundlePurpose::Block);
        o.max_shard_keys = 1_000_000;
        build(&rules(&with_extras(&v1, &["1.2.3.0/24", "2001:db8::/48"])), &o).unwrap()
    };
    // One entry; then a capacity step of the table (8 slots hold 6 entries; 7 needs 9);
    // overwrites and deletes keep one entry per key.
    let steps: Vec<Vec<String>> = vec![
        with_extras(&v1, &["||new0.example^", "1.2.3.0/24", "2001:db8::/48"]),
        with_extras(
            &names(3..20),
            &[
                "||new0.example^$important",
                "||new1.example^",
                "||new2.example^",
                "||new3.example^",
                "1.2.3.0/25",
                "2001:db8::/49",
            ],
        ),
        with_extras(
            &names(5..20),
            &["||new1.example^", "1.2.3.64/26", "2001:db8::/50"],
        ),
    ];
    let mut prev = b1;
    for (i, lines) in steps.iter().enumerate() {
        let c = rules(lines);
        let (h, store, hot, cold) = incremental(&prev, &c, None, i as u64 + 1);
        let h = Head::from_bytes(&h.to_bytes()).unwrap();
        let (b, _) = load(&h, &store);
        check(&h, &b);
        let built = picket_bundle::compile::BuiltBundle {
            head_blob: picket_bundle::writer::Blob::new(h.to_bytes()),
            head: h,
            blobs: store,
            hot_keys: hot,
            cold_keys: cold,
            // The version's IP runs, for the next diff (no rich rules, so the values match).
            runs: build(&c, &BuildOptions::new("hints", BundlePurpose::Block))
                .unwrap()
                .runs,
            pattern_fates: Vec::new(),
            pruned: 0,
        };
        prev = built;
    }
}

#[test]
fn live_counts_follow_the_reader() {
    let mut k = KeyLive::default();
    k.add_key(b"com.a");
    k.add_key(b"com.a");
    k.add_key(b"com.bb");
    assert_eq!((k.entries(), k.key_bytes()), (2, 11));
    assert_eq!(key_overlay_bytes(0, 0), 0);
    // A delete inside a run leaves its two ends; an upsert over both merges nothing.
    let mut r = RangeLive::default();
    r.add_ops(&[picket_bundle::delta::RangeOp::Upsert {
        first: 10,
        last: 20,
        value: picket_bundle::Value(1),
    }]);
    r.add_ops(&[picket_bundle::delta::RangeOp::Delete { first: 14, last: 15 }]);
    assert_eq!(r.runs(), 3);
    assert!(tolerance(1) >= 4096);
}

/// One IP delta deleting many disjoint runs and upserting one run over them all: its deletes
/// split the staged intervals into that many runs before its upsert merges them into one. The
/// hint covers that mid-delta peak, not just the one run after the delta, and the edge charges
/// it there, so an allowance below it stops the delta mid-way.
#[test]
fn an_ip_merge_is_hinted_and_charged_at_its_mid_delta_peak() {
    use picket_bundle::alloc::{Cost, ip_base_cost, ip_chain_cost, ip_stage_bytes, range_ops_bytes};
    use picket_bundle::ips::{IpShardId, Run};
    use picket_bundle::rich::RichSegment;
    use picket_bundle::writer::{DeltaTarget, ip_base, ip_delta};
    const N: u32 = 5_000;
    for v4 in [true, false] {
        let (shard, start) = if v4 {
            (IpShardId::V4(10), u128::from(u32::from_be_bytes([10, 1, 0, 0])))
        } else {
            (IpShardId::V6, 0x2001_0db8_u128 << 96)
        };
        let addr = |i: u32| start + u128::from(i);
        let v = picket_bundle::Value::flags_only(Flags::B_EXACT);
        let runs: Vec<Run> = (0..N)
            .map(|i| Run {
                first: addr(2 * i),
                last: addr(2 * i),
                value: v,
            })
            .collect();
        let base = ip_base(shard, &runs).unwrap();
        let rich = std::sync::Arc::new(RichSegment::empty());
        let s = IpShard::load("b", "h".into(), &base.blob.id, 0, &base.blob.bytes, rich.clone()).unwrap();
        let whole = Run {
            first: addr(0),
            last: addr(2 * N),
            value: v,
        };
        let d = ip_delta(
            &DeltaTarget {
                bundle: "b",
                base: &base.blob.id,
                seq: 1,
                prev: s.checksum(),
                created_at: "2026-12-05T00:00:00Z",
            },
            shard,
            &runs,
            &[whole],
        )
        .unwrap();
        let listed = DeltaRef {
            seq: 1,
            blake3: d.blob.id.clone(),
            size: d.blob.bytes.len() as u64,
            ops: d.ops,
            raw: d.raw,
        };
        let input = DeltaInput::listed(&d.blob.bytes, &listed);
        // While the delta stages, the edge holds its decoded ops and, at the peak, `N` staged
        // intervals.
        let ops = range_ops_bytes(u64::from(d.ops));
        let staged = ip_stage_bytes(v4, u64::from(N));

        // The hint: one run after the delta, `N` mid-way. The chain's own part (no base to
        // mask it) covers the ops and the staged peak together.
        let mut live = RangeLive::default();
        live.add_delta(input).unwrap();
        assert_eq!(
            (live.runs(), live.most_runs(), live.peak_runs()),
            (1, 1, u64::from(N)),
            "v4 {v4}"
        );
        let chain = ip_chain_cost(Cost::default(), v4, &live);
        assert!(
            ops + staged <= chain.ram + chain.scratch,
            "v4 {v4}: ops {ops} + staged {staged} past the chain's ram {} + scratch {}",
            chain.ram,
            chain.scratch
        );
        let cost = ip_chain_cost(ip_base_cost(&base.blob.bytes).unwrap(), v4, &live);

        // Applied: charged exactly the ops and the staged peak together, within the hint.
        let a = Allowance::unlimited();
        let applied = s.apply_chain([Ok(input)], "h".into(), rich.clone(), &a).unwrap();
        assert_eq!(applied.get(addr(1)), Some((v, false)));
        assert_eq!(applied.memory_usage() as u64, cost.ram);
        assert_eq!(a.peak(), ops + staged, "v4 {v4}");
        let builds = cost.ram - (s.memory_usage() - s.overlay_bytes()) as u64;
        assert!(
            a.peak() <= builds + cost.scratch,
            "v4 {v4}: peak {} past builds {builds} + scratch {}",
            a.peak(),
            cost.scratch
        );

        // Exactly that peak is enough; one byte less is refused at the staged runs mid-delta,
        // never passed.
        s.apply_chain(
            [Ok(input)],
            "h".into(),
            rich.clone(),
            &Allowance::new(ops + staged),
        )
        .unwrap();
        let tight = Allowance::new(ops + staged - 1);
        let e = s.apply_chain([Ok(input)], "h".into(), rich, &tight).unwrap_err();
        assert!(
            matches!(&e, LoadError::Allowance(x) if x.what == "the staged runs"),
            "v4 {v4}: {e}"
        );
        assert!(tight.peak() <= tight.limit());
    }
}

#[test]
fn an_allowance_stops_a_chain_mid_decode() {
    let v1 = names(0..10);
    let mut o = BuildOptions::new("hints", BundlePurpose::Block);
    o.max_shard_keys = 1_000_000;
    let b1 = build(&rules(&v1), &o).unwrap();
    let c2 = rules(&names(0..2000));
    let (h2, store, _, _) = incremental(&b1, &c2, None, 1);
    let (b, _) = load(&b1.head, &b1.blobs);
    let s = &b.hot_shards()[0];
    let r = h2.shard(s.number).unwrap();
    let deltas: Vec<DeltaInput<'_>> = r
        .deltas
        .iter()
        .map(|d| DeltaInput::listed(store[&d.blake3].as_slice(), d))
        .collect();
    let rich = b.patterns().rich.clone();
    let id: std::sync::Arc<str> = "h2".into();
    // Plenty: the chain applies and stays within its hints.
    let a = Allowance::new(64 << 20);
    let ok = s
        .apply_chain(deltas.iter().map(|d| Ok(*d)), id.clone(), rich.clone(), &a)
        .unwrap();
    assert!(ok.memory_usage() as u64 <= r.ram + tolerance(r.ram));
    assert!(a.peak() <= a.limit());
    // What the chain charged (each delta's decoded ops, the staged changes, the rebuild and the
    // new overlay) stays within the head's hints for it.
    assert!(
        a.peak() <= r.ram + r.scratch,
        "peak {} past ram {} + scratch {}",
        a.peak(),
        r.ram,
        r.scratch
    );
    // Far too little: refused while decoding, never past the allowance.
    let small = Allowance::new(8 << 10);
    let e = s
        .apply_chain(deltas.iter().map(|d| Ok(*d)), id, rich, &small)
        .unwrap_err();
    assert!(
        matches!(
            e,
            picket_bundle::reader::LoadError::Allowance(_)
                | picket_bundle::reader::LoadError::Delta(picket_bundle::delta::DeltaError::OverAllowance(_))
        ),
        "{e}"
    );
    assert!(small.peak() <= small.limit());
}

/// The next version of `prev` built as deltas from `lines` (its runs kept for the diff after it).
fn next_version(prev: &BuiltBundle, lines: &[String], seq: u64, max_shard_keys: u64) -> BuiltBundle {
    let c = rules(lines);
    let (h, store, hot, cold) = incremental(prev, &c, None, seq);
    let h = Head::from_bytes(&h.to_bytes()).unwrap();
    let mut o = BuildOptions::new("hints", BundlePurpose::Block);
    o.max_shard_keys = max_shard_keys;
    BuiltBundle {
        head_blob: picket_bundle::writer::Blob::new(h.to_bytes()),
        head: h,
        blobs: store,
        hot_keys: hot,
        cold_keys: cold,
        // No rich rules, so the runs' values match the ones the deltas were diffed from.
        runs: build(&c, &o).unwrap().runs,
        pattern_fates: Vec::new(),
        pruned: 0,
    }
}

/// A delta as the edge holds it in a run (`bundles::load`): its bytes, its listing, and the
/// charge it holds until it is staged.
struct Fetched<'a> {
    bytes: &'a [u8],
    listed: &'a DeltaRef,
    _held: Held,
}

impl DeltaSource for Fetched<'_> {
    fn input(&self) -> DeltaInput<'_> {
        DeltaInput::listed(self.bytes, self.listed)
    }
}

type Run<'a> = Box<dyn Iterator<Item = Result<Fetched<'a>, LoadError>> + 'a>;

/// How the edge holds a chain's files.
#[derive(Clone, Copy, Debug)]
enum Files {
    /// Read one at a time, each charged as it is read.
    OnDisk,
    /// An edge that keeps no files: a run's deltas charged from their fetch until each is staged.
    InMemory,
}

/// Applies `chain` to `start` as the edge's `apply_chain` does: in runs closing once their deltas
/// list `run` decompressed bytes, its files held as `files` says, each run after the first
/// replacing the charge of the overlay the run before built.
fn apply_in_runs<'a, S>(
    start: S,
    chain: &[(&'a [u8], &'a DeltaRef)],
    run: u64,
    files: Files,
    a: &Allowance,
    apply: impl Fn(&S, Run<'a>, &Allowance) -> Result<S, LoadError>,
    overlay: impl Fn(&S) -> usize,
) -> S {
    let mut cur = start;
    let mut rest = chain;
    let mut first = true;
    while !rest.is_empty() {
        let mut listed = 0u64;
        let mut len = 0usize;
        for (_, d) in rest {
            listed += d.raw;
            len += 1;
            if listed >= run {
                break;
            }
        }
        let (now, later) = rest.split_at(len);
        rest = later;
        let deltas: Run<'a> = match files {
            Files::InMemory => {
                let held: Vec<Fetched<'a>> = now
                    .iter()
                    .map(|&(bytes, listed)| Fetched {
                        bytes,
                        listed,
                        _held: a.hold(listed.size.max(1), "a delta in memory").unwrap(),
                    })
                    .collect();
                Box::new(held.into_iter().map(Ok))
            }
            Files::OnDisk => {
                let a = a.clone();
                let now: Vec<(&'a [u8], &'a DeltaRef)> = now.to_vec();
                Box::new(now.into_iter().map(move |(bytes, listed)| {
                    Ok(Fetched {
                        bytes,
                        listed,
                        _held: a.hold(listed.size.max(1), "a delta file").unwrap(),
                    })
                }))
            }
        };
        let replaced = if first { 0 } else { overlay(&cur) as u64 };
        first = false;
        let next = apply(&cur, deltas, a).unwrap();
        a.refund(replaced);
        cur = next;
    }
    cur
}

/// The deltas of `r`'s chain after `after`, with their bytes.
fn chain_after<'a>(deltas: &'a [DeltaRef], store: &'a Store, after: u64) -> Vec<(&'a [u8], &'a DeltaRef)> {
    deltas
        .iter()
        .filter(|d| d.seq > after)
        .map(|d| (store[&d.blake3].as_slice(), d))
        .collect()
}

/// Every way the edge applies a chain: files on disk in one run, and in memory in one run and in
/// a run per delta.
const MODES: [(Files, u64); 3] = [
    (Files::OnDisk, CHAIN_RUN),
    (Files::InMemory, CHAIN_RUN),
    (Files::InMemory, 1),
];

/// Checks what the edge charges to apply the hot chain of the last of `versions`, built each on
/// the one before from the first, from the first's base and from the shard after the first
/// delta, in every mode: within `builds + scratch + tolerance`, where `builds` is the part's
/// `ram` less the base it shares with the shard it continues.
fn check_hot_chain(versions: &[BuiltBundle], what: &str) {
    let (first, last) = (&versions[0], versions.last().unwrap());
    let (b, _) = load(&first.head, &first.blobs);
    let s0 = b.hot_shards()[0].clone();
    let rich = b.patterns().rich.clone();
    let r = last.head.shard(s0.number).unwrap().clone();
    assert_eq!(r.deltas.len(), versions.len() - 1, "{what}");
    let id: std::sync::Arc<str> = "last".into();
    let apply = |s: &HotShard, run: Run<'_>, a: &Allowance| s.apply_chain(run, id.clone(), rich.clone(), a);
    let s1 = s0
        .apply_chain(
            chain_after(&r.deltas, &last.blobs, 0)
                .into_iter()
                .take(1)
                .map(|(b, d)| Ok(DeltaInput::listed(b, d))),
            "second".into(),
            rich.clone(),
            &Allowance::unlimited(),
        )
        .unwrap();
    for (start, after) in [(&*s0, 0u64), (&s1, 1)] {
        let builds = r.ram - (start.memory_usage() - start.overlay_bytes()) as u64;
        for (files, run) in MODES {
            let a = Allowance::unlimited();
            let chain = chain_after(&r.deltas, &last.blobs, after);
            let s = apply_in_runs(
                start.clone(),
                &chain,
                run,
                files,
                &a,
                apply,
                HotShard::overlay_bytes,
            );
            assert_eq!(s.memory_usage() as u64, r.ram, "{what}");
            assert!(
                a.peak() <= builds + r.scratch + tolerance(r.ram),
                "{what}, after {after}, {files:?} in runs of {run}: peak {} past builds {builds} + \
                 scratch {}",
                a.peak(),
                r.scratch
            );
        }
    }
}

/// #153 §5.3 (review of step 4a): what the edge charges a key chain stays within its hints.
/// - A chain that touches every key of the overlay it continues again, twice: the rebuild sizes
///   its table by the keys it adds, not by every staged key. 1,640 keys take the staged table
///   just past a doubling (4,096 slots), where its bound is tight.
/// - A chain flipping the same few long keys back and forth: a run's files, which an edge that
///   keeps no files holds from their fetch, dwarf the overlay and any one delta.
#[test]
fn key_chains_stay_within_their_hints() {
    let max = 1_000_000u64;
    let mut o = BuildOptions::new("hints", BundlePurpose::Block);
    o.max_shard_keys = max;
    let v1 = build(&rules(&names(0..10)), &o).unwrap();
    let plain = names(0..1640);
    let important: Vec<String> = (0..1640).map(|i| format!("||n{i}.example^$important")).collect();
    let mut versions = vec![v1];
    for (seq, lines) in [&plain, &important, &plain].into_iter().enumerate() {
        let v = next_version(versions.last().unwrap(), lines, seq as u64 + 1, max);
        versions.push(v);
    }
    check_hot_chain(&versions, "touched again");

    let mut x: u64 = 7;
    let mut label = || {
        // Three 16-digit pieces: a 48-byte label (63 at most).
        (0..3)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                format!("{:016x}", x)
            })
            .collect::<String>()
    };
    let long: Vec<String> = (0..10)
        .map(|i| format!("{}.{}.{}.flip{i}.test", label(), label(), label()))
        .collect();
    let flipped = |important: bool| -> Vec<String> {
        long.iter()
            .map(|n| {
                if important {
                    format!("||{n}^$important")
                } else {
                    format!("||{n}^")
                }
            })
            .collect()
    };
    let mut versions = vec![build(&rules(&flipped(false)), &o).unwrap()];
    for seq in 1..=30u64 {
        let v = next_version(versions.last().unwrap(), &flipped(seq % 2 == 1), seq, max);
        versions.push(v);
    }
    check_hot_chain(&versions, "flipped");
}

/// The same for IP chains, IPv4 and IPv6, from a running shard and from a fresh base: runs
/// added, then merged into one, then some added again, so a run's table is bounded by the most
/// runs after any delta, not the last. A fresh base charges its file and its parse first.
#[test]
fn ip_chains_and_bases_stay_within_their_hints() {
    let max = 1_000_000u64;
    let spread = |n: usize, v4: bool| -> Vec<String> {
        (0..n)
            .map(|i| {
                if v4 {
                    format!("10.{}.{}.0/24", i / 100, (i % 100) * 2)
                } else {
                    format!("2001:db8:{:x}::/48", i * 2)
                }
            })
            .collect()
    };
    for v4 in [true, false] {
        let mut o = BuildOptions::new("hints", BundlePurpose::Block);
        o.max_shard_keys = max;
        let v1 = build(&rules(&spread(4, v4)), &o).unwrap();
        let v2 = next_version(&v1, &spread(1200, v4), 1, max);
        let whole = if v4 { "10.0.0.0/8" } else { "2001:db8::/32" };
        let v3 = next_version(&v2, &[whole.to_string()], 2, max);
        let mut again = spread(300, v4);
        again.push(if v4 { "10.200.0.0/16" } else { "2001:db9::/32" }.to_string());
        let v4h = next_version(&v3, &again, 3, max);
        let (b, _) = load(&v1.head, &v1.blobs);
        let s0 = b.ip_shards().next().unwrap().clone();
        let rich = b.patterns().rich.clone();
        let r = v4h.head.ip_shard(s0.id).unwrap().clone();
        assert_eq!(r.deltas.len(), 3, "v4 {v4}");
        let id: std::sync::Arc<str> = "v4".into();
        let apply =
            |s: &IpShard, run: Run<'_>, a: &Allowance| s.apply_chain(run, id.clone(), rich.clone(), a);
        let s1 = s0
            .apply_chain(
                chain_after(&r.deltas, &v4h.blobs, 0)
                    .into_iter()
                    .take(1)
                    .map(|(b, d)| Ok(DeltaInput::listed(b, d))),
                "v2".into(),
                rich.clone(),
                &Allowance::unlimited(),
            )
            .unwrap();
        for (start, after) in [(&*s0, 0u64), (&s1, 1)] {
            let builds = r.ram - (start.memory_usage() - start.overlay_bytes()) as u64;
            for (files, run) in MODES {
                let a = Allowance::unlimited();
                let chain = chain_after(&r.deltas, &v4h.blobs, after);
                let s = apply_in_runs(
                    start.clone(),
                    &chain,
                    run,
                    files,
                    &a,
                    apply,
                    IpShard::overlay_bytes,
                );
                assert_eq!(s.memory_usage() as u64, r.ram);
                assert!(
                    a.peak() <= builds + r.scratch + tolerance(r.ram),
                    "v4 {v4}, after {after}, {files:?} in runs of {run}: peak {} past builds {builds} + \
                     scratch {}",
                    a.peak(),
                    r.scratch
                );
            }
        }
        // A fresh base: its file held while it parses (as the edge's loader holds it), then its
        // chain, within the same allowance.
        let base = &v1.blobs[&r.base];
        for (files, run) in MODES {
            let a = Allowance::unlimited();
            let file = a.hold(base.len() as u64, "ips.bin").unwrap();
            let fresh =
                IpShard::load_within("hints", "v4".into(), &r.base, r.base_seq, base, rich.clone(), &a)
                    .unwrap();
            drop(file);
            let base_ref = v1.head.ip_shard(s0.id).unwrap();
            assert!(
                a.peak() <= base_ref.ram + base_ref.scratch + tolerance(base_ref.ram),
                "v4 {v4}: the base peaks at {} past ram {} + scratch {}",
                a.peak(),
                base_ref.ram,
                base_ref.scratch
            );
            let chain = chain_after(&r.deltas, &v4h.blobs, 0);
            let s = apply_in_runs(fresh, &chain, run, files, &a, apply, IpShard::overlay_bytes);
            assert_eq!(s.memory_usage() as u64, r.ram);
            assert!(
                a.peak() <= r.ram + r.scratch + tolerance(r.ram),
                "v4 {v4}, a fresh base, {files:?} in runs of {run}: peak {} past ram {} + scratch {}",
                a.peak(),
                r.ram,
                r.scratch
            );
        }
    }
}

/// `rich_cost` and `overrides_entry` cover the cold parse peak (raw file + transient scratch above
/// resident RAM) for both modifier-heavy rich rules and PSL-expanded entities, so a tight edge
/// allowance sized from the head hint never fails mid-parse — whether loaded cold or through a
/// warm `EntityCache` (including tight-headroom fallback).
#[test]
fn rich_and_overrides_hints_cover_parse_peak() {
    use picket_bundle::alloc::{Allowance, rich_cost};
    use picket_bundle::overrides::OverridesPart;
    use picket_bundle::rich::{EntityCache, RichSegment};

    let mut lines: Vec<String> = (0..500)
        .map(|i| {
            format!(
                "||ad{i}.example^$dnstype=A|AAAA,client=10.0.{}.0/24,denyallow=safe{i}.example|google.*",
                i % 250
            )
        })
        .collect();
    // Allow rules with rich modifiers + entities also populate `overrides.bin`.
    for i in 0..50 {
        lines.push(format!(
            "@@||allow{i}.example^$dnstype=A|AAAA,denyallow=safe{i}.example|google.*"
        ));
    }
    let compiled = rules(&lines);
    let built = build(&compiled, &BuildOptions::new("rich-peak", BundlePurpose::Block)).unwrap();
    let rich_ref = built.head.segment_hint(RICH);
    let rich_id = built.head.segment(RICH).unwrap();
    let rich_blob = built.blobs.get(rich_id).unwrap();

    let cost = rich_cost(rich_blob).unwrap();
    assert_eq!(cost.ram, rich_ref.ram);
    assert_eq!(cost.scratch, rich_ref.scratch);

    // Cold load at the exact published parse budget: (ram + scratch) - rich_blob.len().
    let parse_budget = usize::try_from((cost.ram + cost.scratch) - rich_blob.len() as u64).unwrap();
    let seg_cold = RichSegment::from_bytes_within(rich_blob, parse_budget).unwrap();
    assert_eq!(seg_cold.memory_usage() as u64, cost.ram);
    assert!(
        cost.scratch >= rich_blob.len() as u64,
        "scratch {} must at least hold the file {}",
        cost.scratch,
        rich_blob.len()
    );

    // Warm EntityCache load at the exact same published parse budget (first warms the cache,
    // second hits the raw-section cache and must succeed even under exact tight limits).
    let cache = EntityCache::new();
    let seg_w1 = RichSegment::from_bytes_within_cached(rich_blob, parse_budget, Some(&cache)).unwrap();
    let seg_w2 = RichSegment::from_bytes_within_cached(rich_blob, parse_budget, Some(&cache)).unwrap();
    assert_eq!(seg_w1.memory_usage() as u64, cost.ram);
    assert_eq!(seg_w2.memory_usage() as u64, cost.ram);
    // Even under a tighter limit that forces the warm raw-section path to fall back from the
    // slice-copy optimization to copy-free `from_reader`, it still succeeds.
    let seg_tight_warm =
        RichSegment::from_bytes_within_cached(rich_blob, seg_w1.memory_usage() + 64 * 1024, Some(&cache))
            .unwrap();
    assert_eq!(seg_tight_warm.memory_usage(), seg_w1.memory_usage());
    // Deduplicating allocations across two segments sharing cached entity tries counts each shared
    // trie once instead of twice.
    let mut seen = std::collections::HashMap::new();
    seg_w1.allocations(&mut seen);
    let one_total: usize = seen.values().sum();
    assert_eq!(one_total, seg_w1.memory_usage());
    seg_w2.allocations(&mut seen);
    let two_total: usize = seen.values().sum();
    assert!(
        two_total < seg_w1.memory_usage() + seg_w2.memory_usage(),
        "shared entity tries must count once across segments: two={two_total}, sum={}",
        seg_w1.memory_usage() + seg_w2.memory_usage()
    );

    // Same cold + warm check for `overrides.bin` carrying allow rich rules + PSL entities.
    let ov_entry = built.head.overrides.as_ref().unwrap();
    let ov_blob = built.blobs.get(&ov_entry.blob).unwrap();
    for use_cache in [false, true] {
        let a = Allowance::new(ov_entry.ram + ov_entry.scratch);
        let file_hold = a.hold(ov_blob.len() as u64, "overrides.bin").unwrap();
        let part = OverridesPart::load_within_cached(
            "rich-peak".into(),
            ov_entry,
            ov_blob,
            built.head.hash_seed,
            &a,
            use_cache.then_some(&cache),
        )
        .unwrap();
        drop(file_hold);
        assert_eq!(part.memory_usage() as u64, ov_entry.ram);
        assert!(a.peak() <= ov_entry.ram + ov_entry.scratch);
    }
}
