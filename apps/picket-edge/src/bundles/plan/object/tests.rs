//! The whole-object planner on synthetic states (#153 §5.5's 4b items): real bundles built from
//! rules, run as the edge runs them, with targets whose hints are set to the sizes a case needs.

use super::*;
use crate::bundles::plan::taint::{Taint, UnitTrigger};
use picket_api::edge_config::{
    BlockResponse, BlockResponseType, EdgeConfig, LookupAttachment, LookupProviderConfig, LookupTiming,
    Profile,
};
use picket_bundle::compile::{BuildOptions, BuiltBundle, CompileOptions, build, compile_rules, load_bundle};
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};

fn built(name: &str, purpose: BundlePurpose, lines: &[&str]) -> BuiltBundle {
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, jiff::Timestamp::now());
    let mut rules = Vec::new();
    parse_lines(lines.join("\n").as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    let c = compile_rules(&rules, &CompileOptions::new(purpose, None));
    build(&c, &BuildOptions::new(name, purpose)).unwrap()
}

fn block(name: &str, lines: &[&str]) -> BuiltBundle {
    built(name, BundlePurpose::Block, lines)
}

/// A block bundle in shards of `max_keys` keys.
fn sharded(name: &str, lines: &[&str], max_keys: u64) -> BuiltBundle {
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, jiff::Timestamp::now());
    let mut rules = Vec::new();
    parse_lines(lines.join("\n").as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    let c = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, None));
    let mut o = BuildOptions::new(name, BundlePurpose::Block);
    o.max_shard_keys = max_keys;
    build(&c, &o).unwrap()
}

/// Sets every hot shard's hints to `ram` and `scratch` MiB.
fn hinted(mut b: BuiltBundle, ram: u64, scratch: u64) -> BuiltBundle {
    for s in &mut b.head.shards {
        s.ram = ram * MIB;
        s.scratch = scratch * MIB;
    }
    b
}

fn profile(allow: &[&str], block: &[&str]) -> Profile {
    Profile {
        allow: allow.iter().map(|s| (*s).to_owned()).collect(),
        block: block.iter().map(|s| (*s).to_owned()).collect(),
        ..Profile::default()
    }
}

fn policy(profiles: &[(&str, Profile)], budget_mib: u32) -> EdgeConfig {
    let mut c = EdgeConfig {
        profiles: profiles
            .iter()
            .map(|(n, p)| ((*n).to_owned(), p.clone()))
            .collect(),
        ..EdgeConfig::default()
    };
    c.memory.bundle_budget_mib = budget_mib;
    c
}

/// The edge's state: the bundles it runs, the heads it knows, its running config.
#[derive(Default)]
struct World {
    heads: HashMap<String, Head>,
    active: HashMap<Arc<str>, Arc<Bundle>>,
    old: Option<Desired>,
    sets: BTreeMap<String, RunningSet>,
    set_heads: BTreeMap<String, SetHead>,
    outside: u64,
    waitable: u64,
    leftover: bool,
    /// Each step its own batch ([`Start::step_by_step`]).
    step_by_step: bool,
    /// The running config's bundles.
    running: BTreeMap<String, String>,
}

impl World {
    /// Runs `b` whole under its head; returns the head id.
    fn run(&mut self, b: &BuiltBundle) -> String {
        let (bytes, id) = b.head.to_blob();
        let bundle = load_bundle(&bytes, &b.blobs, None, picket_bundle::patterns::DEFAULT_BUDGET).unwrap();
        self.active
            .insert(b.head.bundle.as_str().into(), Arc::new(bundle));
        self.heads.insert(id.clone(), b.head.clone());
        self.running.insert(b.head.bundle.clone(), id.clone());
        id
    }

    /// Knows `b`'s head under the id `id` (a target's hints are edited after it is built).
    fn know(&mut self, b: &BuiltBundle, id: &str) {
        self.heads.insert(id.to_owned(), b.head.clone());
    }

    /// The running config: `policy` with the bundles run so far.
    fn config(&mut self, policy: &EdgeConfig) {
        self.old = Some(Desired {
            policy: Arc::new(policy.clone()),
            bundles: self.running.clone(),
            ..Desired::default()
        });
    }

    fn resident(&self) -> u64 {
        to_u64(Bundle::memory_of(self.active.values().map(|b| &**b))).saturating_add(self.outside)
    }

    fn plan(&self, t: &ActivationTarget) -> ObjectPlan {
        plan_object(&Start {
            target: t,
            old: self.old.as_ref(),
            active: &self.active,
            heads: &self.heads,
            sets: &self.sets,
            set_heads: &self.set_heads,
            cold_ok: false,
            outside: self.outside,
            waitable: self.waitable,
            leftover: self.leftover,
            step_by_step: self.step_by_step,
            split_staged: false,
        })
    }
}

fn target(policy: &EdgeConfig, bundles: &[(&str, &str)]) -> ActivationTarget {
    ActivationTarget {
        object_id: "object".into(),
        config_version: "config".into(),
        config_hash: "config".into(),
        config: Arc::new(Desired {
            policy: Arc::new(policy.clone()),
            bundles: bundles
                .iter()
                .map(|(b, h)| ((*b).to_owned(), (*h).to_owned()))
                .collect(),
            ..Desired::default()
        }),
        config_changed: true,
        from_disk: false,
        attempt_id: None,
        cautious: false,
    }
}

fn kinds(p: &ObjectPlan) -> Vec<(Phase, Option<String>, Option<StepKind>)> {
    p.steps
        .iter()
        .map(|s| (s.phase, s.bundle.as_deref().map(str::to_owned), s.kind.clone()))
        .collect()
}

fn ranges(p: &ObjectPlan) -> Vec<std::ops::Range<usize>> {
    p.batches.iter().map(|b| b.steps.clone()).collect()
}

fn hot_step<'a>(p: &'a ObjectPlan, bundle: &str) -> &'a ObjectStep {
    p.steps
        .iter()
        .find(|s| s.bundle.as_deref() == Some(bundle) && matches!(s.kind, Some(StepKind::Hot(_))))
        .unwrap()
}

/// A routine block update with room to spare: the fast path, one batch publishing only the
/// target, nothing attached; an unchanged bundle does nothing; one no config names is unloaded
/// first; one the target drops stays until the swap; one it adds loads before phase 3.
#[test]
fn a_routine_update_is_one_batch() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^", "||b.test^"]));
    w.run(&block("same", &["||s.test^"]));
    // The running config names `gone` in no profile: dropping it changes no list.
    w.run(&block("gone", &["||g.test^"]));
    let home = policy(&[("home", profile(&[], &["ads", "same"]))], 384);
    w.config(&home);
    w.run(&block("stale", &["||x.test^"]));
    let t = block("ads", &["||a.test^", "||b.test^", "||c.test^"]);
    let t_id = t.head.to_blob().1;
    w.know(&t, &t_id);
    let new = block("new", &["||n.test^"]);
    let new_id = new.head.to_blob().1;
    w.know(&new, &new_id);
    let same_id = w.running["same"].clone();
    let p = w.plan(&target(
        &home,
        &[("ads", &t_id), ("same", &same_id), ("new", &new_id)],
    ));
    assert_eq!(p.outcome, Outcome::Normal);
    assert_eq!(p.modes["ads"], Mode::FastPath);
    assert_eq!(p.modes["same"], Mode::Unchanged);
    assert_eq!(p.modes["new"], Mode::Added);
    assert_eq!(p.modes["gone"], Mode::Dropped);
    assert_eq!(p.modes["stale"], Mode::Evicted);
    assert!(p.tainted.profiles.is_empty(), "{:?}", p.tainted);
    assert!(p.all_at_once);
    assert_eq!(ranges(&p), vec![0..p.steps.len()]);
    assert_eq!(p.batches[0].revert_peak, None, "it holds the staged step");
    assert!(p.layered().is_empty());
    assert!(p.steps.iter().all(|s| s.attaches.is_empty() && s.retains == 0));
    // The bundle no config names leaves first; the dropped one is freed by the swap.
    let stale = to_u64(w.active["stale"].memory_usage());
    let gone = to_u64(w.active["gone"].memory_usage());
    assert_eq!(p.start, w.resident() - stale);
    let staged = p.steps.last().unwrap();
    assert_eq!(staged.phase, Phase::Staged);
    assert!(staged.frees >= gone);
    // The added bundle loads whole, before phase 3.
    let add = p.steps.iter().position(|s| s.phase == Phase::Add).unwrap();
    assert_eq!(p.steps[add].bundle.as_deref(), Some("new"));
    assert_eq!(p.steps[add].kind, Some(StepKind::Whole));
    assert!(add < p.steps.len() - 1);
    assert!(!p.steps.iter().any(|s| s.bundle.as_deref() == Some("same")));
    assert_eq!(p.batches[0].end, p.steady);
}

/// Taint and closure (§3.4): a profile field change taints the profile, which stages its
/// changing ladder bundles and the unit of the provider it attaches before_answer, whose changing
/// scope bundle stages with it. The staged step holds their parts; nothing else does.
#[test]
fn a_tainted_profile_stages_its_bundles_and_its_providers_unit() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    w.run(&built("inc", BundlePurpose::LookupScope, &["||i.test^"]));
    w.run(&block("games", &["||g.test^"]));
    let mut home = profile(&[], &["ads"]);
    home.lookup_providers = vec![LookupAttachment {
        provider: "vp".into(),
        timing: LookupTiming::BeforeAnswer,
        ..Default::default()
    }];
    let mut old = policy(&[("home", home), ("kids", profile(&[], &["games"]))], 384);
    let mut vp = LookupProviderConfig::default();
    vp.settings.scope.include_bundles = vec!["inc".into()];
    old.lookup_providers.insert("vp".into(), vp);
    w.config(&old);
    let mut ids = Vec::new();
    for t in [
        block("ads", &["||a.test^", "||a2.test^"]),
        built("inc", BundlePurpose::LookupScope, &["||i.test^", "||i2.test^"]),
        block("games", &["||g.test^", "||g2.test^"]),
    ] {
        let id = t.head.to_blob().1;
        w.know(&t, &id);
        ids.push((t.head.bundle.clone(), id));
    }
    let mut next = old.clone();
    next.profiles.get_mut("home").unwrap().block_response = BlockResponse {
        kind: BlockResponseType::Nxdomain,
        ..Default::default()
    };
    let bundles: Vec<(&str, &str)> = ids.iter().map(|(b, h)| (b.as_str(), h.as_str())).collect();
    let p = w.plan(&target(&next, &bundles));
    assert_eq!(
        p.tainted.profiles.get("home"),
        Some(&vec![Taint::Field("block_response".into())])
    );
    assert_eq!(
        p.tainted.units.get("vp"),
        Some(&vec![UnitTrigger::Profile("home".into())])
    );
    assert_eq!(
        p.modes["ads"],
        Mode::Staged(vec![StageReason::Profile("home".into())])
    );
    assert_eq!(p.modes["inc"], Mode::Staged(vec![StageReason::Unit("vp".into())]));
    assert_eq!(p.modes["games"], Mode::FastPath);
    // Staged parts are in the staged step alone.
    assert!(
        !p.steps
            .iter()
            .any(|s| s.phase != Phase::Staged && s.bundle.as_deref() == Some("ads"))
    );
    let staged = p.steps.last().unwrap();
    assert!(staged.built.iter().any(|r| &*r.bundle == "ads"));
    assert!(staged.built.iter().any(|r| &*r.bundle == "inc"));
    assert!(staged.undo == Undo::default());
}

/// Rule 6 from head fields alone: a layer whose patterns pass the budget, counted from the
/// target head's `overrides` entry, stages the bundle and taints its profile; nothing is read
/// but heads and the running bundle's own records.
#[test]
fn rule_6_from_head_fields_alone() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^", "@@||b.a.test^", "||anchor.test^"]));
    let home = policy(&[("home", profile(&[], &["ads"]))], 384);
    w.config(&home);
    let mut t = block("ads", &["||a.test^", "||anchor.test^"]);
    t.head.overrides.as_mut().unwrap().pattern_cost = u64::MAX / 4;
    w.know(&t, "t");
    let p = w.plan(&target(&home, &[("ads", "t")]));
    match &p.modes["ads"] {
        Mode::Staged(why) => assert!(
            why.iter()
                .any(|r| matches!(r, StageReason::LayerBudget(w) if w.contains("budget"))),
            "{why:?}"
        ),
        other => panic!("{other:?}"),
    }
    assert!(
        p.tainted.profiles["home"]
            .iter()
            .any(|t| matches!(t, Taint::PatternBudget(b) if b == "ads")),
        "{:?}",
        p.tainted
    );
}

/// Placement purity (§3.2): a target shard map the parts can't reach stages the bundle.
#[test]
fn placement_purity() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    let home = policy(&[("home", profile(&[], &["ads"]))], 384);
    w.config(&home);
    let mut t = block("ads", &["||a.test^", "||c.test^"]);
    let first = t.head.shard_dir[0];
    t.head.shard_dir.push(first);
    w.know(&t, "t");
    let p = w.plan(&target(&home, &[("ads", "t")]));
    match &p.modes["ads"] {
        Mode::Staged(why) => assert!(
            why.iter()
                .any(|r| matches!(r, StageReason::Placement(w) if w.contains("hot directory"))),
            "{why:?}"
        ),
        other => panic!("{other:?}"),
    }
}

/// An exception removed: the layer attaches at phase 1, stays retained, and phase 3 frees it.
#[test]
fn a_layer_attaches_at_phase_1() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^", "@@||b.a.test^", "||anchor.test^"]));
    w.run(&hinted(block("big", &["||big.test^"]), 0, 0));
    let home = policy(&[("home", profile(&[], &["ads", "big"]))], 64);
    w.config(&home);
    let t = block("ads", &["||a.test^", "||anchor.test^"]);
    w.know(&t, "t");
    // A second bundle large enough that everything at once doesn't fit (with the reserve).
    let big = hinted(block("big", &["||big.test^", "||big2.test^"]), 40, 23);
    w.know(&big, "big2");
    let p = w.plan(&target(&home, &[("ads", "t"), ("big", "big2")]));
    assert!(!p.all_at_once, "{p:?}");
    assert_eq!(p.outcome, Outcome::Normal);
    assert!(matches!(p.modes["ads"], Mode::Layer(Layer::Attach(_))));
    assert_eq!(p.layered(), vec!["ads"]);
    let begin = &p.steps[0];
    assert_eq!(begin.phase, Phase::Begin);
    let Mode::Layer(l) = &p.modes["ads"] else {
        unreachable!()
    };
    assert_eq!(begin.builds, l.ram());
    assert_eq!(begin.retains, l.ram());
    assert!(matches!(&begin.attaches[..], [Attachment::Layer { bundle, .. }] if &**bundle == "ads"));
    let staged = p.steps.last().unwrap();
    assert!(staged.drops.contains(&begin.attaches[0]));
    assert_eq!(p.batches[0].steps.start, 0);
}

/// Union mode in tier 1, block bundles in tier 2, and a batch across the boundary; the retained
/// versions stay until phase 3, and undoing a union step costs nothing.
#[test]
fn allow_unions_then_block_bundles() {
    let mut w = World::default();
    w.run(&built("al", BundlePurpose::Allow, &["||ok.test^"]));
    w.run(&block("ads", &["||a.test^"]));
    w.run(&block("big", &["||big.test^"]));
    let home = policy(&[("home", profile(&["al"], &["ads", "big"]))], 64);
    w.config(&home);
    let al = hinted(
        built("al", BundlePurpose::Allow, &["||ok.test^", "||ok2.test^"]),
        1,
        0,
    );
    w.know(&al, "al2");
    let ads = hinted(block("ads", &["||a.test^", "||a2.test^"]), 1, 0);
    w.know(&ads, "ads2");
    let big = hinted(block("big", &["||big.test^", "||big2.test^"]), 38, 23);
    w.know(&big, "big2");
    let p = w.plan(&target(&home, &[("al", "al2"), ("ads", "ads2"), ("big", "big2")]));
    assert_eq!(p.outcome, Outcome::Normal, "{p:?}");
    assert_eq!(p.modes["al"], Mode::Union);
    let phases: Vec<Phase> = p.steps.iter().map(|s| s.phase).collect();
    let t1 = phases.iter().rposition(|p| *p == Phase::Tier1).unwrap();
    let t2 = phases.iter().position(|p| *p == Phase::Tier2).unwrap();
    assert!(t1 < t2, "{:?}", kinds(&p));
    assert!(p.steps[0].attaches.contains(&Attachment::Union("al".into())));
    let union = hot_step(&p, "al");
    assert!(union.retains > 0 && union.frees == 0);
    assert!(union.replaced.iter().all(|r| r.in_memory));
    assert_eq!(union.undo, Undo::default());
    let retained: u64 = p.steps.iter().map(|s| s.retains).sum();
    assert!(p.steps.last().unwrap().frees >= retained);
    // The first batch takes tier 1 and the start of tier 2.
    let first = &p.batches[0];
    assert!(
        first.steps.contains(&t1) && first.steps.contains(&t2),
        "{:?}",
        ranges(&p)
    );
}

/// Three bundles whose parts fit one at a time but not all at once (`a`'s scratch).
/// `b_undo_scratch`: O's `scratch` hint for b's shard, in bytes.
fn three(w: &mut World, b_undo_scratch: Option<u64>) -> ObjectPlan {
    w.run(&block("a", &["||a.test^"]));
    let b = w.run(&block("b", &["||b.test^"]));
    w.run(&block("c", &["||c.test^"]));
    if let Some(s) = b_undo_scratch {
        let o = w.heads.get_mut(&b).unwrap();
        o.shards[0].scratch = s;
    }
    let home = policy(&[("home", profile(&[], &["a", "b", "c"]))], 50);
    w.config(&home);
    let a = hinted(block("a", &["||a.test^", "||a2.test^"]), 10, 25);
    w.know(&a, "a2");
    let b = hinted(block("b", &["||b.test^", "||b2.test^"]), 10, 0);
    w.know(&b, "b2");
    let c = hinted(block("c", &["||c.test^", "||c2.test^"]), 10, 0);
    w.know(&c, "c2");
    w.plan(&target(&home, &[("a", "a2"), ("b", "b2"), ("c", "c2")]))
}

/// Batches by headroom, with the revert peak from O's hints: a larger O scratch narrows a batch,
/// a step whose undo can't fit is taken alone with `revert_headroom`, and an unknown O head can't
/// be costed.
#[test]
fn batches_and_their_revert_peaks() {
    let p = three(&mut World::default(), None);
    assert_eq!(p.outcome, Outcome::Normal, "{p:?}");
    assert!(!p.all_at_once);
    let hot = |p: &ObjectPlan, b: &str| {
        p.steps
            .iter()
            .position(|s| s.bundle.as_deref() == Some(b) && matches!(s.kind, Some(StepKind::Hot(_))))
            .unwrap()
    };
    let batch_of = |p: &ObjectPlan, i: usize| p.batches.iter().position(|b| b.steps.contains(&i)).unwrap();
    // `a` and `b` together, `c` once a's scratch is gone.
    assert_eq!(batch_of(&p, hot(&p, "a")), batch_of(&p, hot(&p, "b")));
    assert_ne!(batch_of(&p, hot(&p, "b")), batch_of(&p, hot(&p, "c")));
    // Undoing b's step rebuilds O's shard from O's hint.
    let ob = hot_step(&p, "b");
    assert_eq!(ob.replaced.len(), 1);
    assert!(!ob.replaced[0].in_memory);
    assert!(ob.undo.ram > 0 && ob.undo.unknown.is_empty());
    // A step joins a batch while both peaks leave the reserve (#261 item 23).
    let reserve = batch::reserve(p.budget);
    for b in &p.batches {
        let joined = if b.steps.len() > 1 { reserve } else { 0 };
        assert!(b.peak.saturating_add(joined) <= p.budget, "{b:?}");
        if let Some(r) = b.revert_peak {
            assert!(r.saturating_add(joined) <= p.budget, "{b:?}");
        }
        assert!(b.revert_headroom.is_none());
    }
    assert!(p.batches.iter().any(|b| b.steps.len() > 1), "{:?}", p.batches);
    // O's scratch for b at 29.5 MiB: undoing b's step fits, but not with the reserve a joining
    // step leaves, so it starts a batch of its own.
    let narrow = three(&mut World::default(), Some(29 * MIB + MIB / 2));
    assert_eq!(narrow.outcome, Outcome::Normal);
    assert_ne!(
        batch_of(&narrow, hot(&narrow, "a")),
        batch_of(&narrow, hot(&narrow, "b"))
    );
    assert!(narrow.revert_headroom().is_empty());
    // At 45 MiB it can't be undone at all: taken alone, with revert_headroom.
    let alone = three(&mut World::default(), Some(45 * MIB));
    let rh = alone.revert_headroom();
    assert_eq!(rh.len(), 1, "{:?}", alone.batches);
    assert_eq!(
        rh[0].step,
        format!("bundle b {}", hot_step(&alone, "b").kind.as_ref().unwrap().part())
    );
    assert!(rh[0].revert > alone.budget);
    let i = hot(&alone, "b");
    assert_eq!(alone.batches[batch_of(&alone, i)].steps, i..i + 1);
    // Its `activation_unstaged` event names the step, both peaks and the headroom.
    let f = crate::bundles::unstaged::revert_headroom("t", rh[0], &alone.batches);
    assert_eq!(f["reason"], "revert_headroom");
    assert_eq!(f["step"], rh[0].step.as_str());
    assert_eq!(
        (
            f["peak_bytes"].as_u64(),
            f["revert_peak_bytes"].as_u64(),
            f["headroom_bytes"].as_u64()
        ),
        (Some(rh[0].forward), Some(rh[0].revert), Some(rh[0].headroom))
    );
    assert_eq!(f["steps"], serde_json::json!([rh[0].step]));
    // Each step its own batch, the same step has it.
    let mut w = World {
        step_by_step: true,
        ..World::default()
    };
    let single = three(&mut w, Some(45 * MIB));
    let srh = single.revert_headroom();
    assert_eq!(srh.len(), 1, "{:?}", single.batches);
    assert_eq!(srh[0].step, rh[0].step);
    // O's head unknown: the undo can't be costed.
    let mut w = World::default();
    three(&mut w, None);
    let b = w.running["b"].clone();
    w.heads.remove(&b);
    let home = w.old.as_ref().unwrap().policy.clone();
    let p = w.plan(&target(&home, &[("a", "a2"), ("b", "b2"), ("c", "c2")]));
    let ob = hot_step(&p, "b");
    assert_eq!(ob.undo.unknown, vec![Arc::<str>::from(b.as_str())]);
    let unknown = p
        .revert_headroom()
        .into_iter()
        .find(|r| r.revert == u64::MAX)
        .unwrap();
    let f = crate::bundles::unstaged::revert_headroom("t", unknown, &p.batches);
    assert!(f["revert_peak_bytes"].is_null(), "not costed: {f:?}");
}

/// O's `rich.json`, freed by the settle once the head step reads another, is rebuilt by its undo,
/// up to what its reader may hold.
#[test]
fn os_rich_json_counts_in_the_settles_undo() {
    let mut w = World::default();
    let o = w.run(&block("ads", &["||a.test^", "||r.test^$dnsrewrite=192.0.2.9"]));
    w.heads.get_mut(&o).unwrap().segment_hints.insert(
        RICH.into(),
        picket_bundle::head::Hint {
            ram: 200 * MIB,
            scratch: 300 * MIB,
        },
    );
    let home = policy(&[("home", profile(&[], &["ads"]))], 384);
    w.config(&home);
    let mut t = block(
        "ads",
        &["||a.test^", "||b.test^", "||r.test^$dnsrewrite=192.0.2.9"],
    );
    t.head.segments.insert(RICH.into(), "another-rich".into());
    w.know(&t, "t");
    let p = w.plan(&target(&home, &[("ads", "t")]));
    // Everything fits at once, so no batch is undone; the settle's undo is still costed.
    let settle = p
        .steps
        .iter()
        .find(|s| s.kind == Some(StepKind::ColdSettle))
        .unwrap();
    let cap = to_u64(picket_bundle::rich::MAX_RICH_MEMORY);
    assert_eq!(settle.undo.ram, cap);
    assert_eq!(settle.undo.scratch, cap);
    assert!(
        settle
            .replaced
            .iter()
            .any(|r| r.part.part == format!("segments/{RICH}"))
    );
}

/// The staged step over the headroom degrades (§3.9): the staged group swaps part by part, with
/// the protections that fit, and the attempt is labelled degraded.
#[test]
fn the_staged_step_over_the_headroom_degrades() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    w.run(&block("ads2", &["||b.test^"]));
    let old = policy(&[("home", profile(&[], &["ads", "ads2"]))], 50);
    w.config(&old);
    let ads = hinted(block("ads", &["||a.test^", "||a2.test^"]), 20, 15);
    w.know(&ads, "ads-t");
    let ads2 = hinted(block("ads2", &["||b.test^", "||b2.test^"]), 20, 0);
    w.know(&ads2, "ads2-t");
    let mut next = old.clone();
    next.profiles.get_mut("home").unwrap().block_response = BlockResponse {
        kind: BlockResponseType::Nxdomain,
        ..Default::default()
    };
    let t = target(&next, &[("ads", "ads-t"), ("ads2", "ads2-t")]);
    // With room, both stage.
    let mut roomy = next.clone();
    roomy.memory.bundle_budget_mib = 384;
    let p = w.plan(&target(&roomy, &[("ads", "ads-t"), ("ads2", "ads2-t")]));
    assert!(matches!(p.modes["ads"], Mode::Staged(_)));
    assert_eq!(p.outcome, Outcome::Normal);
    assert!(crate::bundles::unstaged::headroom("t", &p).is_none());
    // At 50 MiB the staged step (40 MiB of parts and 15 of scratch) doesn't fit; each part does.
    let p = w.plan(&t);
    let Outcome::Degraded(d) = &p.outcome else {
        panic!("{:?}", p.outcome)
    };
    assert_eq!(d.reason, DegradedReason::Headroom);
    assert_eq!(d.split, vec!["ads".to_owned(), "ads2".to_owned()]);
    assert_eq!(d.taint["ads"], vec![StageReason::Profile("home".into())], "{d:?}");
    assert!(d.peak > p.budget && d.headroom < d.peak);
    // Its `activation_unstaged` event: the bundles, the parts their steps swap, why each staged,
    // the staged step's peak and the headroom it had.
    let f = crate::bundles::unstaged::headroom("t", &p).unwrap();
    assert_eq!(f["target"], "t");
    assert_eq!(f["reason"], "headroom");
    assert_eq!(f["bundles"], serde_json::json!(["ads", "ads2"]));
    assert_eq!(f["taint"]["ads"], serde_json::json!(["profile: home"]));
    let parts: Vec<String> = p
        .steps
        .iter()
        .filter(|s| s.phase == Phase::Tier2 && s.bundle.as_deref() == Some("ads"))
        .map(|s| s.kind.as_ref().unwrap().part())
        .collect();
    assert!(!parts.is_empty());
    assert_eq!(f["parts"]["ads"], serde_json::json!(parts));
    assert_eq!(
        (f["peak_bytes"].as_u64(), f["headroom_bytes"].as_u64()),
        (Some(d.peak), Some(d.headroom))
    );
    assert_eq!(f["dropped"], serde_json::json!(d.dropped));
    assert_eq!(p.modes["ads"], Mode::FastPath);
    assert!(
        p.steps
            .iter()
            .any(|s| s.phase == Phase::Tier2 && s.bundle.as_deref() == Some("ads"))
    );
    let staged = p.steps.last().unwrap();
    assert!(staged.built.is_empty(), "{staged:?}");
    assert!(p.batches.len() >= 2);
    // A leftover's attempt is degraded even when it fits.
    w.leftover = true;
    let p = w.plan(&target(&roomy, &[("ads", "ads-t"), ("ads2", "ads2-t")]));
    assert!(matches!(&p.outcome, Outcome::Degraded(d) if d.reason == DegradedReason::AfterDegraded));
    assert!(
        crate::bundles::unstaged::headroom("t", &p).is_none(),
        "its event is after_degraded"
    );
}

/// The degraded split's transitional runtime (§3.9): when a profile's allow list grows, the
/// sequence publishes it by the step after the bundles the target adds load, before any split
/// part swaps, and phase 3 drops it. A list that only shrinks needs none: the running lists
/// already hold everything.
#[test]
fn the_transitional_runtime_follows_the_targets_new_bundles() {
    let phases = |p: &ObjectPlan| -> Vec<(Phase, Option<String>)> {
        let mut v: Vec<(Phase, Option<String>)> = p
            .steps
            .iter()
            .map(|s| (s.phase, s.bundle.as_deref().map(str::to_owned)))
            .collect();
        v.dedup();
        v
    };
    // As in `the_staged_step_over_the_headroom_degrades`: 40 MiB of parts and 15 of scratch
    // don't fit 50 MiB together; each part does.
    let ads = hinted(block("ads", &["||a.test^", "||a2.test^"]), 20, 15);
    let ads2 = hinted(block("ads2", &["||b.test^", "||b2.test^"]), 20, 0);
    let ok = built("ok", BundlePurpose::Allow, &["||n.test^"]);
    // The target allows by `ok`, which it adds: the profile's change stages its block bundles,
    // split at 50 MiB.
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    w.run(&block("ads2", &["||b.test^"]));
    let old = policy(&[("home", profile(&[], &["ads", "ads2"]))], 50);
    w.config(&old);
    w.know(&ads, "ads-t");
    w.know(&ads2, "ads2-t");
    w.know(&ok, "ok-t");
    let next = policy(&[("home", profile(&["ok"], &["ads", "ads2"]))], 50);
    let p = w.plan(&target(
        &next,
        &[("ads", "ads-t"), ("ads2", "ads2-t"), ("ok", "ok-t")],
    ));
    assert!(matches!(&p.outcome, Outcome::Degraded(_)), "{:?}", p.outcome);
    assert_eq!(p.modes["ok"], Mode::Added);
    assert_eq!(
        phases(&p),
        vec![
            // No layer to attach, no union to enter: no phase 1 step.
            (Phase::Add, Some("ok".into())),
            (Phase::Transitional, None),
            (Phase::Tier2, Some("ads".into())),
            (Phase::Tier2, Some("ads2".into())),
            (Phase::Staged, None),
        ]
    );
    let t = p.steps.iter().find(|s| s.phase == Phase::Transitional).unwrap();
    assert_eq!(t.attaches, vec![Attachment::Transitional]);
    assert!(p.steps.last().unwrap().drops.contains(&Attachment::Transitional));
    // The way back: `home`'s list only shrinks (`ok` stays until the swap), so no transitional
    // runtime.
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    w.run(&block("ads2", &["||b.test^"]));
    w.run(&ok);
    w.config(&next);
    w.know(&ads, "ads-t");
    w.know(&ads2, "ads2-t");
    let p = w.plan(&target(&old, &[("ads", "ads-t"), ("ads2", "ads2-t")]));
    assert!(matches!(&p.outcome, Outcome::Degraded(_)), "{:?}", p.outcome);
    assert_eq!(p.modes["ok"], Mode::Dropped);
    assert!(
        p.steps.iter().all(|s| s.phase != Phase::Transitional),
        "{:?}",
        phases(&p)
    );
}

/// A plan over the budget is refused before anything is fetched: the steady state, or one step
/// that can't be split (a whole head). One that fits once readers let go is retried instead.
#[test]
fn a_plan_over_the_budget_is_refused() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    let home = policy(&[("home", profile(&[], &["ads", "new"]))], 50);
    w.config(&home);
    let ads = hinted(block("ads", &["||a.test^", "||a2.test^"]), 60, 0);
    w.know(&ads, "ads-t");
    let p = w.plan(&target(&home, &[("ads", "ads-t")]));
    let Outcome::Refused(r) = &p.outcome else {
        panic!("{:?}", p.outcome)
    };
    assert_eq!(r.step, None);
    assert!(r.reason.contains("once this config is live"), "{}", r.reason);
    assert!(p.batches.is_empty());
    // A bundle the target adds, 20 MiB with 40 MiB of scratch: it fits once loaded, never while
    // it loads.
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    w.config(&home);
    let ads_id = w.running["ads"].clone();
    let mut new = hinted(block("new", &["||n.test^"]), 20, 40);
    for h in new.head.segment_hints.values_mut() {
        h.scratch = 0;
    }
    w.know(&new, "new-t");
    let t = target(&home, &[("ads", &ads_id), ("new", "new-t")]);
    let p = w.plan(&t);
    let Outcome::Refused(r) = &p.outcome else {
        panic!("{:?}", p.outcome)
    };
    assert_eq!(r.step.as_deref(), Some("bundle new head"));
    assert!(r.peak > r.budget);
    assert!(p.batches.is_empty());
    // Readers holding 15 MiB of what would be freed: retried, not refused.
    w.outside = 15 * MIB;
    w.waitable = 15 * MIB;
    let mut tight = home.clone();
    tight.memory.bundle_budget_mib = 65;
    let p = w.plan(&target(&tight, &[("ads", &ads_id), ("new", "new-t")]));
    assert!(
        matches!(&p.outcome, Outcome::Wait { reason, .. } if reason.contains("readers")),
        "{:?}",
        p.outcome
    );
}

/// A replaced verdict directory that only fits once detached is detached before the staged step,
/// which then starts a batch of its own: degraded, lookups going to the provider meanwhile.
#[test]
fn a_replaced_directory_is_detached_before_the_staged_step() {
    let mut w = World::default();
    let ads = w.run(&block("ads", &["||a.test^"]));
    w.sets.insert(
        "vp".into(),
        RunningSet {
            head: "set1".into(),
            index_bytes: 30 * MIB,
            index_id: "idx1".into(),
            overlay_bytes: 0,
        },
    );
    w.outside = 30 * MIB;
    let mut home = policy(&[("home", profile(&[], &["ads"]))], 50);
    home.lookup_providers
        .insert("vp".into(), LookupProviderConfig::default());
    w.config(&home);
    w.old
        .as_mut()
        .unwrap()
        .verdict_sets
        .insert("vp".into(), "set1".into());
    w.set_heads.insert(
        "vp".into(),
        SetHead {
            size: 30 * MIB,
            index_id: "idx2".into(),
        },
    );
    let mut t = target(&home, &[("ads", &ads)]);
    Arc::make_mut(&mut t.config)
        .verdict_sets
        .insert("vp".into(), "set2".into());
    let p = w.plan(&t);
    assert_eq!(p.detach, vec![("vp".to_owned(), "set2".to_owned(), 30 * MIB)]);
    assert!(
        matches!(&p.outcome, Outcome::Degraded(d) if d.dropped.iter().any(|x| x.contains("vp"))),
        "{:?}",
        p.outcome
    );
    assert_eq!(p.tainted.units.get("vp"), Some(&vec![UnitTrigger::Set]));
    let last = p.batches.last().unwrap();
    assert_eq!(last.steps.start, p.steps.len() - 1);
    assert!(last.peak <= p.budget);
}

/// A refusal or a wait names what passes the budget (`activation_failed`'s component): a step's
/// bundle and part; for the steady state, the first changed bundle or directory with which it
/// passes, the config when what stays passes it alone; in the staged step, the directory with
/// which it passes.
#[test]
fn refusals_and_waits_name_what_passes_the_budget() {
    let at = |b: &str, h: &str, part: &str| At::Bundle {
        bundle: b.into(),
        head: h.into(),
        part: part.into(),
    };
    let mut w = World::default();
    let ads_o = w.run(&block("ads", &["||a.test^"]));
    let home = policy(&[("home", profile(&[], &["ads", "new"]))], 50);
    w.config(&home);
    let ads = hinted(block("ads", &["||a.test^", "||a2.test^"]), 60, 0);
    w.know(&ads, "ads-t");
    let p = w.plan(&target(&home, &[("ads", "ads-t")]));
    assert!(
        matches!(&p.outcome, Outcome::Refused(r) if r.step.is_none() && r.at == at("ads", "ads-t", "head")),
        "{:?}",
        p.outcome
    );
    // A budget lowered under what stays as it is.
    let mut none = home.clone();
    none.memory.bundle_budget_mib = 0;
    let p = w.plan(&target(&none, &[("ads", &ads_o)]));
    assert!(
        matches!(&p.outcome, Outcome::Refused(r) if r.step.is_none() && r.at == At::Config),
        "{:?}",
        p.outcome
    );
    // A bundle the target adds, 20 MiB with 40 MiB of scratch: its step.
    let mut new = hinted(block("new", &["||n.test^"]), 20, 40);
    for h in new.head.segment_hints.values_mut() {
        h.scratch = 0;
    }
    w.know(&new, "new-t");
    let p = w.plan(&target(&home, &[("ads", &ads_o), ("new", "new-t")]));
    assert!(
        matches!(&p.outcome, Outcome::Refused(r) if r.at == at("new", "new-t", "head")),
        "{:?}",
        p.outcome
    );

    // A verdict set's 30 MiB directory replaced by one of 60 MiB under 50 MiB: the directory.
    let mut w = World::default();
    let ads = w.run(&block("ads", &["||a.test^"]));
    w.sets.insert(
        "vp".into(),
        RunningSet {
            head: "set1".into(),
            index_bytes: 30 * MIB,
            index_id: "idx1".into(),
            overlay_bytes: 0,
        },
    );
    w.outside = 30 * MIB;
    let mut home = policy(&[("home", profile(&[], &["ads"]))], 50);
    home.lookup_providers
        .insert("vp".into(), LookupProviderConfig::default());
    w.config(&home);
    w.old
        .as_mut()
        .unwrap()
        .verdict_sets
        .insert("vp".into(), "set1".into());
    let mut t = target(&home, &[("ads", &ads)]);
    Arc::make_mut(&mut t.config)
        .verdict_sets
        .insert("vp".into(), "set2".into());
    let set = At::Set {
        provider: "vp".into(),
        head: "set2".into(),
    };
    w.set_heads.insert(
        "vp".into(),
        SetHead {
            size: 60 * MIB,
            index_id: "idx2".into(),
        },
    );
    let p = w.plan(&t);
    assert!(
        matches!(&p.outcome, Outcome::Refused(r) if r.step.is_none() && r.at == set),
        "{:?}",
        p.outcome
    );
    // One of 30 MiB under 70 MiB while readers hold 15 MiB of retired directories: the staged
    // step waits for them, naming the directory.
    w.set_heads.insert(
        "vp".into(),
        SetHead {
            size: 30 * MIB,
            index_id: "idx2".into(),
        },
    );
    w.outside = 45 * MIB;
    w.waitable = 15 * MIB;
    Arc::make_mut(&mut t.config).policy = Arc::new({
        let mut c = home.clone();
        c.memory.bundle_budget_mib = 70;
        c
    });
    let p = w.plan(&t);
    let Outcome::Wait { at, reason } = &p.outcome else {
        panic!("{:?}", p.outcome)
    };
    assert_eq!(*at, set);
    assert!(reason.starts_with("the staged step"), "{reason}");
}

/// The #229 review scenario on the object's plan: a removed provider Q's directory, which the
/// running config holds until the swap, is never waited for; retired directories readers still
/// hold are. A bundle the target adds waits for the retired ones only; with nothing retired it
/// fits beside Q; and retired bytes that aren't enough leave the attempt refused, not retried
/// forever, even where Q's would have been.
#[test]
fn a_removed_providers_directory_is_never_waited_for_before_the_swap() {
    let mut w = World::default();
    let ads = w.run(&block("ads", &["||a.test^"]));
    let running = |head: &str, index_id: &str| RunningSet {
        head: head.into(),
        index_bytes: 8 * MIB,
        index_id: index_id.into(),
        overlay_bytes: 0,
    };
    // P's directory, shared by its new head, and Q's, which the target drops.
    w.sets.insert("p".into(), running("p1", "pidx"));
    w.sets.insert("q".into(), running("q1", "qidx"));
    w.set_heads.insert(
        "p".into(),
        SetHead {
            size: 8 * MIB,
            index_id: "pidx".into(),
        },
    );
    let mut home = policy(&[("home", profile(&[], &["ads", "new"]))], 41);
    for p in ["p", "q"] {
        home.lookup_providers
            .insert(p.into(), LookupProviderConfig::default());
    }
    w.config(&home);
    for (p, h) in [("p", "p1"), ("q", "q1")] {
        w.old.as_mut().unwrap().verdict_sets.insert(p.into(), h.into());
    }
    let mut next = home.clone();
    next.lookup_providers.remove("q");
    let adding = |w: &mut World, mib: u64| {
        let mut new = hinted(block("new", &["||n.test^"]), mib, 0);
        for h in new.head.segment_hints.values_mut() {
            h.scratch = 0;
        }
        let id = format!("new-{mib}");
        w.know(&new, &id);
        let mut t = target(&next, &[("ads", &ads), ("new", &id)]);
        Arc::make_mut(&mut t.config)
            .verdict_sets
            .insert("p".into(), "p2".into());
        w.plan(&t)
    };
    // 24 MiB retired and still read: adding 1 MiB waits for them.
    w.outside = 40 * MIB;
    w.waitable = 24 * MIB;
    let p = adding(&mut w, 1);
    assert!(matches!(&p.outcome, Outcome::Wait { .. }), "{:?}", p.outcome);
    // Nothing retired: it fits beside Q.
    w.outside = 16 * MIB;
    w.waitable = 0;
    let p = adding(&mut w, 1);
    assert_eq!(p.outcome, Outcome::Normal);
    // 8 MiB retired, 25 MiB added: it would fit with Q's 8 MiB gone too, never before the swap.
    w.outside = 24 * MIB;
    w.waitable = 8 * MIB;
    let p = adding(&mut w, 25);
    assert!(
        matches!(&p.outcome, Outcome::Refused(r) if r.step.as_deref() == Some("bundle new head")),
        "{:?}",
        p.outcome
    );
}

/// A bundle a lookup provider's scope excludes, beside its block role (#153 §3.2, §3.3): its
/// layer's exceptions would take names out of the exclusion while its parts swap, so it never
/// takes one. Excluded by the running config, the target or both, it stages for its two roles,
/// and the degraded split puts it in union mode, where the same change without the exclusion
/// attaches a layer.
#[test]
fn an_excluded_bundle_beside_its_block_role_never_takes_a_layer() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^", "@@||x.a.test^", "||anchor.test^"]));
    w.run(&block("ads2", &["||b.test^"]));
    let home = policy(&[("home", profile(&[], &["ads", "ads2"]))], 50);
    let mut excluding = home.clone();
    let mut scope = LookupProviderConfig::default();
    scope.settings.scope.exclude_bundles = vec!["ads".into()];
    excluding.lookup_providers.insert("vp".into(), scope);
    // Its exception removed: a layer of both heads' files would protect the swap.
    let ads = hinted(
        block("ads", &["||a.test^", "||a2.test^", "||anchor.test^"]),
        20,
        15,
    );
    w.know(&ads, "ads-t");
    let ads2 = hinted(block("ads2", &["||b.test^", "||b2.test^"]), 20, 0);
    w.know(&ads2, "ads2-t");
    let bundles = [("ads", "ads-t"), ("ads2", "ads2-t")];
    // The profile's block response changes too, so both stage; at 50 MiB the staged step (40
    // MiB of parts and 15 of scratch) doesn't fit: the degraded split.
    let nxdomain = |c: &EdgeConfig, budget_mib: u32| {
        let mut c = c.clone();
        c.profiles.get_mut("home").unwrap().block_response = BlockResponse {
            kind: BlockResponseType::Nxdomain,
            ..Default::default()
        };
        c.memory.bundle_budget_mib = budget_mib;
        c
    };
    w.config(&home);
    let p = w.plan(&target(&nxdomain(&home, 50), &bundles));
    assert!(matches!(&p.outcome, Outcome::Degraded(_)), "{:?}", p.outcome);
    assert!(
        matches!(p.modes["ads"], Mode::Layer(Layer::Attach(_))),
        "unexcluded, layered: {:?}",
        p.modes["ads"]
    );
    for (old, new) in [(&excluding, &home), (&home, &excluding), (&excluding, &excluding)] {
        w.config(old);
        let p = w.plan(&target(&nxdomain(new, 384), &bundles));
        assert!(
            matches!(&p.modes["ads"], Mode::Staged(why) if why.contains(&StageReason::TwoRoles)),
            "{:?}",
            p.modes["ads"]
        );
        let p = w.plan(&target(&nxdomain(new, 50), &bundles));
        assert!(matches!(&p.outcome, Outcome::Degraded(_)), "{:?}", p.outcome);
        assert_eq!(p.modes["ads"], Mode::Union);
        assert!(!p.layered().contains(&"ads"), "{:?}", p.layered());
        assert!(p.steps[0].attaches.contains(&Attachment::Union("ads".into())));
    }
}

/// The peak of `steps` from `start`, as [`first_over`] counts it.
fn peak_of(start: u64, steps: &[ObjectStep]) -> u64 {
    let mut r = start;
    let mut peak = start;
    for st in steps {
        peak = peak.max(
            r.saturating_add(st.builds)
                .saturating_add(st.scratch)
                .saturating_add(st.margin),
        );
        r = r.saturating_add(st.builds).saturating_sub(st.frees);
    }
    peak
}

/// #261 item 3: the degraded split drops only split bundles' layers. A layer that doesn't fit
/// beside the others is a split bundle's, whatever the name order: a bundle in normal mode, in
/// a profile nothing taints, keeps its layer. (Every layer was dropped, then each added back in
/// name order, so `zz`, in normal mode, lost its layer to `aa`, split, and wasn't listed in the
/// split.)
#[test]
fn the_degraded_split_drops_only_split_bundles_layers() {
    let mut w = World::default();
    w.run(&block("aa", &["||a.test^", "@@||x.a.test^", "||anchor.test^"]));
    w.run(&block("aa2", &["||b.test^"]));
    w.run(&block("zz", &["||z.test^", "@@||x.z.test^", "||zanchor.test^"]));
    let old = policy(
        &[
            ("home", profile(&[], &["aa", "aa2"])),
            ("work", profile(&[], &["zz"])),
        ],
        50,
    );
    w.config(&old);
    // Both lose their exception: a layer each. `home`'s block response changes too, so its
    // bundles stage; at 50 MiB their staged step (40 MiB of parts and 15 of scratch) doesn't
    // fit: the degraded split.
    let aa = hinted(
        block("aa", &["||a.test^", "||a2.test^", "||anchor.test^"]),
        20,
        15,
    );
    w.know(&aa, "aa-t");
    let aa2 = hinted(block("aa2", &["||b.test^", "||b2.test^"]), 20, 0);
    w.know(&aa2, "aa2-t");
    let zz = block("zz", &["||z.test^", "||zanchor.test^"]);
    w.know(&zz, "zz-t");
    let mut next = old.clone();
    next.profiles.get_mut("home").unwrap().block_response = BlockResponse {
        kind: BlockResponseType::Nxdomain,
        ..Default::default()
    };
    let t = target(&next, &[("aa", "aa-t"), ("aa2", "aa2-t"), ("zz", "zz-t")]);
    let p = w.plan(&t);
    let Outcome::Degraded(d) = &p.outcome else {
        panic!("{:?}", p.outcome)
    };
    assert_eq!(d.split, vec!["aa".to_owned(), "aa2".to_owned()]);
    for b in ["aa", "zz"] {
        assert!(
            matches!(p.modes[b], Mode::Layer(Layer::Attach(_))),
            "{b}: {:?}",
            p.modes[b]
        );
    }
    // Resident memory a byte over what the sequence with both layers peaks at: one layer has
    // to go.
    w.outside = p.budget - peak_of(w.resident(), &p.steps) + 1;
    let p = w.plan(&t);
    let Outcome::Degraded(d) = &p.outcome else {
        panic!("{:?}", p.outcome)
    };
    assert!(
        matches!(p.modes["zz"], Mode::Layer(Layer::Attach(_))),
        "in normal mode, it keeps its layer: {:?}",
        p.modes["zz"]
    );
    assert!(
        matches!(p.modes["aa"], Mode::Unprotected(..)),
        "{:?}",
        p.modes["aa"]
    );
    assert_eq!(d.split, vec!["aa".to_owned(), "aa2".to_owned()]);
    assert!(d.dropped.iter().any(|x| x.starts_with("aa:")), "{d:?}");
    assert!(peak_of(w.resident(), &p.steps) <= p.budget);
}

/// #261 item 3: a step over the budget that isn't the staged step splits no staged bundle, as
/// splitting lowers no other step: the degraded re-plan only drops layers then, and a bundle in
/// normal mode whose layer goes is split, listed with why. When that isn't enough, the attempt is
/// refused. (The split was entered for any step over the budget: it split the staged group, and
/// dropped the layer of a bundle in normal mode without listing it.)
#[test]
fn a_step_over_the_budget_besides_the_staged_one_drops_a_layer_listed_or_is_refused() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^", "@@||b.a.test^", "||anchor.test^"]));
    w.run(&hinted(block("big", &["||big.test^"]), 0, 0));
    w.run(&block("st", &["||st.test^"]));
    let old = policy(
        &[
            ("home", profile(&[], &["ads", "big"])),
            ("work", profile(&[], &["st"])),
        ],
        64,
    );
    w.config(&old);
    let t = block("ads", &["||a.test^", "||anchor.test^"]);
    w.know(&t, "t");
    let big = hinted(block("big", &["||big.test^", "||big2.test^"]), 40, 0);
    w.know(&big, "big2");
    let st = block("st", &["||st.test^", "||st2.test^"]);
    w.know(&st, "st-t");
    // `work`'s block response changes: `st` stages.
    let mut next = old.clone();
    next.profiles.get_mut("work").unwrap().block_response = BlockResponse {
        kind: BlockResponseType::Nxdomain,
        ..Default::default()
    };
    let tg = target(&next, &[("ads", "t"), ("big", "big2"), ("st", "st-t")]);
    // Step by step, so the layer is in the sequence (at once attaches none).
    w.step_by_step = true;
    let p = w.plan(&tg);
    assert_eq!(p.outcome, Outcome::Normal, "{p:?}");
    assert!(matches!(p.modes["ads"], Mode::Layer(Layer::Attach(_))));
    assert!(matches!(p.modes["st"], Mode::Staged(_)), "{:?}", p.modes["st"]);
    // A byte short beside the layer: big's step doesn't fit, and does without it.
    w.outside = p.budget - peak_of(w.resident(), &p.steps) + 1;
    let p = w.plan(&tg);
    let Outcome::Degraded(d) = &p.outcome else {
        panic!("{:?} {:?}", p.outcome, p.modes)
    };
    assert_eq!(d.split, vec!["ads".to_owned()], "{d:?}");
    assert!(
        matches!(&d.taint["ads"][..], [StageReason::LayerBudget(_)]),
        "{d:?}"
    );
    assert!(
        matches!(p.modes["ads"], Mode::Unprotected(..)),
        "{:?}",
        p.modes["ads"]
    );
    assert!(
        matches!(p.modes["st"], Mode::Staged(_)),
        "not split: {:?}",
        p.modes["st"]
    );
    assert!(peak_of(w.resident(), &p.steps) <= p.budget);
    // A byte short without the layer too: refused.
    w.outside += p.budget - peak_of(w.resident(), &p.steps) + 1;
    let p = w.plan(&tg);
    let Outcome::Refused(r) = &p.outcome else {
        panic!("{:?} {:?}", p.outcome, p.modes)
    };
    assert!(
        r.step.as_deref().is_some_and(|s| s.starts_with("bundle big")),
        "{r:?}"
    );
    assert!(p.batches.is_empty());
}

/// #261 items 4 and 14: a whole step of a running bundle (a degraded split's `WholeStep`) is
/// costed as the whole head the executor loads beside it (`admit_whole`, at `whole_cost`): every
/// part counts, an unchanged one included, it frees what the bundle runs, and its undo loads the
/// running head whole, its tolerance part by part. (It was costed as the per-part steps, where an
/// unchanged part is free, so the plan admitted what `admit_whole` refused.)
#[test]
fn a_whole_step_of_a_running_bundle_is_costed_whole() {
    let names: Vec<String> = (0..12).map(|i| format!("||n{i}.test^")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut w = World::default();
    let o = w.run(&sharded("ads", &refs, 3));
    let home = policy(&[("home", profile(&[], &["ads"]))], 384);
    w.config(&home);
    let mut more = refs.clone();
    more.push("||n12.test^");
    let t = hinted(sharded("ads", &more, 3), 20, 15);
    w.know(&t, "ads-t");
    let tg = target(&home, &[("ads", "ads-t")]);
    let s = Start {
        target: &tg,
        old: w.old.as_ref(),
        active: &w.active,
        heads: &w.heads,
        sets: &w.sets,
        set_heads: &w.set_heads,
        cold_ok: false,
        outside: 0,
        waitable: 0,
        leftover: false,
        step_by_step: false,
        split_staged: false,
    };
    let cur = &w.active["ads"];
    let item = Item {
        id: "ads".into(),
        head_id: "ads-t".into(),
        head: &t.head,
        cur: Some(&**cur),
        layer: Layer::None,
    };
    let ctx = Ctx {
        s: &s,
        items: vec![item],
    };
    let per_part: u64 = ctx.bundle_steps(&ctx.items[0]).iter().map(|s| s.builds).sum();
    let modes = BTreeMap::from([("ads".to_owned(), Mode::WholeStep(vec![StageReason::Action]))]);
    let seq = sequence(&ctx, &modes, Shape::Degraded);
    let st = seq.iter().find(|s| s.kind == Some(StepKind::Whole)).unwrap();
    let whole = crate::bundles::plan::whole_cost(&t.head, false);
    assert!(per_part < whole.0, "an unchanged part: {per_part} of {}", whole.0);
    assert_eq!((st.builds, st.scratch, st.margin), whole);
    assert_eq!(
        st.frees,
        to_u64(cur.memory_usage()).saturating_sub(to_u64(cur.layer_bytes()))
    );
    assert_eq!(
        (st.undo.ram, st.undo.scratch, st.undo.margin),
        crate::bundles::plan::whole_cost(&w.heads[&o], false)
    );
    assert!(
        matches!(&st.replaced[..], [r] if !r.in_memory && r.part.part == "head"),
        "{:?}",
        st.replaced
    );
}

/// A head that can't be read now is retried; a running bundle the running config names but that
/// isn't loaded stages, and in the degraded split loads whole first.
#[test]
fn unread_heads_wait_and_unloaded_bundles_stage() {
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    let home = policy(&[("home", profile(&[], &["ads", "nl"]))], 384);
    w.config(&home);
    let p = w.plan(&target(&home, &[("ads", "missing")]));
    assert!(matches!(&p.outcome, Outcome::Wait { reason, .. } if reason.contains("ads")));
    w.old.as_mut().unwrap().bundles.insert("nl".into(), "nl-o".into());
    let nl = block("nl", &["||nl.test^"]);
    w.know(&nl, "nl-t");
    let ads = w.running["ads"].clone();
    let p = w.plan(&target(&home, &[("ads", &ads), ("nl", "nl-t")]));
    // It taints the profile with it in a ladder role (rule 4).
    assert_eq!(
        p.modes["nl"],
        Mode::Staged(vec![StageReason::NotLoaded, StageReason::Profile("home".into())])
    );
    assert!(p.tainted.profiles["home"].contains(&Taint::BundleClass("nl".into())));
    let ctx_mode = split_mode_of(&w, &target(&home, &[("ads", &ads), ("nl", "nl-t")]), "nl");
    assert_eq!(ctx_mode, Mode::WholeStep(vec![StageReason::NotLoaded]));
}

fn split_mode_of(w: &World, t: &ActivationTarget, bundle: &str) -> Mode {
    let s = Start {
        target: t,
        old: w.old.as_ref(),
        active: &w.active,
        heads: &w.heads,
        sets: &w.sets,
        set_heads: &w.set_heads,
        cold_ok: false,
        outside: w.outside,
        waitable: w.waitable,
        leftover: w.leftover,
        step_by_step: false,
        split_staged: false,
    };
    let (b, h) = t.config.bundles.get_key_value(bundle).unwrap();
    let item = Item {
        id: b.as_str().into(),
        head_id: h.as_str().into(),
        head: w.heads.head(h).unwrap(),
        cur: w.active.get(b.as_str()).map(|b| &**b),
        layer: Layer::None,
    };
    let ctx = Ctx {
        s: &s,
        items: Vec::new(),
    };
    split_mode(&ctx, &item, &[StageReason::NotLoaded])
}

/// The re-plan after a `wait_freed` deadline, on a planned object: the parts still held push the
/// rest of the batches up, and a step that no longer fits fails the attempt there.
#[test]
fn a_wait_freed_past_its_deadline_replans_the_object() {
    let p = three(&mut World::default(), None);
    assert!(p.batches.len() >= 2);
    let (from, end) = (p.batches[0].steps.end, p.batches[0].end);
    let again = batch::replan(&p, from, end, 0).unwrap();
    assert_eq!(again, p.batches[1..].to_vec());
    let e = batch::replan(&p, from, end + 45 * MIB, 45 * MIB).unwrap_err();
    assert!(e.step.is_some() && e.peak > p.budget, "{e:?}");
}

/// `plan_object()` drives `staged_sets` and `has_staged_work()` for `Counts::planned()`:
/// budget-split multi-batch plans with no staged bundle or verdict-directory change count as
/// `several` (including dropped-only and shared-`index_id` delta-only verdict sets), while
/// installing or replacing a verdict directory (even an empty 0-byte directory) counts as
/// `staged`.
#[test]
fn plan_object_classifies_several_and_staged_for_counts() {
    use super::super::super::counts::Counts;

    // Non-step_by_step budget-split multi-batch plan with no staged bundles or verdict sets -> several.
    let p = three(&mut World::default(), None);
    assert_eq!(p.outcome, Outcome::Normal);
    assert!(!p.all_at_once);
    assert!(p.batches.len() >= 2);
    assert!(!p.staged_sets);
    assert!(!p.has_staged_work());
    let mut counts = Counts::default();
    counts.planned(&p);
    assert_eq!(counts.by_mode.get("several"), Some(&1));
    assert_eq!(counts.by_mode.get("staged"), None);

    // Verdict-set transitions through plan_object() under step_by_step:
    let mut w = World::default();
    w.run(&block("ads", &["||a.test^"]));
    let ads_next = block("ads", &["||a.test^", "||b.test^"]);
    let ads_next_id = ads_next.head.to_blob().1;
    w.know(&ads_next, &ads_next_id);
    let mut home = policy(&[("home", profile(&[], &["ads"]))], 64);
    for p_name in ["p", "q"] {
        home.lookup_providers
            .insert(p_name.into(), LookupProviderConfig::default());
    }
    w.config(&home);
    w.sets.insert(
        "p".into(),
        RunningSet {
            head: "p1".into(),
            index_bytes: MIB,
            index_id: "pidx".into(),
            overlay_bytes: 0,
        },
    );
    w.sets.insert(
        "q".into(),
        RunningSet {
            head: "q1".into(),
            index_bytes: MIB,
            index_id: "qidx".into(),
            overlay_bytes: 0,
        },
    );
    for (p_name, h) in [("p", "p1"), ("q", "q1")] {
        w.old
            .as_mut()
            .unwrap()
            .verdict_sets
            .insert(p_name.into(), h.into());
    }
    w.step_by_step = true;

    // (a) Dropped verdict set `q` + shared-index_id delta-only update on `p` -> staged_sets false -> several.
    w.set_heads.insert(
        "p".into(),
        SetHead {
            size: MIB,
            index_id: "pidx".into(),
        },
    );
    let mut drop_q = home.clone();
    drop_q.lookup_providers.remove("q");
    let mut t_drop = target(&drop_q, &[("ads", &ads_next_id)]);
    Arc::make_mut(&mut t_drop.config)
        .verdict_sets
        .insert("p".into(), "p2".into());
    let plan_drop = w.plan(&t_drop);
    assert_eq!(plan_drop.outcome, Outcome::Normal);
    assert!(!plan_drop.all_at_once);
    assert!(!plan_drop.staged_sets);
    assert!(!plan_drop.has_staged_work());
    let mut c_drop = Counts::default();
    c_drop.planned(&plan_drop);
    assert_eq!(c_drop.by_mode.get("several"), Some(&1));
    assert_eq!(c_drop.by_mode.get("staged"), None);

    // (b) Installing a new empty (0-byte) verdict directory for `r` -> staged_sets true -> staged.
    w.set_heads.insert(
        "r".into(),
        SetHead {
            size: 0,
            index_id: "ridx-empty".into(),
        },
    );
    let mut add_r = home.clone();
    add_r
        .lookup_providers
        .insert("r".into(), LookupProviderConfig::default());
    let mut t_empty = target(&add_r, &[("ads", &ads_next_id)]);
    {
        let cfg = Arc::make_mut(&mut t_empty.config);
        cfg.verdict_sets.insert("p".into(), "p1".into());
        cfg.verdict_sets.insert("q".into(), "q1".into());
        cfg.verdict_sets.insert("r".into(), "r1".into());
    }
    let plan_empty = w.plan(&t_empty);
    assert_eq!(plan_empty.outcome, Outcome::Normal);
    assert!(!plan_empty.all_at_once);
    assert!(plan_empty.staged_sets);
    assert!(plan_empty.has_staged_work());
    let mut c_empty = Counts::default();
    c_empty.planned(&plan_empty);
    assert_eq!(c_empty.by_mode.get("staged"), Some(&1));
    assert_eq!(c_empty.by_mode.get("several"), None);

    // (c) Replacing `p` with a new non-empty directory -> staged_sets true -> staged.
    w.set_heads.insert(
        "p".into(),
        SetHead {
            size: 2 * MIB,
            index_id: "pidx-v2".into(),
        },
    );
    let mut t_replace = target(&home, &[("ads", &ads_next_id)]);
    {
        let cfg = Arc::make_mut(&mut t_replace.config);
        cfg.verdict_sets.insert("p".into(), "p2".into());
        cfg.verdict_sets.insert("q".into(), "q1".into());
    }
    let plan_replace = w.plan(&t_replace);
    assert_eq!(plan_replace.outcome, Outcome::Normal);
    assert!(!plan_replace.all_at_once);
    assert!(plan_replace.staged_sets);
    assert!(plan_replace.has_staged_work());
    let mut c_replace = Counts::default();
    c_replace.planned(&plan_replace);
    assert_eq!(c_replace.by_mode.get("staged"), Some(&1));
    assert_eq!(c_replace.by_mode.get("several"), None);

    // (d) Cautious single-batch config-only retry (step_by_step = true, unchanged bundles and
    // verdict directories): all_at_once is false, batches.len() == 1 -> one_batch (not several).
    let ads_cur = w.running["ads"].clone();
    w.set_heads.insert(
        "p".into(),
        SetHead {
            size: MIB,
            index_id: "pidx".into(),
        },
    );
    w.set_heads.insert(
        "q".into(),
        SetHead {
            size: MIB,
            index_id: "qidx".into(),
        },
    );
    let mut t_cfg_only = target(&home, &[("ads", &ads_cur)]);
    {
        let cfg = Arc::make_mut(&mut t_cfg_only.config);
        cfg.verdict_sets.insert("p".into(), "p1".into());
        cfg.verdict_sets.insert("q".into(), "q1".into());
    }
    let plan_single = w.plan(&t_cfg_only);
    assert_eq!(plan_single.outcome, Outcome::Normal);
    assert!(!plan_single.all_at_once);
    assert_eq!(plan_single.batches.len(), 1);
    assert!(!plan_single.staged_sets);
    assert!(!plan_single.has_staged_work());
    let mut c_single = Counts::default();
    c_single.planned(&plan_single);
    assert_eq!(c_single.by_mode.get("one_batch"), Some(&1));
    assert_eq!(c_single.by_mode.get("several"), None);
    assert_eq!(c_single.by_mode.get("staged"), None);
}

#[test]
fn planned_frees_never_subtract_shared_entity_trie_still_held_by_another_bundle() {
    use picket_bundle::alloc::Allowance;
    use picket_bundle::head::{DOMAINS_BF8, DOMAINS_FST, Manifest, PATTERNS, RICH};
    use picket_bundle::matcher::{Cold, LoadedParts};
    use picket_bundle::reader::{HotBaseBlobs, HotShard, PatternsPart, load_rich_within_cached};
    use picket_bundle::rich::{EntityCache, RichSegment};
    use picket_rules::psl::PublicSuffixList;

    let psl_text: String = (0..120).map(|i| format!("tld{i:03}\n")).collect();
    let psl = PublicSuffixList::parse(&psl_text);
    let cache = EntityCache::new();

    let build_and_load = |name: &str, domain: &str, entity: Option<&str>| {
        let line = match entity {
            Some(ent) => format!("||{domain}^$denyallow={ent}.*"),
            None => format!("||{domain}^"),
        };
        let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Subdomains, jiff::Timestamp::now());
        let mut rules = Vec::new();
        parse_lines(line.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
        let compiled = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, Some(&psl)));
        let built = build(&compiled, &BuildOptions::new(name, BundlePurpose::Block)).unwrap();
        let head_id: Arc<str> = built.head_blob.id.as_str().into();
        let allowance = Allowance::unlimited();
        let rich = match built.head.segment(RICH) {
            Some(id) => load_rich_within_cached(id, &built.blobs[id], &allowance, Some(&cache)).unwrap(),
            None => Arc::new(RichSegment::empty()),
        };
        let mut hot = Vec::new();
        for s in &built.head.shards {
            let manifest = built.blobs[&s.base].as_slice();
            let m = Manifest::from_bytes(manifest).unwrap();
            let bf8 = built.blobs[&m.files[DOMAINS_BF8].blake3].as_slice();
            let fst = built.blobs[&m.files[DOMAINS_FST].blake3].clone();
            let shard = HotShard::load_within(
                name,
                Arc::clone(&head_id),
                built.head.hash_seed,
                s.base_seq,
                HotBaseBlobs {
                    base_id: &s.base,
                    manifest,
                    fst,
                    bf8,
                },
                Arc::clone(&rich),
                &allowance,
            )
            .unwrap();
            hot.push(Arc::new(shard));
        }
        let pat_id = built.head.segment(PATTERNS).unwrap();
        let patterns = PatternsPart::load_within(
            Arc::clone(&head_id),
            pat_id,
            built.blobs[pat_id].as_slice(),
            picket_bundle::patterns::DEFAULT_BUDGET,
            Arc::clone(&rich),
            &allowance,
        )
        .unwrap();
        let bundle = Bundle::assemble(
            &built.head,
            head_id,
            LoadedParts {
                hot,
                cold: Cold::None,
                ip: Vec::new(),
                patterns,
            },
        )
        .unwrap();
        (built, bundle)
    };

    // Active bundles `a` and `b` share the cached entity trie for `corp.*`.
    let (a_built, a_bundle) = build_and_load("a", "a.example", Some("corp"));
    let (b_built, b_bundle) = build_and_load("b", "b.example", Some("corp"));
    // Replacement head for `a` changes hash_seed (forcing WholeStep) and drops the entity.
    let (mut a_new_built, _) = build_and_load("a", "a2.example", None);
    a_new_built.head.hash_seed = a_built.head.hash_seed.wrapping_add(1);

    let shared_trie =
        a_bundle.memory_usage() + b_bundle.memory_usage() - Bundle::memory_of([&a_bundle, &b_bundle]);
    assert!(shared_trie > 0);
    let a_exclusive =
        to_u64(Bundle::memory_of([&a_bundle, &b_bundle]).saturating_sub(b_bundle.memory_usage()));

    let mut w = World::default();
    let a_old_id = a_built.head_blob.id.clone();
    let b_old_id = b_built.head_blob.id.clone();
    let a_new_id = "head-a-new".to_owned();
    w.know(&a_built, &a_old_id);
    w.know(&b_built, &b_old_id);
    w.know(&a_new_built, &a_new_id);
    w.active.insert("a".into(), Arc::new(a_bundle));
    w.active.insert("b".into(), Arc::new(b_bundle));
    w.running.insert("a".into(), a_old_id);
    w.running.insert("b".into(), b_old_id);

    let home = policy(&[("home", profile(&[], &["a", "b"]))], 64);
    w.config(&home);

    // 1. Normal plan: `a` changes hash_seed (staged whole replacement) and `b` is dropped at
    // phase 3; total phase-3 frees must equal `plan.start` without double-subtracting the shared
    // entity trie.
    let t = target(&home, &[("a", &a_new_id)]);
    let plan = w.plan(&t);
    assert_eq!(plan.outcome, Outcome::Normal);
    assert_eq!(plan.modes["b"], Mode::Dropped);
    let total_frees: u64 = plan.steps.iter().map(|st| st.frees).sum();
    assert_eq!(
        total_frees, plan.start,
        "staged + dropped frees must count the shared entity trie once"
    );

    // 2. Degraded WholeStep on `a` (runs in tier 2 before `b` drops at phase 3): replacing `a`
    // must free only `a`'s exclusive bytes (NOT the shared trie still owned by `b`), and phase 3
    // (`b` dropped) frees the remaining memory (`b`'s exclusive + shared trie).
    let s = Start {
        target: &t,
        old: w.old.as_ref(),
        active: &w.active,
        heads: &w.heads,
        sets: &w.sets,
        set_heads: &w.set_heads,
        cold_ok: false,
        outside: 0,
        waitable: 0,
        leftover: false,
        step_by_step: false,
        split_staged: false,
    };
    let item_a = Item {
        id: "a".into(),
        head_id: a_new_id.as_str().into(),
        head: &w.heads[&a_new_id],
        cur: Some(&*w.active["a"]),
        layer: Layer::None,
    };
    let ctx = Ctx {
        s: &s,
        items: vec![item_a],
    };
    let mut modes = BTreeMap::new();
    modes.insert("a".into(), Mode::WholeStep(vec![StageReason::HashSeed]));
    modes.insert("b".into(), Mode::Dropped);
    let steps = sequence(&ctx, &modes, Shape::Degraded);
    let whole_step = steps
        .iter()
        .find(|st| st.bundle.as_deref() == Some("a") && st.kind == Some(StepKind::Whole))
        .expect("whole step for a");
    assert_eq!(
        whole_step.frees, a_exclusive,
        "replacing a must not subtract shared trie held by b"
    );
    let phase3 = steps.last().expect("phase 3 step");
    assert_eq!(
        whole_step.frees + phase3.frees,
        plan.start,
        "total planned frees across whole step + phase 3 must equal start"
    );
}
