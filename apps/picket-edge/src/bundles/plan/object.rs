//! The whole-object planner (#153 §3.4, §3.5, §3.9, §5.2; step 4b): one pure function over the
//! target, the running config, the active parts and their heads that gives every bundle's mode,
//! the taint and its closure, the step sequence in phase order, the batches with their revert
//! peaks, and what happens when it doesn't fit (the degraded re-plan, a refusal at stage
//! `budget`, or a retry). Nothing is fetched: it reads heads and the edge's stored override
//! metadata alone. Every activation is admitted by it (step 6): one it refuses, or that waits,
//! changes nothing, the component it names ([`At`]) reported.
//!
//! **Modes** ([`Mode`]): a changing bundle swaps part by part (the fast path, under its layer, or
//! in union mode for an allow bundle) or is staged (built while the old serves, published at
//! phase 3 with the config), as §3.3's table, the taint and the closure decide ([`super::taint`]).
//! A bundle the target adds loads whole as a step of its own; one the target drops stays until
//! the config swap; one neither config names is unloaded first.
//!
//! **Steps** ([`ObjectStep`]), in phase order:
//! - phase 1 ([`Phase::Begin`]): every layer attaches and every union enters union mode;
//! - tier 1 ([`Phase::Tier1`]): the allow bundles in union mode, each until all its parts are at
//!   the target, every replaced part retained until phase 3;
//! - tier 2 ([`Phase::Tier2`]): the block and include-role bundles, each its head step, parts,
//!   IP removals and cold settle ([`super::plan`]'s steps), in #119's per-bundle order;
//! - the bundles the target adds ([`Phase::Add`]), whole;
//! - phase 3 ([`Phase::Staged`]): the staged group's parts with the config, the changed verdict
//!   directories, and what the swap frees (layers, retained versions, replaced parts, dropped
//!   bundles and directories).
//!
//! **Batches** ([`super::batch`]): runs of consecutive steps sized by the free headroom with a
//! margin (the verify tolerance of their parts plus [`super::batch::BATCH_RESERVE_PERCENT`] of
//! the budget), each with the peak of undoing it from O's hints. When everything fits at once the
//! sequence is one batch, publishing only the target with no layer or union.
//!
//! **Over the headroom** (§3.9): a staged step that doesn't fit, once replaced verdict directories
//! are detached, makes the activation a degraded transition: the staged group swaps part by part
//! with the protections that fit (layers, unions, exclude-role bundles in union mode, the
//! transitional runtime). A step that doesn't fit even then is refused at stage `budget`, or
//! retried when what readers hold is all that is in the way.
//!
//! **Exclude roles** (§3.2, §3.3): a bundle a lookup scope excludes, in either config, stages
//! (`Exclude`, or `TwoRoles` beside a block, allow or include role), and the degraded split puts
//! it in union mode: its layer's exceptions would take names out of the exclusion while its parts
//! swap, so it never takes one.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use picket_bundle::alloc::tolerance;
use picket_bundle::head::{Head, PATTERNS, RICH};
use picket_bundle::matcher::{Bundle, Cold, ColdPart, HeadMeta};
use picket_bundle::reader::ColdShard;
use picket_bundle::shard_dir::ShardDir;
use picket_rules::matcher::BundlePurpose;

use super::batch::{self, Batch};
use super::taint::{self, BundleFacts, StageReason, Tainted};
use super::{Current, Layer, NoLayer, StepKind, layer_with, plan_with, to_u64, whole_cost};
use crate::desired::Desired;
use crate::hooks::ActivationTarget;

const MIB: u64 = 1 << 20;

/// Heads by id: every target head, and the heads whose parts are active (their hints cost the
/// revert, §5.2).
pub trait HeadSource {
    fn head(&self, id: &str) -> Option<&Head>;
}

impl<S: std::hash::BuildHasher> HeadSource for HashMap<String, Head, S> {
    fn head(&self, id: &str) -> Option<&Head> {
        self.get(id)
    }
}

impl<S: std::hash::BuildHasher> HeadSource for HashMap<String, Arc<super::super::load::HeadInfo>, S> {
    fn head(&self, id: &str) -> Option<&Head> {
        self.get(id).map(|h| &h.head)
    }
}

/// A verdict set as it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningSet {
    pub head: String,
    /// Its directory (`base_idx`), resident while it runs.
    pub index_bytes: u64,
    pub index_id: String,
    pub overlay_bytes: u64,
}

/// A target verdict set's directory, from its head (`base_idx`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetHead {
    pub size: u64,
    pub index_id: String,
}

/// What the whole-object planner reads (#153 §5.2, §5.3).
pub struct Start<'a> {
    /// The object to make live: its config and the heads it names.
    pub target: &'a ActivationTarget,
    /// The running config (`None`: nothing runs yet).
    pub old: Option<&'a Desired>,
    /// The bundles active now, by id.
    pub active: &'a HashMap<Arc<str>, Arc<Bundle>>,
    pub heads: &'a dyn HeadSource,
    /// The running verdict sets, by provider.
    pub sets: &'a BTreeMap<String, RunningSet>,
    /// The target's verdict-set directories, by provider (from the preflight's heads).
    pub set_heads: &'a BTreeMap<String, SetHead>,
    /// Cold parts can load (a usable SSD).
    pub cold_ok: bool,
    /// Bytes resident outside the active bundles: the running and retired verdict directories,
    /// and replaced parts past their deadline (§5.2's "held outside the serving state").
    pub outside: u64,
    /// Of `outside`, what readers and stuck queries hold (retired directories, lingering parts):
    /// what waiting can free.
    pub waitable: u64,
    /// The serving state is a leftover (§3.7): an attempt from it is degraded, `after_degraded`.
    pub leftover: bool,
    /// Each step its own batch, and never everything at once: the testkit tuning the tests of
    /// single steps run with ([`batch::single`]).
    pub step_by_step: bool,
    /// A staged group is split as when its step doesn't fit (a degraded transition, §3.9): the
    /// testkit tuning the degraded gate runs with.
    pub split_staged: bool,
}

/// How a bundle activates (#153 §3.2–§3.4, §3.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// It runs its target head, complete, with no layer: nothing to do.
    Unchanged,
    /// Part by part with no protection: every head of `V` names one `overrides.bin` (§3.2).
    FastPath,
    /// Part by part under its activation layer (the files phase 1 attaches, or [`Layer::Kept`]).
    Layer(Layer),
    /// Part by part in union mode, each replaced part retained until phase 3: an allow bundle,
    /// or (degraded) an exclude-role bundle.
    Union,
    /// Built while the old serves, published at phase 3 with the config.
    Staged(Vec<StageReason>),
    /// The target adds it: loaded whole as a step of its own, read by no profile until phase 3.
    Added,
    /// Degraded: part by part with no protection, its layer impossible or over the budget.
    Unprotected(NoLayer, String),
    /// Degraded: a whole-head change in one step (a seed change, an action flip, a bundle the
    /// running config names that isn't loaded).
    WholeStep(Vec<StageReason>),
    /// The running config names it and the target doesn't: it stays until the config swap.
    Dropped,
    /// Neither config names it: unloaded first.
    Evicted,
}

/// Where a step sits (#153 §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Phase 1: layers attach, unions enter union mode.
    Begin,
    /// Degraded: the transitional runtime, each profile's allow list as old ∪ new (§3.9).
    Transitional,
    /// Tier 1: allow bundles in union mode.
    Tier1,
    /// Tier 2: block and include-role bundles.
    Tier2,
    /// A bundle the target adds (or, degraded, a whole-head change), loaded whole.
    Add,
    /// Phase 3: the staged group with the config.
    Staged,
}

/// A part, by bundle, the head it belongs to and its name as events name it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PartRef {
    pub bundle: Arc<str>,
    pub head: Arc<str>,
    pub part: String,
}

/// A part a step replaces (#153 §3.7's journal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaced {
    pub part: PartRef,
    /// Still in memory once the step's batch is published: a union's retained version, a cold
    /// shard in the previous half, or a staged bundle's part until phase 3.
    pub in_memory: bool,
}

/// What a step attaches or drops (#153 §3.7's journal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attachment {
    /// A bundle's layer, with the heads whose files it attaches.
    Layer { bundle: Arc<str>, heads: Vec<Arc<str>> },
    /// A bundle in union mode, with its retained versions.
    Union(Arc<str>),
    /// The transitional runtime (degraded only).
    Transitional,
    /// A bundle's cold previous half (dropped by its settle).
    ColdPrevious(Arc<str>),
}

/// What undoing a step rebuilds (#153 §3.7, §5.2): O's parts it replaced that aren't in memory
/// once it is published, from O's hints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Undo {
    pub ram: u64,
    /// The largest O `scratch` among them (O's `rich.json` included when the step frees it).
    pub scratch: u64,
    /// The verify tolerance of each.
    pub margin: u64,
    /// Heads whose hints aren't known: the undo can't be costed, so it is taken not to fit.
    pub unknown: Vec<Arc<str>>,
}

/// One step of the object (#153 §3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectStep {
    pub phase: Phase,
    pub bundle: Option<Arc<str>>,
    /// The bundle's step (`None` for phase 1, the transitional runtime and phase 3).
    pub kind: Option<StepKind>,
    pub builds: u64,
    pub scratch: u64,
    pub margin: u64,
    /// Freed once its batch is published and the queries holding the replaced parts end.
    pub frees: u64,
    /// Held until phase 3 frees it: a layer, a union's retained versions.
    pub retains: u64,
    pub undo: Undo,
    pub replaced: Vec<Replaced>,
    pub built: Vec<PartRef>,
    pub attaches: Vec<Attachment>,
    pub drops: Vec<Attachment>,
}

impl ObjectStep {
    pub(super) fn new(phase: Phase, bundle: Option<Arc<str>>, kind: Option<StepKind>) -> Self {
        ObjectStep {
            phase,
            bundle,
            kind,
            builds: 0,
            scratch: 0,
            margin: 0,
            frees: 0,
            retains: 0,
            undo: Undo::default(),
            replaced: Vec::new(),
            built: Vec::new(),
            attaches: Vec::new(),
            drops: Vec::new(),
        }
    }

    /// The step's name as events and errors name it.
    pub fn name(&self) -> String {
        match (&self.bundle, &self.kind) {
            (Some(b), Some(k)) => format!("bundle {b} {}", k.part()),
            (Some(b), None) => format!("bundle {b}"),
            _ => match self.phase {
                Phase::Begin => "phase 1".into(),
                Phase::Transitional => "the transitional runtime".into(),
                Phase::Staged => "the staged step".into(),
                _ => "a step".into(),
            },
        }
    }
}

/// Why an activation is degraded (#153 §3.7, §3.9; `activation_unstaged`'s reason).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DegradedReason {
    /// A required staged step (or the layers) didn't fit the free headroom.
    Headroom,
    /// An attempt from a leftover.
    AfterDegraded,
}

/// A degraded transition (#153 §3.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Degraded {
    pub reason: DegradedReason,
    /// The staged group's bundles, split part by part.
    pub split: Vec<String>,
    /// Why each of them staged in the normal plan (the taint's reasons, §3.3, §3.4).
    pub taint: BTreeMap<String, Vec<StageReason>>,
    /// Protections that didn't fit or weren't possible, each as `bundle: why`.
    pub dropped: Vec<String>,
    /// The peak of the step that didn't fit in the normal plan, and the headroom it had.
    pub peak: u64,
    pub headroom: u64,
}

/// What a refusal or a wait names (#153 §5.3, `activation_failed`'s component): the component
/// whose step, or whose share of the target's steady state, passes the budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum At {
    /// A bundle's part, under the head the target names.
    Bundle {
        bundle: String,
        head: String,
        part: String,
    },
    /// A verdict set's directory, under the head the target names.
    Set { provider: String, head: String },
    /// The config as a whole: no one changed component passes the budget (a budget lowered under
    /// what stays, the transitional runtime, a re-plan's step).
    Config,
}

impl At {
    fn bundle(it: &Item<'_>, part: String) -> Self {
        At::Bundle {
            bundle: it.id.to_string(),
            head: it.head_id.to_string(),
            part,
        }
    }
}

/// An activation refused at stage `budget` (#153 §3.9, §5.3): nothing is fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The step that doesn't fit (`None`: the steady state).
    pub step: Option<String>,
    pub peak: u64,
    pub budget: u64,
    pub reason: String,
    pub at: At,
}

/// What the plan says of the attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It runs as planned, with the never-false-block guarantee.
    Normal,
    /// A degraded transition: it runs as planned, but can briefly false-block (§3.9).
    Degraded(Degraded),
    /// Retried: what readers or stuck queries hold is all that is in the way, or a head can't be
    /// read now.
    Wait { reason: String, at: At },
    /// Refused at stage `budget` before anything is fetched.
    Refused(Refusal),
}

/// The whole object's plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectPlan {
    pub modes: BTreeMap<String, Mode>,
    pub tainted: Tainted,
    pub steps: Vec<ObjectStep>,
    pub batches: Vec<Batch>,
    pub outcome: Outcome,
    /// Bytes resident when phase 1 starts, once the bundles no config names are unloaded.
    pub start: u64,
    pub budget: u64,
    /// The batch reserve ([`batch::reserve`]).
    pub reserve: u64,
    /// The target's steady state: what is resident once phase 3 has freed what it replaces.
    pub steady: u64,
    /// The target's overlays, a lower bound from heads ([`overlay_floor`]), and the budget they
    /// are held to: a steady-state limit, as today (§5.2).
    pub overlays: u64,
    pub overlay_budget: u64,
    /// Running verdict sets detached first so the staged step fits: (provider, head, bytes).
    pub detach: Vec<(String, String, u64)>,
    /// True when phase 3 installs or replaces at least one verdict-set directory (including an
    /// empty 0-byte directory). Dropped-only verdict sets do not set this.
    pub staged_sets: bool,
    /// Everything fits at once: one batch publishing only the target, with no layer or union.
    pub all_at_once: bool,
    /// Each step its own batch ([`Start::step_by_step`]).
    pub step_by_step: bool,
}

impl ObjectPlan {
    /// The steps taken although undoing them doesn't fit (`revert_headroom`, §3.5).
    pub fn revert_headroom(&self) -> Vec<&batch::RevertHeadroom> {
        self.batches
            .iter()
            .filter_map(|b| b.revert_headroom.as_ref())
            .collect()
    }

    /// The bundles whose layer phase 1 attaches (none when everything fits at once).
    pub fn layered(&self) -> Vec<&str> {
        if self.all_at_once {
            return Vec::new();
        }
        self.modes
            .iter()
            .filter(|(_, m)| matches!(m, Mode::Layer(Layer::Attach(_))))
            .map(|(b, _)| b.as_str())
            .collect()
    }

    /// True when phase 3 builds or installs staged work for the config swap: either a bundle in
    /// [`Mode::Staged`], a changed verdict directory (`staged_sets`), or any work built on the
    /// [`Phase::Staged`] step. Every plan ends with a [`Phase::Staged`] commit step, even when it
    /// only frees layers or dropped bundles/sets, so checking only `step.phase == Phase::Staged`
    /// does not distinguish a staged swap from a multi-batch layer/fast-path activation.
    pub fn has_staged_work(&self) -> bool {
        self.staged_sets
            || self.modes.values().any(|m| matches!(m, Mode::Staged(_)))
            || self
                .steps
                .iter()
                .any(|s| s.phase == Phase::Staged && (s.builds > 0 || !s.built.is_empty()))
    }
}

/// A lower bound on the bytes of overlays `head`'s parts hold once built from `cur` (#153 §5.2):
/// an unchanged part keeps its overlay; a continuation builds exactly its `ram` less the base it
/// shares; a new base's overlay isn't told apart from its base by the hints, so it counts 0 (the
/// per-step guard checks the built part).
pub fn overlay_floor(cur: Option<&Bundle>, head: &Head, cold_ok: bool) -> u64 {
    // (base, seq, checksum, memory, overlay) of a held part, and its reference.
    type Held = (String, u64, u128, u64, u64);
    let part =
        |held: Option<Held>, base: &str, base_seq: u64, seq: u64, cs: u128, deltas: Vec<u64>, ram: u64| {
            match held {
                Some((b, s, c, _, overlay)) if b == base && s == seq && c == cs => overlay,
                Some((b, s, _, mem, overlay)) if super::continues(&b, s, base, base_seq, seq, &deltas) => {
                    ram.saturating_sub(mem.saturating_sub(overlay))
                }
                _ => 0,
            }
        };
    let mut n = 0u64;
    for r in &head.shards {
        let held = cur
            .and_then(|b| b.hot_shards().iter().find(|s| s.number == r.shard))
            .map(|s| {
                (
                    s.base_id().to_owned(),
                    s.seq(),
                    s.checksum().0,
                    to_u64(s.memory_usage()),
                    to_u64(s.overlay_bytes()),
                )
            });
        n = n.saturating_add(part(
            held,
            &r.base,
            r.base_seq,
            r.seq,
            r.checksum.0,
            super::seqs(&r.deltas),
            r.ram,
        ));
    }
    for r in &head.ip_shards {
        let held = cur
            .and_then(|b| b.ip_shards().find(|s| s.id == r.ip_shard))
            .map(|s| {
                (
                    s.base_id().to_owned(),
                    s.seq(),
                    s.checksum().0,
                    to_u64(s.memory_usage()),
                    to_u64(s.overlay_bytes()),
                )
            });
        n = n.saturating_add(part(
            held,
            &r.base,
            r.base_seq,
            r.seq,
            r.checksum.0,
            super::seqs(&r.deltas),
            r.ram,
        ));
    }
    if cold_ok {
        let cp = cur.and_then(|b| match b.cold() {
            Cold::Loaded(cp) => Some(cp),
            _ => None,
        });
        for r in &head.cold_shards {
            let held = cp
                .and_then(|cp| {
                    cp.shards()
                        .iter()
                        .find(|s| s.number == r.shard && s.moving_from.is_none())
                })
                .map(|s| {
                    (
                        s.base_id().to_owned(),
                        s.seq(),
                        s.checksum().0,
                        to_u64(s.memory_usage()),
                        to_u64(s.overlay_bytes()),
                    )
                });
            n = n.saturating_add(part(
                held,
                &r.base,
                r.base_seq,
                r.seq,
                r.checksum.0,
                super::seqs(&r.deltas),
                r.ram,
            ));
        }
    }
    n
}

/// The participating heads `V` of `b` moving to `target` (`target_id`; `None`: it stays at its
/// head) as recorded (#153 §3.2): those whose parts are active, those its layer holds, and the
/// target. The first head of `V` it has no record of, if any.
fn participating(b: &Bundle, target: Option<(&Head, &str)>) -> (Vec<HeadMeta>, Option<Arc<str>>) {
    let mut ids: Vec<Arc<str>> = b.part_heads();
    for o in b.layer() {
        if !ids.iter().any(|h| **h == *o.head) {
            ids.push(Arc::clone(&o.head));
        }
    }
    let mut out: Vec<HeadMeta> = Vec::new();
    let mut missing = None;
    for h in ids {
        if target.is_some_and(|(_, id)| *h == *id) {
            continue;
        }
        match b.head_meta(&h) {
            Some(m) if m.overrides.is_some() || b.purpose() == BundlePurpose::Allow => out.push(m.clone()),
            _ => {
                missing.get_or_insert(h);
            }
        }
    }
    if let Some((head, id)) = target {
        out.push(HeadMeta::of(head, id.into()));
    }
    (out, missing)
}

/// What the taint reads of a bundle that runs (`b`) moving to `target`.
fn facts_of(
    b: &Bundle,
    target: Option<(&Head, &str)>,
    changing: bool,
    cold_ok: bool,
) -> (BundleFacts, Layer) {
    let (v, missing) = participating(b, target);
    let mut f = BundleFacts {
        changing,
        allow_purpose: target.map_or(b.purpose(), |(h, _)| h.purpose) == BundlePurpose::Allow,
        has_answers: v.iter().any(|m| m.has_answers),
        ..BundleFacts::default()
    };
    f.allow_change = if f.allow_purpose {
        // An allow bundle's allow items are its head: any other head in V is a change.
        let last = v.last().map(|m| Arc::clone(&m.id));
        v.iter().any(|m| Some(&m.id) != last.as_ref())
    } else {
        let blob = |m: &HeadMeta| m.overrides.as_ref().map(|o| o.blob.clone());
        v.first()
            .is_some_and(|first| v.iter().any(|m| blob(m) != blob(first)))
    };
    let Some((head, id)) = target.filter(|_| changing) else {
        return (f, Layer::None);
    };
    if head.purpose != b.purpose() {
        f.outside.push(StageReason::Action);
    }
    if head.hash_seed != b.hash_seed() || head.bundle != b.name() {
        f.outside.push(StageReason::HashSeed);
        return (f, Layer::None);
    }
    // Placement purity (§3.2): equal seeds across V (one bundle, one seed) and a target shard map
    // the parts reach by single shards and split or merge groups.
    if let Err(e) = ShardDir::new(head.shard_dir.clone()) {
        f.outside
            .push(StageReason::Placement(format!("hot directory: {e}")));
    }
    if cold_ok
        && head.has_cold()
        && let Err(e) = ShardDir::new(head.cold_shard_dir.clone())
    {
        f.outside
            .push(StageReason::Placement(format!("cold directory: {e}")));
    }
    if let Some(h) = missing {
        f.outside
            .push(StageReason::NoMetadata(picket_api::ids::short_id(&h).to_owned()));
    }
    let digest = &head.answers_digest;
    if v.iter().any(|m| *m.answers_digest != **digest) {
        f.outside.push(StageReason::Answers);
    }
    if f.outside.contains(&StageReason::Action) {
        return (f, Layer::None);
    }
    let layer = layer_with(b, head, id, true);
    match &layer {
        Layer::Refused(NoLayer::Budget, why) => f.outside.push(StageReason::LayerBudget(why.clone())),
        // The head without a record is `NoMetadata` above.
        Layer::Refused(NoLayer::NoRecord, _) => {}
        Layer::Refused(NoLayer::Answers | NoLayer::Unattached, why) => {
            f.outside.push(StageReason::LayerRefused(why.clone()))
        }
        Layer::None | Layer::Kept | Layer::Attach(_) => {}
    }
    (f, layer)
}

/// One bundle the target names.
struct Item<'a> {
    id: Arc<str>,
    head_id: Arc<str>,
    head: &'a Head,
    cur: Option<&'a Bundle>,
    /// Its layer in the normal plan.
    layer: Layer,
}

/// The planner's working state.
struct Ctx<'a> {
    s: &'a Start<'a>,
    items: Vec<Item<'a>>,
}

impl<'a> Ctx<'a> {
    fn current(&self, b: &'a Bundle) -> Current<'a> {
        let held = self.s.heads.head(&b.patterns().head);
        Current {
            bundle: Some(b),
            rich_id: held.and_then(|h| h.segment(RICH)),
            patterns_id: held.and_then(|h| h.segment(PATTERNS)),
        }
    }

    /// The bundle's own steps (§3.5) from what runs, with no layer (phase 1 attaches it).
    fn bundle_steps(&self, it: &Item<'a>) -> Vec<super::Step> {
        let current = match it.cur {
            Some(b) => self.current(b),
            None => Current::default(),
        };
        plan_with(&current, it.head, &it.head_id, self.s.cold_ok, 0, Layer::None).steps
    }
}

/// O's hint for a part of head `head`: (`ram`, `scratch`, verify tolerance), a whole head's
/// tolerance part by part ([`whole_cost`]); `None` when the head isn't known or doesn't list the
/// part.
fn hint(heads: &dyn HeadSource, head: &str, kind: HintOf) -> Option<(u64, u64, u64)> {
    let h = heads.head(head)?;
    let part = |(ram, scratch): (u64, u64)| (ram, scratch, tolerance(ram));
    match kind {
        HintOf::Hot(n) => h.shard(n).map(|r| part((r.ram, r.scratch))),
        HintOf::Cold(n) => h.cold_shard(n).map(|r| part((r.ram, r.scratch))),
        HintOf::Ip(id) => h.ip_shard(id).map(|r| part((r.ram, r.scratch))),
        HintOf::Segment(name) => {
            let s = h.segment_hint(name);
            Some(part((s.ram, s.scratch)))
        }
        HintOf::Whole(cold_ok) => Some(whole_cost(h, cold_ok)),
    }
}

#[derive(Clone, Copy)]
enum HintOf {
    Hot(u32),
    Cold(u32),
    Ip(picket_bundle::ips::IpShardId),
    Segment(&'static str),
    /// Every part of the head (the cold ones with `cold_ok`).
    Whole(bool),
}

/// Adds the replaced part `(head, part)` to `st`. Undoing the step rebuilds it from O's hint
/// when it isn't in memory once the step is published (#153 §5.2's revert peak).
fn replace(
    st: &mut ObjectStep,
    heads: &dyn HeadSource,
    bundle: &Arc<str>,
    head: &Arc<str>,
    part: String,
    of: HintOf,
    in_memory: bool,
) {
    st.replaced.push(Replaced {
        part: PartRef {
            bundle: Arc::clone(bundle),
            head: Arc::clone(head),
            part,
        },
        in_memory,
    });
    if in_memory {
        return;
    }
    match hint(heads, head, of) {
        Some((ram, scratch, margin)) => {
            st.undo.ram = st.undo.ram.saturating_add(ram);
            st.undo.scratch = st.undo.scratch.max(scratch);
            st.undo.margin = st.undo.margin.saturating_add(margin);
        }
        None => {
            if !st.undo.unknown.iter().any(|h| **h == **head) {
                st.undo.unknown.push(Arc::clone(head));
            }
        }
    }
}

/// A running cold shard the target keeps as it is (same chain, same directory entry).
fn cold_kept(cp: &ColdPart, target: &Head, s: &ColdShard) -> bool {
    let entry = target.cold_shard_dir.iter().find(|e| e.shard == s.number);
    entry.is_some_and(|e| cp.dir().entries().contains(e))
        && target
            .cold_shard(s.number)
            .is_some_and(|r| r.base == s.base_id() && r.seq == s.seq() && r.checksum.0 == s.checksum().0)
}

/// The object step for one of a bundle's steps: what it replaces and builds, and its undo.
/// `union`: the bundle is in union mode (or staged), so what the step replaces stays in memory
/// until phase 3.
fn object_step(
    phase: Phase,
    it: &Item<'_>,
    st: &super::Step,
    heads: &dyn HeadSource,
    cold_ok: bool,
    union: bool,
) -> ObjectStep {
    let id = &it.id;
    let mut o = ObjectStep::new(phase, Some(Arc::clone(id)), Some(st.kind.clone()));
    o.builds = st.builds;
    o.scratch = st.scratch;
    o.margin = st.margin;
    if union {
        o.retains = st.frees;
    } else {
        o.frees = st.frees;
    }
    let built = |part: String| PartRef {
        bundle: Arc::clone(id),
        head: Arc::clone(&it.head_id),
        part,
    };
    let Some(b) = it.cur else {
        o.built.push(built("head".into()));
        return o;
    };
    match &st.kind {
        StepKind::Whole => {
            o.built.push(built("head".into()));
            replace(
                &mut o,
                heads,
                id,
                &b.head().into(),
                "head".into(),
                HintOf::Whole(cold_ok),
                union,
            );
        }
        StepKind::Head => o.built.push(built("head".into())),
        StepKind::Cold(n) => {
            o.built.push(built(format!("cold_shards/{n}")));
            if let Cold::Loaded(cp) = b.cold()
                && let Some(s) = cp.shards().iter().find(|s| s.number == *n)
            {
                // Into the previous half, in memory until the settle.
                replace(
                    &mut o,
                    heads,
                    id,
                    &s.head,
                    format!("cold_shards/{n}"),
                    HintOf::Cold(*n),
                    true,
                );
            }
        }
        StepKind::ColdGroup { add, replaces, .. } => {
            o.built
                .extend(add.iter().map(|n| built(format!("cold_shards/{n}"))));
            if let Cold::Loaded(cp) = b.cold() {
                for n in replaces {
                    if let Some(s) = cp.shards().iter().find(|s| s.number == *n) {
                        replace(
                            &mut o,
                            heads,
                            id,
                            &s.head,
                            format!("cold_shards/{n}"),
                            HintOf::Cold(*n),
                            true,
                        );
                    }
                }
            }
        }
        StepKind::ColdWhole => o.built.push(built("cold_shards".into())),
        StepKind::Hot(n) => {
            o.built.push(built(format!("shards/{n}")));
            if let Some(s) = b.hot_shards().iter().find(|s| s.number == *n) {
                replace(
                    &mut o,
                    heads,
                    id,
                    &s.head,
                    format!("shards/{n}"),
                    HintOf::Hot(*n),
                    union,
                );
            }
        }
        StepKind::HotGroup { add, replaces, .. } => {
            o.built.extend(add.iter().map(|n| built(format!("shards/{n}"))));
            for n in replaces {
                if let Some(s) = b.hot_shards().iter().find(|s| s.number == *n) {
                    replace(
                        &mut o,
                        heads,
                        id,
                        &s.head,
                        format!("shards/{n}"),
                        HintOf::Hot(*n),
                        union,
                    );
                }
            }
        }
        StepKind::Ip(ip) => {
            o.built.push(built(format!("ip_shards/{ip}")));
            if let Some(s) = b.ip_shards().find(|s| s.id == *ip) {
                replace(
                    &mut o,
                    heads,
                    id,
                    &s.head,
                    format!("ip_shards/{ip}"),
                    HintOf::Ip(*ip),
                    union,
                );
            }
        }
        StepKind::IpRemove(ip) => {
            if let Some(s) = b.ip_shards().find(|s| s.id == *ip) {
                replace(
                    &mut o,
                    heads,
                    id,
                    &s.head,
                    format!("ip_shards/{ip}"),
                    HintOf::Ip(*ip),
                    union,
                );
            }
        }
        StepKind::Patterns => {
            o.built.push(built(format!("segments/{PATTERNS}")));
            let h = Arc::clone(&b.patterns().head);
            replace(
                &mut o,
                heads,
                id,
                &h,
                format!("segments/{PATTERNS}"),
                HintOf::Segment(PATTERNS),
                union,
            );
        }
        StepKind::ColdSettle => {
            o.drops.push(Attachment::ColdPrevious(Arc::clone(id)));
            // The settle frees the previous half (every cold shard, for a head without a cold
            // part) and an old `rich.json` no part reads any more: undoing it rebuilds them.
            if let Cold::Loaded(cp) = b.cold() {
                let mut dropped: Vec<&Arc<ColdShard>> = Vec::new();
                if !it.head.has_cold() {
                    dropped.extend(cp.shards());
                } else if cold_ok {
                    dropped.extend(cp.shards().iter().filter(|s| !cold_kept(cp, it.head, s)));
                }
                if !it.head.has_cold() || cold_ok {
                    dropped.extend(cp.previous().into_iter().flat_map(|p| p.shards()));
                }
                for s in dropped {
                    let part = format!("cold_shards/{}", s.number);
                    replace(&mut o, heads, id, &s.head, part, HintOf::Cold(s.number), union);
                }
            }
            let h = Arc::clone(&b.patterns().head);
            let new_rich = heads.head(&h).and_then(|o| o.segment(RICH)) != it.head.segment(RICH);
            if new_rich && !union {
                o.replaced.push(Replaced {
                    part: PartRef {
                        bundle: Arc::clone(id),
                        head: Arc::clone(&h),
                        part: format!("segments/{RICH}"),
                    },
                    in_memory: false,
                });
                match hint(heads, &h, HintOf::Segment(RICH)) {
                    // O's rich.json, up to what its reader may hold (its tolerance of that).
                    Some((ram, scratch, _)) => {
                        let cap = to_u64(picket_bundle::rich::MAX_RICH_MEMORY);
                        let ram = ram.min(cap);
                        o.undo.ram = o.undo.ram.saturating_add(ram);
                        o.undo.scratch = o.undo.scratch.max(scratch.min(cap));
                        o.undo.margin = o.undo.margin.saturating_add(tolerance(ram));
                    }
                    None => {
                        if !o.undo.unknown.contains(&h) {
                            o.undo.unknown.push(h);
                        }
                    }
                }
            }
        }
    }
    o
}

/// The verdict-set changes of the target: (provider, head, new size, replaced bytes).
fn set_changes(s: &Start<'_>) -> Vec<(String, String, u64, u64)> {
    let mut out = Vec::new();
    for (provider, h) in &s.target.config.verdict_sets {
        let running = s.sets.get(provider);
        let Some(t) = s.set_heads.get(provider) else {
            continue;
        };
        if running.is_some_and(|r| r.head == *h || r.index_id == t.index_id) {
            continue;
        }
        out.push((
            provider.clone(),
            h.clone(),
            t.size,
            running.map_or(0, |r| r.index_bytes),
        ));
    }
    out
}

/// The modes of the target's bundles after the taint (normal plan), and the taint.
fn modes(ctx: &Ctx<'_>, tainted: &Tainted) -> BTreeMap<String, Mode> {
    let s = ctx.s;
    let mut out = BTreeMap::new();
    let old_names = |b: &str| s.old.is_some_and(|o| o.bundles.contains_key(b));
    for it in &ctx.items {
        let m = match it.cur {
            None if !old_names(&it.id) => Mode::Added,
            _ => match tainted.bundles.get(&*it.id) {
                Some(why) => Mode::Staged(why.clone()),
                None if it.cur.is_some_and(|b| unchanged(b, it, s.cold_ok)) => Mode::Unchanged,
                None if it.head.purpose == BundlePurpose::Allow => Mode::Union,
                None => match &it.layer {
                    Layer::None => Mode::FastPath,
                    Layer::Refused(_, why) => Mode::Staged(vec![StageReason::LayerRefused(why.clone())]),
                    l => Mode::Layer(l.clone()),
                },
            },
        };
        out.insert(it.id.to_string(), m);
    }
    for k in s.active.keys() {
        if !out.contains_key(&**k) {
            out.insert(
                k.to_string(),
                if old_names(k) {
                    Mode::Dropped
                } else {
                    Mode::Evicted
                },
            );
        }
    }
    if let Some(o) = s.old {
        for k in o.bundles.keys() {
            out.entry(k.clone()).or_insert(Mode::Dropped);
        }
    }
    out
}

fn unchanged(b: &Bundle, it: &Item<'_>, cold_ok: bool) -> bool {
    b.layer().is_empty() && super::super::is_complete(b, it.head, &it.head_id, cold_ok)
}

/// How a sequence is built.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// §3.5's phases, with layers and unions.
    Normal,
    /// §3.9's: the bundles the target adds first, then the transitional runtime.
    Degraded,
    /// Everything in one publication: no layer, no union, nothing retained.
    AtOnce,
}

/// Tracks which initially-active bundles and pre-existing layers remain live across planned frees
/// so replacing or dropping a bundle only frees allocations no other live bundle still shares
/// (such as cached entity tries).
struct LiveTracker<'a> {
    bundles: HashMap<&'a str, LiveEntry<'a>>,
    kept_layers: Vec<&'a [picket_bundle::overrides::OverridesPart]>,
}

struct LiveEntry<'a> {
    bundle: &'a Bundle,
    rich_dropped: bool,
}

impl<'a> LiveTracker<'a> {
    fn new(active: &'a HashMap<Arc<str>, Arc<Bundle>>, names: impl Fn(&str) -> bool) -> Self {
        let bundles = active
            .iter()
            .filter(|(k, _)| names(k))
            .map(|(k, b)| {
                (
                    &**k,
                    LiveEntry {
                        bundle: b,
                        rich_dropped: false,
                    },
                )
            })
            .collect();
        Self {
            bundles,
            kept_layers: Vec::new(),
        }
    }

    fn total(&self) -> usize {
        let mut seen = HashMap::new();
        for entry in self.bundles.values() {
            if !entry.rich_dropped {
                entry.bundle.allocations(&mut seen);
            } else {
                let mut rich_keys = HashMap::new();
                entry.bundle.patterns().rich.allocations(&mut rich_keys);
                let mut b_seen = HashMap::new();
                entry.bundle.allocations(&mut b_seen);
                for k in rich_keys.keys() {
                    b_seen.remove(k);
                }
                for o in entry.bundle.layer() {
                    o.allocations(&mut b_seen);
                }
                if let Some(p) = entry.bundle.previous() {
                    p.allocations(&mut b_seen);
                }
                seen.extend(b_seen);
            }
        }
        for layer in &self.kept_layers {
            for o in *layer {
                o.allocations(&mut seen);
            }
        }
        seen.values().fold(0usize, |n, b| n.saturating_add(*b))
    }

    /// Removes `bundle` from the live set (keeping its activation layer until phase 3 when
    /// `keep_layer` is true) and returns the exact unshared bytes freed.
    fn remove(&mut self, bundle: &str, keep_layer: bool) -> u64 {
        let before = self.total();
        if let Some(entry) = self.bundles.remove(bundle)
            && keep_layer
            && !entry.bundle.layer().is_empty()
        {
            self.kept_layers.push(entry.bundle.layer());
        }
        to_u64(before.saturating_sub(self.total()))
    }

    /// Marks `bundle`'s old `RichSegment` as replaced and returns the exact unshared bytes freed.
    fn remove_rich(&mut self, bundle: &str) -> u64 {
        let before = self.total();
        if let Some(entry) = self.bundles.get_mut(bundle) {
            entry.rich_dropped = true;
        }
        to_u64(before.saturating_sub(self.total()))
    }

    /// Adjusts a single incremental step's `frees` for shared allocations (`Whole` and
    /// `ColdSettle`'s old `rich.json`).
    fn adjust_step(&mut self, bundle: &str, cur: Option<&Bundle>, st: &mut super::Step) {
        match st.kind {
            StepKind::Whole => {
                if cur.is_some() {
                    st.frees = self.remove(bundle, true);
                }
            }
            StepKind::ColdSettle => {
                let old_rich = cur.map_or(0, |b| to_u64(b.patterns().rich.memory_usage()));
                if old_rich > 0 && st.frees >= old_rich {
                    let cold_part = st.frees.saturating_sub(old_rich);
                    let actual_rich = self.remove_rich(bundle);
                    st.frees = cold_part.saturating_add(actual_rich);
                }
            }
            _ => {}
        }
    }

    /// Drops all pre-existing activation layers at phase 3 and returns the exact unshared bytes
    /// freed.
    fn drop_layers(&mut self) -> u64 {
        let before = self.total();
        self.kept_layers.clear();
        let mut after_seen = HashMap::new();
        for entry in self.bundles.values() {
            entry.bundle.without_overrides().allocations(&mut after_seen);
        }
        let after = after_seen.values().fold(0usize, |n, b| n.saturating_add(*b));
        to_u64(before.saturating_sub(after))
    }
}

/// Builds the step sequence for `modes` (#153 §3.5; §3.9 when degraded).
fn sequence(ctx: &Ctx<'_>, modes: &BTreeMap<String, Mode>, shape: Shape) -> Vec<ObjectStep> {
    let s = ctx.s;
    let heads = s.heads;
    let at_once = shape == Shape::AtOnce;
    let names =
        |k: &str| s.target.config.bundles.contains_key(k) || s.old.is_some_and(|o| o.bundles.contains_key(k));
    let mut live = LiveTracker::new(s.active, names);
    let mut deferred_phase3: Vec<(&str, Option<&Bundle>, super::Step, bool)> = Vec::new();
    let mut begin = ObjectStep::new(Phase::Begin, None, None);
    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();
    let mut adds = Vec::new();
    let mut staged = ObjectStep::new(Phase::Staged, None, None);
    for it in &ctx.items {
        let Some(mode) = modes.get(&*it.id) else { continue };
        match mode {
            Mode::Unchanged | Mode::Dropped | Mode::Evicted => {}
            Mode::FastPath | Mode::Layer(_) | Mode::Unprotected(..) => {
                if let Mode::Layer(l @ Layer::Attach(files)) = mode
                    && !at_once
                {
                    let (ram, scratch, margin) = l.cost();
                    begin.builds = begin.builds.saturating_add(ram);
                    begin.retains = begin.retains.saturating_add(ram);
                    begin.scratch = begin.scratch.max(scratch);
                    begin.margin = begin.margin.saturating_add(margin);
                    begin.attaches.push(Attachment::Layer {
                        bundle: Arc::clone(&it.id),
                        heads: files.iter().map(|(h, _)| Arc::clone(h)).collect(),
                    });
                }
                for mut st in ctx.bundle_steps(it) {
                    live.adjust_step(&it.id, it.cur, &mut st);
                    tier2.push(object_step(Phase::Tier2, it, &st, heads, s.cold_ok, false));
                }
            }
            Mode::Union => {
                if !at_once {
                    begin.attaches.push(Attachment::Union(Arc::clone(&it.id)));
                }
                let phase = if it.head.purpose == BundlePurpose::Allow {
                    Phase::Tier1
                } else {
                    Phase::Tier2
                };
                for mut st in ctx.bundle_steps(it) {
                    if at_once {
                        live.adjust_step(&it.id, it.cur, &mut st);
                    } else {
                        deferred_phase3.push((&it.id, it.cur, st.clone(), true));
                    }
                    let o = object_step(phase, it, &st, heads, s.cold_ok, !at_once);
                    if phase == Phase::Tier1 {
                        tier1.push(o);
                    } else {
                        tier2.push(o);
                    }
                }
            }
            Mode::Added => {
                for st in ctx.bundle_steps(it) {
                    adds.push(object_step(Phase::Add, it, &st, heads, s.cold_ok, false));
                }
            }
            Mode::WholeStep(_) => {
                // One step: the whole head, loaded beside what the bundle runs (the executor's
                // `admit_whole`, at `whole_cost`), which it then replaces whole, its layer
                // aside (phase 3 drops that); undone by loading the running head whole.
                let (ram, scratch, margin) = super::whole_cost(it.head, s.cold_ok);
                let st = super::Step {
                    kind: StepKind::Whole,
                    builds: ram,
                    scratch,
                    margin: if ram == 0 { 0 } else { margin },
                    frees: if it.cur.is_some() {
                        live.remove(&it.id, true)
                    } else {
                        0
                    },
                    peak: 0,
                };
                if it.cur.is_some() {
                    tier2.push(object_step(Phase::Tier2, it, &st, heads, s.cold_ok, false));
                } else {
                    adds.push(object_step(Phase::Add, it, &st, heads, s.cold_ok, false));
                }
            }
            Mode::Staged(_) => {
                for st in ctx.bundle_steps(it) {
                    deferred_phase3.push((&it.id, it.cur, st.clone(), false));
                    let mut o = object_step(Phase::Staged, it, &st, heads, s.cold_ok, true);
                    // Replaced at phase 3, never undone: the swap is the commit point.
                    // `frees` is finalized below against `live` so shared allocations count once.
                    o.frees = 0;
                    o.retains = 0;
                    o.undo = Undo::default();
                    merge(&mut staged, o);
                }
            }
        }
    }
    // Phase 3: the verdict directories that change swap in with the config.
    for (_, _, size, replaced) in set_changes(s) {
        staged.builds = staged.builds.saturating_add(size);
        staged.frees = staged.frees.saturating_add(replaced);
    }
    // Finalize deferred Phase 3 frees (staged steps and union-retained parts) against `live` so
    // shared entity tries count once and are freed only when their last live holder leaves.
    let (staged_deferred_frees, union_shared_delta) = finalize_deferred_phase3(&mut live, deferred_phase3);
    staged.frees = staged.frees.saturating_add(staged_deferred_frees);
    // What the running config names and the target drops stays until the swap (#70).
    for k in s.active.keys() {
        if !s.target.config.bundles.contains_key(&**k) && s.old.is_some_and(|o| o.bundles.contains_key(&**k))
        {
            staged.frees = staged.frees.saturating_add(live.remove(k, false));
        }
    }
    for (p, r) in s.sets {
        if !s.target.config.verdict_sets.contains_key(p) {
            staged.frees = staged.frees.saturating_add(r.index_bytes);
        }
    }
    // The layers attached before this attempt drop too.
    let pre_existing_layer_frees = live.drop_layers();
    staged.frees = staged.frees.saturating_add(pre_existing_layer_frees);
    for it in &ctx.items {
        if let Some(b) = it.cur.filter(|b| !b.layer().is_empty()) {
            staged.drops.push(Attachment::Layer {
                bundle: Arc::clone(&it.id),
                heads: b.layer().iter().map(|o| Arc::clone(&o.head)).collect(),
            });
        }
    }
    // Phase 1 is a step only when it attaches something (#261 item 26).
    let mut out = if begin.attaches.is_empty() {
        Vec::new()
    } else {
        vec![begin]
    };
    if shape == Shape::Degraded {
        out.extend(adds);
        // When some profile's allow list grows: the transitional runtime would be the running
        // one otherwise.
        if s.old
            .is_some_and(|o| !crate::dns::runtime::transitional_allows(o, &s.target.config).is_empty())
        {
            let mut t = ObjectStep::new(Phase::Transitional, None, None);
            t.attaches.push(Attachment::Transitional);
            out.push(t);
        }
        out.extend(tier1);
        out.extend(tier2);
    } else {
        out.extend(tier1);
        out.extend(tier2);
        out.extend(adds);
    }
    // Phase 3 frees what earlier steps retained (deduplicated against shared live allocations),
    // and drops every attachment.
    let retained = out.iter().fold(0u64, |n, st| n.saturating_add(st.retains));
    staged.frees = staged
        .frees
        .saturating_add(retained.saturating_sub(union_shared_delta));
    for st in &out {
        staged.drops.extend(st.attaches.iter().cloned());
    }
    out.push(staged);
    out
}

/// Resolves deferred Phase 3 frees against `live`: returns `(staged_frees, union_shared_delta)`.
fn finalize_deferred_phase3(
    live: &mut LiveTracker<'_>,
    deferred: Vec<(&str, Option<&Bundle>, super::Step, bool)>,
) -> (u64, u64) {
    let mut staged_frees = 0u64;
    let mut union_shared_delta = 0u64;
    for (bundle, cur, mut st, is_union) in deferred {
        let raw_frees = st.frees;
        live.adjust_step(bundle, cur, &mut st);
        if is_union {
            union_shared_delta = union_shared_delta.saturating_add(raw_frees.saturating_sub(st.frees));
        } else {
            staged_frees = staged_frees.saturating_add(st.frees);
        }
    }
    (staged_frees, union_shared_delta)
}

/// Folds `o` into the aggregate step `into` (the staged step, a whole-head step).
fn merge(into: &mut ObjectStep, o: ObjectStep) {
    into.builds = into.builds.saturating_add(o.builds);
    into.scratch = into.scratch.max(o.scratch);
    into.margin = into.margin.saturating_add(o.margin);
    into.frees = into.frees.saturating_add(o.frees);
    into.retains = into.retains.saturating_add(o.retains);
    into.undo.ram = into.undo.ram.saturating_add(o.undo.ram);
    into.undo.scratch = into.undo.scratch.max(o.undo.scratch);
    into.undo.margin = into.undo.margin.saturating_add(o.undo.margin);
    for h in o.undo.unknown {
        if !into.undo.unknown.contains(&h) {
            into.undo.unknown.push(h);
        }
    }
    into.replaced.extend(o.replaced);
    into.built.extend(o.built);
    into.attaches.extend(o.attaches);
    into.drops.extend(o.drops);
}

/// The resident memory after the last of `steps` from `start`, every replaced part freed.
fn end_of(start: u64, steps: &[ObjectStep]) -> u64 {
    steps.iter().fold(start, |r, st| {
        r.saturating_add(st.builds).saturating_sub(st.frees)
    })
}

/// The first step whose peak passes `budget`, with its peak and the resident memory before it.
fn first_over(start: u64, steps: &[ObjectStep], budget: u64) -> Option<(usize, u64, u64)> {
    let mut r = start;
    for (i, st) in steps.iter().enumerate() {
        let p = r
            .saturating_add(st.builds)
            .saturating_add(st.scratch)
            .saturating_add(st.margin);
        if p > budget {
            return Some((i, p, r));
        }
        r = r.saturating_add(st.builds).saturating_sub(st.frees);
    }
    None
}

/// The peak of publishing everything at once, with no layer or union: the resident memory, every
/// new part, their largest `scratch` and each part's tolerance.
fn at_once(start: u64, steps: &[ObjectStep]) -> u64 {
    let mut builds = 0u64;
    let mut scratch = 0u64;
    let mut margin = 0u64;
    for st in steps.iter().filter(|st| st.phase != Phase::Begin) {
        builds = builds.saturating_add(st.builds);
        scratch = scratch.max(st.scratch);
        margin = margin.saturating_add(st.margin);
    }
    start
        .saturating_add(builds)
        .saturating_add(scratch)
        .saturating_add(margin)
}

/// The mode a staged bundle takes in the degraded split (§3.9), before its layer is costed.
fn split_mode(ctx: &Ctx<'_>, it: &Item<'_>, why: &[StageReason]) -> Mode {
    let whole = why.iter().any(|r| {
        matches!(
            r,
            StageReason::HashSeed | StageReason::Action | StageReason::NotLoaded | StageReason::Placement(_)
        )
    });
    if whole || it.cur.is_none() {
        return Mode::WholeStep(why.to_vec());
    }
    if it.head.purpose == BundlePurpose::Allow {
        return Mode::Union;
    }
    let configs = [ctx.s.old.map(|o| &*o.policy), Some(&*ctx.s.target.config.policy)];
    let exclude = configs
        .iter()
        .flatten()
        .any(|c| taint::roles(c, &it.id).contains(&taint::Role::Exclude));
    if exclude {
        return Mode::Union;
    }
    let Some(b) = it.cur else {
        return Mode::WholeStep(why.to_vec());
    };
    // Layers for the block-role allow items, an answer in V no longer refusing one.
    match layer_with(b, it.head, &it.head_id, false) {
        Layer::None => Mode::FastPath,
        Layer::Refused(k, w) => Mode::Unprotected(k, w),
        l => Mode::Layer(l),
    }
}

/// Plans the whole object (#153 §5.2, step 4b).
pub fn plan_object(s: &Start<'_>) -> ObjectPlan {
    let cfg = &s.target.config;
    let budget = u64::from(cfg.memory.bundle_budget_mib).saturating_mul(MIB);
    let overlay_budget = u64::from(cfg.memory.overlay_budget_mib).saturating_mul(MIB);
    let reserve = batch::reserve(budget);
    let names = |b: &str| cfg.bundles.contains_key(b) || s.old.is_some_and(|o| o.bundles.contains_key(b));
    let retained = to_u64(Bundle::memory_of(
        s.active.iter().filter(|(k, _)| names(k)).map(|(_, b)| &**b),
    ));
    let start = retained.saturating_add(s.outside);
    let mut plan = ObjectPlan {
        modes: BTreeMap::new(),
        tainted: Tainted::default(),
        steps: Vec::new(),
        batches: Vec::new(),
        outcome: Outcome::Normal,
        start,
        budget,
        reserve,
        steady: start,
        overlays: 0,
        overlay_budget,
        detach: Vec::new(),
        staged_sets: !set_changes(s).is_empty(),
        all_at_once: false,
        step_by_step: s.step_by_step,
    };

    // The bundles the target names, each with its head.
    let mut items: Vec<Item<'_>> = Vec::new();
    let mut unread: Vec<&str> = Vec::new();
    for (b, h) in &cfg.bundles {
        let Some(head) = s.heads.head(h) else {
            unread.push(b);
            continue;
        };
        items.push(Item {
            id: b.as_str().into(),
            head_id: h.as_str().into(),
            head,
            cur: s.active.get(b.as_str()).map(|b| &**b),
            layer: Layer::None,
        });
    }
    if let Some(first) = unread.first() {
        plan.outcome = Outcome::Wait {
            reason: format!("the heads of {} can't be read now", unread.join(", ")),
            at: At::Bundle {
                bundle: (*first).to_owned(),
                head: cfg.bundles.get(*first).cloned().unwrap_or_default(),
                part: "head".into(),
            },
        };
        return plan;
    }

    // What each bundle's heads say (§3.4), every bundle either config names.
    let mut facts: BTreeMap<String, BundleFacts> = BTreeMap::new();
    for it in &mut items {
        let f = match it.cur {
            Some(b) => {
                let changing =
                    !(b.layer().is_empty() && super::super::is_complete(b, it.head, &it.head_id, s.cold_ok));
                let (f, layer) = facts_of(b, Some((it.head, &it.head_id)), changing, s.cold_ok);
                it.layer = layer;
                f
            }
            None if s.old.is_some_and(|o| o.bundles.contains_key(&*it.id)) => BundleFacts {
                changing: true,
                allow_purpose: it.head.purpose == BundlePurpose::Allow,
                outside: vec![StageReason::NotLoaded],
                has_answers: it.head.has_answers,
                ..BundleFacts::default()
            },
            // The target adds it: loaded whole before phase 3, which no profile reads until then.
            None => BundleFacts {
                has_answers: it.head.has_answers,
                ..BundleFacts::default()
            },
        };
        facts.insert(it.id.to_string(), f);
    }
    if let Some(o) = s.old {
        for k in o.bundles.keys().filter(|k| !cfg.bundles.contains_key(*k)) {
            let f = s
                .active
                .get(k.as_str())
                .map(|b| facts_of(b, None, false, s.cold_ok).0)
                .unwrap_or_default();
            facts.insert(k.clone(), f);
        }
    }
    let sets: BTreeSet<String> = cfg
        .verdict_sets
        .iter()
        .filter(|(p, h)| s.sets.get(*p).is_none_or(|r| r.head != **h))
        .map(|(p, _)| p.clone())
        .chain(
            s.sets
                .keys()
                .filter(|p| !cfg.verdict_sets.contains_key(*p))
                .cloned(),
        )
        .collect();
    plan.tainted = taint::closure(s.old.map(|o| &*o.policy), &cfg.policy, &facts, &sets);
    let ctx = Ctx { s, items };
    plan.modes = modes(&ctx, &plan.tainted);

    // The target's overlays, held to overlay_budget_mib as a steady state (§5.2).
    let mut overlays = 0u64;
    for it in &ctx.items {
        overlays = overlays.saturating_add(match (plan.modes.get(&*it.id), it.cur) {
            (Some(Mode::Unchanged), Some(b)) => to_u64(b.overlay_bytes()),
            (_, cur) => overlay_floor(cur, it.head, s.cold_ok),
        });
    }
    for (p, h) in &cfg.verdict_sets {
        if let Some(r) = s.sets.get(p).filter(|r| r.head == *h) {
            overlays = overlays.saturating_add(r.overlay_bytes);
        }
    }
    plan.overlays = overlays;

    let mut steps = sequence(&ctx, &plan.modes, Shape::Normal);
    let steady = end_of(start, &steps);
    plan.steady = steady;
    // What readers and stuck queries hold goes in time: it isn't the target's.
    if steady.saturating_sub(s.waitable) > budget {
        plan.outcome = Outcome::Refused(Refusal {
            step: None,
            peak: steady,
            budget,
            reason: format!(
                "bundles and verdict directories would take {} MiB once this config is live, over \
                 bundle_budget_mib {}",
                steady.div_ceil(MIB),
                cfg.memory.bundle_budget_mib
            ),
            at: steady_at(&ctx, &plan.modes, budget, Share::Memory),
        });
        plan.steps = steps;
        return plan;
    }
    if overlays > overlay_budget {
        plan.outcome = Outcome::Refused(Refusal {
            step: None,
            peak: overlays,
            budget: overlay_budget,
            reason: format!(
                "overlays would take {} MiB once this config is live, over overlay_budget_mib {}",
                overlays.div_ceil(MIB),
                cfg.memory.overlay_budget_mib
            ),
            at: steady_at(&ctx, &plan.modes, overlay_budget, Share::Overlays),
        });
        plan.steps = steps;
        return plan;
    }

    // Everything at once: one batch publishing only the target, with no layer or union. Its
    // first step needs no reserve, so a single step only has to fit.
    let one = sequence(&ctx, &plan.modes, Shape::AtOnce);
    let all = at_once(start, &one);
    if !s.step_by_step && all.saturating_add(if one.len() <= 1 { 0 } else { reserve }) <= budget {
        plan.all_at_once = true;
        plan.batches = vec![batch::whole(start, &one)];
        plan.steps = one;
        if s.leftover {
            plan.outcome = after_degraded();
        }
        return plan;
    }

    // Step by step: the staged step may detach replaced verdict directories first (§3.9 tries
    // that before splitting the staged group).
    let mut degraded: Option<Degraded> = None;
    // The staged step is over the budget: the degraded re-plan splits the staged group. Any
    // other step over it splits nothing, as splitting lowers no step but the staged one; the
    // re-plan only drops layers then.
    let mut split_staged = false;
    let mut detached: Option<Degraded> = None;
    if let Some((i, peak, before)) = first_over(start, &steps, budget) {
        // Retried while what readers and stuck queries hold is all that is in the way: before
        // detaching or degrading (#153 §5.3, record 0150's order).
        if s.waitable > 0 && first_over(start.saturating_sub(s.waitable), &steps, budget).is_none() {
            let name = steps.get(i).map_or_else(|| "a step".to_owned(), ObjectStep::name);
            let at = step_at(&ctx, &plan.modes, steps.get(i), before, budget);
            plan.outcome = waiting(&name, peak, cfg.memory.bundle_budget_mib, s.waitable, at);
            plan.steps = steps;
            return plan;
        }
        let staged = steps.get(i).is_some_and(|st| st.phase == Phase::Staged);
        let mut fixed = false;
        if staged {
            let mut detach: Vec<(String, String, u64)> = set_changes(s)
                .into_iter()
                .filter(|c| c.3 > 0)
                .map(|(p, h, _, replaced)| (p, h, replaced))
                .collect();
            detach.sort_by_key(|d| std::cmp::Reverse(d.2));
            let mut need = peak.saturating_sub(budget);
            let mut chosen = Vec::new();
            for d in detach {
                if need == 0 {
                    break;
                }
                need = need.saturating_sub(d.2);
                chosen.push(d);
            }
            if need == 0 && !chosen.is_empty() {
                // Detached before the staged step builds: what they held is gone by then, so the
                // swap no longer frees it.
                let freed = chosen.iter().fold(0u64, |n, d| n.saturating_add(d.2));
                let mut trial = steps.clone();
                if let Some(st) = trial.get_mut(i) {
                    st.frees = st.frees.saturating_sub(freed);
                }
                if first_over_detached(start, &trial, budget, i, freed).is_none() {
                    steps = trial;
                    // Lookups go to the providers until the new sets swap in: degraded (§3.9).
                    detached = Some(Degraded {
                        reason: DegradedReason::Headroom,
                        split: Vec::new(),
                        taint: BTreeMap::new(),
                        dropped: chosen
                            .iter()
                            .map(|(p, _, _)| format!("verdict set {p}: detached until the config swap"))
                            .collect(),
                        peak,
                        headroom: budget.saturating_sub(before),
                    });
                    plan.detach = chosen;
                    fixed = true;
                }
            }
        }
        if !fixed {
            split_staged = staged;
            degraded = Some(Degraded {
                reason: DegradedReason::Headroom,
                split: Vec::new(),
                taint: BTreeMap::new(),
                dropped: Vec::new(),
                peak,
                headroom: budget.saturating_sub(before),
            });
        }
    }
    // The testkit's degraded tuning: a staged group that fits splits all the same.
    if s.split_staged
        && degraded.is_none()
        && detached.is_none()
        && plan.modes.values().any(|m| matches!(m, Mode::Staged(_)))
        && let Some((last, rest)) = steps.split_last()
    {
        split_staged = true;
        let before = end_of(start, rest);
        degraded = Some(Degraded {
            reason: DegradedReason::Headroom,
            split: Vec::new(),
            taint: BTreeMap::new(),
            dropped: Vec::new(),
            peak: before
                .saturating_add(last.builds)
                .saturating_add(last.scratch)
                .saturating_add(last.margin),
            headroom: budget.saturating_sub(before),
        });
    }
    if let Some(mut d) = degraded {
        let (modes, seq) = degrade(&ctx, &plan.modes, start, budget, &mut d, split_staged);
        plan.modes = modes;
        steps = seq;
        if let Some((i, peak, before)) = first_over(start, &steps, budget) {
            let name = steps.get(i).map_or_else(|| "a step".to_owned(), ObjectStep::name);
            let at = step_at(&ctx, &plan.modes, steps.get(i), before, budget);
            plan.outcome =
                if s.waitable > 0 && first_over(start.saturating_sub(s.waitable), &steps, budget).is_none() {
                    waiting(&name, peak, cfg.memory.bundle_budget_mib, s.waitable, at)
                } else {
                    over_budget(name, peak, before, budget, cfg.memory.bundle_budget_mib, at)
                };
            plan.steps = steps;
            return plan;
        }
        plan.outcome = Outcome::Degraded(d);
    } else if let Some(d) = detached {
        plan.outcome = Outcome::Degraded(d);
    } else if s.leftover {
        plan.outcome = after_degraded();
    }
    plan.batches = if s.step_by_step {
        batch::single(start, &steps, 0, budget, &plan.detach)
    } else {
        batch::batches(start, &steps, budget, reserve, &plan.detach)
    };
    plan.steps = steps;
    plan
}

/// The refusal of step `name`, which would peak at `peak` with `before` resident.
fn over_budget(name: String, peak: u64, before: u64, budget: u64, budget_mib: u32, at: At) -> Outcome {
    Outcome::Refused(Refusal {
        reason: format!(
            "{name} would peak at {} MiB with {} MiB resident, over bundle_budget_mib {budget_mib}",
            peak.div_ceil(MIB),
            before.div_ceil(MIB),
        ),
        step: Some(name),
        peak,
        budget,
        at,
    })
}

fn waiting(step: &str, peak: u64, budget_mib: u32, waitable: u64, at: At) -> Outcome {
    Outcome::Wait {
        reason: format!(
            "{step} would peak at {} MiB, over bundle_budget_mib {budget_mib}, until readers \
             release {} MiB of replaced verdict directories and parts",
            peak.div_ceil(MIB),
            waitable.div_ceil(MIB)
        ),
        at,
    }
}

/// What a step's peak adds up, as [`merge`] and [`first_over`] count it.
#[derive(Clone, Copy, Default)]
struct Cost {
    builds: u64,
    scratch: u64,
    margin: u64,
}

impl Cost {
    fn add(&mut self, (builds, scratch, margin): (u64, u64, u64)) {
        self.builds = self.builds.saturating_add(builds);
        self.scratch = self.scratch.max(scratch);
        self.margin = self.margin.saturating_add(margin);
    }

    fn over(&self, resident: u64, budget: u64) -> bool {
        resident
            .saturating_add(self.builds)
            .saturating_add(self.scratch)
            .saturating_add(self.margin)
            > budget
    }
}

/// The component a step over `budget` names (#153 §5.3), `resident` bytes before it: a bundle
/// step's bundle and part; in phase 1, the bundle whose layer takes it over; in the staged step,
/// the staged bundle's part or the verdict directory with which it passes, in the order the step
/// builds them; the config otherwise (the transitional runtime, or nothing of the step's own).
fn step_at(
    ctx: &Ctx<'_>,
    modes: &BTreeMap<String, Mode>,
    st: Option<&ObjectStep>,
    resident: u64,
    budget: u64,
) -> At {
    let Some(st) = st else { return At::Config };
    let item = |b: &str| ctx.items.iter().find(|it| &*it.id == b);
    if let (Some(b), Some(k)) = (st.bundle.as_deref(), st.kind.as_ref()) {
        return item(b).map_or(At::Config, |it| At::bundle(it, k.part()));
    }
    let mut c = Cost::default();
    match st.phase {
        Phase::Begin => {
            for it in &ctx.items {
                if let Some(Mode::Layer(l @ Layer::Attach(_))) = modes.get(&*it.id) {
                    c.add(l.cost());
                    if c.over(resident, budget) {
                        return At::bundle(it, "overrides".into());
                    }
                }
            }
        }
        Phase::Staged => {
            for it in &ctx.items {
                if !matches!(modes.get(&*it.id), Some(Mode::Staged(_))) {
                    continue;
                }
                for bs in ctx.bundle_steps(it) {
                    c.add((bs.builds, bs.scratch, bs.margin));
                    if c.over(resident, budget) {
                        return At::bundle(it, bs.kind.part());
                    }
                }
            }
            for (provider, head, size, _) in set_changes(ctx.s) {
                c.add((size, 0, 0));
                if c.over(resident, budget) {
                    return At::Set { provider, head };
                }
            }
        }
        _ => {}
    }
    At::Config
}

/// Which share of the target's steady state [`steady_at`] counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Share {
    /// Its bundles and verdict directories, against `bundle_budget_mib`.
    Memory,
    /// Their overlays, against `overlay_budget_mib`.
    Overlays,
}

/// The component a refusal of the target's steady state names (#153 §5.3): what stays as it is
/// counted first, then each changed bundle (in the order the target names them) and each
/// changed verdict directory, and the first with which the total passes `budget` is named; the
/// config when what stays passes it alone. A bundle counts as its steps leave it (no layer: the
/// config swap drops it), a directory at its head's size; overlays as [`plan_object`] counts
/// them (a changed directory's none).
fn steady_at(ctx: &Ctx<'_>, modes: &BTreeMap<String, Mode>, budget: u64, share: Share) -> At {
    let s = ctx.s;
    let changes = set_changes(s);
    let unchanged = |it: &Item<'_>| matches!(modes.get(&*it.id), Some(Mode::Unchanged));
    let bundle = |it: &Item<'_>| -> u64 {
        let cur = it.cur;
        match share {
            Share::Overlays if unchanged(it) => cur.map_or(0, |b| to_u64(b.overlay_bytes())),
            Share::Overlays => overlay_floor(cur, it.head, s.cold_ok),
            Share::Memory => {
                let now = cur.map_or(0, |b| to_u64(b.memory_usage().saturating_sub(b.layer_bytes())));
                if unchanged(it) {
                    return now;
                }
                let (builds, frees) = ctx.bundle_steps(it).iter().fold((0u64, 0u64), |(b, f), st| {
                    (b.saturating_add(st.builds), f.saturating_add(st.frees))
                });
                now.saturating_add(builds).saturating_sub(frees)
            }
        }
    };
    let stays = |p: &str| s.sets.get(p).filter(|_| !changes.iter().any(|c| c.0 == p));
    let mut total = 0u64;
    for it in ctx.items.iter().filter(|it| unchanged(it)) {
        total = total.saturating_add(bundle(it));
    }
    for (p, h) in &s.target.config.verdict_sets {
        if let Some(r) = stays(p) {
            total = total.saturating_add(match share {
                Share::Memory => r.index_bytes,
                Share::Overlays if r.head == *h => r.overlay_bytes,
                Share::Overlays => 0,
            });
        }
    }
    for it in ctx.items.iter().filter(|it| !unchanged(it)) {
        total = total.saturating_add(bundle(it));
        if total > budget {
            return At::bundle(it, "head".into());
        }
    }
    if share == Share::Memory {
        for (provider, head, size, _) in changes {
            total = total.saturating_add(size);
            if total > budget {
                return At::Set { provider, head };
            }
        }
    }
    At::Config
}

/// [`first_over`] once `freed` bytes of detached directories are gone before step `at`.
fn first_over_detached(
    start: u64,
    steps: &[ObjectStep],
    budget: u64,
    at: usize,
    freed: u64,
) -> Option<usize> {
    let mut r = start;
    for (i, st) in steps.iter().enumerate() {
        if i == at {
            r = r.saturating_sub(freed);
        }
        let p = r
            .saturating_add(st.builds)
            .saturating_add(st.scratch)
            .saturating_add(st.margin);
        if p > budget {
            return Some(i);
        }
        r = r.saturating_add(st.builds).saturating_sub(st.frees);
    }
    None
}

fn after_degraded() -> Outcome {
    Outcome::Degraded(Degraded {
        reason: DegradedReason::AfterDegraded,
        split: Vec::new(),
        taint: BTreeMap::new(),
        dropped: Vec::new(),
        peak: 0,
        headroom: 0,
    })
}

/// The degraded re-plan (#153 §3.9): with `split_staged`, the staged group's bundles swap part
/// by part. The split bundles' layers attach in bundle order while the whole sequence still fits
/// with them; the others are dropped. Only if the sequence still doesn't fit, the layers of
/// bundles in normal mode go the same way, and each bundle whose layer goes is split too: listed,
/// with why (`layer_budget`), as its profile loses the guarantee. Returns the modes and the
/// sequence; `d` gets the bundles split, why each staged and the protections dropped.
fn degrade(
    ctx: &Ctx<'_>,
    normal: &BTreeMap<String, Mode>,
    start: u64,
    budget: u64,
    d: &mut Degraded,
    split_staged: bool,
) -> (BTreeMap<String, Mode>, Vec<ObjectStep>) {
    let mut modes = normal.clone();
    let mut dropped = Vec::new();
    for it in ctx.items.iter().filter(|_| split_staged) {
        if let Some(Mode::Staged(why)) = normal.get(&*it.id) {
            let m = split_mode(ctx, it, why);
            if let Mode::Unprotected(_, w) = &m {
                dropped.push(format!("{}: {w}", it.id));
            }
            d.split.push(it.id.to_string());
            d.taint.insert(it.id.to_string(), why.clone());
            modes.insert(it.id.to_string(), m);
        }
    }
    const NO_ROOM: &str = "its layer doesn't fit the budget";
    let mut seq = sequence(ctx, &modes, Shape::Degraded);
    // The split bundles' layers first, then the others'.
    for split in [true, false] {
        if first_over(start, &seq, budget).is_none() {
            break;
        }
        let layered: Vec<String> = modes
            .iter()
            .filter(|(b, m)| matches!(m, Mode::Layer(Layer::Attach(_))) && d.split.contains(b) == split)
            .map(|(b, _)| b.clone())
            .collect();
        // Drop all, then add back each that fits, in bundle order.
        let wanted: Vec<(String, Mode)> = layered
            .iter()
            .filter_map(|b| modes.get(b).map(|m| (b.clone(), m.clone())))
            .collect();
        for b in &layered {
            modes.insert(b.clone(), Mode::Unprotected(NoLayer::Budget, NO_ROOM.into()));
        }
        for (b, m) in wanted {
            let before = modes.insert(b.clone(), m);
            let trial = sequence(ctx, &modes, Shape::Degraded);
            if first_over(start, &trial, budget).is_some() {
                if let Some(prev) = before {
                    modes.insert(b.clone(), prev);
                }
                dropped.push(format!("{b}: {NO_ROOM}"));
                if !split {
                    d.split.push(b.clone());
                    d.taint
                        .insert(b.clone(), vec![StageReason::LayerBudget(NO_ROOM.into())]);
                }
            }
        }
        seq = sequence(ctx, &modes, Shape::Degraded);
    }
    d.dropped = dropped;
    (modes, seq)
}

#[cfg(test)]
mod tests;
