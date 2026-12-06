//! Bundle and verdict-set activation (edge.md §3, §10, §13, §17; bundles.md §6–§7; edge-unifi.md §1).
//!
//! [`BundleManager`] makes a config object live ([`EdgeActivator`] is the foundation's
//! [`Activator`]): it downloads what the heads the object names lack, verifies every blob, builds
//! each part off the hot path and swaps it in with a new `versions` block, then swaps the config
//! itself in, then unloads the bundles and verdict sets the object no longer names.
//!
//! - **One activation at a time** (a lock), **one part at a time** within a bundle head, each
//!   swap waiting until the part it replaced is freed, so the peak extra RAM is one part
//!   (bundles.md §6). A split or merge swaps all its shards at once, and so does a shard number
//!   the head gives another hash range (#153 step 0): the peak is then every shard of the group,
//!   and the budget check counts the shards it replaces too. A query holds the
//!   active state it loaded for its whole life (its lookups wait up to `before_answer_budget_ms`, at most
//!   60 s, and resolution up to 3.5 s), so the wait has no short bound: past
//!   [`WAIT_FREED_MAX`] (2 min) a part still held is taken to be held by a stuck query, and the
//!   swap goes ahead with a warning naming the part (the bound is a policy choice).
//! - **Steps of a head:** first the head itself (every part it leaves unchanged moves to it at
//!   once, so even a head that changes none of them gets one), then cold upserts, hot swaps, IP
//!   shards, the patterns segment, and cold deletes, in the order bundles.md §2 "Moves" requires:
//!   while a head moves keys, the cold part it replaces stays behind the new one (the union, the
//!   new value winning), and is dropped only once every hot swap is done, so a key moving between
//!   the parts is never in neither. A head without a cold part keeps the previous one until then
//!   ([`picket_bundle::matcher::Bundle::drop_previous_cold`]). Each step logs `activated` with
//!   its part; the completion `activated` (no part) once every part the head needs is active.
//! - **A head that fails part-way** keeps the parts already swapped; the convergence loop retries
//!   the rest with backoff. Without a usable SSD, cold parts and verdict sets don't hold an
//!   activation up: `versions.not_loaded` names them until they load.
//! - **Budgets** (edge.md §17): before each swap, and after each part a whole head loads, the
//!   bundles the target config keeps (hot parts, cold filters and separator directories) and
//!   the verdict sets' separator directories must stay within
//!   `memory.bundle_budget_mib`, and their overlays plus the verdict sets' within
//!   `memory.overlay_budget_mib`: the steady state core checks (bundles.md §2 "Budget"). A part
//!   that doesn't fit isn't swapped in: the step fails at stage `budget` (an `activation_failed`
//!   event core sees) and the object waits for core to send another. Every object is capped by
//!   the budgets before it is fetched ([`store::Caps`]).
//!   Core holds the whole configuration, including unrelated policy updates, if the required
//!   verdict directories alone exceed this budget: every synced provider must remain available
//!   on every edge. Serialized directory bytes equal their resident charge here.
//! - **Activation peak** (bundles.md §6 "Activation": one part extra; "if memory is short"):
//!   everything resident meanwhile counts too, the bundles the target config drops and the
//!   version a whole head replaces included. When that passes `bundle_budget_mib`, memory is
//!   short: resident bundles nothing runs with (the target drops them and the running config
//!   doesn't name them) are unloaded ahead of the swap, each waited on until freed. A bundle the
//!   running config names (block, allow or scope alike) is never unloaded before the target is
//!   live (#70): the running policy stays whole whatever happens to the activation, so a failed
//!   one has nothing to restore. If the peak still passes the budget, the step fails at stage
//!   `budget` (not retried until core sends another object, so nothing is loaded and unloaded
//!   again and again), its reason naming the peak, the bundles held for the running config and
//!   what would make it fit: a budget of at least the peak, or the change made in two configs.
//! - **active.json** ([`record`]) is written next to the files at every step. A start from disk
//!   runs the stored config's plan, each head it names loaded whole from the store, else core; a
//!   bundle whose head loads from neither serves the record's head, else is left out, and the
//!   start raises `activation_unstaged` (`start_from_disk`) and serves a leftover until the next
//!   config swap (#153 §3.7 Restart).
//! - **Locations** ([`store`]): the SSD while it passes, memory only in the first 10 minutes after
//!   start, the eMMC copy after that while the SSD fails. A background task follows the SSD:
//!   loading cold parts and verdict sets once it passes, moving the hot files there (every file of
//!   each head a restart may load: the running config's, each bundle's active and previous head;
//!   each written and synced, then the record, each checked, and only then the eMMC copy
//!   deleted; any failure stops the move and keeps the copy), unloading them when it fails, and
//!   filling the eMMC copy after the start window. A move or fill that didn't complete stays
//!   pending and is retried at each follower round until it does; whether the fill completed is
//!   tracked, never inferred from the copy's `active.json` (activation steps write that too).
//!   Files placed are remembered, so a round with nothing new to move re-hashes nothing, and
//!   `active.json` is rewritten only when it changes.
//! - **Start from disk** (edge.md §3): while no config runs, each attempt reads `active.json`
//!   again, so a drive mounted after edge startup is used as soon as it passes.
//! - **Page files** ([`pages`]): read a page at a time; a page failing its checksum makes the file
//!   be deleted and fetched again, logged as `page_file_refetched`. A file fetched again (same
//!   BLAKE3, so the same bytes) that still has a bad page is a hard failure, however long after
//!   the refetch it fails again: logged once more with `still_bad`, and not fetched again while
//!   the file on disk still matches its BLAKE3 (fetching it again would bring the same bytes),
//!   checked after a backoff (doubling); reads fail open meanwhile.
//! - **Verdict sets** of a config load before it goes live and are swapped in with it, so a config
//!   that fails leaves the running one's sets as they were.
//! - **Garbage:** after an activation, files neither the active nor the previous head of a bundle
//!   or verdict set uses (nor a cold part still being read) are deleted.

pub mod counts;
pub mod executed;
pub mod journal;
pub mod load;
pub mod pages;
pub mod plan;
pub mod record;
pub mod store;
mod unstaged;
pub mod verdicts;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tokio::sync::mpsc;

use picket_api::edge_config::EdgeConfig;

use crate::desired::Desired;
use picket_api::logs::{Versions, event_kind};
use picket_api::session::NotLoadedPart;
use picket_bundle::alloc::Allowance;
use picket_bundle::head::{Head, IpShardRef, PATTERNS, RICH, ShardRef};
use picket_bundle::matcher::{Bundle, Cold, ColdPart};
use picket_bundle::overrides::OverridesPart;
use picket_bundle::reader::{ColdShard, HotShard, IpShard};
use picket_bundle::rich::{EntityCache, RichSegment};
use picket_bundle::verdict::VerdictSet;

use crate::dns::filter::ActiveBundles;
use crate::dns::runtime::DnsRuntime;
use crate::edge::{ActiveState, Edge};
use crate::hooks::{Activation, ActivationTarget, Activator, Component, HaveProvider};
use crate::logs::fields;
use load::{HeadInfo, Loader};
use pages::{FilePages, Owner};
use plan::object::Mode;
use record::{ConfigMaps, Record};
use store::StepError;

const MIB: usize = 1 << 20;
/// The longest a swap waits for the part it replaced to be freed (bundles.md §6): well past the
/// longest a query holds the active state (`before_answer_budget_ms` ≤ 60 s plus resolution).
pub const WAIT_FREED_MAX: Duration = Duration::from_secs(120);

/// Observes every snapshot the bundle activator publishes, including the config going live.
#[cfg(feature = "testkit")]
#[doc(hidden)]
pub trait PublicationObserver: std::fmt::Debug + Send + Sync {
    /// Runs synchronously just after the store, while activation holds its lock. Test observers
    /// may read pages here, or run queries through the DNS pipeline on `edge` (the state just
    /// stored is the one they load; the object-level gate of #153 §3.11 does this).
    fn published(&self, edge: &Edge, state: &ActiveState);
}

/// Knobs tests shorten.
#[derive(Clone, Debug)]
pub struct BundleTuning {
    /// The longest wait for a replaced part to be freed before the next swap
    /// ([`WAIT_FREED_MAX`]).
    pub wait_freed: Duration,
    /// How often the SSD follower re-checks locations without a state change.
    pub follow_every: Duration,
    /// How often a start from disk is retried while nothing runs.
    pub start_retry: Duration,
    /// First and largest delay before a failed page-file refetch is tried again.
    pub refetch_backoff: (Duration, Duration),
    /// The compressed deltas fetched and applied together.
    pub chain_run: usize,
    /// A failed attempt goes back to the state it started from (#153 §3.7, [`BundleManager::
    /// revert`]). Off, a failed attempt stays part-way and is retried from there, as before
    /// step 6.
    pub revert: bool,
    #[cfg(feature = "testkit")]
    /// Called for every intermediate and complete publication when installed by a test.
    #[doc(hidden)]
    pub observe: Option<Arc<dyn PublicationObserver>>,
    /// Each step of the object's plan its own batch, and never everything at once
    /// ([`plan::batch::single`]): the publications the tests of single steps check.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub step_by_step: bool,
    /// Every staged group split part by part, as when its step doesn't fit (a degraded
    /// transition, #153 §3.9): the publications the degraded gate checks.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub split_staged: bool,
    /// The `bundle_budget_mib` a revert plans its publications within and checks them against,
    /// in place of its attempt's, when not 0 ([`BundleManager::revert_config`]): headroom that
    /// grew or shrank since the attempt's batches were cut, set by the tests of the revert's
    /// batching once they know the sizes.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub revert_budget_mib: Arc<std::sync::atomic::AtomicU32>,
    /// Every bundle step after the first of its batch short of its allowance, as when what it
    /// builds beside the batch's earlier steps outgrows what the plan gave it: the batch is
    /// re-planned as single steps from it (#153 §3.7).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub short_beside: bool,
}

impl Default for BundleTuning {
    fn default() -> Self {
        Self {
            wait_freed: WAIT_FREED_MAX,
            follow_every: Duration::from_secs(60),
            start_retry: Duration::from_secs(5),
            refetch_backoff: (Duration::from_secs(5), Duration::from_secs(300)),
            chain_run: load::CHAIN_RUN,
            revert: true,
            #[cfg(feature = "testkit")]
            observe: None,
            #[cfg(feature = "testkit")]
            step_by_step: false,
            #[cfg(feature = "testkit")]
            split_staged: false,
            #[cfg(feature = "testkit")]
            revert_budget_mib: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            #[cfg(feature = "testkit")]
            short_beside: false,
        }
    }
}

/// What a step of the batch under way starts from ([`BundleManager::step_mark`]): the versions
/// the batch built so far, and whether it holds a runtime.
struct StepMark {
    pending: Vec<(String, Arc<Bundle>)>,
    dns: bool,
}

/// What `have.in_progress` and `have.activation.steps` report.
#[derive(Clone, Debug, Default)]
struct Progress {
    bundles: BTreeMap<String, Vec<String>>,
    verdict_sets: BTreeMap<String, Vec<String>>,
    /// The bundles and verdict sets the attempt under way has to change, and how many it has.
    total: u32,
    done: u32,
}

/// Parsed heads by id (#119: an activation's preflight parses every head before the first
/// swap, and the steps that follow read them here). Bounded by count and by the bytes they were
/// parsed from; past either, the cache starts over (a head a step needs again is read from disk).
#[derive(Default)]
struct HeadCache {
    map: HashMap<String, Arc<HeadInfo>>,
    bytes: usize,
}

/// Most bytes of head files the parsed heads in the cache stand for (README §2 Bounded). Heads
/// are kilobytes; one head may be up to [`store::MAX_HEAD`] and is still held alone.
const MAX_HEAD_CACHE_BYTES: usize = 32 * MIB;

/// Most entries of `have.activation.not_loaded` (README §2 Bounded).
const MAX_NOT_LOADED: usize = 64;

/// The outcome of an activation a step failed.
fn outcome(e: StepError) -> Activation {
    if e.permanent {
        Activation::Failed {
            at: Box::new(Component::config()),
            stage: e.stage.into(),
            reason: e.reason,
        }
    } else {
        Activation::Retry {
            at: Box::new(Component::config()),
            stage: e.stage.into(),
            reason: e.reason,
        }
    }
}

/// The cold part a head's cold phase started from: (the head, the part).
type ColdBase = (Arc<str>, Arc<ColdPart>);

/// What phase 3 drops from one bundle (#153 §3.5): its layer's files and its retained version,
/// lingering while queries hold them.
type Dropped = (
    Vec<Weak<picket_bundle::overrides::OverridesData>>,
    Option<Weak<Bundle>>,
);

/// How [`BundleManager::swap_inner`] updates `ActiveState.attempt_id` (#153 §4).
#[derive(Clone, Copy)]
enum SwapAttempt {
    /// Normal publication of the active attempt: tags `attempt_id`, sets `published = true`, and
    /// supersedes any prior deferred detached-set revert context.
    Tag,
    /// Unloading bundles unreferenced by the running config: preserves `prev.attempt_id` without
    /// marking the active attempt published.
    Preserve,
    /// Full revert back to steady state `O`: clears `attempt_id` to `None`.
    Clear,
}

/// Bundle and verdict-set state that survives activations.
pub struct BundleManager {
    pub pages: Arc<FilePages>,
    lock: tokio::sync::Mutex<()>,
    record: Mutex<Record>,
    heads: Mutex<HeadCache>,
    rich: Mutex<HashMap<String, Weak<RichSegment>>>,
    entities: Arc<EntityCache>,
    verified: Mutex<HashSet<String>>,
    progress: ArcSwap<Progress>,
    sets: ArcSwap<HashMap<String, Arc<verdicts::ActiveSet>>>,
    directories: Mutex<verdicts::PublishedDirectories>,
    /// The sets published, for the page files a held one keeps ([`Self::held_set_files`]).
    published_sets: Mutex<verdicts::PublishedSets>,
    /// The verdict-set heads the running config names (`not_loaded` lists those not active).
    wanted_sets: ArcSwap<BTreeMap<String, String>>,
    /// The set each lookup client has attached, by provider.
    attached: Mutex<HashMap<String, Arc<str>>>,
    /// Per bundle: the cold part the current head's cold phase started from (the union's older
    /// half), so a retried step doesn't nest another one.
    cold_base: Mutex<HashMap<String, ColdBase>>,
    refetch: Arc<pages::RefetchQueue>,
    refetch_rx: Mutex<Option<mpsc::Receiver<String>>>,
    /// Bounds verdict-set page reads (#120).
    set_gate: Arc<pages::ReadGate>,
    /// A move of the hot files to the SSD, or the eMMC copy's fill, hasn't completed: retried at
    /// each follower round.
    placement_pending: AtomicBool,
    /// The eMMC copy's fill completed (edge-unifi.md §1): tracked, never inferred from the copy's
    /// `active.json`, which every activation step writes there during an SSD failure.
    emmc_filled: AtomicBool,
    /// Recursive removal of the eMMC copy failed after moving hot files to the SSD: keep retrying
    /// `remove_dir_all` on subsequent SSD rounds even if `active.json` was already removed.
    emmc_cleanup_pending: AtomicBool,
    /// Files placed for a move to the SSD this run.
    placed: Mutex<Placed>,
    /// What the activation under way failed on, until [`Self::activate`] hands it out with the
    /// outcome (under the activation lock); `None` for a failure of the config itself.
    failed_at: Mutex<Option<Component>>,
    /// Wakes the follower ahead of its next round (a part was unloaded to be placed again).
    follow_now: tokio::sync::Notify,
    /// The follower or a placement left a bundle alone while a journal was pending (#153 §3.7):
    /// it is woken once the journal drops.
    follow_deferred: AtomicBool,
    /// When the revert's pin wait under way began (testkit: tests wait for it).
    #[cfg(feature = "testkit")]
    pin_wait_since: Mutex<Option<std::time::Instant>>,
    /// The heads each published bundle holds ([`serving_heads`]), as of the last publication:
    /// `have` reports them (#153 §5.4).
    serving: ArcSwap<BTreeMap<String, Vec<String>>>,
    /// The follower's last failure for each part it couldn't load, by (`bundle` or
    /// `verdict_set`, id): the reason `have.activation.not_loaded` gives.
    follow_failed: Mutex<BTreeMap<(&'static str, String), String>>,
    /// `have.activation.not_loaded`, republished with `versions`.
    not_loaded: ArcSwap<Vec<NotLoadedPart>>,
    /// Replaced parts still held past their `wait_freed` deadline: counted as resident until the
    /// queries holding them end (#153 §5.2).
    lingering: Mutex<Vec<Lingering>>,
    /// The verdict directories the attempt under way moves to, by provider (its plan): the
    /// steady state the per-step checks count in place of the running directories.
    target_dirs: Mutex<HashMap<String, usize>>,
    /// The verdict sets whose heads the last plan was given (testkit).
    #[cfg(feature = "testkit")]
    planned_sets: Mutex<Vec<String>>,
    /// Running verdict sets detached by a degraded replacement during the attempt under way: while
    /// non-empty, revert keeps `ActiveState.attempt_id` set and defers `activation_reverted` until
    /// the follower loads the running config's sets again.
    detached_sets: Mutex<BTreeSet<String>>,
    /// Attempt context waiting for [`Self::detached_sets`] to finish reloading in `follow_locations`
    /// before clearing `ActiveState.attempt_id` and emitting `activation_reverted`.
    detached_revert: Mutex<Option<AttemptCtx>>,
    /// The non-disk activation attempt currently running under `self.lock` (#153 §4).
    attempt: Mutex<Option<AttemptCtx>>,
    /// Summaries of recent non-disk activation attempts keyed by `attempt_id`, so `Convergence::fail`
    /// still retrieves this attempt's window fields even if `follow_locations` restores an earlier
    /// attempt's deferred revert concurrently (#153 §4).
    recent_attempts: Mutex<VecDeque<AttemptSummary>>,
    /// The staged group the attempt under way has built (#153 §3.5): each bundle's next version,
    /// resident beside the one serving until phase 3 publishes it with the config.
    staged: Mutex<Vec<(String, Arc<Bundle>)>>,
    /// The versions the batch under way has built (#153 §3.5): published together at its end,
    /// resident beside the ones serving until then.
    pending: Mutex<Vec<(String, Arc<Bundle>)>>,
    /// The transitional runtime the batch under way publishes (#153 §3.9, degraded only).
    pending_dns: Mutex<Option<Arc<DnsRuntime>>>,
    /// What the last attempt's preflight approved and what it did ([`executed::Executed`]).
    executed: Mutex<executed::Executed>,
    /// A revert that hasn't completed ([`RevertPending`]).
    revert_pending: Mutex<Option<RevertPending>>,
    /// A revert runs ([`Self::revert`], from [`Self::reverted`] or [`Self::pending_revert`]).
    revert_running: AtomicBool,
    /// When the revert under way or pending began ([`Self::reverting`]), and the instant, for
    /// the time it spends ([`counts::Reverts::reverting_ms`]).
    reverting_since: Mutex<Option<(picket_api::time::Timestamp, Instant)>>,
    /// What `status` counts of the activations since the edge started (#153 §7).
    counts: Mutex<counts::Counts>,
    /// The attempt under way runs from a leftover (`after_degraded`): for another target, or
    /// for a target whose failed attempt was degraded.
    leftover: AtomicBool,
    /// The attempt under way runs a degraded plan (§3.9): should its revert stop, its resume is
    /// degraded too (§3.7).
    degraded: AtomicBool,
    /// The last start from disk serves heads other than its stored config's (#153 §3.7 Restart):
    /// a leftover until the next config swap, so every attempt from it is `after_degraded`.
    disk_leftover: AtomicBool,
    /// A start from disk runs: a bundle head it can't load falls back ([`Self::fall_back`]),
    /// reported by its `activation_unstaged` event, not `activation_failed`.
    from_disk: AtomicBool,
    /// The activation under way is cautious ([`ActivationTarget::cautious`], #56): its plan and
    /// its revert publish one step at a time.
    cautious: AtomicBool,
    /// The pending revert is a cautious activation's: whichever attempt goes on with it later
    /// undoes one publication at a time too (#56).
    revert_cautious: AtomicBool,
    /// The activation under way emitted its `activation_failed` before its attempt began (a
    /// head the preflight or the plan couldn't read): convergence emits no second one (#262).
    failed_early: AtomicBool,
    /// What each publication of the attempt under way, or of a failed one whose revert is
    /// pending, replaced ([`journal::Journal`], #153 §3.7).
    journal: Mutex<journal::Journal>,
    pub tuning: BundleTuning,
}

/// State of the non-disk activation attempt currently running under `BundleManager::lock` (#153 §4).
#[derive(Clone, Debug)]
struct AttemptCtx {
    id: String,
    previous_object: Option<String>,
    target_object: String,
    seq_start: u64,
    published: bool,
    failed_event_emitted: bool,
}

/// Summary of the most recent non-disk activation attempt (#153 §4).
#[derive(Clone, Debug)]
pub struct AttemptSummary {
    pub id: String,
    pub previous_object: Option<String>,
    pub target_object: String,
    pub seq_start: u64,
    pub seq_end: u64,
    pub published: bool,
    pub failed_event_emitted: bool,
}

/// A part's `activated` event that waits for its batch's publication: (part, why a head step
/// ran without its layer).
type Later = (String, Option<String>);

/// How a bundle's step goes live (#153 §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Publish {
    /// Held for its batch's publication ([`BundleManager::pend`]).
    Batch,
    /// Kept staged until phase 3 ([`BundleManager::stage`]).
    Staged,
}

/// A bundle's version as its steps build it ([`BundleManager::run_step`]).
#[derive(Clone)]
struct Working {
    bundle: String,
    head: Arc<HeadInfo>,
    /// The version built so far (published or not); taken while a step builds on it, so the
    /// parts the step replaces are held only by what serves them.
    b: Option<Bundle>,
    rich: Arc<RichSegment>,
    /// The cold shards its steps changed, whose `activated` events wait for the settle.
    cold_changed: Vec<u32>,
    layer: plan::Layer,
    publish: Publish,
    /// What its head step did of the layer (the executed record, [`executed::Executed`]), and
    /// why it ran without the layer the plan gave it.
    did_layer: Option<String>,
    no_layer: Option<String>,
    /// What its steps in the batch under way replaced: waited for at the batch's publication.
    held: Vec<Held>,
}

/// Dynamic collector adding a live lingering part's allocations by pointer address to `seen`.
type AllocCollector = Arc<dyn Fn(&mut HashMap<*const (), usize>) + Send + Sync>;

/// Sum of unique allocation sizes recorded in `seen`.
fn alloc_sum(seen: &HashMap<*const (), usize>) -> usize {
    seen.values().fold(0usize, |n, b| n.saturating_add(*b))
}

/// Adds running-only bundles and the active version of `bundle` (when it stays resident beside the
/// candidate) into `fixed_seen` or `evictable`, returning the diagnostic `(name, marginal_bytes)`
/// list of bundles pinned by the running config for [`peak_over_budget`].
fn add_serving_peak<'a>(
    bundle: &str,
    bundle_runs: bool,
    active_bundle: Option<&'a Bundle>,
    serving: ServingPeak<'a>,
    running_only: &[(Arc<str>, &'a Bundle)],
    fixed_seen: &mut HashMap<*const (), usize>,
    evictable: &mut Vec<(Arc<str>, &'a Bundle)>,
) -> Vec<(Arc<str>, usize)> {
    let mut held: Vec<(Arc<str>, usize)> = Vec::with_capacity(running_only.len() + 1);
    for (k, b) in running_only {
        let before = alloc_sum(fixed_seen);
        b.allocations(fixed_seen);
        held.push((Arc::clone(k), alloc_sum(fixed_seen).saturating_sub(before)));
    }
    match serving {
        ServingPeak::Replaced => {}
        ServingPeak::Beside(s) => {
            let before = alloc_sum(fixed_seen);
            s.allocations(fixed_seen);
            let resident = alloc_sum(fixed_seen).saturating_sub(before);
            if resident > 0 && bundle_runs {
                held.push((bundle.into(), resident));
            }
        }
        ServingPeak::Whole => {
            if let Some(s) = active_bundle {
                if bundle_runs {
                    let before = alloc_sum(fixed_seen);
                    s.allocations(fixed_seen);
                    let resident = alloc_sum(fixed_seen).saturating_sub(before);
                    if resident > 0 {
                        held.push((bundle.into(), resident));
                    }
                } else {
                    evictable.push((bundle.into(), s));
                }
            }
        }
    }
    held
}

/// A replaced part or bundle whose live allocations can be collected dynamically while a stuck
/// query still holds it past `wait_freed`.
trait LingeringAlloc: Send + Sync + 'static {
    fn collect_allocations(&self, seen: &mut HashMap<*const (), usize>);
}

impl LingeringAlloc for Bundle {
    fn collect_allocations(&self, seen: &mut HashMap<*const (), usize>) {
        self.allocations(seen);
    }
}

impl LingeringAlloc for HotShard {
    fn collect_allocations(&self, seen: &mut HashMap<*const (), usize>) {
        self.allocations(seen);
    }
}

impl LingeringAlloc for IpShard {
    fn collect_allocations(&self, seen: &mut HashMap<*const (), usize>) {
        self.allocations(seen);
    }
}

impl LingeringAlloc for picket_bundle::patterns::PatternSegment {
    fn collect_allocations(&self, seen: &mut HashMap<*const (), usize>) {
        seen.insert(std::ptr::from_ref(self).cast(), self.memory_usage());
    }
}

impl LingeringAlloc for ColdPart {
    fn collect_allocations(&self, seen: &mut HashMap<*const (), usize>) {
        self.allocations(seen);
    }
}

/// A replaced part a batch's publication waits for, with a dynamic collector for lingering
/// accounting if it outlives `wait_freed`.
#[derive(Clone)]
struct Held {
    weak: Weak<dyn std::any::Any + Send + Sync>,
    collect: AllocCollector,
}

impl Held {
    fn of<T: LingeringAlloc>(w: Weak<T>) -> Self {
        let w_collect = w.clone();
        Self {
            weak: w,
            collect: Arc::new(move |seen| {
                if let Some(arc) = w_collect.upgrade() {
                    arc.collect_allocations(seen);
                }
            }),
        }
    }

    fn of_patterns(patterns: Weak<picket_bundle::patterns::PatternSegment>, rich: Weak<RichSegment>) -> Self {
        let p_collect = patterns.clone();
        Self {
            weak: patterns,
            collect: Arc::new(move |seen| {
                if let Some(p) = p_collect.upgrade() {
                    p.collect_allocations(seen);
                }
                if let Some(r) = rich.upgrade() {
                    r.allocations(seen);
                }
            }),
        }
    }

    fn is_held(&self) -> bool {
        self.weak.strong_count() > 0
    }
}

/// What [`BundleManager::fit_bytes`] checks against the budgets: an already-built candidate
/// bundle (whose allocations deduplicate against active and staged bundles), or the pre-fetch
/// hint estimates of a whole head ([`load::admit_whole`]).
pub(super) enum FitCandidate<'a> {
    Built(&'a Bundle),
    WholeHint { ram: usize, transient: usize },
}

/// How the active version of `bundle` itself counts in a step's peak memory.
pub(super) enum ServingPeak<'a> {
    /// Swapped out in place by a single-part first step: not counted beside the candidate.
    Replaced,
    /// Stays resident beside the candidate (staged build or multi-shard hot group) and cannot be
    /// evicted ahead of the swap.
    Beside(&'a Bundle),
    /// Whole head replacing the active bundle: stays resident beside the candidate and may be
    /// evicted ahead of the swap when the running config does not name `bundle`.
    Whole,
}

/// A bundle the object's plan runs ([`BundleManager::run_plan`]).
enum Run {
    /// Its steps still to run, and whether they were planned again from what runs now (they
    /// then run at once, where the first of them was approved).
    Steps {
        w: Box<Working>,
        steps: std::collections::VecDeque<plan::Step>,
        replanned: bool,
    },
    /// Nothing left to run.
    Done,
}

/// What a bundle step of the object's plan did ([`BundleManager::run_object_step`]).
enum Stepped {
    /// It ran: its name as it ran, and its `activated` events.
    Ran(String, Vec<Pending>),
    /// It didn't fit its allowance beside its batch's earlier steps, and built nothing: the
    /// batch is re-planned as single steps from it (#153 §3.7).
    Short(StepError),
}

/// A bundle's `activated` events that wait for their batch's publication.
struct Pending {
    bundle: String,
    head: Arc<str>,
    events: Vec<Later>,
    /// The parts its steps replaced, waited for once the batch is published.
    held: Vec<Held>,
}

impl Pending {
    fn emit(&self, edge: &Edge) {
        for (part, no_layer) in &self.events {
            BundleManager::part_activated(edge, &self.bundle, &self.head, part, no_layer.as_deref());
        }
    }
}

/// What an attempt starts from (#153 §3.7): the record of the bundles' heads, which a failed
/// attempt's revert puts back once its journal is undone ([`BundleManager::revert`]).
#[derive(Clone)]
struct Before {
    record: BTreeMap<String, record::BundleRecord>,
}

/// A revert that hasn't completed (#153 §3.7): the edge serves a leftover, a step state of the
/// failed attempt. Each later attempt tries it first ([`BundleManager::pending_revert`]).
struct RevertPending {
    /// What it goes back to.
    before: Before,
    /// The object whose attempt failed.
    target: String,
    /// Failed target object ids whose parts may still be serving while the revert stays pending.
    leftovers: Vec<String>,
    /// The step-6b attempt context of the open failed attempt awaiting revert (#153 §4).
    attempt: Option<AttemptCtx>,
    tries: u32,
    /// `recovery_unavailable` went out: later attempts run from the leftover if the revert still
    /// can't (the failed target resumes, a newer one runs `after_degraded`).
    alerted: bool,
    /// The failed attempt's plan was degraded: its resume runs `after_degraded` too (§3.7: a
    /// resume is a normal attempt unless T's was degraded).
    degraded: bool,
}

/// Why a revert stopped.
struct RevertError {
    reason: String,
    /// It can't go better by retrying: a budget refusal past the pin wait, or a file core no
    /// longer has.
    permanent: bool,
}

/// What [`BundleManager::prepare_bundle`] found to do.
enum Prepared {
    /// The bundle runs its head, complete.
    Complete,
    /// The head loads whole, in one step.
    Whole(Arc<HeadInfo>),
    /// Its steps, and the working version they build on.
    Steps(Box<Working>, Vec<plan::Step>),
}

/// How a bundle's steps and its head step's layer are chosen.
#[derive(Clone, Debug)]
enum Choice {
    /// With this layer, as the object's plan decided it.
    Given(plan::Layer),
    /// One step holding every part (a whole-head step, #153 §3.9).
    Whole,
}

/// Why phase 1 attached no layer to a bundle ([`BundleManager::attach_layer`]).
enum Unlayered {
    /// The bundle goes on without it, its head step told why: a file core no longer has, a layer
    /// past the budget.
    Refused(String),
    /// The attempt fails, to be retried with the layer: a file that may still be had, a layer
    /// that doesn't fit for now.
    Failed(StepError),
}

impl Unlayered {
    fn of(e: StepError) -> Self {
        if e.permanent {
            Unlayered::Refused(e.to_string())
        } else {
            Unlayered::Failed(e)
        }
    }
}

/// A replaced part past its `wait_freed` deadline: collects its live allocations dynamically so
/// allocations shared with active bundles (such as cached entity tries) count once while shared
/// and count as lingering automatically if the active owner is later replaced while still held.
struct Lingering {
    held: Box<dyn Fn() -> bool + Send + Sync>,
    collect: AllocCollector,
}

/// What a move to the SSD placed there.
#[derive(Debug, Default)]
struct Placed {
    /// The bundles directory the files went to.
    root: Option<PathBuf>,
    /// Files written or verified there (each hashed once).
    files: HashSet<PathBuf>,
    /// Every file a restart may need, and the record, are there: a round with no eMMC copy to
    /// move has nothing to do.
    complete: bool,
}

/// Most files [`Placed`] remembers before starting over (README §2 Bounded).
const MAX_PLACED: usize = 1 << 16;

/// A revert that fails this many times raises `recovery_unavailable` (#153 §3.7).
const REVERT_TRIES: u32 = 3;

/// A verdict set loaded for a config, swapped in when the config goes live
/// ([`BundleManager::commit_set`]).
struct PreparedSet {
    provider: String,
    head: String,
    active: Arc<verdicts::ActiveSet>,
    change: verdicts::SetChange,
}

/// The foundation hook: makes config objects live through [`BundleManager`].
pub struct EdgeActivator;

#[async_trait]
impl Activator for EdgeActivator {
    async fn activate(&self, edge: &Edge, t: &ActivationTarget) -> Activation {
        let m = Arc::clone(&edge.bundles);
        m.activate(edge, t).await
    }
}

/// `have`'s bundle and verdict-set heads (api.md §3).
pub struct BundleHave(pub Arc<BundleManager>);

impl HaveProvider for BundleHave {
    /// Each bundle's recorded heads (active, previous, then held), then any other head the
    /// published bundle holds (#153 §5.4: every head in `R` and the held ones), each once.
    fn bundles(&self) -> BTreeMap<String, Vec<String>> {
        let serving = self.0.serving.load_full();
        let mut out: BTreeMap<String, Vec<String>> = {
            let r = self.0.lock_record();
            r.heads
                .iter()
                .map(|(b, h)| (b.clone(), h.heads().into_iter().cloned().collect()))
                .collect()
        };
        for (b, heads) in serving.iter() {
            let v = out.entry(b.clone()).or_default();
            for h in heads {
                if !v.contains(h) {
                    v.push(h.clone());
                }
            }
        }
        out
    }
    fn verdict_sets(&self) -> BTreeMap<String, Vec<String>> {
        let r = self.0.lock_record();
        r.sets
            .iter()
            .map(|(p, s)| {
                let mut v = vec![s.active.clone()];
                v.extend(s.previous.iter().filter(|x| **x != s.active).cloned());
                (p.clone(), v)
            })
            .collect()
    }
    fn in_progress_bundles(&self) -> BTreeMap<String, Vec<String>> {
        self.0.progress.load().bundles.clone()
    }
    fn in_progress_verdict_sets(&self) -> BTreeMap<String, Vec<String>> {
        self.0.progress.load().verdict_sets.clone()
    }
    fn steps(&self) -> Option<(u32, u32)> {
        let p = self.0.progress.load();
        (p.total > 0).then_some((p.done, p.total))
    }
    fn not_loaded(&self) -> Vec<NotLoadedPart> {
        Vec::clone(&self.0.not_loaded.load())
    }
    fn reverting(&self) -> Option<picket_api::time::Timestamp> {
        self.0.reverting()
    }
}

/// The `budget` failure of a step whose activation peak passes `bundle_budget_mib` with only
/// what the running config names left to unload (#70): `peak` bytes, `held` the bundles kept for
/// the running config (name, bytes). Says what would make it fit.
fn peak_over_budget(cfg: &EdgeConfig, peak: usize, held: &[(Arc<str>, usize)]) -> StepError {
    let mut names: Vec<&str> = held.iter().map(|(k, _)| &**k).collect();
    names.sort_unstable();
    let bytes: usize = held.iter().map(|(_, m)| *m).sum();
    let mut reason = format!(
        "bundles and verdict directories would peak at {} MiB during this activation, over \
         bundle_budget_mib {}",
        peak.div_ceil(MIB),
        cfg.memory.bundle_budget_mib
    );
    if names.is_empty() {
        reason.push_str(&format!(
            "; raise memory.bundle_budget_mib to at least {} MiB",
            peak.div_ceil(MIB)
        ));
    } else {
        reason.push_str(&format!(
            ": the running config keeps using {} ({} MiB) until this config is live, so they stay \
             in memory; raise memory.bundle_budget_mib to at least {} MiB, or make the change in \
             two configs (the first without {})",
            names.join(", "),
            bytes.div_ceil(MIB),
            peak.div_ceil(MIB),
            names.join(", ")
        ));
    }
    StepError::permanent("budget", reason)
}

/// The names of what `run` undoes, the last first.
fn undone(run: &[journal::Entry]) -> String {
    run.iter()
        .rev()
        .flat_map(|e| e.names.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" + ")
}

/// The journal's last entry gives way to its steps, when it has several (#153 §3.7): a revert
/// with less headroom than its attempt had stops at the step states between its publications.
fn split_last(j: &mut journal::Journal, why: &str) {
    match j.entries.pop() {
        Some(last) if last.steps.len() > 1 => {
            tracing::info!("undoing {} step by step: {why}", last.names.join(" + "));
            j.entries.extend(last.steps);
        }
        Some(last) => j.entries.push(last),
        None => {}
    }
}

fn short(id: &str) -> String {
    picket_api::ids::short_id(id).to_owned()
}

/// Reports a head step that attaches no layer where one would otherwise attach (#153 §3.2, step
/// 5): its heads' `overrides.bin` differ. The parts swap one by one without one, as before.
fn no_layer(bundle: &str, head: &str, why: &str) {
    tracing::warn!(
        "bundle {bundle} head {}: no activation layer ({why}); its parts swap without one",
        short(head)
    );
}

fn same_ref(
    base: &str,
    seq: u64,
    cs: picket_bundle::SetChecksum,
    r_base: &str,
    r_seq: u64,
    r_cs: picket_bundle::SetChecksum,
) -> bool {
    base == r_base && seq == r_seq && cs == r_cs
}

fn same_hot(s: &HotShard, r: &ShardRef) -> bool {
    s.number == r.shard && same_ref(s.base_id(), s.seq(), s.checksum(), &r.base, r.seq, r.checksum)
}

/// The base a new cold phase keeps as its older half (#153 §5.4): `cp` when the last phase
/// settled, else the older half a phase stopped part-way left, the last complete version. The
/// union keeps at most one previous: interrupted phases never nest, and the old previous stays
/// until a phase settles, rather than being dropped.
pub fn phase_base(cp: &Arc<ColdPart>) -> Arc<ColdPart> {
    let oldest = std::iter::successors(Some(cp), |p| p.previous())
        .last()
        .unwrap_or(cp);
    Arc::clone(oldest)
}

fn same_cold(s: &ColdShard, r: &ShardRef) -> bool {
    s.number == r.shard
        && s.moving_from.is_none()
        && same_ref(s.base_id(), s.seq(), s.checksum(), &r.base, r.seq, r.checksum)
}

fn same_ip(s: &IpShard, r: &IpShardRef) -> bool {
    s.id == r.ip_shard && same_ref(s.base_id(), s.seq(), s.checksum(), &r.base, r.seq, r.checksum)
}

/// True when every part `head` needs is active and is `head`'s (cold parts only when `cold_ok`).
pub fn is_complete(b: &Bundle, head: &Head, id: &str, cold_ok: bool) -> bool {
    if b.head() != id {
        return false;
    }
    // Each shard under the head's own directory too: a number may name another range (#153
    // step 0).
    let hot_ok = b.hot_dir().entries() == head.shard_dir.as_slice()
        && b.hot_shards().len() == head.shards.len()
        && b.hot_shards()
            .iter()
            .all(|s| *s.head == *id && head.shard(s.number).is_some_and(|r| same_hot(s, r)));
    let ips: Vec<&Arc<IpShard>> = b.ip_shards().collect();
    let ip_ok = ips.len() == head.ip_shards.len()
        && ips
            .iter()
            .all(|s| *s.head == *id && head.ip_shard(s.id).is_some_and(|r| same_ip(s, r)));
    let pat_ok = *b.patterns().head == *id;
    let cold_ok = match (head.has_cold(), b.cold()) {
        (false, Cold::None) => true,
        (false, _) => false,
        (true, Cold::Loaded(c)) => {
            c.previous().is_none()
                && c.dir().entries() == head.cold_shard_dir.as_slice()
                && c.shards().len() == head.cold_shards.len()
                && c.shards()
                    .iter()
                    .all(|s| *s.head == *id && head.cold_shard(s.number).is_some_and(|r| same_cold(s, r)))
        }
        (true, _) => !cold_ok,
    };
    hot_ok && ip_ok && pat_ok && cold_ok
}

/// Every page file the active cold parts read (the previous halves included).
fn cold_files(b: &Bundle, out: &mut HashSet<String>) {
    fn walk(c: &ColdPart, out: &mut HashSet<String>) {
        for s in c.shards() {
            out.insert(s.pages_file().to_owned());
        }
        if let Some(p) = c.previous() {
            walk(p, out);
        }
    }
    if let Cold::Loaded(c) = b.cold() {
        walk(c, out);
    }
}

/// The `overrides.bin` files a bundle's next layer may need (#153 §3.8): those of every head whose
/// parts are active, and those its layer holds.
fn overrides_files(b: &Bundle, out: &mut HashSet<String>) {
    for h in b.part_heads() {
        if let Some(o) = b.head_meta(&h).and_then(|m| m.overrides.as_ref()) {
            out.insert(o.blob.clone());
        }
    }
    for o in b.layer() {
        out.insert(o.blob.to_string());
    }
}

/// Every store a head may be read from is usable (#153 §3.7 Restart): no SSD is configured, or
/// it passes. Until then a head a start from disk can't read may be on an SSD not mounted yet,
/// so the start is retried rather than falling back.
fn store_settled(edge: &Edge) -> bool {
    edge.storage.ssd.is_none() || edge.storage.ssd_passing()
}

/// The heads a published bundle holds, the current head first, each once: those whose parts
/// are active ([`Bundle::part_heads`], #153 §3.2's `R`), those its layer holds, and the same of
/// the version a union retains. `have`, `prune_heads` and `gc` keep them (#153 §3.7).
fn serving_heads(b: &Bundle) -> Vec<Arc<str>> {
    let mut out = b.part_heads();
    let mut add = |h: &Arc<str>| {
        if !out.iter().any(|x| **x == **h) {
            out.push(Arc::clone(h));
        }
    };
    for o in b.layer() {
        add(&o.head);
    }
    if let Some(p) = b.previous() {
        for h in p.part_heads() {
            add(&h);
        }
        for o in p.layer() {
            add(&o.head);
        }
    }
    out
}

/// [`serving_heads`] of the published version of a bundle and of the one the batch under way
/// built over it, as owned ids.
fn serving_set(published: Option<&Bundle>, pending: Option<&Bundle>) -> BTreeSet<String> {
    published
        .into_iter()
        .chain(pending)
        .flat_map(serving_heads)
        .map(|h| h.to_string())
        .collect()
}

/// Bundle ids an edge config refers to (profiles' allow and block lists, lookup scopes).
fn referenced_bundles(c: &EdgeConfig) -> bool {
    c.profiles.values().any(|p| {
        !p.allow.is_empty()
            || !p.block.is_empty()
            || p.lookup_providers
                .iter()
                .any(|l| !l.include_bundles.is_empty() || !l.exclude_bundles.is_empty())
    }) || !c.lookup_providers.is_empty()
}

/// The `cold_unchecked` conditions follow what is active (`ab`): a bundle whose cold part isn't
/// loaded holds one, a bundle that left ends its own (#120). On an edge with nowhere to keep cold
/// parts, one that isn't loaded is no fault.
fn sync_cold(edge: &Edge, ab: &ActiveBundles) {
    let keeps_cold = edge.storage.cold_configured();
    let cold: Vec<(Arc<str>, bool)> = ab
        .bundles
        .iter()
        .map(|(id, b)| (Arc::clone(id), keeps_cold && b.cold_not_loaded()))
        .collect();
    edge.dns.cold.health.sync(&cold);
}

impl BundleManager {
    pub fn new(metrics: Arc<crate::metrics::Metrics>, tuning: BundleTuning) -> Arc<Self> {
        let (refetch, rx) = pages::RefetchQueue::new();
        Arc::new(Self {
            pages: FilePages::new(metrics),
            lock: tokio::sync::Mutex::new(()),
            record: Mutex::new(Record::default()),
            heads: Mutex::new(HeadCache::default()),
            rich: Mutex::new(HashMap::new()),
            entities: Arc::new(EntityCache::new()),
            verified: Mutex::new(HashSet::new()),
            progress: ArcSwap::from_pointee(Progress::default()),
            sets: ArcSwap::from_pointee(HashMap::new()),
            directories: Mutex::default(),
            published_sets: Mutex::default(),
            wanted_sets: ArcSwap::from_pointee(BTreeMap::new()),
            attached: Mutex::new(HashMap::new()),
            cold_base: Mutex::new(HashMap::new()),
            refetch,
            refetch_rx: Mutex::new(Some(rx)),
            set_gate: pages::ReadGate::new(verdicts::SET_READ_SLOTS),
            placement_pending: AtomicBool::new(false),
            detached_sets: Mutex::new(BTreeSet::new()),
            detached_revert: Mutex::new(None),
            emmc_filled: AtomicBool::new(false),
            emmc_cleanup_pending: AtomicBool::new(false),
            placed: Mutex::new(Placed::default()),
            failed_at: Mutex::new(None),
            follow_now: tokio::sync::Notify::new(),
            follow_deferred: AtomicBool::new(false),
            #[cfg(feature = "testkit")]
            pin_wait_since: Mutex::new(None),
            serving: ArcSwap::from_pointee(BTreeMap::new()),
            follow_failed: Mutex::new(BTreeMap::new()),
            not_loaded: ArcSwap::from_pointee(Vec::new()),
            lingering: Mutex::new(Vec::new()),
            target_dirs: Mutex::new(HashMap::new()),
            #[cfg(feature = "testkit")]
            planned_sets: Mutex::new(Vec::new()),
            attempt: Mutex::new(None),
            recent_attempts: Mutex::new(VecDeque::new()),
            staged: Mutex::new(Vec::new()),
            pending: Mutex::new(Vec::new()),
            pending_dns: Mutex::new(None),
            executed: Mutex::new(executed::Executed::default()),
            revert_pending: Mutex::new(None),
            revert_running: AtomicBool::new(false),
            reverting_since: Mutex::new(None),
            counts: Mutex::new(counts::Counts::default()),
            leftover: AtomicBool::new(false),
            degraded: AtomicBool::new(false),
            disk_leftover: AtomicBool::new(false),
            from_disk: AtomicBool::new(false),
            cautious: AtomicBool::new(false),
            revert_cautious: AtomicBool::new(false),
            failed_early: AtomicBool::new(false),
            journal: Mutex::new(journal::Journal::default()),
            tuning,
        })
    }

    fn record_attempt_summary(&self, summary: AttemptSummary) {
        const MAX_RECENT_ATTEMPTS: usize = 8;
        let mut recent = self.recent_attempts.lock().unwrap_or_else(|p| p.into_inner());
        recent.retain(|w| w.id != summary.id);
        recent.push_back(summary);
        while recent.len() > MAX_RECENT_ATTEMPTS {
            recent.pop_front();
        }
    }

    /// Returns the window summary of `attempt_id` if it was among the recent non-disk activation
    /// attempts (#153 §4).
    pub fn attempt_window(&self, attempt_id: &str) -> Option<AttemptSummary> {
        self.recent_attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .rev()
            .find(|w| w.id == attempt_id)
            .cloned()
    }

    /// The last activation emitted its `activation_failed` before its attempt began, with no
    /// attempt window to say so ([`Self::fail_event`]).
    pub(crate) fn failed_early(&self) -> bool {
        self.failed_early.load(Relaxed)
    }

    fn attempt_published(&self) -> bool {
        self.attempt
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|c| c.published)
    }

    fn set_failed_at(&self, c: Option<Component>) {
        *self.failed_at.lock().unwrap_or_else(|p| p.into_inner()) = c;
    }

    fn follow_result(&self, kind: &'static str, id: &str, failure: Option<String>) {
        let mut g = self.follow_failed.lock().unwrap_or_else(|p| p.into_inner());
        match failure {
            Some(f) => {
                g.insert((kind, id.to_owned()), f);
            }
            None => {
                g.remove(&(kind, id.to_owned()));
            }
        }
    }

    /// Republishes `have.activation.not_loaded` for `v`: each cold part and verdict set the
    /// running object names that isn't loaded, with why (#119: "applied" isn't "all loaded").
    fn publish_not_loaded(&self, edge: &Edge, v: &Versions) {
        let storage = store::cold_root(edge).is_some();
        let failed = self.follow_failed.lock().unwrap_or_else(|p| p.into_inner());
        let part = |kind: &'static str, id: &String| NotLoadedPart {
            component: kind.to_owned(),
            id: id.clone(),
            reason: if storage {
                failed
                    .get(&(kind, id.clone()))
                    .cloned()
                    .unwrap_or_else(|| "pending".to_owned())
            } else {
                "storage_unavailable".to_owned()
            },
        };
        let list: Vec<NotLoadedPart> = v
            .not_loaded
            .cold
            .iter()
            .map(|id| part("bundle", id))
            .chain(v.not_loaded.verdict_sets.iter().map(|id| part("verdict_set", id)))
            .take(MAX_NOT_LOADED)
            .collect();
        drop(failed);
        if **self.not_loaded.load() != list {
            self.not_loaded.store(Arc::new(list));
        }
    }

    fn lock_record(&self) -> std::sync::MutexGuard<'_, Record> {
        self.record.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A snapshot of `active.json` as held.
    pub fn record(&self) -> Record {
        self.lock_record().clone()
    }

    /// What `status` counts of the activations since the edge started (#153 §7).
    pub fn counts(&self) -> counts::Counts {
        self.lock_counts().clone()
    }

    /// What serves isn't the whole of a complete revision: a revert is pending, a start from
    /// disk serves heads other than its stored config's (#153 §3.7 Leftovers), verdict sets a
    /// revert detached aren't back, or parts the running config names wait to be loaded (not
    /// those no usable SSD keeps out: nothing loads them until there is one).
    pub(crate) fn serving_leftover(&self) -> bool {
        self.has_pending_revert()
            || self.disk_leftover.load(Relaxed)
            || !self
                .detached_sets
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
            || self
                .not_loaded
                .load()
                .iter()
                .any(|p| p.reason != "storage_unavailable")
    }

    /// A revert that stopped is pending (#153 §3.7): the edge serves a leftover of the failed
    /// attempt, not the object it last converged on.
    pub(crate) fn has_pending_revert(&self) -> bool {
        self.revert_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    /// Loads `active.json` at start (edge-unifi.md §1): the eMMC copy's is the authority when it
    /// exists; otherwise the SSD's (read only: every file is verified before use anyway), else
    /// `data_dir`'s on an edge without `ssd_dir`.
    pub fn load_record(&self, edge: &Edge) {
        *self.lock_record() = Self::disk_record(edge);
    }

    fn disk_record(edge: &Edge) -> Record {
        let emmc = Record::load(&edge.layout.bundles_dir());
        match (emmc, &edge.storage.ssd) {
            (Some(r), _) => r,
            (None, Some(s)) => Record::load(&s.bundles_dir()).unwrap_or_default(),
            (None, None) => Record::default(),
        }
    }

    /// Reads `active.json` again while no config runs (edge.md §3, edge-unifi.md §1): a newly
    /// mounted SSD or an eMMC copy may hold what the start needs. With nothing
    /// running, the record in memory holds nothing newer than what is on disk but the progress of
    /// activations that never went live, which the next one redoes.
    fn reload_record(&self, edge: &Edge) {
        if edge.active().config.is_none() {
            let r = Self::disk_record(edge);
            if !r.configs.is_empty() || !r.heads.is_empty() {
                *self.lock_record() = r;
            }
        }
    }

    pub(crate) fn cached_rich(&self, id: &str) -> Option<Arc<RichSegment>> {
        self.rich
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .and_then(Weak::upgrade)
    }

    pub(crate) fn cache_rich(&self, id: &str, r: &Arc<RichSegment>) {
        let mut g = self.rich.lock().unwrap_or_else(|p| p.into_inner());
        g.retain(|_, w| w.strong_count() > 0);
        g.insert(id.to_owned(), Arc::downgrade(r));
    }

    pub(crate) fn entity_cache(&self) -> Arc<EntityCache> {
        Arc::clone(&self.entities)
    }

    pub(crate) fn page_verified(&self, id: &str) -> bool {
        self.verified
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(id)
    }

    pub(crate) fn mark_page_verified(&self, id: &str) {
        let mut g = self.verified.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() > pages::MAX_FILES {
            g.clear();
        }
        g.insert(id.to_owned());
    }

    /// Asks for page file `id` to be deleted and fetched again (bundles.md §4 "Reading"). Never
    /// blocks: a full queue drops the request (the next failing read asks again), and so does a
    /// request for a file already queued or being fetched.
    pub fn request_refetch(&self, id: &str) {
        self.refetch.request(id);
    }

    /// The `versions` block for `config_version` and `bundles` (api.md §5), with `not_loaded`.
    pub fn versions(&self, config_version: &str, bundles: &ActiveBundles) -> Versions {
        let mut v = crate::dns::activation::versions(config_version, bundles);
        let mut cold: Vec<String> = bundles
            .bundles
            .iter()
            .filter(|(_, b)| b.cold_not_loaded())
            .map(|(k, _)| k.to_string())
            .collect();
        cold.sort();
        v.not_loaded.cold = cold;
        let sets = self.sets.load();
        v.not_loaded.verdict_sets = self
            .wanted_sets
            .load()
            .iter()
            .filter(|(p, h)| sets.get(*p).is_none_or(|s| *s.head != ***h))
            .map(|(p, _)| p.clone())
            .collect();
        v
    }

    /// Swaps the active bundles with `f` applied, publishing a new `versions` block.
    fn swap(&self, edge: &Edge, f: impl FnOnce(&mut ActiveBundles)) {
        self.swap_inner(edge, SwapAttempt::Tag, None, f);
    }

    /// [`Self::swap`], publishing `dns` as the DNS runtime when given (the transitional runtime,
    /// or a revert putting back the one it replaced, #153 §3.9).
    fn swap_with(&self, edge: &Edge, dns: Option<Arc<DnsRuntime>>, f: impl FnOnce(&mut ActiveBundles)) {
        self.swap_inner(edge, SwapAttempt::Tag, dns, f);
    }

    fn swap_inner(
        &self,
        edge: &Edge,
        mode: SwapAttempt,
        dns: Option<Arc<DnsRuntime>>,
        f: impl FnOnce(&mut ActiveBundles),
    ) {
        let prev = edge.active();
        let mut ab = ActiveBundles::clone(&prev.bundles);
        ab.pages = Some(self.pages.clone() as Arc<dyn picket_bundle::page::PageReader>);
        f(&mut ab);
        let v = self.versions(prev.config_version.as_deref().unwrap_or(""), &ab);
        self.publish_not_loaded(edge, &v);
        let replaced = dns.as_ref().and(prev.dns.clone());
        // Only an eviction preserves the attempt id: it isn't the batch's publication.
        let batch = !matches!(mode, SwapAttempt::Preserve);
        self.journal_swap(&prev.bundles, &ab, replaced, batch);
        let mut next = ActiveState::clone(&prev);
        let ab = Arc::new(ab);
        next.bundles = Arc::clone(&ab);
        if dns.is_some() {
            next.dns = dns;
        }
        // The transitional runtime's allow lists, while it serves (#153 §6.8).
        let mut v = v;
        if let (Some(rt), Some(cfg)) = (next.dns.as_deref(), next.config.as_deref()) {
            v.transitional = crate::dns::runtime::served_allows(rt, &cfg.policy);
        }
        next.versions = Some(Arc::new(v));
        let mut transferred = false;
        let attempt_id = match mode {
            SwapAttempt::Clear => None,
            SwapAttempt::Preserve => prev.attempt_id.clone(),
            SwapAttempt::Tag => {
                let mut g = self.attempt.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(ctx) = g.as_mut() {
                    ctx.published = true;
                    transferred = true;
                    Some(ctx.id.clone())
                } else {
                    prev.attempt_id.clone()
                }
            }
        };
        if transferred {
            // Attribution on the serving state transfers to this attempt, superseding any
            // earlier attempt's deferred detached-set revert context.
            let superseded = self
                .detached_revert
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
                .is_some();
            if superseded {
                self.settle_reverting();
            }
        }
        next.attempt_id = attempt_id;
        next.publication_id = Some(edge.next_publication_id());
        self.store_active(edge, next);
        sync_cold(edge, &ab);
    }

    fn lock_journal(&self) -> std::sync::MutexGuard<'_, journal::Journal> {
        self.journal.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A journal is pending (#153 §3.7, "Other writers"): an attempt failed and its publications
    /// aren't all undone (its revert stopped, or is off). Only it publishes bundles then.
    fn journal_pending(&self) -> bool {
        self.revert_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
            || !self.lock_journal().entries.is_empty()
    }

    /// A bundle the follower or a placement leaves alone while a journal is pending
    /// ([`Self::journal_pending`]): true when it must be left alone, and the follower is woken
    /// once the journal drops.
    fn defer_to_journal(&self) -> bool {
        let pending = self.journal_pending();
        if pending {
            self.follow_deferred.store(true, Relaxed);
        }
        pending
    }

    /// Journals a publication of the attempt under way (#153 §3.7): what each bundle it changes
    /// was, and the DNS runtime it replaced (`dns`, the transitional runtime's publication).
    /// `batch`: a publication of the batch under way, named after its steps ([`Self::name_next`]);
    /// else an eviction ahead of a step ([`Self::unload_bundles`]), an entry of its own
    /// ([`journal::Journal::record`]).
    fn journal_swap(
        &self,
        before: &ActiveBundles,
        after: &ActiveBundles,
        dns: Option<Arc<DnsRuntime>>,
        batch: bool,
    ) {
        let mut j = self.lock_journal();
        if !j.recording {
            return;
        }
        let mut keys: Vec<&Arc<str>> = before.bundles.keys().chain(after.bundles.keys()).collect();
        keys.sort();
        keys.dedup();
        let bundles: Vec<(Arc<str>, journal::BundleWas)> = keys
            .into_iter()
            .filter_map(|k| {
                journal::diff(before.bundles.get(k), after.bundles.get(k)).map(|w| (Arc::clone(k), w))
            })
            .collect();
        j.record(bundles, dns, batch);
    }

    /// The names of the steps the next publication holds, for its journal entry.
    fn name_next(&self, names: &[String]) {
        self.lock_journal().next_names = names.to_vec();
    }

    /// Publishes `state`, with the lookup providers and upstream groups as they are now (#153
    /// §3.6): phase 3 configures them before it publishes the config, and verdict sets are
    /// attached or dropped before the publication that goes with them.
    fn store_active(&self, edge: &Edge, mut state: ActiveState) {
        state.services = Arc::new(crate::dns::services::Services::capture(&edge.dns));
        if !Arc::ptr_eq(&edge.active().bundles, &state.bundles) {
            self.serving.store(Arc::new(
                state
                    .bundles
                    .bundles
                    .iter()
                    .map(|(k, b)| {
                        let heads = serving_heads(b).iter().map(|h| h.to_string()).collect();
                        (k.to_string(), heads)
                    })
                    .collect(),
            ));
        }
        let state = Arc::new(state);
        #[cfg(feature = "testkit")]
        if let Some(observer) = &self.tuning.observe {
            edge.active.store(Arc::clone(&state));
            observer.published(edge, &state);
            return;
        }
        edge.active.store(state);
    }

    /// Republishes `versions` (verdict sets loaded or unloaded).
    fn refresh_versions(&self, edge: &Edge) {
        self.swap(edge, |_| {});
    }

    /// Waits until `w`'s last holder dropped it: the next swap waits for the part it replaced to
    /// be freed (bundles.md §6 "Activation"), however long the queries holding it take, up to
    /// `wait_freed` ([`WAIT_FREED_MAX`]); past that the part is taken to be held by a stuck query
    /// and the swap goes ahead, with a warning naming `what`.
    /// A part still held then counts as lingering until it is freed, with its live unshared
    /// allocations recomputed against active bundles so the next step is planned with it
    /// (#153 §5.2).
    async fn wait_freed<T: LingeringAlloc>(&self, edge: &Edge, w: Weak<T>, what: &str) {
        self.wait_all_freed(edge, vec![Held::of(w)], what).await;
    }

    /// After a step's swap: holds the part it replaced for its batch's publication to wait for
    /// (a staged build's is waited for after phase 3).
    fn after_swap<T: LingeringAlloc>(held: &mut Vec<Held>, publish: Publish, w: Weak<T>) {
        match publish {
            Publish::Batch => held.push(Held::of(w)),
            Publish::Staged => {}
        }
    }

    /// [`Self::wait_freed`] for parts swapped at once: one deadline for all of them. Past it,
    /// each part still held is recorded as [`Lingering`] so its live allocations beyond active
    /// bundles count as resident until freed, and returns the unshared bytes still held at the
    /// deadline.
    async fn wait_all_freed(&self, edge: &Edge, parts: Vec<Held>, what: &str) -> usize {
        let start = tokio::time::Instant::now();
        let mut pause = Duration::from_millis(5);
        while parts.iter().any(Held::is_held) {
            if start.elapsed() >= self.tuning.wait_freed {
                let still_held: Vec<Held> = parts.into_iter().filter(Held::is_held).collect();
                let mut base = self.active_allocations(edge);
                let _ = self.entities.allocations(&mut base);
                let base_bytes = alloc_sum(&base);
                for h in &still_held {
                    (h.collect)(&mut base);
                }
                let bytes = alloc_sum(&base).saturating_sub(base_bytes);
                tracing::warn!(
                    "{what} is still held {} s after it was replaced (a stuck query?): the next \
                     swap goes ahead, counting the {} MiB still held as in use",
                    start.elapsed().as_secs(),
                    bytes.div_ceil(MIB)
                );
                let mut g = self
                    .lingering
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for h in still_held {
                    let weak = h.weak;
                    g.push(Lingering {
                        held: Box::new(move || weak.strong_count() > 0),
                        collect: h.collect,
                    });
                }
                return bytes;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(100));
        }
        0
    }

    /// [`Self::wait_all_freed`] for verdict directories: one still held past the deadline is
    /// already counted as retired until its readers release it ([`Self::retired_directory_bytes`]),
    /// so it isn't counted again as a lingering part.
    async fn wait_directories_freed<T: Send + Sync + 'static>(&self, parts: &[(Weak<T>, usize)], what: &str) {
        let start = tokio::time::Instant::now();
        let mut pause = Duration::from_millis(5);
        while parts.iter().any(|(w, _)| w.strong_count() > 0) {
            if start.elapsed() >= self.tuning.wait_freed {
                let bytes = parts
                    .iter()
                    .filter(|(w, _)| w.strong_count() > 0)
                    .fold(0usize, |n, (_, b)| n.saturating_add(*b));
                tracing::warn!(
                    "{what} is still held {} s after it was replaced (a stuck query?): the next \
                     swap goes ahead, counting the {} MiB still held as in use",
                    start.elapsed().as_secs(),
                    bytes.div_ceil(MIB)
                );
                return;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(100));
        }
    }

    /// Collects every allocation currently held by the active bundles, keyed by address.
    fn active_allocations(&self, edge: &Edge) -> HashMap<*const (), usize> {
        let ab = edge.active().bundles.clone();
        let mut seen = HashMap::new();
        for b in ab.bundles.values() {
            b.allocations(&mut seen);
        }
        seen
    }

    /// Bytes of replaced parts still held past their deadline that are not already in `base`
    /// (typically active plus staged bundles). Shared allocations such as cached entity tries are
    /// excluded while an active owner holds them and counted automatically if that owner is later
    /// replaced while the lingering part is still held.
    fn lingering_bytes_beyond(&self, base: &HashMap<*const (), usize>) -> usize {
        let mut g = self
            .lingering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.retain(|l| (l.held)());
        if g.is_empty() {
            return 0;
        }
        let mut all = base.clone();
        for l in g.iter() {
            (l.collect)(&mut all);
        }
        alloc_sum(&all).saturating_sub(alloc_sum(base))
    }

    /// Bytes of replaced parts still held past their deadline beyond the currently active bundles
    /// and entity cache allocations (matching [`Self::resident`] so cache-owned prefixes never
    /// inflate reader-releasable lingering bytes).
    fn lingering_bytes(&self, edge: &Edge) -> usize {
        let mut base = self.active_allocations(edge);
        let _ = self.entities.allocations(&mut base);
        self.lingering_bytes_beyond(&base)
    }

    /// The memory the bundle budget holds now (#153 §5.2): every active, staged, and pending
    /// bundle plus entity cache prefixes and tables (shared allocations once), the running verdict
    /// directories, retired ones readers still hold, and replaced parts past their deadline beyond
    /// active/staged allocations.
    fn resident(&self, edge: &Edge) -> usize {
        let mut seen = self.active_allocations(edge);
        self.collect_staged_allocations(None, &mut seen);
        let cache_tables = self.entities.allocations(&mut seen);
        let bundles = alloc_sum(&seen).saturating_add(cache_tables);
        let lingering = self.lingering_bytes_beyond(&seen);
        let running = self.running_directory_bytes();
        bundles
            .saturating_add(running)
            .saturating_add(self.retired_directory_bytes(running))
            .saturating_add(lingering)
    }

    /// Adds the allocations of the staged and pending versions built so far (`except` omitted) to
    /// `seen` so shared allocations count once beside the active bundles (#153 §3.5).
    fn collect_staged_allocations(&self, except: Option<&str>, seen: &mut HashMap<*const (), usize>) {
        let g = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let q = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (k, b) in g.iter().chain(q.iter()) {
            if Some(k.as_str()) != except {
                b.allocations(seen);
            }
        }
    }

    /// Keeps `b` as `bundle`'s staged version (#153 §3.5), built while the old one serves.
    fn stage(&self, bundle: &str, b: &Bundle) {
        let mut g = self.staged.lock().unwrap_or_else(|p| p.into_inner());
        g.retain(|(k, _)| k != bundle);
        g.push((bundle.to_owned(), Arc::new(b.clone())));
    }

    /// Holds `b` as `bundle`'s version for the batch under way to publish (#153 §3.5).
    fn pend(&self, bundle: &str, b: &Bundle) {
        let mut g = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        g.retain(|(k, _)| k != bundle);
        g.push((bundle.to_owned(), Arc::new(b.clone())));
    }

    /// `bundle`'s version the batch under way has built, if any.
    fn pending_of(&self, bundle: &str) -> Option<Arc<Bundle>> {
        let g = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        g.iter().find(|(k, _)| k == bundle).map(|(_, b)| Arc::clone(b))
    }

    /// Drops `bundle`'s version the batch under way has built, if any.
    fn unpend(&self, bundle: &str) {
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(k, _)| k != bundle);
    }

    /// What the next step of the batch under way starts from, while the journal records
    /// ([`Self::step_done`]).
    fn step_mark(&self) -> Option<StepMark> {
        if !self.lock_journal().recording {
            return None;
        }
        Some(StepMark {
            pending: self.pending.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            dns: self
                .pending_dns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some(),
        })
    }

    /// Journals a step of the batch under way that started from `mark`, named `name` and costing
    /// `cost` to undo ([`journal::Entry::steps`]): what each bundle it changed was after the step
    /// before it, and the runtime it replaced.
    fn step_done(&self, edge: &Edge, mark: Option<StepMark>, name: &str, cost: journal::Cost) {
        let Some(mark) = mark else {
            return;
        };
        let serving = edge.active();
        let now = self.pending.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let mut bundles: Vec<(Arc<str>, journal::BundleWas)> = now
            .iter()
            .filter_map(|(k, b)| {
                let before = mark
                    .pending
                    .iter()
                    .find(|(m, _)| m == k)
                    .map(|(_, x)| x)
                    .or_else(|| serving.bundles.bundles.get(k.as_str()));
                journal::diff(before, Some(b)).map(|w| (Arc::from(k.as_str()), w))
            })
            .collect();
        bundles.sort_by(|a, b| a.0.cmp(&b.0));
        let runtime = !mark.dns
            && self
                .pending_dns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some();
        self.lock_journal().next_steps.push(journal::Entry {
            names: vec![name.to_owned()],
            bundles,
            dns: if runtime { serving.dns.clone() } else { None },
            cost,
            steps: Vec::new(),
        });
    }

    /// The batch under way has something to publish: a bundle step, or the transitional runtime.
    fn has_pending(&self) -> bool {
        !self.pending.lock().unwrap_or_else(|p| p.into_inner()).is_empty()
            || self
                .pending_dns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
    }

    /// Publishes the batch under way in one swap (#153 §3.5), each bundle's parts recorded, with
    /// the transitional runtime when the batch holds its step (§3.9).
    fn publish_pending(&self, edge: &Edge) {
        let pend = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|p| p.into_inner()));
        let dns = self.pending_dns.lock().unwrap_or_else(|p| p.into_inner()).take();
        if pend.is_empty() && dns.is_none() {
            return;
        }
        self.swap_with(edge, dns, |ab| {
            for (k, b) in &pend {
                ab.bundles.insert(k.as_str().into(), Arc::clone(b));
            }
        });
        {
            let mut r = self.lock_record();
            for (k, b) in &pend {
                if let Some(e) = r.heads.get_mut(k) {
                    e.parts = Some(b.versions());
                }
            }
        }
        self.persist(edge);
    }

    /// Records a departure from the plan the preflight approved, with why.
    fn diverge(&self, why: String) {
        tracing::info!("activation: {why}");
        self.executed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .divergences
            .push(why);
    }

    /// The verdict sets whose heads the last plan was given, by provider (testkit).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn planned_sets(&self) -> Vec<String> {
        self.planned_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// What the last attempt's preflight approved and what it did.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn executed(&self) -> executed::Executed {
        self.executed.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The memory the bundle budget holds now, and of it the replaced parts held past their
    /// deadline: what the next step is planned from (#153 §5.2, §3.5 "Freeing"), and what
    /// `status` and heartbeats show beside the process's RSS (#56).
    pub fn accounted(&self, edge: &Edge) -> (usize, usize) {
        (self.resident(edge), self.lingering_bytes(edge))
    }

    /// Holds `provider`'s running verdict set as a lookup reading it does, until the returned
    /// value drops: a reader an activation has to wait for.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn hold_set(&self, provider: &str) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        self.sets
            .load()
            .get(provider)
            .map(|s| Arc::clone(s) as Arc<dyn std::any::Any + Send + Sync>)
    }

    fn running_directory_bytes(&self) -> usize {
        self.sets
            .load()
            .values()
            .fold(0usize, |n, s| n.saturating_add(s.set.index_bytes()))
    }

    /// The allowance for building `step` of `bundle` (#153 §5.3): the budget less what is resident
    /// now. A step whose planned peak no longer fits (a replaced part is still held, or readers
    /// hold retired directories) fails at stage `budget`, before anything is fetched.
    fn step_allowance(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        step: &plan::Step,
    ) -> Result<Allowance, StepError> {
        let what = format!("bundle {bundle} {}", step.kind.part());
        self.allowance_for(edge, cfg, &what, (step.builds, step.scratch, step.margin))
    }

    /// The allowance for building what `what` names at `cost` (`ram`, largest `scratch`, the
    /// verify tolerance of each), as [`Self::step_allowance`] gives it a step.
    fn allowance_for(
        &self,
        edge: &Edge,
        cfg: &Desired,
        what: &str,
        (builds, scratch, margin): (u64, u64, u64),
    ) -> Result<Allowance, StepError> {
        let budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB);
        let resident = self.resident(edge);
        let peak = u64::try_from(resident)
            .unwrap_or(u64::MAX)
            .saturating_add(builds)
            .saturating_add(scratch)
            .saturating_add(margin);
        if peak > u64::try_from(budget).unwrap_or(u64::MAX) {
            return Err(StepError::retry(
                "budget",
                format!(
                    "{what}: this step would peak at {} MiB, over bundle_budget_mib {} ({} MiB in \
                     use now)",
                    peak.div_ceil(MIB as u64),
                    cfg.memory.bundle_budget_mib,
                    resident.div_ceil(MIB)
                ),
            ));
        }
        Ok(Allowance::new(
            u64::try_from(budget.saturating_sub(resident)).unwrap_or(u64::MAX),
        ))
    }

    /// What a revert may allocate rebuilding a part (#153 §3.7): the budget less what is resident
    /// now; the version rebuilt is checked again on its actual size before it is published.
    fn revert_allowance(&self, edge: &Edge, cfg: &Desired) -> Allowance {
        let budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB);
        Allowance::new(u64::try_from(budget.saturating_sub(self.resident(edge))).unwrap_or(u64::MAX))
    }

    fn persist(&self, edge: &Edge) {
        let Some(dir) = store::hot_write_root(edge) else {
            return; // memory only (edge-unifi.md §1): nothing is written
        };
        let r = self.lock_record().clone();
        if let Err(e) = r.save(&dir) {
            tracing::warn!("writing {}/active.json: {}", dir.display(), crate::diag::cap(e));
            edge.storage.recheck();
        }
    }

    fn set_progress(&self, f: impl FnOnce(&mut Progress)) {
        let mut p = Progress::clone(&self.progress.load());
        f(&mut p);
        self.progress.store(Arc::new(p));
    }

    fn bundle_event(
        edge: &Edge,
        kind: &str,
        bundle: &str,
        head: &str,
        part: Option<&str>,
        err: Option<&StepError>,
    ) {
        Self::object_event(edge, kind, ("bundle", bundle), head, part, err);
    }

    /// A part's `activated` event: a head step's ([`Self::head_activated`]) or another part's.
    fn part_activated(edge: &Edge, bundle: &str, head: &str, part: &str, no_layer: Option<&str>) {
        if part == "head" {
            Self::head_activated(edge, bundle, head, no_layer);
        } else {
            Self::bundle_event(edge, event_kind::ACTIVATED, bundle, head, Some(part), None);
        }
    }

    /// A head step's `activated` event (`part` `head`); `no_layer`: why it ran without the
    /// activation layer its heads needed (#153 §3.2), when it did.
    fn head_activated(edge: &Edge, bundle: &str, head: &str, no_layer: Option<&str>) {
        let mut f = fields(&[
            ("bundle", bundle.into()),
            ("head", short(head).into()),
            ("part", "head".into()),
        ]);
        if let Some(why) = no_layer {
            f.insert("no_layer".into(), crate::diag::cap(why).into());
        }
        edge.logs.event(event_kind::ACTIVATED, f);
    }

    fn set_event(
        edge: &Edge,
        kind: &str,
        provider: &str,
        head: &str,
        part: Option<&str>,
        err: Option<&StepError>,
    ) {
        Self::object_event(edge, kind, ("verdict_set", provider), head, part, err);
    }

    /// An event about a bundle's or a verdict set's head: `object` is the field naming it and its
    /// id; a failed step adds its stage and reason.
    fn object_event(
        edge: &Edge,
        kind: &str,
        (field, id): (&str, &str),
        head: &str,
        part: Option<&str>,
        err: Option<&StepError>,
    ) {
        let mut f = fields(&[(field, id.into()), ("head", short(head).into())]);
        if let Some(p) = part {
            f.insert("part".into(), p.into());
        }
        if let Some(e) = err {
            f.insert("stage".into(), e.stage.into());
            f.insert("reason".into(), e.reason.clone().into());
        }
        edge.logs.event(kind, f);
    }

    /// Emits `activation_failed` for a bundle or verdict-set step, attaching the active attempt's
    /// window fields when inside a non-disk attempt (#153 §4).
    fn fail_event(
        &self,
        edge: &Edge,
        (field, id): (&str, &str),
        head: &str,
        part: Option<&str>,
        err: &StepError,
    ) {
        let ctx = {
            let mut g = self.attempt.lock().unwrap_or_else(|p| p.into_inner());
            match g.as_mut() {
                Some(c) => c.failed_event_emitted = true,
                None => self.failed_early.store(true, Relaxed),
            }
            g.clone()
        };
        edge.logs.event_with_seq(event_kind::ACTIVATION_FAILED, |seq| {
            let mut f = fields(&[
                (field, id.into()),
                ("head", short(head).into()),
                ("stage", err.stage.into()),
                ("reason", err.reason.clone().into()),
            ]);
            if let Some(p) = part {
                f.insert("part".into(), p.into());
            }
            if let Some(c) = &ctx {
                f.insert("attempt_id".into(), c.id.clone().into());
                if let Some(prev) = &c.previous_object {
                    f.insert("previous_object".into(), prev.clone().into());
                }
                f.insert("target_object".into(), c.target_object.clone().into());
                f.insert("seq_start".into(), c.seq_start.into());
                f.insert("seq_end".into(), seq.into());
                f.insert("published".into(), c.published.into());
            }
            f
        });
    }

    /// The parsed head `id` of `bundle` (cached while it is referenced).
    async fn head_info(&self, edge: &Edge, bundle: &str, id: &str) -> Result<Arc<HeadInfo>, StepError> {
        if let Some(h) = self.heads.lock().unwrap_or_else(|p| p.into_inner()).map.get(id) {
            return Ok(Arc::clone(h));
        }
        let h = Arc::new(load::fetch_head(edge, bundle, id).await?);
        let mut g = self.heads.lock().unwrap_or_else(|p| p.into_inner());
        if g.map.len() > 4 * record::MAX_ENTRIES || g.bytes.saturating_add(h.bytes) > MAX_HEAD_CACHE_BYTES {
            g.map.clear();
            g.bytes = 0;
        }
        if g.map.insert(id.to_owned(), Arc::clone(&h)).is_none() {
            g.bytes = g.bytes.saturating_add(h.bytes);
        }
        Ok(h)
    }

    /// Drops every parsed head, as the cache does when it outgrows its bounds ([`Self::head_info`]).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn forget_heads(&self) {
        let mut g = self.heads.lock().unwrap_or_else(|p| p.into_inner());
        g.map.clear();
        g.bytes = 0;
    }

    fn cached_head(&self, id: &str) -> Option<Arc<HeadInfo>> {
        self.heads
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map
            .get(id)
            .cloned()
    }

    /// Drops parsed heads no bundle references any more: kept are the heads the published
    /// bundles hold ([`serving_heads`]: cold shards and the previous half of a cold phase
    /// included, which a retried step reads, #153 §5.4), each cold phase's base, and every head
    /// the record keeps (held ones included, #153 §3.7).
    fn prune_heads(&self, edge: &Edge) {
        let ab = edge.active().bundles.clone();
        let r = self.lock_record().clone();
        let mut keep: HashSet<String> = HashSet::new();
        for b in ab.bundles.values() {
            keep.extend(serving_heads(b).iter().map(|h| h.to_string()));
        }
        for (h, _) in self.cold_base.lock().unwrap_or_else(|p| p.into_inner()).values() {
            keep.insert(h.to_string());
        }
        for h in r.heads.values() {
            keep.extend(h.heads().into_iter().cloned());
        }
        let mut g = self.heads.lock().unwrap_or_else(|p| p.into_inner());
        g.map.retain(|k, _| keep.contains(k));
        g.bytes = g.map.values().map(|h| h.bytes).sum();
    }

    /// Before the first swap of an activation (#119): fetches, verifies and parses the head of
    /// every bundle and verdict set the attempt has to change. One that fails ends the attempt
    /// with nothing swapped, so a bad head never leaves the bundles before it updated and the
    /// ones after it not. Heads are small and the steps need them anyway (bundle heads from the
    /// cache, verdict-set heads from the file written here). Not for a start from disk, which
    /// must be able to run a bundle's previous head when core can't be reached.
    async fn preflight(
        &self,
        edge: &Edge,
        cold_ok: bool,
    ) -> Result<HashMap<String, picket_bundle::verdict::VerdictHead>, Activation> {
        let p = self.progress.load_full();
        let mut vheads = HashMap::new();
        for (b, heads) in &p.bundles {
            let Some(h) = heads.first() else { continue };
            if let Err(e) = self.head_info(edge, b, h).await {
                tracing::warn!("bundle {b} head {}: {e}; nothing was changed", short(h));
                self.fail_event(edge, ("bundle", b), h, Some("head"), &e);
                self.set_failed_at(Some(Component {
                    kind: "bundle",
                    id: Some(b.clone()),
                    head: Some(h.clone()),
                    part: Some("head".into()),
                }));
                return Err(outcome(e));
            }
        }
        // Verdict sets load only with a usable SSD ([`Self::prepare_set`]); without one their
        // heads are neither needed nor kept.
        if cold_ok && let Some(root) = store::verdicts_root(edge) {
            for (provider, heads) in &p.verdict_sets {
                let Some(h) = heads.first() else { continue };
                match verdicts::fetch_head(edge, &root, provider, h).await {
                    Ok(vh) => {
                        vheads.insert(provider.clone(), vh);
                    }
                    Err(e) => {
                        tracing::warn!(
                            "verdict set {provider} head {}: {e}; nothing was changed",
                            short(h)
                        );
                        self.fail_event(edge, ("verdict_set", provider), h, Some("head"), &e);
                        self.set_failed_at(Some(Component {
                            kind: "verdict_set",
                            id: Some(provider.clone()),
                            head: Some(h.clone()),
                            part: Some("head".into()),
                        }));
                        return Err(outcome(e));
                    }
                }
            }
        }
        Ok(vheads)
    }

    /// A start from disk's verdict-set heads (#153 §3.7 Restart; #261 item 12): those of the sets
    /// it loads, read from the store alone, as core may be unreachable, so the plan counts their
    /// directories. One not stored, or that doesn't verify or parse, is left out: the plan
    /// doesn't count it, and its load fetches it from core.
    fn stored_set_heads(
        &self,
        edge: &Edge,
        cold_ok: bool,
    ) -> HashMap<String, picket_bundle::verdict::VerdictHead> {
        let mut out = HashMap::new();
        let Some(root) = store::verdicts_root(edge).filter(|_| cold_ok) else {
            return out;
        };
        let p = self.progress.load_full();
        for (provider, heads) in &p.verdict_sets {
            let Some(h) = heads.first() else { continue };
            let path = store::head_path(&root, provider, h);
            let Ok(bytes) = store::read_verified(store::Local::Path(path), h, store::MAX_HEAD) else {
                continue;
            };
            if let Ok(vh) = picket_bundle::verdict::VerdictHead::from_bytes(&bytes)
                && vh.provider == *provider
            {
                out.insert(provider.clone(), vh);
            }
        }
        out
    }

    /// Keeps `bundle` becoming `candidate` within the budgets (edge.md §17): see [`Self::fit_bytes`].
    /// Its layer counts in the peak, not the steady state: the config swap drops it (#153 §3.2).
    /// Its overlays count as its target leaves them ([`Self::target_overlays`]): the parts built
    /// so far as they are, the ones still to swap at their target's floor.
    async fn fit(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        candidate: &Bundle,
        shared: bool,
    ) -> Result<(), StepError> {
        let cold_ok = store::cold_root(edge).is_some();
        let serving = if shared {
            ServingPeak::Replaced
        } else {
            ServingPeak::Whole
        };
        self.fit_bytes(
            edge,
            cfg,
            bundle,
            FitCandidate::Built(candidate),
            self.target_overlays(cfg, bundle, candidate, cold_ok),
            serving,
        )
        .await
    }

    /// [`Self::fit`] for a staged build (#153 §3.5): the version serving stays until phase 3, so
    /// the parts of it the candidate no longer shares are in the peak beside it.
    async fn fit_staged(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        candidate: &Bundle,
    ) -> Result<(), StepError> {
        let serving = edge.active().bundles.get(bundle).cloned();
        let cold_ok = store::cold_root(edge).is_some();
        let peak = match serving.as_deref() {
            Some(s) => ServingPeak::Beside(s),
            None => ServingPeak::Replaced,
        };
        self.fit_bytes(
            edge,
            cfg,
            bundle,
            FitCandidate::Built(candidate),
            self.target_overlays(cfg, bundle, candidate, cold_ok),
            peak,
        )
        .await
    }

    /// [`Self::fit`] or [`Self::fit_staged`].
    async fn fit_step(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        candidate: &Bundle,
        staged: bool,
    ) -> Result<(), StepError> {
        if staged {
            self.fit_staged(edge, cfg, bundle, candidate).await
        } else {
            self.fit(edge, cfg, bundle, candidate, true).await
        }
    }

    /// What `overlay_budget_mib` leaves for `bundle`'s overlays: the budget less the overlays of
    /// the other bundles the target names ([`Self::target_overlays`]) and of the running verdict
    /// sets it names, as [`Self::fit_bytes`] counts them. A whole head's parts are checked against
    /// it as each is built ([`Loader::whole`]): the head's hints don't split a part's `ram` into
    /// base and overlay, so the overlays can't be checked before anything is fetched.
    fn overlay_room(&self, edge: &Edge, cfg: &Desired, bundle: &str) -> usize {
        let ob = (cfg.memory.overlay_budget_mib as usize).saturating_mul(MIB);
        let ab = edge.active().bundles.clone();
        let cold_ok = store::cold_root(edge).is_some();
        let bundles = ab
            .bundles
            .iter()
            .filter(|(k, _)| ***k != *bundle && cfg.bundles.contains_key(&***k))
            .fold(0usize, |n, (k, b)| {
                n.saturating_add(self.target_overlays(cfg, k, b, cold_ok))
            });
        let sets = self
            .sets
            .load()
            .iter()
            .filter(|(p, _)| cfg.verdict_sets.contains_key(*p))
            .fold(0usize, |n, (_, s)| n.saturating_add(s.set.overlay_bytes()));
        ob.saturating_sub(bundles.saturating_add(sets))
    }

    /// The overlays another bundle the target names (`k`, running `b`) counts for against
    /// `overlay_budget_mib`, a limit on the target's steady state (#153 §5.2): the smaller of what
    /// it holds now and what its target head's parts hold once built, at least
    /// ([`plan::object::overlay_floor`], when the head is cached). So a bundle the target compacts
    /// doesn't hold back one activated before it, as the adds-first order would (record 0150's
    /// step 4b carry), and one the target grows is checked at its own steps, against what the
    /// others then hold.
    fn target_overlays(&self, cfg: &Desired, k: &str, b: &Bundle, cold_ok: bool) -> usize {
        let now = b.overlay_bytes();
        match cfg.bundles.get(k).and_then(|h| self.cached_head(h)) {
            Some(h) => now.min(
                usize::try_from(plan::object::overlay_floor(Some(b), &h.head, cold_ok)).unwrap_or(usize::MAX),
            ),
            None => now,
        }
    }

    /// Keeps an activation within its budgets (edge.md §17; bundles.md §6 "Activation").
    /// Deduplicates shared allocations (such as cached entity tries and shared shards) across
    /// active, staged, pending, lingering, and candidate bundles via pointer-keyed allocation
    /// unions.
    ///
    /// - **Steady state:** the bundles the target config keeps plus the candidate (each without
    ///   its activation layer or retained union version) plus entity cache metadata within
    ///   `bundle_budget_mib`, and their overlays (the others' as the target leaves them,
    ///   [`Self::target_overlays`]) plus the target's verdict sets' within `overlay_budget_mib`
    ///   (what core checked, bundles.md §2 "Budget"); else the step fails at stage `budget`.
    /// - **Peak:** every bundle resident meanwhile plus the candidate within `bundle_budget_mib`,
    ///   give or take the part being built. When it isn't, memory is short: resident bundles that
    ///   neither the target nor the running config names are unloaded ahead of the swap, then, for
    ///   a whole head of a bundle the running config doesn't name, the version it replaces; each
    ///   is waited on until freed (bounded). What the running config names stays (#70); a peak
    ///   still over the budget fails the step at stage `budget` with what would make it fit.
    async fn fit_bytes(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        candidate: FitCandidate<'_>,
        overlays: usize,
        serving: ServingPeak<'_>,
    ) -> Result<(), StepError> {
        let budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB);
        let ob = (cfg.memory.overlay_budget_mib as usize).saturating_mul(MIB);
        // What the running config names is its policy until the target is live (#70).
        let running_cfg = edge.active().config.clone();
        let runs = |k: &str| running_cfg.as_ref().is_some_and(|c| c.bundles.contains_key(k));
        let cold_ok = store::cold_root(edge).is_some();
        let (peak, evict) = {
            let ab = edge.active().bundles.clone();
            let mut steady_seen = HashMap::new();
            let mut fixed_seen = HashMap::new();
            let mut ov = overlays;
            let (scalar_steady, scalar_peak) = match candidate {
                FitCandidate::Built(c) => {
                    c.without_overrides()
                        .without_previous()
                        .allocations(&mut steady_seen);
                    c.allocations(&mut fixed_seen);
                    (0, 0)
                }
                FitCandidate::WholeHint { ram, transient } => (ram, ram.saturating_add(transient)),
            };
            self.collect_staged_allocations(Some(bundle), &mut fixed_seen);
            let mut evictable: Vec<(Arc<str>, &Bundle)> = Vec::new();
            let mut running_only: Vec<(Arc<str>, &Bundle)> = Vec::new();
            for (k, b) in &ab.bundles {
                if **k == *bundle {
                    continue;
                }
                if cfg.bundles.contains_key(&**k) {
                    // A layer and a retained version are in the peak only (#153 §3.2, §3.5).
                    b.without_overrides()
                        .without_previous()
                        .allocations(&mut steady_seen);
                    ov = ov.saturating_add(self.target_overlays(cfg, k, b, cold_ok));
                    b.allocations(&mut fixed_seen);
                } else if runs(k) {
                    running_only.push((Arc::clone(k), &**b));
                } else {
                    evictable.push((Arc::clone(k), &**b));
                }
            }
            let steady_cache_tables = self.entities.allocations(&mut steady_seen);
            let peak_cache_tables = self.entities.allocations(&mut fixed_seen);
            let running = self.sets.load();
            let running_bytes = running
                .values()
                .fold(0usize, |n, s| n.saturating_add(s.set.index_bytes()));
            let retired = self.retired_directory_bytes(running_bytes);
            let mut total = alloc_sum(&steady_seen)
                .saturating_add(scalar_steady)
                .saturating_add(steady_cache_tables);
            let targets = self
                .target_dirs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            for (p, s) in running.iter() {
                if cfg.verdict_sets.contains_key(p) {
                    // The directory the target moves to when its plan knows it: a set that
                    // shrinks never holds the bundles back (S2 of the #234 review, scenario B).
                    total = total.saturating_add(targets.get(p).copied().unwrap_or(s.set.index_bytes()));
                    ov = ov.saturating_add(s.set.overlay_bytes());
                }
            }
            if total > budget {
                return Err(StepError::permanent(
                    "budget",
                    format!(
                        "bundles would take {} MiB, over bundle_budget_mib {}",
                        total.div_ceil(MIB),
                        cfg.memory.bundle_budget_mib
                    ),
                ));
            }
            if ov > ob {
                return Err(StepError::permanent(
                    "budget",
                    format!(
                        "overlays would take {} MiB, over overlay_budget_mib {}",
                        ov.div_ceil(MIB),
                        cfg.memory.overlay_budget_mib
                    ),
                ));
            }
            let held = add_serving_peak(
                bundle,
                runs(bundle),
                ab.bundles.get(bundle).map(Arc::as_ref),
                serving,
                &running_only,
                &mut fixed_seen,
                &mut evictable,
            );
            let overhead = scalar_peak
                .saturating_add(running_bytes)
                .saturating_add(retired)
                .saturating_add(peak_cache_tables);
            self.plan_fit_evictions(cfg, budget, &fixed_seen, &evictable, overhead, retired, &held)?
        };
        if evict.is_empty() {
            return Ok(());
        }
        tracing::warn!(
            "bundles would peak at {} MiB during this activation, over bundle_budget_mib {}: \
             unloading {} ahead of the swap",
            peak.div_ceil(MIB),
            cfg.memory.bundle_budget_mib,
            evict.iter().map(|k| &**k).collect::<Vec<_>>().join(", ")
        );
        self.unload_bundles(edge, &evict).await;
        Ok(())
    }

    /// Evaluates the peak memory of `fixed_seen` plus `evictable`, choosing the prefix of
    /// `evictable` to unload if needed so the peak fits within `budget`. Recomputes allocation
    /// unions after each eviction so shared allocations (such as cached entity tries still held by
    /// kept bundles or lingering parts) are never subtracted as freed.
    #[allow(
        clippy::too_many_arguments,
        reason = "peak budget check with fixed allocations, evictable bundles, and diagnostic holds"
    )]
    fn plan_fit_evictions(
        &self,
        cfg: &Desired,
        budget: usize,
        fixed_seen: &HashMap<*const (), usize>,
        evictable: &[(Arc<str>, &Bundle)],
        overhead: usize,
        retired: usize,
        held: &[(Arc<str>, usize)],
    ) -> Result<(usize, Vec<Arc<str>>), StepError> {
        let total_with = |tail: &[(Arc<str>, &Bundle)]| -> (usize, usize) {
            if tail.is_empty() {
                let lingering = self.lingering_bytes_beyond(fixed_seen);
                return (
                    alloc_sum(fixed_seen)
                        .saturating_add(overhead)
                        .saturating_add(lingering),
                    lingering,
                );
            }
            let mut seen = fixed_seen.clone();
            for (_, b) in tail {
                b.allocations(&mut seen);
            }
            let lingering = self.lingering_bytes_beyond(&seen);
            (
                alloc_sum(&seen)
                    .saturating_add(overhead)
                    .saturating_add(lingering),
                lingering,
            )
        };
        let (peak, mut lingering) = total_with(evictable);
        if peak <= budget {
            return Ok((peak, Vec::new()));
        }
        let mut evict: Vec<Arc<str>> = Vec::new();
        let mut left = peak;
        for (idx, (k, _)) in evictable.iter().enumerate() {
            if left <= budget {
                break;
            }
            evict.push(Arc::clone(k));
            let (next_left, next_lingering) = total_with(evictable.get(idx + 1..).unwrap_or_default());
            left = next_left;
            lingering = next_lingering;
        }
        if left > budget {
            if left.saturating_sub(retired).saturating_sub(lingering) <= budget {
                return Err(StepError::retry(
                    "budget",
                    format!(
                        "bundles would peak at {} MiB, over bundle_budget_mib {}, until readers \
                         release {} MiB of replaced verdict directories and parts; retrying",
                        left.div_ceil(MIB),
                        cfg.memory.bundle_budget_mib,
                        retired.saturating_add(lingering).div_ceil(MIB)
                    ),
                ));
            }
            return Err(peak_over_budget(cfg, left, held));
        }
        Ok((peak, evict))
    }

    /// Unloads `keys` (and a cold part loaded for one of them), each waited on until freed
    /// (bounded; one still held then counts as resident).
    async fn unload_bundles(&self, edge: &Edge, keys: &[Arc<str>]) {
        if keys.is_empty() {
            return;
        }
        let weak: Vec<(Arc<str>, Weak<Bundle>)> = {
            let ab = edge.active().bundles.clone();
            keys.iter()
                .filter_map(|k| ab.bundles.get(k).map(|b| (Arc::clone(k), Arc::downgrade(b))))
                .collect()
        };
        // An eviction while an attempt records is one of its publications, named as its journal
        // entry is (#261 item 20).
        if self.lock_journal().recording {
            let names: Vec<String> = keys.iter().map(|k| format!("unload {k}")).collect();
            self.diverge(format!("{} ahead of a step", names.join(", ")));
            self.executed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .ran
                .push(names);
        }
        self.swap_inner(edge, SwapAttempt::Preserve, None, |ab| {
            for k in keys {
                ab.bundles.remove(k);
            }
        });
        {
            let mut cold = self
                .cold_base
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for k in keys {
                cold.remove(&**k);
            }
        }
        for (k, w) in weak {
            self.wait_freed(edge, w, &format!("bundle {k}")).await;
        }
    }

    /// The runtime maps of a stored config run from disk (edge.md §3 step 5): the stored file
    /// leaves `bundles` and `verdict_sets` out, `active.json` keeps them.
    fn disk_config(&self, t: &ActivationTarget) -> Result<Arc<Desired>, Activation> {
        let r = self.lock_record();
        match r.maps_for(&t.config_hash) {
            Some(m) => {
                let mut c = Desired::clone(&t.config);
                c.bundles = m.bundles.clone();
                c.verdict_sets = m.verdict_sets.clone();
                // Only verdict sets of providers a profile attaches sync, as for a fetched config (#44).
                crate::dns::runtime::keep_required_providers(&mut c);
                Ok(Arc::new(c))
            }
            None if !t.config.bundles.is_empty() || !referenced_bundles(&t.config) => {
                Ok(Arc::clone(&t.config))
            }
            None => Err(Activation::Retry {
                at: Box::new(Component::config()),
                stage: "load".into(),
                reason: "the bundle heads this stored config runs with aren't recorded".into(),
            }),
        }
    }

    /// A start from disk can't load `b`'s head `h` from the store or core (`why`; #153 §3.7
    /// Restart), every store usable ([`store_settled`]): `b` serves the head the record had when the start began (`start`'s `active`),
    /// or, when that is `h` or fails too, is left out, like a bundle the edge doesn't hold.
    /// `b`'s record goes back to what it was then, so the stored config's head is the one a
    /// later start tries again. Returns the config the start is planned with now, `fallen`
    /// noting the bundle.
    fn fall_back(
        &self,
        cfg: &Desired,
        start: &Before,
        (b, h, why): (&str, &str, &str),
        fallen: &mut BTreeMap<String, unstaged::Fallback>,
    ) -> Arc<Desired> {
        let rec = start.record.get(b);
        let serves = match fallen.get_mut(b) {
            // The record's head failed too.
            Some(f) => {
                f.reason = crate::diag::cap(format!("{}; the record's head {}: {why}", f.reason, short(h)));
                f.serves = None;
                None
            }
            None => {
                let serves = rec.map(|e| e.active.clone()).filter(|a| !a.is_empty() && a != h);
                fallen.insert(
                    b.to_owned(),
                    unstaged::Fallback {
                        head: h.to_owned(),
                        serves: serves.clone(),
                        reason: crate::diag::cap(why),
                    },
                );
                serves
            }
        };
        match &serves {
            Some(a) => tracing::warn!(
                "start from disk: bundle {b}: head {} loads from neither the store nor core \
                 ({why}); serving the record's head {}",
                short(h),
                short(a)
            ),
            None => tracing::warn!(
                "start from disk: bundle {b}: head {} loads from neither the store nor core \
                 ({why}); left out",
                short(h)
            ),
        }
        {
            let mut r = self.lock_record();
            match rec {
                Some(e) => {
                    r.heads.insert(b.to_owned(), e.clone());
                }
                None => {
                    r.heads.remove(b);
                }
            }
        }
        let mut c = Desired::clone(cfg);
        match &serves {
            Some(a) => {
                c.bundles.insert(b.to_owned(), a.clone());
            }
            None => {
                c.bundles.remove(b);
            }
        }
        self.set_progress(|p| match &serves {
            Some(a) => {
                p.bundles.insert(b.to_owned(), vec![a.clone()]);
            }
            None => {
                if p.bundles.remove(b).is_some() {
                    p.total = p.total.saturating_sub(1);
                }
            }
        });
        Arc::new(c)
    }

    /// The bundle head a start from disk's attempt `a` failed to load (#153 §3.7 Restart):
    /// (bundle, head, why) when it failed at a head of `cfg` at any stage but `budget` (a head
    /// that loads but doesn't fit isn't one that loads from neither the store nor core). Taken
    /// from [`Self::failed_at`]: the start goes on.
    fn unloadable(&self, cfg: &Desired, a: &Activation) -> Option<(String, String, String)> {
        let (Activation::Retry { stage, reason, .. } | Activation::Failed { stage, reason, .. }) = a else {
            return None;
        };
        if stage == "budget" {
            return None;
        }
        let mut g = self.failed_at.lock().unwrap_or_else(|p| p.into_inner());
        let c = g.as_ref()?;
        let (b, h) = (c.id.clone()?, c.head.clone()?);
        if c.kind != "bundle" || cfg.bundles.get(&b) != Some(&h) {
            return None;
        }
        *g = None;
        Some((b, h, reason.clone()))
    }

    /// A start from disk goes live serving other than its stored config's heads, or an older
    /// stored config than the newest (#153 §3.7 Restart): a mixed state that can false-block,
    /// raised as `activation_unstaged` (`start_from_disk`) naming the bundles and heads, with the
    /// window core judges it in (§4: a new `attempt_id`, the stored config's object as
    /// `previous_object`, and the objects whose maps name a head served instead). Returns the
    /// window's id when bundles fell back: the leftover's queries carry it.
    fn started_from_disk(
        &self,
        edge: &Edge,
        t: &ActivationTarget,
        fallen: &BTreeMap<String, unstaged::Fallback>,
    ) -> Option<String> {
        let newest = edge
            .state
            .get()
            .configs
            .first()
            .filter(|sc| sc.hash != t.config_hash)
            .map(|sc| sc.object.clone());
        if newest.is_none() && fallen.is_empty() {
            return None;
        }
        // The stored config's object as core knows it (a start from disk runs it by its id).
        let (previous, leftovers) = {
            let r = self.lock_record();
            let previous = r
                .maps_for(&t.config_hash)
                .map_or_else(|| t.object_id.clone(), |m| m.object.clone());
            let mut leftovers: Vec<String> = Vec::new();
            for (b, f) in fallen {
                let Some(a) = &f.serves else { continue };
                for c in &r.configs {
                    if c.bundles.get(b) == Some(a) && c.object != previous && !leftovers.contains(&c.object) {
                        leftovers.push(c.object.clone());
                    }
                }
            }
            (previous, leftovers)
        };
        let id = picket_api::ids::new_id64();
        if !fallen.is_empty() {
            tracing::warn!(
                "object {}: started from disk serving other heads than its stored config's ({}): \
                 a name either revision decides differently can be answered otherwise until the \
                 next config swap",
                short(&t.object_id),
                fallen.keys().map(String::as_str).collect::<Vec<_>>().join(", ")
            );
        }
        self.lock_counts().unstaged("start_from_disk");
        edge.logs.event_with_seq(event_kind::ACTIVATION_UNSTAGED, |seq| {
            let mut f = unstaged::start_from_disk(&t.object_id, newest.as_deref(), fallen);
            f.insert("attempt_id".into(), id.clone().into());
            f.insert("previous_object".into(), previous.into());
            f.insert("leftover_objects".into(), leftovers.into());
            f.insert("seq_start".into(), seq.into());
            f
        });
        (!fallen.is_empty()).then_some(id)
    }

    /// Makes `t` live (the [`Activator`]): bundles, verdict sets, then the config. One that fails
    /// leaves the running config's bundles as they were: none was unloaded for it
    /// ([`Self::fit_bytes`]). One refused for good ([`Activation::Failed`], not retried until core
    /// sends another object) also gives back what it loaded ([`Self::drop_refused`]).
    pub async fn activate(&self, edge: &Edge, t: &ActivationTarget) -> Activation {
        let _g = self.lock.lock().await;
        self.set_failed_at(None);
        self.failed_early.store(false, Relaxed);
        self.from_disk.store(t.from_disk, Relaxed);
        self.cautious.store(t.cautious, Relaxed);
        let mut a = self.activate_locked(edge, t).await;
        self.from_disk.store(false, Relaxed);
        self.cautious.store(false, Relaxed);
        // A revert left pending keeps the mode of the attempt that started it, until it ends.
        self.revert_cautious.store(
            self.has_pending_revert() && (t.cautious || self.revert_cautious.load(Relaxed)),
            Relaxed,
        );
        let finished_attempt = self.attempt.lock().unwrap_or_else(|p| p.into_inner()).take();
        {
            let mut j = self.lock_journal();
            j.recording = false;
            j.next_names.clear();
            j.next_steps.clear();
        }
        // The journal dropped (phase 3, or a revert that completed): the follower does what it
        // left alone meanwhile.
        if !self.journal_pending() && self.follow_deferred.swap(false, Relaxed) {
            self.follow_now.notify_one();
        }
        self.target_dirs.lock().unwrap_or_else(|p| p.into_inner()).clear();
        // A staged group an attempt that failed had built: phase 3 took it otherwise.
        self.staged.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.pending.lock().unwrap_or_else(|p| p.into_inner()).clear();
        // The part it failed on goes out with the outcome, still under the lock: read later, it
        // could be the next attempt's.
        if let Activation::Retry { at, .. } | Activation::Failed { at, .. } = &mut a
            && let Some(c) = self.failed_at.lock().unwrap_or_else(|p| p.into_inner()).take()
        {
            **at = c;
        }
        if matches!(a, Activation::Failed { .. }) {
            if self.journal_pending() {
                // A revert is pending: the leftover is the journal's to undo, so nothing else
                // unloads bundles or sweeps files meanwhile (#153 §3.7); the attempt that ends
                // the leftover, or the revert, does.
                self.set_progress(|p| *p = Progress::default());
            } else {
                self.drop_refused(edge).await;
            }
        }
        if let Some(ctx) = finished_attempt {
            let seq_end = edge.logs.current_seq();
            self.record_attempt_summary(AttemptSummary {
                id: ctx.id.clone(),
                previous_object: ctx.previous_object.clone(),
                target_object: ctx.target_object.clone(),
                seq_start: ctx.seq_start,
                seq_end,
                published: ctx.published,
                failed_event_emitted: ctx.failed_event_emitted,
            });
            // When called directly outside `Convergence` (`t.attempt_id.is_none()`) and no
            // bundle/set step logged `activation_failed`, emit the attempt's `activation_failed`
            // boundary event so the window closes cleanly.
            if t.attempt_id.is_none()
                && !ctx.failed_event_emitted
                && let Activation::Retry { stage, reason, .. } | Activation::Failed { stage, reason, .. } = &a
            {
                edge.logs.event_with_seq(event_kind::ACTIVATION_FAILED, |seq| {
                    let mut f = fields(&[
                        ("config", short(&t.config_version).into()),
                        ("stage", stage.clone().into()),
                        ("reason", crate::diag::cap(reason).into()),
                        ("attempt_id", ctx.id.clone().into()),
                        ("target_object", ctx.target_object.clone().into()),
                        ("seq_start", ctx.seq_start.into()),
                        ("seq_end", seq.into()),
                        ("published", ctx.published.into()),
                    ]);
                    if let Some(prev) = &ctx.previous_object {
                        f.insert("previous_object".into(), prev.clone().into());
                    }
                    f
                });
            }
        }
        // A running verdict set the attempt detached (a degraded replacement) belongs to the
        // running config while the attempt hasn't gone live: wake the follower to load it again
        // now instead of waiting for its next round (a retry detaches it again if it still doesn't
        // fit). Keep `detached_sets` populated until `follow_locations` actually restores them so
        // `ActiveState.attempt_id` stays set across the gap.
        let wake_follow = {
            let mut ds = self.detached_sets.lock().unwrap_or_else(|p| p.into_inner());
            let had = !ds.is_empty();
            if matches!(a, Activation::Active) || !self.tuning.revert {
                ds.clear();
                *self.detached_revert.lock().unwrap_or_else(|p| p.into_inner()) = None;
            }
            had && !matches!(a, Activation::Active)
        };
        self.settle_reverting();
        if wake_follow {
            self.follow_now.notify_one();
        }
        a
    }

    /// After a refused activation: unloads the bundles only it named (loaded unused, kept by
    /// nothing; a later config that names them reads their files from disk again) and clears
    /// what it reported in progress. With no config running (a refused start), nothing keeps any.
    /// Their files stay on disk for later starts.
    async fn drop_refused(&self, edge: &Edge) {
        self.set_progress(|p| *p = Progress::default());
        let running = edge.active().config.clone();
        let kept = |k: &str| running.as_ref().is_some_and(|c| c.bundles.contains_key(k));
        let unused: Vec<Arc<str>> = {
            let ab = edge.active().bundles.clone();
            ab.bundles.keys().filter(|k| !kept(k)).cloned().collect()
        };
        // A cold part loaded for one of them goes too.
        self.unload_bundles(edge, &unused).await;
        // Verdict-set files it fetched for heads that never went live: the record names only
        // committed sets, so the sweep deletes them (bundle heads it started stay in the record,
        // their files kept for a later config).
        self.gc(edge).await;
    }

    async fn activate_locked(&self, edge: &Edge, t: &ActivationTarget) -> Activation {
        if let Err(reason) = edge.dns.lookups.check_availability(&t.config) {
            return Activation::Failed {
                at: Box::new(Component::config()),
                stage: "lookup modules".into(),
                reason,
            };
        }
        if t.from_disk && edge.active().config.is_some() {
            return Activation::Retry {
                at: Box::new(Component::config()),
                stage: "start".into(),
                reason: "a config already runs".into(),
            };
        }
        if t.from_disk {
            self.reload_record(edge);
        }
        let mut cfg = if t.from_disk {
            match self.disk_config(t) {
                Ok(c) => c,
                Err(a) => return a,
            }
        } else {
            Arc::clone(&t.config)
        };
        // A config that can't be built leaves the active one running (edge.md §13).
        let c2 = Arc::clone(&cfg.policy);
        let rt = match tokio::task::spawn_blocking(move || DnsRuntime::build(c2)).await {
            Ok(Ok(rt)) => rt,
            Ok(Err(reason)) => {
                return Activation::Failed {
                    at: Box::new(Component::config()),
                    stage: "build".into(),
                    reason,
                };
            }
            Err(e) => {
                return Activation::Failed {
                    at: Box::new(Component::config()),
                    stage: "build".into(),
                    reason: crate::diag::cap(e),
                };
            }
        };
        let cold_ok = store::cold_root(edge).is_some();
        if !t.from_disk {
            let pending = self.has_pending_revert();
            if let Some(a) = self.pending_revert(edge, t, cold_ok).await {
                return a;
            }
            // A target equal to the object the revert went back to is that revert (#153 §3.7):
            // core went back to it, and the edge serves it exactly again. A revert that waits for
            // the verdict sets an attempt detached goes on as an attempt, which reloads them.
            if pending
                && !self.has_pending_revert()
                && !t.config_changed
                && edge.active().object_id.as_deref() == Some(t.object_id.as_str())
                && self
                    .detached_revert
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_none()
            {
                return Activation::Active;
            }
        }
        self.set_progress(|p| {
            p.bundles = cfg
                .bundles
                .iter()
                // Not at this head, or at it with parts of an older one still active (an
                // attempt that stopped part-way moved the head and not every part).
                .filter(|(b, h)| {
                    edge.active().bundles.get(b).is_none_or(|x| {
                        x.head() != h.as_str()
                            || matches!(x.versions(), picket_api::logs::BundleVersion::Parts(_))
                    })
                })
                .map(|(b, h)| (b.clone(), vec![h.clone()]))
                .collect();
            p.verdict_sets = cfg
                .verdict_sets
                .iter()
                .filter(|(p, h)| self.sets.load().get(*p).is_none_or(|s| *s.head != ***h))
                .map(|(p, h)| (p.clone(), vec![h.clone()]))
                .collect();
            p.total = u32::try_from(p.bundles.len() + p.verdict_sets.len()).unwrap_or(u32::MAX);
            p.done = 0;
        });
        let vheads = if t.from_disk {
            self.stored_set_heads(edge, cold_ok)
        } else {
            match self.preflight(edge, cold_ok).await {
                Ok(v) => v,
                Err(a) => return a,
            }
        };
        #[cfg(feature = "testkit")]
        {
            let mut sets: Vec<String> = vheads.keys().cloned().collect();
            sets.sort();
            *self.planned_sets.lock().unwrap_or_else(|p| p.into_inner()) = sets;
        }
        // Phase 0 (#153 §5.2, §5.3): the whole object planned from its heads before any payload
        // is fetched, and admitted by that plan alone. One that waits is retried and one that
        // refuses is refused, nothing changed; one it admits runs its steps in phase order, batch
        // by batch (§3.5). A start from disk runs its stored config's plan too: a bundle whose
        // head loads from neither the store nor core serves the record's head, else is left out,
        // and the start is planned again ([`Self::fall_back`], §3.7 Restart).
        let before = self.before();
        // The record keeps the stored config's heads, whatever a start from disk serves instead.
        let stored = cfg.bundles.clone();
        let mut fallen: BTreeMap<String, unstaged::Fallback> = BTreeMap::new();
        // `status` counts the attempt once, by its first plan (a start from disk planned again
        // without a head is the same attempt).
        let mut counted = false;
        // The heads the last plan read, which phase 3 completes from.
        let mut heads: HashMap<String, Arc<HeadInfo>>;
        let last_batch = loop {
            let object = match self.plan_object(edge, t, &cfg, cold_ok, &vheads).await {
                Ok((p, h)) => {
                    heads = h;
                    p
                }
                Err((b, h, e)) if t.from_disk && store_settled(edge) => {
                    cfg = self.fall_back(&cfg, &before, (&b, &h, &e.reason), &mut fallen);
                    continue;
                }
                Err((b, h, e)) => {
                    tracing::warn!("bundle {b} head {}: {e}; nothing was changed", short(&h));
                    self.fail_event(edge, ("bundle", &b), &h, Some("head"), &e);
                    self.set_failed_at(Some(Component {
                        kind: "bundle",
                        id: Some(b),
                        head: Some(h),
                        part: Some("head".into()),
                    }));
                    return outcome(e);
                }
            };
            *self.executed.lock().unwrap_or_else(|p| p.into_inner()) =
                executed::Executed::of(&t.object_id, &object);
            self.degraded.store(
                matches!(object.outcome, plan::object::Outcome::Degraded(_)),
                Relaxed,
            );
            if !std::mem::replace(&mut counted, true) {
                self.lock_counts().planned(&object);
            }
            for (b, f) in &fallen {
                self.diverge(f.divergence(b));
            }
            if let Some(a) = self.admission(edge, t, &cfg, &object) {
                return a;
            }
            self.evict_for(edge, t, &object).await;
            // The steady state the per-step checks hold the target to: its directories, not the
            // running ones they replace.
            *self.target_dirs.lock().unwrap_or_else(|p| p.into_inner()) = cfg
                .verdict_sets
                .keys()
                .filter_map(|p| {
                    let size = vheads.get(p)?.manifest.base_idx.size;
                    Some((p.clone(), usize::try_from(size).unwrap_or(usize::MAX)))
                })
                .collect();
            // The journal starts (#153 §3.7), or continues a pending revert's.
            {
                let pending = self
                    .revert_pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some();
                let mut j = self.lock_journal();
                if !pending {
                    j.entries.clear();
                }
                j.recording = true;
                j.next_names.clear();
                j.next_steps.clear();
                j.budget_mib = Some(cfg.memory.bundle_budget_mib);
            }
            // Phase 1 boundary (#153 §3.5, §4): emit `activation_started` once the plan is
            // accepted, right before executing the first batch (a start from disk emits none).
            if !t.from_disk {
                self.start_attempt(edge, t);
            }
            match self.run_plan(edge, t, &cfg, cold_ok, &object).await {
                Ok(x) => break x,
                Err(a) => {
                    if t.from_disk
                        && store_settled(edge)
                        && let Some((b, h, why)) = self.unloadable(&cfg, &a)
                    {
                        self.drop_unpublished();
                        cfg = self.fall_back(&cfg, &before, (&b, &h, &why), &mut fallen);
                        continue;
                    }
                    return self.reverted(edge, t, &before, cold_ok, a).await;
                }
            }
        };
        // Verdict sets load now and are swapped in with the config (edge.md §13): a config that
        // fails leaves the running one's sets as they were, except one a degraded replacement
        // detached ([`Self::detach_set`]), which the follower loads again once the attempt has
        // failed ([`Self::activate`]).
        let mut prepared: Vec<PreparedSet> = Vec::new();
        for (p, h) in &cfg.verdict_sets {
            match self.prepare_set(edge, &cfg, p, h, cold_ok, &prepared).await {
                Ok(x) => prepared.extend(x),
                Err(e) => {
                    tracing::warn!("verdict set {p} head {}: {e}", short(h));
                    self.fail_event(edge, ("verdict_set", p), h, Some("set"), &e);
                    self.set_failed_at(Some(Component {
                        kind: "verdict_set",
                        id: Some(p.clone()),
                        head: Some(h.clone()),
                        part: Some("set".into()),
                    }));
                    return self.reverted(edge, t, &before, cold_ok, outcome(e)).await;
                }
            }
            self.set_progress(|x| {
                if x.verdict_sets.remove(p).is_some() {
                    x.done = x.done.saturating_add(1);
                }
            });
        }

        // A lower limit also applies when every named head stays on its current version.
        if prepared.is_empty()
            && edge.active().config.as_ref().is_some_and(|current| {
                cfg.memory.bundle_budget_mib < current.memory.bundle_budget_mib
                    || cfg.memory.overlay_budget_mib < current.memory.overlay_budget_mib
            })
            && let Err(e) = self.check_set_budget(edge, &cfg, &prepared, None)
        {
            return self.reverted(edge, t, &before, cold_ok, outcome(e)).await;
        }
        // The firewall, once everything else the config needs is active (edge.md §3 step 2, §9):
        // a config that needs the helper has its shadow map seeded first; one that runs without
        // it replaces a helper config only once the helper acks an `apply` with no interfaces.
        // Nothing of the running config's firewall changes for a config that never goes live.
        if let Err(reason) = edge.fw.prepare(&cfg).await {
            self.set_failed_at(Some(Component {
                kind: "firewall",
                ..Default::default()
            }));
            let a = Activation::Retry {
                at: Box::new(Component::config()),
                stage: "firewall".into(),
                reason,
            };
            return self.reverted(edge, t, &before, cold_ok, a).await;
        }

        // The config itself.
        for w in &rt.warnings {
            tracing::warn!("config {}: {w}", short(&t.config_version));
        }
        // Tag the serving snapshot with this attempt's ID before the config changes shared DNS
        // state in place (upstream pool, resolver cache, lookup clients, verdict sets), so a query
        // started meanwhile is in this attempt's window (#153 §4), a config-only transition's too
        // (it publishes no batch). A query that took an earlier snapshot needs no tag: it reads
        // that publication's lookup clients, sets, upstream groups and cache settings to the end
        // (§3.6), a dropped set's page file kept while it is held ([`Self::drop_sets`]).
        if !t.from_disk && edge.active().config.is_some() && !self.attempt_published() {
            self.refresh_versions(edge);
        }
        for w in edge.dns.pool.configure(&cfg) {
            tracing::warn!("config {}: {w}", short(&t.config_version));
        }
        edge.dns.resolver.cache.configure(rt.cache);
        edge.dns.lookups.configure(&cfg);
        let mut changes = Vec::new();
        for x in prepared {
            changes.extend(self.commit_set(edge, x).await);
        }
        self.attach_sets(edge, changes).await;
        let prev = edge.active();
        let mut ab = ActiveBundles::clone(&prev.bundles);
        ab.pages = Some(self.pages.clone() as Arc<dyn picket_bundle::page::PageReader>);
        // Phase 3 (#153 §3.5): the staged group goes live with the config; the versions it
        // replaces are freed once the queries holding them end.
        let mut staged: Vec<(String, Arc<Bundle>)> =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(|p| p.into_inner()));
        // The config's runtime replaces the transitional one (§3.9), even one the last batch built.
        self.pending_dns.lock().unwrap_or_else(|p| p.into_inner()).take();
        staged.extend(std::mem::take(
            &mut *self.staged.lock().unwrap_or_else(|p| p.into_inner()),
        ));
        let mut replaced: Vec<Held> = Vec::new();
        let mut restaged: Vec<(Arc<str>, picket_api::logs::BundleVersion)> = Vec::new();
        for (k, b) in staged {
            if let Some(old) = ab.bundles.get(k.as_str()) {
                replaced.push(Held::of(Arc::downgrade(old)));
            }
            let k: Arc<str> = k.into();
            restaged.push((Arc::clone(&k), b.versions()));
            ab.bundles.insert(k, b);
        }
        // What the object no longer names leaves with the config swap: the publication that
        // makes the target live serves its bundles alone.
        ab.bundles.retain(|k, _| cfg.bundles.contains_key(&**k));
        // The config swap drops every activation layer (§3.2) and every union's retained version
        // (§3.5). Either stays resident while queries still hold the bundle it was part of, so it
        // counts as a lingering part until freed (§5.2), as a replaced part past its deadline does.
        let mut dropped_layers: Vec<Dropped> = Vec::new();
        let mut unlayered: Vec<(Arc<str>, picket_api::logs::BundleVersion)> = ab
            .bundles
            .iter_mut()
            .filter(|(_, b)| !b.layer().is_empty() || b.previous().is_some())
            .map(|(k, b)| {
                dropped_layers.push((
                    b.layer().iter().map(OverridesPart::weak).collect(),
                    b.previous().map(Arc::downgrade),
                ));
                *b = Arc::new(b.without_overrides().without_previous());
                (Arc::clone(k), b.versions())
            })
            .collect();
        unlayered.extend(restaged);
        // The verdict sets this config names, now that it goes live (`not_loaded`; the follower
        // loads the ones waiting for the SSD).
        self.wanted_sets.store(Arc::new(cfg.verdict_sets.clone()));
        let v = self.versions(&t.config_version, &ab);
        self.publish_not_loaded(edge, &v);
        let completed_attempt = self.attempt.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.detached_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        *self.detached_revert.lock().unwrap_or_else(|p| p.into_inner()) = None;
        // The commit point: nothing after it reverts, and the journal is dropped.
        {
            let mut j = self.lock_journal();
            j.recording = false;
            j.entries.clear();
            j.next_steps.clear();
            j.budget_mib = None;
        }
        // A start from disk's leftover: its queries carry its window's id until the next attempt
        // tags its own, or its config swap clears it (#153 §3.7 Restart, §4).
        let disk_window = if t.from_disk {
            self.started_from_disk(edge, t, &fallen)
        } else {
            None
        };
        let ab = Arc::new(ab);
        // The record has the publication before anything can observe it.
        let (later, ran) = last_batch;
        self.executed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ran
            .push(ran);
        self.store_active(
            edge,
            ActiveState {
                object_id: Some(t.object_id.clone()),
                config_version: Some(t.config_version.clone()),
                config_hash: Some(t.config_hash.clone()),
                config: Some(Arc::clone(&cfg)),
                versions: Some(Arc::new(v)),
                bundles: Arc::clone(&ab),
                dns: Some(Arc::new(rt)),
                services: Arc::default(),
                attempt_id: disk_window,
                publication_id: Some(edge.next_publication_id()),
            },
        );
        sync_cold(edge, &ab);
        drop(ab);
        drop(prev);
        for p in &later {
            p.emit(edge);
        }
        {
            let mut g = self
                .lingering
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (ws, previous) in dropped_layers {
                let still_held = ws.iter().any(|w| w.strong_count() > 0)
                    || previous.as_ref().is_some_and(|p| p.strong_count() > 0);
                if still_held {
                    let ws_collect = ws.clone();
                    let prev_collect = previous.clone();
                    g.push(Lingering {
                        held: Box::new(move || {
                            ws.iter().any(|w| w.strong_count() > 0)
                                || previous.as_ref().is_some_and(|p| p.strong_count() > 0)
                        }),
                        collect: Arc::new(move |seen| {
                            for w in &ws_collect {
                                if let Some(data) = w.upgrade() {
                                    OverridesPart::allocations_of(&data, seen);
                                }
                            }
                            if let Some(p) = prev_collect.as_ref().and_then(Weak::upgrade) {
                                p.allocations(seen);
                            }
                        }),
                    });
                }
            }
        }
        edge.log_control.set_config(cfg.logging);
        edge.dns.listeners.wake.notify_one();

        // A removed provider's directory is retired once the swap dropped the serving config's
        // reference: drained here, its readers' hold counted until released (#229).
        let removed: Vec<(Weak<picket_bundle::page::front::Directory>, usize)> = self
            .sets
            .load()
            .iter()
            .filter(|(p, _)| !cfg.verdict_sets.contains_key(*p))
            .map(|(_, s)| (s.set.weak_directory(), s.set.index_bytes()))
            .collect();
        self.drop_unnamed_sets(edge, &cfg);
        self.target_dirs.lock().unwrap_or_else(|p| p.into_inner()).clear();
        {
            let mut r = self.lock_record();
            r.object = Some(t.object_id.clone());
            r.bundles = stored.clone();
            r.verdict_sets = cfg.verdict_sets.clone();
            r.release = cfg.release.as_ref().and_then(|x| serde_json::to_value(x).ok());
            r.heads.retain(|b, _| stored.contains_key(b));
            r.sets.retain(|p, _| cfg.verdict_sets.contains_key(p));
            // The config swap ends every leftover: nothing is held any more (#153 §3.7).
            r.clear_held();
            for (k, v) in unlayered {
                if let Some(e) = r.heads.get_mut(&*k) {
                    e.parts = Some(v);
                }
            }
            r.push_config(ConfigMaps {
                hash: t.config_hash.clone(),
                object: t.object_id.clone(),
                bundles: stored,
                verdict_sets: cfg.verdict_sets.clone(),
            });
        }
        self.complete_heads(edge, &cfg, cold_ok, &heads);
        // The target is complete: no leftover to go back from, but the one a start from disk
        // serving other heads leaves (#153 §3.7).
        *self.revert_pending.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.leftover.store(false, Relaxed);
        self.disk_leftover.store(!fallen.is_empty(), Relaxed);
        self.persist(edge);
        let publications = self.executed.lock().unwrap_or_else(|p| p.into_inner()).ran.len();
        self.lock_counts().completed(publications);
        // The swap ends a leftover's `reverting`.
        self.settle_reverting();
        // Phase 3 completion boundary (#153 §3.5, §4): emit `activation_completed` after
        // `complete_heads` (partless `activated` events) and clearing `revert_pending`.
        if let Some(ctx) = completed_attempt {
            let seq_end = edge
                .logs
                .event_with_seq(event_kind::ACTIVATION_COMPLETED, |seq| {
                    let mut f = fields(&[
                        ("attempt_id", ctx.id.clone().into()),
                        ("target_object", ctx.target_object.clone().into()),
                        ("seq_start", ctx.seq_start.into()),
                        ("seq_end", seq.into()),
                    ]);
                    if let Some(prev) = &ctx.previous_object {
                        f.insert("previous_object".into(), prev.clone().into());
                    }
                    f
                })
                .unwrap_or_else(|| edge.logs.current_seq());
            self.record_attempt_summary(AttemptSummary {
                id: ctx.id,
                previous_object: ctx.previous_object,
                target_object: ctx.target_object,
                seq_start: ctx.seq_start,
                seq_end,
                published: ctx.published,
                failed_event_emitted: ctx.failed_event_emitted,
            });
        }
        self.set_progress(|p| *p = Progress::default());
        // After the config is active: the firewall rules and the temporary allows it governs.
        edge.fw.config_active(&cfg);
        edge.bypass.recheck_all(edge).await;
        // Last, what the swap replaced, on one shared deadline (#153 §3.7): the target is
        // recorded, complete and reported whatever queries still hold. The garbage goes after,
        // once no query reads a replaced version's files.
        tokio::join!(
            async {
                if !removed.is_empty() {
                    self.wait_directories_freed(&removed, "the verdict directories of removed providers")
                        .await;
                }
            },
            async {
                if !replaced.is_empty() {
                    self.wait_all_freed(edge, replaced, "the versions the staged group replaced")
                        .await;
                }
            }
        );
        self.prune_heads(edge);
        self.gc(edge).await;
        Activation::Active
    }

    /// Drops what the attempt under way built and hasn't published: its batch's versions, its
    /// transitional runtime and its staged group.
    fn drop_unpublished(&self) {
        self.pending.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.pending_dns.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.staged.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    /// What the attempt under way starts from ([`Before`]).
    fn before(&self) -> Before {
        Before {
            record: self.lock_record().heads.clone(),
        }
    }

    /// Opens a step-6b transition window and emits `activation_started` (#153 §4). Called after
    /// any pending revert has either completed or yielded to a leftover-based `resume` /
    /// `after_degraded` attempt.
    fn start_attempt(&self, edge: &Edge, t: &ActivationTarget) {
        let id = t.attempt_id.clone().unwrap_or_else(picket_api::ids::new_id64);
        let previous_object = edge.active().object_id.clone();
        let (mode, leftovers): (Option<&'static str>, Vec<String>) = {
            let g = self.revert_pending.lock().unwrap_or_else(|p| p.into_inner());
            match g.as_ref() {
                Some(p) if p.alerted => {
                    let other_leftovers: Vec<String> = p
                        .leftovers
                        .iter()
                        .filter(|x| **x != t.object_id)
                        .cloned()
                        .collect();
                    if t.object_id == p.target
                        && other_leftovers.is_empty()
                        && !self.disk_leftover.load(Relaxed)
                    {
                        (Some("resume"), Vec::new())
                    } else {
                        (Some("after_degraded"), other_leftovers)
                    }
                }
                // From a start from disk's leftover (#153 §3.7 Restart): core carries the leftover
                // objects over from its window.
                _ if self.disk_leftover.load(Relaxed) => (Some("after_degraded"), Vec::new()),
                _ => (None, Vec::new()),
            }
        };
        if mode == Some("resume") {
            self.lock_counts().resumed();
        }
        let seq_start = edge
            .logs
            .event_with_seq(event_kind::ACTIVATION_STARTED, |seq| {
                let mut f = fields(&[
                    ("attempt_id", id.clone().into()),
                    ("target_object", t.object_id.clone().into()),
                    ("seq_start", seq.into()),
                ]);
                if let Some(prev) = &previous_object {
                    f.insert("previous_object".into(), prev.clone().into());
                }
                if let Some(m) = mode {
                    f.insert("mode".into(), m.into());
                }
                if !leftovers.is_empty() {
                    f.insert("leftover_objects".into(), serde_json::json!(leftovers));
                }
                f
            })
            .unwrap_or_else(|| edge.logs.current_seq());
        let ctx = AttemptCtx {
            id,
            previous_object,
            target_object: t.object_id.clone(),
            seq_start,
            published: false,
            failed_event_emitted: false,
        };
        if let Some(p) = self
            .revert_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_mut()
            .filter(|p| p.alerted)
        {
            // Core closes the previous open attempt (`superseded_start`) on this
            // `activation_started`, so this attempt now owns the pending revert window.
            p.attempt = Some(ctx.clone());
        }
        // Keep any prior attempt's `detached_revert` until a publication actually transfers
        // `ActiveState.attempt_id` to this attempt (or `follow_locations` restores the sets).
        *self.attempt.lock().unwrap_or_else(|p| p.into_inner()) = Some(ctx);
    }

    /// Emits `activation_reverted` carrying both `{object, target}` and the step-6b window fields
    /// of `attempt`, and records its summary in `recent_attempts` (#153 §3.7, §4).
    fn emit_reverted(&self, edge: &Edge, object: &str, target: &str, attempt: Option<AttemptCtx>) {
        let event_target = attempt.as_ref().map_or(target, |ctx| ctx.target_object.as_str());
        let seq_end = edge
            .logs
            .event_with_seq(event_kind::ACTIVATION_REVERTED, |seq| {
                let mut f = fields(&[("object", object.into()), ("target", event_target.into())]);
                if let Some(ctx) = &attempt {
                    f.insert("attempt_id".into(), ctx.id.clone().into());
                    f.insert("target_object".into(), ctx.target_object.clone().into());
                    f.insert("seq_start".into(), ctx.seq_start.into());
                    f.insert("seq_end".into(), seq.into());
                    if let Some(prev) = &ctx.previous_object {
                        f.insert("previous_object".into(), prev.clone().into());
                    }
                }
                f
            })
            .unwrap_or_else(|| edge.logs.current_seq());
        self.lock_counts().revert_completed();
        self.settle_reverting();
        if let Some(ctx) = attempt {
            self.record_attempt_summary(AttemptSummary {
                id: ctx.id,
                previous_object: ctx.previous_object,
                target_object: ctx.target_object,
                seq_start: ctx.seq_start,
                seq_end,
                published: ctx.published,
                failed_event_emitted: ctx.failed_event_emitted,
            });
        }
    }

    /// A failure before phase 3 (#153 §3.7): when the attempt published anything, it goes back
    /// to the state it started from ([`Self::revert`]) before `a`, the failure, is the outcome.
    async fn reverted(
        &self,
        edge: &Edge,
        t: &ActivationTarget,
        before: &Before,
        cold_ok: bool,
        a: Activation,
    ) -> Activation {
        self.drop_unpublished();
        // Ensure every failed post-plan attempt emits exactly one `activation_failed` boundary
        // event before reverting (bundle/set steps already called `fail_event`; config-level
        // failures like `check_set_budget`, `fw.prepare`, or `replan` emit here).
        if let Activation::Retry { stage, reason, .. } | Activation::Failed { stage, reason, .. } = &a {
            let emit_ctx = {
                let mut g = self.attempt.lock().unwrap_or_else(|p| p.into_inner());
                g.as_mut().and_then(|c| {
                    if c.failed_event_emitted {
                        None
                    } else {
                        c.failed_event_emitted = true;
                        Some(c.clone())
                    }
                })
            };
            if let Some(ctx) = emit_ctx {
                edge.logs.event_with_seq(event_kind::ACTIVATION_FAILED, |seq| {
                    let mut f = fields(&[
                        ("config", short(&t.config_version).into()),
                        ("stage", stage.clone().into()),
                        ("reason", crate::diag::cap(reason).into()),
                        ("attempt_id", ctx.id.clone().into()),
                        ("target_object", ctx.target_object.clone().into()),
                        ("seq_start", ctx.seq_start.into()),
                        ("seq_end", seq.into()),
                        ("published", ctx.published.into()),
                    ]);
                    if let Some(prev) = &ctx.previous_object {
                        f.insert("previous_object".into(), prev.clone().into());
                    }
                    f
                });
            }
        }
        if !self.tuning.revert {
            return a;
        }
        let Some(running) = edge.active().config.clone() else {
            return a;
        };
        self.lock_journal().recording = false;
        let has_detached = !self
            .detached_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty();
        if self.lock_journal().entries.is_empty() {
            if has_detached {
                // Keep a copy for deferred restoration while leaving `self.attempt` intact so
                // `activate` can still record the attempt summary and emit any fallback
                // `activation_failed` event. Only overwrite `detached_revert` if this attempt
                // actually published (e.g. detached a verdict set); an unpublished attempt must
                // leave an earlier attempt's deferred revert context intact.
                let cur = self.attempt.lock().unwrap_or_else(|p| p.into_inner()).clone();
                if cur.as_ref().is_some_and(|c| c.published) {
                    self.mark_reverting();
                    *self.detached_revert.lock().unwrap_or_else(|p| p.into_inner()) = cur;
                }
            }
            return a;
        }
        // An attempt from a leftover continues the pending revert's journal, back to what the
        // failed attempt started from.
        let before = self
            .revert_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map_or_else(|| before.clone(), |p| p.before.clone());
        let before = &before;
        self.revert_running_for(true);
        let reverted = self.revert(edge, &running, before, cold_ok, !has_detached).await;
        // Whatever the outcome: a pending revert or the detached sets keep it `reverting`.
        self.revert_running_for(false);
        match reverted {
            Ok(()) => {
                // The full bundle journal back to steady `O` is undone; drop any pending revert
                // record so a later attempt does not re-emit `activation_reverted`.
                let pending = self
                    .revert_pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take();
                self.leftover.store(false, Relaxed);
                // Clone `self.attempt` so `activate()` still consumes it, records its attempt
                // summary, and emits any direct-call fallback `activation_failed` event when no
                // bundle/set step logged one.
                let reverted_attempt = self
                    .attempt
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .or_else(|| pending.and_then(|p| p.attempt));
                if has_detached {
                    // Detached verdict sets are still absent until `follow_locations` reloads
                    // them; keep `ActiveState.attempt_id` set and defer `activation_reverted`.
                    *self.detached_revert.lock().unwrap_or_else(|p| p.into_inner()) = reverted_attempt;
                    tracing::info!(
                        "config {}: bundles reverted; waiting for detached verdict sets before completing revert",
                        short(&t.config_version)
                    );
                } else {
                    let object = edge.active().object_id.clone().unwrap_or_default();
                    tracing::info!(
                        "config {}: reverted to the state it started from",
                        short(&t.config_version)
                    );
                    self.emit_reverted(edge, &object, &t.object_id, reverted_attempt);
                }
            }
            Err(e) => {
                let attempt = self.attempt.lock().unwrap_or_else(|p| p.into_inner()).clone();
                self.revert_failed(edge, &t.object_id, before, &e, attempt);
            }
        }
        a
    }

    /// A revert stopped (#153 §3.7): the edge serves a leftover. The revert stays pending, tried
    /// first by each later attempt; a permanent failure, or the third, raises
    /// `recovery_unavailable` once.
    fn revert_failed(
        &self,
        edge: &Edge,
        target: &str,
        before: &Before,
        e: &RevertError,
        attempt: Option<AttemptCtx>,
    ) {
        tracing::warn!("object {}: the revert stopped: {}", short(target), e.reason);
        self.diverge(format!("the revert stopped: {}", e.reason));
        self.lock_counts().revert_failed();
        let mut g = self.revert_pending.lock().unwrap_or_else(|p| p.into_inner());
        let p = g.get_or_insert_with(|| RevertPending {
            before: before.clone(),
            target: target.to_owned(),
            leftovers: vec![target.to_owned()],
            attempt: attempt.clone(),
            tries: 0,
            alerted: false,
            degraded: self.degraded.load(Relaxed),
        });
        if attempt.as_ref().is_none_or(|c| c.published) && !p.leftovers.iter().any(|x| x == target) {
            p.leftovers.push(target.to_owned());
        }
        if let Some(ctx) = attempt {
            p.attempt = Some(ctx);
        }
        p.tries = p.tries.saturating_add(1);
        if !p.alerted && (e.permanent || p.tries >= REVERT_TRIES) {
            p.alerted = true;
            self.lock_counts().recovery_unavailable();
            edge.logs.event(
                event_kind::RECOVERY_UNAVAILABLE,
                fields(&[
                    ("target", p.target.clone().into()),
                    ("reason", e.reason.clone().into()),
                    ("tries", p.tries.into()),
                ]),
            );
        }
    }

    /// A revert left pending comes first (#153 §3.7): tried before the attempt plans anything.
    /// Done, the attempt runs from the state it went back to. Still failing before
    /// `recovery_unavailable`, the attempt waits (`Some`, a retry). After it, the attempt runs
    /// from the leftover: the failed target resumes (`after_degraded` if its failed attempt was
    /// degraded), a newer one runs `after_degraded`.
    async fn pending_revert(&self, edge: &Edge, t: &ActivationTarget, cold_ok: bool) -> Option<Activation> {
        // A start from disk's leftover holds until a config swap ends it (§3.7 Restart).
        let disk = self.disk_leftover.load(Relaxed);
        self.leftover.store(disk, Relaxed);
        let (before, target) = {
            let g = self.revert_pending.lock().unwrap_or_else(|p| p.into_inner());
            let p = g.as_ref()?;
            (p.before.clone(), p.target.clone())
        };
        let running = edge.active().config.clone()?;
        let has_detached = !self
            .detached_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty();
        self.revert_running_for(true);
        let reverted = self.revert(edge, &running, &before, cold_ok, !has_detached).await;
        self.revert_running_for(false);
        match reverted {
            Ok(()) => {
                let pending = self
                    .revert_pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take();
                if has_detached {
                    *self.detached_revert.lock().unwrap_or_else(|p| p.into_inner()) =
                        pending.and_then(|p| p.attempt);
                } else {
                    let object = edge.active().object_id.clone().unwrap_or_default();
                    self.emit_reverted(edge, &object, &target, pending.and_then(|p| p.attempt));
                }
                None
            }
            Err(e) => {
                self.revert_failed(edge, &target, &before, &e, None);
                let (alerted, other_leftover, degraded) = {
                    let g = self.revert_pending.lock().unwrap_or_else(|p| p.into_inner());
                    match g.as_ref() {
                        Some(p) => (
                            p.alerted,
                            p.leftovers.iter().any(|x| *x != t.object_id),
                            p.degraded,
                        ),
                        None => (false, false, false),
                    }
                };
                if alerted {
                    // A resume of a degraded attempt is degraded too (§3.7).
                    self.leftover.store(
                        disk || t.object_id != target || other_leftover || degraded,
                        Relaxed,
                    );
                    return None;
                }
                Some(Activation::Retry {
                    at: Box::new(Component::config()),
                    stage: "revert".into(),
                    reason: format!(
                        "the revert of object {} comes first: {}",
                        short(&target),
                        e.reason
                    ),
                })
            }
        }
    }

    /// Since when the edge is going back to the state a failed attempt started from (#153 §3.7,
    /// `reverting`): while a revert runs, while one that stopped is pending (until the edge is
    /// back, or a later attempt completes from the leftover), and while the edge waits for the
    /// verdict sets an attempt detached before it emits `activation_reverted`.
    fn reverting(&self) -> Option<picket_api::time::Timestamp> {
        let on = self.revert_running.load(Relaxed)
            || self
                .revert_pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
            || self
                .detached_revert
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some();
        if !on {
            return None;
        }
        self.reverting_since
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(|(t, _)| t)
    }

    /// A revert begins now, unless one is already under way or pending ([`Self::reverting`]).
    fn mark_reverting(&self) {
        if self.reverting().is_none() {
            *self.reverting_since.lock().unwrap_or_else(|p| p.into_inner()) =
                Some((picket_api::time::Timestamp::now(), Instant::now()));
        }
    }

    /// Once the edge is no longer `reverting`, counts the time it was ([`counts::Reverts`]).
    fn settle_reverting(&self) {
        if self.reverting().is_some() {
            return;
        }
        let began = self
            .reverting_since
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some((_, at)) = began {
            self.lock_counts().reverted_for(at.elapsed());
        }
    }

    fn lock_counts(&self) -> std::sync::MutexGuard<'_, counts::Counts> {
        self.counts.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Emits an `activation_unstaged` event, counted by its reason ([`counts::Counts::unstaged`]).
    fn unstaged_event(&self, edge: &Edge, f: serde_json::Map<String, serde_json::Value>) {
        if let Some(r) = f.get("reason").and_then(serde_json::Value::as_str) {
            self.lock_counts().unstaged(r);
        }
        edge.logs.event(event_kind::ACTIVATION_UNSTAGED, f);
    }

    /// A revert starts (`true`, [`Self::mark_reverting`]) or stops running.
    fn revert_running_for(&self, running: bool) {
        if running {
            self.mark_reverting();
        }
        self.revert_running.store(running, Relaxed);
    }

    /// Waits while replaced parts held past their deadline are all that keep a revert step from
    /// fitting (#153 §3.7's pin wait): one more `wait_freed` deadline at most. True when they
    /// were freed.
    async fn wait_lingering(&self, edge: &Edge) -> bool {
        #[cfg(feature = "testkit")]
        {
            *self
                .pin_wait_since
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::time::Instant::now());
        }
        let start = tokio::time::Instant::now();
        let freed = loop {
            if self.lingering_bytes(edge) == 0 {
                break true;
            }
            if start.elapsed() >= self.tuning.wait_freed {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        #[cfg(feature = "testkit")]
        {
            *self
                .pin_wait_since
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        freed
    }

    /// When the revert's pin wait under way began, if one is (testkit).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pin_wait_since(&self) -> Option<std::time::Instant> {
        *self.pin_wait_since.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The follower left a bundle alone for a pending journal since the journal last dropped
    /// (testkit).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn follow_deferred(&self) -> bool {
        self.follow_deferred.load(Relaxed)
    }

    /// Goes back to `before` (#153 §3.7), the running config unchanged: the journal's
    /// publications are undone in reverse order, batched by headroom as the attempt's batches
    /// were ([`journal::cut`]), within the attempt's budget ([`Self::revert_config`]): several in
    /// one publication when undoing them together fits, and the last one's steps one by one when
    /// it doesn't fit alone. Each publication republishes a state of the attempt's step sequence
    /// ([`Self::undo`]), the last the state it started from. A publication undoing several that
    /// doesn't go through gives way to the last alone; one short of the budget waits a deadline
    /// for what stuck queries pin, then goes step by step; a step short of it stops the revert.
    /// Each undone publication leaves the journal, so a revert that stops goes on from there.
    /// Once the journal is empty the record of the bundles' heads is put back as it was. The
    /// executed record names each undo after what it undoes.
    async fn revert(
        &self,
        edge: &Edge,
        running: &Desired,
        before: &Before,
        cold_ok: bool,
        clear_attempt_on_done: bool,
    ) -> Result<(), RevertError> {
        self.lock_journal().recording = false;
        // Nothing of the target is in progress any more.
        self.set_progress(|p| *p = Progress::default());
        let cfg = self.revert_config(running);
        let budget = u64::from(cfg.memory.bundle_budget_mib).saturating_mul(1 << 20);
        let reserve = plan::batch::reserve(budget);
        // A cautious activation (#56), the pending revert of one whatever attempt goes on with
        // it, or the testkit's `step_by_step`, undoes one publication at a time, as its attempts
        // publish.
        let merge = !self.step_by_step() && !self.revert_cautious.load(Relaxed);
        // After a publication undoing several didn't go through, the next undoes the last alone.
        let mut alone = false;
        // The revert waited a deadline for what stuck queries pin since it last went on.
        let mut waited = false;
        loop {
            let resident = u64::try_from(self.resident(edge)).unwrap_or(u64::MAX);
            let lingering = if waited {
                0
            } else {
                u64::try_from(self.lingering_bytes(edge)).unwrap_or(u64::MAX)
            };
            let cut = journal::cut(
                &self.lock_journal().entries,
                resident,
                lingering,
                budget,
                reserve,
                merge && !alone,
            );
            let n = match cut {
                journal::Cut::Undo(0) => break,
                journal::Cut::Undo(n) => n,
                journal::Cut::Wait => {
                    tracing::info!(
                        "the revert is short of bundle_budget_mib {} by no more than {} MiB that \
                         stuck queries hold: waiting for them",
                        cfg.memory.bundle_budget_mib,
                        lingering.div_ceil(1 << 20)
                    );
                    self.wait_lingering(edge).await;
                    waited = true;
                    continue;
                }
                journal::Cut::Split => {
                    split_last(
                        &mut self.lock_journal(),
                        "undoing it doesn't fit the free headroom",
                    );
                    continue;
                }
                journal::Cut::Refuse { peak } => {
                    let names = self.lock_journal().entries.last().map(|e| e.names.join(" + "));
                    return Err(RevertError {
                        reason: format!(
                            "undoing {} would peak at {} MiB, over bundle_budget_mib {}",
                            names.unwrap_or_default(),
                            peak.div_ceil(1 << 20),
                            cfg.memory.bundle_budget_mib
                        ),
                        permanent: true,
                    });
                }
            };
            let (run, all) = {
                let j = self.lock_journal();
                let from = j.entries.len().saturating_sub(n);
                (j.entries.get(from..).unwrap_or_default().to_vec(), from == 0)
            };
            let clear = all && clear_attempt_on_done;
            let mut tried = self.undo(edge, &cfg, &run, cold_ok, clear).await;
            // A budget shortfall within what stuck queries pin waits one more deadline.
            if run.len() == 1
                && !waited
                && let Err(e) = &tried
                && e.stage == "budget"
                && self.lingering_bytes(edge) > 0
            {
                waited = true;
                if self.wait_lingering(edge).await {
                    tried = self.undo(edge, &cfg, &run, cold_ok, clear).await;
                }
            }
            match tried {
                Ok(()) => {
                    let mut j = self.lock_journal();
                    let keep = j.entries.len().saturating_sub(run.len());
                    j.entries.truncate(keep);
                    alone = false;
                    waited = false;
                }
                Err(e) if run.len() > 1 => {
                    tracing::info!("undoing {} at once: {e}; undoing the last alone", undone(&run));
                    alone = true;
                }
                Err(e) if e.stage == "budget" && run.last().is_some_and(|l| l.steps.len() > 1) => {
                    split_last(&mut self.lock_journal(), &e.to_string());
                }
                Err(e) => {
                    return Err(RevertError {
                        reason: format!("undoing {}: {e}", undone(&run)),
                        permanent: e.permanent || e.stage == "budget",
                    });
                }
            }
        }
        self.lock_record().heads.clone_from(&before.record);
        self.cold_base.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.persist(edge);
        Ok(())
    }

    /// The config a revert runs with (#153 §3.7, §5.2): the running one with its attempt's
    /// `bundle_budget_mib` (the journal's: the newest attempt's, when one continued a pending
    /// revert's journal), within which the attempt's batches were cut and its start state fit.
    /// `overlay_budget_mib` stays the running config's: a limit on the steady state, which the
    /// revert's is. The testkit's `revert_budget_mib` stands in for the budget.
    fn revert_config(&self, running: &Desired) -> Desired {
        let mut c = running.clone();
        if let Some(mib) = self.lock_journal().budget_mib {
            c.memory.bundle_budget_mib = mib;
        }
        #[cfg(feature = "testkit")]
        {
            let mib = self.tuning.revert_budget_mib.load(Relaxed);
            if mib > 0 {
                c.memory.bundle_budget_mib = mib;
            }
        }
        c
    }

    /// Undoes the journal's last publications, `run` (#153 §3.7): every bundle they changed is
    /// rebuilt as it was before the first of them ([`Self::rebuild_run`]), within the budget, and
    /// the rebuilt versions go out in one publication, the bundles they added leaving with them
    /// and the runtime the first of them replaced coming back; the versions they replace are
    /// waited for together. A failure publishes nothing.
    async fn undo(
        &self,
        edge: &Edge,
        cfg: &Desired,
        run: &[journal::Entry],
        cold_ok: bool,
        clear_attempt: bool,
    ) -> Result<(), StepError> {
        let built = self.rebuild_run(edge, cfg, run, cold_ok).await;
        let pend = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|p| p.into_inner()));
        let removed = built?;
        let mut replaced: Vec<Held> = Vec::new();
        // Clear `attempt_id` only on the final journal undo restoring steady `O`; keep it set on
        // intermediate revert steps so queries served during revert stay tagged (#153 §4).
        // The runtime the first publication replaced comes back with its bundles (the
        // transitional runtime's, #153 §3.9).
        let mode = if clear_attempt {
            SwapAttempt::Clear
        } else {
            SwapAttempt::Tag
        };
        let dns = run.iter().find_map(|e| e.dns.clone());
        // The record has the publication before anything can observe it.
        self.executed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ran
            .push(
                run.iter()
                    .rev()
                    .flat_map(|e| e.names.iter().map(|n| format!("revert {n}")))
                    .collect(),
            );
        self.swap_inner(edge, mode, dns, |ab| {
            for (k, b) in &pend {
                if let Some(old) = ab.bundles.insert(k.as_str().into(), Arc::clone(b)) {
                    replaced.push(Held::of(Arc::downgrade(&old)));
                }
            }
            for k in &removed {
                if let Some(old) = ab.bundles.remove(k) {
                    replaced.push(Held::of(Arc::downgrade(&old)));
                }
            }
        });
        {
            let mut r = self.lock_record();
            for (k, b) in &pend {
                if let Some(e) = r.heads.get_mut(k) {
                    e.parts = Some(b.versions());
                }
            }
        }
        self.persist(edge);
        drop(pend);
        if !replaced.is_empty() {
            self.wait_all_freed(edge, replaced, "the versions the revert replaced")
                .await;
        }
        Ok(())
    }

    /// Rebuilds the bundles `run` changed as they were before its first entry, the last entry
    /// undone first, each bundle from the version the entry after it left (the one serving, or the
    /// one rebuilt already for this publication), held for the undo's publication
    /// ([`Self::pend`]) and checked against the budget beside what serves; returns the bundles they
    /// added.
    async fn rebuild_run(
        &self,
        edge: &Edge,
        cfg: &Desired,
        run: &[journal::Entry],
        cold_ok: bool,
    ) -> Result<Vec<Arc<str>>, StepError> {
        let mut removed: Vec<Arc<str>> = Vec::new();
        let mut first = true;
        for entry in run.iter().rev() {
            for (k, was) in &entry.bundles {
                let journal::BundleWas::Version(v) = was else {
                    self.unpend(k);
                    if !removed.contains(k) {
                        removed.push(Arc::clone(k));
                    }
                    continue;
                };
                let now = match self.pending_of(k) {
                    Some(p) => Some(p),
                    None if removed.contains(k) => None,
                    None => edge.active().bundles.get(k).cloned(),
                };
                removed.retain(|r| r != k);
                let x = self.rebuild(edge, cfg, k, now.as_deref(), v, cold_ok).await?;
                self.fit_step(edge, cfg, k, &x, !first).await?;
                first = false;
                self.pend(k, &x);
            }
        }
        Ok(removed)
    }

    /// `bundle` as it was before a publication (`v`), from `now`, the version the publication
    /// left (#153 §3.7): the version itself if something still holds it; else `now` with the head
    /// it ran, each part the publication replaced or relabelled taken back (reused while still in
    /// memory, relabelled back from the same part in `now`, else reloaded from the store or core),
    /// its cold part, layer and retained version as they were; else, for a whole-head step, the
    /// head it ran loaded whole. The version rebuilt must have the `versions` entry it had.
    async fn rebuild(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        now: Option<&Bundle>,
        v: &journal::VersionWas,
        cold_ok: bool,
    ) -> Result<Bundle, StepError> {
        use journal::{ColdWas, PreviousWas};
        if let Some(x) = v.whole.upgrade() {
            return Ok(Bundle::clone(&x));
        }
        let lerr = |e: picket_bundle::reader::LoadError| StepError::retry("load", e.to_string());
        let mut src = journal::Source {
            edge,
            mgr: self,
            cfg,
            bundle,
            heads: HashMap::new(),
        };
        let head = src.head(&v.head).await?;
        // A whole-head step (a hash seed change), or a bundle no longer active: the head it ran,
        // whole, admitted as any whole head is, and then, as from the version serving, each part
        // the journal recorded taken back (#261 item 11): the ones of the head itself relabel,
        // those of other heads a mixed version held (a leftover's) are reloaded.
        let loaded = match now.filter(|n| n.hash_seed() == v.hash_seed) {
            Some(_) => None,
            None => {
                let allowance = load::admit_whole(edge, self, cfg, bundle, &head, cold_ok).await?;
                let whole = Loader {
                    edge,
                    mgr: self,
                    bundle,
                    head: &head,
                    caps: store::Caps::of(&cfg.memory),
                    allowance,
                }
                .whole(cold_ok, self.overlay_room(edge, cfg, bundle))
                .await?;
                Some(whole)
            }
        };
        let mut b = match loaded.as_ref().or(now) {
            Some(n) => {
                let mut b = n.clone();
                if b.head() != &*v.head {
                    let rich = src.rich(&v.head, &Weak::new()).await?;
                    b = b
                        .with_head(&head.head, Arc::clone(&v.head))
                        .map_err(lerr)?
                        .holding_rich(rich);
                }
                if v.hot_dir.is_some() || !v.hot.is_empty() {
                    let mut add = Vec::with_capacity(v.hot.len());
                    for h in &v.hot {
                        add.push(src.hot(n, h).await?);
                    }
                    let dir = v
                        .hot_dir
                        .clone()
                        .unwrap_or_else(|| b.hot_dir().entries().to_vec());
                    b = b.with_hot(&dir, add).map_err(lerr)?;
                }
                for x in &v.ip {
                    b = match &x.was {
                        None => b.without_ip_shard(x.id),
                        Some(w) => b.with_ip_shard(src.ip(n, x.id, w).await?),
                    };
                }
                if let Some(p) = &v.patterns {
                    b = b.with_patterns(src.patterns(n, p).await?);
                }
                if let Some(c) = &v.cold {
                    b = b.with_cold(match c {
                        ColdWas::None => Cold::None,
                        ColdWas::NotLoaded => Cold::NotLoaded,
                        ColdWas::Loaded(w) => Cold::Loaded(src.cold(n, w).await?),
                    });
                }
                // A head loaded whole has no layer to keep.
                if loaded.is_some() {
                    b
                } else {
                    if v.layer.iter().any(|h| !b.layer().iter().any(|o| o.head == *h)) {
                        return Err(StepError::retry(
                            "revert",
                            format!("bundle {bundle}: a layer part it had is gone"),
                        ));
                    }
                    b.keeping_layer(&v.layer)
                }
            }
            None => {
                return Err(StepError::retry(
                    "revert",
                    format!("bundle {bundle}: nothing to rebuild from"),
                ));
            }
        };
        b = match &v.previous {
            PreviousWas::None => b.without_previous(),
            PreviousWas::Same => b,
            PreviousWas::Other { part, self_retained } => {
                let p = match part.upgrade() {
                    Some(p) => p,
                    None if *self_retained => Arc::new(b.without_previous().without_overrides()),
                    None => {
                        return Err(StepError::retry(
                            "revert",
                            format!("bundle {bundle}: the version its union retained is gone"),
                        ));
                    }
                };
                b.without_previous().with_previous(p)
            }
        };
        if b.versions() != v.versions {
            return Err(StepError::retry(
                "revert",
                format!(
                    "bundle {bundle}: rebuilt as {:?}, where it was {:?}",
                    b.versions(),
                    v.versions
                ),
            ));
        }
        Ok(b)
    }

    /// Each publication one step: a cautious activation's (#56), or the testkit's `step_by_step`
    /// tuning ([`BundleTuning`]).
    fn step_by_step(&self) -> bool {
        #[cfg(feature = "testkit")]
        {
            self.tuning.step_by_step || self.cautious.load(Relaxed)
        }
        #[cfg(not(feature = "testkit"))]
        {
            self.cautious.load(Relaxed)
        }
    }

    /// The testkit's `split_staged` tuning ([`BundleTuning`]).
    fn split_staged(&self) -> bool {
        #[cfg(feature = "testkit")]
        {
            self.tuning.split_staged
        }
        #[cfg(not(feature = "testkit"))]
        {
            false
        }
    }

    /// The whole object's plan (#153 §5.2, step 4b) of making `cfg` live (the target's config,
    /// or a start from disk's stored one) from what is resident and cached now: every head `cfg`
    /// names (the preflight read those that change) and every head whose parts are active, read
    /// from the cache, else from disk or core. A head of `cfg` that can't be read fails the plan:
    /// (bundle, head, why). An old head that can't be read is left out: the plan can't cost an
    /// undo from it. Returns the heads with the plan, by id: phase 3 writes `complete` from them
    /// ([`Self::complete_heads`]), whatever the cache dropped meanwhile.
    async fn plan_object(
        &self,
        edge: &Edge,
        t: &ActivationTarget,
        cfg: &Arc<Desired>,
        cold_ok: bool,
        vheads: &HashMap<String, picket_bundle::verdict::VerdictHead>,
    ) -> Result<(plan::object::ObjectPlan, HashMap<String, Arc<HeadInfo>>), (String, String, StepError)> {
        let to = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let active = edge.active();
        let ab = active.bundles.clone();
        let mut heads: HashMap<String, Arc<HeadInfo>> = HashMap::new();
        for (b, h) in &cfg.bundles {
            if heads.contains_key(h) {
                continue;
            }
            let info = match self.cached_head(h) {
                Some(x) => x,
                None => self
                    .head_info(edge, b, h)
                    .await
                    .map_err(|e| (b.clone(), h.clone(), e))?,
            };
            heads.insert(h.clone(), info);
        }
        let old: Vec<(String, String)> = ab
            .bundles
            .iter()
            .flat_map(|(k, b)| {
                b.part_heads()
                    .into_iter()
                    .map(move |h| (k.to_string(), h.to_string()))
            })
            .collect();
        for (b, h) in old {
            if heads.contains_key(&h) {
                continue;
            }
            let info = match self.cached_head(&h) {
                Some(x) => Some(x),
                None => self.head_info(edge, &b, &h).await.ok(),
            };
            if let Some(x) = info {
                heads.insert(h, x);
            }
        }
        let sets: BTreeMap<String, plan::object::RunningSet> = self
            .sets
            .load()
            .iter()
            .map(|(p, s)| {
                (
                    p.clone(),
                    plan::object::RunningSet {
                        head: s.head.to_string(),
                        index_bytes: to(s.set.index_bytes()),
                        index_id: s.set.index_id().to_owned(),
                        overlay_bytes: to(s.set.overlay_bytes()),
                    },
                )
            })
            .collect();
        let set_heads: BTreeMap<String, plan::object::SetHead> = vheads
            .iter()
            .map(|(p, vh)| {
                (
                    p.clone(),
                    plan::object::SetHead {
                        size: vh.manifest.base_idx.size,
                        index_id: vh.manifest.base_idx.blake3.clone(),
                    },
                )
            })
            .collect();
        let (outside, waitable) = self.plan_outside(&ab, cfg, active.config.as_deref());
        let target = ActivationTarget {
            config: Arc::clone(cfg),
            ..t.clone()
        };
        let plan = plan::object::plan_object(&plan::object::Start {
            target: &target,
            old: active.config.as_deref(),
            active: &ab.bundles,
            heads: &heads,
            sets: &sets,
            set_heads: &set_heads,
            cold_ok,
            outside: to(outside),
            waitable: to(waitable),
            leftover: self.leftover.load(Relaxed),
            step_by_step: self.step_by_step(),
            split_staged: self.split_staged(),
        });
        Ok((plan, heads))
    }

    /// Computes `(outside, waitable)` for [`plan::object::plan_object`] relative to the bundles
    /// retained by `cfg` or `old`: running/retired verdict directories, live lingering allocations
    /// not owned by retained bundles (keeping reader-pinned tries shared only with evictable
    /// bundles in the post-eviction estimate), and deduplicated entity cache tables/prefixes.
    fn plan_outside(&self, ab: &ActiveBundles, cfg: &Desired, old: Option<&Desired>) -> (usize, usize) {
        let names = |k: &str| cfg.bundles.contains_key(k) || old.is_some_and(|o| o.bundles.contains_key(k));
        let mut retained_seen = HashMap::new();
        for (k, b) in &ab.bundles {
            if names(k) {
                b.allocations(&mut retained_seen);
            }
        }
        let retained_bundles = alloc_sum(&retained_seen);
        let cache_tables = self.entities.allocations(&mut retained_seen);
        let entities_extra = alloc_sum(&retained_seen)
            .saturating_add(cache_tables)
            .saturating_sub(retained_bundles);
        let lingering = self.lingering_bytes_beyond(&retained_seen);
        let running = self.running_directory_bytes();
        let retired = self.retired_directory_bytes(running);
        let outside = running
            .saturating_add(retired)
            .saturating_add(lingering)
            .saturating_add(entities_extra);
        (outside, retired.saturating_add(lingering))
    }

    /// Admits an attempt by its object's plan `p` (#153 §5.3): `None` when the plan runs (normal
    /// or degraded), else the outcome of one that waits (retried at stage `budget`) or refuses
    /// (refused for good), nothing fetched or changed, its `activation_failed` event naming the
    /// component the plan names. A start from disk waits only were replaced parts or directories
    /// held before it began, which nothing is: it is admitted as any attempt is.
    fn admission(
        &self,
        edge: &Edge,
        t: &ActivationTarget,
        cfg: &Desired,
        p: &plan::object::ObjectPlan,
    ) -> Option<Activation> {
        use plan::object::{At, Outcome};
        let (e, at) = match &p.outcome {
            Outcome::Normal | Outcome::Degraded(_) => return None,
            Outcome::Wait { reason, at } => (StepError::retry("budget", reason.clone()), at),
            Outcome::Refused(r) => (self.refusal_error(edge, cfg, r), &r.at),
        };
        tracing::warn!("config {}: {e}; nothing was changed", short(&t.config_version));
        let c = match at {
            At::Bundle { bundle, head, part } => Component {
                kind: "bundle",
                id: Some(bundle.clone()),
                head: Some(head.clone()),
                part: Some(part.clone()),
            },
            At::Set { provider, head } => Component {
                kind: "verdict_set",
                id: Some(provider.clone()),
                head: Some(head.clone()),
                part: Some("set".into()),
            },
            At::Config => return Some(outcome(e)),
        };
        self.fail_event(
            edge,
            (c.kind, c.id.as_deref().unwrap_or_default()),
            c.head.as_deref().unwrap_or_default(),
            c.part.as_deref(),
            &e,
        );
        self.set_failed_at(Some(c));
        Some(outcome(e))
    }

    /// Unloads the resident bundles neither config names ([`Mode::Evicted`]) when a batch of `p`
    /// needs their room (#153 §5.2: the plan starts without them), before the journal records
    /// anything (the revert's O doesn't name them either). Else they stay until the swap drops
    /// them, the per-step checks unloading them should memory run short ([`Self::fit_bytes`]).
    async fn evict_for(&self, edge: &Edge, t: &ActivationTarget, p: &plan::object::ObjectPlan) {
        let to = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let (keys, bytes) = {
            let ab = edge.active().bundles.clone();
            let mut keys: Vec<Arc<str>> = Vec::new();
            let mut retained_seen = HashMap::new();
            let mut all_seen = HashMap::new();
            for (k, b) in &ab.bundles {
                b.allocations(&mut all_seen);
                if p.modes.get(&**k).is_some_and(|m| matches!(m, Mode::Evicted)) {
                    keys.push(Arc::clone(k));
                } else {
                    b.allocations(&mut retained_seen);
                }
            }
            let _ = self.entities.allocations(&mut retained_seen);
            let _ = self.entities.allocations(&mut all_seen);
            let with_retained =
                alloc_sum(&retained_seen).saturating_add(self.lingering_bytes_beyond(&retained_seen));
            let with_all = alloc_sum(&all_seen).saturating_add(self.lingering_bytes_beyond(&all_seen));
            (keys, to(with_all.saturating_sub(with_retained)))
        };
        let needed = p.batches.iter().any(|b| b.peak.saturating_add(bytes) > p.budget);
        if keys.is_empty() || !needed {
            return;
        }
        tracing::warn!(
            "config {}: unloading {}, which neither config names, ahead of the first swap: the \
             activation needs their {} MiB",
            short(&t.config_version),
            keys.iter().map(|k| &**k).collect::<Vec<_>>().join(", "),
            bytes.div_ceil(to(MIB))
        );
        self.unload_bundles(edge, &keys).await;
    }

    /// A refusal's error at stage `budget`: a step over the budget names what the running config
    /// keeps until the config swap (#70) and what would make it fit ([`peak_over_budget`]); the
    /// steady state's reason is the plan's.
    fn refusal_error(&self, edge: &Edge, cfg: &Desired, r: &plan::object::Refusal) -> StepError {
        let Some(step) = &r.step else {
            return StepError::permanent("budget", r.reason.clone());
        };
        let active = edge.active();
        let runs = |k: &str| active.config.as_ref().is_some_and(|c| c.bundles.contains_key(k));
        let mut held: Vec<(Arc<str>, usize)> = active
            .bundles
            .bundles
            .iter()
            .filter(|(k, _)| runs(k) && !cfg.bundles.contains_key(&***k))
            .map(|(k, b)| (Arc::clone(k), b.memory_usage()))
            .collect();
        held.extend(
            self.sets
                .load()
                .iter()
                .filter(|(p, _)| !cfg.verdict_sets.contains_key(*p))
                .map(|(p, s)| (Arc::<str>::from(format!("verdict set {p}")), s.set.index_bytes())),
        );
        let e = peak_over_budget(cfg, usize::try_from(r.peak).unwrap_or(usize::MAX), &held);
        StepError {
            reason: format!("{step}: {}", e.reason),
            ..e
        }
    }

    /// Builds `bundle`'s staged version of `head` ([`Self::activate_bundle`]), and reports a
    /// failure as the attempt's outcome, naming the bundle and its part.
    async fn run_bundle(
        &self,
        edge: &Edge,
        cfg: &Desired,
        b: &str,
        h: &str,
        cold_ok: bool,
    ) -> Result<(), Activation> {
        if let Err((e, part)) = self.activate_bundle(edge, cfg, b, h, cold_ok).await {
            return Err(self.bundle_failed(edge, b, h, e, part));
        }
        self.bundle_done(b);
        Ok(())
    }

    /// Reports `b`'s failure at `part` as the attempt's outcome. A start from disk's head that
    /// can't load, every store usable ([`store_settled`]), falls back ([`Self::fall_back`]): its
    /// `activation_unstaged` event says so, so no `activation_failed` goes out for it.
    fn bundle_failed(&self, edge: &Edge, b: &str, h: &str, e: StepError, part: Option<String>) -> Activation {
        tracing::warn!("bundle {b} head {}: {e}", short(h));
        if !self.from_disk.load(Relaxed) || e.stage == "budget" || !store_settled(edge) {
            self.fail_event(edge, ("bundle", b), h, part.as_deref(), &e);
        }
        self.set_failed_at(Some(Component {
            kind: "bundle",
            id: Some(b.to_owned()),
            head: Some(h.to_owned()),
            part,
        }));
        outcome(e)
    }

    /// `b`'s steps are done: one more of the attempt's progress.
    fn bundle_done(&self, b: &str) {
        self.set_progress(|p| {
            if p.bundles.remove(b).is_some() {
                p.done = p.done.saturating_add(1);
            }
        });
    }

    /// Runs the object's plan (#153 §3.5): its batches in order, each step of a batch built while
    /// the versions serving stay ([`Publish::Batch`]), the batch published in one swap and the
    /// versions it replaced waited for together, against one `wait_freed` deadline. When they are
    /// still held past it, the rest is planned again with them ([`plan::batch::replan`]), and the
    /// record says so ([`executed::Executed`]). The batch holding the staged step is published
    /// by phase 3 with the config: returns the `activated` events that wait for it, and the names
    /// of its steps.
    async fn run_plan(
        &self,
        edge: &Edge,
        t: &ActivationTarget,
        cfg: &Desired,
        cold_ok: bool,
        plan: &plan::object::ObjectPlan,
    ) -> Result<(Vec<Pending>, Vec<String>), Activation> {
        use plan::object::Phase;
        let mut runs: HashMap<String, Run> = HashMap::new();
        // What each bundle's head step runs with, once phase 1 decided it: the layer it attached,
        // kept, or why it attached none.
        let mut given: HashMap<String, plan::Layer> = HashMap::new();
        let mut batches = plan.batches.clone();
        let mut bi = 0usize;
        self.unstaged(edge, t, plan);
        let mut revert_unstaged = false;
        while let Some(batch) = batches.get(bi).cloned() {
            // A step taken although undoing it doesn't fit (§3.5), reported once per attempt.
            if !revert_unstaged && let Some(rh) = &batch.revert_headroom {
                revert_unstaged = true;
                tracing::warn!(
                    "object {}: {} is taken although undoing it doesn't fit the free headroom: \
                     should the attempt fail, its revert can't run that far",
                    short(&t.object_id),
                    rh.step
                );
                self.unstaged_event(edge, unstaged::revert_headroom(&t.object_id, rh, &batches));
            }
            let mut ran: Vec<String> = Vec::new();
            let mut later: Vec<Pending> = Vec::new();
            let mut first = true;
            // A step short of its allowance beside the batch's earlier steps, and why.
            let mut short: Option<(usize, StepError)> = None;
            for i in batch.steps.clone() {
                let Some(st) = plan.steps.get(i) else { continue };
                let planned = executed::step_name(plan, st);
                let noted = self.divergences();
                let mark = self.step_mark();
                let name = match st.phase {
                    // Phase 1: the unions enter union mode and the layers attach, with the
                    // batch's publication.
                    Phase::Begin => {
                        let unions = executed::unions(st);
                        let keys: Vec<(&String, &String)> =
                            cfg.bundles.iter().filter(|(b, _)| unions.contains(b)).collect();
                        self.enter_union(edge, &keys, Publish::Batch);
                        let entered: Vec<String> = keys.iter().map(|(b, _)| (*b).clone()).collect();
                        let layered = self.attach_layers(edge, cfg, plan, st, &mut given).await?;
                        executed::begin_name(&entered, &layered)
                    }
                    Phase::Transitional => {
                        self.transitional(edge, cfg).await;
                        "transitional".into()
                    }
                    // Phase 3's build: the running verdict sets the plan detaches go first
                    // (§3.9), then the staged group builds beside the versions serving.
                    Phase::Staged => {
                        let detached = self.detach_planned(edge, cfg, plan).await;
                        let mut built = Vec::new();
                        for b in executed::staged(plan) {
                            let Some(h) = cfg.bundles.get(&b) else { continue };
                            self.run_bundle(edge, cfg, &b, h, cold_ok).await?;
                            built.push(b);
                        }
                        executed::staged_name(&built, &detached)
                    }
                    Phase::Tier1 | Phase::Tier2 | Phase::Add => {
                        let (Some(bundle), Some(kind)) = (st.bundle.as_deref(), st.kind.as_ref()) else {
                            continue;
                        };
                        // Only a step after others in its batch can give way: alone, it
                        // fails the attempt as a single step would.
                        let short_ok = i > batch.steps.start;
                        let step = (st.phase, bundle, kind, first, short_ok);
                        match self
                            .run_object_step(edge, cfg, cold_ok, plan, &given, &mut runs, step)
                            .await?
                        {
                            Stepped::Ran(name, ev) => {
                                first = false;
                                later.extend(ev);
                                name
                            }
                            Stepped::Short(e) => {
                                short = Some((i, e));
                                break;
                            }
                        }
                    }
                };
                if name != planned && self.divergences() == noted {
                    self.diverge(format!(
                        "unexplained: ran {name:?} where the plan approved {planned:?}"
                    ));
                }
                self.step_done(edge, mark, &name, journal::Cost::of(&st.undo));
                ran.push(name);
            }
            if short.is_none() && batch.steps.end >= plan.steps.len() {
                return Ok((later, ran));
            }
            // A multi-step batch short at a step's allowance publishes the steps before it (the
            // state single steps reach there), and the rest of the batch runs as single steps
            // (#153 §3.7): the step then has the headroom alone.
            let end = match &short {
                Some((i, e)) => {
                    let step = plan.steps.get(*i).map_or_else(String::new, |st| st.name());
                    let mut g = self.executed.lock().unwrap_or_else(|p| p.into_inner());
                    g.divergences.push(format!(
                        "re-planned batch {} as single steps from {step}: it didn't fit beside \
                         the batch's earlier steps ({}), which go out without it",
                        bi + 1,
                        e.reason
                    ));
                    if let Some(this) = g.planned.get_mut(bi) {
                        this.truncate(i.saturating_sub(batch.steps.start));
                    }
                    drop(g);
                    if let Some(b) = batches.get_mut(bi) {
                        b.steps.end = *i;
                    }
                    *i
                }
                None => batch.steps.end,
            };
            if self.has_pending() {
                self.name_next(&ran);
                // The record has the publication before anything can observe it.
                self.executed
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .ran
                    .push(ran);
                self.publish_pending(edge);
            } else {
                // Its steps changed nothing (a phase 1 whose layer can't attach): no publication,
                // and nothing to undo (#261 item 20).
                self.lock_journal().next_steps.clear();
                self.diverge(format!("batch {} published nothing: {}", bi + 1, ran.join(", ")));
            }
            for p in &later {
                p.emit(edge);
            }
            let replaced: Vec<Held> = later.into_iter().flat_map(|p| p.held).collect();
            if !replaced.is_empty() {
                let held = self
                    .wait_all_freed(edge, replaced, &format!("the versions batch {} replaced", bi + 1))
                    .await;
                if held > 0 {
                    // From the step after this batch, and from what is resident now: every part
                    // still held past its deadline, this batch's and earlier ones', counted.
                    let start = u64::try_from(self.resident(edge)).unwrap_or(u64::MAX);
                    let lingering = u64::try_from(self.lingering_bytes(edge)).unwrap_or(u64::MAX);
                    // Its cut starts at a step that was short, which then goes first.
                    short = None;
                    match plan::batch::replan(plan, end, start, lingering) {
                        Ok(rest) => {
                            let names = executed::names(plan, &rest);
                            let mut g = self.executed.lock().unwrap_or_else(|p| p.into_inner());
                            g.divergences.push(format!(
                                "re-planned after batch {}: {} MiB of the versions it replaced are \
                                 still held past the wait_freed deadline (a held reader)",
                                bi + 1,
                                held.div_ceil(MIB)
                            ));
                            g.planned.truncate(bi + 1);
                            g.planned.extend(names);
                            drop(g);
                            batches.truncate(bi + 1);
                            batches.extend(rest);
                        }
                        Err(r) => {
                            self.diverge(format!("stopped after batch {}: {}", bi + 1, r.reason));
                            return Err(outcome(StepError::retry("budget", r.reason)));
                        }
                    }
                }
            }
            if short.is_some() {
                let start = u64::try_from(self.resident(edge)).unwrap_or(u64::MAX);
                let singles: Vec<plan::batch::Batch> =
                    plan::batch::single(start, &plan.steps, end, plan.budget, &plan.detach)
                        .into_iter()
                        .take(batch.steps.end.saturating_sub(end))
                        .collect();
                let names = executed::names(plan, &singles);
                let mut g = self.executed.lock().unwrap_or_else(|p| p.into_inner());
                let at = (bi + 1).min(g.planned.len());
                g.planned.splice(at..at, names);
                drop(g);
                let at = (bi + 1).min(batches.len());
                batches.splice(at..at, singles);
            }
            bi += 1;
        }
        // The batches ended before the plan's last step: phase 3 would publish the target's
        // config over a part-way state, so the attempt fails here instead, and reverts.
        let reason = format!(
            "the batches ended after {bi} of them, before the plan's last step: nothing published \
             the rest"
        );
        self.diverge(format!("stopped: {reason}"));
        Err(outcome(StepError::permanent("budget", reason)))
    }

    /// The `activation_unstaged` events of an attempt as it starts ([`unstaged`]): `headroom` when
    /// `plan` splits the staged group (a degraded transition), `after_degraded` when the attempt
    /// runs from a leftover (another target's failed revert left it, or a start from disk serving
    /// other heads), the reason [`plan::object::Start::leftover`] gave the planner.
    fn unstaged(&self, edge: &Edge, t: &ActivationTarget, plan: &plan::object::ObjectPlan) {
        if let Some(f) = unstaged::headroom(&t.object_id, plan) {
            if let plan::object::Outcome::Degraded(d) = &plan.outcome {
                tracing::warn!(
                    "object {}: a degraded transition: the staged group doesn't fit the free \
                     headroom, so {} swap part by part before the config, and a name both \
                     revisions allow can be blocked meanwhile",
                    short(&t.object_id),
                    d.split.join(", ")
                );
            }
            self.unstaged_event(edge, f);
        }
        if self.leftover.load(Relaxed) {
            let of = self
                .revert_pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .map(|p| p.target.clone());
            tracing::warn!(
                "object {}: runs from a leftover (the state a failed revert left, or a start from \
                 disk serving other heads), so it is degraded: a name both revisions allow can be \
                 blocked until it completes",
                short(&t.object_id)
            );
            self.unstaged_event(edge, unstaged::after_degraded(&t.object_id, of.as_deref()));
        }
    }

    /// The degraded transition's transitional runtime (#153 §3.9): the running config's, each
    /// profile allowing by its own list and then by the target's
    /// ([`crate::dns::runtime::transitional_allows`]), held for the batch's publication
    /// ([`Self::publish_pending`]) and journalled with it, so a revert puts the running runtime
    /// back. Phase 3 drops it with the config swap. One that can't be built (the running config
    /// built, so only were that to change) leaves the running lists, recorded.
    async fn transitional(&self, edge: &Edge, cfg: &Desired) {
        let Some(running) = edge.active().config.clone() else {
            self.diverge("transitional: no config runs, so there is no allow list to extend".into());
            return;
        };
        let allows = crate::dns::runtime::transitional_allows(&running, cfg);
        if allows.is_empty() {
            self.diverge("transitional: no profile's allow list grows, so nothing to publish".into());
            return;
        }
        let policy = Arc::clone(&running.policy);
        let built = tokio::task::spawn_blocking(move || DnsRuntime::transitional(&policy, &allows)).await;
        let why = match built {
            Ok(Ok(rt)) => {
                *self.pending_dns.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(rt));
                return;
            }
            Ok(Err(e)) => e,
            Err(e) => crate::diag::cap(e),
        };
        self.diverge(format!(
            "transitional: the runtime couldn't be built ({why}): each profile's allow list stays \
             the running config's until the swap"
        ));
    }

    /// How many departures from the approved plan the record holds.
    fn divergences(&self) -> usize {
        self.executed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .divergences
            .len()
    }

    /// Runs one bundle step of the object's plan ([`Self::run_plan`]) in the batch under way:
    /// readies the bundle at its first step ([`Self::prepare_bundle`]) with the layer its head
    /// step runs with (`given`: what phase 1 decided, else the plan's), and records a bundle
    /// whose steps from what runs now aren't the approved ones (they then run at once). Returns
    /// the step's name as it ran, and its `activated` events.
    #[allow(clippy::too_many_arguments, reason = "the attempt, its plan and the step")]
    async fn run_object_step(
        &self,
        edge: &Edge,
        cfg: &Desired,
        cold_ok: bool,
        plan: &plan::object::ObjectPlan,
        given: &HashMap<String, plan::Layer>,
        runs: &mut HashMap<String, Run>,
        (phase, bundle, kind, first, short_ok): (plan::object::Phase, &str, &plan::StepKind, bool, bool),
    ) -> Result<Stepped, Activation> {
        let Some(h) = cfg.bundles.get(bundle) else {
            return Ok(Stepped::Ran(
                executed::bundle_step_name(phase, bundle, "(not named)", None),
                Vec::new(),
            ));
        };
        // Short of its allowance beside the batch's earlier steps, with nothing built: it gives
        // way to a re-plan as single steps (#153 §3.7).
        let gives_way = |e: &StepError| short_ok && e.stage == "budget";
        let labels = |ks: &[&plan::StepKind]| {
            ks.iter()
                .map(|k| executed::kind_label(k))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !runs.contains_key(bundle) {
            let choice = if matches!(plan.modes.get(bundle), Some(Mode::WholeStep(_))) {
                Choice::Whole
            } else {
                // A layer phase 1 didn't attach (it attaches every layer the plan gives, so only
                // were it to have skipped one) attaches with the head step, as before step 6;
                // the head step's name then differs from the approved one, recorded.
                Choice::Given(
                    given
                        .get(bundle)
                        .cloned()
                        .unwrap_or_else(|| executed::planned_layer(plan, bundle)),
                )
            };
            let run = match self
                .prepare_bundle(edge, cfg, bundle, h, cold_ok, choice, Publish::Batch)
                .await
            {
                Err((e, _)) if gives_way(&e) => return Ok(Stepped::Short(e)),
                Err((e, part)) => return Err(self.bundle_failed(edge, bundle, h, e, part)),
                Ok(Prepared::Complete) => {
                    self.diverge(format!("bundle {bundle}: already complete, nothing to do"));
                    Run::Done
                }
                Ok(Prepared::Whole(head)) => {
                    if *kind != plan::StepKind::Whole {
                        self.diverge(format!(
                            "bundle {bundle}: loads whole from what runs now, where the plan approved \
                             its steps"
                        ));
                    }
                    // The version it replaces, waited for once the batch is published.
                    let held: Vec<Held> = edge
                        .active()
                        .bundles
                        .get(bundle)
                        .map(|o| Held::of(Arc::downgrade(o)))
                        .into_iter()
                        .collect();
                    match self
                        .activate_whole(edge, cfg, bundle, &head, cold_ok, Publish::Batch)
                        .await
                    {
                        Ok(_) => {}
                        Err((e, _)) if gives_way(&e) => return Ok(Stepped::Short(e)),
                        Err((e, part)) => return Err(self.bundle_failed(edge, bundle, h, e, part)),
                    }
                    runs.insert(bundle.to_owned(), Run::Done);
                    self.bundle_done(bundle);
                    let p = Pending {
                        bundle: bundle.to_owned(),
                        head: Arc::clone(&head.id),
                        events: vec![("head".into(), None)],
                        held,
                    };
                    return Ok(Stepped::Ran(
                        executed::bundle_step_name(phase, bundle, "whole", None),
                        vec![p],
                    ));
                }
                Ok(Prepared::Steps(w, steps)) => {
                    let approved: Vec<&plan::StepKind> = plan
                        .steps
                        .iter()
                        .filter(|s| s.bundle.as_deref() == Some(bundle))
                        .filter_map(|s| s.kind.as_ref())
                        .collect();
                    let actual: Vec<&plan::StepKind> = steps.iter().map(|s| &s.kind).collect();
                    let replanned = approved != actual;
                    if replanned {
                        self.diverge(format!(
                            "bundle {bundle}: planned again from what runs now: [{}] in place of the \
                             approved [{}]",
                            labels(&actual),
                            labels(&approved)
                        ));
                    }
                    Run::Steps {
                        w,
                        steps: steps.into(),
                        replanned,
                    }
                }
            };
            runs.insert(bundle.to_owned(), run);
        }
        let Some(Run::Steps { w, steps, replanned }) = runs.get_mut(bundle) else {
            return Ok(Stepped::Ran(
                executed::bundle_step_name(phase, bundle, "(done)", None),
                Vec::new(),
            ));
        };
        let todo: Vec<plan::Step> = if *replanned {
            steps.drain(..).collect()
        } else {
            steps.pop_front().into_iter().collect()
        };
        let mut names = Vec::new();
        let mut events = Vec::new();
        // What the step changes of the working version, saved so a step that gives way runs
        // again as its own batch from where it started (a step publishes nothing until it fits).
        let saved = (short_ok && todo.len() == 1).then(|| Working::clone(w));
        for step in &todo {
            match self
                .run_step(edge, cfg, cold_ok, w, step, first && names.is_empty())
                .await
            {
                Ok(ev) => events.extend(ev),
                Err((e, part)) => match saved {
                    Some(was) if gives_way(&e) => {
                        **w = was;
                        steps.push_front(step.clone());
                        return Ok(Stepped::Short(e));
                    }
                    _ => return Err(self.bundle_failed(edge, bundle, h, e, part)),
                },
            }
            let head_step = step.kind == plan::StepKind::Head;
            if head_step && let Some(why) = &w.no_layer {
                self.diverge(format!("bundle {bundle} head: ran without its layer: {why}"));
            }
            let layer = if head_step { w.did_layer.clone() } else { None };
            names.push(executed::bundle_step_name(
                phase,
                bundle,
                &executed::kind_label(&step.kind),
                layer,
            ));
        }
        let head = Arc::clone(&w.head.id);
        let held = std::mem::take(&mut w.held);
        if steps.is_empty()
            && let Some(Run::Steps { w, .. }) = runs.insert(bundle.to_owned(), Run::Done)
        {
            if let Err((e, part)) = self.end_steps(*w, cold_ok) {
                return Err(self.bundle_failed(edge, bundle, h, e, part));
            }
            self.bundle_done(bundle);
        }
        let p = Pending {
            bundle: bundle.to_owned(),
            head,
            events,
            held,
        };
        Ok(Stepped::Ran(names.join(" + "), vec![p]))
    }

    /// Phase 1 (#153 §3.5): each allow bundle of `keys` that runs enters union mode in one
    /// publication, the version it runs retained until phase 3 ([`Bundle::with_previous`]). One
    /// already in union mode (an attempt that stopped part-way) keeps the version it retains.
    fn enter_union(&self, edge: &Edge, keys: &[(&String, &String)], publish: Publish) {
        let ab = edge.active().bundles.clone();
        if !keys
            .iter()
            .any(|(k, _)| ab.get(k.as_str()).is_some_and(|b| b.previous().is_none()))
        {
            return;
        }
        // With the first batch's publication.
        if publish == Publish::Batch {
            for (k, _) in keys {
                if let Some(b) = ab.get(k.as_str())
                    && b.previous().is_none()
                {
                    self.pend(k, &b.with_previous(Arc::clone(b)));
                }
            }
            return;
        }
        drop(ab);
        self.swap(edge, |ab| {
            for (k, _) in keys {
                if let Some(b) = ab.bundles.get_mut(k.as_str())
                    && b.previous().is_none()
                {
                    *b = Arc::new(b.with_previous(Arc::clone(b)));
                }
            }
        });
    }

    /// Phase 1's layers (#153 §3.2, §3.5): each bundle `st` gives a layer attaches it with the
    /// batch's publication, before any of its parts swap ([`Self::attach_layer`]). A file core no
    /// longer has, or a layer past the budget, leaves the bundle unlayered, recorded with why: its
    /// head step runs without a layer ([`plan::Layer::Refused`]), and its `activated` event says
    /// why (`no_layer`). A file that may still be had, or a layer that doesn't fit for now, fails
    /// the attempt at the bundle's `overrides`, and the retry attaches it. `given` records what
    /// each such bundle's head step runs with; returns the bundles whose layer attached.
    async fn attach_layers(
        &self,
        edge: &Edge,
        cfg: &Desired,
        plan: &plan::object::ObjectPlan,
        st: &plan::object::ObjectStep,
        given: &mut HashMap<String, plan::Layer>,
    ) -> Result<Vec<String>, Activation> {
        let mut attached = Vec::new();
        for bundle in executed::layers(st) {
            let layer = executed::planned_layer(plan, &bundle);
            let Some(h) = cfg.bundles.get(&bundle) else {
                self.diverge(format!(
                    "bundle {bundle}: phase 1 attached no layer: the target doesn't name it"
                ));
                continue;
            };
            match self.attach_layer(edge, cfg, &bundle, h, &layer).await {
                Ok(()) => {
                    given.insert(bundle.clone(), plan::Layer::Kept);
                    attached.push(bundle);
                }
                Err(Unlayered::Refused(why)) => {
                    self.diverge(format!("bundle {bundle}: phase 1 attached no layer: {why}"));
                    given.insert(bundle, plan::Layer::Refused(plan::NoLayer::Unattached, why));
                }
                Err(Unlayered::Failed(e)) => {
                    return Err(self.bundle_failed(edge, &bundle, h, e, Some("overrides".into())));
                }
            }
        }
        Ok(attached)
    }

    /// Attaches `bundle`'s layer for phase 1 (#153 §3.5): the files `layer` names
    /// ([`plan::Layer::Attach`]), loaded from the store, else from core, by a [`Loader`] on its
    /// target head `head_id`, within what the budget leaves ([`Self::allowance_for`]); added to
    /// the version the batch under way built for it, else the one serving, under the target's
    /// record ([`Bundle::with_layer_of`]: the head step hasn't recorded it yet); checked on its
    /// actual size ([`Self::fit`]) and held for the batch's publication ([`Self::pend`]).
    async fn attach_layer(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        head_id: &str,
        layer: &plan::Layer,
    ) -> Result<(), Unlayered> {
        let plan::Layer::Attach(files) = layer else {
            return Err(Unlayered::Refused(format!(
                "the plan gives it no files to attach ({layer:?})"
            )));
        };
        let Some(cur) = self
            .pending_of(bundle)
            .or_else(|| edge.active().bundles.get(bundle).cloned())
        else {
            return Err(Unlayered::Refused("it doesn't run".into()));
        };
        let head = self
            .head_info(edge, bundle, head_id)
            .await
            .map_err(Unlayered::Failed)?;
        let allowance = self
            .allowance_for(edge, cfg, &format!("bundle {bundle} overrides"), layer.cost())
            .map_err(Unlayered::Failed)?;
        let parts = Loader {
            edge,
            mgr: self,
            bundle,
            head: &head,
            caps: store::Caps::of(&cfg.memory),
            allowance,
        }
        .layer(files)
        .await
        .map_err(Unlayered::of)?;
        let b = cur
            .with_layer_of(&head.head, Arc::clone(&head.id), parts)
            .map_err(|e| Unlayered::Refused(e.to_string()))?;
        drop(cur);
        self.fit(edge, cfg, bundle, &b, true)
            .await
            .map_err(Unlayered::of)?;
        self.pend(bundle, &b);
        Ok(())
    }

    /// The plan of moving `cur` (the bundle as it runs, if it does) to `head`, from what is
    /// resident now (#153 §5.2), within `cfg`'s `bundle_budget_mib`.
    fn plan_bundle(
        &self,
        edge: &Edge,
        cfg: &Desired,
        cur: Option<&Bundle>,
        head: &HeadInfo,
        cold_ok: bool,
    ) -> plan::Plan {
        let start = u64::try_from(self.resident(edge)).unwrap_or(u64::MAX);
        let held = cur.and_then(|b| self.cached_head(&b.patterns().head));
        let current = plan::Current {
            bundle: cur,
            rich_id: held.as_ref().and_then(|h| h.head.segment(RICH)),
            patterns_id: held.as_ref().and_then(|h| h.head.segment(PATTERNS)),
        };
        let budget =
            u64::try_from((cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB)).unwrap_or(u64::MAX);
        plan::plan(&current, &head.head, &head.id, cold_ok, start, budget)
    }

    /// The plan of moving `cur` to `head` with the layer its head step runs with in the object's
    /// plan (kept once phase 1 attached it), from `start` resident bytes (no budget: the object's
    /// plan checked it).
    fn plan_given(
        &self,
        cur: Option<&Bundle>,
        head: &HeadInfo,
        cold_ok: bool,
        start: u64,
        layer: plan::Layer,
    ) -> plan::Plan {
        let held = cur.and_then(|b| self.cached_head(&b.patterns().head));
        let current = plan::Current {
            bundle: cur,
            rich_id: held.as_ref().and_then(|h| h.head.segment(RICH)),
            patterns_id: held.as_ref().and_then(|h| h.head.segment(PATTERNS)),
        };
        plan::plan_with(&current, &head.head, &head.id, cold_ok, start, layer)
    }

    /// Builds `bundle`'s staged version of `head_id` (phase 3's, #153 §3.3–§3.5), executing its
    /// plan step by step, each built within the allowance its planned peak leaves
    /// ([`Self::step_allowance`]) and checked again on its actual size ([`Self::fit`]). Errors
    /// carry the failing part.
    async fn activate_bundle(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        head_id: &str,
        cold_ok: bool,
    ) -> Result<Option<Bundle>, (StepError, Option<String>)> {
        // Published by the config swap, which drops every layer (#153 §3.2): it takes none, as
        // the object's plan costs it.
        let (publish, layer) = (Publish::Staged, Choice::Given(plan::Layer::None));
        let (mut w, steps) = match self
            .prepare_bundle(edge, cfg, bundle, head_id, cold_ok, layer, publish)
            .await?
        {
            Prepared::Complete => return Ok(None),
            Prepared::Whole(head) => {
                return self
                    .activate_whole(edge, cfg, bundle, &head, cold_ok, publish)
                    .await;
            }
            Prepared::Steps(w, steps) => (*w, steps),
        };
        for step in &steps {
            self.run_step(edge, cfg, cold_ok, &mut w, step, true).await?;
        }
        self.end_steps(w, cold_ok)
    }

    /// The end of a bundle's steps ([`Self::run_step`]): a staged build is kept for phase 3; one
    /// in a batch must have every part its head needs in the version its batch publishes.
    fn end_steps(&self, w: Working, cold_ok: bool) -> Result<Option<Bundle>, (StepError, Option<String>)> {
        let Some(b) = w.b else {
            return Err((StepError::retry("load", "a step left no version"), None));
        };
        self.cold_base
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&w.bundle);
        match w.publish {
            Publish::Staged => {
                self.stage(&w.bundle, &b);
                Ok(Some(b))
            }
            Publish::Batch if is_complete(&b, &w.head.head, &w.head.id, cold_ok) => Ok(None),
            Publish::Batch => Err((
                StepError::retry("load", "not every part of the head is active yet"),
                None,
            )),
        }
    }

    /// Readies `bundle`'s move to `head_id`: nothing to do, a whole load, or its steps from what
    /// runs now with the working version they build on. `layer`: what its head step does of the
    /// layer, as the object's plan and its phase 1 decided it, or as [`plan::plan`] decides it
    /// within the budget.
    #[allow(
        clippy::too_many_arguments,
        reason = "the bundle, its head, and how the attempt runs it"
    )]
    async fn prepare_bundle(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        head_id: &str,
        cold_ok: bool,
        layer: Choice,
        publish: Publish,
    ) -> Result<Prepared, (StepError, Option<String>)> {
        // The version the batch under way built (phase 1's union), else the one serving.
        let cur = self
            .pending_of(bundle)
            .or_else(|| edge.active().bundles.get(bundle).cloned());
        let head = self
            .head_info(edge, bundle, head_id)
            .await
            .map_err(|e| (e, None))?;
        // Nothing to do, and nothing written: phase 3 writes `complete` (#153 §3.7).
        if let Some(c) = &cur
            && is_complete(c, &head.head, head_id, cold_ok)
        {
            return Ok(Prepared::Complete);
        }
        let caps = store::Caps::of(&cfg.memory);
        // A head recorded part-way whose parts serve (a leftover's) is held (#153 §3.7).
        let serving = serving_set(edge.active().bundles.get(bundle).map(|b| &**b), cur.as_deref());
        self.lock_record().start_head(bundle, head_id, &serving);
        let plan::Plan { steps, layer, .. } = match layer {
            Choice::Given(l) => {
                let start = u64::try_from(self.resident(edge)).unwrap_or(u64::MAX);
                self.plan_given(cur.as_deref(), &head, cold_ok, start, l)
            }
            Choice::Whole => return Ok(Prepared::Whole(head)),
        };
        let Some(cur) = cur.filter(|_| steps.first().is_none_or(|s| s.kind != plan::StepKind::Whole)) else {
            return Ok(Prepared::Whole(head));
        };
        let b = Bundle::clone(&cur);
        drop(cur);
        // rich.json, within the head step's allowance when it reads a new one (a cached one
        // costs nothing).
        let rich_step = steps
            .iter()
            .find(|s| s.kind == plan::StepKind::Head)
            .cloned()
            .unwrap_or(plan::Step {
                kind: plan::StepKind::Head,
                builds: 0,
                scratch: 0,
                margin: 0,
                frees: 0,
                peak: 0,
            });
        let a = self
            .step_allowance(edge, cfg, bundle, &rich_step)
            .map_err(|e| (e, Some("head".into())))?;
        let rich = Loader {
            edge,
            mgr: self,
            bundle,
            head: &head,
            caps,
            allowance: a,
        }
        .rich()
        .await
        .map_err(|e| (e, Some("head".into())))?;
        let w = Working {
            bundle: bundle.to_owned(),
            head,
            b: Some(b),
            rich,
            cold_changed: Vec::new(),
            layer,
            publish,
            did_layer: None,
            no_layer: None,
            held: Vec::new(),
        };
        Ok(Prepared::Steps(Box::new(w), steps))
    }

    /// Runs one step of a bundle's activation on its working version `w` (#153 §3.5): builds its
    /// parts within the allowance its planned peak leaves ([`Self::step_allowance`]), checks the
    /// result on its actual size ([`Self::fit`]), and holds it for its batch's publication, or
    /// keeps it staged, as `w.publish` says. A batch waits once for the parts its steps
    /// replaced; a bundle in union mode waits for none, its retained version holding them until
    /// phase 3. `first`:
    /// the first step of its batch, the only one that may count the parts it replaces as freed.
    /// Returns the parts whose `activated` events wait for the batch's publication.
    async fn run_step(
        &self,
        edge: &Edge,
        cfg: &Desired,
        cold_ok: bool,
        w: &mut Working,
        step: &plan::Step,
        first: bool,
    ) -> Result<Vec<Later>, (StepError, Option<String>)> {
        let head = Arc::clone(&w.head);
        let bundle: &str = &w.bundle.clone();
        let head_id: &str = &head.id;
        let id: Arc<str> = Arc::clone(&head.id);
        let caps = store::Caps::of(&cfg.memory);
        let publish = w.publish;
        // The serving version stays until the publication: the parts the candidate replaces are
        // in its peak beside it.
        let beside = publish == Publish::Staged || (publish == Publish::Batch && !first);
        let layer = w.layer.clone();
        let rich = Arc::clone(&w.rich);
        let Some(mut b) = w.b.take() else {
            return Err((StepError::retry("load", "a step left no version"), None));
        };
        // What the step replaces is waited for as `publish` says, except in union mode, where the
        // version the bundle ran before retains it until phase 3 frees it with the rest (#153
        // §3.5): waiting would only run out the deadline.
        let waiting = if b.previous().is_some() {
            Publish::Staged
        } else {
            publish
        };
        let mut cold_changed = std::mem::take(&mut w.cold_changed);
        let loader = |allowance: Allowance| Loader {
            edge,
            mgr: self,
            bundle,
            head: &head,
            caps,
            allowance,
        };
        let mut later: Vec<Later> = Vec::new();
        // What a batch's step replaced, waited for at the batch's publication.
        let mut waits: Vec<Held> = std::mem::take(&mut w.held);
        // A part's `activated` event, once it serves: a batch's at its publication, a staged
        // build's at phase 3. `no_layer`: why a head step ran without its layer.
        let mut activated = |part: &str, no_layer: Option<&str>| match publish {
            Publish::Batch => later.push((part.to_owned(), no_layer.map(str::to_owned))),
            Publish::Staged => {}
        };
        let retry = |part: &str| {
            let part = part.to_owned();
            move |e: picket_bundle::reader::LoadError| (StepError::retry("load", e.to_string()), Some(part))
        };
        #[allow(clippy::never_loop, reason = "the step's arms leave it with `continue`")]
        for step in std::iter::once(step) {
            let part = step.kind.part();
            #[cfg(feature = "testkit")]
            if self.tuning.short_beside && publish == Publish::Batch && beside {
                return Err((
                    StepError::retry(
                        "budget",
                        format!("bundle {bundle} {part}: short beside its batch's earlier steps (testkit)"),
                    ),
                    Some(part),
                ));
            }
            let l = loader(
                self.step_allowance(edge, cfg, bundle, step)
                    .map_err(|e| (e, Some(part.clone())))?,
            );
            match &step.kind {
                plan::StepKind::Whole => {
                    return Err((StepError::retry("load", "a whole head mid-plan"), Some(part)));
                }
                // The head itself; every part it leaves unchanged moves to it at once. A layer
                // phase 1 attached is kept (the object's plan); one it didn't attaches with it
                // (#153 §3.2), built within this step's allowance. A file that may still be had (anything but core's 404) and a
                // layer that doesn't fit for now fail the step, which is retried with its layer:
                // a retried attempt finds the head step done and never tries the layer again. A
                // file core no longer has, a refused layer, or one past the budget leaves the step
                // without it, as before step 5, and its `activated` event says so (`no_layer`).
                plan::StepKind::Head => {
                    if b.head() == head_id {
                        continue;
                    }
                    l.keep_overrides().await;
                    let mut without: Option<String> = None;
                    let parts = match &layer {
                        plan::Layer::Attach(heads) => match l.layer(heads).await {
                            Ok(p) => Some(p),
                            Err(e) if e.permanent => {
                                without = Some(e.to_string());
                                None
                            }
                            Err(e) => return Err((e, Some(part.clone()))),
                        },
                        plan::Layer::Refused(_, why) => {
                            without = Some(why.clone());
                            None
                        }
                        plan::Layer::None | plan::Layer::Kept => None,
                    };
                    let layered = match parts.map(|p| self.head_step(&b, &head, &rich, p)) {
                        Some(Ok(x)) => match self.fit_step(edge, cfg, bundle, &x, beside).await {
                            Ok(()) => Some(x),
                            Err(e) if e.permanent => {
                                without = Some(e.to_string());
                                None
                            }
                            Err(e) => return Err((e, Some(part.clone()))),
                        },
                        Some(Err(e)) => {
                            without = Some(e.to_string());
                            None
                        }
                        None => None,
                    };
                    if let Some(why) = &without {
                        no_layer(bundle, head_id, why);
                    }
                    w.did_layer = match &without {
                        Some(_) => Some("no layer".into()),
                        None => executed::layer_label(&layer),
                    };
                    w.no_layer.clone_from(&without);
                    b = match layered {
                        Some(x) => x,
                        None => {
                            let x = self
                                .head_step(&b, &head, &rich, Vec::new())
                                .map_err(retry(&part))?;
                            self.fit_step(edge, cfg, bundle, &x, beside)
                                .await
                                .map_err(|e| (e, Some(part.clone())))?;
                            x
                        }
                    };
                    self.out(bundle, &b, publish);
                    activated("head", without.as_deref());
                }
                // A cold shard whose directory entry is unchanged: the shard it replaces stays in
                // the previous half until the settle.
                plan::StepKind::Cold(n) => {
                    let Cold::Loaded(cp) = b.cold().clone() else {
                        continue;
                    };
                    let Some(r) = head.head.cold_shard(*n) else {
                        continue;
                    };
                    let held = cp.shards().iter().find(|s| s.number == *n).cloned();
                    if held.as_ref().is_some_and(|s| *s.head == *id && same_cold(s, r)) {
                        continue;
                    }
                    let base = self.cold_base_of(bundle, &id, &cp);
                    let s = l
                        .cold(r, held.as_ref())
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    let shards: Vec<Arc<ColdShard>> = cp
                        .shards()
                        .iter()
                        .map(|x| {
                            if x.number == *n {
                                Arc::clone(&s)
                            } else {
                                Arc::clone(x)
                            }
                        })
                        .collect();
                    let p = ColdPart::new(cp.dir().entries(), shards, Some(base)).map_err(retry(&part))?;
                    b = b.with_cold(Cold::Loaded(Arc::new(p)));
                    self.fit_step(edge, cfg, bundle, &b, beside)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    self.out(bundle, &b, publish);
                    cold_changed.push(*n);
                    activated(&part, None);
                }
                // A cold split or merge group, under its intermediate directory (#153 §5.4).
                plan::StepKind::ColdGroup { add, replaces, dir } => {
                    let Cold::Loaded(cp) = b.cold().clone() else {
                        continue;
                    };
                    let base = self.cold_base_of(bundle, &id, &cp);
                    let mut shards: Vec<Arc<ColdShard>> = cp
                        .shards()
                        .iter()
                        .filter(|s| !replaces.contains(&s.number) && !add.contains(&s.number))
                        .cloned()
                        .collect();
                    for n in add {
                        let Some(r) = head.head.cold_shard(*n) else {
                            continue;
                        };
                        let held = cp.shards().iter().find(|s| s.number == *n).cloned();
                        let one = format!("cold_shards/{n}");
                        shards.push(l.cold(r, held.as_ref()).await.map_err(|e| (e, Some(one)))?);
                    }
                    let p = ColdPart::new(dir, shards, Some(base)).map_err(retry(&part))?;
                    b = b.with_cold(Cold::Loaded(Arc::new(p)));
                    self.fit_step(edge, cfg, bundle, &b, beside)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    self.out(bundle, &b, publish);
                    for n in add {
                        cold_changed.push(*n);
                        activated(&format!("cold_shards/{n}"), None);
                    }
                }
                // Nothing cold to move from: keys moving hot → cold are still hot.
                plan::StepKind::ColdWhole => {
                    let c = l.cold_part().await.map_err(|e| (e, Some(part.clone())))?;
                    b = b.with_cold(c);
                    self.fit_step(edge, cfg, bundle, &b, beside)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    self.out(bundle, &b, publish);
                    for r in &head.head.cold_shards {
                        activated(&format!("cold_shards/{}", r.shard), None);
                    }
                }
                // A hot shard whose directory entry is unchanged (#153 step 0, X1: a number
                // naming another range joins a group instead).
                plan::StepKind::Hot(n) => {
                    let Some(r) = head.head.shard(*n) else { continue };
                    let held = b.hot_shards().iter().find(|s| s.number == *n).cloned();
                    if held.as_ref().is_some_and(|s| *s.head == *id && same_hot(s, r)) {
                        continue;
                    }
                    let s = l
                        .hot(r, held.as_ref(), &rich)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    let old = held.as_ref().map(Arc::downgrade);
                    drop(held);
                    let cur_dir = b.hot_dir().entries().to_vec();
                    b = b.with_hot(&cur_dir, vec![s]).map_err(retry(&part))?;
                    self.fit_step(edge, cfg, bundle, &b, beside)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    self.out(bundle, &b, publish);
                    activated(&part, None);
                    if let Some(x) = old {
                        Self::after_swap(&mut waits, waiting, x);
                    }
                }
                // A hot split or merge group: its new shards swap at once under the group's
                // intermediate directory; the shards it replaces stay resident until the queries
                // holding them end, and the next step waits until they are freed.
                plan::StepKind::HotGroup { add, replaces, dir } => {
                    let old: Vec<Weak<HotShard>> = b
                        .hot_shards()
                        .iter()
                        .filter(|s| replaces.contains(&s.number))
                        .map(Arc::downgrade)
                        .collect();
                    let mut new = Vec::with_capacity(add.len());
                    for n in add {
                        let Some(r) = head.head.shard(*n) else { continue };
                        let one = format!("shards/{n}");
                        new.push(l.hot(r, None, &rich).await.map_err(|e| (e, Some(one)))?);
                    }
                    let next = b.with_hot(dir, new).map_err(retry(&part))?;
                    // Its layer in the peak, not the steady state (#153 §3.2).
                    if beside {
                        self.fit_staged(edge, cfg, bundle, &next).await
                    } else {
                        self.fit_bytes(
                            edge,
                            cfg,
                            bundle,
                            FitCandidate::Built(&next),
                            next.overlay_bytes(),
                            ServingPeak::Beside(&b),
                        )
                        .await
                    }
                    .map_err(|e| (e, Some(part.clone())))?;
                    b = next;
                    self.out(bundle, &b, publish);
                    for n in add {
                        activated(&format!("shards/{n}"), None);
                    }
                    if waiting == Publish::Batch {
                        waits.extend(old.into_iter().map(Held::of));
                    }
                }
                plan::StepKind::Ip(sid) => {
                    let Some(r) = head.head.ip_shard(*sid) else {
                        continue;
                    };
                    let held = b.ip_shards().find(|s| s.id == *sid).cloned();
                    if held.as_ref().is_some_and(|s| *s.head == *id && same_ip(s, r)) {
                        continue;
                    }
                    let s = l
                        .ip(r, held.as_ref(), &rich)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    let old = held.as_ref().map(Arc::downgrade);
                    drop(held);
                    b = b.with_ip_shard(s);
                    self.fit_step(edge, cfg, bundle, &b, beside)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    self.out(bundle, &b, publish);
                    activated(&part, None);
                    if let Some(x) = old {
                        Self::after_swap(&mut waits, waiting, x);
                    }
                }
                plan::StepKind::IpRemove(sid) => {
                    let old = b.ip_shards().find(|s| s.id == *sid).map(Arc::downgrade);
                    b = b.without_ip_shard(*sid);
                    self.out(bundle, &b, publish);
                    activated(&part, None);
                    if let Some(x) = old {
                        Self::after_swap(&mut waits, waiting, x);
                    }
                }
                // The patterns segment (with this head's rich rules).
                plan::StepKind::Patterns => {
                    if *b.patterns().head == *id {
                        continue;
                    }
                    let held_id = self.patterns_id(&b.patterns().head);
                    let reuse = held_id.as_deref().map(|i| (b.patterns(), i));
                    let p = l
                        .patterns(&rich, reuse)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    let old = Arc::downgrade(&b.patterns().patterns);
                    let old_rich = Arc::downgrade(&b.patterns().rich);
                    let moved = Arc::ptr_eq(&b.patterns().patterns, &p.patterns);
                    b = b.with_patterns(p);
                    self.fit_step(edge, cfg, bundle, &b, beside)
                        .await
                        .map_err(|e| (e, Some(part.clone())))?;
                    self.out(bundle, &b, publish);
                    activated(&part, None);
                    if !moved && waiting == Publish::Batch {
                        waits.push(Held::of_patterns(old, old_rich));
                    }
                }
                // Cold deletes, now that every hot swap is done: the cold part without its
                // previous half, or no cold part for a head without one.
                plan::StepKind::ColdSettle => {
                    // What this step lets go of, taken only once it does: nothing settles while
                    // cold parts can't load, and the step then waits for nothing.
                    let mut old = None;
                    if head.head.has_cold() {
                        if let Cold::Loaded(cp) = b.cold().clone()
                            && let Some(previous) = cp.previous()
                            && cold_ok
                        {
                            old = Some(Arc::downgrade(previous));
                            b = b.with_cold(Cold::Loaded(Arc::new(cp.settled())));
                            self.out(bundle, &b, publish);
                            for n in &cold_changed {
                                activated(&format!("cold_shards/{n}"), None);
                            }
                        }
                    } else if !matches!(b.cold(), Cold::None) {
                        if let Cold::Loaded(cp) = b.cold() {
                            old = Some(Arc::downgrade(cp));
                        }
                        b = b.drop_previous_cold();
                        self.out(bundle, &b, publish);
                    }
                    self.cold_base
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(bundle);
                    if let Some(x) = old {
                        Self::after_swap(&mut waits, waiting, x);
                    }
                }
            }
        }
        w.held = waits;
        w.b = Some(b);
        w.cold_changed = cold_changed;
        Ok(later)
    }

    /// The cold part this head's cold phase started from (the union's older half): the one
    /// recorded for this head, or [`phase_base`] of `cp` (a retried step doesn't nest another
    /// one).
    fn cold_base_of(&self, bundle: &str, id: &Arc<str>, cp: &Arc<ColdPart>) -> Arc<ColdPart> {
        let mut g = self.cold_base.lock().unwrap_or_else(|p| p.into_inner());
        match g.get(bundle) {
            Some((h, p)) if **h == **id => Arc::clone(p),
            _ => {
                let base = phase_base(cp);
                g.insert(bundle.to_owned(), (Arc::clone(id), Arc::clone(&base)));
                base
            }
        }
    }

    /// The head step's bundle: `b` under `head` with `layer` added to its activation layer
    /// (#153 §3.2), every part it leaves unchanged moved to it.
    fn head_step(
        &self,
        b: &Bundle,
        head: &HeadInfo,
        rich: &Arc<RichSegment>,
        layer: Vec<OverridesPart>,
    ) -> Result<Bundle, picket_bundle::reader::LoadError> {
        let id = &head.id;
        // The layer's parts attach while the bundle still records their heads: those whose parts
        // are active before the head moves (the head it leaves among them), then the target's,
        // whose record the head step adds.
        let (own, before): (Vec<OverridesPart>, Vec<OverridesPart>) =
            layer.into_iter().partition(|p| *p.head == **id);
        let b = if before.is_empty() {
            b.clone()
        } else {
            b.with_overrides(before)?
        };
        // The head's rich.json counts from here on, before any part reads it.
        let mut b = b
            .with_head(&head.head, Arc::clone(id))?
            .holding_rich(Arc::clone(rich));
        if !own.is_empty() {
            b = b.with_overrides(own)?;
        }
        let cur_dir = b.hot_dir().entries().to_vec();
        let moved: Vec<Arc<HotShard>> = b
            .hot_shards()
            .iter()
            .filter(|s| *s.head != **id && head.head.shard(s.number).is_some_and(|r| same_hot(s, r)))
            .filter(|s| {
                head.head
                    .shard_dir
                    .iter()
                    .any(|e| Some(e) == cur_dir.iter().find(|c| c.shard == s.number))
            })
            .filter_map(|s| s.in_head(Arc::clone(id), Arc::clone(rich)).ok().map(Arc::new))
            .collect();
        if !moved.is_empty() {
            b = b.with_hot(&cur_dir, moved)?;
        }
        let ips: Vec<Arc<IpShard>> = b.ip_shards().cloned().collect();
        for s in ips {
            if *s.head != **id
                && head.head.ip_shard(s.id).is_some_and(|r| same_ip(&s, r))
                && let Ok(m) = s.in_head(Arc::clone(id), Arc::clone(rich))
            {
                b = b.with_ip_shard(Arc::new(m));
            }
        }
        if *b.patterns().head != **id
            && self.patterns_id(&b.patterns().head).as_deref() == head.head.segment(PATTERNS)
            && let Ok(p) = b.patterns().in_head(Arc::clone(id), Arc::clone(rich))
        {
            b = b.with_patterns(p);
        }
        // Each cold shard whose directory entry is unchanged moves too, as the hot ones do,
        // whatever else the cold directory changes: a split or merge group swaps only the shards
        // it replaces, under its own directory, and leaves the others as they are.
        if let Cold::Loaded(cp) = b.cold().clone() {
            let cur = cp.dir().entries();
            let unchanged = |n: u32| {
                head.head
                    .cold_shard_dir
                    .iter()
                    .any(|e| Some(e) == cur.iter().find(|c| c.shard == n))
            };
            let mut moved = false;
            let shards: Vec<Arc<ColdShard>> = cp
                .shards()
                .iter()
                .map(|s| match head.head.cold_shard(s.number) {
                    Some(r) if *s.head != **id && unchanged(s.number) && same_cold(s, r) => {
                        moved = true;
                        Arc::new(s.in_head(Arc::clone(id)))
                    }
                    _ => Arc::clone(s),
                })
                .collect();
            if moved && let Ok(p) = ColdPart::new(cur, shards, cp.previous().cloned()) {
                b = b.with_cold(Cold::Loaded(Arc::new(p)));
            }
        }
        Ok(b)
    }

    /// A whole head built at once: a new bundle (unused until the config that names it is
    /// swapped in), or a hash seed change. Admitted from its hints before anything is fetched
    /// ([`load::admit_whole`]); staged for phase 3 or held for its batch's publication, the
    /// version it replaces freed after it.
    async fn activate_whole(
        &self,
        edge: &Edge,
        cfg: &Desired,
        bundle: &str,
        head: &HeadInfo,
        cold_ok: bool,
        publish: Publish,
    ) -> Result<Option<Bundle>, (StepError, Option<String>)> {
        let caps = store::Caps::of(&cfg.memory);
        let allowance = load::admit_whole(edge, self, cfg, bundle, head, cold_ok)
            .await
            .map_err(|e| (e, None))?;
        let b = Loader {
            edge,
            mgr: self,
            bundle,
            head,
            caps,
            allowance,
        }
        .whole(cold_ok, self.overlay_room(edge, cfg, bundle))
        .await
        .map_err(|e| (e, None))?;
        self.fit(edge, cfg, bundle, &b, false)
            .await
            .map_err(|e| (e, Some("head".into())))?;
        // Staged: it serves at phase 3, the version it replaces until then. In a batch: at the
        // batch's publication, its `activated` event then.
        match publish {
            Publish::Staged => self.stage(bundle, &b),
            Publish::Batch => {
                self.pend(bundle, &b);
                self.cold_base
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(bundle);
            }
        }
        Ok(Some(b))
    }

    /// Phase 3 (#153 §3.7): `complete` for every bundle of the target that runs its head whole,
    /// written by no earlier step, with the partless `activated` of each that wasn't complete.
    fn complete_heads(
        &self,
        edge: &Edge,
        cfg: &Desired,
        cold_ok: bool,
        heads: &HashMap<String, Arc<HeadInfo>>,
    ) {
        let ab = edge.active().bundles.clone();
        let mut done: Vec<(String, String)> = Vec::new();
        {
            let mut r = self.lock_record();
            for (k, h) in &cfg.bundles {
                let Some(b) = ab.get(k) else { continue };
                let Some(head) = heads.get(h).cloned().or_else(|| self.cached_head(h)) else {
                    continue;
                };
                if !is_complete(b, &head.head, h, cold_ok) {
                    continue;
                }
                let e = r.heads.entry(k.clone()).or_default();
                if e.active != *h {
                    r.start_head(k, h, &BTreeSet::new());
                }
                let e = r.heads.entry(k.clone()).or_default();
                if !e.complete {
                    e.complete = true;
                    done.push((k.clone(), h.clone()));
                }
            }
        }
        for (k, h) in done {
            Self::bundle_event(edge, event_kind::ACTIVATED, &k, &h, None, None);
        }
    }

    /// Holds a step of `bundle` for its batch's publication, or keeps it staged until phase 3.
    fn out(&self, bundle: &str, b: &Bundle, publish: Publish) {
        match publish {
            Publish::Batch => self.pend(bundle, b),
            Publish::Staged => self.stage(bundle, b),
        }
    }

    /// Swaps `b` in for `bundle` and records the step in `active.json`.
    fn publish(&self, edge: &Edge, bundle: &str, b: &Bundle) {
        let arc = Arc::new(b.clone());
        self.swap(edge, |ab| {
            ab.bundles.insert(bundle.into(), arc);
        });
        {
            let mut r = self.lock_record();
            if let Some(e) = r.heads.get_mut(bundle) {
                e.parts = Some(b.versions());
            }
        }
        self.persist(edge);
    }

    /// The `patterns.bin` id of head `head` (known while its parsed head is held).
    fn patterns_id(&self, head: &str) -> Option<String> {
        self.cached_head(head)
            .and_then(|h| h.head.segment(PATTERNS).map(str::to_owned))
    }

    // ------------------------------------------------------------------------------------------
    // Verdict sets

    /// Loads `head` for `provider` without swapping it in. `Ok(None)` when nothing changes or no
    /// SSD can hold it (not loaded). `prepared`: the sets already loaded for the same config,
    /// counted in place of the active ones they replace.
    async fn prepare_set(
        &self,
        edge: &Edge,
        cfg: &Desired,
        provider: &str,
        head_id: &str,
        cold_ok: bool,
        prepared: &[PreparedSet],
    ) -> Result<Option<PreparedSet>, StepError> {
        let cur = self.sets.load().get(provider).cloned();
        if cur.as_ref().is_some_and(|c| *c.head == *head_id) {
            return Ok(None);
        }
        if !cold_ok {
            return Ok(None);
        }
        let Some(root) = store::verdicts_root(edge) else {
            return Ok(None);
        };
        let head = verdicts::fetch_head(edge, &root, provider, head_id).await?;
        // Preparing sets does not release the running ones (#70): a delta may share its running
        // directory, while any fresh base needs room for a separate allocation beside it.
        let idx = &head.manifest.base_idx;
        let mut cur = cur;
        let shared = cur.as_ref().is_some_and(|c| c.set.index_id() == idx.blake3);
        let replaced = match &cur {
            Some(c) if !shared => c.set.index_bytes(),
            _ => 0,
        };
        let mut directory_room = self.directory_room(edge, cfg, prepared, replaced);
        if !shared && directory_room.fit(idx.size) == plan::DirFit::Degraded {
            // The new directory fits only once the running one is released: the steady state
            // fits, the transient peak doesn't. A degraded replacement (#153 §3.5, §3.9), which
            // the object's plan didn't make (it detaches before its staged step what it knows
            // won't fit): recorded.
            self.diverge(format!(
                "verdict set {provider}: detached at its load, where the plan didn't detach it: \
                 its directory fits only without the running one"
            ));
            let budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB);
            let free = directory_room
                .after_readers
                .saturating_sub(directory_room.retired);
            let peak = budget
                .saturating_sub(free)
                .saturating_add(usize::try_from(idx.size).unwrap_or(usize::MAX));
            cur = None;
            self.detach_set(
                edge,
                cfg,
                provider,
                head_id,
                u64::try_from(replaced).unwrap_or(u64::MAX),
                u64::try_from(peak).unwrap_or(u64::MAX),
                u64::try_from(budget).unwrap_or(u64::MAX),
            )
            .await;
            directory_room = self.directory_room(edge, cfg, prepared, 0);
        }
        let (set, change) = verdicts::load(
            edge,
            &self.pages,
            &root,
            provider,
            head_id,
            &head,
            cur.as_ref().map(|c| &c.set),
            store::Caps::of(&cfg.memory),
            self.tuning.chain_run,
            &directory_room,
        )
        .await?;
        let set = Arc::new(set);
        self.check_set_budget(edge, cfg, prepared, Some((provider, &set)))?;
        let adapter = verdicts::SetAdapter::new(
            Arc::clone(&set),
            Arc::clone(&self.pages),
            Arc::clone(&edge.clock),
            Arc::clone(&self.refetch),
            Arc::clone(&self.set_gate),
        );
        Ok(Some(PreparedSet {
            provider: provider.to_owned(),
            head: head_id.to_owned(),
            active: Arc::new(verdicts::ActiveSet {
                head: head_id.into(),
                set,
                adapter,
            }),
            change,
        }))
    }

    /// Replaces `provider`'s running verdict set degraded (#153 §3.5, §3.9): the activation would
    /// peak at `peak` bytes over the `budget` with its `bytes` directory still resident beside the
    /// one replacing it with `head`. The running set is detached first, lookups go to the provider
    /// until the new one is swapped in with the config, and `activation_unstaged` reports the
    /// step, the peak and the headroom. False when the set doesn't run.
    #[allow(
        clippy::too_many_arguments,
        reason = "the set, the head replacing it, and the peak it avoids"
    )]
    async fn detach_set(
        &self,
        edge: &Edge,
        cfg: &Desired,
        provider: &str,
        head: &str,
        bytes: u64,
        peak: u64,
        budget: u64,
    ) -> bool {
        let Some(cur) = self.sets.load().get(provider).cloned() else {
            return false;
        };
        let mib = MIB as u64;
        tracing::warn!(
            "verdict set {provider} head {}: this activation would peak at {} MiB, over \
             bundle_budget_mib {}, with the running set's {} MiB directory still in memory: the \
             running set is detached first, and lookups go to the provider until the new one is \
             live",
            short(head),
            peak.div_ceil(mib),
            cfg.memory.bundle_budget_mib,
            bytes.div_ceil(mib)
        );
        let mut f = fields(&[
            ("verdict_set", provider.into()),
            ("head", short(head).into()),
            ("part", "set".into()),
            ("reason", "headroom".into()),
        ]);
        f.insert("peak_bytes".into(), peak.into());
        f.insert(
            "headroom_bytes".into(),
            budget.saturating_sub(peak.saturating_sub(bytes)).into(),
        );
        self.unstaged_event(edge, f);
        let weak = cur.set.weak_directory();
        drop(cur);
        self.detached_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(provider.to_owned());
        self.drop_sets(edge, &[provider.to_owned()]);
        self.wait_directories_freed(
            &[(weak, usize::try_from(bytes).unwrap_or(usize::MAX))],
            &format!("verdict set {provider}'s replaced directory"),
        )
        .await;
        true
    }

    /// The running verdict sets `plan` detaches before its staged step (#153 §3.9,
    /// [`plan::object::ObjectPlan::detach`]): the step fits only without them, so each is
    /// replaced degraded ([`Self::detach_set`]), reporting the peak the plan avoids.
    /// Returns the providers detached; one that no longer runs is recorded.
    async fn detach_planned(
        &self,
        edge: &Edge,
        cfg: &Desired,
        plan: &plan::object::ObjectPlan,
    ) -> Vec<String> {
        let peak = match &plan.outcome {
            plan::object::Outcome::Degraded(d) => d.peak,
            _ => plan.budget,
        };
        let mut out = Vec::new();
        for (provider, head, bytes) in &plan.detach {
            if self
                .detach_set(edge, cfg, provider, head, *bytes, peak, plan.budget)
                .await
            {
                out.push(provider.clone());
            } else {
                self.diverge(format!(
                    "verdict set {provider}: not detached before the staged step: it no longer runs"
                ));
            }
        }
        out
    }

    /// The room verdict directories have during activation: the budget less every resident
    /// bundle, running directory, earlier preparation, lingering part, and entity cache metadata;
    /// `replaced`, the running directory the new one replaces (resident until the swap, #70).
    fn directory_room(
        &self,
        edge: &Edge,
        cfg: &Desired,
        prepared: &[PreparedSet],
        replaced: usize,
    ) -> verdicts::DirectoryRoom {
        let bundle_budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB);
        let mut active_seen = self.active_allocations(edge);
        let cache_tables = self.entities.allocations(&mut active_seen);
        let bundle_bytes = alloc_sum(&active_seen).saturating_add(cache_tables);
        let running = self.sets.load();
        let running_bytes = running
            .values()
            .fold(0usize, |n, s| n.saturating_add(s.set.index_bytes()));
        let resident = bundle_bytes
            .saturating_add(running_bytes)
            .saturating_add(self.lingering_bytes_beyond(&active_seen));
        let resident = prepared.iter().fold(resident, |n, p| {
            n.saturating_add(
                p.active
                    .set
                    .additional_index_bytes(running.get(&p.provider).map(|s| s.set.as_ref())),
            )
        });
        verdicts::DirectoryRoom {
            after_readers: bundle_budget.saturating_sub(resident),
            retired: self.retired_directory_bytes(running_bytes),
            replaced,
        }
    }

    fn check_set_budget(
        &self,
        edge: &Edge,
        cfg: &Desired,
        prepared: &[PreparedSet],
        candidate: Option<(&str, &VerdictSet)>,
    ) -> Result<(), StepError> {
        let running = self.sets.load();
        let running_bytes = running
            .values()
            .fold(0usize, |n, s| n.saturating_add(s.set.index_bytes()));
        let active = edge.active();
        let mut steady_seen = HashMap::new();
        let mut full_seen = HashMap::new();
        let mut overlays = 0usize;
        for (name, bundle) in &active.bundles.bundles {
            if cfg.bundles.contains_key(&**name) {
                bundle.allocations(&mut full_seen);
                bundle.without_overrides().allocations(&mut steady_seen);
                overlays = overlays.saturating_add(bundle.overlay_bytes());
            }
        }
        let cache_tables = self.entities.allocations(&mut steady_seen);
        let _ = self.entities.allocations(&mut full_seen);
        let steady_bundles = alloc_sum(&steady_seen);
        let mut resident = steady_bundles.saturating_add(cache_tables);
        // Activation layers go at the config swap (#153 §3.2): out of the steady state, still in
        // the room retired directories need meanwhile.
        let layers = alloc_sum(&full_seen).saturating_sub(steady_bundles);
        for provider in cfg.verdict_sets.keys() {
            let set = candidate
                .filter(|(name, _)| *name == provider)
                .map(|(_, set)| set)
                .or_else(|| {
                    prepared
                        .iter()
                        .find(|p| &p.provider == provider)
                        .map(|p| p.active.set.as_ref())
                })
                .or_else(|| running.get(provider).map(|s| s.set.as_ref()));
            if let Some(set) = set {
                resident = resident.saturating_add(set.index_bytes());
                overlays = overlays.saturating_add(set.overlay_bytes());
            }
        }
        let budget = (cfg.memory.bundle_budget_mib as usize).saturating_mul(MIB);
        if resident > budget {
            return Err(StepError::permanent(
                "budget",
                "bundles and verdict directories exceed the bundle budget",
            ));
        }
        if overlays > (cfg.memory.overlay_budget_mib as usize).saturating_mul(MIB) {
            return Err(StepError::permanent(
                "budget",
                format!(
                    "overlays would take {} MiB, over overlay_budget_mib {}",
                    overlays.div_ceil(MIB),
                    cfg.memory.overlay_budget_mib
                ),
            ));
        }
        verdicts::DirectoryRoom::check_retired(
            self.retired_directory_bytes(running_bytes),
            budget.saturating_sub(resident).saturating_sub(layers),
        )
    }

    fn retired_directory_bytes(&self, running_bytes: usize) -> usize {
        self.directories
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retired_bytes(running_bytes)
    }

    /// Swaps a prepared set in: attached at once to its provider's client when one exists (no
    /// query sees the new set behind an older RAM entry), recorded, and logged `activated`.
    /// Returns the change for a provider without a client yet ([`Self::attach_sets`]).
    async fn commit_set(&self, edge: &Edge, x: PreparedSet) -> Option<(String, verdicts::SetChange)> {
        self.directories
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .track(x.active.set.weak_directory());
        self.published_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .track(&x.active.set);
        let mut change = Some(x.change);
        if let Some(client) = edge.dns.lookups.get(&x.provider)
            && let Some(c) = change.take()
        {
            verdicts::attach(client, &x.active, c, Arc::clone(&self.pages)).await;
            self.attached
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(x.provider.clone(), Arc::clone(&x.active.head));
        }
        self.sets.rcu(|m| {
            let mut m = HashMap::clone(m);
            m.insert(x.provider.clone(), Arc::clone(&x.active));
            m
        });
        {
            let mut r = self.lock_record();
            let e = r.sets.entry(x.provider.clone()).or_default();
            if e.active != x.head {
                if !e.active.is_empty() {
                    e.previous = Some(std::mem::take(&mut e.active));
                }
                e.active = x.head.clone();
            }
        }
        self.persist(edge);
        Self::set_event(
            edge,
            event_kind::ACTIVATED,
            &x.provider,
            &x.head,
            Some("set"),
            None,
        );
        Self::set_event(edge, event_kind::ACTIVATED, &x.provider, &x.head, None, None);
        change.map(|c| (x.provider, c))
    }

    /// Attaches active sets to the lookup clients that don't have them (new providers).
    async fn attach_sets(&self, edge: &Edge, changes: Vec<(String, verdicts::SetChange)>) {
        let sets = self.sets.load_full();
        let mut changes: HashMap<String, verdicts::SetChange> = changes.into_iter().collect();
        for id in edge.dns.lookups.ids() {
            let Some(active) = sets.get(&id) else { continue };
            let attached = self
                .attached
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&id)
                .cloned();
            if attached.as_deref() == Some(&*active.head) {
                continue;
            }
            let Some(client) = edge.dns.lookups.get(&id) else {
                continue;
            };
            let change = changes.remove(&id).unwrap_or(verdicts::SetChange::Base);
            verdicts::attach(client, active, change, Arc::clone(&self.pages)).await;
            self.attached
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.clone(), Arc::clone(&active.head));
        }
    }

    /// Drops the verdict sets of providers the config no longer names.
    fn drop_unnamed_sets(&self, edge: &Edge, cfg: &Desired) {
        let gone: Vec<String> = self
            .sets
            .load()
            .keys()
            .filter(|p| !cfg.verdict_sets.contains_key(*p))
            .cloned()
            .collect();
        self.drop_sets(edge, &gone);
    }

    /// Unloads the verdict sets of `gone`: lookups skip them, and their page files are forgotten,
    /// but a set's that a snapshot or a read still holds (#153 §3.6): a query that took the set
    /// reads it to the end. That one stays registered, and on disk, until the garbage collection
    /// after the last holder lets go ([`Self::gc`]), and isn't forgotten if the provider's set
    /// back by then reads it.
    fn drop_sets(&self, edge: &Edge, gone: &[String]) {
        if gone.is_empty() {
            return;
        }
        self.sets.rcu(|m| {
            let mut m = HashMap::clone(m);
            for p in gone {
                m.remove(p);
            }
            m
        });
        let mut att = self.attached.lock().unwrap_or_else(|p| p.into_inner());
        for p in gone {
            att.remove(p);
            if let Some(c) = edge.dns.lookups.get(p) {
                c.set_verdict_set(None);
            }
        }
        drop(att);
        self.refresh_versions(edge);
        // Published without them: what holds one of their sets now is a snapshot or a read.
        let held: HashSet<Arc<str>> = self.held_set_files().into_iter().map(|(_, b)| b).collect();
        for p in gone {
            self.pages
                .forget_owner(&Owner::Provider(p.as_str().into()), &|id| held.contains(id));
        }
    }

    /// The base page files of the verdict sets still held, each with its provider
    /// ([`verdicts::PublishedSets`]).
    fn held_set_files(&self) -> Vec<(Arc<str>, Arc<str>)> {
        self.published_sets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .held_files()
    }

    /// Unloads every verdict set (no usable SSD): lookups skip them (edge.md §10).
    fn unload_sets(&self, edge: &Edge) {
        let had = !self.sets.load().is_empty();
        self.sets.store(Arc::new(HashMap::new()));
        let mut att = self.attached.lock().unwrap_or_else(|p| p.into_inner());
        for p in att.keys() {
            if let Some(c) = edge.dns.lookups.get(p) {
                c.set_verdict_set(None);
            }
        }
        att.clear();
        drop(att);
        if had {
            self.refresh_versions(edge);
        }
    }

    // ------------------------------------------------------------------------------------------
    // Following the SSD (edge-unifi.md §1)

    /// Loads or unloads cold parts and verdict sets for where they can live now, moves the files
    /// between the SSD and the eMMC copy, and republishes `versions`.
    pub async fn follow_locations(&self, edge: &Edge) {
        let _g = self.lock.lock().await;
        let cold_ok = store::cold_root(edge).is_some();
        let Some(cfg) = edge.active().config.clone() else {
            return;
        };
        // Names only: each bundle is read fresh and let go before `fit`, which may wait for a
        // bundle it unloads to be freed (bundles.md §6); a held one would never be.
        let mut todo: Vec<Arc<str>> = {
            let ab = edge.active().bundles.clone();
            ab.bundles
                .iter()
                .filter(|(_, b)| {
                    matches!(
                        (cold_ok, b.cold()),
                        (true, Cold::NotLoaded) | (false, Cold::Loaded(_))
                    )
                })
                .map(|(k, _)| Arc::clone(k))
                .collect()
        };
        // While a journal is pending only it publishes bundles and writes `complete` (#153
        // §3.7): a cold part whose storage went away fails open meanwhile; verdict sets go on.
        if !todo.is_empty() && self.defer_to_journal() {
            todo.clear();
        }
        for k in &todo {
            let Some(b) = edge.active().bundles.get(k).cloned() else {
                continue;
            };
            let not_loaded = matches!(b.cold(), Cold::NotLoaded);
            match (cold_ok, not_loaded) {
                (true, true) => {
                    let head_id = b.head().to_owned();
                    let head = match self.head_info(edge, k, &head_id).await {
                        Ok(h) => h,
                        Err(e) => {
                            self.follow_result("bundle", k, Some(e.to_string()));
                            continue;
                        }
                    };
                    if !head.head.has_cold() {
                        continue;
                    }
                    // Admitted through the planner: the cold part as one step (#153 §5.4).
                    let step = self
                        .plan_bundle(edge, &cfg, Some(&b), &head, true)
                        .steps
                        .into_iter()
                        .find(|s| s.kind == plan::StepKind::ColdWhole);
                    let allowance = match step.map(|s| self.step_allowance(edge, &cfg, k, &s)) {
                        Some(Ok(a)) => a,
                        Some(Err(e)) => {
                            tracing::info!("bundle {k}: cold part not loaded yet: {e}");
                            self.follow_result("bundle", k, Some(e.to_string()));
                            continue;
                        }
                        None => continue,
                    };
                    let loader = Loader {
                        edge,
                        mgr: self,
                        bundle: k,
                        head: &head,
                        caps: store::Caps::of(&cfg.memory),
                        allowance,
                    };
                    match loader.cold_part().await {
                        Ok(c) => {
                            let nb = b.with_cold(c);
                            drop(b);
                            if let Err(e) = self.fit(edge, &cfg, k, &nb, true).await {
                                tracing::warn!("bundle {k}: cold part not loaded: {e}");
                                self.follow_result("bundle", k, Some(e.to_string()));
                                continue;
                            }
                            self.follow_result("bundle", k, None);
                            self.publish(edge, k, &nb);
                            for r in &head.head.cold_shards {
                                Self::bundle_event(
                                    edge,
                                    event_kind::ACTIVATED,
                                    k,
                                    &head_id,
                                    Some(format!("cold_shards/{}", r.shard).as_str()),
                                    None,
                                );
                            }
                            if is_complete(&nb, &head.head, &head.id, true) {
                                self.lock_record().complete_head(k);
                            }
                        }
                        Err(e) => {
                            tracing::info!("bundle {k}: cold part not loaded yet: {e}");
                            self.follow_result("bundle", k, Some(e.to_string()));
                        }
                    }
                }
                (false, false) => {
                    let nb = b.with_cold(Cold::NotLoaded);
                    drop(b);
                    // The cold phase's older half goes with the cold part (it leaked here).
                    self.cold_base
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&**k);
                    self.publish(edge, k, &nb);
                }
                _ => {}
            }
        }
        if cold_ok {
            let wanted = self.wanted_sets.load_full();
            let mut changes = Vec::new();
            // The running config's sets (never a newer head a failed config loaded: those are
            // swapped in only with their config).
            for (p, h) in wanted.iter() {
                match self.prepare_set(edge, &cfg, p, h, true, &[]).await {
                    Ok(Some(x)) => {
                        self.follow_result("verdict_set", p, None);
                        changes.extend(self.commit_set(edge, x).await)
                    }
                    Ok(None) => self.follow_result("verdict_set", p, None),
                    Err(e) => {
                        tracing::info!("verdict set {p}: not loaded yet: {e}");
                        self.follow_result("verdict_set", p, Some(e.to_string()));
                    }
                }
            }
            self.attach_sets(edge, changes).await;
            let journal_empty = self.lock_journal().entries.is_empty();
            let no_pending_revert = self
                .revert_pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_none();
            let detached_now_empty = {
                let sets = self.sets.load();
                let mut ds = self.detached_sets.lock().unwrap_or_else(|p| p.into_inner());
                ds.retain(|p| {
                    wanted
                        .get(p)
                        .is_some_and(|h| sets.get(p).is_none_or(|s| *s.head != **h))
                });
                ds.is_empty()
            };
            let restored_attempt = if detached_now_empty && no_pending_revert && journal_empty {
                self.detached_revert
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
            } else {
                None
            };
            if let Some(ctx) = restored_attempt {
                self.swap_inner(edge, SwapAttempt::Clear, None, |_| {});
                let object = edge.active().object_id.clone().unwrap_or_default();
                let target = ctx.target_object.clone();
                self.emit_reverted(edge, &object, &target, Some(ctx));
            } else {
                self.refresh_versions(edge);
            }
        } else {
            self.unload_sets(edge);
        }
        // Failures of parts the running object no longer names are forgotten; what is still
        // not loaded is republished with the reasons this round found.
        {
            let active = edge.active();
            let wanted = self.wanted_sets.load();
            self.follow_failed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|(kind, id), _| match *kind {
                    "bundle" => active.bundles.get(id).is_some(),
                    _ => wanted.contains_key(id),
                });
            if let Some(v) = &active.versions {
                self.publish_not_loaded(edge, v);
            }
        }
        self.move_files(edge).await;
    }

    /// When the SSD passes: writes there every hot file a restart may need that it lacks (from
    /// the eMMC copy or core), syncs each, then the record (merged with the record already there,
    /// so stored configs' maps survive), and only once all of that succeeded deletes the eMMC
    /// copy. When it fails past the start window and the copy isn't filled yet: fills the eMMC
    /// copy with those files and a record (edge-unifi.md §1 "Bundles"). Any failure stops there,
    /// keeps what exists, and leaves the move pending for the next follower round. Once a move
    /// completed, a round with no copy to move does nothing.
    async fn move_files(&self, edge: &Edge) {
        if edge.storage.ssd.is_none() {
            self.placement_pending.store(false, Relaxed);
            self.emmc_cleanup_pending.store(false, Relaxed);
            return;
        }
        let emmc = edge.layout.bundles_dir();
        let emmc_record = emmc.join("active.json");
        let has_copy = match tokio::fs::try_exists(&emmc_record).await {
            Ok(exists) => exists,
            Err(e) => {
                tracing::warn!(
                    "checking {}: {}; leaving bundle placement pending",
                    emmc_record.display(),
                    crate::diag::cap(e)
                );
                edge.storage.recheck();
                self.placement_pending.store(true, Relaxed);
                return;
            }
        };
        let done = match edge.storage.bundles_location() {
            // With no copy, the files fetched while they were in memory only, and the record in
            // memory, go there too.
            crate::storage::BundlesLocation::Ssd(dir) if dir != emmc => {
                // A later failure fills a new copy.
                self.emmc_filled.store(false, Relaxed);
                let need_cleanup = has_copy || self.emmc_cleanup_pending.load(Relaxed);
                if !need_cleanup && self.placed_complete(&dir) {
                    true
                } else if self.place_hot_files(edge, &dir).await.is_ok() {
                    let r = {
                        let mut r = self.lock_record().clone();
                        if let Some(there) = Record::load(&dir) {
                            merge_configs(&mut r, there);
                        }
                        r
                    };
                    match save_if_changed(&r, &dir) {
                        Ok(()) => {
                            *self.lock_record() = r;
                            let removed = if need_cleanup {
                                match tokio::fs::remove_dir_all(&emmc).await {
                                    Ok(()) => {
                                        self.emmc_cleanup_pending.store(false, Relaxed);
                                        edge.storage.recount();
                                        true
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                        self.emmc_cleanup_pending.store(false, Relaxed);
                                        edge.storage.recount();
                                        true
                                    }
                                    Err(e) => {
                                        self.emmc_cleanup_pending.store(true, Relaxed);
                                        tracing::warn!(
                                            "removing {}: {}; leaving bundle placement pending",
                                            emmc.display(),
                                            crate::diag::cap(e)
                                        );
                                        edge.storage.recheck();
                                        false
                                    }
                                }
                            } else {
                                true
                            };
                            if removed {
                                self.placed_lock().complete = true;
                            }
                            removed
                        }
                        Err(e) => {
                            tracing::warn!("writing {}/active.json: {}", dir.display(), crate::diag::cap(e));
                            edge.storage.recheck();
                            false
                        }
                    }
                } else {
                    false
                }
            }
            crate::storage::BundlesLocation::DataDir(dir) => {
                self.forget_placed();
                if self.emmc_filled.load(Relaxed) {
                    true
                } else if self.place_hot_files(edge, &dir).await.is_ok() {
                    let r = self.lock_record().clone();
                    match save_if_changed(&r, &dir) {
                        Ok(()) => {
                            self.emmc_filled.store(true, Relaxed);
                            true
                        }
                        Err(e) => {
                            tracing::warn!("writing {}/active.json: {}", dir.display(), crate::diag::cap(e));
                            false
                        }
                    }
                } else {
                    false
                }
            }
            _ => {
                self.forget_placed();
                true
            }
        };
        self.placement_pending.store(!done, Relaxed);
    }

    fn placed_lock(&self) -> std::sync::MutexGuard<'_, Placed> {
        self.placed.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether a move to `dir` completed this run.
    fn placed_complete(&self, dir: &Path) -> bool {
        let p = self.placed_lock();
        p.complete && p.root.as_deref() == Some(dir)
    }

    /// Whether a failed recursive removal of the eMMC copy is still queued for retry (tests).
    #[doc(hidden)]
    pub fn emmc_cleanup_pending(&self) -> bool {
        self.emmc_cleanup_pending.load(Relaxed)
    }

    /// The hot files left the SSD's care (it failed, or files went to memory only): the next
    /// move checks everything again.
    fn forget_placed(&self) {
        *self.placed_lock() = Placed::default();
    }

    /// The heads whose hot files go with a move, and whether a restart needs them (edge.md §3;
    /// edge-unifi.md §1). Needed: each head the running config serves (what a start from disk
    /// loads, even while a newer config has moved a bundle on). Also, when they can be had: every
    /// other recorded head (active, which a start falls back to when the stored head loads from
    /// neither the store nor core; previous and held, #153 §3.7) and each bundle's head in
    /// memory.
    fn heads_to_keep(&self, edge: &Edge) -> Vec<(String, String, bool)> {
        let mut out: Vec<(String, String, bool)> = Vec::new();
        let mut add = |b: &str, h: &str, need: bool| {
            if h.is_empty() {
                return;
            }
            match out.iter_mut().find(|(x, y, _)| x == b && y == h) {
                Some(e) => e.2 |= need,
                None => out.push((b.to_owned(), h.to_owned(), need)),
            }
        };
        let running = edge.active().config.clone();
        let r = self.lock_record();
        if let Some(c) = &running {
            for (b, h) in &c.bundles {
                add(b, h, true);
            }
        }
        for (b, e) in &r.heads {
            for h in e.heads() {
                add(b, h, false);
            }
        }
        drop(r);
        for (k, b) in &edge.active().bundles.bundles {
            add(k, b.head(), false);
        }
        out
    }

    /// Puts into `dir` every hot file of [`Self::heads_to_keep`] (from a local copy that
    /// verifies, or core), each written tmp → fsync → rename; stops at the first failure for a
    /// head a restart needs, and skips a head it doesn't need whose files can't be had. Files
    /// already placed this run aren't hashed again.
    async fn place_hot_files(&self, edge: &Edge, dir: &Path) -> Result<(), StepError> {
        {
            let mut p = self.placed_lock();
            if p.root.as_deref() != Some(dir) || p.files.len() > MAX_PLACED {
                *p = Placed {
                    root: Some(dir.to_path_buf()),
                    ..Placed::default()
                };
            }
            p.complete = false;
        }
        let read = store::hot_read_roots(edge);
        let caps = edge
            .active()
            .config
            .as_ref()
            .map(|c| store::Caps::of(&c.memory))
            .unwrap_or(store::Caps::of(&Default::default()));
        for (k, hid, need) in self.heads_to_keep(edge) {
            match self.place_head(edge, dir, &read, caps, &k, &hid).await {
                Ok(()) => {}
                Err(e) if need => return Err(e),
                Err(e) => tracing::debug!("bundle {k} head {}: not moved ({e})", short(&hid)),
            }
        }
        Ok(())
    }

    /// Places every hot file of head `hid` of bundle `k` into `dir`.
    async fn place_head(
        &self,
        edge: &Edge,
        dir: &Path,
        read: &[PathBuf],
        caps: store::Caps,
        k: &str,
        hid: &str,
    ) -> Result<(), StepError> {
        let head = self.head_info(edge, k, hid).await?;
        let blob = |id: &str| store::blob_path(dir, store::Tree::Hot, k, id);
        self.place_once(
            edge,
            read,
            &store::head_path(dir, k, hid),
            hid,
            &picket_api::edge_api::keys::bundle_head(k, hid),
            store::MAX_HEAD,
            true,
        )
        .await?;
        // Hot shard bases: the manifest, then the files it lists, then the deltas.
        for s in &head.head.shards {
            self.place_once(
                edge,
                read,
                &blob(&s.base),
                &s.base,
                &store::blob_key(&s.base),
                store::MAX_MANIFEST,
                false,
            )
            .await?;
            let m = crate::fsutil::read_nofollow_bounded(&blob(&s.base), store::MAX_MANIFEST)
                .ok()
                .and_then(|m| picket_bundle::head::Manifest::from_bytes(&m).ok())
                .ok_or_else(|| {
                    StepError::retry("verify", format!("{k}: shard manifest {}", short(&s.base)))
                })?;
            for f in m.files.values() {
                self.place_once(
                    edge,
                    read,
                    &blob(&f.blake3),
                    &f.blake3,
                    &store::blob_key(&f.blake3),
                    f.size.clamp(1, caps.file),
                    false,
                )
                .await?;
            }
            for d in &s.deltas {
                self.place_once(
                    edge,
                    read,
                    &blob(&d.blake3),
                    &d.blake3,
                    &store::blob_key(&d.blake3),
                    d.size.clamp(1, caps.delta),
                    false,
                )
                .await?;
            }
        }
        for s in &head.head.ip_shards {
            self.place_once(
                edge,
                read,
                &blob(&s.base),
                &s.base,
                &store::blob_key(&s.base),
                caps.file,
                false,
            )
            .await?;
            for d in &s.deltas {
                self.place_once(
                    edge,
                    read,
                    &blob(&d.blake3),
                    &d.blake3,
                    &store::blob_key(&d.blake3),
                    d.size.clamp(1, caps.delta),
                    false,
                )
                .await?;
            }
        }
        for name in [PATTERNS, RICH] {
            if let Some(id) = head.head.segment(name) {
                self.place_once(edge, read, &blob(id), id, &store::blob_key(id), caps.file, false)
                    .await?;
            }
        }
        // overrides.bin, which a later activation's layer may need (#153 §3.8, §5.4): best
        // effort, as when an activation keeps it. Nothing serving the head reads it, and an
        // activation that needs it and can't have it attaches no layer.
        if let Some(o) = &head.head.overrides
            && let Err(e) = self
                .place_once(
                    edge,
                    read,
                    &blob(&o.blob),
                    &o.blob,
                    &store::blob_key(&o.blob),
                    o.size.clamp(1, caps.file),
                    false,
                )
                .await
        {
            tracing::warn!(
                "bundle {k} head {}: {} not placed: {e}",
                short(hid),
                picket_bundle::overrides::OVERRIDES
            );
        }
        Ok(())
    }

    /// [`store::place`], skipped for a file placed (and verified) earlier this run.
    #[expect(
        clippy::too_many_arguments,
        reason = "one placement: its sources, destination and size limit"
    )]
    async fn place_once(
        &self,
        edge: &Edge,
        read: &[PathBuf],
        dest: &Path,
        id: &str,
        key: &str,
        max: u64,
        is_head: bool,
    ) -> Result<(), StepError> {
        if self.placed_lock().files.contains(dest) {
            return Ok(());
        }
        store::place(edge, read, dest, id, key, max, is_head).await?;
        self.placed_lock().files.insert(dest.to_path_buf());
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // Garbage

    /// Deletes files no head a bundle or verdict set keeps uses (a bundle's: active, previous,
    /// held, and those the published bundle holds, #153 §3.7), keeping every page file an
    /// active cold part (a union's retained version's included) or verdict set still reads
    /// (edge.md §2), a replaced or dropped set's while a snapshot holds it (#153 §3.6).
    async fn gc(&self, edge: &Edge) {
        // It may delete a file a later head names again: placed files are checked again.
        self.placed_lock().files.clear();
        let r = self.lock_record().clone();
        let ab = edge.active().bundles.clone();
        let mut in_use: HashSet<String> = HashSet::new();
        let mut kept: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (bundle, h) in &r.heads {
            kept.insert(bundle.clone(), h.heads().into_iter().cloned().collect());
        }
        for (k, b) in &ab.bundles {
            for v in std::iter::once(&**b).chain(b.previous().map(|p| &**p)) {
                cold_files(v, &mut in_use);
                overrides_files(v, &mut in_use);
            }
            let heads = kept.entry(k.to_string()).or_default();
            for h in serving_heads(b) {
                if !heads.iter().any(|x| **x == *h) {
                    heads.push(h.to_string());
                }
            }
        }
        for s in self.sets.load().values() {
            in_use.insert(s.set.base_id().to_owned());
            in_use.insert(s.set.index_id().to_owned());
        }
        let mut hot_roots: Vec<PathBuf> = store::hot_read_roots(edge);
        if let Some(w) = store::hot_write_root(edge)
            && !hot_roots.contains(&w)
        {
            hot_roots.push(w);
        }
        let cold_root = store::cold_root(edge);
        let vroot = store::verdicts_root(edge);
        let mut keep_hot: HashMap<String, HashSet<String>> = HashMap::new();
        let mut keep_cold: HashMap<String, HashSet<String>> = HashMap::new();
        let mut keep_heads: HashMap<String, HashSet<String>> = HashMap::new();
        for (bundle, heads) in &kept {
            for hid in heads {
                keep_heads.entry(bundle.clone()).or_default().insert(hid.clone());
                // A head's files: from the parsed head when held, else from its file on disk.
                let parsed = match self.cached_head(hid) {
                    Some(x) => Some(x.head.clone()),
                    None => hot_roots.iter().find_map(|root| {
                        crate::fsutil::read_nofollow_bounded(
                            &store::head_path(root, bundle, hid),
                            store::MAX_HEAD,
                        )
                        .ok()
                        .and_then(|b| Head::from_bytes(&b).ok())
                    }),
                };
                let Some(head) = parsed else {
                    // Can't tell what it uses: keep this bundle's files.
                    keep_hot.entry(bundle.clone()).or_default().insert("*".into());
                    keep_cold.entry(bundle.clone()).or_default().insert("*".into());
                    continue;
                };
                let mut ids = Vec::new();
                hot_files(&head, &mut ids, |base| {
                    hot_roots.iter().find_map(|root| {
                        crate::fsutil::read_nofollow_bounded(
                            &store::blob_path(root, store::Tree::Hot, bundle, base),
                            store::MAX_MANIFEST,
                        )
                        .ok()
                    })
                });
                keep_hot.entry(bundle.clone()).or_default().extend(ids);
                let mut cids = Vec::new();
                cold_files_of(&head, &mut cids, |base| {
                    cold_root.as_ref().and_then(|root| {
                        crate::fsutil::read_nofollow_bounded(
                            &store::blob_path(root, store::Tree::Cold, bundle, base),
                            store::MAX_MANIFEST,
                        )
                        .ok()
                    })
                });
                keep_cold.entry(bundle.clone()).or_default().extend(cids);
            }
        }
        let mut keep_vheads: HashMap<String, HashSet<String>> = HashMap::new();
        let mut keep_vblobs: HashMap<String, HashSet<String>> = HashMap::new();
        if let Some(vr) = &vroot {
            for (p, s) in &r.sets {
                for hid in std::iter::once(&s.active).chain(s.previous.iter()) {
                    keep_vheads.entry(p.clone()).or_default().insert(hid.clone());
                    let parsed =
                        crate::fsutil::read_nofollow_bounded(&store::head_path(vr, p, hid), store::MAX_HEAD)
                            .ok()
                            .and_then(|b| picket_bundle::verdict::VerdictHead::from_bytes(&b).ok());
                    match parsed {
                        Some(h) => {
                            let e = keep_vblobs.entry(p.clone()).or_default();
                            e.insert(h.base.clone());
                            e.insert(h.manifest.base_idx.blake3.clone());
                            e.extend(h.deltas.iter().map(|d| d.blake3.clone()));
                        }
                        None => {
                            keep_vblobs.entry(p.clone()).or_default().insert("*".into());
                        }
                    }
                }
            }
        }
        // A set a snapshot or a read still holds keeps its page file, a replaced or dropped one's
        // too (#153 §3.6): it is collected once the last holder lets go.
        for (p, b) in self.held_set_files() {
            in_use.insert(b.to_string());
            keep_vblobs
                .entry(p.to_string())
                .or_default()
                .insert(b.to_string());
        }
        let in_use = Arc::new(in_use);
        // Unregistered before any file goes: a query still holding a bundle that was replaced
        // would otherwise find its page file gone and ask for it to be fetched again. A read of
        // an unregistered file fails as "not held", which asks for nothing.
        self.pages.retain(&|id| in_use.contains(id));
        let edge_disk = Arc::clone(&edge.storage);
        let ssd_root = edge.storage.ssd.as_ref().map(|s| s.root.clone());
        #[expect(clippy::let_underscore_must_use, reason = "best-effort background task")]
        let _ = tokio::task::spawn_blocking(move || {
            let sweep = |root: &Path,
                         sub: &str,
                         keep: &HashMap<String, HashSet<String>>,
                         heads: bool,
                         drop_unknown: bool| {
                let Ok(rd) = std::fs::read_dir(root) else { return };
                for e in rd.flatten() {
                    let Some(scope) = e.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if scope == "active.json" || !std::fs::metadata(e.path()).is_ok_and(|m| m.is_dir()) {
                        continue;
                    }
                    let Some(k) = keep.get(&scope) else {
                        if drop_unknown {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort filesystem cleanup"
                            )]
                            let _ = std::fs::remove_dir_all(e.path().join(sub));
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort filesystem cleanup"
                            )]
                            let _ = std::fs::remove_dir(e.path());
                        }
                        continue;
                    };
                    if k.contains("*") {
                        continue;
                    }
                    let Ok(files) = std::fs::read_dir(e.path().join(sub)) else {
                        continue;
                    };
                    for f in files.flatten() {
                        let Some(name) = f.file_name().to_str().map(str::to_owned) else {
                            continue;
                        };
                        let id = if heads {
                            name.strip_suffix(".json").unwrap_or(&name).to_owned()
                        } else {
                            name.clone()
                        };
                        if !k.contains(&id) && !in_use.contains(&id) {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort filesystem cleanup"
                            )]
                            let _ = std::fs::remove_file(f.path());
                        }
                    }
                }
            };
            for root in &hot_roots {
                sweep(root, "heads", &keep_heads, true, true);
                sweep(root, "blobs", &keep_hot, false, true);
            }
            if let Some(c) = &cold_root {
                sweep(c, "cold", &keep_cold, false, true);
            }
            if let Some(v) = &vroot {
                sweep(v, "heads", &keep_vheads, true, true);
                sweep(v, "blobs", &keep_vblobs, false, true);
            }
            let _ = ssd_root;
            edge_disk.recount();
        })
        .await;
    }

    // ------------------------------------------------------------------------------------------
    // Background tasks

    /// Refetches page files that failed their checks or are gone from the disk, one at a time,
    /// logging each `page_file_refetched` (bundles.md §4; #120).
    pub async fn run_refetch(self: Arc<Self>, edge: Arc<Edge>) -> anyhow::Result<()> {
        let Some(mut rx) = self.refetch_rx.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            // Restarted by the supervisor after a panic: requests now go nowhere until restart;
            // reads keep failing open meanwhile.
            std::future::pending::<()>().await;
            return Ok(());
        };
        // Files fetched again this run. A file is named by its BLAKE3, so a refetched file has the
        // same bytes as core's: one that fails its page checks again, however long after, is a
        // hard failure (bundles.md §4 "Reading"), logged with `still_bad`. It isn't fetched again
        // while the file on disk still matches its BLAKE3 (the same bytes would come back),
        // checked after a backoff (doubling); one changed on disk since is fetched again.
        let mut again: HashMap<String, Refetch> = HashMap::new();
        while let Some(id) = rx.recv().await {
            if let Some(delay) = self.refetch_one(&edge, &id, &mut again).await
                && self.refetch.reserve_retry(&id)
            {
                let queue = Arc::clone(&self.refetch);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    queue.retry(id).await;
                });
            } else {
                // Storage deferrals and overflow retries can be requested by a later read.
                self.refetch.done(&id);
            }
        }
        Ok(())
    }

    /// The directory of page file `id` is gone while the storage passes its checks (#120): the
    /// owner's cold part (a bundle's, or a provider's verdict set) is unloaded, and the follower
    /// loads it again through the placement that made the directory in the first place, on
    /// storage it has checked, fetching what is missing.
    async fn unload_for_placement(&self, edge: &Edge, owner: &Owner, id: &str) {
        let _g = self.lock.lock().await;
        self.verified.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
        match owner {
            // Left alone while a journal is pending (#153 §3.7): its reads fail open meanwhile.
            Owner::Bundle(_) if self.defer_to_journal() => {}
            Owner::Bundle(k) => {
                let Some(b) = edge.active().bundles.get(k).cloned() else {
                    return;
                };
                if matches!(b.cold(), Cold::Loaded(_)) {
                    let nb = b.with_cold(Cold::NotLoaded);
                    drop(b);
                    self.cold_base
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&**k);
                    self.publish(edge, k, &nb);
                }
            }
            Owner::Provider(p) => {
                self.drop_sets(edge, &[p.to_string()]);
                // Its directory is gone from the disk: a held set's reads fail as not held, which
                // asks for nothing (the placement fetches what is missing).
                self.pages.forget_owner(owner, &|_| false);
            }
        }
        self.follow_now.notify_one();
    }

    /// Handles one refetch request. Returns a delay when the fetch failed and is to be asked for
    /// again after it.
    async fn refetch_one(
        &self,
        edge: &Arc<Edge>,
        id: &str,
        again: &mut HashMap<String, Refetch>,
    ) -> Option<Duration> {
        let (first, most) = self.tuning.refetch_backoff;
        let seen = match again.get(id).copied() {
            Some(Refetch::Intact { until, .. } | Refetch::Deferred { until, .. })
                if Instant::now() < until =>
            {
                return None;
            }
            other => other,
        };
        let install = self.pages.lock_install(id).await;
        let Some(f) = self.pages.get(id) else {
            again.remove(id);
            return None;
        };
        let (k, v) = match &f.owner {
            Owner::Bundle(b) => ("bundle", b.to_string()),
            Owner::Provider(p) => ("provider", p.to_string()),
        };
        // What is on disk now: intact (its BLAKE3), absent or shorter than it was, or other
        // bytes. A file that is too short is never hashed: it is fetched again whatever it holds.
        let (path, want, size) = (f.path.clone(), id.to_owned(), f.size);
        use store::PageFileState;
        let Ok(local) =
            tokio::task::spawn_blocking(move || store::page_file_state(&path, &want, Some(size))).await
        else {
            return None;
        };
        let missing = matches!(local, PageFileState::Missing | PageFileState::Short);
        if local == PageFileState::Intact {
            // The file is the one core names, so it is never deleted (#120): fetching it again
            // would bring the same bytes. Either the read that failed wasn't the file's fault (a
            // drive that went away for a moment and is back), or the file is bad as core serves
            // it. Failing reads that go on say which: the second look, or the first after a
            // refetch, logs `still_bad`, once per episode.
            let (next, tell, told) = match seen {
                Some(Refetch::Done { next }) => (next, true, true),
                Some(Refetch::Intact { next, told, .. }) => (next, !told, true),
                Some(Refetch::Deferred { .. }) | None => (first, false, false),
            };
            if tell {
                tracing::warn!(
                    "page file {} keeps failing its checks though it is the file core names; not \
                     fetched again while it is unchanged",
                    short(id)
                );
                let mut ff = fields(&[(k, v.into())]);
                ff.insert("still_bad".into(), true.into());
                edge.logs.event(event_kind::PAGE_FILE_REFETCHED, ff);
            } else if !told {
                tracing::info!(
                    "page file {} was reported unreadable but is the file core names; left as it is",
                    short(id)
                );
            }
            if again.len() >= pages::MAX_FILES {
                again.clear();
            }
            again.insert(
                id.to_owned(),
                Refetch::Intact {
                    until: Instant::now() + next,
                    next: (next * 2).min(most),
                    told,
                },
            );
            return None;
        }
        // Missing, cut short or other bytes: fetched again below. Where it is written must be
        // the storage cold files live on now, checked right before (#120): a drive that went
        // away leaves its mount point on the internal flash, and a refetch must never fill that.
        // No directory is made here either: the file's directory was made when the file was
        // first placed, on storage that had passed its checks.
        let (edge2, path) = (Arc::clone(edge), f.path.clone());
        let (on_storage, directory) = tokio::task::spawn_blocking(move || {
            edge2.storage.check_now();
            (
                edge2
                    .storage
                    .cold_root()
                    .is_some_and(|root| path.starts_with(&root)),
                path.parent()
                    .map(std::fs::metadata)
                    .transpose()
                    .map(|meta| meta.is_some_and(|m| m.is_dir()))
                    .map_err(|e| e.kind()),
            )
        })
        .await
        .unwrap_or((false, Ok(false)));
        if on_storage && directory == Err(std::io::ErrorKind::NotFound) {
            // The storage passes its checks and the file's directory is gone from it (wiped, or
            // a drive replaced): nothing here may make directories, so the owner's cold part is
            // unloaded and the follower places it again the way it was first placed.
            tracing::warn!(
                "page file {}: its directory is gone from storage that passes its checks; the cold \
                 part of {k} {v} is unloaded and placed again",
                short(id)
            );
            // Placement takes the activation lock, whose owner may be waiting for this file.
            drop(install);
            self.unload_for_placement(edge, &f.owner, id).await;
            again.remove(id);
            return None;
        }
        if !on_storage {
            tracing::warn!(
                "page file {} is {}, but its storage isn't usable now; not fetched again until it is",
                short(id),
                if missing { "missing" } else { "bad" }
            );
            Refetch::defer(again, id, first, most, RefetchFailure::Storage);
            return None;
        }
        let report = || {
            let mut ff = fields(&[(k, v.as_str().into())]);
            if missing {
                ff.insert("missing".into(), true.into());
            }
            edge.logs.event(event_kind::PAGE_FILE_REFETCHED, ff);
        };
        if directory != Ok(true) {
            if !matches!(
                seen,
                Some(Refetch::Deferred {
                    cause: RefetchFailure::Directory,
                    ..
                })
            ) {
                tracing::warn!(
                    "page file {}: directory for {k} {v} is inaccessible ({directory:?})",
                    short(id)
                );
                report();
            }
            Refetch::defer(again, id, first, most, RefetchFailure::Directory);
            return None;
        }
        let f = self.pages.begin_refetch(id)?;
        report();
        tracing::warn!(
            "page file {} {}; fetching it again",
            short(id),
            if missing {
                "is missing or cut short"
            } else {
                "could not be verified"
            }
        );
        if matches!(local, PageFileState::Short | PageFileState::Corrupt) {
            store::remove(edge, &f.path);
        }
        self.verified.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
        let out =
            store::refetch_page_file_locked(edge, &f.path, id, (f.size > 0).then_some(f.size), &install)
                .await;
        self.pages.end_refetch(id);
        match out {
            Ok(()) => {
                self.mark_page_verified(id);
                // Another failing read of this file soon means it is bad as core serves it.
                if again.len() >= pages::MAX_FILES {
                    again.clear();
                }
                let next = match again.get(id) {
                    Some(Refetch::Intact { next, .. } | Refetch::Done { next }) => *next,
                    Some(Refetch::Deferred { .. }) | None => first,
                };
                again.insert(id.to_owned(), Refetch::Done { next });
                None
            }
            Err(e) => {
                tracing::warn!("refetching page file {}: {e}", short(id));
                // Remember the per-file delay even when all background retry slots are in use.
                Some(Refetch::defer(again, id, first, most, RefetchFailure::Fetch))
            }
        }
    }

    /// Follows the SSD's state (and re-checks every minute), and retries a start from disk while
    /// no config runs (edge.md §3: with core down and no eMMC copy the edge waits for the SSD).
    pub async fn run_follow(self: Arc<Self>, edge: Arc<Edge>) -> anyhow::Result<()> {
        let mut rx = edge.storage.subscribe();
        let mut last_cold = store::cold_root(&edge).is_some();
        let mut last_loc = edge.storage.bundles_location();
        // A copy to move or fill at start (an eMMC copy left by an SSD failure, say).
        self.placement_pending.store(true, Relaxed);
        loop {
            let wait = if edge.active().config.is_none() {
                self.tuning.start_retry
            } else {
                self.tuning.follow_every
            };
            tokio::select! {
                r = rx.changed() => { if r.is_err() { return Ok(()); } }
                _ = tokio::time::sleep(wait) => {}
                _ = self.follow_now.notified() => {}
            }
            if edge.active().config.is_none() {
                crate::convergence::start_from_disk(&edge).await;
                continue;
            }
            let cold = store::cold_root(&edge).is_some();
            let loc = edge.storage.bundles_location();
            // A cold part or verdict set waiting for the SSD, or loaded without one. The snapshot
            // is let go before `follow_locations` waits for the activation lock: an activation
            // holding it waits for the parts it replaces to be freed (bundles.md §6).
            let pending = {
                let ab = edge.active().bundles.clone();
                ab.bundles.values().any(|b| match b.cold() {
                    Cold::NotLoaded => cold,
                    Cold::Loaded(_) => !cold,
                    Cold::None => false,
                }) || (cold && !self.versions("", &ab).not_loaded.verdict_sets.is_empty())
            } || (!cold && !self.sets.load().is_empty())
                // A move to the SSD or the eMMC copy's fill that didn't complete (edge-unifi.md §1).
                || self.placement_pending.load(Relaxed);
            if cold != last_cold || loc != last_loc || pending {
                self.follow_locations(&edge).await;
                last_cold = cold;
                last_loc = loc;
            }
        }
    }
}

/// Adds the stored configs' maps `there` keeps (the SSD's record) to `r`'s, by recency: `r`'s
/// first (the newer record: memory or the eMMC copy), then `there`'s, newest first, each config
/// once, the oldest dropped past [`record::KEEP_CONFIGS`].
fn merge_configs(r: &mut Record, there: Record) {
    for c in there.configs {
        if r.maps_for(&c.hash).is_none() {
            r.configs.push(c);
        }
    }
    r.configs.truncate(record::KEEP_CONFIGS);
}

/// Writes `r` as `dir`'s `active.json` unless it already holds exactly that.
fn save_if_changed(r: &Record, dir: &Path) -> std::io::Result<()> {
    if Record::load(dir).as_ref() == Some(r) {
        return Ok(());
    }
    r.save(dir)
}

/// A page file fetched again ([`BundleManager::run_refetch`]).
#[derive(Clone, Copy, Debug)]
enum Refetch {
    /// Fetched again (verified: core's bytes); failing again is a hard failure, then a wait of
    /// `next`.
    Done { next: Duration },
    /// The file on disk is the one core names, so fetching it again would bring the same bytes:
    /// not looked at again before `until`, then `next` after another failing read. `told`: the
    /// `still_bad` event of this episode was logged.
    Intact {
        until: Instant,
        next: Duration,
        told: bool,
    },
    /// Its directory or fetch failed. A timer or a read after `until` may try again.
    Deferred {
        until: Instant,
        next: Duration,
        cause: RefetchFailure,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefetchFailure {
    Storage,
    Directory,
    Fetch,
}

impl Refetch {
    fn defer(
        again: &mut HashMap<String, Self>,
        id: &str,
        first: Duration,
        most: Duration,
        cause: RefetchFailure,
    ) -> Duration {
        let delay = match again.get(id) {
            Some(Self::Deferred {
                next,
                cause: previous,
                ..
            }) if *previous == cause => *next,
            _ => first,
        };
        if again.len() >= pages::MAX_FILES && !again.contains_key(id) {
            again.clear();
        }
        again.insert(
            id.to_owned(),
            Self::Deferred {
                until: Instant::now() + delay,
                next: (delay * 2).min(most),
                cause,
            },
        );
        delay
    }
}

/// The hot files a head uses (shard bases with their files, IP bases, deltas, segments,
/// `overrides.bin`).
/// `manifest` reads a hot shard manifest held locally (its listed files are kept too).
fn hot_files(head: &Head, out: &mut Vec<String>, manifest: impl Fn(&str) -> Option<Vec<u8>>) {
    for s in &head.shards {
        out.push(s.base.clone());
        if let Some(m) = manifest(&s.base).and_then(|b| picket_bundle::head::Manifest::from_bytes(&b).ok()) {
            out.extend(m.files.values().map(|f| f.blake3.clone()));
        }
        out.extend(s.deltas.iter().map(|d| d.blake3.clone()));
    }
    for s in &head.ip_shards {
        out.push(s.base.clone());
        out.extend(s.deltas.iter().map(|d| d.blake3.clone()));
    }
    for name in [PATTERNS, RICH] {
        if let Some(id) = head.segment(name) {
            out.push(id.to_owned());
        }
    }
    if let Some(o) = &head.overrides {
        out.push(o.blob.clone());
    }
}

/// The cold files a head uses.
fn cold_files_of(head: &Head, out: &mut Vec<String>, manifest: impl Fn(&str) -> Option<Vec<u8>>) {
    for s in &head.cold_shards {
        out.push(s.base.clone());
        if let Some(m) = manifest(&s.base).and_then(|b| picket_bundle::head::Manifest::from_bytes(&b).ok()) {
            out.extend(m.files.values().map(|f| f.blake3.clone()));
        }
        out.extend(s.deltas.iter().map(|d| d.blake3.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps(h: &str) -> ConfigMaps {
        ConfigMaps {
            hash: h.into(),
            object: h.into(),
            ..ConfigMaps::default()
        }
    }

    #[test]
    fn merged_stored_configs_keep_the_newest() {
        // Memory holds the newest config; the SSD's record its three before it, newest first.
        let mut r = Record {
            configs: vec![maps("new")],
            ..Record::default()
        };
        let there = Record {
            configs: vec![maps("a"), maps("b"), maps("c"), maps("new")],
            ..Record::default()
        };
        merge_configs(&mut r, there);
        let got: Vec<&str> = r.configs.iter().map(|c| c.hash.as_str()).collect();
        let want = ["new", "a", "b", "c"];
        assert_eq!(got, want[..record::KEEP_CONFIGS.min(4)], "by recency");
    }

    fn test_bundle_with_entity(
        name: &str,
        domain: &str,
        entity: Option<&str>,
        cache: &EntityCache,
    ) -> Bundle {
        use picket_bundle::alloc::Allowance;
        use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules};
        use picket_bundle::head::{DOMAINS_BF8, DOMAINS_FST, Manifest, PATTERNS, RICH};
        use picket_bundle::matcher::{Cold, LoadedParts};
        use picket_bundle::reader::{HotBaseBlobs, HotShard, PatternsPart, load_rich_within_cached};
        use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
        use picket_rules::matcher::BundlePurpose;
        use picket_rules::psl::PublicSuffixList;

        let psl_text: String = (0..120).map(|i| format!("tld{i:03}\n")).collect();
        let psl = PublicSuffixList::parse(&psl_text);
        let line = match entity {
            Some(ent) => format!("||{domain}^$denyallow={ent}.*"),
            None => format!("||{domain}^"),
        };
        let cfg = ParseConfig::new(
            Format::Adblock,
            DomainsAs::Subdomains,
            picket_api::time::Timestamp::now(),
        );
        let mut rules = Vec::new();
        parse_lines(line.as_bytes(), &cfg, |e| rules.push(e.rule)).expect("parse rules");
        let compiled = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, Some(&psl)));
        let built = build(&compiled, &BuildOptions::new(name, BundlePurpose::Block)).expect("build");
        let head_id: Arc<str> = built.head_blob.id.as_str().into();
        let allowance = Allowance::unlimited();
        let rich = match built.head.segment(RICH) {
            Some(id) => load_rich_within_cached(id, &built.blobs[id], &allowance, Some(cache)).expect("rich"),
            None => Arc::new(RichSegment::empty()),
        };
        let mut hot = Vec::new();
        for s in &built.head.shards {
            let manifest = built.blobs[&s.base].as_slice();
            let m = Manifest::from_bytes(manifest).expect("manifest");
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
            .expect("hot shard");
            hot.push(Arc::new(shard));
        }
        let pat_id = built.head.segment(PATTERNS).expect("patterns segment");
        let pat_bytes = built.blobs[pat_id].as_slice();
        let patterns = PatternsPart::load_within(
            Arc::clone(&head_id),
            pat_id,
            pat_bytes,
            picket_bundle::patterns::DEFAULT_BUDGET,
            Arc::clone(&rich),
            &allowance,
        )
        .expect("patterns");
        Bundle::assemble(
            &built.head,
            head_id,
            LoadedParts {
                hot,
                cold: Cold::None,
                ip: Vec::new(),
                patterns,
            },
        )
        .expect("bundle")
    }

    #[test]
    fn lingering_reaccounts_shared_entity_trie_after_active_owner_changes() {
        let mgr = BundleManager::new(crate::metrics::Metrics::new(), BundleTuning::default());
        let cache = EntityCache::new();
        let b0 = Arc::new(test_bundle_with_entity("svc", "a.example", Some("corp"), &cache));
        let b1 = test_bundle_with_entity("svc", "b.example", Some("corp"), &cache);
        let b2 = test_bundle_with_entity("svc", "c.example", None, &cache);

        // Sanity: `b0` and `b1` actually share the cached entity trie.
        assert!(
            Bundle::memory_of([&*b0, &b1]) < b0.memory_usage() + b1.memory_usage(),
            "b0 and b1 must share the cached entity trie"
        );
        let shared_trie_bytes = b0.memory_usage() + b1.memory_usage() - Bundle::memory_of([&*b0, &b1]);
        assert!(shared_trie_bytes > 0);

        // Record `b0` as lingering (held by a stuck query).
        let h = Held::of(Arc::downgrade(&b0));
        let weak = h.weak;
        mgr.lingering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Lingering {
                held: Box::new(move || weak.strong_count() > 0),
                collect: h.collect,
            });

        // While active bundle `b1` still holds the shared entity trie, lingering bytes exclude it.
        let mut base_b1 = HashMap::new();
        b1.allocations(&mut base_b1);
        let lingering_with_b1 = mgr.lingering_bytes_beyond(&base_b1);
        assert_eq!(
            lingering_with_b1,
            Bundle::memory_of([&b1, &*b0]).saturating_sub(b1.memory_usage())
        );

        // Once `b1` is replaced by `b2` (which drops the entity trie) while `b0` is still held,
        // lingering bytes immediately include the now-unshared entity trie.
        let mut base_b2 = HashMap::new();
        b2.allocations(&mut base_b2);
        let lingering_with_b2 = mgr.lingering_bytes_beyond(&base_b2);
        assert_eq!(
            lingering_with_b2,
            Bundle::memory_of([&b2, &*b0]).saturating_sub(b2.memory_usage())
        );
        assert!(
            lingering_with_b2 >= lingering_with_b1 + shared_trie_bytes,
            "lingering must re-account shared trie: with_b1={lingering_with_b1}, with_b2={lingering_with_b2}, trie={shared_trie_bytes}"
        );

        // Once the stuck query drops `b0`, lingering drops back to 0.
        drop(b0);
        assert_eq!(mgr.lingering_bytes_beyond(&base_b2), 0);
    }

    #[test]
    fn plan_fit_evictions_deduplicates_shared_entity_tries() {
        let mgr = BundleManager::new(crate::metrics::Metrics::new(), BundleTuning::default());
        let cache = EntityCache::new();
        let kept = test_bundle_with_entity("kept", "kept.example", Some("shared"), &cache);
        let dropped = test_bundle_with_entity("drop", "drop.example", Some("shared"), &cache);

        let union_mem = Bundle::memory_of([&kept, &dropped]);
        let sum_mem = kept.memory_usage() + dropped.memory_usage();
        assert!(union_mem < sum_mem, "kept and dropped must share the entity trie");

        let mut fixed_seen = HashMap::new();
        kept.allocations(&mut fixed_seen);
        let evictable = vec![(Arc::<str>::from("drop"), &dropped)];
        let cfg = Desired::default();

        // At `budget == union_mem`, deduplicated peak fits without evicting `dropped`.
        let (peak, evict) = mgr
            .plan_fit_evictions(&cfg, union_mem, &fixed_seen, &evictable, 0, 0, &[])
            .expect("union fits");
        assert_eq!(peak, union_mem);
        assert!(evict.is_empty());

        // Below `kept.memory_usage()`, evicting `dropped` must NOT subtract the shared trie held
        // by `kept`, so the budget check still refuses rather than falsely believing `kept` fits.
        let too_tight = kept.memory_usage().saturating_sub(1);
        assert!(
            mgr.plan_fit_evictions(&cfg, too_tight, &fixed_seen, &evictable, 0, 0, &[])
                .is_err(),
            "evicting dropped cannot free the shared trie still owned by kept"
        );
    }

    #[test]
    fn plan_outside_keeps_lingering_trie_bytes_shared_only_with_evictable_bundle() {
        let mgr = BundleManager::new(crate::metrics::Metrics::new(), BundleTuning::default());
        let cache = EntityCache::new();
        let lingered = Arc::new(test_bundle_with_entity("old", "old.example", Some("pin"), &cache));
        let evictable = Arc::new(test_bundle_with_entity(
            "evict",
            "ev.example",
            Some("pin"),
            &cache,
        ));
        let retained = Arc::new(test_bundle_with_entity("keep", "keep.example", None, &cache));

        let shared_trie =
            lingered.memory_usage() + evictable.memory_usage() - Bundle::memory_of([&*lingered, &*evictable]);
        assert!(shared_trie > 0);

        let h = Held::of(Arc::downgrade(&lingered));
        let weak = h.weak;
        mgr.lingering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Lingering {
                held: Box::new(move || weak.strong_count() > 0),
                collect: h.collect,
            });

        let mut ab = ActiveBundles::default();
        ab.bundles.insert("evict".into(), Arc::clone(&evictable));
        ab.bundles.insert("keep".into(), Arc::clone(&retained));

        let mut cfg = Desired::default();
        cfg.bundles.insert("keep".into(), "head-keep".into());

        // Because `evict` is not retained by `cfg` or `old`, `plan_outside` must include the
        // reader-pinned trie shared with `evict` in both `outside` and `waitable`.
        let (outside_held, waitable_held) = mgr.plan_outside(&ab, &cfg, None);
        let expected_lingering = Bundle::memory_of([&*retained, &*lingered]) - retained.memory_usage();
        assert_eq!(waitable_held, expected_lingering);
        assert!(outside_held >= waitable_held);

        // Once the reader drops `lingered`, waitable drops to 0.
        drop(lingered);
        let (_outside_freed, waitable_freed) = mgr.plan_outside(&ab, &cfg, None);
        assert_eq!(waitable_freed, 0);
    }
}
