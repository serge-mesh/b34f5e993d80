//! Replay of logged queries against feed entries as they stood (core.md §6, attribution steps 1–3),
//! shared by attribution, trial checks, retro-match and the tiering dry run.
//!
//! - **Published configs** ([`PublishedConfig`]): the profile and client definitions, tags
//!   included, from the record's config version (`versions.config`), never the current ones.
//! - **Versions** ([`VersionInfo`]): a bundle head → its `bundle_versions` row → the member feeds
//!   (as that version took them: `definition_json`) and each one's run. A row or a run that is
//!   gone makes the version [`Unavailable`]: replay never falls back to current entries.
//! - **Parts** ([`BundleAt`]): a domain key is replayed against its shard's head (both heads of a
//!   cold shard logged as `[previous, new]`), an address against its IP shard's head, patterns
//!   against their segment's head; rich rules come with the key or pattern that carries them
//!   (bundles.md §6).
//! - **Candidates** ([`Candidates`]): every rule of every member feed at those runs
//!   (`first_run ≤ run < removed_run`) that can match a value: the keys at each suffix of the
//!   name (whole wire labels, rules.md §3), the address's IP rules (an index probe per prefix
//!   length) and the IP-literal keys of its text, and the patterns whose shortcut and regex hit
//!   the text. Raw feed entries, so rules the compiler dropped (subsumed keys) are found too.
//! - **Caches** ([`ReplayCaches`]): published configs and versions (short-lived, so retention is
//!   seen), each feed run's pattern rows (weighed, [`PATTERN_ROW_BYTES`]), and the candidate LRU
//!   keyed by (the record's `versions`, value, qtype, profile, bundle), which holds candidate
//!   rules only: client conditions and response evidence are evaluated again for every event
//!   (weighed, [`CANDIDATE_BYTES`]). Every compiled pattern regex, whoever matches with it (feed
//!   runs' patterns, candidate matchers, retro-match), is in one cache under one budget
//!   ([`PatternBudget`], [`PATTERN_BUDGET`]: core.md §6 "compiled lazily, LRU-cached …, 32 MB
//!   cap"), least recently used dropped first, each eviction giving its bytes back. An entry that
//!   alone outweighs a cache's bound is never kept.
//! - **Pattern admission** ([`ReplayCaches::admission_cut`]): the patterns a version's compile
//!   left out past the pattern budget match nothing in replay either (bundles.md §2
//!   Determinism).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use picket_api::edge_config::{Client, ForwardZone, Listener, LookupProviderConfig, Manifest, Profile};
use picket_api::logs::{BundleVersion, ColdShardVersion, Versions};
use picket_bundle::hash::KeyHash;
use picket_bundle::head::Head;
use picket_rules::adguard::{MatchTarget, URL_PREFIX, shortcut_present};
use picket_rules::matcher::{PatternRegex, RegexProvider};
use picket_rules::name::OwnedName;
use picket_rules::rule::PatternSpec;
use picket_rules::{BundleMatcher, MatchResult, QueryCtx, Rule, RuleType};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::compiler::source::{OrderKey, Row, View};
use crate::compiler::spec::{self, Member, Runs, Spec};
use crate::config::model::{BundlePurpose, Model, Tier};
use crate::entries::{Entries, EntrySource, HEAD};

/// The memory every compiled pattern regex replay holds may take (core.md §6: "compiled lazily,
/// LRU-cached per feed run, 32 MB cap"), whichever feed run or matcher uses it.
pub const PATTERN_BUDGET: usize = 32 * 1024 * 1024;
/// Patterns one feed run may hold in the cache; a feed run with more is matched without its
/// patterns and the attribution is marked incomplete (the compiler warns past 10k patterns,
/// bundles.md §2).
pub const MAX_PATTERNS_PER_RUN: usize = 100_000;
/// Candidate sets the LRU keeps, and the bytes they may take (rows and matchers, weighed).
pub const CANDIDATE_ENTRIES: usize = 8192;
pub const CANDIDATE_BYTES: usize = 64 * 1024 * 1024;
/// Feed runs whose pattern rows the cache keeps, and the bytes those rows may take (their
/// compiled regexes are in [`PATTERN_BUDGET`]).
pub const PATTERN_RUNS: usize = 4096;
pub const PATTERN_ROW_BYTES: usize = 64 * 1024 * 1024;
/// Published configs and versions kept; re-read after [`META_TTL`] so retention is seen.
const META_ENTRIES: usize = 512;
const META_TTL: Duration = Duration::from_secs(300);
/// Rules one value may gather in one bundle (README §2, Bounded).
pub const MAX_CANDIDATES: usize = 20_000;

/// A small LRU with weights: inserting past `cap` (entries) or `max_weight` evicts the least
/// recently used entries.
pub struct Lru<K, V> {
    map: HashMap<K, (V, u64, usize)>,
    tick: u64,
    cap: usize,
    max_weight: usize,
    weight: usize,
}

impl<K: std::hash::Hash + Eq + Clone, V: Clone> Lru<K, V> {
    pub fn new(cap: usize, max_weight: usize) -> Self {
        Self {
            map: HashMap::new(),
            tick: 0,
            cap: cap.max(1),
            max_weight,
            weight: 0,
        }
    }

    pub fn get(&mut self, k: &K) -> Option<V> {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        self.map.get_mut(k).map(|e| {
            e.1 = t;
            e.0.clone()
        })
    }

    /// Inserts `v` under `k`, evicting the least recently used entries until the cache is within
    /// both bounds. An entry heavier than `max_weight` on its own is refused (and an older value
    /// under `k` dropped): it never fits, and keeping it would hold the cache above its bound
    /// (README §2 Bounded). Returns whether `v` is kept.
    pub fn insert(&mut self, k: K, v: V, weight: usize) -> bool {
        self.tick = self.tick.wrapping_add(1);
        if weight > self.max_weight {
            if let Some(old) = self.map.remove(&k) {
                self.weight = self.weight.saturating_sub(old.2);
            }
            return false;
        }
        if let Some(old) = self.map.insert(k.clone(), (v, self.tick, weight)) {
            self.weight = self.weight.saturating_sub(old.2);
        }
        self.weight = self.weight.saturating_add(weight);
        while self.map.len() > self.cap || self.weight > self.max_weight {
            let Some(oldest) = self
                .map
                .iter()
                .filter(|(key, _)| **key != k)
                .min_by_key(|(_, e)| e.1)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(e) = self.map.remove(&oldest) {
                self.weight = self.weight.saturating_sub(e.2);
            }
        }
        true
    }

    /// The entries with their last use (larger is more recent), in no order.
    pub fn entries(&self) -> impl Iterator<Item = (&K, &V, u64)> {
        self.map.iter().map(|(k, e)| (k, &e.0, e.1))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The summed weight of the entries held.
    pub fn weight(&self) -> usize {
        self.weight
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.weight = 0;
    }
}

// Published configs ---------------------------------------------------------------------------

/// The parts of a published `EdgeConfig` replay reads (core.md §6 "Published configs", #153 §4).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublishedConfig {
    /// The full config id.
    #[serde(skip)]
    pub id: String,
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub forward_zones: BTreeMap<String, ForwardZone>,
    #[serde(default)]
    pub lookup_providers: BTreeMap<String, LookupProviderConfig>,
    /// Bundle heads when populated from a manifest (or a legacy config carrying targets).
    #[serde(default)]
    pub bundles: BTreeMap<String, String>,
    /// Verdict-set heads when populated from a manifest.
    #[serde(default)]
    pub verdict_sets: BTreeMap<String, String>,
    #[serde(default)]
    pub cache: Option<PublishedCache>,
}

/// One published edge revision: its manifest id, config, bundle heads and verdict-set heads
/// (#153 §4).
#[derive(Clone, Debug)]
pub struct PublishedRevision {
    pub object_id: String,
    pub config: PublishedConfig,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublishedCache {
    #[serde(default)]
    pub stale_ttl_s: u32,
}

impl PublishedConfig {
    /// The client entry a record's `device` names (its client name; a MAC names none).
    pub fn client(&self, device: Option<&str>) -> Option<&Client> {
        let d = device?;
        self.clients.iter().find(|c| c.name == d)
    }
}

/// The published config `short` (the record's `versions.config`) of `edge`.
pub fn load_config(c: &Connection, edge: &str, short: &str) -> Result<Option<PublishedConfig>> {
    load_config_inner(c, edge, short, false)
}

/// Loads a published config for `edge`. When `strict` is true, unreadable JSON returns `Ok(None)`
/// instead of substituting [`PublishedConfig::default`] (used by [`load_revision`] so transition
/// replay marks unreadable configs unavailable).
fn load_config_inner(
    c: &Connection,
    edge: &str,
    short: &str,
    strict: bool,
) -> Result<Option<PublishedConfig>> {
    if short.is_empty() || short.len() > 64 || !short.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let short = short.to_ascii_lowercase();
    let row: Option<(String, String)> = c
        .query_row(
            "SELECT config_id, body_json FROM edge_configs
             WHERE config_id >= ?1 AND config_id < ?1 || 'g' AND edge_id = ?2 ORDER BY published_at DESC LIMIT 1",
            params![short, edge],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, body)) = row else { return Ok(None) };
    let mut cfg: PublishedConfig = match serde_json::from_str(&body) {
        Ok(cfg) => cfg,
        Err(_) if strict => return Ok(None),
        Err(_) => PublishedConfig::default(),
    };
    cfg.id = id;
    Ok(Some(cfg))
}

/// Loads a published revision (manifest id or hex prefix → manifest + referenced config) for
/// `edge` (#153 §4).
pub fn load_revision(c: &Connection, edge: &str, object_id: &str) -> Result<Option<PublishedRevision>> {
    if object_id.is_empty() || object_id.len() > 64 || !object_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let key = object_id.to_ascii_lowercase();
    let row: Option<(String, String)> = c
        .query_row(
            "SELECT manifest_id, body_json FROM edge_manifests
             WHERE manifest_id >= ?1 AND manifest_id < ?1 || 'g' AND edge_id = ?2
             ORDER BY pub_seq DESC LIMIT 1",
            params![key, edge],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((manifest_id, body)) = row else {
        return Ok(None);
    };
    let manifest: Manifest = match serde_json::from_str(&body) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    let Some(mut config) = load_config_inner(c, edge, &manifest.config, true)? else {
        return Ok(None);
    };
    config.bundles = manifest.bundles;
    config.verdict_sets = manifest.verdict_sets;
    Ok(Some(PublishedRevision {
        object_id: manifest_id,
        config,
    }))
}

// Versions -------------------------------------------------------------------------------------

/// Why a version can't be replayed (core.md §6 step 1: store `unavailable`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unavailable {
    pub bundle: String,
    pub head: String,
    pub reason: String,
}

/// One bundle version as replay reads it.
#[derive(Debug)]
pub struct VersionInfo {
    pub bundle: String,
    /// The full head id.
    pub head_id: String,
    pub head: Head,
    pub spec: Spec,
    pub runs: Runs,
    /// Each member feed's format as the run this version read it at was ingested with (#188: the
    /// rules' source context, never today's definition). A run that recorded none has no entry:
    /// its matches show no format.
    pub formats: BTreeMap<String, String>,
}

/// The stored form of a version's definition (`bundle_versions.definition_json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDefinition {
    pub purpose: String,
    pub members: Vec<StoredMember>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMember {
    pub feed: String,
    pub types: Vec<String>,
    pub tier: String,
}

/// The `definition_json` the compiler stores with each version.
pub fn definition_json(spec: &Spec) -> String {
    let d = StoredDefinition {
        purpose: spec.purpose.as_str().to_string(),
        members: spec
            .members
            .iter()
            .map(|m| StoredMember {
                feed: m.feed.clone(),
                types: m.types.iter().map(|t| t.as_str().to_string()).collect(),
                tier: m.tier.as_str().to_string(),
            })
            .collect(),
    };
    serde_json::to_string(&d).unwrap_or_else(|_| "{}".into())
}

fn action_of(s: &str) -> BundlePurpose {
    match s {
        "allow" => BundlePurpose::Allow,
        "lookup_scope" => BundlePurpose::LookupScope,
        "reference" => BundlePurpose::Reference,
        _ => BundlePurpose::Block,
    }
}

fn tier_of(s: &str) -> Tier {
    match s {
        "cold" => Tier::Cold,
        "auto" => Tier::Auto,
        _ => Tier::Hot,
    }
}

/// The format a run's ingest parameters (`feed_runs.params_json`) name: of an applied run, the
/// format its rows were read in.
fn run_format(params_json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(params_json)
        .ok()?
        .get("format")?
        .as_str()
        .map(str::to_string)
}

/// The spec a version was built from: its stored definition; for a version stored without one,
/// the current definition when its hash matches, else every member feed of its runs, taking
/// every rule type.
fn version_spec(bundle: &str, def_json: Option<&str>, def_hash: &str, runs: &Runs, model: &Model) -> Spec {
    let members: Vec<Member> = match def_json.and_then(|s| serde_json::from_str::<StoredDefinition>(s).ok()) {
        Some(d) => {
            let purpose = action_of(&d.purpose);
            let members = d
                .members
                .iter()
                .enumerate()
                .map(|(i, m)| Member {
                    feed: m.feed.clone(),
                    position: u32::try_from(i).unwrap_or(u32::MAX),
                    types: m.types.iter().filter_map(|t| RuleType::parse(t)).collect(),
                    tier: tier_of(&m.tier),
                    downloaded: false,
                    safety_check_against: Vec::new(),
                })
                .collect();
            return Spec {
                id: bundle.to_string(),
                purpose,
                members,
                max_shard_keys: 0,
                hot_max_mib: None,
                def_hash: def_hash.to_string(),
            };
        }
        None => match model.bundles.get(bundle) {
            Some(def) => {
                let s = Spec::of(def, model);
                if s.def_hash == def_hash {
                    return s;
                }
                runs.keys()
                    .enumerate()
                    .map(|(i, f)| Member {
                        feed: f.clone(),
                        position: u32::try_from(i).unwrap_or(u32::MAX),
                        types: RuleType::ALL.to_vec(),
                        tier: Tier::Hot,
                        downloaded: false,
                        safety_check_against: Vec::new(),
                    })
                    .collect()
            }
            None => runs
                .keys()
                .enumerate()
                .map(|(i, f)| Member {
                    feed: f.clone(),
                    position: u32::try_from(i).unwrap_or(u32::MAX),
                    types: RuleType::ALL.to_vec(),
                    tier: Tier::Hot,
                    downloaded: false,
                    safety_check_against: Vec::new(),
                })
                .collect(),
        },
    };
    let purpose = model
        .bundles
        .get(bundle)
        .map(|b| b.purpose)
        .unwrap_or(BundlePurpose::Block);
    Spec {
        id: bundle.to_string(),
        purpose,
        members,
        max_shard_keys: 0,
        hot_max_mib: None,
        def_hash: def_hash.to_string(),
    }
}

/// The version of `bundle` whose head id starts with `short` (logs show 16 hex characters).
pub fn load_version(
    c: &Connection,
    bundle: &str,
    short: &str,
    model: &Model,
) -> Result<Result<VersionInfo, Unavailable>> {
    let unavailable = |reason: &str| Unavailable {
        bundle: bundle.to_string(),
        head: short.to_string(),
        reason: reason.to_string(),
    };
    if short.is_empty() || short.len() > 64 || !short.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(Err(unavailable("not a head id")));
    }
    let short_l = short.to_ascii_lowercase();
    let row: Option<(String, String, String, String, Option<String>)> = c
        .query_row(
            "SELECT head_id, heads_json, feed_runs_json, definition_hash, definition_json FROM bundle_versions
             WHERE bundle_id = ?1 AND head_id >= ?2 AND head_id < ?2 || 'g' LIMIT 1",
            params![bundle, short_l],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((head_id, head_json, runs_json, def_hash, def_json)) = row else {
        return Ok(Err(unavailable("the bundle version is gone")));
    };
    let Ok(head) = Head::from_bytes(head_json.as_bytes()) else {
        return Ok(Err(unavailable("the version's head doesn't parse")));
    };
    let runs = spec::parse_runs(&runs_json);
    let mut recorded = c.prepare_cached("SELECT 1 FROM feed_runs WHERE id = ?1")?;
    // The rows open at a recorded run were read by the newest applied run at or before it: the
    // run itself, or the run an expiry sweep followed. A sweep's own parameters are the
    // definition at the sweep, which a `format` edit waiting for its re-ingest has already
    // changed. Run ids follow the order runs changed a feed's entries.
    let mut accepted = c.prepare_cached(
        "SELECT params_json FROM feed_runs
         WHERE feed_id = (SELECT feed_id FROM feed_runs WHERE id = ?1) AND id <= ?1 AND status = 'accepted'
         ORDER BY id DESC LIMIT 1",
    )?;
    let mut formats = BTreeMap::new();
    for (feed, run) in &runs {
        if *run <= 0 {
            continue;
        }
        if !recorded.exists([run])? {
            return Ok(Err(unavailable(&format!("feed {feed}'s run {run} is gone"))));
        }
        let params = accepted
            .query_row([run], |r| r.get::<_, Option<String>>(0))
            .optional()?
            .flatten();
        if let Some(f) = params.as_deref().and_then(run_format) {
            formats.insert(feed.clone(), f);
        }
    }
    let spec = version_spec(bundle, def_json.as_deref(), &def_hash, &runs, model);
    Ok(Ok(VersionInfo {
        bundle: bundle.to_string(),
        head_id,
        head,
        spec,
        runs,
        formats,
    }))
}

// Caches ---------------------------------------------------------------------------------------

type Meta<T> = (Instant, T);

/// A published config, if core still has it.
pub type Config = Option<Arc<PublishedConfig>>;

/// A version, or why it can't be replayed.
pub type Version = Arc<Result<VersionInfo, Unavailable>>;

/// One feed run's patterns (rows read once; their regexes live in the shared [`PatternBudget`]).
pub struct FeedPatterns {
    rows: Vec<(Row, PatternSpec)>,
    /// The rows' approximate heap bytes (the patterns LRU's weight).
    bytes: usize,
    /// Too many patterns: matched without them.
    pub over_cap: bool,
}

impl FeedPatterns {
    /// The rows whose pattern matches the text form `text` (rules.md §3).
    pub fn matching(&self, text: &str, budget: &PatternBudget) -> Vec<Row> {
        self.rows
            .iter()
            .filter(|(_, p)| budget.pattern_hits(p, text))
            .map(|(row, _)| row.clone())
            .collect()
    }
}

/// True when the reference matcher's pattern admission costs `rule`'s pattern `p` (picket-rules'
/// `pattern_entry`, and a pattern that doesn't match everything and has a regex): the patterns
/// a compile can leave out past the budget.
fn admission_costed(purpose: picket_rules::BundlePurpose, rule: &Rule, p: &PatternSpec) -> bool {
    !(rule.kind.is_browser()
        || rule.rule_type == RuleType::Browser
        || (purpose == picket_rules::BundlePurpose::LookupScope && rule.rule_type != RuleType::Dns)
        || (rule.is_badfilter() && !rule.is_rewrite())
        || !matches!(
            rule.key_kind(),
            picket_rules::Kind::Pattern | picket_rules::Kind::Regex
        )
        || p.matches_all
        || p.regex.is_none())
}

/// The first costed pattern a version's compile left out as over the pattern budget
/// ([`ReplayCaches::admission_cut`]), in admission order: the exceptions in bundle order, then the
/// other patterns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionCut {
    /// The cut came among the exceptions (every other pattern is left out too).
    pub exceptions: bool,
    /// The pattern at the cut (its member's position).
    pub at: OrderKey,
}

impl AdmissionCut {
    /// True when the compile left out a costed pattern `rule` at `order`.
    pub fn drops(&self, rule: &Rule, order: &OrderKey) -> bool {
        match (self.exceptions, rule.is_exception()) {
            (true, true) | (false, false) => *order >= self.at,
            (true, false) => true,
            (false, true) => false,
        }
    }
}

/// Bytes a stored row takes on the heap, approximately: its strings, and its rule's spec about
/// twice its stored JSON (README §2 Bounded: the caches are weighed by what they hold).
pub fn row_bytes(r: &Row) -> usize {
    std::mem::size_of::<Row>()
        .saturating_add(r.order.key.len())
        .saturating_add(r.order.value_json.len().saturating_mul(3))
        .saturating_add(r.feed.len())
        .saturating_add(r.first_seen_at.len())
        .saturating_add(r.rule.key.len())
        .saturating_add(32)
}

fn pattern_spec_bytes(p: &PatternSpec) -> usize {
    std::mem::size_of::<PatternSpec>()
        .saturating_add(p.source.len())
        .saturating_add(p.regex.as_ref().map_or(0, String::len))
        .saturating_add(p.shortcut.as_ref().map_or(0, String::len))
}

/// Bytes one cached regex entry takes beyond the regex itself (its key and the map entry).
const REGEX_ENTRY_OVERHEAD: usize = 96;
/// The share of the pattern budget (1/n) that holds the regexes' search caches grown past their
/// fresh size, as picket-rules' reference matcher splits its own budget: the rest holds the
/// regexes with fresh caches.
const GROWTH_SHARE: usize = 4;
/// Pattern sources whose resident cost is remembered for the admission of bundle versions
/// ([`ReplayCaches::admission_cut`]); each entry is a source and a number.
const COST_ENTRIES: usize = 1 << 18;
const COST_BYTES: usize = 32 * 1024 * 1024;

/// The compiled pattern regexes of everything replay matches, under one budget (core.md §6:
/// "compiled lazily, LRU-cached …, 32 MB cap"): one entry per regex source, shared by every feed
/// run's patterns, every candidate set's matcher ([`picket_rules::matcher::RegexProvider`]: a candidate
/// matcher compiles nothing of its own) and retro-match ([`ReplayCaches::pattern_hits`]).
///
/// The budget is split as the reference matcher splits its own: three quarters hold the regexes,
/// each charged what it holds when kept ([`PatternRegex::resident_cost`]: its heap and a fresh
/// search cache, plus its key), least recently used dropped first when a new one doesn't fit, an
/// evicted or cleared entry's charge given back with it; the last quarter is one pool for the
/// search caches' growth past their fresh size, measured after each search: past the pool, the
/// least recently used grown caches are reset (their regexes stay). A regex costing more than the
/// regexes' share on its own is built for the one use and not kept. A regex that doesn't build
/// matches nothing.
pub struct PatternBudget {
    cache: Mutex<Lru<String, Option<Arc<PatternRegex>>>>,
    max: usize,
    /// The search caches' growth past their fresh size, as last summed (approximate between
    /// trims, exact after one).
    growth: std::sync::atomic::AtomicUsize,
    builds: std::sync::atomic::AtomicU64,
}

impl PatternBudget {
    pub fn new(max: usize) -> Self {
        Self {
            cache: Mutex::new(Lru::new(1 << 20, Self::resident_limit(max))),
            max,
            growth: Default::default(),
            builds: Default::default(),
        }
    }

    /// The share of `max` that holds regexes with fresh caches.
    fn resident_limit(max: usize) -> usize {
        max.saturating_sub(max / GROWTH_SHARE)
    }

    /// The pool for search caches grown past their fresh size.
    fn growth_pool(&self) -> usize {
        self.max / GROWTH_SHARE
    }

    /// The regex built from `source`, from the cache or built now (and kept when it fits).
    fn regex(&self, source: &str) -> Option<Arc<PatternRegex>> {
        if let Ok(mut c) = self.cache.lock()
            && let Some(r) = c.get(&source.to_string())
        {
            return r;
        }
        let built = PatternRegex::build(source).map(Arc::new);
        self.builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cost = built
            .as_ref()
            .map_or(0, |r| r.resident_cost())
            .saturating_add(source.len())
            .saturating_add(REGEX_ENTRY_OVERHEAD);
        if let Ok(mut c) = self.cache.lock() {
            c.insert(source.to_string(), built.clone(), cost);
        }
        built
    }

    /// The resident cost of the regex `source` builds ([`picket_rules::matcher::pattern_cost`]),
    /// from the cache when it holds it; `None` when it doesn't build.
    fn resident_cost(&self, source: &str) -> Option<usize> {
        if let Ok(mut c) = self.cache.lock()
            && let Some(r) = c.get(&source.to_string())
        {
            return r.map(|r| r.resident_cost());
        }
        picket_rules::matcher::pattern_cost(source)
    }

    /// Searches `hay` with the regex built from `source`, then charges its cache's growth to
    /// the pool, resetting the least recently used grown caches when the pool is full.
    fn search(&self, source: &str, hay: &str) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(r) = self.regex(source) else {
            return false;
        };
        let before = r.growth();
        let hit = r.is_match(hay);
        let after = r.growth();
        if after > before {
            let total = self
                .growth
                .fetch_add(after - before, Relaxed)
                .saturating_add(after - before);
            if total > self.growth_pool() {
                self.trim();
            }
        } else if before > after {
            let d = before - after;
            self.growth.update(Relaxed, Relaxed, |g| g.saturating_sub(d));
        }
        hit
    }

    /// Resets the least recently used grown caches until the kept regexes' growth fits the pool;
    /// the sum is taken again from the entries, so growth of evicted regexes stops counting.
    fn trim(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let Ok(c) = self.cache.lock() else { return };
        let mut grown: Vec<(u64, Arc<PatternRegex>)> = c
            .entries()
            .filter_map(|(_, v, t)| v.as_ref().filter(|r| r.growth() > 0).map(|r| (t, r.clone())))
            .collect();
        let mut total: usize = grown.iter().map(|(_, r)| r.growth()).sum();
        grown.sort_unstable_by_key(|(t, _)| *t);
        for (_, r) in grown {
            if total <= self.growth_pool() {
                break;
            }
            total = total.saturating_sub(r.reset_cache());
        }
        self.growth.store(total, Relaxed);
    }

    /// True when pattern `p` matches the text form `text` (rules.md §3): its shortcut is present
    /// and its regex matches the text (or, for an `HttpHost` pattern, `"http://"` + text); a
    /// pattern without a regex, or whose regex doesn't build, matches nothing.
    pub fn pattern_hits(&self, p: &PatternSpec, text: &str) -> bool {
        if !shortcut_present(p.shortcut.as_deref(), text) {
            return false;
        }
        if p.matches_all {
            return true;
        }
        let Some(src) = p.regex.as_deref() else {
            return false;
        };
        match p.target {
            MatchTarget::Host => self.is_match(src, text),
            MatchTarget::HttpHost => {
                let mut url = String::with_capacity(URL_PREFIX.len().saturating_add(text.len()));
                url.push_str(URL_PREFIX);
                url.push_str(text);
                self.is_match(src, &url)
            }
        }
    }

    /// Bytes charged now: the kept regexes with fresh caches and their caches' growth (at most
    /// the budget once trimmed).
    pub fn used(&self) -> usize {
        let resident = self.cache.lock().map(|c| c.weight()).unwrap_or(0);
        resident.saturating_add(
            self.growth
                .load(std::sync::atomic::Ordering::Relaxed)
                .min(self.growth_pool()),
        )
    }

    /// Regexes kept now.
    pub fn len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Regexes built so far (a rebuild after an eviction counts again).
    pub fn builds(&self) -> u64 {
        self.builds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The budget in bytes.
    pub fn max(&self) -> usize {
        self.max
    }

    /// Drops every regex, giving back their charge.
    pub fn clear(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
        self.growth.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

impl RegexProvider for PatternBudget {
    fn is_match(&self, source: &str, haystack: &str) -> bool {
        self.search(source, haystack)
    }
}

/// A candidate set: the rules of one bundle that can match one value, with their matcher.
pub struct Candidates {
    pub rows: Vec<Row>,
    /// Each row's feed format, as the version it was read from had it ([`VersionInfo::formats`]).
    pub formats: Vec<Option<String>>,
    pub matcher: BundleMatcher,
    /// Some rules couldn't be read or were cut by a cap (a feed run with too many patterns, more
    /// than [`MAX_CANDIDATES`] rules for the value, more parts than replay reads): the result may
    /// miss them, so the attribution is `incomplete` and skips the self-check (core.md §6).
    pub partial: bool,
    /// The rows (indices) whose pattern the version's compile left out, which match nothing
    /// ([`ReplayCaches::admission_cut`]).
    pub left_out: Vec<usize>,
}

impl Candidates {
    /// These candidates without the rows `drop` picks, matched by a matcher of their own (not
    /// cached): the edge view of a bundle whose cold part the edge couldn't read (#187,
    /// `logs::attribution`). The patterns the compile left out stay left out.
    pub fn without(
        &self,
        caches: &ReplayCaches,
        purpose: BundlePurpose,
        drop: impl Fn(&Row) -> bool,
    ) -> Candidates {
        let mut rows = Vec::new();
        let mut formats = Vec::new();
        let mut left_out = Vec::new();
        for (i, r) in self.rows.iter().enumerate() {
            if drop(r) {
                continue;
            }
            if self.left_out.contains(&i) {
                left_out.push(rows.len());
            }
            rows.push(r.clone());
            formats.push(self.formats.get(i).cloned().flatten());
        }
        let matcher = caches
            .matcher(
                spec::rules_action(purpose),
                rows.iter().map(|r| r.rule.clone()).collect(),
            )
            .with_patterns_dropped(left_out.iter().copied());
        Candidates {
            rows,
            formats,
            matcher,
            partial: self.partial,
            left_out,
        }
    }

    /// Its rows plus the matcher's copies of their rules and its indexes (about the rows again).
    fn weight(&self) -> usize {
        self.rows
            .iter()
            .map(row_bytes)
            .sum::<usize>()
            .saturating_mul(2)
            .saturating_add(1024)
    }
}

/// The candidate LRU's key (core.md §6): the record's versions, the value, qtype, profile and
/// bundle.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CandKey {
    pub versions: String,
    pub value: Value,
    pub qtype: u16,
    pub profile: String,
    pub bundle: String,
    /// The bundle's retained version in union mode ([`BundleAt::retained`]), not its parts.
    pub retained: bool,
}

impl CandKey {
    /// Approximate bytes the key takes in the candidate LRU, charged alongside
    /// [`Candidates::weight`].
    fn weight(&self) -> usize {
        let value_bytes = match &self.value {
            Value::Name(labels) => labels
                .len()
                .saturating_mul(std::mem::size_of::<Vec<u8>>())
                .saturating_add(labels.iter().map(Vec::len).sum()),
            Value::Ip(_) => 0,
        };
        std::mem::size_of::<CandKey>()
            .saturating_add(self.versions.len())
            .saturating_add(self.profile.len())
            .saturating_add(self.bundle.len())
            .saturating_add(value_bytes)
    }
}

/// Replay's caches, shared by every analysis batch, with the entry store its rules come from.
pub struct ReplayCaches {
    /// The feed entries replay and retro-match read.
    pub entries: Entries,
    configs: Mutex<Lru<(String, String), Meta<Config>>>,
    versions: Mutex<Lru<(String, String), Meta<Version>>>,
    patterns: Mutex<Lru<(String, i64, u8), Arc<FeedPatterns>>>,
    /// Every compiled pattern regex (one budget, [`PatternBudget`]).
    pub budget: Arc<PatternBudget>,
    candidates: Mutex<Lru<CandKey, Arc<Candidates>>>,
    /// Per pattern version (bundle, head), the first pattern its compile left out
    /// ([`ReplayCaches::admission_cut`]).
    admissions: Mutex<Lru<(String, String), Option<AdmissionCut>>>,
    /// Each pattern source's resident cost ([`picket_rules::matcher::pattern_cost`]; `None`: it
    /// doesn't build), for the admissions.
    costs: Mutex<Lru<String, Option<usize>>>,
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
}

impl Default for ReplayCaches {
    fn default() -> Self {
        Self::with_budget(PATTERN_BUDGET)
    }
}

impl ReplayCaches {
    /// Caches for replay over `entries`.
    pub fn new(entries: Entries) -> Self {
        Self {
            entries,
            ..Self::default()
        }
    }

    pub fn with_budget(budget: usize) -> Self {
        Self {
            entries: Entries::default(),
            configs: Mutex::new(Lru::new(META_ENTRIES, usize::MAX)),
            versions: Mutex::new(Lru::new(META_ENTRIES, usize::MAX)),
            patterns: Mutex::new(Lru::new(PATTERN_RUNS, PATTERN_ROW_BYTES)),
            budget: Arc::new(PatternBudget::new(budget)),
            candidates: Mutex::new(Lru::new(CANDIDATE_ENTRIES, CANDIDATE_BYTES)),
            admissions: Mutex::new(Lru::new(META_ENTRIES, usize::MAX)),
            costs: Mutex::new(Lru::new(COST_ENTRIES, COST_BYTES)),
            hits: Default::default(),
            misses: Default::default(),
        }
    }

    /// Candidate LRU hits and misses so far.
    pub fn candidate_stats(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.hits.load(Relaxed), self.misses.load(Relaxed))
    }

    /// Forgets everything (tests).
    pub fn clear(&self) {
        if let Ok(mut m) = self.configs.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.versions.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.candidates.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.patterns.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.admissions.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.costs.lock() {
            m.clear();
        }
        self.budget.clear();
    }

    /// The resident cost of pattern regex `source` (remembered; `None`: it doesn't build).
    fn cost_of(&self, source: &str) -> Option<usize> {
        if let Ok(mut m) = self.costs.lock()
            && let Some(c) = m.get(&source.to_string())
        {
            return c;
        }
        let c = self.budget.resident_cost(source);
        if let Ok(mut m) = self.costs.lock() {
            m.insert(source.to_string(), c, source.len().saturating_add(64));
        }
        c
    }

    /// Where the compile of pattern version `v` started leaving patterns out as over the pattern
    /// budget, if it did: the compiler admits patterns as picket-rules' reference matcher does
    /// over the whole bundle ([`picket_rules::matcher::pattern_admission`] under picket-bundle's
    /// budget: the exceptions in bundle order, then the other patterns in bundle order (#153
    /// §6.7), each costed and kept while the total fits; at the first that doesn't, it and every
    /// later costed pattern in that order are dropped), so the edge never runs them. Replay
    /// matches one value's candidates, a part of the bundle whose own admission would keep more,
    /// so it applies the whole bundle's (bundles.md §2 Determinism: replay decides as the
    /// compiled bundle does). Computed once per version from each feed run's cached patterns,
    /// each source's cost remembered.
    pub fn admission_cut(&self, c: &Connection, v: &VersionInfo) -> Result<Option<AdmissionCut>> {
        let k = (v.bundle.clone(), v.head_id.clone());
        if let Ok(mut m) = self.admissions.lock()
            && let Some(cut) = m.get(&k)
        {
            return Ok(cut);
        }
        let purpose = spec::rules_action(v.spec.purpose);
        let limit = picket_rules::matcher::pattern_admission_limit(picket_bundle::patterns::DEFAULT_BUDGET);
        let view = View::new(&self.entries, &v.spec, &v.runs);
        let mut feeds: Vec<(&Member, i64)> = view
            .feeds()
            .filter_map(|(f, run)| v.spec.member(f).map(|m| (m, run)))
            .collect();
        feeds.sort_by_key(|(m, _)| m.position);
        let mut runs = Vec::with_capacity(feeds.len());
        for (m, run) in feeds {
            runs.push((m.position, self.feed_patterns(c, &v.spec, m, run)?));
        }
        let mut used = 0usize;
        let mut cut: Option<AdmissionCut> = None;
        'rounds: for exceptions in [true, false] {
            for (position, fp) in &runs {
                for (row, p) in &fp.rows {
                    if row.rule.is_exception() != exceptions || !admission_costed(purpose, &row.rule, p) {
                        continue;
                    }
                    let Some(cost) = p.regex.as_deref().and_then(|src| self.cost_of(src)) else {
                        continue;
                    };
                    if used.saturating_add(cost) > limit {
                        let mut at = row.order.clone();
                        at.position = *position;
                        cut = Some(AdmissionCut { exceptions, at });
                        break 'rounds;
                    }
                    used = used.saturating_add(cost);
                }
            }
        }
        if let Ok(mut m) = self.admissions.lock() {
            m.insert(k, cut.clone(), 1);
        }
        Ok(cut)
    }

    /// True when pattern `p` matches the text form `text` (rules.md §3), its regex from the
    /// shared budget ([`PatternBudget::pattern_hits`]); conditions aren't looked at.
    pub fn pattern_hits(&self, p: &PatternSpec, text: &str) -> bool {
        self.budget.pattern_hits(p, text)
    }

    /// A matcher over `rules` for replay's callers: the public suffix list given, and its pattern
    /// regexes from the shared budget (it compiles none of its own).
    pub fn matcher(&self, purpose: picket_rules::BundlePurpose, rules: Vec<Rule>) -> BundleMatcher {
        let provider: Arc<dyn RegexProvider> = self.budget.clone();
        BundleMatcher::new(purpose, rules)
            .with_public_suffix_list(crate::psl::rules_list())
            .with_regex_provider(provider)
    }

    pub fn config(&self, c: &Connection, edge: &str, short: &str) -> Result<Option<Arc<PublishedConfig>>> {
        let k = (edge.to_string(), short.to_string());
        if let Ok(mut m) = self.configs.lock()
            && let Some((at, v)) = m.get(&k)
            && at.elapsed() < META_TTL
        {
            return Ok(v);
        }
        let v = load_config(c, edge, short)?.map(Arc::new);
        if let Ok(mut m) = self.configs.lock() {
            m.insert(k, (Instant::now(), v.clone()), 1);
        }
        Ok(v)
    }

    pub fn version(
        &self,
        c: &Connection,
        bundle: &str,
        short: &str,
        model: &Model,
    ) -> Result<Arc<Result<VersionInfo, Unavailable>>> {
        let k = (bundle.to_string(), short.to_string());
        if let Ok(mut m) = self.versions.lock()
            && let Some((at, v)) = m.get(&k)
            && at.elapsed() < META_TTL
        {
            return Ok(v);
        }
        let v = Arc::new(load_version(c, bundle, short, model)?);
        if let Ok(mut m) = self.versions.lock() {
            m.insert(k, (Instant::now(), v.clone()), 1);
        }
        Ok(v)
    }

    /// One member feed's patterns at `run`, as `spec` takes it.
    fn feed_patterns(&self, c: &Connection, spec: &Spec, m: &Member, run: i64) -> Result<Arc<FeedPatterns>> {
        let types = spec.compiled_types(m);
        let bits = types.iter().fold(0u8, |a, t| {
            a | match t {
                RuleType::Dns => 1,
                RuleType::Ip => 2,
                RuleType::Browser => 4,
            }
        });
        let k = (m.feed.clone(), run, bits);
        if let Ok(mut l) = self.patterns.lock()
            && let Some(p) = l.get(&k)
        {
            return Ok(p);
        }
        // Read at position 0; the caller re-stamps the member's position.
        let one = Spec {
            id: spec.id.clone(),
            purpose: spec.purpose,
            members: vec![Member {
                position: 0,
                ..m.clone()
            }],
            max_shard_keys: 0,
            hot_max_mib: None,
            def_hash: String::new(),
        };
        let runs = Runs::from([(m.feed.clone(), run)]);
        let view = View::new(&self.entries, &one, &runs);
        let mut bad = 0u64;
        let (rows, over_cap) = match view.patterns(c, MAX_PATTERNS_PER_RUN, &mut bad)? {
            Ok(rows) => (rows, false),
            Err(_) => (Vec::new(), true),
        };
        if over_cap {
            tracing::warn!(feed = %m.feed, run, "too many patterns to replay; matched without them");
        }
        let rows: Vec<(Row, PatternSpec)> = rows
            .into_iter()
            .filter_map(|r| r.rule.pattern_spec().map(|p| (r, p)))
            .collect();
        let bytes = rows
            .iter()
            .map(|(r, p)| row_bytes(r).saturating_add(pattern_spec_bytes(p)))
            .sum::<usize>()
            .saturating_add(std::mem::size_of::<FeedPatterns>());
        // Rows that alone outweigh the cache's bound are never kept (README §2 Bounded): matched
        // without them, like a feed run past the pattern cap.
        let (rows, bytes, over_cap) = if bytes > PATTERN_ROW_BYTES {
            tracing::warn!(feed = %m.feed, run, bytes, "pattern rows too large to replay; matched without them");
            (Vec::new(), std::mem::size_of::<FeedPatterns>(), true)
        } else {
            (rows, bytes, over_cap)
        };
        let fp = Arc::new(FeedPatterns {
            rows,
            bytes,
            over_cap,
        });
        if let Ok(mut l) = self.patterns.lock() {
            l.insert(k, fp.clone(), fp.bytes);
        }
        Ok(fp)
    }
}

// The record's bundles -------------------------------------------------------------------------

/// The heads one bundle's parts came from, for one record (api.md §5 `versions`).
pub struct BundleAt {
    pub bundle: String,
    /// The head every part came from (plain), or the head being activated.
    pub head: Arc<Result<VersionInfo, Unavailable>>,
    /// Per active shard number, its head; per cold shard number, one or two heads; per IP shard,
    /// its head; per segment, its head. Empty for a plain version.
    shards: Vec<(u32, Arc<Result<VersionInfo, Unavailable>>)>,
    cold: Vec<(u32, Vec<Version>)>,
    ip_shards: HashMap<String, Arc<Result<VersionInfo, Unavailable>>>,
    patterns: Option<Arc<Result<VersionInfo, Unavailable>>>,
    /// The heads whose overrides the bundle's activation layer held (#153 §6.8): each one's allow
    /// items decide beside the parts ([`layer_rows`]).
    transition: Vec<Arc<Result<VersionInfo, Unavailable>>>,
    /// The record listed more parts than replay reads ([`MAX_PARTS`]): a value in a part past the
    /// cap is read at the head, so its candidates are `partial`.
    pub truncated: bool,
    /// In union mode (#153 §3.5, §6.8; `BundleParts.previous`): the version the bundle ran before,
    /// retained until the config swap. The edge asks it when this version doesn't allow.
    pub previous: Option<Box<BundleAt>>,
    /// This is a bundle's retained version (its [`BundleAt::previous`]), so its candidates are
    /// cached apart from the bundle's own ([`CandKey::retained`]).
    pub retained: bool,
}

/// Shards (hot or cold) and IP shards one record's `versions` entry is read for (README §2
/// Bounded; a head's shard directory has 256 entries and a bundle at most 257 IP shards,
/// bundles.md §4, so a real record stays below).
pub const MAX_PARTS: usize = 1024;

impl BundleAt {
    /// Resolves the record's `versions` entry for `bundle`.
    pub fn resolve(
        caches: &ReplayCaches,
        c: &Connection,
        model: &Model,
        bundle: &str,
        v: &BundleVersion,
    ) -> Result<BundleAt> {
        Self::resolve_one(caches, c, model, bundle, v, false)
    }

    /// [`Self::resolve`]; for a `retained` version, without its own `previous` (the edge retains
    /// one level, `Bundle::with_previous`).
    fn resolve_one(
        caches: &ReplayCaches,
        c: &Connection,
        model: &Model,
        bundle: &str,
        v: &BundleVersion,
        retained: bool,
    ) -> Result<BundleAt> {
        match v {
            BundleVersion::Plain(short) => Ok(BundleAt {
                bundle: bundle.to_string(),
                head: caches.version(c, bundle, short, model)?,
                shards: Vec::new(),
                cold: Vec::new(),
                ip_shards: HashMap::new(),
                patterns: None,
                transition: Vec::new(),
                truncated: false,
                previous: None,
                retained,
            }),
            BundleVersion::Parts(p) => {
                let head = caches.version(c, bundle, &p.head, model)?;
                let mut shards = Vec::new();
                let truncated = p.shards.len() > MAX_PARTS
                    || p.cold_shards.len() > MAX_PARTS
                    || p.ip_shards.len() > MAX_PARTS;
                for (n, h) in p.shards.iter().take(MAX_PARTS) {
                    if let Ok(n) = n.parse::<u32>() {
                        shards.push((n, caches.version(c, bundle, h, model)?));
                    }
                }
                let mut cold = Vec::new();
                for (n, h) in p.cold_shards.iter().take(MAX_PARTS) {
                    let Ok(n) = n.parse::<u32>() else { continue };
                    let heads = match h {
                        ColdShardVersion::One(h) => vec![caches.version(c, bundle, h, model)?],
                        ColdShardVersion::Moving([a, b]) => vec![
                            caches.version(c, bundle, a, model)?,
                            caches.version(c, bundle, b, model)?,
                        ],
                    };
                    cold.push((n, heads));
                }
                let mut ip_shards = HashMap::new();
                for (id, h) in p.ip_shards.iter().take(MAX_PARTS) {
                    ip_shards.insert(id.clone(), caches.version(c, bundle, h, model)?);
                }
                let patterns = match p.segments.get("patterns.bin") {
                    Some(h) => Some(caches.version(c, bundle, h, model)?),
                    None => None,
                };
                let mut transition = Vec::new();
                for h in p.transition.iter().take(MAX_PARTS) {
                    transition.push(caches.version(c, bundle, h, model)?);
                }
                let previous = match &p.previous {
                    Some(pv) if !retained => {
                        Some(Box::new(Self::resolve_one(caches, c, model, bundle, pv, true)?))
                    }
                    _ => None,
                };
                Ok(BundleAt {
                    bundle: bundle.to_string(),
                    head,
                    shards,
                    cold,
                    ip_shards,
                    patterns,
                    transition,
                    truncated: truncated || p.transition.len() > MAX_PARTS,
                    previous,
                    retained,
                })
            }
        }
    }

    /// Every version this record's parts of the bundle came from; the first unavailable one, if
    /// any (core.md §6 step 1).
    pub fn unavailable(&self) -> Option<Unavailable> {
        let all = std::iter::once(&self.head)
            .chain(self.shards.iter().map(|(_, v)| v))
            .chain(self.cold.iter().flat_map(|(_, v)| v.iter()))
            .chain(self.ip_shards.values())
            .chain(self.patterns.iter())
            .chain(self.transition.iter());
        for v in all {
            if let Err(u) = v.as_ref() {
                return Some(u.clone());
            }
        }
        self.previous.as_ref().and_then(|p| p.unavailable())
    }

    fn ok(v: &Arc<Result<VersionInfo, Unavailable>>) -> Option<&VersionInfo> {
        v.as_ref().as_ref().ok()
    }

    /// True when `v`'s hot (or cold) shard `n` holds the directory index `idx`.
    fn covers(v: &VersionInfo, n: u32, cold: bool, idx: usize) -> bool {
        let dir = if cold {
            &v.head.cold_shard_dir
        } else {
            &v.head.shard_dir
        };
        dir.iter()
            .find(|e| e.shard == n)
            .and_then(|e| e.index_range())
            .is_some_and(|(a, b)| a <= idx && idx < b)
    }

    /// The versions a domain key is read at: its hot shard's head, and the head(s) of the cold
    /// shard holding its hash, if any (a key is in one part; the union covers both).
    fn key_versions(&self, key: &str) -> Vec<&VersionInfo> {
        let Some(head) = Self::ok(&self.head) else {
            return Vec::new();
        };
        if self.shards.is_empty() && self.cold.is_empty() {
            return vec![head];
        }
        let idx = usize::from(KeyHash::of(head.head.hash_seed, key.as_bytes()).dir_index());
        let mut out: Vec<&VersionInfo> = Vec::new();
        for (n, v) in &self.shards {
            if let Some(v) = Self::ok(v)
                && Self::covers(v, *n, false, idx)
            {
                out.push(v);
                break;
            }
        }
        for (n, vs) in &self.cold {
            let hit = vs
                .iter()
                .filter_map(Self::ok)
                .any(|v| Self::covers(v, *n, true, idx));
            if hit {
                out.extend(vs.iter().filter_map(Self::ok));
                break;
            }
        }
        if out.is_empty() {
            out.push(head);
        }
        out
    }

    /// The heads a domain key's parts came from on the edge: its hot shard's, and its cold
    /// shard's (two mid-move). A part the record doesn't name, and a plain version, are the
    /// head's. During an incremental activation the two can differ (a key promoted or demoted in
    /// the new head has its hot shard on one head and its cold shard on the other), so where the
    /// edge had the key is decided per head (#187).
    pub fn key_heads(&self, key: &str) -> Option<(&VersionInfo, Vec<&VersionInfo>)> {
        let head = Self::ok(&self.head)?;
        if self.shards.is_empty() && self.cold.is_empty() {
            return Some((head, vec![head]));
        }
        let idx = usize::from(KeyHash::of(head.head.hash_seed, key.as_bytes()).dir_index());
        let hot = self
            .shards
            .iter()
            .find_map(|(n, v)| Self::ok(v).filter(|v| Self::covers(v, *n, false, idx)))
            .unwrap_or(head);
        let cold = self
            .cold
            .iter()
            .find(|(n, vs)| {
                vs.iter()
                    .filter_map(Self::ok)
                    .any(|v| Self::covers(v, *n, true, idx))
            })
            .map_or_else(|| vec![head], |(_, vs)| vs.iter().filter_map(Self::ok).collect());
        Some((hot, cold))
    }

    fn ip_version(&self, ip: IpAddr) -> Option<&VersionInfo> {
        let id = match picket_rules::ip::canonical_ip(ip) {
            IpAddr::V4(v4) => format!("v4/{}", v4.octets()[0]),
            IpAddr::V6(_) => "v6".to_string(),
        };
        self.ip_shards
            .get(&id)
            .and_then(Self::ok)
            .or_else(|| Self::ok(&self.head))
    }

    fn pattern_version(&self) -> Option<&VersionInfo> {
        self.patterns
            .as_ref()
            .and_then(Self::ok)
            .or_else(|| Self::ok(&self.head))
    }

    /// The bundle's purpose as its head took it.
    pub fn purpose(&self) -> Option<BundlePurpose> {
        Self::ok(&self.head).map(|v| v.spec.purpose)
    }

    /// The full head id of the head every part came from (or the one being activated).
    pub fn head_id(&self) -> Option<&str> {
        Self::ok(&self.head).map(|v| v.head_id.as_str())
    }

    /// The feed runs of the head (for display).
    pub fn feed_runs(&self) -> Option<&Runs> {
        Self::ok(&self.head).map(|v| &v.runs)
    }

    /// The member spec of the head.
    pub fn spec(&self) -> Option<&Spec> {
        Self::ok(&self.head).map(|v| &v.spec)
    }
}

/// A value replay checks: a name (wire labels) or an address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    Name(Vec<Vec<u8>>),
    Ip(IpAddr),
}

impl Value {
    /// Normalizes `self` in place for cache keys: ASCII-lowercases name labels and folds
    /// IPv4-mapped IPv6 addresses to IPv4, matching [`gather`]'s lookup semantics while keeping
    /// names and addresses distinct.
    pub fn canonicalize(&mut self) {
        match self {
            Value::Name(labels) => {
                for label in labels {
                    label.make_ascii_lowercase();
                }
            }
            Value::Ip(ip) => {
                *ip = picket_rules::ip::canonical_ip(*ip);
            }
        }
    }

    /// Canonical form for cache keys (see [`Value::canonicalize`]).
    pub fn canonical(&self) -> Value {
        let mut v = self.clone();
        v.canonicalize();
        v
    }

    /// A name from its log text (api.md §5 escapes); `None` when it doesn't decode.
    pub fn name_from_log(text: &str) -> Option<Value> {
        let t = text.trim_end_matches('.');
        if t.is_empty() {
            return None;
        }
        picket_api::names::decode_labels(t).map(Value::Name)
    }

    /// Its log text (names) or address text.
    pub fn text(&self) -> String {
        match self {
            Value::Name(l) => picket_api::names::encode_labels(l.iter().map(Vec::as_slice)),
            Value::Ip(ip) => picket_rules::ip::go_ip_string(*ip),
        }
    }
}

/// Candidate rows, each with the format its version's run read ([`VersionInfo::formats`]).
pub type FormattedRows = Vec<(Row, Option<String>)>;

/// The candidate rules of one bundle for one value (see the module docs), whether they may be
/// partial, and the entry ids among them of patterns the version's compile left out
/// ([`ReplayCaches::admission_cut`]).
pub fn gather(
    c: &Connection,
    caches: &ReplayCaches,
    at: &BundleAt,
    value: &Value,
) -> Result<(FormattedRows, bool, HashSet<i64>)> {
    let mut rows: FormattedRows = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    let mut partial = false;
    let mut bad = 0u64;
    let mut capped = false;
    // Each row with its feed's format in the version it came from.
    let mut push = |rows: &mut Vec<(Row, Option<String>)>, r: Row, v: &VersionInfo| {
        if seen.insert(r.entry_id) {
            if rows.len() < MAX_CANDIDATES {
                let format = v.formats.get(&r.feed).cloned();
                rows.push((r, format));
            } else {
                capped = true;
            }
        }
    };
    // Keys at each suffix of the name, or of the address's text labels.
    for key in value_keys(value) {
        for v in at.key_versions(&key) {
            let view = View::new(&caches.entries, &v.spec, &v.runs);
            for r in view.key_rules(c, &key, &mut bad)? {
                push(&mut rows, r, v);
            }
        }
    }
    // An address's IP rules: one index probe per prefix length (rules are CIDRs; ranges hold
    // their network address as `ip_first`).
    if let Value::Ip(ip) = value
        && let Some(v) = at.ip_version(*ip)
    {
        for r in ip_rules_covering(c, &caches.entries, v, *ip, &mut bad)? {
            push(&mut rows, r, v);
        }
    }
    // Patterns whose shortcut and regex hit the text form.
    let text = value_text(value);
    let mut dropped: HashSet<i64> = HashSet::new();
    if let Some(v) = at.pattern_version() {
        let view = View::new(&caches.entries, &v.spec, &v.runs);
        let mut hit: Vec<Row> = Vec::new();
        for (feed, run) in view.feeds().collect::<Vec<_>>() {
            let Some(m) = v.spec.member(feed) else { continue };
            let fp = caches.feed_patterns(c, &v.spec, m, run)?;
            partial |= fp.over_cap;
            for mut r in fp.matching(&text, &caches.budget) {
                r.order.position = m.position;
                hit.push(r);
            }
        }
        // The patterns the version's compile left out match nothing (bundles.md §2 Determinism).
        if !hit.is_empty()
            && let Some(cut) = caches.admission_cut(c, v)?
        {
            let purpose = spec::rules_action(v.spec.purpose);
            for r in &hit {
                if cut.drops(&r.rule, &r.order)
                    && r.rule
                        .pattern_spec()
                        .is_some_and(|p| admission_costed(purpose, &r.rule, &p))
                {
                    dropped.insert(r.entry_id);
                }
            }
        }
        for r in hit {
            push(&mut rows, r, v);
        }
    }
    // The allow items of the heads an activation layer held (#153 §3.2, §6.8).
    for v in at.transition.iter().filter_map(BundleAt::ok) {
        let (layer, cut) = layer_rows(c, caches, v, value, &mut bad)?;
        partial |= cut;
        for r in layer {
            push(&mut rows, r, v);
        }
    }
    if bad > 0 {
        tracing::debug!(bad, bundle = %at.bundle, "replay skipped stored rows that don't make a rule");
    }
    if capped {
        tracing::debug!(bundle = %at.bundle, cap = MAX_CANDIDATES, "replay cut a value's candidates at the cap");
    }
    rows.sort_by(|a, b| a.0.order.cmp(&b.0.order));
    Ok((rows, partial || capped || at.truncated, dropped))
}

/// The keys a value is looked up at: each suffix of the name, or of an address's text labels
/// (reversed, lowercase), up to the first label with a dot.
fn value_keys(value: &Value) -> Vec<String> {
    let labels: Vec<Vec<u8>> = match value {
        Value::Name(l) => l.clone(),
        Value::Ip(ip) => {
            let t = picket_rules::ip::go_ip_string(picket_rules::ip::canonical_ip(*ip));
            if ip.is_ipv4() || picket_rules::ip::canonical_ip(*ip).is_ipv4() {
                t.split('.').map(|s| s.as_bytes().to_vec()).collect()
            } else {
                vec![t.into_bytes()]
            }
        }
    };
    let first_ok = labels
        .iter()
        .rposition(|l| l.contains(&b'.'))
        .map_or(0, |j| j.saturating_add(1));
    (first_ok..labels.len())
        .map(|start| {
            let key: Vec<String> = labels[start..]
                .iter()
                .rev()
                .map(|l| String::from_utf8_lossy(&l.to_ascii_lowercase()).into_owned())
                .collect();
            key.join(".")
        })
        .collect()
}

/// The text form patterns match a value against.
fn value_text(value: &Value) -> String {
    match value {
        Value::Name(l) => picket_api::names::adguard_text(l.iter().map(Vec::as_slice)),
        Value::Ip(ip) => picket_rules::ip::go_ip_string(picket_rules::ip::canonical_ip(*ip)),
    }
}

/// The allow items head `v`'s `overrides.bin` holds for `value` (#153 §6.6), as rows: its
/// exceptions at the value's keys, the IP exceptions covering it and the admitted exception
/// patterns hitting its text, each kept only when `v`'s own `$badfilter` rules leave it (a
/// conditional removal keeps it, as its `unless` does), and none that answers. A layer's items
/// allow beside the parts, so they join the candidates; whether the record's other parts'
/// `$badfilter` rules would cancel one isn't told apart (the layer's file isn't cancelled by them),
/// which only matters for an exception badfiltered by the new head while an older one held it.
/// The flag: a cap cut the rows (the candidates are partial).
fn layer_rows(
    c: &Connection,
    caches: &ReplayCaches,
    v: &VersionInfo,
    value: &Value,
    bad: &mut u64,
) -> Result<(Vec<Row>, bool)> {
    let view = View::new(&caches.entries, &v.spec, &v.runs);
    let mut own: Vec<Row> = Vec::new();
    for key in value_keys(value) {
        own.extend(view.key_rules(c, &key, bad)?);
    }
    if let Value::Ip(ip) = value {
        own.extend(ip_rules_covering(c, &caches.entries, v, *ip, bad)?);
    }
    let text = value_text(value);
    let mut cut = false;
    let mut hit: Vec<Row> = Vec::new();
    for (feed, run) in view.feeds().collect::<Vec<_>>() {
        let Some(m) = v.spec.member(feed) else { continue };
        let fp = caches.feed_patterns(c, &v.spec, m, run)?;
        cut |= fp.over_cap;
        for mut r in fp.matching(&text, &caches.budget) {
            r.order.position = m.position;
            hit.push(r);
        }
    }
    if !hit.is_empty()
        && let Some(adm) = caches.admission_cut(c, v)?
    {
        let purpose = spec::rules_action(v.spec.purpose);
        hit.retain(|r| {
            !(adm.drops(&r.rule, &r.order)
                && r.rule
                    .pattern_spec()
                    .is_some_and(|p| admission_costed(purpose, &r.rule, &p)))
        });
    }
    own.extend(hit);
    let rules: Vec<Rule> = own.iter().map(|r| r.rule.clone()).collect();
    let effects = picket_rules::badfilter::resolve(&rules);
    let out = own
        .into_iter()
        .zip(effects)
        .filter(|(r, e)| {
            r.rule.is_exception()
                && !r.rule.is_badfilter()
                && !r.rule.is_rewrite()
                && !matches!(e, picket_rules::badfilter::BadfilterEffect::Removed { .. })
        })
        .map(|(r, _)| r)
        .collect();
    Ok((out, cut))
}

/// The IP rules of `v`'s member feeds (at their runs) whose range covers `ip`, plus the
/// `$badfilter` rules targeting one.
fn ip_rules_covering(
    c: &Connection,
    entries: &Entries,
    v: &VersionInfo,
    ip: IpAddr,
    bad: &mut u64,
) -> Result<Vec<Row>> {
    let canon = picket_rules::ip::canonical_ip(ip);
    let (bits, value): (u32, u128) = match canon {
        IpAddr::V4(a) => (32, u128::from(u32::from(a)) | 0xffff_0000_0000),
        IpAddr::V6(a) => (128, u128::from(a)),
    };
    let ip_bytes = value.to_be_bytes();
    let src = entries.open(c);
    // The member feeds whose `ip` rules the version compiles, each at its run.
    let members: Vec<&Member> = v
        .spec
        .members
        .iter()
        .filter(|m| v.spec.compiled_types(m).contains(&RuleType::Ip))
        .collect();
    let feeds: Vec<(&str, i64)> = members
        .iter()
        .map(|m| (m.feed.as_str(), v.runs.get(&m.feed).copied().unwrap_or(0)))
        .collect();
    let mut out = Vec::new();
    for plen in 0..=bits {
        let host_bits = bits - plen;
        let mask: u128 = if host_bits >= 128 {
            0
        } else {
            !((1u128 << host_bits) - 1)
        };
        let net = if canon.is_ipv4() {
            (value & mask) | 0xffff_0000_0000
        } else {
            value & mask
        };
        src.ip_at(&feeds, &net.to_be_bytes(), false, &mut |i, e| {
            let Some(m) = members.get(i) else {
                return ControlFlow::Continue(());
            };
            if e.ip.is_some_and(|(_, last)| last < ip_bytes) {
                return ControlFlow::Continue(());
            }
            let Some(rule) = e.rule() else {
                *bad += 1;
                return ControlFlow::Continue(());
            };
            out.push(Row {
                order: OrderKey {
                    position: m.position,
                    line_no: e.line_no.unwrap_or(0),
                    rule_type: rule.rule_type.as_str(),
                    kind: rule.kind.as_str(),
                    key: e.key,
                    flags: e.flags,
                    value_json: e.value_json,
                },
                feed: e.feed,
                rule,
                first_seen_at: e.first_seen_at,
                entry_id: e.id,
            });
            ControlFlow::Continue(())
        })?;
    }
    Ok(out)
}

/// The candidates of `at` for `key.value`, through the LRU.
pub fn candidates(
    c: &Connection,
    caches: &ReplayCaches,
    at: &BundleAt,
    mut key: CandKey,
) -> Result<Arc<Candidates>> {
    use std::sync::atomic::Ordering::Relaxed;
    key.value.canonicalize();
    if let Ok(mut l) = caches.candidates.lock()
        && let Some(v) = l.get(&key)
    {
        caches.hits.fetch_add(1, Relaxed);
        return Ok(v);
    }
    caches.misses.fetch_add(1, Relaxed);
    let (rows, partial, dropped) = gather(c, caches, at, &key.value)?;
    let (rows, formats): (Vec<Row>, Vec<Option<String>>) = rows.into_iter().unzip();
    let purpose = at.purpose().unwrap_or(BundlePurpose::Block);
    let left_out: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| dropped.contains(&r.entry_id))
        .map(|(i, _)| i)
        .collect();
    let matcher = caches
        .matcher(
            spec::rules_action(purpose),
            rows.iter().map(|r| r.rule.clone()).collect(),
        )
        .with_patterns_dropped(left_out.iter().copied());
    let cands = Arc::new(Candidates {
        rows,
        formats,
        matcher,
        partial,
        left_out,
    });
    if let Ok(mut l) = caches.candidates.lock() {
        let w = cands.weight().saturating_add(key.weight());
        l.insert(key, cands.clone(), w);
    }
    Ok(cands)
}

/// A record's client context for rule conditions (core.md §6 step 2: `$client` against the
/// record's `client` and `device`, `$ctag` against that device's tags).
pub struct ClientCtx {
    pub ip: Option<IpAddr>,
    pub names: Vec<String>,
    pub tags: Vec<String>,
}

impl ClientCtx {
    pub fn of(cfg: Option<&PublishedConfig>, client_ip: &str, device: Option<&str>) -> ClientCtx {
        let mut names: Vec<String> = Vec::new();
        if let Some(d) = device {
            names.push(d.to_string());
        }
        let tags = cfg
            .and_then(|c| c.client(device))
            .map(|c| c.tags.clone())
            .unwrap_or_default();
        ClientCtx {
            ip: client_ip.parse().ok(),
            names,
            tags,
        }
    }

    /// Matches `value` against `cands` for this client and record type.
    pub fn eval(&self, cands: &Candidates, value: &Value, qtype: u16) -> MatchResult {
        self.eval_with(&cands.matcher, value, qtype)
    }

    /// Matches `value` against `matcher` for this client and record type.
    pub fn eval_with(&self, matcher: &BundleMatcher, value: &Value, qtype: u16) -> MatchResult {
        self.query(qtype, |ctx| match value {
            Value::Name(l) => {
                let labels: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
                matcher.match_name(&labels, ctx)
            }
            Value::Ip(ip) => matcher.match_ip(*ip, ctx),
        })
    }

    /// The rules of `matcher` whose `$client` address condition could decide `value` while this
    /// client's address is unknown ([`BundleMatcher::address_dependent_name`]); empty with an
    /// address.
    pub fn address_dependent(&self, matcher: &BundleMatcher, value: &Value, qtype: u16) -> Vec<usize> {
        if self.ip.is_some() {
            return Vec::new();
        }
        self.query(qtype, |ctx| match value {
            Value::Name(l) => {
                let labels: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
                matcher.address_dependent_name(&labels, ctx)
            }
            Value::Ip(ip) => matcher.address_dependent_ip(*ip, ctx),
        })
    }

    fn query<T>(&self, qtype: u16, f: impl FnOnce(&QueryCtx<'_>) -> T) -> T {
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let tags: Vec<&str> = self.tags.iter().map(String::as_str).collect();
        f(&QueryCtx {
            qtype,
            client_ip: self.ip,
            client_names: &names,
            client_tags: &tags,
        })
    }
}

/// The line as written and the line number of a candidate row's entry, for display (empty when
/// its feed no longer keeps the entry).
pub fn raw_of(c: &Connection, caches: &ReplayCaches, row: &Row) -> Result<(String, Option<i64>)> {
    Ok(caches
        .entries
        .open(c)
        .raw_of((&row.feed, HEAD), row.entry_id)?
        .unwrap_or_default())
}

/// The record's `versions` block, parsed.
pub fn parse_versions(json: &str) -> Option<Versions> {
    serde_json::from_str(json).ok()
}

/// A wire name's labels.
pub fn owned(labels: &[Vec<u8>]) -> OwnedName {
    OwnedName::from_labels(labels.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_evicts_least_recently_used_by_count_and_weight() {
        let mut l: Lru<u32, u32> = Lru::new(2, 100);
        l.insert(1, 10, 1);
        l.insert(2, 20, 1);
        assert_eq!(l.get(&1), Some(10));
        l.insert(3, 30, 1);
        assert_eq!(l.get(&2), None, "2 was least recently used");
        assert_eq!(l.get(&1), Some(10));
        let mut w: Lru<u32, u32> = Lru::new(10, 10);
        w.insert(1, 1, 6);
        w.insert(2, 2, 6);
        assert_eq!(w.len(), 1);
        assert_eq!(w.get(&2), Some(2));
    }

    fn rule(line: &str) -> Rule {
        match picket_rules::classify::classify_adblock_line(line, false) {
            picket_rules::classify::Line::Items(v) => v
                .into_iter()
                .find_map(|i| match i {
                    picket_rules::classify::Item::Rule(r) => Some(r),
                    _ => None,
                })
                .unwrap(),
            picket_rules::classify::Line::Skipped => panic!("{line} skipped"),
        }
    }

    #[test]
    fn one_pattern_budget_evicts_and_gives_back() {
        // Review fix-w5a N12 (core.md §6: one 32 MB cap for compiled patterns): every regex is
        // charged once, the least recently used go when a new one doesn't fit, and eviction and
        // clear give their bytes back, so the budget never fills with leaked charges.
        // Review round 2 (S3): each is charged what it holds (heap and a fresh cache, not a flat
        // growth allowance), cache growth sharing one pool.
        let spec = |i: usize| {
            rule(&format!("/^ad{i}[0-9]+x\\.example$/"))
                .pattern_spec()
                .unwrap()
        };
        let src = spec(0).regex.unwrap();
        let per = PatternRegex::build(&src).unwrap().resident_cost() + src.len() + REGEX_ENTRY_OVERHEAD;
        assert!(per < picket_rules::matcher::PATTERN_CACHE_GROWTH, "{per}");
        // Room for three regexes (three quarters of the budget): a fourth evicts the least
        // recently used.
        let b = PatternBudget::new((per * 3 + per / 2) * GROWTH_SHARE / (GROWTH_SHARE - 1) + GROWTH_SHARE);
        for i in 0..3 {
            assert!(b.pattern_hits(&spec(i), &format!("ad{i}7x.example")));
        }
        assert_eq!(b.len(), 3);
        assert!(
            b.pattern_hits(&spec(0), "ad07x.example"),
            "0 is now the most recent"
        );
        let builds = b.builds();
        assert!(!b.pattern_hits(&spec(3), "nothing.example"));
        assert!(b.pattern_hits(&spec(3), "ad37x.example"));
        assert_eq!(b.len(), 3, "one evicted");
        assert!(b.used() <= b.max(), "{} > {}", b.used(), b.max());
        assert_eq!(b.builds(), builds + 1, "a kept regex isn't built again");
        assert!(b.pattern_hits(&spec(0), "ad07x.example"));
        assert_eq!(b.builds(), builds + 1, "the most recent one stayed");
        assert!(b.pattern_hits(&spec(1), "ad17x.example"));
        assert_eq!(b.builds(), builds + 2, "the least recent one (1) went");
        // Every charge is the sum of what is kept: eviction gave the rest back.
        assert!(b.used() <= b.max(), "{}", b.used());
        assert!(
            b.cache.lock().unwrap().weight() <= per * 3 + 3 * 64,
            "{}",
            b.used()
        );
        b.clear();
        assert_eq!((b.used(), b.len()), (0, 0), "clear gives everything back");
        // A regex costing more than the whole budget is used once and not kept.
        let tiny = PatternBudget::new(16);
        assert!(tiny.pattern_hits(&spec(5), "ad55x.example"));
        assert_eq!((tiny.used(), tiny.len()), (0, 0));
        // A pattern whose shortcut is absent never reaches its regex.
        let before = tiny.builds();
        assert!(!tiny.pattern_hits(&rule("||track*er.example^").pattern_spec().unwrap(), "x.example"));
        assert_eq!(tiny.builds(), before);
    }

    #[test]
    fn search_caches_grow_within_one_pool() {
        // Review round 2 (S3): the caches' growth past their fresh size shares one pool (a
        // quarter of the budget); past it the least recently used grown caches are reset.
        let b = PatternBudget::new(512 * 1024);
        let specs: Vec<PatternSpec> = (0..8)
            .map(|i| {
                rule(&format!("/(?:a|b)*a(?:a|b){{{}}}x{i}/", 10 + i))
                    .pattern_spec()
                    .unwrap()
            })
            .collect();
        for round in 0..40 {
            for p in &specs {
                let hay: String = (0..96)
                    .map(|j| if (round * 7 + j) % 3 == 0 { 'a' } else { 'b' })
                    .collect();
                let _ = b.pattern_hits(p, &hay);
                assert!(b.used() <= b.max(), "{} > {}", b.used(), b.max());
            }
        }
        let grown: usize = b
            .cache
            .lock()
            .unwrap()
            .entries()
            .filter_map(|(_, v, _)| v.as_ref().map(|r| r.growth()))
            .sum();
        assert!(grown <= b.growth_pool(), "{grown}");
    }

    #[test]
    fn candidate_matchers_compile_nothing_of_their_own() {
        // N12: a candidate set's matcher takes its regexes from the shared budget.
        let caches = ReplayCaches::with_budget(PATTERN_BUDGET);
        let m = caches.matcher(
            picket_rules::BundlePurpose::Block,
            vec![rule("/^ad[0-9]+\\.example$/"), rule("||plain.example^")],
        );
        let r = m.match_dotted("ad1.example", &QueryCtx::default());
        assert_eq!(r.outcome, picket_rules::Outcome::Block);
        assert_eq!(m.regex_cache_stats(), (0, 0), "nothing compiled in the matcher");
        assert_eq!(caches.budget.len(), 1, "the regex is in the shared budget");
        assert!(caches.budget.used() > 0);
        assert!(caches.pattern_hits(
            &rule("/^ad[0-9]+\\.example$/").pattern_spec().unwrap(),
            "ad2.example"
        ));
        assert_eq!(caches.budget.builds(), 1, "one build for both users");
        caches.clear();
        assert_eq!(caches.budget.used(), 0);
    }

    #[test]
    fn values_round_trip_log_text() {
        let v = Value::name_from_log("a\\033b.example.com").unwrap();
        let Value::Name(l) = &v else { panic!() };
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], b"a!b".to_vec());
        assert_eq!(v.text(), "a\\033b.example.com");
        assert!(Value::name_from_log("").is_none());
    }

    #[test]
    fn stored_definitions_round_trip() {
        let spec = Spec {
            id: "b".into(),
            purpose: BundlePurpose::Block,
            members: vec![Member {
                feed: "f".into(),
                position: 0,
                types: vec![RuleType::Dns],
                tier: Tier::Cold,
                downloaded: true,
                safety_check_against: vec![],
            }],
            max_shard_keys: 0,
            hot_max_mib: None,
            def_hash: "h".into(),
        };
        let j = definition_json(&spec);
        let back = version_spec("b", Some(&j), "h", &Runs::new(), &Model::default());
        assert_eq!(back.members.len(), 1);
        assert_eq!(back.members[0].types, vec![RuleType::Dns]);
        assert_eq!(back.members[0].tier, Tier::Cold);
        assert_eq!(back.purpose, BundlePurpose::Block);
    }

    fn version_at(
        bundle: &str,
        head_id: &str,
        feed: &str,
        run_id: i64,
    ) -> Arc<Result<VersionInfo, Unavailable>> {
        let head = Head {
            bundle: bundle.into(),
            format: 1,
            hash_seed: 0,
            shard_dir: Vec::new(),
            shards: Vec::new(),
            cold_shard_dir: Vec::new(),
            cold_shards: Vec::new(),
            ip_shards: Vec::new(),
            segments: BTreeMap::new(),
            segment_hints: BTreeMap::new(),
            ip_pattern_classes: Vec::new(),
            feed_runs: BTreeMap::new(),
            issued_at: String::new(),
            purpose: picket_rules::BundlePurpose::Block,
            max_shard_keys: 0,
            next_shard: 0,
            next_cold_shard: 0,
            overrides: None,
            answers_digest: String::new(),
            has_answers: false,
        };
        Arc::new(Ok(VersionInfo {
            bundle: bundle.into(),
            head_id: head_id.into(),
            head,
            spec: Spec {
                id: bundle.into(),
                purpose: BundlePurpose::Block,
                members: vec![Member {
                    feed: feed.into(),
                    position: 0,
                    types: RuleType::ALL.to_vec(),
                    tier: Tier::Hot,
                    downloaded: false,
                    safety_check_against: Vec::new(),
                }],
                max_shard_keys: 0,
                hot_max_mib: None,
                def_hash: String::new(),
            },
            runs: Runs::from([(feed.into(), run_id)]),
            formats: BTreeMap::new(),
        }))
    }

    fn seed_same_text_fixtures() -> (Connection, Entries) {
        use crate::feeds::testkit;
        use crate::store::record::tests::run;
        use picket_rules::classify::{Item, Line};
        use picket_rules::formats::{DomainsAs, Format, parse_line};

        let c = crate::store::control::tests::db();
        let entries = testkit::memory(&c).unwrap();
        let cidr = match parse_line(Format::Plain, DomainsAs::Subdomains, "1.2.3.0/24", false) {
            Line::Items(items) => match items.as_slice() {
                [Item::Rule(r)] => r.clone(),
                other => panic!("unexpected: {other:?}"),
            },
            Line::Skipped => panic!("skipped"),
        };
        let name_block = rule("||3.4^");
        let ip_exc = rule("@@||1.2.3.4^");
        testkit::seed(
            &c,
            entries.registry(),
            "f-cidr",
            Some(1),
            vec![testkit::rule(1, &cidr, "1.2.3.0/24", run(1))],
        )
        .unwrap();
        testkit::seed(
            &c,
            entries.registry(),
            "f-split",
            Some(2),
            vec![
                testkit::rule(1, &name_block, "||3.4^", run(1)),
                testkit::rule(2, &ip_exc, "@@||1.2.3.4^", run(2)),
            ],
        )
        .unwrap();
        (c, entries)
    }

    #[test]
    fn candidate_cache_name_first_does_not_poison_address() {
        use picket_rules::matcher::Outcome;

        let (c, entries) = seed_same_text_fixtures();
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let client = ClientCtx {
            ip: Some("192.0.2.10".parse().unwrap()),
            names: Vec::new(),
            tags: Vec::new(),
        };
        let at_cidr = BundleAt {
            bundle: "b-cidr".into(),
            head: version_at("b-cidr", "head1", "f-cidr", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards: HashMap::new(),
            patterns: None,
            transition: Vec::new(),
            truncated: false,
            previous: None,
            retained: false,
        };
        let caches = ReplayCaches::new(entries);
        let key_for = |v: &Value| CandKey {
            versions: "v1".into(),
            value: v.clone(),
            qtype: 1,
            profile: "p1".into(),
            bundle: "b-cidr".into(),
            retained: false,
        };
        let name_cands = candidates(&c, &caches, &at_cidr, key_for(&name)).unwrap();
        assert_eq!(client.eval(&name_cands, &name, 1).outcome, Outcome::None);
        let ip_cands = candidates(&c, &caches, &at_cidr, key_for(&ip)).unwrap();
        assert_eq!(
            client.eval(&ip_cands, &ip, 1).outcome,
            Outcome::Block,
            "address must not inherit domain-only candidates cached under the same text"
        );
        assert_eq!(caches.candidate_stats(), (0, 2));

        // Canonical forms still reuse cache entries without colliding across kinds.
        let upper = Value::Name(vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec(), b"4".to_vec()]);
        let _ = candidates(&c, &caches, &at_cidr, key_for(&upper)).unwrap();
        let mapped = Value::Ip("::ffff:1.2.3.4".parse().unwrap());
        let mapped_cands = candidates(&c, &caches, &at_cidr, key_for(&mapped)).unwrap();
        assert_eq!(client.eval(&mapped_cands, &mapped, 1).outcome, Outcome::Block);
        assert_eq!(caches.candidate_stats(), (2, 2));
        let mixed_case = Value::Name(vec![b"Example".to_vec(), b"COM".to_vec()]);
        let lower_case = Value::Name(vec![b"example".to_vec(), b"com".to_vec()]);
        let _ = candidates(&c, &caches, &at_cidr, key_for(&mixed_case)).unwrap();
        let _ = candidates(&c, &caches, &at_cidr, key_for(&lower_case)).unwrap();
        assert_eq!(caches.candidate_stats(), (3, 3));
    }

    #[test]
    fn candidate_cache_address_first_does_not_poison_name() {
        use picket_rules::matcher::Outcome;

        let (c, entries) = seed_same_text_fixtures();
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let client = ClientCtx {
            ip: Some("192.0.2.10".parse().unwrap()),
            names: Vec::new(),
            tags: Vec::new(),
        };

        // Plain IP range bundle: name must not receive IP range rows from the address entry.
        let at_cidr = BundleAt {
            bundle: "b-cidr".into(),
            head: version_at("b-cidr", "head1", "f-cidr", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards: HashMap::new(),
            patterns: None,
            transition: Vec::new(),
            truncated: false,
            previous: None,
            retained: false,
        };
        let caches = ReplayCaches::new(entries.clone());
        let key_for = |bundle: &str, v: &Value| CandKey {
            versions: "v1".into(),
            value: v.clone(),
            qtype: 1,
            profile: "p1".into(),
            bundle: bundle.into(),
            retained: false,
        };
        let ip_cands = candidates(&c, &caches, &at_cidr, key_for("b-cidr", &ip)).unwrap();
        assert_eq!(client.eval(&ip_cands, &ip, 1).outcome, Outcome::Block);
        let name_cands = candidates(&c, &caches, &at_cidr, key_for("b-cidr", &name)).unwrap();
        assert!(
            name_cands.rows.is_empty(),
            "name must not inherit IP range candidates cached under the same text"
        );
        assert_eq!(client.eval(&name_cands, &name, 1).outcome, Outcome::None);
        assert_eq!(caches.candidate_stats(), (0, 2));

        // Split-head bundle whose IP shard carries `@@||1.2.3.4^` absent from the domain shard
        // (`||3.4^`): address-first lookup must not suppress the name's block outcome.
        let mut ip_shards = HashMap::new();
        ip_shards.insert("v4/1".into(), version_at("b-split", "head2", "f-split", 2));
        let at_split = BundleAt {
            bundle: "b-split".into(),
            head: version_at("b-split", "head1", "f-split", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards,
            patterns: None,
            transition: Vec::new(),
            truncated: false,
            previous: None,
            retained: false,
        };
        let caches = ReplayCaches::new(entries);
        let ip_cands = candidates(&c, &caches, &at_split, key_for("b-split", &ip)).unwrap();
        assert_eq!(client.eval(&ip_cands, &ip, 1).outcome, Outcome::Exception);
        let name_cands = candidates(&c, &caches, &at_split, key_for("b-split", &name)).unwrap();
        assert_eq!(
            client.eval(&name_cands, &name, 1).outcome,
            Outcome::Block,
            "name must not inherit IP-shard candidates cached under the same text"
        );
        assert_eq!(caches.candidate_stats(), (0, 2));
    }
}
