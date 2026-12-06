//! Publishing what core asks each edge to run (core.md §4, api.md §2, §4; edge.md §13;
//! storage.md §4; decision record 0131).
//!
//! An edge is served a **manifest** (`configs/<fp>.json`) naming what travels in separate
//! channels: its config (its policy, `configs/<fp>/<id>.json`), its secrets envelope
//! (`secrets/<fp>/<id>.json`), its targets (bundle and verdict-set heads, the release offer) and
//! its requests. Each changes on its own: a rotated secret is a new envelope under the same
//! config, a flush a new manifest naming the same config, so an edge applies each apart (#154).
//!
//! - **Rendering:** [`Publisher::render`] renders every edge's config and manifest from the
//!   model, the settings, the release offer, the bundle and verdict-set heads core names, the
//!   edge's requests, what each secret's source says and core's addresses
//!   ([`crate::edges::render()`]). It runs, debounced, after every trigger
//!   ([`Publisher::trigger`]: a configuration commit, a secret set, a request, a release
//!   registration, a hello that changes the release offer or the edge's key, a new head) and
//!   every minute as a safety net (core's addresses, heads published by other modules, a secret
//!   source outside core). Renders are serialised. An edge's unexpected input or render failure
//!   does not discard other edges' publications; the pass still reports an error for retry.
//! - **Sealing:** the envelope holds the values of the secrets the config references, sealed to
//!   the key the edge reported over its authenticated session ([`picket_api::envelope`]). It is
//!   sealed again only when what it must hold changes (a revision, a name, the edge's key); while
//!   a source can't answer for a secret the envelope holds, the envelope stays as it is, so the
//!   edge keeps a value that still works. No key reported yet: no envelope, never a value in the
//!   clear (the edge shows the secrets as waiting).
//! - **Publishing:** a manifest whose id (the BLAKE3 of its canonical bytes) changed is stored
//!   in `edge_manifests`, with the config (`edge_configs`) and envelope (`edge_envelopes`) it
//!   names stored as served, and the versions it names in `edge_named` (when core first named
//!   each there, for `convergence_lag_s`), all in one writer transaction; right after that
//!   commit, inside the writer, the in-memory copy the edge port serves is swapped and the edge's
//!   session is told `changed {etag}`. So what is served, what is stored and what is announced
//!   follow one another in commit order, and a restart serves the same bytes
//!   ([`Publisher::restore`]).
//! - **Holding back:** an edge keeps the config it has when the newer one doesn't fit its memory
//!   budgets (its secrets, release offer and requests still go out, under the config it keeps),
//!   and the manifest it has when the newer one needs a lookup module the edge lacks or is larger
//!   than an edge accepts. The publisher records why (a [`Decision`]). The decision is kept with
//!   the manifest served, under the same lock: a publication swaps both in one step, after its
//!   commit, and a hold changes only the decision. The UI's configuration view reads both
//!   together ([`Publisher::served`]), so it shows what is served with the reason that goes with
//!   it (#177; decision record 0130).
//! - **Requests that stopped applying** (a flush of a provider the edge no longer runs, an
//!   update to a release no longer offered) are retired in the same render, whether or not the
//!   manifest changed, so none stays pending for ever (#154).
//! - **Pins:** when the edge port serves an edge its manifest, core pins the config, the heads,
//!   the verdict sets and the envelope it names for that edge, before the bytes go out
//!   ([`Publisher::pin_served`]). A pin ends when a `have` report whose `fetched` was served at
//!   or after it no longer lists it ([`end_pins`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use picket_api::EdgeConfig;
use picket_api::edge_config::{Manifest, SecretsRef};
use picket_api::session::Have;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::Serialize;
use tokio::sync::Notify;

use crate::config::sources::Read;
use crate::edges::render::{
    EdgeRunning, EdgeState, RenderError, Rendered, Targets, keep, manifest_bytes, render,
};
use crate::error::{CoreError, CoreResult};
use crate::state::{AppState, SharedState};

/// How long renders wait for more triggers before they run.
pub const DEBOUNCE: Duration = Duration::from_millis(300);
/// Every edge is re-rendered at least this often.
pub const RENDER_EVERY: Duration = Duration::from_secs(60);
/// Edges named in the dirty set before it becomes "all" (README §2, Bounded).
const MAX_DIRTY: usize = 4096;
/// Pins are kept for the objects of this many most recent serves per edge (README §2,
/// Bounded: an edge that fetches but never reports `have` can't grow the table for ever).
pub const MAX_PINNED_SERVES: i64 = 64;

/// A sealed secrets envelope (`secrets/<fp>/<id>.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// BLAKE3 of `bytes`: the envelope's version.
    pub id: String,
    /// The id of the edge key it is sealed to.
    pub key: String,
    /// Name → revision of each value it holds (readable without the key).
    pub revisions: BTreeMap<String, String>,
    pub bytes: Bytes,
}

/// What core serves an edge now: its manifest, the config it names and its secrets envelope.
#[derive(Clone, Debug)]
pub struct Published {
    pub edge: String,
    /// BLAKE3 of `bytes`: the manifest's id and the ETag of `configs/<fp>.json`.
    pub id: String,
    /// The manifest's canonical bytes.
    pub bytes: Bytes,
    /// When core published this manifest (`edge_manifests.published_at`).
    pub published_at: String,
    pub manifest: Manifest,
    /// The config's id: the BLAKE3 of `config_bytes`, what the edge reports in `versions.config`.
    pub config_id: String,
    /// The config's canonical bytes, served as `configs/<fp>/<id>.json` and stored as they are.
    pub config_bytes: Bytes,
    /// When core first published the config (`edge_configs.published_at`).
    pub config_published_at: String,
    pub config: Arc<EdgeConfig>,
    /// The envelope the manifest names: `None` when the config needs no secret, or the edge
    /// hasn't reported its key yet.
    pub envelope: Option<Arc<Sealed>>,
    /// Name → revision of each secret the config references that has a value now: what the
    /// envelope holds once it is current.
    pub wanted_secrets: BTreeMap<String, String>,
    /// The config needs secrets but no envelope can be sealed: the edge hasn't reported its key.
    pub waiting_for_key: bool,
    pub missing_heads: Vec<String>,
    pub missing_verdict_sets: Vec<String>,
    pub missing_secrets: Vec<String>,
    pub unavailable_secrets: Vec<String>,
}

impl Published {
    /// What it names, as `(kind, target, id)`: the config, each bundle head, each verdict set
    /// and the envelope (the pins and `edge_named` rows).
    pub fn named(&self) -> Vec<(&'static str, String, String)> {
        let mut v = vec![("config", String::new(), self.config_id.clone())];
        v.extend(
            self.manifest
                .bundles
                .iter()
                .map(|(b, h)| ("bundle", b.clone(), h.clone())),
        );
        v.extend(
            self.manifest
                .verdict_sets
                .iter()
                .map(|(p, h)| ("verdict_set", p.clone(), h.clone())),
        );
        if let Some(e) = &self.envelope {
            v.push(("secrets", String::new(), e.id.clone()));
        }
        v
    }

    /// The targets it names (a held config keeps them).
    pub fn targets(&self) -> Targets {
        Targets {
            bundles: self.manifest.bundles.clone(),
            verdict_sets: self.manifest.verdict_sets.clone(),
            missing_heads: self.missing_heads.clone(),
            missing_verdict_sets: self.missing_verdict_sets.clone(),
        }
    }
}

/// An edge's secrets key as core stores it (`edge_keys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeKey {
    pub id: String,
    pub public: [u8; 32],
}

/// What becomes of an edge's envelope in a render.
#[derive(Debug, PartialEq, Eq)]
enum EnvelopePlan {
    /// The config needs no secret (or none whose source answers and none the edge holds).
    None,
    /// The config needs secrets and the edge hasn't reported its key.
    WaitingForKey,
    /// The current envelope stays: it holds what is wanted, or a source can't answer for a
    /// secret it holds (the edge keeps the value it has).
    Keep,
    /// A new envelope with the wanted values.
    Seal,
}

/// Decides the envelope for `r` (module docs, Sealing).
fn plan_envelope(r: &Rendered, key: Option<&EdgeKey>, current: Option<&Sealed>) -> EnvelopePlan {
    if r.secrets.is_empty() && r.unavailable_secrets.is_empty() {
        return EnvelopePlan::None;
    }
    let Some(key) = key else {
        return EnvelopePlan::WaitingForKey;
    };
    if let Some(cur) = current {
        // A source can't answer for a value the edge holds: core can't seal that value again
        // (it has only the sealed copy), so the current envelope stays, even when the edge's
        // key changed since. The edge opens it with its previous key (`secrets.key.previous`)
        // until the source answers and core seals a new one.
        let holds_unanswered = r
            .unavailable_secrets
            .iter()
            .any(|n| cur.revisions.contains_key(n));
        if holds_unanswered || (cur.key == key.id && cur.revisions == r.secrets) {
            return EnvelopePlan::Keep;
        }
    }
    if r.secrets.is_empty() {
        EnvelopePlan::None
    } else {
        EnvelopePlan::Seal
    }
}

/// A render's outcome for one edge, ready to compare with what is served and to publish.
struct Candidate {
    edge: String,
    r: Rendered,
    manifest_bytes: Vec<u8>,
    manifest_id: String,
    envelope: Option<Arc<Sealed>>,
    waiting_for_key: bool,
    /// Swapped in with the manifest, after the commit ([`Served`]).
    decision: Decision,
}

/// Why core keeps serving an edge an older config (or manifest) than the one it would render now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(rename = "EdgeConfigHeld")]
pub struct Held {
    pub reason: HeldReason,
    /// The reason in words.
    pub message: String,
}

const MIB: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "EdgeConfigHeldReason")]
pub enum HeldReason {
    /// A bundle new to the edge doesn't fit its memory budgets, the budgets were lowered below
    /// what it runs, or the verdict sets its lookup providers need are larger than its whole
    /// bundle budget on their own (bundles.md §2 Budget).
    OverBudget,
    /// A synchronous lookup provider needs a module the edge doesn't report.
    MissingModule,
    /// The config, its manifest or its secrets envelope would be larger than an edge accepts
    /// (`picket_api::edge_limits`, `picket_api::envelope`).
    TooLarge,
    /// Core can't encrypt the secrets the config needs to the key the edge reported.
    CannotSeal,
}

/// A bundle an edge's budgets keep on an older version, or out of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct KeptBundle {
    pub bundle: String,
    /// The version the edge keeps; none while the bundle is kept out.
    pub kept: Option<String>,
    /// The version core would name if it fitted.
    pub wanted: String,
}

/// The publisher's last decision for one edge, from its latest render of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// Set while core keeps serving the edge an older config.
    pub held: Option<Held>,
    /// Bundles its budgets keep on an older version or out (bundles.md §2 Budget).
    pub kept: Vec<KeptBundle>,
}

impl Held {
    /// Why an edge keeps the manifest it has when its new one failed to render with `e`; none
    /// for an error that stops the render instead.
    fn of_render(e: &RenderError) -> Option<Self> {
        match e {
            RenderError::MissingModule { module, provider, .. } => Some(Held {
                reason: HeldReason::MissingModule,
                message: format!(
                    "The edge doesn't report lookup module {module}, which synchronous provider {provider} needs, so core holds the new configuration back"
                ),
            }),
            // Validation leaves room for what is added at publish time; past it the edge would
            // refuse the whole object (#172).
            RenderError::TooLarge { reason, .. } => Some(Held {
                reason: HeldReason::TooLarge,
                message: format!(
                    "The new configuration is larger than an edge accepts ({reason}), so core holds it back"
                ),
            }),
            RenderError::CannotSeal { reason, .. } => Some(Held {
                reason: HeldReason::CannotSeal,
                message: format!(
                    "Core can't encrypt the new configuration's secrets for this edge ({reason}), so it holds it back"
                ),
            }),
            RenderError::UnknownEdge(_) | RenderError::Serialize(_) => None,
        }
    }
}

impl Decision {
    /// The budgets' decision for an edge. While it holds, an edge core serves keeps its config
    /// and targets, and its secrets, release offer and requests still go out (decision record
    /// 0131); an edge core serves nothing yet waits for its first manifest.
    fn of_budget(has_current: bool, r: &crate::compiler::budget::Resolved) -> Self {
        let still = if has_current {
            " Secrets and requests still go out."
        } else {
            ""
        };
        let message = match (r.verdict_directory_hold, r.hold.as_deref()) {
            (Some(bytes), _) => Some(format!(
                "The verdict sets this edge's lookup providers need take {} MiB of memory, more than its whole bundle budget of {} MiB. {} Raise memory.bundle_budget_mib to at least {} MiB.{still}",
                bytes.div_ceil(MIB),
                r.budget / MIB,
                if has_current {
                    "Core keeps serving the current configuration, and other changes wait."
                } else {
                    "The first configuration is waiting."
                },
                bytes.div_ceil(MIB)
            )),
            (None, Some(b)) if has_current => Some(format!(
                "Bundle {b} doesn't fit the edge's memory budgets. Core keeps serving the current configuration while other changes to it wait. The bundles need {} of {} available bytes and the overlays need {} of {}.{still}",
                r.total, r.budget, r.overlay, r.overlay_budget
            )),
            (None, Some(b)) => Some(format!(
                "Bundle {b} doesn't fit the edge's memory budgets. The first configuration is waiting. The bundles need {} of {} available bytes and the overlays need {} of {}.",
                r.total, r.budget, r.overlay, r.overlay_budget
            )),
            _ => None,
        };
        let held = message.map(|message| Held {
            reason: HeldReason::OverBudget,
            message,
        });
        let kept = r
            .kept
            .iter()
            .map(|(bundle, kept, wanted)| KeptBundle {
                bundle: bundle.clone(),
                kept: (!kept.is_empty()).then(|| kept.clone()),
                wanted: wanted.clone(),
            })
            .collect();
        Decision { held, kept }
    }
}

/// The manifest core serves each edge, and the publisher's [`Decision`] that explains it. Both
/// change under this one lock: a publication swaps an edge's manifest and its decision in the
/// same step, and a hold or an unchanged manifest records only the decision. So a reader
/// ([`Publisher::served`]) never pairs one render's manifest with another render's decision
/// (#177).
#[derive(Debug, Default)]
struct Served {
    objects: HashMap<String, Arc<Published>>,
    decisions: HashMap<String, Decision>,
}

#[derive(Debug, Default)]
enum Dirty {
    #[default]
    None,
    Some(BTreeSet<String>),
    All,
}

/// Renders, stores and announces what each edge runs.
pub struct Publisher {
    /// What each edge is served, and why ([`Served`]).
    current: Arc<Mutex<Served>>,
    dirty: Mutex<Dirty>,
    wake: Notify,
    render_lock: tokio::sync::Mutex<()>,
    served_seq: AtomicI64,
    last_pinned: Mutex<HashMap<String, String>>,
    debounce: Duration,
    /// Set (under the dirty set's lock) when the loop takes the dirty set, cleared once that
    /// render ended: with an empty dirty set, nothing is left to render ([`Publisher::idle`]).
    rendering: AtomicBool,
    /// Bumped when edges are marked and when a render ends ([`Publisher::activity`]).
    activity: tokio::sync::watch::Sender<u64>,
}

impl Default for Publisher {
    fn default() -> Self {
        Self::new(DEBOUNCE)
    }
}

impl Publisher {
    pub fn new(debounce: Duration) -> Self {
        Self {
            current: Default::default(),
            dirty: Mutex::new(Dirty::None),
            wake: Notify::new(),
            render_lock: tokio::sync::Mutex::new(()),
            served_seq: AtomicI64::new(0),
            last_pinned: Default::default(),
            debounce,
            rendering: AtomicBool::new(false),
            activity: tokio::sync::watch::Sender::new(0),
        }
    }

    /// True when no edge waits for a render and none runs (tests: a manifest a build's
    /// publication asks for has been rendered and announced).
    pub fn idle(&self) -> bool {
        // The dirty set first: the loop sets `rendering` before it releases that lock.
        let empty = self
            .dirty
            .lock()
            .map(|d| matches!(*d, Dirty::None))
            .unwrap_or(true);
        empty && !self.rendering.load(Ordering::SeqCst)
    }

    /// Changes whenever what [`Publisher::idle`] reports may have changed.
    pub fn activity(&self) -> tokio::sync::watch::Receiver<u64> {
        self.activity.subscribe()
    }

    /// Asks for `edge`'s manifest (or every edge's, with `None`) to be re-rendered soon.
    pub fn trigger(&self, edge: Option<&str>) {
        self.mark(edge);
        self.wake.notify_one();
    }

    /// Marks `edge` (every edge with `None`) for the next render without waking the loop: for
    /// the loop itself, which renders next anyway. Waking itself would leave a stored permit, so
    /// its next wait would return at once for an empty turn (README §2 Bounded).
    fn mark(&self, edge: Option<&str>) {
        if let Ok(mut d) = self.dirty.lock() {
            *d = match (std::mem::take(&mut *d), edge) {
                (Dirty::All, _) | (_, None) => Dirty::All,
                (Dirty::None, Some(e)) => Dirty::Some(BTreeSet::from([e.to_string()])),
                (Dirty::Some(mut s), Some(e)) => {
                    s.insert(e.to_string());
                    if s.len() > MAX_DIRTY {
                        Dirty::All
                    } else {
                        Dirty::Some(s)
                    }
                }
            };
        }
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// What core serves `edge` now.
    pub fn current(&self, edge: &str) -> Option<Arc<Published>> {
        self.current.lock().ok()?.objects.get(edge).cloned()
    }

    /// The manifest core serves `edge` now ([`Publisher::current`]) and why, read together under
    /// one lock ([`Served`]): from the publisher's latest render of the edge, whether a newer
    /// config is held back, and the bundles its budgets keep back.
    pub fn served(&self, edge: &str) -> (Option<Arc<Published>>, Decision) {
        match self.current.lock() {
            Ok(s) => (
                s.objects.get(edge).cloned(),
                s.decisions.get(edge).cloned().unwrap_or_default(),
            ),
            Err(_) => (None, Decision::default()),
        }
    }

    /// Records `d` for `edge`, whose served manifest stays as it is.
    fn decide(&self, edge: &str, d: Decision) {
        if let Ok(mut s) = self.current.lock() {
            s.decisions.insert(edge.to_owned(), d);
        }
    }

    /// Loads what each edge was last given from durable storage (README §2 Restarts; bundles.md
    /// §2 Budget; core.md §4): its newest manifest (`edge_manifests`) with the config and
    /// envelope it names, exactly as served, never rebuilt from secret values. Call at start
    /// before the first render, so the budgets resolve against what each edge runs: an edge kept
    /// on a bundle's older head stays on it, a held config stays held, and an envelope whose
    /// secrets are unchanged is served again as it is. An edge whose stored objects are
    /// incomplete is left out and gets a new manifest from the first render. Returns how many
    /// edges were restored.
    pub async fn restore(&self, state: &SharedState) -> CoreResult<usize> {
        let model = state.config.model().await?;
        let edges: Vec<String> = model.edges.keys().cloned().collect();
        let restored: Vec<Published> = state
            .db
            .read(move |c| {
                let mut out = Vec::new();
                for e in &edges {
                    match load_published(c, e) {
                        Ok(Some(p)) => out.push(p),
                        Ok(None) => {}
                        Err(why) => {
                            tracing::warn!(edge = %e, why, "a stored edge manifest can't be served again; the edge gets a new one");
                        }
                    }
                }
                Ok::<_, CoreError>(out)
            })
            .await?;
        let n = restored.len();
        if let Ok(mut cur) = self.current.lock() {
            for p in restored {
                cur.objects.insert(p.edge.clone(), Arc::new(p));
            }
        }
        Ok(n)
    }

    /// Reads where `served_seq` continues from (at start).
    pub fn load_served_seq(&self, c: &Connection) -> rusqlite::Result<()> {
        let n: i64 = c.query_row(
            "SELECT max(coalesce((SELECT max(served_seq) FROM edge_manifests), 0),
                        coalesce((SELECT max(served_seq) FROM edge_pins), 0))",
            [],
            |r| r.get(0),
        )?;
        self.served_seq.store(n, Ordering::SeqCst);
        Ok(())
    }

    /// The debounced render loop, until shutdown.
    pub async fn run(self: Arc<Self>, state: SharedState) {
        let mut every = tokio::time::interval(RENDER_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        every.tick().await;
        loop {
            if !self.wait(&state.shutdown, &mut every).await {
                return;
            }
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.debounce) => {}
            }
            let dirty = self
                .dirty
                .lock()
                .map(|mut d| {
                    let taken = std::mem::take(&mut *d);
                    if !matches!(taken, Dirty::None) {
                        self.rendering.store(true, Ordering::SeqCst);
                    }
                    taken
                })
                .unwrap_or_default();
            let only = match dirty {
                Dirty::None => continue,
                Dirty::All => None,
                Dirty::Some(s) => Some(s),
            };
            let rendered = self.render(&state, only.clone()).await;
            if let Err(e) = &rendered {
                tracing::warn!(error = %e, "rendering edge configs failed; retrying");
                // Marked and woken: the loop retries after the pause below. Marked before
                // `rendering` clears, so the publisher never reads idle in between.
                match only {
                    None => self.trigger(None),
                    Some(s) => s.iter().for_each(|e| self.trigger(Some(e))),
                }
            }
            self.rendering.store(false, Ordering::SeqCst);
            self.activity.send_modify(|n| *n = n.wrapping_add(1));
            if rendered.is_err() {
                tokio::select! {
                    _ = state.shutdown.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        }
    }

    /// Waits for a trigger, or for the periodic render, which marks every edge. False at
    /// shutdown.
    async fn wait(
        &self,
        shutdown: &tokio_util::sync::CancellationToken,
        every: &mut tokio::time::Interval,
    ) -> bool {
        tokio::select! {
            _ = shutdown.cancelled() => false,
            _ = self.wake.notified() => true,
            _ = every.tick() => {
                self.mark(None);
                true
            }
        }
    }

    /// The per-edge render inputs besides the model, for `edge` (also the UI's preview).
    pub async fn edge_state(
        &self,
        state: &AppState,
        def: &crate::config::model::EdgeDef,
        shared: &SharedInputs,
    ) -> CoreResult<EdgeState> {
        let edge = &def.id;
        let live = state.edges.hub.live(edge);
        let hello = live
            .hello
            .as_ref()
            .filter(|_| live.hello_key.as_ref() == Some(&def.key));
        let bundle_heads = shared.bundle_heads.clone();
        Ok(EdgeState {
            lookup_modules: hello.map(|h| h.lookup_modules.clone()),
            bundle_heads,
            verdict_set_heads: shared.verdict_sets.clone(),
            release: shared.release.clone(),
            running: EdgeRunning {
                version: hello.map(|h| h.edge_version.clone()),
                arch: hello.map(|h| h.arch.clone()),
            },
            requests: crate::edges::requests(&state.db, edge).await?,
            secrets: shared.secrets.clone(),
            lanca_root: Some(shared.lanca_root.clone()),
        })
    }

    /// Renders `only` these edges (every edge with `None`) and publishes those whose manifest
    /// changed. Per-edge failures leave the others publishable, then return an error for retry;
    /// failures loading shared inputs or committing the publication still fail the whole pass.
    pub async fn render(&self, state: &SharedState, only: Option<BTreeSet<String>>) -> CoreResult<()> {
        let _serial = self.render_lock.lock().await;
        let model = state.config.model().await?;
        let shared = SharedInputs::load(state, &model).await?;
        let mut failed = None;
        let mut changed: Vec<Candidate> = Vec::new();
        let mut retire: Vec<(String, super::render::Retire)> = Vec::new();
        let mut budgets: Vec<(String, crate::compiler::budget::Resolved)> = Vec::new();
        // Compaction builds the overlay budgets ask for: bundle → (parts, edge names).
        let mut compact: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        // Verdict sets whose new base the overlay budgets ask for (bundles.md §5).
        let mut rebase_sets: BTreeSet<String> = BTreeSet::new();
        for (edge, def) in &model.edges {
            if only.as_ref().is_some_and(|o| !o.contains(edge)) {
                continue;
            }
            let mut es = match self.edge_state(state, def, &shared).await {
                Ok(es) => es,
                Err(e) => {
                    tracing::warn!(edge, error = %e, "loading edge render inputs failed");
                    failed = Some(e);
                    continue;
                }
            };
            // Bundle heads within the edge's budget (bundles.md §2 Budget).
            let current = self.current(edge);
            let named = current.as_ref().map(|p| &p.manifest.bundles);
            // Both budgets, against what the edge would run (bundles.md §2 Budget, §5).
            let resolved = crate::compiler::budget::resolve(
                &crate::compiler::budget::Budgets {
                    sets: shared.verdict_overlays.clone(),
                    verdict_directories: shared.verdict_directories,
                    ..crate::compiler::budget::Budgets::of_mib(
                        def.settings.bundle_budget_mib,
                        def.settings.overlay_budget(def.platform),
                    )
                },
                &shared.needed,
                &shared.bundle_heads,
                named,
                &shared.head_sizes,
                &shared.overlay_parts,
            );
            for (b, parts) in &resolved.compact {
                compact
                    .entry(b.clone())
                    .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()))
                    .0
                    .extend(parts.iter().cloned());
                if let Some(e) = compact.get_mut(b) {
                    e.1.insert(def.name.clone());
                }
            }
            rebase_sets.extend(resolved.rebase_sets.iter().cloned());
            es.bundle_heads = resolved.heads.clone();
            let decision = Decision::of_budget(current.is_some(), &resolved);
            budgets.push((edge.clone(), resolved));
            let rendered = match (&decision.held, current.as_ref()) {
                // Over its budgets (a bundle new to the edge, or the verdict directories): its
                // config and targets stay as they are, and the decision says why; its secrets,
                // release offer and requests still go out (#154).
                (Some(_), Some(p)) => keep(&model, edge, (*p.config).clone(), p.targets(), &es),
                // Core serves the edge nothing yet: its first manifest waits.
                (Some(_), None) => {
                    self.decide(edge, decision);
                    continue;
                }
                (None, _) => render(&model, edge, &es),
            };
            // A request is retired only with a candidate that is served: one held back keeps the
            // manifest that still carries it.
            let built = match rendered {
                Ok(r) => {
                    let retiring: Vec<_> = r.retire.iter().map(|x| (edge.clone(), x.clone())).collect();
                    candidate(edge, r, &shared, current.as_deref(), decision.clone())
                        .inspect(|_| retire.extend(retiring))
                }
                Err(e) => Err(e),
            };
            let cand = match built {
                Ok(cand) => cand,
                Err(e) => match Held::of_render(&e) {
                    // The edge keeps the manifest it has, and the decision says why.
                    Some(held) => {
                        tracing::warn!(edge, error = %e, "keeping the previous edge configuration");
                        self.decide(
                            edge,
                            Decision {
                                held: Some(held),
                                ..decision
                            },
                        );
                        continue;
                    }
                    None => {
                        tracing::warn!(edge, error = %e, "rendering edge configuration failed");
                        failed = Some(CoreError::Other(e.into()));
                        continue;
                    }
                },
            };
            if let Some(p) = current.filter(|p| p.id == cand.manifest_id) {
                // The same manifest; what it lacks may be known better now (one read back at start).
                let r = &cand.r;
                let now = (
                    &r.missing_heads,
                    &r.missing_verdict_sets,
                    &r.missing_secrets,
                    &r.unavailable_secrets,
                    &r.secrets,
                    cand.waiting_for_key,
                );
                let was = (
                    &p.missing_heads,
                    &p.missing_verdict_sets,
                    &p.missing_secrets,
                    &p.unavailable_secrets,
                    &p.wanted_secrets,
                    p.waiting_for_key,
                );
                if let Ok(mut cur) = self.current.lock() {
                    if now != was {
                        let mut q = (*p).clone();
                        q.missing_heads.clone_from(&r.missing_heads);
                        q.missing_verdict_sets.clone_from(&r.missing_verdict_sets);
                        q.missing_secrets.clone_from(&r.missing_secrets);
                        q.unavailable_secrets.clone_from(&r.unavailable_secrets);
                        q.wanted_secrets.clone_from(&r.secrets);
                        q.waiting_for_key = cand.waiting_for_key;
                        cur.objects.insert(edge.clone(), Arc::new(q));
                    }
                    cur.decisions.insert(edge.clone(), cand.decision);
                }
                continue;
            }
            // Its decision is recorded when the manifest is swapped in, after the commit.
            changed.push(cand);
        }
        over_budget_alerts(state, budgets).await?;
        for p in &rebase_sets {
            crate::lookups::verdict_sets::request_base(state, p);
        }
        // The largest overlays first, as their bundles' compaction builds (bundles.md §5; core.md
        // §3 P2); a request for a bundle already waiting merges into it.
        for (bundle, (parts, edges)) in compact {
            state.compiler.request(
                state,
                &bundle,
                crate::compiler::Request {
                    reasons: edges
                        .iter()
                        .take(8)
                        .map(|e| format!("overlay budget of edge {e}"))
                        .collect(),
                    compact: parts,
                    ..crate::compiler::Request::default()
                },
                crate::scheduler::Priority::P2,
            );
        }
        if only.is_none()
            && let Ok(mut cur) = self.current.lock()
        {
            cur.objects.retain(|e, _| model.edges.contains_key(e));
            cur.decisions.retain(|e, _| model.edges.contains_key(e));
        }
        // Requests retire in the transaction that stores the manifests leaving them out, so a
        // request reads as retired exactly when no manifest core serves carries it, and a
        // failure between the two can't leave a withdrawn request to come back later.
        if changed.is_empty() {
            retire_requests(state, retire).await?;
        } else {
            self.publish(state, changed, retire).await?;
        }
        failed.map_or(Ok(()), Err)
    }

    /// Stores, swaps in and announces changed manifests, in one writer transaction (module
    /// docs). Each manifest's decision is swapped in with it.
    async fn publish(
        &self,
        state: &SharedState,
        changed: Vec<Candidate>,
        retire: Vec<(String, super::render::Retire)>,
    ) -> CoreResult<()> {
        let current = self.current.clone();
        let hub = state.edges.hub.clone();
        let published = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let now = crate::util::now_ts();
                let mut out = Vec::new();
                for cand in changed {
                    let Candidate {
                        edge,
                        r,
                        manifest_bytes,
                        manifest_id,
                        envelope,
                        waiting_for_key,
                        decision,
                    } = cand;
                    let body = String::from_utf8(r.config_bytes.clone())
                        .map_err(|e| CoreError::Other(anyhow::anyhow!("config bytes: {e}")))?;
                    tx.execute(
                        "INSERT INTO edge_configs(config_id, edge_id, published_at, body_json) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(config_id) DO NOTHING",
                        params![r.config_id, edge, now, body],
                    )?;
                    let config_published_at: String = tx.query_row(
                        "SELECT published_at FROM edge_configs WHERE config_id = ?1",
                        [&r.config_id],
                        |row| row.get(0),
                    )?;
                    if let Some(e) = &envelope {
                        let revisions = serde_json::to_string(&e.revisions)
                            .map_err(|err| CoreError::Other(err.into()))?;
                        tx.execute(
                            "INSERT INTO edge_envelopes(envelope_id, edge_id, key_id, revisions_json, body, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(envelope_id) DO NOTHING",
                            params![e.id, edge, e.key, revisions, e.bytes.as_ref(), now],
                        )?;
                    }
                    let manifest_body = String::from_utf8(manifest_bytes.clone())
                        .map_err(|e| CoreError::Other(anyhow::anyhow!("manifest bytes: {e}")))?;
                    tx.execute(
                        "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                         VALUES (?1, ?2, (SELECT coalesce(max(pub_seq), 0) + 1 FROM edge_manifests), ?3, ?4)
                         ON CONFLICT(manifest_id) DO UPDATE SET pub_seq = excluded.pub_seq, published_at = excluded.published_at",
                        params![manifest_id, edge, now, manifest_body],
                    )?;
                    let p = Published {
                        edge: edge.clone(),
                        id: manifest_id,
                        bytes: Bytes::from(manifest_bytes),
                        published_at: now.clone(),
                        manifest: r.manifest,
                        config_id: r.config_id,
                        config_bytes: Bytes::from(r.config_bytes),
                        config_published_at,
                        config: Arc::new(r.config),
                        envelope,
                        wanted_secrets: r.secrets,
                        waiting_for_key,
                        missing_heads: r.missing_heads,
                        missing_verdict_sets: r.missing_verdict_sets,
                        missing_secrets: r.missing_secrets,
                        unavailable_secrets: r.unavailable_secrets,
                    };
                    name_versions(&tx, &p, &now)?;
                    out.push((p, decision));
                }
                let retired = retire_in(&tx, &retire)?;
                // The served map is held across the commit and the swap: no reader sees the old
                // manifest (with a request already retired in core.db) between the two.
                let mut cur = current.lock().ok();
                tx.commit()?;
                if retired > 0 {
                    tracing::info!(requests = retired, "edge requests that no longer apply were retired");
                }
                // Right after the commit, in commit order (module docs).
                let mut names = Vec::new();
                if let Some(cur) = cur.as_mut() {
                    for (p, decision) in out {
                        hub.notify_changed(&p.edge, &p.id);
                        names.push((p.edge.clone(), p.config_id.clone(), p.envelope.as_ref().map(|e| e.id.clone())));
                        cur.decisions.insert(p.edge.clone(), decision);
                        cur.objects.insert(p.edge.clone(), Arc::new(p));
                    }
                }
                Ok::<_, CoreError>(names)
            })
            .await?;
        for (edge, config, envelope) in published {
            tracing::info!(
                edge = %edge,
                config = %picket_api::ids::short_id(&config),
                secrets = %envelope.as_deref().map(picket_api::ids::short_id).unwrap_or_default(),
                "edge manifest published"
            );
        }
        Ok(())
    }

    /// What core serves `edge`, rendering it first if core holds none yet.
    pub async fn current_or_render(&self, state: &SharedState, edge: &str) -> CoreResult<Arc<Published>> {
        if self.current(edge).is_none() {
            self.render(state, Some(BTreeSet::from([edge.to_string()])))
                .await?;
        }
        let published = self
            .current(edge)
            .ok_or_else(|| CoreError::NotFound(format!("no config for edge {edge:?}")))?;
        // A cached publication may precede a downgrade or replacement of the edge.
        if published.config.lookup_providers.is_empty() {
            return Ok(published);
        }
        let id = edge.to_owned();
        let hello = state
            .db
            .read(move |c| crate::config::store::lookup_report(c, &id, None))
            .await?;
        let reported = hello.as_ref().map(|h| h.lookup_modules.as_slice());
        for (id, provider) in &published.config.lookup_providers {
            if !super::render::supports_lookup(reported, &provider.module) {
                return Err(CoreError::Conflict(format!(
                    "edge {edge:?} needs lookup module {:?} for synchronous provider {id:?}",
                    provider.module
                )));
            }
        }
        Ok(published)
    }

    /// Pins what `p` names for its edge before its manifest is served (storage.md §4 Pins).
    pub async fn pin_served(&self, state: &AppState, p: &Arc<Published>) -> CoreResult<()> {
        if self
            .last_pinned
            .lock()
            .ok()
            .and_then(|m| m.get(&p.edge).cloned())
            .as_deref()
            == Some(p.id.as_str())
        {
            return Ok(());
        }
        let seq = self.served_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (edge, id, named) = (p.edge.clone(), p.id.clone(), p.named());
        state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let now = crate::util::now_ts();
                tx.execute(
                    "UPDATE edge_manifests SET served_seq = ?1 WHERE manifest_id = ?2",
                    params![seq, id],
                )?;
                for (kind, target, nid) in &named {
                    tx.execute(
                        "INSERT INTO edge_pins(edge_id, kind, target, id, served_seq, pinned_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(edge_id, kind, target, id) DO UPDATE SET served_seq = excluded.served_seq",
                        params![edge, kind, target, nid, seq, now],
                    )?;
                }
                tx.execute(
                    "DELETE FROM edge_pins WHERE edge_id = ?1 AND served_seq < (
                       SELECT min(s) FROM (SELECT DISTINCT served_seq AS s FROM edge_pins WHERE edge_id = ?1
                                           ORDER BY served_seq DESC LIMIT ?2))",
                    params![edge, MAX_PINNED_SERVES],
                )?;
                tx.commit()?;
                Ok::<_, CoreError>(())
            })
            .await?;
        if let Ok(mut m) = self.last_pinned.lock() {
            m.insert(p.edge.clone(), p.id.clone());
        }
        Ok(())
    }
}

/// Decides `r`'s envelope, sealing a new one when its secrets changed, and fills its manifest.
/// `Err(RenderError::TooLarge)` when the edge would refuse the envelope or the finished manifest
/// (decision record 0130), and `Err(RenderError::CannotSeal)` when its secrets can't be sealed to
/// its key: the publisher then holds the edge on what it has, as for a config past the bounds.
fn candidate(
    edge: &str,
    mut r: Rendered,
    shared: &SharedInputs,
    current: Option<&Published>,
    decision: Decision,
) -> Result<Candidate, RenderError> {
    let too_large = |reason: String| RenderError::TooLarge {
        edge: edge.to_owned(),
        reason,
    };
    let key = shared.keys.get(edge);
    let cur_env = current.and_then(|p| p.envelope.clone());
    let plan = plan_envelope(&r, key, cur_env.as_deref());
    let envelope = match (plan, key) {
        (EnvelopePlan::Keep, _) => cur_env,
        (EnvelopePlan::Seal, Some(key)) => {
            let sealed = seal(edge, key, &r.secrets, &shared.secrets)?;
            let size = u64::try_from(sealed.bytes.len()).unwrap_or(u64::MAX);
            if size > picket_api::envelope::MAX_ENVELOPE {
                return Err(too_large(format!(
                    "its secrets envelope is {size} bytes, more than the {} an edge accepts",
                    picket_api::envelope::MAX_ENVELOPE
                )));
            }
            Some(Arc::new(sealed))
        }
        _ => None,
    };
    let waiting_for_key = matches!(plan_envelope(&r, key, None), EnvelopePlan::WaitingForKey);
    r.manifest.secrets = envelope.as_ref().map(|e| SecretsRef {
        id: e.id.clone(),
        key: e.key.clone(),
    });
    let (manifest_bytes, manifest_id) = manifest_bytes(&r.manifest)?;
    if let Err(reason) = picket_api::edge_limits::check_object(&manifest_bytes) {
        return Err(too_large(format!("its manifest: {reason}")));
    }
    Ok(Candidate {
        edge: edge.to_owned(),
        r,
        manifest_bytes,
        manifest_id,
        envelope,
        waiting_for_key,
        decision,
    })
}

/// Seals the values of `wanted` (name → revision) for `edge` under its key. A failure is this
/// edge's alone (its key, its number of secrets), so it is a [`RenderError`] the publisher holds
/// the edge on, never one that stops the render for every edge.
fn seal(
    edge: &str,
    key: &EdgeKey,
    wanted: &BTreeMap<String, String>,
    reads: &BTreeMap<String, Read>,
) -> Result<Sealed, RenderError> {
    let cannot_seal = |reason: String| RenderError::CannotSeal {
        edge: edge.to_owned(),
        reason,
    };
    let mut values = BTreeMap::new();
    let mut revisions = BTreeMap::new();
    for (n, rev) in wanted {
        if let Some(Read::Value { value, revision }) = reads.get(n) {
            values.insert(n.clone(), value.clone());
            revisions.insert(n.clone(), revision.clone());
        } else {
            return Err(cannot_seal(format!(
                "secret {n} at revision {rev} has no value to seal"
            )));
        }
    }
    let env = picket_api::envelope::seal(edge, &key.public, &revisions, &values).map_err(|e| match e {
        picket_api::envelope::EnvelopeError::TooMany => RenderError::TooLarge {
            edge: edge.to_owned(),
            reason: format!(
                "its secrets envelope would hold {} secrets, more than the {} an edge accepts",
                values.len(),
                picket_api::envelope::MAX_SECRETS
            ),
        },
        e => cannot_seal(e.to_string()),
    })?;
    let bytes = env.to_bytes();
    Ok(Sealed {
        id: picket_api::ids::object_id(&bytes),
        key: key.id.clone(),
        revisions,
        bytes: Bytes::from(bytes),
    })
}

/// Loads `edge`'s newest manifest with what it names, as served (`None`: none stored).
fn load_published(c: &Connection, edge: &str) -> Result<Option<Published>, String> {
    let row: Option<(String, String, String)> = c
        .query_row(
            "SELECT manifest_id, body_json, published_at FROM edge_manifests WHERE edge_id = ?1
             ORDER BY pub_seq DESC LIMIT 1",
            [edge],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((id, body, published_at)) = row else {
        return Ok(None);
    };
    if picket_api::ids::object_id(body.as_bytes()) != id {
        return Err("the manifest's bytes don't give its id".into());
    }
    let manifest: Manifest =
        serde_json::from_str(&body).map_err(|e| format!("the manifest doesn't parse: {e}"))?;
    let (config_body, config_published_at): (String, String) = c
        .query_row(
            "SELECT body_json, published_at FROM edge_configs WHERE config_id = ?1 AND edge_id = ?2",
            params![manifest.config, edge],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or("the config it names is gone")?;
    if picket_api::ids::object_id(config_body.as_bytes()) != manifest.config {
        return Err("the config's bytes don't give its id".into());
    }
    let config: EdgeConfig =
        serde_json::from_str(&config_body).map_err(|e| format!("the config doesn't parse: {e}"))?;
    let envelope = match &manifest.secrets {
        None => None,
        Some(s) => {
            let (key, revisions, bytes): (String, String, Vec<u8>) = c
                .query_row(
                    "SELECT key_id, revisions_json, body FROM edge_envelopes WHERE envelope_id = ?1 AND edge_id = ?2",
                    params![s.id, edge],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or("the secrets envelope it names is gone")?;
            let revisions: BTreeMap<String, String> = serde_json::from_str(&revisions)
                .map_err(|e| format!("the envelope's revisions don't parse: {e}"))?;
            Some(Arc::new(Sealed {
                id: s.id.clone(),
                key,
                revisions,
                bytes: Bytes::from(bytes),
            }))
        }
    };
    Ok(Some(Published {
        edge: edge.to_owned(),
        id,
        bytes: Bytes::from(body.into_bytes()),
        published_at,
        manifest,
        config_id: picket_api::ids::object_id(config_body.as_bytes()),
        config_bytes: Bytes::from(config_body.into_bytes()),
        config_published_at,
        config: Arc::new(config),
        wanted_secrets: envelope.as_ref().map(|e| e.revisions.clone()).unwrap_or_default(),
        envelope,
        waiting_for_key: false,
        missing_heads: Vec::new(),
        missing_verdict_sets: Vec::new(),
        missing_secrets: Vec::new(),
        unavailable_secrets: Vec::new(),
    }))
}

/// Retires the requests renders found no longer apply (`(edge, kind, provider, reason)`, #154),
/// in one writer transaction; the next render no longer reads them.
async fn retire_requests(
    state: &SharedState,
    retire: Vec<(String, super::render::Retire)>,
) -> CoreResult<()> {
    if retire.is_empty() {
        return Ok(());
    }
    let n = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let n = retire_in(&tx, &retire)?;
            tx.commit()?;
            Ok::<_, CoreError>(n)
        })
        .await?;
    tracing::info!(requests = n, "edge requests that no longer apply were retired");
    Ok(())
}

/// Retires requests in `tx`, by id: a request made since the render read its state stays as it
/// is.
fn retire_in(
    tx: &rusqlite::Transaction<'_>,
    retire: &[(String, super::render::Retire)],
) -> rusqlite::Result<usize> {
    let now = crate::util::now_ts();
    let mut n = 0;
    for (edge, r) in retire {
        n += tx.execute(
            "UPDATE edge_requests SET retired_at = ?5, retired_reason = ?6
             WHERE edge_id = ?1 AND kind = ?2 AND provider = ?3 AND request_id = ?4 AND retired_at IS NULL",
            params![edge, r.kind, r.provider, r.request_id, now, r.reason],
        )?;
    }
    Ok(n)
}

/// Render inputs shared by every edge.
pub struct SharedInputs {
    /// What each secret's source says now, for every secret a lookup provider references.
    pub secrets: BTreeMap<String, Read>,
    /// Each edge's secrets key (`edge_keys`).
    pub keys: BTreeMap<String, EdgeKey>,
    /// Each bundle's current head (before per-edge budgets).
    pub bundle_heads: BTreeMap<String, String>,
    /// The in-memory sizes of the current heads and of the heads the edges' configs name now
    /// (bundles.md §2 Budget).
    pub head_sizes: BTreeMap<String, crate::compiler::store::HeadSize>,
    /// The bundles every edge needs ([`crate::edges::render::edge_bundles`]).
    pub needed: BTreeSet<String>,
    /// The current heads' parts with an overlay: bundle → (part id, bytes), for compaction
    /// (bundles.md §5).
    pub overlay_parts: BTreeMap<String, Vec<(String, u64)>>,
    pub verdict_sets: BTreeMap<String, String>,
    /// Total resident page-directory bytes of the synced providers' sets.
    pub verdict_directories: u64,
    /// The overlay bytes each named verdict set costs each edge (every edge names every `before_answer`
    /// provider's set; edge.md §17), by provider.
    pub verdict_overlays: BTreeMap<String, u64>,
    pub release: Option<crate::edges::render::ReleaseInput>,
    /// The LAN CA's current root (`EdgeConfig.lanca_root`, core.md §11).
    pub lanca_root: String,
}

impl SharedInputs {
    /// The inputs the publisher renders `model` with now.
    pub async fn load(state: &AppState, model: &crate::config::Model) -> CoreResult<Self> {
        Self::load_with(state, model).await
    }

    /// [`SharedInputs::load`] for previews and reads (the impact preview's model, never
    /// committed): the same inputs, as a render reads them.
    pub async fn peek(state: &AppState, model: &crate::config::Model) -> CoreResult<Self> {
        Self::load_with(state, model).await
    }

    async fn load_with(state: &AppState, model: &crate::config::Model) -> CoreResult<Self> {
        // The model's references, and those of each edge's served config: a held config
        // (`render::keep`) may name a secret the model no longer references (a provider moved
        // to another one, or detached), and its edge keeps using that value until the hold ends.
        let mut names: BTreeSet<String> = model
            .lookup_providers
            .values()
            .flat_map(|p| p.secret_refs())
            .collect();
        for e in model.edges.keys() {
            if let Some(p) = state.edges.publisher.current(e) {
                names.extend(
                    p.config
                        .lookup_providers
                        .values()
                        .flat_map(|lp| crate::config::model::secret_refs_in(&lp.config)),
                );
            }
        }
        let secrets = state.config.secret_reads(names.into_iter().collect()).await?;
        // Heads the edges' current manifests name: the budget keeps an edge on them.
        let mut named: Vec<(String, String)> = Vec::new();
        for e in model.edges.keys() {
            if let Some(p) = state.edges.publisher.current(e) {
                named.extend(p.manifest.bundles.iter().map(|(b, h)| (b.clone(), h.clone())));
            }
        }
        let needed = crate::edges::render::edge_bundles(model);
        let needed2 = needed.clone();
        let sync: BTreeSet<_> = crate::lookups::sync_providers(model).into_iter().collect();
        let (
            bundle_heads,
            verdict_sets,
            head_sizes,
            overlay_parts,
            verdict_overlays,
            verdict_directories,
            keys,
        ) = state
            .db
            .read(move |c| {
                let heads = current_bundle_heads(c)?;
                let mut all = named;
                all.extend(heads.iter().map(|(b, h)| (b.clone(), h.clone())));
                let sizes = crate::compiler::store::head_sizes(c, &all)?;
                let parts = crate::compiler::store::overlay_parts(c, needed2.iter())?;
                let mut sets = BTreeMap::new();
                let mut overlay = BTreeMap::new();
                let mut directory_bytes = 0u64;
                // Select a head and both charges from the same SQLite snapshot.
                let mut query = c.prepare(
                    "SELECT s.provider_id, s.head_id, s.overlay_bytes, s.index_bytes
                         FROM verdict_set_state s JOIN lookup_providers p
                         ON p.id = s.provider_id AND p.cache_generation = s.generation",
                )?;
                let mut rows = query.query([])?;
                while let Some(row) = rows.next()? {
                    let provider: String = row.get(0)?;
                    if sync.contains(&provider) {
                        sets.insert(provider.clone(), row.get(1)?);
                        overlay.insert(provider, row.get(2)?);
                        directory_bytes = directory_bytes.saturating_add(row.get(3)?);
                    }
                }
                Ok::<_, CoreError>((heads, sets, sizes, parts, overlay, directory_bytes, edge_keys(c)?))
            })
            .await?;
        Ok(Self {
            secrets,
            keys,
            needed,
            overlay_parts,
            head_sizes,
            bundle_heads,
            verdict_sets,
            verdict_overlays,
            verdict_directories,
            release: state.edges.releases.offer(),
            lanca_root: state.lanca.load().fingerprint(),
        })
    }
}

/// The bundle heads core names before per-edge budgets: each bundle's current head (the version
/// its last build published, `bundle_builds.head_id`). Per edge, [`crate::compiler::budget`] keeps
/// an edge on its head where a newer one would pass its `bundle_budget_mib`.
pub fn current_bundle_heads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    crate::compiler::store::current_heads(c)
}

/// The verdict-set heads core names: each provider's current head under its current
/// `cache_generation` (core.md §7; published by [`crate::lookups::verdict_sets`]).
pub fn current_verdict_sets(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    crate::lookups::verdict_sets::current_heads(c)
}

/// Each edge's secrets key (`edge_keys`); a row that doesn't check out is left out.
pub fn edge_keys(c: &Connection) -> rusqlite::Result<BTreeMap<String, EdgeKey>> {
    let mut st = c.prepare("SELECT edge_id, key_id, public_key FROM edge_keys")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (edge, id, public) = row?;
        let k = picket_api::session::EdgeSecretsKey { id, public };
        if let Some(public) = picket_api::envelope::reported_public(&k) {
            out.insert(edge, EdgeKey { id: k.id, public });
        }
    }
    Ok(out)
}

/// Records what `p` names in `edge_named`: a version keeps the time core first named it there;
/// a target no longer named is dropped.
fn name_versions(tx: &Transaction<'_>, p: &Published, now: &str) -> rusqlite::Result<()> {
    let named = p.named();
    let keep: BTreeSet<(String, String)> = named.iter().map(|(k, t, _)| (k.to_string(), t.clone())).collect();
    let existing: Vec<(String, String)> = {
        let mut st = tx.prepare("SELECT kind, target FROM edge_named WHERE edge_id = ?1")?;
        st.query_map([&p.edge], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (k, t) in existing {
        if !keep.contains(&(k.clone(), t.clone())) {
            tx.execute(
                "DELETE FROM edge_named WHERE edge_id = ?1 AND kind = ?2 AND target = ?3",
                params![p.edge, k, t],
            )?;
        }
    }
    for (kind, target, id) in named {
        let at = if kind == "config" {
            p.config_published_at.as_str()
        } else {
            now
        };
        tx.execute(
            "INSERT INTO edge_named(edge_id, kind, target, id, named_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(edge_id, kind, target) DO UPDATE SET id = excluded.id, named_at = excluded.named_at,
                active_at = NULL WHERE edge_named.id <> excluded.id",
            params![p.edge, kind, target, id, at],
        )?;
    }
    Ok(())
}

/// True when `have` lists `(kind, target, id)` among its active, previous or in-progress
/// versions.
pub fn have_lists(have: &Have, kind: &str, target: &str, id: &str) -> bool {
    let has = |m: &BTreeMap<String, Vec<String>>| m.get(target).is_some_and(|v| v.iter().any(|x| x == id));
    match kind {
        "config" => have.config.iter().any(|x| x == id) || have.in_progress.config.as_deref() == Some(id),
        "bundle" => has(&have.bundles) || has(&have.in_progress.bundles),
        "verdict_set" => has(&have.verdict_sets) || has(&have.in_progress.verdict_sets),
        "secrets" => have.secrets.iter().any(|x| x == id) || have.in_progress.secrets.as_deref() == Some(id),
        _ => true,
    }
}

/// Ends the pins a `have` report releases (storage.md §4): those served at or before the
/// manifest its `fetched` names that it no longer lists. Configs and envelopes whose pin ended,
/// and those it lists as active or previous, get `last_used_at` now. Call inside the status
/// transaction.
pub fn end_pins(tx: &Transaction<'_>, edge: &str, have: &Have, now: &str) -> rusqlite::Result<usize> {
    for id in &have.config {
        tx.execute(
            "UPDATE edge_configs SET last_used_at = ?2 WHERE config_id = ?1 AND edge_id = ?3",
            params![id, now, edge],
        )?;
    }
    for id in &have.secrets {
        tx.execute(
            "UPDATE edge_envelopes SET last_used_at = ?2 WHERE envelope_id = ?1 AND edge_id = ?3",
            params![id, now, edge],
        )?;
    }
    let Some(fetched) = have.fetched.as_deref() else {
        return Ok(0);
    };
    let seq: Option<i64> = tx
        .query_row(
            "SELECT served_seq FROM edge_manifests WHERE manifest_id = ?1 AND edge_id = ?2",
            params![fetched, edge],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    let Some(seq) = seq else { return Ok(0) };
    let rows: Vec<(String, String, String)> = {
        let mut st =
            tx.prepare("SELECT kind, target, id FROM edge_pins WHERE edge_id = ?1 AND served_seq <= ?2")?;
        st.query_map(params![edge, seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut ended = 0;
    for (kind, target, id) in rows {
        if have_lists(have, &kind, &target, &id) {
            continue;
        }
        tx.execute(
            "DELETE FROM edge_pins WHERE edge_id = ?1 AND kind = ?2 AND target = ?3 AND id = ?4",
            params![edge, kind, target, id],
        )?;
        match kind.as_str() {
            "config" => {
                tx.execute(
                    "UPDATE edge_configs SET last_used_at = ?2 WHERE config_id = ?1",
                    params![id, now],
                )?;
            }
            "secrets" => {
                tx.execute(
                    "UPDATE edge_envelopes SET last_used_at = ?2 WHERE envelope_id = ?1",
                    params![id, now],
                )?;
            }
            _ => {}
        }
        ended += 1;
    }
    Ok(ended)
}

/// Raises `bundle_over_budget` for each bundle an edge stays behind on, that holds its config or
/// that a new edge runs without, and resolves the edge's others (bundles.md §2 Budget; core.md
/// §9): an alert stays open while the edge can't take the bundle's current head.
async fn over_budget_alerts(
    state: &SharedState,
    budgets: Vec<(String, crate::compiler::budget::Resolved)>,
) -> CoreResult<()> {
    if budgets.is_empty() {
        return Ok(());
    }
    if budgets
        .iter()
        .all(|(_, r)| r.kept.is_empty() && r.verdict_directory_hold.is_none())
    {
        // Nothing over budget: write only when an over-budget alert of these edges is open.
        let edges: Vec<String> = budgets.iter().map(|(e, _)| e.clone()).collect();
        let open: i64 = state
            .db
            .read(move |c| {
                let mut n = 0i64;
                for e in &edges {
                    n += c.query_row(
                        "SELECT count(*) FROM alerts WHERE state = 'open' AND kind = 'bundle_over_budget' AND edge_id = ?1",
                        [e],
                        |r| r.get::<_, i64>(0),
                    )?;
                }
                Ok::<_, CoreError>(n)
            })
            .await?;
        if open == 0 {
            return Ok(());
        }
    }
    let alerts = state.alerts.clone();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = crate::alerts::Changes::default();
            for (edge, r) in &budgets {
                let prefix = format!("bundle_over_budget:{edge}:");
                if let Some(required) = r.verdict_directory_hold {
                    let key = format!("{prefix}verdict:directories");
                    let details = serde_json::json!({"edge": edge, "directory_bytes": required,
                        "budget_bytes": r.budget, "changes_waiting": true});
                    let previous: Option<String> = tx.query_row(
                        "SELECT details_json FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                        [&key], |row| row.get(0),
                    ).optional()?;
                    if let Some(previous) = previous {
                        if serde_json::from_str::<serde_json::Value>(&previous).ok().as_ref() != Some(&details) {
                            alerts.update_details_in(&tx, &key, &details, &[], &mut ch)?;
                        }
                    } else {
                        let spec = crate::alerts::RaiseSpec::new(
                            "bundle_over_budget", crate::alerts::Severity::Warning, key,
                            format!("The verdict sets edge {edge}'s lookup providers need don't fit its bundle budget. Its configuration changes are waiting."),
                            details,
                        ).edge(edge.clone());
                        alerts.raise_in(&tx, &spec, &mut ch)?;
                    }
                    // Bundle fallbacks have not been evaluated while the directories alone
                    // exceed the limit. Leave their existing alerts until the next evaluation.
                    continue;
                }
                let mut keep: BTreeSet<String> = BTreeSet::new();
                for (bundle, kept, wanted) in &r.kept {
                    let key = format!("{prefix}{bundle}");
                    keep.insert(key.clone());
                    if crate::alerts::Alerts::is_open_in(&tx, &key)? {
                        continue;
                    }
                    let waiting = r.hold.is_some();
                    let which = match (r.total > r.budget, r.overlay > r.overlay_budget) {
                        (true, true) => "bundle and overlay budgets",
                        (false, true) => "overlay budget",
                        _ => "bundle budget",
                    };
                    let title = if waiting {
                        format!("Bundle {bundle} doesn't fit edge {edge}'s {which}; config changes for the edge are waiting")
                    } else if kept.is_empty() {
                        format!("Bundle {bundle} doesn't fit edge {edge}'s {which}; the edge runs without it for now")
                    } else {
                        format!("Bundle {bundle}'s new version doesn't fit edge {edge}'s {which}; the edge stays on its version")
                    };
                    let spec = crate::alerts::RaiseSpec::new(
                        "bundle_over_budget",
                        crate::alerts::Severity::Warning,
                        key,
                        title,
                        serde_json::json!({
                            "edge": edge, "bundle": bundle, "kept_head": kept, "wanted_head": wanted,
                            "budget_bytes": r.budget, "named_bytes": r.total, "changes_waiting": waiting,
                            "overlay_budget_bytes": r.overlay_budget, "overlay_bytes": r.overlay,
                            "compaction_requested": r.compact.contains_key(bundle),
                        }),
                    )
                    .edge(edge.clone())
                    .bundle(bundle.clone());
                    alerts.raise_in(&tx, &spec, &mut ch)?;
                }
                let open: Vec<String> = {
                    let mut st = tx.prepare(
                        "SELECT dedupe_key FROM alerts WHERE state = 'open' AND kind = 'bundle_over_budget' AND edge_id = ?1",
                    )?;
                    st.query_map([edge], |row| row.get(0))?
                        .collect::<rusqlite::Result<_>>()?
                };
                for k in open {
                    if !keep.contains(&k) {
                        alerts.resolve_in(&tx, &k, Some(&serde_json::json!({"fits": true})), &mut ch)?;
                    }
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(secrets: &[(&str, &str)], unavailable: &[&str]) -> Rendered {
        Rendered {
            config: EdgeConfig::default(),
            config_bytes: Vec::new(),
            config_id: String::new(),
            manifest: picket_api::edge_config::Manifest::default(),
            secrets: secrets
                .iter()
                .map(|(n, r)| (n.to_string(), r.to_string()))
                .collect(),
            missing_heads: Vec::new(),
            missing_verdict_sets: Vec::new(),
            missing_secrets: Vec::new(),
            unavailable_secrets: unavailable.iter().map(|n| n.to_string()).collect(),
            retire: Vec::new(),
        }
    }

    fn sealed(key: &str, revisions: &[(&str, &str)]) -> Sealed {
        Sealed {
            id: "e".repeat(64),
            key: key.into(),
            revisions: revisions
                .iter()
                .map(|(n, r)| (n.to_string(), r.to_string()))
                .collect(),
            bytes: Bytes::new(),
        }
    }

    /// Decision record 0131, Sealing: nothing without references; never plaintext without a
    /// key; the same envelope while its revisions and key hold, or while a source can't answer
    /// for a value it holds (the edge keeps a credential that still works); a new one otherwise.
    #[test]
    fn the_envelope_is_resealed_only_when_its_revisions_or_key_change() {
        let k = EdgeKey {
            id: "k1".into(),
            public: [7; 32],
        };
        assert_eq!(
            plan_envelope(&rendered(&[], &[]), Some(&k), None),
            EnvelopePlan::None
        );
        let r1 = rendered(&[("tok", "r1")], &[]);
        assert_eq!(plan_envelope(&r1, None, None), EnvelopePlan::WaitingForKey);
        assert_eq!(plan_envelope(&r1, Some(&k), None), EnvelopePlan::Seal);
        let cur = sealed("k1", &[("tok", "r1")]);
        assert_eq!(plan_envelope(&r1, Some(&k), Some(&cur)), EnvelopePlan::Keep);
        // A rotation, and a new key.
        let r2 = rendered(&[("tok", "r2")], &[]);
        assert_eq!(plan_envelope(&r2, Some(&k), Some(&cur)), EnvelopePlan::Seal);
        let k2 = EdgeKey {
            id: "k2".into(),
            public: [8; 32],
        };
        assert_eq!(plan_envelope(&r1, Some(&k2), Some(&cur)), EnvelopePlan::Seal);
        // The source of a value it holds can't answer: kept, even with another value changed.
        let down = rendered(&[("other", "o2")], &["tok"]);
        let cur2 = sealed("k1", &[("tok", "r1"), ("other", "o1")]);
        assert_eq!(plan_envelope(&down, Some(&k), Some(&cur2)), EnvelopePlan::Keep);
        // Also once the edge's key changed: core can't seal that value again, so the envelope
        // stays and the edge opens it with its previous key.
        assert_eq!(plan_envelope(&down, Some(&k2), Some(&cur2)), EnvelopePlan::Keep);
        // A reference that has no answer yet and no value held: nothing to keep or seal.
        assert_eq!(
            plan_envelope(&rendered(&[], &["tok"]), Some(&k), None),
            EnvelopePlan::None
        );
        // A secret no longer referenced: the envelope goes.
        assert_eq!(
            plan_envelope(&rendered(&[], &[]), Some(&k), Some(&cur)),
            EnvelopePlan::None
        );
    }

    #[test]
    fn explains_a_required_directory_hold_even_before_first_publication() {
        let resolved = crate::compiler::budget::Resolved {
            verdict_directory_hold: Some(8 * MIB + 1),
            budget: 8 * MIB,
            ..Default::default()
        };
        for has_current in [false, true] {
            let held = Decision::of_budget(has_current, &resolved).held.unwrap();
            assert_eq!(held.reason, HeldReason::OverBudget);
            assert!(
                held.message.contains("9 MiB") && held.message.contains("budget of 8 MiB"),
                "{}",
                held.message
            );
        }
    }

    /// README §2 Bounded: the periodic render marks every edge without waking the loop. It used
    /// to trigger itself, which left a stored permit, so the wait after each periodic render
    /// returned at once for an empty turn. On the paused clock: each wait takes a full period.
    #[tokio::test(start_paused = true)]
    async fn an_idle_render_loop_waits_a_period_between_renders() {
        let p = Publisher::new(DEBOUNCE);
        let stop = tokio_util::sync::CancellationToken::new();
        let mut every = tokio::time::interval(RENDER_EVERY);
        every.tick().await;
        let t0 = tokio::time::Instant::now();
        for turn in 1..=3u32 {
            assert!(p.wait(&stop, &mut every).await);
            assert_eq!(t0.elapsed(), RENDER_EVERY * turn, "turn {turn}");
            let dirty = p.dirty.lock().map(|mut d| std::mem::take(&mut *d)).unwrap();
            assert!(
                matches!(dirty, Dirty::All),
                "turn {turn}: the periodic render marks every edge"
            );
        }
        // A trigger still wakes it at once.
        p.trigger(Some("e1"));
        assert!(p.wait(&stop, &mut every).await);
        assert_eq!(t0.elapsed(), RENDER_EVERY * 3);
        stop.cancel();
        assert!(!p.wait(&stop, &mut every).await);
    }
}
