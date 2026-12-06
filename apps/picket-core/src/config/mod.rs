//! The configuration model (core.md §2): entities, validation, system objects, secrets at rest
//! and the change journal. [`ConfigStore`] is the async handle the rest of core uses.

pub mod applies;
pub mod credentials;
pub mod feed_live;
pub mod journal;
pub mod layers;
pub mod live;
pub mod model;
pub mod net_live;
pub mod networks;
pub mod presets;
pub mod refs;
pub mod secrets;
pub mod shared;
pub mod sources;
pub mod store;
pub mod system;
pub mod trust;
pub mod validate;

use std::sync::Arc;

use arc_swap::ArcSwap;
use serde_json::Value;
use tokio::sync::watch;

use crate::db::Db;
use crate::error::{CoreError, CoreResult};
use crate::settings::Settings;
pub use model::{EntityKind, Model};
pub use secrets::SecretsKey;
pub use store::{Actor, Op, Outcome, SaveOpts};
pub use validate::Issue;

/// How far one subscriber of the configuration generation ([`ConfigStore::subscribe`]) has
/// caught up: the newest generation it has acted on. A subscriber that reacts in its own task
/// marks the generation it read once its reaction is done, so a test can wait until every such
/// subscriber has seen the current configuration (#158). Clones share one mark.
#[derive(Clone, Debug)]
pub struct Seen(Arc<watch::Sender<u64>>);

/// A change [`ConfigStore::preview`] runs.
pub enum Proposed {
    Entity(EntityKind, Op),
    /// A settings patch, as `PUT settings` takes it.
    Settings(serde_json::Value),
}

/// What [`ConfigStore::preview`] found.
pub struct Preview {
    pub before: Model,
    /// The outcome (none for settings) and the model after, or the refusal.
    pub result: Result<(Option<Outcome>, Model), CoreError>,
}

impl Default for Seen {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }
}

impl Seen {
    /// The newest generation acted on.
    pub fn get(&self) -> u64 {
        *self.0.borrow()
    }

    /// Changes whenever [`Seen::get`] does.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }

    /// Records that `generation` has been acted on (an older one changes nothing).
    pub fn mark(&self, generation: u64) {
        self.0.send_if_modified(|g| {
            let newer = generation > *g;
            if newer {
                *g = generation;
            }
            newer
        });
    }
}

/// Async access to the configuration. Every write goes through the writer task as one
/// transaction. The settings snapshot and the generation are published by the writer itself,
/// right after the commit: in commit order, and even when the caller has gone away (a client
/// that disconnects after its save was queued), so the running copy never lags core.db (README
/// §2 "Settings reach their user"; core.md §2, §11).
#[derive(Clone)]
pub struct ConfigStore {
    pub modules: crate::modules::Catalogues,
    db: Db,
    secrets_key: Option<Arc<SecretsKey>>,
    /// Where secret values come from, core's own store first (#122).
    sources: Arc<sources::Sources>,
    settings: Arc<ArcSwap<Settings>>,
    /// The shared references as they run (core's resolver, the cross-check's group, the web
    /// port's allow lists), published with the settings after each commit (#11, [`shared`]).
    refs: Arc<ArcSwap<shared::Refs>>,
    generation: Arc<watch::Sender<u64>>,
    /// Reads the shared references again after a publication failed to ([`Publisher`]).
    refs_retry: Arc<RefsRetry>,
}

/// Reading the shared references again, in the background, after a commit's publication failed
/// to read them: until a read succeeds, core's resolver and the cross-check stay stopped and the
/// web port answers `503` to every request, its allow lists unknown (fail closed). A transient
/// fault mustn't outlast itself until the next commit or a restart: the web port can't be used to
/// make that commit, so a fault would otherwise lock the admin out.
struct RefsRetry {
    /// The runtime the store was made on (the writer thread has none of its own).
    rt: Option<tokio::runtime::Handle>,
    running: std::sync::atomic::AtomicBool,
    /// The running settings: a successful read stores them with the references, so the runtime
    /// never combines a commit's references with an older policy.
    settings: Arc<ArcSwap<Settings>>,
}

impl RefsRetry {
    /// Starts the retry unless one runs: 1 s, doubling to a minute, until a read succeeds. Each
    /// read and its store run on the writer, serialized with every commit's publication, then the
    /// generation moves on, so the runtime follows.
    fn start(
        self: &Arc<Self>,
        db: Db,
        refs: Arc<ArcSwap<shared::Refs>>,
        generation: Arc<watch::Sender<u64>>,
    ) {
        use std::sync::atomic::Ordering;
        let Some(rt) = self.rt.clone() else {
            return;
        };
        // The caller stored unread references just before: this fence pairs with the retry's
        // below, so either this sees the retry finished or the retry sees the new references
        // (a store-load pattern that weaker orderings let both sides miss).
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = self.clone();
        rt.spawn(async move {
            loop {
                Self::read_until_loaded(&db, &refs, &me.settings, &generation).await;
                me.running.store(false, Ordering::SeqCst);
                std::sync::atomic::fence(Ordering::SeqCst);
                // A publication that failed while this retry was finishing saw it running and
                // left the references to it: carry on unless they are read or another retry
                // has started.
                if refs.load().loaded || me.running.swap(true, Ordering::SeqCst) {
                    break;
                }
            }
        });
    }

    async fn read_until_loaded(
        db: &Db,
        refs: &Arc<ArcSwap<shared::Refs>>,
        settings: &Arc<ArcSwap<Settings>>,
        generation: &Arc<watch::Sender<u64>>,
    ) {
        let mut wait = std::time::Duration::from_secs(1);
        loop {
            tokio::time::sleep(wait).await;
            if refs.load().loaded {
                return;
            }
            // On the writer, like a commit's publication: the read is the latest commit's and
            // nothing publishes between it and the store, so a commit's newer settings or
            // references are never replaced by an older read.
            let (r_, s_, g_) = (refs.clone(), settings.clone(), generation.clone());
            let read = db
                .write(move |c| {
                    if r_.load().loaded {
                        return Ok(());
                    }
                    let r = shared::load_refs(c).map_err(CoreError::Other)?;
                    let s = crate::settings::load(c).map_err(CoreError::Other)?;
                    s_.store(Arc::new(s));
                    r_.store(Arc::new(r));
                    g_.send_modify(|g| *g = g.wrapping_add(1));
                    tracing::info!(
                        "the shared references were read again; core's resolver, the cross-check and the web port's allow lists resume"
                    );
                    Ok::<_, CoreError>(())
                })
                .await;
            match read {
                Ok(()) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "reading the shared references again failed; retrying");
                    wait = (wait * 2).min(std::time::Duration::from_secs(60));
                }
            }
        }
    }
}

impl ConfigStore {
    pub fn new(db: Db, secrets_key: Option<Arc<SecretsKey>>, settings: Settings) -> Self {
        Self::with_modules(db, secrets_key, settings, Default::default())
    }

    pub fn with_modules(
        db: Db,
        secrets_key: Option<Arc<SecretsKey>>,
        settings: Settings,
        modules: crate::modules::Catalogues,
    ) -> Self {
        let (tx, _) = watch::channel(0);
        let sources = Arc::new(sources::Sources::new(sources::LocalSource::new(
            db.clone(),
            secrets_key.clone(),
        )));
        let settings = Arc::new(ArcSwap::from_pointee(settings));
        Self {
            modules,
            db,
            secrets_key,
            sources,
            settings: settings.clone(),
            refs: Default::default(),
            generation: Arc::new(tx),
            refs_retry: Arc::new(RefsRetry {
                rt: tokio::runtime::Handle::try_current().ok(),
                running: Default::default(),
                settings,
            }),
        }
    }

    /// Reads the shared references from core.db (at start; commits publish them afterwards).
    pub async fn load_refs(&self) -> CoreResult<()> {
        let refs = self
            .db
            .read(|c| shared::load_refs(c).map_err(CoreError::Other))
            .await?;
        self.refs.store(Arc::new(refs));
        Ok(())
    }

    /// The shared references as they run now (cheap): core's resolver and the cross-check's
    /// group, resolved from the upstreams and groups they name.
    pub fn refs(&self) -> Arc<shared::Refs> {
        self.refs.load_full()
    }

    /// Core's resolver as it runs now: `None` for the host's. Before the references are read
    /// (`load_refs`), a group with no member, which builds no client: nothing falls back to the
    /// host's resolver because the setting wasn't read yet.
    pub fn core_resolver(&self) -> Option<crate::settings::ResolverGroup> {
        let r = self.refs();
        if !r.loaded {
            return Some(crate::settings::ResolverGroup {
                id: "(not read yet)".into(),
                order: picket_download::client::resolver::MemberOrder::Failover,
                members: vec![],
            });
        }
        r.core_resolver.clone()
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    /// The current settings snapshot (cheap).
    pub fn settings(&self) -> Arc<Settings> {
        self.settings.load_full()
    }

    /// A receiver that changes after every committed configuration change (edges re-render
    /// configs, the compiler rebuilds, …).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// What the writer publishes after a commit (it outlives the caller's future).
    fn publisher(&self) -> Publisher {
        Publisher {
            settings: self.settings.clone(),
            refs: self.refs.clone(),
            generation: self.generation.clone(),
            db: self.db.clone(),
            retry: self.refs_retry.clone(),
        }
    }

    /// Loads the whole model.
    pub async fn model(&self) -> CoreResult<Model> {
        let modules = self.modules.clone();
        self.db
            .read(move |c| store::load_selected(c, None, &modules).map_err(CoreError::Other))
            .await
    }

    /// The settings and one kind's entities (listing, reading one entity).
    pub async fn model_of(&self, kind: EntityKind) -> CoreResult<Model> {
        let modules = self.modules.clone();
        self.db
            .read(move |c| store::load_selected(c, Some(kind), &modules).map_err(CoreError::Other))
            .await
    }

    /// Current configuration problems (errors and warnings).
    pub async fn issues(&self) -> CoreResult<Vec<Issue>> {
        let m = self.model().await?;
        let mut issues = validate::validate(&m);
        // Binds the edges' last hellos don't allow (core.md §4).
        let reported = self
            .db
            .read(|c| {
                let mut st =
                    c.prepare("SELECT edge_id, hello_json FROM edge_status WHERE hello_json IS NOT NULL")?;
                let rows = st
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut out = std::collections::BTreeMap::new();
                for (edge, hello) in rows {
                    if let Some(b) = serde_json::from_str::<Value>(&hello)
                        .ok()
                        .and_then(|h| h.get("allowed_binds").cloned())
                        .and_then(|b| serde_json::from_value::<Vec<String>>(b).ok())
                    {
                        out.insert(edge, b);
                    }
                }
                Ok::<_, CoreError>(out)
            })
            .await?;
        issues.extend(validate::allowed_binds(&m, &reported));
        issues.extend(
            self.db
                .read(move |c| store::edge_module_issues(c, &m).map_err(CoreError::Other))
                .await?,
        );
        Ok(issues)
    }

    /// Creates, replaces or deletes one entity.
    pub async fn apply(
        &self,
        kind: EntityKind,
        op: Op,
        actor: Actor,
        clear_cached_verdicts: Option<bool>,
    ) -> CoreResult<Outcome> {
        self.apply_with(
            kind,
            op,
            actor,
            store::SaveOpts {
                clear_cached_verdicts,
                ..Default::default()
            },
        )
        .await
    }

    /// [`Self::apply`] with every save option.
    pub async fn apply_with(
        &self,
        kind: EntityKind,
        op: Op,
        actor: Actor,
        opts: store::SaveOpts,
    ) -> CoreResult<Outcome> {
        self.apply_from(kind, actor, opts, move |_| Ok(op)).await
    }

    /// Build a read-modify-write edit from the configuration locked by this save.
    pub(crate) async fn apply_from(
        &self,
        kind: EntityKind,
        actor: Actor,
        opts: store::SaveOpts,
        edit: impl FnOnce(&Model) -> CoreResult<Op> + Send + 'static,
    ) -> CoreResult<Outcome> {
        let p = self.publisher();
        let modules = self.modules.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                // The model on both sides of the change, for what it sets in motion
                // (`edges::effects`).
                let before = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                let op = edit(&before)?;
                let mut out = store::apply_selected(&tx, kind, op, &actor, opts, &modules)?;
                let after = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                tx.commit()?;
                p.publish(c, None);
                out.models = Some(std::sync::Arc::new((before, after)));
                Ok::<_, CoreError>(out)
            })
            .await
    }

    /// Runs a proposed change in a transaction that is rolled back (UI need A-6, `POST
    /// config/impact`): the model before it, and the outcome with the model after it or the
    /// refusal a write would get. Nothing is changed or published. A feed provider save is run
    /// as if the deletion of the feeds it stops selecting were confirmed, so the outcome names
    /// them.
    pub async fn preview(&self, proposed: Proposed) -> CoreResult<Preview> {
        let modules = self.modules.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let before = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                let actor = Actor::ui(None);
                let result = match proposed {
                    Proposed::Entity(kind, op) => {
                        let opts = store::SaveOpts {
                            delete_unselected: true,
                            ..Default::default()
                        };
                        store::apply_selected(&tx, kind, op, &actor, opts, &modules).map(Some)
                    }
                    Proposed::Settings(patch) => {
                        store::apply_settings_from(&tx, &patch, &actor, false, None, &modules).map(|_| None)
                    }
                };
                let result = match result {
                    Ok(out) => Ok((
                        out,
                        store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?,
                    )),
                    Err(e) => Err(e),
                };
                tx.rollback()?;
                Ok::<_, CoreError>(Preview { before, result })
            })
            .await
    }

    /// Runs `f` in a config transaction and publishes the change (feeds core adds or removes
    /// itself: a listing's new provider feeds). `f` journals what it changes.
    pub async fn change<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
    ) -> CoreResult<T> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let out = f(&tx)?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(out)
            })
            .await
    }

    /// [`Self::change`] for a transaction that may find nothing to change: the change is
    /// published only when `changed` says so of `f`'s result.
    pub async fn change_when<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
        changed: impl FnOnce(&T) -> bool + Send + 'static,
    ) -> CoreResult<T> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let out = f(&tx)?;
                tx.commit()?;
                if changed(&out) {
                    p.publish(c, None);
                }
                Ok::<_, CoreError>(out)
            })
            .await
    }

    /// Runs `f` in one config transaction that may change settings; `after` runs on the writer
    /// right after the commit, before the new settings and generation are published, and
    /// returns false to publish nothing (a test stopping there as a crash would). The LAN CA
    /// rotation puts its new root in place in `after`, so nothing sees the new `lanca.zones`
    /// with the old root (core.md §11, [`crate::lanca::rotation`]).
    pub async fn change_settings<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
        after: impl FnOnce(&T) -> bool + Send + 'static,
    ) -> CoreResult<(T, bool)> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let out = f(&tx)?;
                tx.commit()?;
                if !after(&out) {
                    return Ok::<_, CoreError>((out, false));
                }
                let settings = crate::settings::load(c);
                let failed = settings.as_ref().err().map(|e| format!("{e:#}"));
                p.publish_read(c, Some(settings));
                if let Some(e) = failed {
                    return Err(CoreError::Other(anyhow::anyhow!(
                        "the change was committed, but its settings couldn't be read back ({e}); core stops what depends on them until they are"
                    )));
                }
                Ok((out, true))
            })
            .await
    }

    /// Applies a settings patch.
    pub async fn patch_settings(&self, patch: Value, actor: Actor) -> CoreResult<Settings> {
        self.patch_settings_from(patch, actor, None).await
    }

    /// Applies a settings patch made from the settings at version `base`
    /// ([`store::apply_settings_from`]: `409` when they changed since).
    pub async fn patch_settings_from(
        &self,
        patch: Value,
        actor: Actor,
        base: Option<String>,
    ) -> CoreResult<Settings> {
        let modules = self.modules.clone();
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let s = store::apply_settings_from(&tx, &patch, &actor, false, base.as_deref(), &modules)?;
                tx.commit()?;
                p.publish(c, Some(s.clone()));
                Ok::<_, CoreError>(s)
            })
            .await
    }

    pub async fn reorder_clients(&self, names: Vec<String>, actor: Actor) -> CoreResult<()> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                store::reorder_clients(&tx, &names, &actor)?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(())
            })
            .await
    }

    /// Where secret values come from (#122): core's own store, then any other source added.
    pub fn secret_sources(&self) -> &Arc<sources::Sources> {
        &self.sources
    }

    /// Refuses a write to `name` when another source provides it: names are unique across
    /// sources, so a reference never means two things.
    async fn writable_here(&self, name: &str) -> CoreResult<()> {
        match self.sources.provider(name).await? {
            Some((source, _)) if source != sources::LOCAL => Err(CoreError::ConflictCode(
                "read_only_source",
                format!(
                    "secret {name:?} comes from source {source:?}, which core can only read: change it there"
                ),
            )),
            _ => Ok(()),
        }
    }

    pub async fn set_secret(&self, name: String, value: String, actor: Actor) -> CoreResult<()> {
        self.writable_here(&name).await?;
        let key = self.secrets_key.clone();
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                store::set_secret(&tx, key.as_deref(), &name, &value, &actor)?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(())
            })
            .await
    }

    pub async fn delete_secret(&self, name: String, actor: Actor) -> CoreResult<()> {
        self.writable_here(&name).await?;
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                store::delete_secret(&tx, &name, &actor)?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(())
            })
            .await
    }

    /// Decrypted secret values for core's own uses (feed checks, lookups on core); never for the
    /// UI. A name without a value now is left out.
    pub async fn secret_values(
        &self,
        names: Vec<String>,
    ) -> CoreResult<std::collections::BTreeMap<String, String>> {
        self.sources.values(&names).await
    }

    /// Each name's value with its revision, none, or no answer for now (edge delivery: an edge
    /// keeps what it has while a source can't answer).
    pub async fn secret_reads(
        &self,
        names: Vec<String>,
    ) -> CoreResult<std::collections::BTreeMap<String, sources::Read>> {
        self.sources.read(&names).await
    }
}

/// Publishes a commit to the running process: the new settings snapshot (when settings changed)
/// and a generation bump. Called on the writer thread, right after the commit.
struct Publisher {
    settings: Arc<ArcSwap<Settings>>,
    refs: Arc<ArcSwap<shared::Refs>>,
    generation: Arc<watch::Sender<u64>>,
    db: Db,
    retry: Arc<RefsRetry>,
}

impl Publisher {
    /// Publishes a commit: the new settings (when they changed), the shared references read
    /// again from `c` (an edit to an upstream or a group changes what a reference resolves to,
    /// whatever entity the commit touched), then the next generation.
    fn publish(&self, c: &rusqlite::Connection, settings: Option<Settings>) {
        self.publish_read(c, settings.map(Ok));
    }

    /// [`Publisher::publish`] with the settings as read after the commit: one that can't be read
    /// fails closed with the references, so the runtime never pairs the commit's references with
    /// the settings from before it; both are read again in the background ([`RefsRetry`]).
    fn publish_read(&self, c: &rusqlite::Connection, settings: Option<anyhow::Result<Settings>>) {
        // Unread references mean an earlier publication failed to read them or its settings: the
        // settings running may be older than what is committed, so this one reads them too
        // rather than pairing the committed references with them.
        let settings = settings.or_else(|| (!self.refs.load().loaded).then(|| crate::settings::load(c)));
        let loaded = match settings {
            None => shared::load_refs(c),
            Some(Ok(s)) => {
                self.settings.store(Arc::new(s));
                shared::load_refs(c)
            }
            Some(Err(e)) => Err(e.context("reading the settings after a commit")),
        };
        match loaded {
            Ok(r) => {
                if **self.refs.load() != r {
                    self.refs.store(Arc::new(r));
                }
            }
            // The commit stands, but what it resolves to is unknown: fail closed. Not-loaded
            // references build no resolver client (`core_resolver`), give the cross-check no
            // member and leave the web port's allow lists unknown (it answers `503`), so nothing
            // keeps using the route or the access the commit may have replaced. They are read
            // again in the background until a read succeeds ([`RefsRetry`]), and by the next
            // commit's publication.
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "reading the shared references after a commit failed; core's resolver, the cross-check and the web port stop until they are read again");
                self.refs.store(Arc::new(shared::Refs::default()));
                self.retry
                    .start(self.db.clone(), self.refs.clone(), self.generation.clone());
            }
        }
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::Context;

    use super::*;

    fn store() -> (tempfile::TempDir, ConfigStore) {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();
        (d, ConfigStore::new(db, None, Settings::default()))
    }

    /// Polls `f` once (queueing its write), then drops it: a client that disconnects.
    fn poll_once_then_drop<F: Future>(f: F) {
        let mut f = pin!(f);
        let waker = futures_util::task::noop_waker();
        assert!(f.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    }

    async fn stored(c: &ConfigStore) -> Settings {
        c.db().read(crate::settings::load).await.unwrap()
    }

    #[tokio::test]
    async fn a_save_whose_caller_went_away_still_reaches_the_running_copy() {
        // README §2 "Settings reach their user": the write was queued, so it commits; the
        // running copy (the web guard's allowlist) must follow it.
        let (_d, c) = store();
        let gen_rx = c.subscribe();
        let resume = c.db().pause_writer();
        poll_once_then_drop(c.patch_settings(
            serde_json::json!({"web": {"allow_networks": [{"network": "private"}]}}),
            Actor::cli(),
        ));
        resume.send(()).unwrap();
        assert!(c.db().ping(std::time::Duration::from_secs(5)).await);
        let private = vec![model::NetworkRef::new("private")];
        assert_eq!(stored(&c).await.web.allow_networks, private);
        assert_eq!(c.settings().web.allow_networks, private);
        assert!(c.refs().allow.web.contains(&"10.0.0.0/8".parse().unwrap()));
        assert!(gen_rx.has_changed().unwrap(), "subscribers are told");
    }

    /// A publication that can't read the shared references fails closed, and they are read
    /// again in the background once they can be: a transient fault doesn't outlast itself.
    #[tokio::test]
    async fn a_failed_reference_read_fails_closed_and_is_read_again() {
        let (_d, c) = store();
        c.load_refs().await.unwrap();
        assert!(c.refs().loaded);
        let rename = |from: &'static str, to: &'static str| {
            c.db().write(move |db| {
                db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))?;
                Ok::<_, anyhow::Error>(())
            })
        };
        rename("upstream_groups", "saved_groups").await.unwrap();
        let p = c.publisher();
        c.db()
            .write(move |db| {
                p.publish(db, None);
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(
            !c.refs().loaded,
            "unread: core's resolver and the cross-check stop"
        );
        assert!(
            c.refs().allow.web.is_empty(),
            "and the web port's allow list is unknown"
        );
        let generation = *c.subscribe().borrow();
        rename("saved_groups", "upstream_groups").await.unwrap();
        for _ in 0..50 {
            if c.refs().loaded {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(c.refs().loaded, "read again without another commit");
        assert!(
            crate::net::nets_contain(&c.refs().allow.web, "192.0.2.1".parse().unwrap()),
            "the web port admits again: the default allow list names everyone"
        );
        assert!(*c.subscribe().borrow() > generation, "the runtime is told");
    }

    /// A commit whose settings couldn't be read back leaves the references unread; the next
    /// publication, even one that changes no setting, reads the committed settings with them, so
    /// the runtime never keeps the older settings beside loaded references.
    #[tokio::test]
    async fn a_later_publication_reads_settings_an_earlier_one_could_not() {
        let (_d, c) = store();
        c.load_refs().await.unwrap();
        let before = c.settings().alerts.evidence_total_mib;
        let p = c.publisher();
        c.db()
            .write(move |db| {
                db.execute(
                    "INSERT INTO settings(key, value_json) VALUES ('alerts.evidence_total_mib', ?1)",
                    [(before + 1).to_string()],
                )?;
                p.publish_read(db, Some(Err(anyhow::anyhow!("unreadable"))));
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(!c.refs().loaded, "fails closed");
        assert_eq!(
            c.settings().alerts.evidence_total_mib,
            before,
            "the older settings still run"
        );
        let p = c.publisher();
        c.db()
            .write(move |db| {
                p.publish(db, None);
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(c.refs().loaded);
        assert_eq!(
            c.settings().alerts.evidence_total_mib,
            before + 1,
            "the committed settings run with the references"
        );
        assert_eq!(*c.settings(), stored(&c).await);
    }

    #[tokio::test]
    async fn concurrent_saves_publish_in_commit_order() {
        // An older snapshot never overwrites a newer one, whatever order the callers resume in.
        let (_d, c) = store();
        let resume = c.db().pause_writer();
        let waker = futures_util::task::noop_waker();
        let mut first = pin!(c.patch_settings(
            serde_json::json!({"web": {"allow_networks": [{"network": "everyone"}]}}),
            Actor::cli()
        ));
        assert!(first.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        resume.send(()).unwrap();
        // The second save commits after the first and restricts access.
        c.patch_settings(
            serde_json::json!({"web": {"allow_networks": [{"network": "this-machine"}]}}),
            Actor::cli(),
        )
        .await
        .unwrap();
        // The first caller resumes last.
        first.await.unwrap();
        let local = vec![model::NetworkRef::new("this-machine")];
        assert_eq!(stored(&c).await.web.allow_networks, local);
        assert_eq!(c.settings().web.allow_networks, local);
    }
}
