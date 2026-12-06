//! `picket-core run` (core.md §13): the service entry point.
//!
//! 1. Refuse without the marker (exit 78, naming the directory): `run` never creates an instance.
//! 2. Clean temporary files.
//! 3. Check `core.db`'s and `metrics.db`'s schema versions before opening them: a file of
//!    another version exits 78; nothing is migrated (`db::schema`, storage.md §5).
//! 4. Load the identity, the LAN CA and `secrets.key`; create missing system objects.
//! 5. Start the job lanes, retention, the edge runtime, the feeds runtime (which first forgets
//!    any feed run a stop interrupted), the bundle compiler (which builds what is behind its feeds),
//!    the browser lists, the web port and the edge port; log the fingerprint.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;

use crate::alerts::Alerts;
use crate::config::{ConfigStore, SecretsKey};
use crate::db::{Db, DbOptions, schema};
use crate::error::ExitError;
use crate::identity::{self, Identity};
use crate::instance;
use crate::lanca;
use crate::scheduler::Scheduler;
use crate::state::{AppState, SharedState, UiEvents};

/// What a started core bound.
#[derive(Clone, Debug)]
pub struct RunInfo {
    pub web: Vec<SocketAddr>,
    pub edge: SocketAddr,
    pub fingerprint: String,
}

/// A start failure a restart may fix: exit 1, so systemd restarts core. Exit 78 is only for no
/// marker, and a missing database or one of another schema version (core.md §13; those come
/// from `instance` and `db::schema`).
fn failed(msg: String) -> ExitError {
    ExitError::failed(msg)
}

/// What a start may vary besides the data directory.
#[derive(Clone, Debug)]
pub struct StartOptions {
    pub transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
    pub modules: crate::modules::Catalogues,
    /// Where the edge release bundled with core lives (core.md §5).
    pub release_dir: PathBuf,
    /// The minisign keys that release must verify against (`release_keys`, core.md §11).
    pub release_keys: Vec<String>,
    /// Bind every port to 0 (the system picks a free one; [`RunInfo`] reports it) instead of the
    /// configured ports: tests running many cores at once never race for a port.
    pub any_port: bool,
    /// The feed downloads' HTTP client options (tests add a root and host overrides).
    pub feed_http: crate::modules::download::client::HttpOptions,
    /// Where the browser extension builds in the package live (core.md §12).
    pub browser_extension_dir: PathBuf,
    /// Pins the clock's synchronisation answer instead of probing the host (tests: a CI
    /// container has no time service, so the probe would say "not synchronised").
    pub clock_synced: Option<bool>,
    /// Reads the time from this source instead of the system (tests: retries and expiries without
    /// waiting; [`crate::clock`]).
    pub time: Option<crate::clock::ManualTime>,
    /// Runs the `core_disk_low` watch (tests turn it off: the host's free space isn't theirs).
    pub disk_watch: bool,
    /// The file system the feed stores are on and the directory they are under, in place of the
    /// operating system's and the data directory (tests: the fault-injecting file system of the
    /// crash matrix, which a start on a copy of the data directory finds under the same path).
    pub feed_stores: Option<(crate::store::fs::FsRef, PathBuf)>,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            modules: Default::default(),
            transport: None,
            release_dir: PathBuf::from(crate::edges::releases::DEFAULT_DIR),
            release_keys: crate::settings::release_keys(),
            any_port: false,
            feed_http: Default::default(),
            browser_extension_dir: PathBuf::from(crate::web::browser_extension::DEFAULT_DIR),
            clock_synced: None,
            time: None,
            disk_watch: true,
            feed_stores: None,
        }
    }
}

/// Opens everything and starts serving; returns once the ports are bound.
pub async fn start(
    data_dir: &Path,
    shutdown: CancellationToken,
) -> Result<(SharedState, RunInfo), ExitError> {
    start_with(data_dir, shutdown, StartOptions::default()).await
}

/// A core's state opened without its background work ([`open_headless`]): no heavy-lane worker,
/// no periodic watches, no listeners.
///
/// Nothing closes the heavy lane of such a state when its work stops, as the worker does in a
/// running core. A job queued there can hold the state (the stores' maintenance a publish past
/// [`crate::store::maintain::MAX_DELTAS`] queues does), and the state holds the lane: a cycle
/// that would keep the state, and the data directory's lock with it, until the process exits.
/// Dropping a `Headless` closes the lane first ([`crate::scheduler::HeavyLane::close`]), on every
/// path: a finished run, an error, a cancellation. Its queued jobs are dropped, and the state
/// and the lock go with the last other reference.
pub struct Headless {
    state: SharedState,
    close_on_drop: bool,
}

impl Headless {
    /// The state, for the caller's own references; a clone that outlives the `Headless` keeps
    /// the state (and the lock) until it is dropped too.
    pub fn state(&self) -> &SharedState {
        &self.state
    }

    /// Lets go without closing the lane: its worker runs now, and closes it when it stops
    /// ([`start_with`]).
    fn worker_started(mut self) {
        self.close_on_drop = false;
    }
}

impl std::ops::Deref for Headless {
    type Target = SharedState;

    fn deref(&self) -> &SharedState {
        &self.state
    }
}

impl Drop for Headless {
    fn drop(&mut self) {
        if self.close_on_drop {
            self.state.scheduler.heavy.close();
        }
    }
}

/// Opens a Core data directory and builds its state without starting background schedulers,
/// periodic watches, or network listeners (used by [`start_with`] and headless benchmarks/tools).
pub async fn open_headless(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
) -> Result<Headless, ExitError> {
    let _ = instance::require_marker(data_dir)?;
    // Before anything changes: another process (an older core still running, a CLI) may use
    // the directory.
    let dir_lock = instance::lock_data_dir(data_dir)?;
    open_headless_locked(data_dir, shutdown, opts, dir_lock).await
}

/// Like [`open_headless`], taking ownership of a [`instance::DataDirLock`] the caller already
/// holds on `data_dir` (e.g. continuously from [`instance::init_locked`]).
pub async fn open_headless_locked(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
    dir_lock: instance::DataDirLock,
) -> Result<Headless, ExitError> {
    instance::verify_held_lock(&dir_lock, data_dir)?;
    instance::require_marker(data_dir)?;
    // An instance recovery installs, finishes or rolls back before anything opens a database
    // (decision record 0240).
    let at = crate::recovery::at_start(data_dir)?;
    // The lock stays held until a failure is recorded: the state goes with it only once built.
    let mut lock = Some(dir_lock);
    let opened = open_after_recovery(data_dir, shutdown, opts, &mut lock, at.clone()).await;
    let r = opened.map_err(|e| crate::recovery::start_failed(data_dir, &at, e));
    drop(lock);
    r
}

async fn open_after_recovery(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
    dir_lock: &mut Option<instance::DataDirLock>,
    at: crate::recovery::AtStart,
) -> Result<Headless, ExitError> {
    let marker = instance::require_marker(data_dir)?;
    instance::clean_at_start(data_dir)
        .map_err(|e| failed(format!("cannot clean {}: {e:#}", data_dir.display())))?;
    let dir = data_dir.to_path_buf();
    tokio::task::spawn_blocking(move || schema::check_databases(&dir))
        .await
        .map_err(|e| ExitError::config(format!("the database check failed: {e}")))??;

    let db =
        Db::open(DbOptions::core(data_dir)).map_err(|e| failed(format!("cannot open core.db: {e:#}")))?;
    let metrics_db = Db::open(DbOptions::metrics(data_dir))
        .map_err(|e| failed(format!("cannot open metrics.db: {e:#}")))?;
    let identity = Identity::load(&identity::identity_dir(data_dir))
        .map_err(|e| failed(format!("cannot load core's identity: {e:#}")))?;
    // An interrupted LAN CA rotation is finished or discarded first (core.md §11).
    let lanca = lanca::rotation::open(data_dir, &db)
        .await
        .map_err(|e| failed(format!("cannot load the LAN CA: {e:#}")))?;
    let secrets_key =
        SecretsKey::load(data_dir).map_err(|e| failed(format!("cannot read secrets.key: {e:#}")))?;

    let modules = opts.modules.clone();
    db.read(move |c| {
        let model = crate::config::store::load_selected(c, None, &modules)?;
        for issue in crate::config::validate::model_issues(&model) {
            if issue.severity == crate::config::validate::Severity::Error
                && matches!(issue.entity.as_str(), "feed_provider" | "lookup_provider")
                && matches!(issue.code.as_str(), "unknown_module" | "bad_config")
            {
                anyhow::bail!("{} {}: {}", issue.entity, issue.id, issue.message);
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|e| ExitError::config(format!("provider configuration: {e}")))?;
    // System objects at every start (core.md §2).
    let dd = data_dir.to_path_buf();
    let created = db
        .write(move |c| {
            let tx = c.transaction()?;
            let created = crate::config::system::ensure(&tx, &dd)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(created)
        })
        .await
        .map_err(|e| failed(format!("cannot create system objects: {e:#}")))?;
    if !created.is_empty() {
        tracing::info!(count = created.len(), "created missing system objects");
    }
    let settings = db
        .read(crate::settings::load)
        .await
        .map_err(|e| failed(format!("cannot read settings: {e:#}")))?;
    let dataset = db
        .write(|c| crate::recovery::dataset(c))
        .await
        .map_err(|e| failed(format!("cannot read the dataset id: {e:#}")))?;
    if lanca.zones()
        != crate::lanca::normalize_zones(&settings.lanca.zones)
            .unwrap_or_default()
            .as_slice()
    {
        tracing::warn!(ca = ?lanca.zones(), setting = ?settings.lanca.zones, "lanca.zones differs from the LAN CA's constraints; the CA's apply");
    }

    let events = UiEvents::new();
    let alerts = Alerts::new(db.clone(), events.clone());
    let log_writer = crate::logs::writer::LogWriter::start(crate::logs::LogStore::new(data_dir))
        .map_err(|e| failed(format!("cannot start the log writer: {e:#}")))?;
    let clock = Arc::new({
        let clock = crate::clock::Clock::with_time(opts.time.clone());
        if let Some(synced) = opts.clock_synced {
            clock.pin(synced);
        }
        clock
    });
    // The feed stores (docs/decisions/0003-feed-storage.md, Start-up): a view per store from its
    // rows, and no file under `feeds/` that no row names. `staging/` was emptied above.
    let (store_fs, store_root): (crate::store::fs::FsRef, PathBuf) = match &opts.feed_stores {
        Some((fs, root)) => (fs.clone(), root.clone()),
        None => (Arc::new(crate::store::fs::RealFs), data_dir.to_path_buf()),
    };
    let stores = crate::store::feed::Registry::new(store_fs.clone(), &store_root);
    let damaged = {
        let reg = stores.clone();
        db.write(move |c| crate::store::control::load(&reg, c))
            .await
            .map_err(|e| failed(format!("cannot load the feed stores: {e:#}")))?
    };
    for d in &damaged {
        tracing::error!(feed = %d.feed_id, why = %d.why, "a feed's store is damaged; the feed is rebuilt");
    }
    // The bundles' key sets likewise: a view per key set from its row, and no file under
    // `bundles/` that no row names. A damaged key set does not stop the start: its bundle's next
    // build is a full one.
    let key_sets = crate::store::keys::KeyRegistry::new(store_fs, &store_root);
    let damaged_keys = {
        let reg = key_sets.clone();
        db.write(move |c| crate::store::keys::load(&reg, c))
            .await
            .map_err(|e| failed(format!("cannot load the bundles' key sets: {e:#}")))?
    };
    for d in &damaged_keys {
        tracing::error!(bundle = %d.bundle, why = %d.why, "a bundle's key set is damaged; the bundle builds in full");
    }
    let entries = crate::entries::Entries::new(stores);
    Ok(Headless {
        state: Arc::new(AppState {
            data_dir: data_dir.to_path_buf(),
            marker,
            config: ConfigStore::with_modules(
                db.clone(),
                secrets_key.map(Arc::new),
                settings,
                opts.modules.clone(),
            ),
            auth: crate::web::auth::AuthState::new(db.clone(), Some(alerts.clone()), clock.clone()),
            alerts,
            scheduler: Scheduler::new(),
            retention: crate::retention::Retention::default(),
            events,
            identity: Arc::new(identity),
            lanca: ArcSwap::from_pointee(lanca),
            lanca_rt: Default::default(),
            core_ips: ArcSwap::from_pointee(crate::net::local_ips()),
            web_cert: std::sync::OnceLock::new(),
            clock: clock.clone(),
            dir_lock: dir_lock
                .take()
                .ok_or_else(|| failed("the data directory's lock went before the state was built".into()))?,
            edges: crate::edges::Runtime::new(opts.release_dir.clone(), opts.release_keys.clone()),
            logs: Arc::new(crate::logs::Ingest::new(log_writer)),
            analysis: Arc::new(crate::logs::analysis::Analysis::new(entries.clone())),
            metrics: Arc::new(crate::metrics::Metrics::default()),
            feeds: Arc::new(crate::feeds::Feeds::with_clock(
                opts.feed_http.clone(),
                opts.modules.downloads.as_ref().clone(),
                opts.transport.clone(),
                clock,
            )),
            entries,
            keys: crate::compiler::keyset::Keys::new(key_sets, &data_dir.join("staging")),
            compiler: crate::compiler::Compiler::default(),
            lists: crate::lists::Lists::default(),
            lookups: Arc::new(crate::lookups::Lookups::with_registry(
                opts.modules.lookups.clone(),
            )),
            dnssec: Arc::new(crate::dnssec::Dnssec::default()),
            browser_extension: Arc::new(crate::web::browser_extension::Builds::new(
                opts.browser_extension_dir.clone(),
            )),
            recovery: Arc::new(crate::recovery::Runtime::new(dataset, at)),
            shutdown,
            metrics_db,
            db,
        }),
        close_on_drop: true,
    })
}

/// [`start`] with other options (tests: a test release and its key).
pub async fn start_with(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
) -> Result<(SharedState, RunInfo), ExitError> {
    // Until the heavy lane's worker starts, a failed start closes the lane as it drops.
    let headless = open_headless(data_dir, shutdown.clone(), opts.clone()).await?;
    let state = headless.state().clone();
    let started = start_opened(headless, data_dir, shutdown, opts)
        .await
        .map_err(|e| crate::recovery::start_failed(data_dir, &state.recovery.at_start, e))?;
    // The recovered instance started: the install is confirmed (decision record 0240).
    let dir = data_dir.to_path_buf();
    let at = state.recovery.at_start.clone();
    tokio::task::spawn_blocking(move || crate::recovery::confirm_start(&dir, &at))
        .await
        .map_err(|e| failed(format!("cannot confirm the instance recovery: {e}")))?
        .map_err(|e| failed(format!("cannot confirm the instance recovery: {e:#}")))?;
    state.recovery.set_confirmed();
    if let Some(id) = state.recovery.at_start.validate.clone() {
        tracing::info!(operation = %id, "validating the backup a stop interrupted");
        crate::recovery::api::spawn_validation(state.clone(), id);
    }
    Ok((state, started))
}

async fn start_opened(
    headless: Headless,
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
) -> Result<RunInfo, ExitError> {
    let state = headless.state().clone();

    // `job` UI events from the first job on, and the coalesced ones (api.md §7).
    // Live defaults (#12): lookup providers' effective definitions as this release resolves them,
    // in their rows before anything reads those.
    let modules = state.config.modules.clone();
    let refreshed = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let changed = crate::config::store::refresh_effective(&tx, &modules)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(changed)
        })
        .await
        .map_err(|e| failed(format!("cannot refresh the lookup providers' definitions: {e:#}")))?;
    if !refreshed.is_empty() {
        tracing::info!(providers = ?refreshed, "lookup providers follow this release's defaults and presets");
    }
    // Feed providers and feeds (#70) the same way, with an edit's effects, before the feeds
    // runtime reads them.
    let modules = state.config.modules.clone();
    let refreshed = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let changed = crate::config::store::refresh_feeds_effective(&tx, &modules)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(changed)
        })
        .await
        .map_err(|e| {
            failed(format!(
                "cannot refresh the feed providers' and feeds' definitions: {e:#}"
            ))
        })?;
    if !refreshed.providers.is_empty() || !refreshed.feeds.is_empty() {
        tracing::info!(providers = ?refreshed.providers, feeds = ?refreshed.feeds, "feed providers and feeds follow this release's defaults and presets");
    }
    // The shared references (core's resolver, the cross-check's group) before anything that
    // connects out starts.
    state
        .config
        .load_refs()
        .await
        .map_err(|e| failed(format!("cannot read the shared references: {e}")))?;
    crate::web::events::forward_jobs(&state);
    crate::web::events::forward_coalesced(&state);
    state.scheduler.start(shutdown.clone());
    headless.worker_started();
    state.clock.clone().spawn(shutdown.clone());
    state.retention.register(Arc::new(crate::logs::LogRetention));
    state
        .retention
        .register(Arc::new(crate::metrics::MetricsRetention));
    state
        .retention
        .register(Arc::new(crate::feeds::retention::FeedRetention));
    crate::retention::schedule(state.clone());
    crate::logs::cold_share::schedule(state.clone());
    spawn_ip_refresh(state.clone());
    if opts.disk_watch {
        spawn_disk_watch(state.clone());
    }
    // Trust store certificates' expiry (core.md §9): at start, after each configuration change
    // and daily.
    crate::config::trust::spawn_expiry_watch(state.clone());
    crate::metrics::spawn_core_sampler(state.clone());
    // Blob files a stopped run wrote and never registered, before anything writes blobs.
    match crate::blobs::sweep_unregistered(&state.db, &state.data_dir).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(files = n, "removed blob files no row names"),
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "cannot sweep blob files no row names"),
    }
    // Before anything that may submit a build (the edges' first render queues compactions): a
    // build that commits finds core's publication in place.
    state
        .compiler
        .set_publication(Arc::new(CorePublication(Arc::downgrade(&state))));
    crate::edges::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the edge runtime: {e:#}")))?;
    crate::feeds::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the feeds runtime: {e:#}")))?;
    crate::compiler::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the bundle compiler: {e:#}")))?;
    crate::lists::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the browser lists: {e:#}")))?;
    crate::logs::analysis::start(&state);
    crate::lookups::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start async lookups: {e:#}")))?;
    crate::dnssec::start(&state, &opts.feed_http);

    let (web, _) = crate::web::start(state.clone(), opts.any_port)
        .map_err(|e| failed(format!("cannot start the web port: {e:#}")))?;
    let (edge, _) = crate::edge_api::start(state.clone(), opts.any_port)
        .map_err(|e| failed(format!("cannot start the edge port: {e:#}")))?;
    let info = RunInfo {
        web,
        edge,
        fingerprint: state.identity.fingerprint.clone(),
    };
    tracing::info!(
        version = picket_api::release_version(),
        fingerprint = %info.fingerprint,
        web = ?info.web,
        edge = %info.edge,
        data_dir = %data_dir.display(),
        "picket-core started"
    );
    Ok(info)
}

/// Core's addresses change (DHCP, interfaces): re-read them every minute, and keep the managed
/// web certificate in step with them and, as soon as a change is saved, with `web.names` and
/// `web.addresses`.
fn spawn_ip_refresh(state: SharedState) {
    let mut changes = state.config.subscribe();
    let mut web = state.settings().web.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        t.tick().await;
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = t.tick() => {
                    let ips = tokio::task::spawn_blocking(crate::net::local_ips).await.unwrap_or_default();
                    if !ips.is_empty() {
                        state.core_ips.store(Arc::new(ips));
                    }
                }
                changed = changes.changed() => {
                    if changed.is_err() { return; }
                    let current = state.settings().web.clone();
                    if current.names == web.names && current.addresses == web.addresses { continue; }
                    web = current;
                }
            }
            // Also retry failed refreshes and renew on the periodic tick.
            let st = state.clone();
            match tokio::task::spawn_blocking(move || crate::web::refresh_web_cert(&st)).await {
                Ok(Ok(true)) => tracing::info!("the web certificate was re-issued"),
                Ok(Ok(false)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %format!("{e:#}"), "cannot re-issue the web certificate")
                }
                Err(e) => tracing::warn!(error = %e, "web certificate refresh task failed"),
            }
        }
    });
}

/// `core_disk_low` (core.md §9) holds under this many bytes free on the data directory's
/// filesystem, or under this share of its size, whichever is larger.
pub const DISK_LOW_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DISK_LOW_PERCENT: u64 = 10;

/// Whether `free` of `total` bytes is low ([`DISK_LOW_BYTES`], [`DISK_LOW_PERCENT`]).
pub fn disk_low(free: u64, total: u64) -> bool {
    free < DISK_LOW_BYTES || free.saturating_mul(100) < total.saturating_mul(DISK_LOW_PERCENT)
}

/// The free space under which [`disk_low`] holds for a filesystem of `total` bytes.
pub fn disk_low_level(total: u64) -> u64 {
    DISK_LOW_BYTES.max(total.saturating_mul(DISK_LOW_PERCENT) / 100)
}

/// `core_disk_low` (core.md §9): under 10 % or 2 GB free on the data directory's filesystem
/// ([`disk_low`]), checked every minute; resolves when space is back.
fn spawn_disk_watch(state: SharedState) {
    tokio::spawn(async move {
        // When the space went low, on the monotonic clock (README §2 Clocks).
        let mut low_since: Option<tokio::time::Instant> = None;
        let mut t = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            let dir = state.data_dir.clone();
            let Ok(Ok((free, total))) = tokio::task::spawn_blocking(move || disk_space(&dir)).await else {
                continue;
            };
            let low = disk_low(free, total);
            let now = crate::util::now();
            let mono = tokio::time::Instant::now();
            low_since = if low { low_since.or(Some(mono)) } else { None };
            let since = crate::clock::held_since(low_since, mono, now);
            let spec = crate::alerts::RaiseSpec::new(
                "core_disk_low",
                crate::alerts::Severity::Warning,
                "core_disk_low",
                "Little free space for core's data directory",
                serde_json::json!({"free_bytes": free, "total_bytes": total, "data_dir": state.data_dir.display().to_string()}),
            );
            let threshold = state
                .settings()
                .alerts
                .threshold(crate::alerts::delayed::CORE_DISK_LOW);
            if let Err(e) = state.alerts.condition(spec, since, threshold, now).await {
                tracing::warn!(error = %e, "core_disk_low check failed");
            }
        }
    });
}

/// (free, total) bytes on the filesystem holding `dir`.
pub fn disk_space(dir: &Path) -> anyhow::Result<(u64, u64)> {
    let st = rustix::fs::statvfs(dir)?;
    Ok((
        st.f_bavail.saturating_mul(st.f_frsize),
        st.f_blocks.saturating_mul(st.f_frsize),
    ))
}

/// Raises the process's soft limit on open files to its hard limit
/// (docs/decisions/0003-feed-storage.md, Budgets): each segment a job is positioned in is an
/// open file, on top of the databases and the sockets. The feed stores close idle handles
/// beyond their own cap (`store::feed::IDLE_HANDLES`) whatever the limit is.
fn raise_open_files_limit() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut limit = getrlimit(Resource::Nofile);
    if limit.current == limit.maximum {
        return;
    }
    let was = limit.current;
    limit.current = limit.maximum;
    match setrlimit(Resource::Nofile, limit) {
        Ok(()) => tracing::debug!(from = ?was, to = ?limit.maximum, "raised the open-files limit"),
        Err(e) => tracing::warn!(error = %e, limit = ?was, "cannot raise the open-files limit"),
    }
}

/// How a run ended ([`run_with_modules`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// SIGTERM or SIGINT.
    Signal,
    /// A planned restart (an instance recovery, decision record 0240): once the runtime has shut
    /// down, the process re-executes itself in place ([`reexec`]).
    Restart,
}

/// Runs until SIGTERM or SIGINT. `any_port`: see [`StartOptions::any_port`].
pub async fn run(data_dir: PathBuf, any_port: bool) -> Result<Stopped, ExitError> {
    run_with_modules(data_dir, any_port, Default::default()).await
}

pub async fn run_with_modules(
    data_dir: PathBuf,
    any_port: bool,
    modules: crate::modules::Catalogues,
) -> Result<Stopped, ExitError> {
    raise_open_files_limit();
    let shutdown = CancellationToken::new();
    let opts = StartOptions {
        any_port,
        modules,
        ..StartOptions::default()
    };
    let (state, _info) = start_with(&data_dir, shutdown.clone(), opts).await?;
    let restart = tokio::select! {
        () = wait_for_signal() => false,
        () = state.recovery.restart.requested() => true,
    };
    tracing::info!(restart, "stopping");
    shutdown.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(if restart {
        Stopped::Restart
    } else {
        Stopped::Signal
    })
}

/// A planned restart, once the runtime has shut down: the process re-executes itself in place,
/// so no thread, task or open file of this one outlives it and the supervisor never sees core
/// stop. Returns only when that fails, with the error to exit 1 with: the unit's
/// `Restart=on-failure` (and the container's restart policy) start core again.
pub fn reexec() -> ExitError {
    use std::os::unix::process::CommandExt;
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return failed(format!("cannot restart: current_exe: {e}")),
    };
    let err = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .exec();
    failed(format!(
        "cannot restart in place ({err}); exiting so the supervisor starts core again"
    ))
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let term = signal(SignalKind::terminate());
    let int = signal(SignalKind::interrupt());
    match (term, int) {
        (Ok(mut t), Ok(mut i)) => {
            tokio::select! {
                _ = t.recv() => {}
                _ = i.recv() => {}
            }
        }
        _ => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "signal wait exits cleanly on shutdown"
            )]
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Core's publication of a committed build (`compiler::publication`, #18): the UI event, the
/// edges, the browser lists, the warnings.
struct CorePublication(std::sync::Weak<AppState>);

impl crate::compiler::publication::Publication for CorePublication {
    fn committed<'a>(
        &'a self,
        c: &'a crate::compiler::publication::Committed,
    ) -> crate::scheduler::BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(state) = self.0.upgrade() else { return };
            if let Ok(data) = serde_json::to_value(crate::web::events::BundleVersionEvent {
                bundle: c.bundle.clone(),
                head: c.head.clone(),
                published: c.published,
                stats: c.stats.clone(),
            }) {
                state.events.send("bundle_version", data);
            }
            if c.published {
                state.edges.publisher.trigger(None);
            }
            state
                .lists
                .bundle_built(
                    &state,
                    &c.bundle,
                    c.browser_changed,
                    c.changed_keys.as_deref(),
                    c.segments_changed,
                )
                .await;
            crate::compiler::warn::bundle_built(&state, &c.bundle, c.recheck_warnings).await;
        })
    }
}
