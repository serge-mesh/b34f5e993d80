//! The schemas of `core.db` and `metrics.db` (storage.md §3, §5): one baseline each, which `init`
//! creates whole, and the version check `run` and the offline commands make before opening them.
//!
//! **No migrations.** Each file records its schema version in `PRAGMA user_version`. A file whose
//! version isn't the one this binary was built with is refused before core opens it: exit 78,
//! naming the file and both versions. Core never changes a file's schema in place. A release that
//! changes a schema bumps its version, so a data directory from before it is refused; it is
//! replaced by a new one (`picket-core init`). An instance backup restores only into a release of
//! its own schema version (decision record 0240); moving a configuration across versions is #82's.
//! A missing `metrics.db` is created empty: it only holds chart data, which a recovery leaves out
//! too.
//!
//! **Changing a schema:** edit [`CORE`]'s or [`METRICS`]'s SQL and bump its version. Tables are
//! `STRICT` (a test checks it), and `tests` lists every table, so a table added or dropped shows
//! in the change.
//!
//! Timestamps are TEXT in RFC 3339 with microseconds and `Z` (`util::ts`), which sorts in time
//! order. `metrics.db` keeps `ts` as INTEGER Unix milliseconds for cheap binning.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::Connection;

use super::{DbOptions, open_connection};
use crate::error::ExitError;

/// One database file's schema.
#[derive(Clone, Copy, Debug)]
pub struct Schema {
    /// The file name, for messages.
    pub name: &'static str,
    /// What `PRAGMA user_version` holds in a file of this schema.
    pub version: u32,
    /// Every table and index.
    pub sql: &'static str,
}

/// `core.db`. Version 8 was the first baseline: versions 1 to 7 were the migration steps of
/// development builds before it, refused like any other version. 9: the IP index is partial
/// (#149), and bundles carry an incarnation (#168). 10: an `install_now` request records the
/// release a downgrade was asked from (#184), an edge's status keeps its interface report
/// (#125), and a named config remembers the id the edge reported it under (#119). 11: the LAN CA
/// keeps one root, with no `retired_at` and no `lanca_served` table (#160), and
/// `lookup_unrecorded` holds the answers no query record holds (#186). 12: feed entries are in
/// segment files, so `feed_entries` and `feed_entry_undo` are gone, and the control rows of the
/// feed stores (`store_seq`, `entry_ids`, `feed_store`, `feed_segments`) and the id range a run
/// reserved (`feed_runs.first_id`, `id_count`) are here (#149). 13: compiled key sets and address
/// runs are in key-set files that `bundle_store` names, and a build's work tables are in a work
/// file of its own, so `bundle_keys`, `bundle_ip_ranges` and every `bundle_build_*` table but
/// `bundle_build_blobs` are gone (#149); and what the redesigned UI needs (docs/decisions/0070):
/// an alert counts the history rows it dropped, the journal is indexed by object, a waiting feed
/// run records how its wait ended, a feed keeps its discovery review, a pair of block and
/// reference bundle keeps how its safety check ended, and an edge's grants of temporary allows
/// are kept until the edge reports them. Version 14 records DNSSEC rows waiting for an edge.
/// 15 and 16: #153's bundle overlay and verdict-set storage (steps 2b and 2c). 17: delivery in
/// separate channels (decision record 0131): an edge's manifests, secrets envelopes and secrets
/// key are kept, a config is stored as served, a secret has a revision, a request can be
/// retired, and `edge_named` no longer keeps `active_as`. Version 18 applies the terminology
/// column renames for feed update gates, safety checks, bundle purpose and lookup timing (#246).
/// Version 19 adds `activation_windows` for core's transition replay check (#153 step 6b).
/// Version 20 adds `feed_provider_state.schedule_dirty` so pending trigger-edit schedule updates
/// survive a restart if persistence fails. Version 21 retains Core-clock async lookup waterfalls.
/// Version 22 stores reusable outbound proxies and provider route selections.
/// Version 23 distinguishes successive SQS triggers with identical settings.
/// Version 24: the transition replay takes every query of a window whatever the query log keeps
/// (decision record 0043), so `activation_windows` drops its coverage flags
/// (`allow_coverage_zero`, `allow_coverage_zero_profiles_json`, `logging_off_profiles_json`),
/// counts the transition-only records kept and not kept, as `activation_query_bounds` does before
/// the window exists, and records the transition-only rows a checked window still has to delete.
/// Version 25 stores a lookup provider's intent (`lookup_providers.intent_json`): its typed
/// columns hold the effective definition, refreshed at each start (#12, decision record 0220).
/// It also stores named trust stores (`trust_stores`), which upstreams, feed providers and lookup
/// providers reference by id (`trust_store_id`) instead of holding PEM text (#11), and the
/// admin's networks (`networks`), which profiles, edges and settings refer to.
/// Version 26: a trust store records whether Mozilla's roots are trusted beside its certificates
/// (`trust_stores.mozilla_roots`, #73), and a DNSSEC row waits for a member of the audit's group
/// rather than an edge (`dnssec_queue.waiting_upstream`, #72).
/// Version 27 stores a feed provider's and a feed's intent (`feed_providers.preset_json` and
/// `intent_json`, `feeds.intent_json`): their typed columns hold the effective definition,
/// refreshed at each start (#70, decision record 0220).
/// Version 28: instance backups and restart-based recovery replace the live config restore
/// (decision record 0240), so `dataset` names the dataset the file holds, and `restore_holds`,
/// `restore_pending` and `restore_applied` are gone.
pub const CORE: Schema = Schema {
    name: "core.db",
    version: 28,
    sql: CORE_SQL,
};

/// `metrics.db`. Version 3 is the first baseline (1 and 2 were migration steps before it).
pub const METRICS: Schema = Schema {
    name: "metrics.db",
    version: 3,
    sql: METRICS_SQL,
};

/// The schema version a file records.
pub fn user_version(conn: &Connection) -> Result<u32> {
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    u32::try_from(v).map_err(|_| anyhow!("bad user_version {v}"))
}

/// Whether a file holds no schema yet: no table, index or version.
fn is_empty(conn: &Connection) -> Result<bool> {
    let objects: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    Ok(objects == 0 && user_version(conn)? == 0)
}

/// Creates `s` in an empty database (`init`, tests): every table and index, then the version, in
/// one transaction. Refuses a database that already holds a schema.
pub fn create(conn: &mut Connection, s: &Schema) -> Result<()> {
    let tx = conn.transaction()?;
    if !is_empty(&tx)? {
        bail!(
            "{} already holds a schema (version {})",
            s.name,
            user_version(&tx)?
        );
    }
    tx.execute_batch(s.sql)
        .with_context(|| format!("create the {} schema", s.name))?;
    tx.pragma_update(None, "user_version", s.version)?;
    tx.commit()?;
    Ok(())
}

/// [`create`] in the file at `opts.path` (new, or empty).
pub fn create_fresh(opts: &DbOptions, s: &Schema) -> Result<()> {
    let mut conn = open_connection(opts, opts.writer_cache_kib)?;
    create(&mut conn, s)
}

/// Refuses a file whose schema version isn't `s.version` (exit 78). Never changes its schema.
pub fn check(opts: &DbOptions, s: &Schema) -> Result<(), ExitError> {
    let found = open_connection(opts, 2048)
        .and_then(|c| user_version(&c))
        .map_err(|e| ExitError::config(format!("cannot read {}: {e:#}", opts.path.display())))?;
    if found != s.version {
        return Err(ExitError::config(format!(
            "{} has schema version {found}; this picket-core ({}) reads version {} only and never \
             migrates a database. Run the release that wrote it, or make a new data directory with \
             `picket-core init`",
            opts.path.display(),
            picket_api::release_version(),
            s.version
        )));
    }
    Ok(())
}

/// Checks `core.db` and `metrics.db` in `data_dir` before core opens them ([`check`]): a missing
/// or other-version `core.db` exits 78, as does an other-version `metrics.db`; a missing
/// `metrics.db` is created empty.
pub fn check_databases(data_dir: &Path) -> Result<(), ExitError> {
    check_core(data_dir)?;
    let metrics = DbOptions::metrics(data_dir);
    if !metrics
        .path
        .try_exists()
        .map_err(|e| ExitError::config(format!("cannot check {}: {e}", metrics.path.display())))?
    {
        tracing::warn!(path = %metrics.path.display(), "metrics.db is missing; creating it empty");
        crate::util::write_private_new(&metrics.path, b"")
            .and_then(|()| create_fresh(&metrics, &METRICS))
            .map_err(|e| ExitError::config(format!("cannot create {}: {e:#}", metrics.path.display())))?;
    }
    check(&metrics, &METRICS)
}

/// `core.db` alone, as [`check_databases`] checks it: what an instance backup holds.
pub fn check_core(data_dir: &Path) -> Result<(), ExitError> {
    let core = DbOptions::core(data_dir);
    if !core
        .path
        .try_exists()
        .map_err(|e| ExitError::config(format!("cannot check {}: {e}", core.path.display())))?
    {
        return Err(ExitError::config(format!(
            "{} is missing in {}; restore it from a backup (the marker says an instance lives here)",
            core.path.display(),
            data_dir.display()
        )));
    }
    check(&core, &CORE)
}

/// `core.db`'s tables and indexes.
const CORE_SQL: &str = r#"
-- Configuration ---------------------------------------------------------------------------
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
) STRICT;

CREATE TABLE ui_account (
    name TEXT PRIMARY KEY,
    password_argon2id TEXT NOT NULL,
    changed_at TEXT NOT NULL
) STRICT;

CREATE TABLE edges (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    key_sha256 TEXT NOT NULL UNIQUE,
    platform TEXT NOT NULL,
    settings_json TEXT NOT NULL,
    created_at TEXT NOT NULL
) STRICT;

-- claimed_name: the CN of the unknown key's certificate (core.md §4: "claimed name").
CREATE TABLE edge_pending (
    key_sha256 TEXT PRIMARY KEY,
    addr TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    claimed_name TEXT
) STRICT;
CREATE INDEX edge_pending_last_seen ON edge_pending(last_seen);

-- ips_json and limits_json carry the EdgeConfig listener fields of the same name (api.md §4).
CREATE TABLE listeners (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    proto TEXT NOT NULL,
    bind TEXT NOT NULL,
    interfaces_json TEXT NOT NULL DEFAULT '[]',
    tls_json TEXT,
    api INTEGER NOT NULL DEFAULT 0,
    ips_json TEXT NOT NULL DEFAULT '[]',
    limits_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE listener_edges (
    listener_id TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    PRIMARY KEY (listener_id, edge_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX listener_edges_edge ON listener_edges(edge_id);

CREATE TABLE clients (
    name TEXT PRIMARY KEY,
    position INTEGER NOT NULL,
    macs_json TEXT NOT NULL DEFAULT '[]',
    source_ips_json TEXT NOT NULL DEFAULT '[]',
    profile TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]'
) STRICT;
CREATE INDEX clients_position ON clients(position);

CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    system INTEGER NOT NULL DEFAULT 0,
    body_json TEXT NOT NULL
) STRICT;

CREATE TABLE upstreams (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    tls_host TEXT,
    path TEXT,
    trust_store_id TEXT,
    operator TEXT,
    block_page_ips_json TEXT,
    preset_json TEXT,
    intent_json TEXT
) STRICT;

CREATE TABLE proxies (
    id TEXT PRIMARY KEY,
    body_json TEXT NOT NULL
) STRICT;

-- Named trust stores (#11, decision record 0220): PEM certificates only, and whether Mozilla's
-- roots are trusted beside them (#73).
CREATE TABLE trust_stores (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pem TEXT NOT NULL,
    mozilla_roots INTEGER NOT NULL DEFAULT 1
) STRICT;

CREATE TABLE networks (
    id TEXT PRIMARY KEY,
    body_json TEXT NOT NULL
) STRICT;

CREATE TABLE upstream_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    strategy TEXT NOT NULL,
    optimistic INTEGER NOT NULL,
    members_json TEXT NOT NULL,
    preset_json TEXT,
    exclude_json TEXT,
    intent_json TEXT,
    owned_json TEXT
) STRICT;

CREATE TABLE forward_zones (
    id TEXT PRIMARY KEY,
    zone TEXT NOT NULL,
    group_id TEXT NOT NULL,
    fallback TEXT NOT NULL
) STRICT;

-- Feed providers (providers.md §2): configured instances of download modules. config_json and
-- trigger_json hold the effective definition; intent_json what the provider sets (#70,
-- config::feed_live), preset_json the feed preset it inherits from.
CREATE TABLE feed_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    system INTEGER NOT NULL DEFAULT 0,
    module TEXT NOT NULL,
    config_json TEXT NOT NULL,
    trigger_json TEXT NOT NULL,
    files_json TEXT NOT NULL DEFAULT '[]',
    proxy_id TEXT,
    trust_store_id TEXT,
    exclude_json TEXT NOT NULL DEFAULT '[]',
    preset_json TEXT,
    intent_json TEXT
) STRICT;

-- provider_id and file are null for a manual feed (feeds.md §1); a provider's feeds name
-- distinct files.
CREATE TABLE feeds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    provider_id TEXT,
    file TEXT,
    format TEXT NOT NULL,
    format_options_json TEXT NOT NULL,
    modes_json TEXT NOT NULL,
    rule_policy_json TEXT NOT NULL,
    update_gates_json TEXT NOT NULL,
    safety_check_against_json TEXT,
    -- What the feed sets of its parsing settings and update gates (#70, config::feed_live);
    -- the typed columns hold the effective definition.
    intent_json TEXT
) STRICT;
CREATE UNIQUE INDEX feeds_provider_file ON feeds(provider_id, file) WHERE provider_id IS NOT NULL;

CREATE TABLE manual_files (
    feed_id TEXT PRIMARY KEY,
    blob TEXT NOT NULL,
    version TEXT NOT NULL,
    saved_at TEXT NOT NULL
) STRICT;

-- incarnation: drawn when the row is created and kept while it is edited, so a build tells a
-- bundle deleted and created again with its id from the one it read (#168).
CREATE TABLE bundles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    system INTEGER NOT NULL DEFAULT 0,
    "purpose" TEXT NOT NULL,
    max_shard_keys INTEGER NOT NULL,
    hot_max_mib INTEGER,
    incarnation INTEGER NOT NULL DEFAULT (random())
) STRICT;

-- position keeps the bundle definition's feed order.
CREATE TABLE bundle_feeds (
    bundle_id TEXT NOT NULL,
    feed_id TEXT NOT NULL,
    rule_types_json TEXT,
    tier TEXT NOT NULL DEFAULT 'hot',
    position INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, feed_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_feeds_feed ON bundle_feeds(feed_id);

CREATE TABLE lookup_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    module TEXT NOT NULL,
    config_json TEXT NOT NULL,
    before_answer_timeout_ms INTEGER NOT NULL,
    after_answer_timeout_ms INTEGER NOT NULL,
    fail_mode TEXT NOT NULL,
    retries INTEGER NOT NULL,
    recheck_json TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    cache_json TEXT NOT NULL,
    limits_json TEXT NOT NULL,
    breaker_json TEXT NOT NULL,
    after_answer_max_attempts INTEGER NOT NULL,
    category TEXT NOT NULL,
    cache_generation TEXT NOT NULL,
    preset_json TEXT,
    last_self_test_json TEXT,
    -- What the provider stores (#12): the settings and module config the admin set, without what
    -- it inherits from the code defaults and its preset. The columns above hold the effective
    -- definition those resolve to (what SQL readers such as verdict retention use), written with
    -- every save and refreshed at each start, so a release's new defaults reach them.
    -- NULL: a row written without one (adopted with every field set here, `config::live`).
    intent_json TEXT,
    -- The trust store its HTTPS requests trust alone (managed, never in the intent; #11).
    trust_store_id TEXT
) STRICT;

-- value_enc: XChaCha20-Poly1305 when secrets.key exists, else the plain value with a marker
-- byte (config::secrets). revision: a new random id each time the value is set, so a party can
-- say which version of a secret it holds without the value (#169); updated_at: when it was set.
CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    value_enc BLOB NOT NULL,
    revision TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE config_changes (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    source_ip TEXT,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    diff_json TEXT NOT NULL
) STRICT;
CREATE INDEX config_changes_at ON config_changes(at);
-- One object's history (A-32: `GET config-changes?entity&entity_id`), newest first.
CREATE INDEX config_changes_entity ON config_changes(entity, entity_id, id);

-- Feeds -------------------------------------------------------------------------------------
CREATE TABLE feed_runs (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    version TEXT,
    updated_at TEXT,
    downloaded_at TEXT,
    confirmed_at TEXT,
    blob TEXT,
    status TEXT NOT NULL,
    added_json TEXT,
    removed_json TEXT,
    total_json TEXT,
    policy_dropped_json TEXT,
    error TEXT,
    -- kind (download, reingest, expire), the ingest parameters a run used (format, format_options,
    -- modes, rule_policy), the parse summary (errors and samples, warnings, `! Expires:`), and the
    -- gate that held or rejected it.
    kind TEXT,
    params_json TEXT,
    parse_json TEXT,
    gate TEXT,
    -- source_run: for a run that applied a held or rejected download (a confirmation or a re-gate),
    -- the id that download had while it waited. The applied run takes a new id, so run ids follow
    -- the order runs changed the feed's entries (replay's `first_run <= r < removed_run`,
    -- storage.md §3), and the waiting row moves to it.
    source_run INTEGER,
    -- The entry ids the run reserved for the entries it added: `first_id` and the `id_count` ids
    -- from it (docs/decisions/0003-feed-storage.md, A feed run). NULL for a run that added none.
    first_id INTEGER,
    id_count INTEGER,
    -- How a held or rejected run was resolved, or how a run moved here from one was applied
    -- (#126): `{how, by, run, gate, at}` (feeds::store::Resolution).
    resolution_json TEXT
) STRICT;
CREATE INDEX feed_runs_feed ON feed_runs(feed_id, id);

-- The control rows of the feed stores (docs/decisions/0003-feed-storage.md, Control store): the
-- entries themselves are in segment files under `feeds/<dir>/`, and these rows say which files
-- make up which feed.
--
-- The next directory or file number, and the next entry id. Never reused: a run that fails
-- after it reserved ids leaves a gap.
CREATE TABLE store_seq (next INTEGER NOT NULL) STRICT;
CREATE TABLE entry_ids (next INTEGER NOT NULL) STRICT;

-- One row per feed store: a live feed's, or a deleted feed's until retention removes it.
-- feed_id: the feed, or its tombstone id (`<id>#<run>`) once it is deleted; origin_id: the id it
-- had while it lived, which bundle versions recorded. floor_run: runs below it cannot be read
-- any more. closed_run: the run that deleted the feed; nothing is live from it on.
-- listed_json: per rule type, the newest full listing while the type was in aggregate mode
-- (docs/decisions/0060-entry-source-and-segment-format.md §4). dropped_min_json: per rule type,
-- the earliest dropped mark among the open entries. damaged: why the store waits for a rebuild.
CREATE TABLE feed_store (
    dir INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL UNIQUE,
    origin_id TEXT NOT NULL,
    first_run INTEGER NOT NULL DEFAULT 0,
    head_run INTEGER NOT NULL DEFAULT 0,
    floor_run INTEGER NOT NULL DEFAULT 0,
    closed_run INTEGER,
    open_entries INTEGER NOT NULL DEFAULT 0,
    open_by_type TEXT NOT NULL DEFAULT '{}',
    listed_json TEXT NOT NULL DEFAULT '{}',
    dropped_min_json TEXT NOT NULL DEFAULT '{}',
    damaged TEXT
) STRICT;
CREATE INDEX feed_store_origin ON feed_store(origin_id, first_run);

-- One row per segment file of a store, oldest first. kind: base | delta | merged. run: the
-- newest run whose changes the file holds. checked_at: when the whole file last matched its
-- hash (seconds, core's clock): 0 until the scrub first sees the file, which counts it as whole
-- then (it was read back when it was published); after that, each time a scrub read it through.
CREATE TABLE feed_segments (
    dir INTEGER NOT NULL,
    position INTEGER NOT NULL,
    file TEXT NOT NULL,
    kind TEXT NOT NULL,
    run INTEGER NOT NULL,
    records INTEGER NOT NULL,
    open INTEGER NOT NULL,
    closed INTEGER NOT NULL,
    min_id INTEGER NOT NULL,
    max_id INTEGER NOT NULL,
    max_first_run INTEGER NOT NULL,
    max_removed_run INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    blake3 BLOB NOT NULL,
    checked_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (dir, position)
) STRICT, WITHOUT ROWID;

-- The scheduler's durable state per feed.
CREATE TABLE feed_state (
    feed_id TEXT PRIMARY KEY,
    last_json TEXT,
    learner_json TEXT,
    next_check_at TEXT,
    -- last_check_at: the last check of any outcome (min_interval floor); last_ok_at: the last
    -- successful check (the start of an interval change, feed-scheduling.md §3); failures /
    -- failing_since: the current streak of failed checks (error backoff, feed_source_down);
    -- held_since: when the current hold began (confirm_after, feeds.md §5); expires_s and
    -- last_download_at: a list's `! Expires:` and the last full download (cron floor, feeds.md §5).
    last_check_at TEXT,
    last_ok_at TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    failing_since TEXT,
    held_since TEXT,
    expires_s INTEGER,
    last_download_at TEXT,
    -- source_gen: the feed's source generation, a new id from feed_run_ids (never reused) each time
    -- the feed is created or its provider or provider_config changes. A check or run stores what it
    -- observed only while the generation it started with is current, so a check in flight across an
    -- edit or a deletion never writes the old source's state into the feed (feeds.md §3 "Editing a
    -- feed"; storage.md §4).
    source_gen INTEGER,
    -- next_ask_at: the feed model's ask (feed-scheduling.md §5); epoch_at: when the feed last came
    -- to point at another file (§4); seen_blake3: the content hash of its last download in the
    -- epoch (§3); stale_ref_json: the staleness reference frozen at its last change (§8);
    -- warm_started_at: when the epoch's warm start was read (§6); warm_span_at: the start of the
    -- span that warm start read (its first `bootstrap` check, often before epoch_at), so rebuilds
    -- keep it (§4, §6).
    next_ask_at TEXT,
    epoch_at TEXT,
    seen_blake3 TEXT,
    stale_ref_json TEXT,
    warm_started_at TEXT,
    warm_span_at TEXT,
    -- added_pending: a feed core created for a selected file whose `feed_added` isn't raised yet
    -- (raised and cleared in one transaction, feeds.md §1).
    added_pending INTEGER NOT NULL DEFAULT 0,
    -- The discovery review of a provider feed (A-8, feeds::discovery): when core made it for a
    -- selected file, and the last review (`keep`, `disable`, `add_to_bundle`) and when.
    discovered_at TEXT,
    reviewed_at TEXT,
    review_action TEXT
) STRICT;

-- One row per check of a feed provider (feed-scheduling.md §6), with what started it.
CREATE TABLE feed_provider_checks (
    id INTEGER PRIMARY KEY,
    provider_id TEXT NOT NULL,
    t TEXT NOT NULL,
    cause TEXT NOT NULL,
    duration_ms INTEGER,
    ok INTEGER NOT NULL,
    error TEXT
) STRICT;
CREATE INDEX feed_provider_checks_provider ON feed_provider_checks(provider_id, t);
CREATE INDEX feed_provider_checks_t ON feed_provider_checks(t);

CREATE TABLE feed_checks (
    id INTEGER PRIMARY KEY,
    provider_check_id INTEGER,
    feed_id TEXT NOT NULL,
    t TEXT NOT NULL,
    duration_ms INTEGER,
    method TEXT,
    ok INTEGER NOT NULL,
    changed INTEGER,
    bytes INTEGER,
    ref TEXT,
    predicted_rate REAL,
    error TEXT
) STRICT;
CREATE INDEX feed_checks_feed ON feed_checks(feed_id, t);
CREATE INDEX feed_checks_t ON feed_checks(t);

CREATE TABLE feed_changes (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    check_id INTEGER,
    t_change TEXT,
    exact INTEGER,
    t_lo TEXT,
    t_seen TEXT NOT NULL,
    origin TEXT
) STRICT;
CREATE INDEX feed_changes_feed ON feed_changes(feed_id, t_seen);
CREATE INDEX feed_changes_t ON feed_changes(t_seen);

CREATE TABLE warnings (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    by_bundle_id TEXT,
    by_feed_id TEXT,
    value TEXT NOT NULL,
    feed_id TEXT,
    raw TEXT,
    bundle_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL
) STRICT;
CREATE INDEX warnings_bundle ON warnings(bundle_id, status);
CREATE INDEX warnings_status ON warnings(status, last_seen);

CREATE TABLE policy_drops (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    option TEXT NOT NULL,
    raw TEXT NOT NULL,
    first_run INTEGER NOT NULL,
    last_seen_run INTEGER NOT NULL,
    status TEXT NOT NULL,
    -- resolved_at: when the rule left the feed; resolved rows age out like resolved warnings
    -- (storage.md §4).
    resolved_at TEXT
) STRICT;
CREATE UNIQUE INDEX policy_drops_rule ON policy_drops(feed_id, raw);

-- Bundles -----------------------------------------------------------------------------------
-- A bundle's compiled key set (decision 0003, The key set): its key-set files under
-- bundles/<dir>/ (files_json: per file its name, kind, bytes, records, BLAKE3 and when the scrub
-- last read it; the base first, then the deltas oldest first, then the address runs), the shard
-- directories a key's shard follows from (dirs_json; null for a bundle without edge shards), the
-- counts kept exact beside them (counts_json), and why it is damaged (its next build is full).
CREATE TABLE bundle_store (
    bundle_id TEXT PRIMARY KEY,
    dir INTEGER NOT NULL UNIQUE,
    files_json TEXT NOT NULL DEFAULT '[]',
    dirs_json TEXT,
    counts_json TEXT NOT NULL DEFAULT '{}',
    damaged TEXT
) STRICT;

CREATE TABLE bundle_shards (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    prefix INTEGER,
    prefix_bits INTEGER,
    base_blake3 TEXT,
    base_seq INTEGER,
    seq INTEGER,
    overlay_bytes INTEGER,
    created_at TEXT,
    -- Per-shard bookkeeping: keys, the base's in-memory and on-disk bytes on the edge, its set
    -- checksum, the overlay entries its delta chain holds, and its chain length (compaction,
    -- bundles.md §5; budgets, edge.md §17).
    keys INTEGER NOT NULL DEFAULT 0,
    mem_bytes INTEGER NOT NULL DEFAULT 0,
    disk_bytes INTEGER NOT NULL DEFAULT 0,
    overlay_entries INTEGER NOT NULL DEFAULT 0,
    overlay_key_bytes INTEGER NOT NULL DEFAULT 0,
    deltas INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, part, shard)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_key_hits (
    bundle_id TEXT NOT NULL,
    hash128 BLOB NOT NULL,
    last_hit_at TEXT NOT NULL,
    -- key: the compiled key a hit names, so retention can find hits whose key left the bundle's
    -- key set (storage.md §4: kept while the key is in the bundle).
    key TEXT,
    PRIMARY KEY (bundle_id, hash128)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_ip_shards (
    bundle_id TEXT NOT NULL,
    ip_shard TEXT NOT NULL,
    base_blake3 TEXT,
    base_seq INTEGER,
    seq INTEGER,
    overlay_bytes INTEGER,
    created_at TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    mem_bytes INTEGER NOT NULL DEFAULT 0,
    overlay_entries INTEGER NOT NULL DEFAULT 0,
    deltas INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, ip_shard)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_versions (
    bundle_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    heads_json TEXT NOT NULL,
    feed_runs_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    published_at TEXT NOT NULL,
    stats_json TEXT,
    browser_list_blake3 TEXT,
    -- definition_json: the members of the definition a version was built from, in bundle order,
    -- with the rule types and tier taken from each, so replay reads each feed as that version took
    -- it.
    definition_json TEXT,
    -- last_used_at: when retention last saw the version in use (current, pinned, or active or
    -- previous on an edge); a version no edge ran ages from when it stopped being current.
    last_used_at TEXT,
    superseded_at TEXT,
    PRIMARY KEY (bundle_id, head_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_versions_published ON bundle_versions(bundle_id, published_at);

CREATE TABLE blobs (
    blake3 TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    refcount INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
CREATE INDEX blobs_unreferenced ON blobs(refcount, created_at);

-- Edges, logs, work -------------------------------------------------------------------------
CREATE TABLE edge_status (
    edge_id TEXT PRIMARY KEY,
    last_seen TEXT,
    versions_json TEXT,
    previous_versions_json TEXT,
    conditions_json TEXT,
    heartbeat_json TEXT,
    session_addr TEXT,
    update_result_json TEXT,
    -- hello_json: the last hello's release, architecture, firmware (and when it last changed),
    -- allowed_binds and boot, so a restarted core renders the release offer before the edge's next
    -- session (core.md §5).
    hello_json TEXT,
    -- interfaces_json: the network interfaces the edge last reported (#125), kept apart from
    -- the heartbeat: a heartbeat carries them only when they changed. Shown in the edge's status
    -- only (they name the device's networks).
    interfaces_json TEXT
) STRICT;

-- An edge's configs (decision record 0131): config_id is the BLAKE3 of body_json, the exact
-- bytes served as configs/<fp>/<id>.json, which hold no secret value. last_used_at: when an edge
-- last reported the config as active or previous (retention: the query-log window after the
-- last edge stopped using it, storage.md §4).
CREATE TABLE edge_configs (
    config_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    published_at TEXT NOT NULL,
    body_json TEXT NOT NULL,
    last_used_at TEXT
) STRICT;
CREATE INDEX edge_configs_edge ON edge_configs(edge_id, published_at);

-- An edge's manifests (configs/<fp>.json, decision record 0131), stored as served: the config and
-- secrets envelope they name, the targets and the requests. pub_seq: publication order (the
-- newest of an edge is what it is served now, also after a restart); served_seq: the order in
-- which core last served it, so a have report's `fetched` ends the pins of objects served before
-- it (storage.md §4 Pins).
CREATE TABLE edge_manifests (
    manifest_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    pub_seq INTEGER NOT NULL,
    published_at TEXT NOT NULL,
    body_json TEXT NOT NULL,
    served_seq INTEGER
) STRICT;
CREATE INDEX edge_manifests_edge ON edge_manifests(edge_id, pub_seq);

-- An edge's secrets envelopes (decision record 0131), stored as served (ciphertext sealed to the
-- edge's key): a restart serves the same bytes and never rebuilds one from secret values.
-- revisions_json: each secret's revision, readable without the key.
CREATE TABLE edge_envelopes (
    envelope_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    revisions_json TEXT NOT NULL,
    body BLOB NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
) STRICT;
CREATE INDEX edge_envelopes_edge ON edge_envelopes(edge_id, created_at);

-- The secrets key each edge reported over its authenticated session (decision record 0131):
-- the public half core seals that edge's envelopes to.
CREATE TABLE edge_keys (
    edge_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    enrolled_at TEXT NOT NULL
) STRICT;

CREATE TABLE edge_boots (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    edge_version TEXT,
    first_seen TEXT NOT NULL,
    superseded_at TEXT,
    PRIMARY KEY (edge_id, boot)
) STRICT, WITHOUT ROWID;

CREATE TABLE edge_events (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    result_id TEXT,
    detail_json TEXT,
    PRIMARY KEY (edge_id, boot, seq)
) STRICT;
CREATE INDEX edge_events_at ON edge_events(at);
CREATE INDEX edge_events_edge_at ON edge_events(edge_id, at);
CREATE UNIQUE INDEX edge_events_result ON edge_events(edge_id, result_id) WHERE result_id IS NOT NULL;

-- Activation transition windows observed from edge boundary events (#153 §4, step 6b).
-- kind: 'attempt', 'resume', 'after_degraded' or 'start_from_disk'.
-- status: 'open', 'pending', 'checked' or 'unavailable'.
-- dirty: 1 while new events or late-arriving records for this window await replay.
-- transition_only_count: records the query log doesn't keep that ingest kept for the replay only
-- (decision record 0043); transition_only_not_kept: those it didn't (past the per-window bound, or
-- in a partition from before log schema 7), reported apart from what was checked: the sums of
-- transition_counts_json, per partition hour the partition's own totals (`transition_only_seen`),
-- so a batch counted again after a failure changes nothing.
-- transition_drop_json: the cursor (`<hour>+t` keys) of the transition-only rows a checked window
-- still has to delete; NULL once deleted (retried after a failure or a restart).
-- transition_dropped: 1 once a checked window set its transition-only rows to go; its scan is
-- never reset after that, since a replay from the start would miss them.
-- transition_keep_blocks: 1 when such a window had false blocks: its blocked transition-only rows
-- stay (until retention) for a late leftover reclassification, which re-reads them.
CREATE TABLE activation_windows (
    edge_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    kind TEXT NOT NULL,
    prev_object_id TEXT,
    target_object_id TEXT,
    leftover_objects_json TEXT NOT NULL DEFAULT '[]',
    leftover_sources_json TEXT NOT NULL DEFAULT '{}',
    start_seq INTEGER NOT NULL,
    end_seq INTEGER,
    started_at TEXT NOT NULL,
    start_seen INTEGER NOT NULL DEFAULT 0,
    closed_at TEXT,
    first_query_at TEXT,
    last_query_at TEXT,
    close_reason TEXT,
    unpublished INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    dirty INTEGER NOT NULL DEFAULT 1,
    cursor_json TEXT NOT NULL DEFAULT '{}',
    scan_hour TEXT,
    leftover_cursor_json TEXT,
    leftover_unavailable INTEGER NOT NULL DEFAULT 0,
    reset_alerts INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    retry_after TEXT,
    checked_count INTEGER NOT NULL DEFAULT 0,
    determined_count INTEGER NOT NULL DEFAULT 0,
    indeterminate_count INTEGER NOT NULL DEFAULT 0,
    false_block_count INTEGER NOT NULL DEFAULT 0,
    false_allow_count INTEGER NOT NULL DEFAULT 0,
    mixed_state INTEGER NOT NULL DEFAULT 0,
    mixed_state_revisions_json TEXT NOT NULL DEFAULT '[]',
    transition_only_count INTEGER NOT NULL DEFAULT 0,
    transition_only_not_kept INTEGER NOT NULL DEFAULT 0,
    transition_counts_json TEXT NOT NULL DEFAULT '{}',
    transition_drop_json TEXT,
    transition_dropped INTEGER NOT NULL DEFAULT 0,
    transition_keep_blocks INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT,
    PRIMARY KEY (edge_id, attempt_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX activation_windows_work ON activation_windows(status, dirty);
CREATE INDEX activation_windows_open ON activation_windows(edge_id, boot) WHERE status = 'open';
CREATE INDEX activation_windows_drop ON activation_windows(edge_id) WHERE transition_drop_json IS NOT NULL;

-- Unmatched query timestamp bounds for attempt IDs ingested before their boundary event arrives
-- (or when `activation_started` was dropped); consumed when the window is created and expired
-- alongside query log retention (#153 §4).
CREATE TABLE activation_query_bounds (
    edge_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    first_query_at TEXT NOT NULL,
    last_query_at TEXT NOT NULL,
    transition_only_count INTEGER NOT NULL DEFAULT 0,
    transition_only_not_kept INTEGER NOT NULL DEFAULT 0,
    transition_counts_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (edge_id, attempt_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE edge_releases (
    version TEXT NOT NULL,
    arch TEXT NOT NULL,
    blob TEXT NOT NULL,
    minisig TEXT NOT NULL,
    added_at TEXT NOT NULL,
    -- unoffered_at: when retention first found no config core may still serve offering the release
    -- (edges::releases; README §2, data in use); NULL while one does. Its rows go 72 h later.
    unoffered_at TEXT,
    PRIMARY KEY (version, arch)
) STRICT, WITHOUT ROWID;

-- provider is '' for requests that aren't per provider, so the key stays NOT NULL.
CREATE TABLE edge_requests (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL,
    version TEXT,
    blake3 TEXT,
    requested_at TEXT NOT NULL,
    -- downgrade_from: for an install_now request an operator made as a deliberate downgrade, the
    -- newer release the edge ran then; NULL for every other request (#184).
    downgrade_from TEXT,
    -- retired_at, retired_reason: the request stopped applying before the edge applied it (its
    -- lookup provider no longer runs on the edge, its release is no longer offered), so it is
    -- no longer sent and never stays pending (#154).
    retired_at TEXT,
    retired_reason TEXT,
    PRIMARY KEY (edge_id, kind, provider)
) STRICT, WITHOUT ROWID;

CREATE TABLE temp_allows (
    edge_id TEXT NOT NULL,
    allow_id TEXT NOT NULL,
    client TEXT,
    device TEXT,
    kind TEXT,
    target TEXT,
    created_at TEXT,
    expires_at TEXT,
    ended_at TEXT,
    revoke_requested_at TEXT,
    revoke_acked_at TEXT,
    -- updated_at: the event time of the last allow record applied, so a repeated or late record
    -- never undoes a newer one (delivery is at-least-once, edge.md §11).
    updated_at TEXT,
    PRIMARY KEY (edge_id, allow_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX temp_allows_ended ON temp_allows(ended_at);

-- Temporary allows core asked an edge to make (UI need A-26, edges::grants): rendered in the
-- edge's `granted_allows` while `requested` and before `expires_at`. `made` once the edge reports
-- it (`applied.grants`, or the allow record under the grant's id), `refused` with the edge's
-- `refusal` code; a grant core stopped listing is `expired` or `revoked` by the times beside it.
-- `record_id`: the query record whose block it lifts (one live grant per record).
CREATE TABLE edge_grants (
    edge_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    client TEXT NOT NULL,
    device TEXT,
    target TEXT NOT NULL,
    subdomains INTEGER NOT NULL,
    block_id TEXT,
    profile TEXT,
    block_time TEXT,
    requested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    state TEXT NOT NULL,
    refusal TEXT,
    reported_at TEXT,
    -- When it was revoked: kept on the grant, since the revoke's temp_allows row goes with
    -- temporary-allow retention while the grant may run for days more.
    revoked_at TEXT,
    PRIMARY KEY (edge_id, grant_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX edge_grants_record ON edge_grants(record_id);
CREATE INDEX edge_grants_requested ON edge_grants(requested_at);

-- AUTOINCREMENT: an id is never reused, so nothing kept under a deleted alert's id (evidence, a
-- capture in flight) can ever reach a new alert (core.md §9 "Kept until deleted").
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    kind TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    details_json TEXT NOT NULL,
    edge_id TEXT,
    feed_provider_id TEXT,
    feed_id TEXT,
    bundle_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL,
    state TEXT NOT NULL,
    -- 1 once a record-raised alert was seen on more than one edge: edge_id stays null (core.md §9).
    several_edges INTEGER NOT NULL DEFAULT 0,
    -- history_dropped: the history rows core removed between the first and the kept newest
    -- (alerts::MAX_HISTORY), so a cut history says so (A-61).
    history_dropped INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX alerts_state ON alerts(state, last_seen);
CREATE INDEX alerts_kind ON alerts(kind, last_seen);
CREATE INDEX alerts_last_seen ON alerts(last_seen);

CREATE TABLE alert_history (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    change TEXT NOT NULL,
    detail_json TEXT
) STRICT;
CREATE INDEX alert_history_alert ON alert_history(alert_id, id);

CREATE TABLE alert_evidence (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    record_json TEXT NOT NULL
) STRICT;
CREATE INDEX alert_evidence_alert ON alert_evidence(alert_id, ts);
-- The evidence view pages an alert's copies by id, newest stored first (core.md §12).
CREATE INDEX alert_evidence_alert_id ON alert_evidence(alert_id, id);
CREATE UNIQUE INDEX alert_evidence_record ON alert_evidence(alert_id, edge_id, boot, seq);

CREATE TABLE alert_evidence_counts (
    alert_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (alert_id, kind, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE wire_examples (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    record_json TEXT NOT NULL,
    wire BLOB,
    decoded_json TEXT,
    at TEXT NOT NULL
) STRICT;
CREATE INDEX wire_examples_alert ON wire_examples(alert_id);

CREATE TABLE alert_evidence_answers (
    alert_id INTEGER NOT NULL,
    answer_id TEXT NOT NULL,
    source TEXT NOT NULL,
    wire BLOB NOT NULL,
    PRIMARY KEY (alert_id, answer_id, source)
) STRICT, WITHOUT ROWID;

CREATE TABLE lookup_queue (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    reason TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL,
    context_json TEXT,
    trace_key TEXT, -- assigned only when an admitted query records this work
    -- class orders the queue (core.md §7 Order: 0 retries, 1 async attachments, 2 re-checks);
    -- context_json holds the item's pending lookup, its re-check deadlines and who asked.
    class INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_queue_next ON lookup_queue(next_at);
CREATE UNIQUE INDEX lookup_queue_trace ON lookup_queue(trace_key) WHERE trace_key IS NOT NULL;

-- Retained Core-clock observations. A shared completion is written once irrespective
-- of the number of queries waiting. A new queue row always gets a fresh work identity.
CREATE TABLE lookup_trace_queries (
    edge TEXT NOT NULL, boot TEXT NOT NULL, seq INTEGER NOT NULL, provider TEXT NOT NULL,
    query_ts TEXT NOT NULL, clock_id TEXT NOT NULL, queued_us INTEGER NOT NULL, work TEXT, generation TEXT NOT NULL,
    version INTEGER NOT NULL, shared INTEGER NOT NULL, immediate TEXT,
    PRIMARY KEY(edge,boot,seq,provider)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_trace_expiry ON lookup_trace_queries(query_ts);
CREATE INDEX lookup_trace_work ON lookup_trace_queries(work,generation,version) WHERE work IS NOT NULL;
CREATE TABLE lookup_trace_results (
    work TEXT NOT NULL, generation TEXT NOT NULL, after_version INTEGER NOT NULL DEFAULT 0, through_version INTEGER NOT NULL,
    clock_id TEXT NOT NULL, start_us INTEGER, end_us INTEGER NOT NULL, settled_us INTEGER NOT NULL,
    attempts INTEGER NOT NULL, outcome TEXT NOT NULL, joined INTEGER NOT NULL,
    recorded_at TEXT NOT NULL, PRIMARY KEY(work,generation,through_version)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_result_expiry ON lookup_trace_results(recorded_at);

CREATE TABLE lookup_verdicts (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    verdict TEXT,
    score REAL,
    reason TEXT,
    detail_json TEXT,
    obtained_at TEXT NOT NULL,
    generation TEXT NOT NULL,
    source TEXT NOT NULL,
    -- changed_seq orders the writes to one provider's verdicts: assigned inside the writer, so in
    -- commit order; the verdict-set publisher sends the rows past its head's published_seq.
    changed_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;

-- id: AUTOINCREMENT, never reused, so a Block check that began before its Block was deleted (a
-- flush) can never mark or alert for another one that took its id.
CREATE TABLE lookup_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    obtained_at TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT,
    detail_json TEXT,
    -- answers_checked: core has matched the Block against the answers already in the window
    -- (category_answered, core.md §7); 0 until then, so a restart resumes the check.
    answers_checked INTEGER NOT NULL DEFAULT 0,
    -- The cache_generation a Block was obtained under (providers.md §4: entries carry it; only the
    -- provider's current one is ever read).
    generation TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE UNIQUE INDEX lookup_blocks_dedupe ON lookup_blocks(provider_id, name, obtained_at);
CREATE INDEX lookup_blocks_name ON lookup_blocks(name);
CREATE INDEX lookup_blocks_obtained ON lookup_blocks(obtained_at);

CREATE TABLE verdict_sets (
    provider_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    published_at TEXT NOT NULL,
    last_used_at TEXT,
    superseded_at TEXT,
    PRIMARY KEY (provider_id, head_id)
) STRICT, WITHOUT ROWID;

-- kind: `answer` (a logged answer), `fallback` (core's own query) or `servfail` (an upstream
-- SERVFAIL's query, never retried); edge_id: the edge whose record admitted it (its share of the
-- queue's cap, README §2 Bounded).
CREATE TABLE dnssec_queue (
    id INTEGER PRIMARY KEY,
    answer_id TEXT,
    received_at TEXT,
    wire BLOB,
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL,
    context_json TEXT,
    kind TEXT NOT NULL DEFAULT 'answer',
    edge_id TEXT NOT NULL DEFAULT '',
    -- stamped = 0: admitted while the wall clock wasn't synchronised (README §2 Clocks); first_seen
    -- and next_at are set when it is, before anything decides by them (core.md §8).
    waiting_upstream INTEGER NOT NULL DEFAULT 0,
    stamped INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE INDEX dnssec_queue_next ON dnssec_queue(next_at);
CREATE INDEX dnssec_queue_answer ON dnssec_queue(answer_id, received_at);
CREATE INDEX dnssec_queue_name ON dnssec_queue(qname, qtype) WHERE answer_id IS NULL;
CREATE INDEX dnssec_queue_edge ON dnssec_queue(edge_id);

CREATE TABLE dnssec_results (
    id INTEGER PRIMARY KEY,
    answer_id TEXT,
    received_at TEXT,
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT
) STRICT;
CREATE INDEX dnssec_results_at ON dnssec_results(at);
CREATE INDEX dnssec_results_answer ON dnssec_results(answer_id, received_at);
CREATE INDEX dnssec_results_name ON dnssec_results(qname, qtype, at) WHERE answer_id IS NULL;

CREATE TABLE crosscheck_queue (
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    "check" TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL,
    context_json TEXT,
    edge_id TEXT NOT NULL DEFAULT '',
    stamped INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (qname, qtype)
) STRICT, WITHOUT ROWID;
CREATE INDEX crosscheck_queue_next ON crosscheck_queue(next_at);

CREATE TABLE crosscheck_seen (
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (qname, qtype)
) STRICT, WITHOUT ROWID;
CREATE INDEX crosscheck_seen_at ON crosscheck_seen(at);

-- Edge convergence, pins and clamped query records (core.md §4, §6; storage.md §4) ------------
-- What core names for each edge (edges::publish): the version of each target, when core first
-- named it there, and the first heartbeat that showed it active (convergence_lag_s, core.md §10).
-- kind is config, bundle, verdict_set or secrets; target is '' for the config and the secrets
-- envelope, else the bundle or provider id. An edge reports a config and an envelope by their
-- own ids (decision record 0131), so what it reports is compared with id alone.
CREATE TABLE edge_named (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    id TEXT NOT NULL,
    named_at TEXT NOT NULL,
    active_at TEXT,
    PRIMARY KEY (edge_id, kind, target)
) STRICT, WITHOUT ROWID;

-- Pins (storage.md §4): what a manifest core served an edge names (config, bundle heads,
-- verdict-set heads, secrets envelope), kept until a have report whose `fetched` was served at
-- or after served_seq no longer lists it.
CREATE TABLE edge_pins (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    id TEXT NOT NULL,
    served_seq INTEGER NOT NULL,
    pinned_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, kind, target, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX edge_pins_id ON edge_pins(kind, target, id);

CREATE INDEX edge_boots_edge ON edge_boots(edge_id, first_seen);
CREATE INDEX edge_boots_superseded ON edge_boots(superseded_at);
CREATE INDEX edge_events_kind ON edge_events(edge_id, kind, at);
CREATE INDEX edge_configs_used ON edge_configs(last_used_at);
CREATE INDEX edge_envelopes_used ON edge_envelopes(last_used_at);

-- Query records whose ts was clamped from a later hour (core.md §6): the hour of their first
-- attempt, as disjoint runs of seqs per boot (every q record of the boot with a seq in lo..=hi
-- whose ts is in a later hour goes to hour), so every retry goes to the same partition and
-- (edge, boot, seq) dedupes it. A capped number of runs per edge (README §2, Bounded). Kept as
-- long as that hour's partition (storage.md §4).
CREATE TABLE log_clamped (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    hour TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot, lo)
) STRICT, WITHOUT ROWID;
CREATE INDEX log_clamped_hour ON log_clamped(hour);

-- An edge's temporary allows (its share of the table, README §2 Bounded).
CREATE INDEX temp_allows_edge ON temp_allows(edge_id, updated_at);

-- An edge's open condition alerts, and each edge's share of an alert kind (core.md §9; README §2
-- capped shares).
CREATE INDEX alerts_edge_state ON alerts(edge_id, state);
CREATE INDEX alerts_kind_edge ON alerts(kind, edge_id);

-- Feed providers, runs and checks (feeds.md, feed-scheduling.md, providers.md §2–§3) ----------
-- One row per feed provider (providers.md §2, feed-scheduling.md): the module's state for the
-- provider and its latest listing; next_check_at and due_cause (trigger, sqs, backstop,
-- check_now, first, edit); nudged_at: the newest SQS nudge; k: the aggressiveness; the trigger's
-- own state (sqs: last receive, message and errors, the recent message ids); source_gen as for
-- feeds; last_check_at (min_interval), last_ok_at; failing_since: the current streak of checks
-- that failed as a whole or in every file (feed_provider_down); check_started_at: the running
-- check's start (a nudge after it makes the provider due again); skipped_json: selected files
-- left without a feed past feeds.max_per_provider (feeds.md §1); capacity_skipped_json: how many
-- selected files were left without a feed because the configuration holds as many feeds as it
-- may, and a sample of them (`feeds::select::CapacitySkipped`); list_gen: the selection
-- generation, a new id each time `module`, `config`, `files` or `exclude` changes, so a check
-- that listed for an older selection stores no provider state or listing and adds no feeds.
CREATE TABLE feed_provider_state (
    provider_id TEXT PRIMARY KEY,
    state_json TEXT,
    listing_json TEXT,
    next_check_at TEXT,
    due_cause TEXT,
    nudged_at TEXT,
    k REAL,
    trigger_state_json TEXT,
    creation_gen INTEGER,
    proxy_gen INTEGER NOT NULL DEFAULT 0,
    trigger_gen INTEGER NOT NULL DEFAULT 0,
    source_gen INTEGER,
    last_check_at TEXT,
    last_ok_at TEXT,
    failing_since TEXT,
    check_started_at TEXT,
    skipped_json TEXT,
    capacity_skipped_json TEXT,
    list_gen INTEGER,
    -- k_choice_json: the last weekly `k` choice of a `dynamic` provider (feed-scheduling.md §5)
    -- with the planning budget's part in it: the preferred and selected aggressiveness, whether the
    -- budget slowed the provider or no `k` fit it, the replay window, the predicted checks a day
    -- and, after a compromise, each feed's estimated change in its share caught within 2 minutes
    -- (`feeds::schedule::KChoiceRecord`).
    k_choice_json TEXT,
    -- schedule_dirty: 1 while a trigger edit has committed in `feed_providers` but its re-derived
    -- feed asks and `next_check_at` have not yet been persisted (recovered on startup).
    schedule_dirty INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX feed_runs_blob ON feed_runs(blob);

-- Run ids are never reused, even after a crash (AUTOINCREMENT); a run is open from its setup
-- until its feed_runs row is final. An open run has published nothing: a run that fails, and
-- the next start for one a stop interrupted, only forget its row here (feeds.md §3 step 4).
CREATE TABLE feed_run_ids (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;
CREATE TABLE feed_runs_open (
    run_id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    started_at TEXT NOT NULL
) STRICT;
CREATE INDEX policy_drops_feed ON policy_drops(feed_id, status);
CREATE INDEX feed_changes_check ON feed_changes(check_id);
CREATE INDEX feed_checks_provider_check ON feed_checks(provider_check_id);

-- Pauses by the provider's pause scope (`DownloadModule::pause_scope`: `github`, or
-- `http:<origin>`): after a `RateLimited` reply no check in that scope starts until `until`
-- (providers.md §2), across restarts.
CREATE TABLE rate_limit_pauses (
    scope TEXT PRIMARY KEY,
    until TEXT NOT NULL
) STRICT;

-- Imports merged into provider feeds that were accepted and aren't stored as a run yet
-- (feeds.md §4): the blob of the file the import made and what it was checked against (the
-- feed's source generation; its format, format_options and MISP list type in params_json), so a
-- restart or a full heavy lane loses none, and a feed created again or edited since never takes
-- it. The import's run deletes its row in its final transaction. Ids are never reused
-- (AUTOINCREMENT), and every cleanup names (id, feed, source generation), so a queued job of a
-- deleted feed can never remove another feed's import. attempts counts the runs started and the
-- heavy lane's refusals together (the bound); refused counts the refusals alone (the reason a
-- dropped import's rejected run gives).
CREATE TABLE feed_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id TEXT NOT NULL,
    blob TEXT NOT NULL,
    source_gen INTEGER,
    params_json TEXT NOT NULL,
    at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    refused INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX feed_imports_feed ON feed_imports(feed_id, id);

-- A deleted feed's data waiting to be retired (storage.md §4): its open entries are closed under
-- run_id (an id from feed_run_ids, newer than every run of the deleted feed) and its runs move to
-- a tombstone feed id, so a feed created again with the same id starts clean while retained
-- bundle versions can still replay the old entries. Written with the feed's deletion.
CREATE TABLE feed_purges (
    feed_id TEXT PRIMARY KEY,
    run_id INTEGER NOT NULL,
    at TEXT NOT NULL
) STRICT;

-- Logs, attribution and the checks that read logged queries (core.md §6, §9; bundles.md §2) ---
-- When core first saw each applied feed run that added `dns` or `ip` entries (retro-match: an
-- entry counts for answers before it, core.md §6), and the newest run seen.
CREATE TABLE retro_runs (
    run_id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;
CREATE INDEX retro_runs_at ON retro_runs(at);

-- How far core's work on each hourly log partition has come (README §2 Restarts): `hour` is the
-- partition's file stem (YYYY-MM-DDTHH), `kind` names the work and `value` its progress, mostly
-- the highest `events` rowid done (rowids only grow in a partition). The progress commits in the
-- same transaction as the work's effects in this database, so a restart repeats and loses none
-- (build-and-test.md §5). Kinds: `analysis` (every record at or below it has had its analysis
-- effects: alerts, key hits, evidence capture, metrics). Partitions are never migrated
-- (storage.md §5), so this works on every log schema. Rows of a deleted partition go with it.
CREATE TABLE log_progress (
    hour TEXT NOT NULL,
    kind TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (hour, kind)
) STRICT, WITHOUT ROWID;

-- Retro-match's progress on each hourly partition (core.md §6 Retro-match; logs::retro), committed
-- with its alert effects and metrics: `seen` is the highest events rowid whose names and
-- addresses are in the hour's answered_names/answered_ips (and, after the close, matched as a
-- late record); `closed` is set once the hour closed; `run` is the newest feed run fully matched
-- against the hour; `phase` and `cursor` are the progress inside the next run (`names`, `ips`,
-- `records`, with the last name/profile, address/profile or rowid done). retro_values holds
-- the distinct answered values that run's additions hit, found in the first two phases.
CREATE TABLE retro_progress (
    hour TEXT PRIMARY KEY,
    seen INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0,
    run INTEGER NOT NULL DEFAULT 0,
    phase TEXT,
    cursor TEXT
) STRICT, WITHOUT ROWID;
CREATE TABLE retro_values (
    hour TEXT NOT NULL,
    run INTEGER NOT NULL,
    profile TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (hour, run, profile, value)
) STRICT, WITHOUT ROWID;

-- Records waiting for a trial bundle that had no built head when core first checked them
-- (core.md §6 Trial bundles): one row per partition rowid and bundle still to check, until a
-- head exists or the hour leaves the window. Bounded (logs::trial::MAX_PENDING); the `bundle`
-- index finds the rows a new head can take without reading the others.
CREATE TABLE trial_pending (
    hour TEXT NOT NULL,
    rowid_ INTEGER NOT NULL,
    bundle TEXT NOT NULL,
    PRIMARY KEY (hour, rowid_, bundle)
) STRICT, WITHOUT ROWID;
CREATE INDEX trial_pending_bundle ON trial_pending(bundle, hour, rowid_);

-- Metric increments committed with the effects that produced them (log analysis, retro-match), so
-- a restart neither repeats nor loses them; moved to metrics.db in order, which records the last
-- id applied (outbox_applied) in the same transaction as the points. bytes: items_json's size;
-- queued_at: when queued (Unix ms). Bounded by rows, bytes and age (metrics::outbox).
CREATE TABLE metric_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bytes INTEGER NOT NULL DEFAULT 0,
    queued_at INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL
) STRICT;

-- What later log records an open security alert copies as evidence (core.md §9 Evidence):
-- rule_json names the dedup key's subject (domain, device, feed or provider); copies counts
-- the records copied so far (half the first, half the latest are kept). domain, answers and
-- has_ips repeat the rule's lookup keys (the registrable domain; whether names in a record's
-- answer and its addresses match too), so capture finds a record's rules by index inside its own
-- transaction. backfill_json: the copying of the records already analysed when the rule was
-- made, still to do (null once done): `todo` lists [hour, done rowid, last rowid] per partition,
-- advanced in the same transaction as each step's copies (README §2 Restarts).
CREATE TABLE alert_evidence_rules (
    alert_id INTEGER PRIMARY KEY,
    rule_json TEXT NOT NULL,
    copies INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    answers INTEGER NOT NULL DEFAULT 0,
    has_ips INTEGER NOT NULL DEFAULT 0,
    backfill_json TEXT
) STRICT;
CREATE INDEX alert_evidence_rules_domain ON alert_evidence_rules(domain);
CREATE INDEX alert_evidence_rules_ips ON alert_evidence_rules(alert_id) WHERE has_ips <> 0;
CREATE INDEX alert_evidence_rules_backfill ON alert_evidence_rules(alert_id) WHERE backfill_json IS NOT NULL;

-- The tiering dry run (bundles.md §2 Tiering): per bundle, the latest replay of the log window
-- against a proposed split, and how many blocks would have come from cold. status: running, done
-- or failed; started_at: when core first saw the proposal (a split waits for its dry run until
-- then plus compiler::tier::DRY_RUN_HOLD); progress_json: a running dry run's position and
-- counts, so a restart resumes it; released_json: the proposal the bundle's builds apply (null:
-- never split, every feed hot).
CREATE TABLE tier_dry_runs (
    bundle_id TEXT PRIMARY KEY,
    definition_hash TEXT NOT NULL,
    proposed_json TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    window_from TEXT,
    window_to TEXT,
    blocks INTEGER,
    cold_blocks INTEGER,
    detail_json TEXT,
    error TEXT,
    progress_json TEXT,
    released_json TEXT
) STRICT;

-- One row per bundle the compiler has built (warn and browser-only bundles included, which
-- publish no edge version): the feed runs and definition hash the last build recorded (start
-- re-derivation, bundles.md §2 "At start"), the head it published (null: no edge bundle), its
-- status (ok, failed) and error, the stats the UI shows, and the tiering cutoffs (bundles.md §2
-- Tiering) and pattern digest the next incremental build continues from.
CREATE TABLE bundle_builds (
    bundle_id TEXT PRIMARY KEY,
    feed_runs_json TEXT NOT NULL DEFAULT '{}',
    definition_hash TEXT NOT NULL DEFAULT '',
    head_id TEXT,
    built_at TEXT,
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT,
    failed_at TEXT,
    stats_json TEXT,
    state_json TEXT
) STRICT;

-- The blobs each bundle version names (its head, every base and its files, every delta and
-- segment): a blob is collected once no retained version names it (storage.md §4).
CREATE TABLE bundle_version_blobs (
    bundle_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (bundle_id, head_id, blake3)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_version_blobs_blob ON bundle_version_blobs(blake3);

-- The blobs a build in progress wrote or names (bundles.md §2 step 6; storage.md §4): each is
-- registered in `blobs` before its file moves into the store, and retention never collects a blob
-- a row here names. Scratch: emptied when the build ends (its commit registers what the version
-- names) and at start, after which retention collects what no version names (README §2
-- Restarts). The build's other work (its changed keys, ops, staged keys, IP rules and runs,
-- ranks) is in a work file of its own under staging/ (decision 0060 §8).
CREATE TABLE bundle_build_blobs (
    bundle_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (bundle_id, blake3)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_build_blobs_blob ON bundle_build_blobs(blake3);

-- A warning's identity (bundles.md §3: warn or allow bundle, value, feed; per block bundle, so
-- two block bundles taking one feed with different rule types never clear each other's), looked
-- up for every key a check holds or clears.
CREATE INDEX warnings_entry ON warnings(value, by_bundle_id, feed_id, kind, bundle_id);
CREATE INDEX warnings_by ON warnings(by_bundle_id, status);

-- Warning re-checks still to run (bundles.md §3 "When"; README §2 Restarts): `*` (everything),
-- `by:<warn or allow bundle>`, or `block:<block bundle>` (its open warnings whose feed, pairing
-- or entry went). A row is written before its job is queued and goes when the job finishes with
-- no newer request (`seq`); at start every row runs again.
CREATE TABLE warning_rechecks (
    target TEXT PRIMARY KEY,
    seq INTEGER NOT NULL
) STRICT;

-- The `safety_check_against` / allow-block pairing digest the warnings were last checked against: a start
-- that finds another one re-checks everything (a change made while core was down).
CREATE TABLE warning_pairing (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    digest TEXT NOT NULL
) STRICT;

-- Whether a safety check ran (A-42, compiler::warn): per block bundle and warn or allow bundle,
-- how the newest check of the pair ended. `checked` (a build's check, or a re-check, compared
-- them; `count`: the names the reference bundle held) or `skipped` (the reference bundle was too
-- large to load: `over` is `names`, `patterns` or `ip_rules`, `count` how many it had read and
-- `max` the limit). A pair without a row, or with a re-check recorded in `warning_rechecks`, is
-- pending; a row whose pair the configuration no longer makes is ignored.
CREATE TABLE safety_checks (
    bundle_id TEXT NOT NULL,
    reference_id TEXT NOT NULL,
    state TEXT NOT NULL,
    over TEXT,
    count INTEGER NOT NULL,
    max INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    PRIMARY KEY (bundle_id, reference_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX safety_checks_reference ON safety_checks(reference_id);

-- Browser lists (bundles.md §8): each list file core serves, with its metrics and the BLAKE3 of
-- its text (ETag).
CREATE TABLE browser_lists (
    path TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    written_at TEXT NOT NULL,
    version TEXT NOT NULL,
    stats_json TEXT
) STRICT;

-- Async lookups (core.md §7) ------------------------------------------------------------------
CREATE INDEX lookup_verdicts_changed ON lookup_verdicts(provider_id, changed_seq);
CREATE INDEX lookup_verdicts_obtained ON lookup_verdicts(provider_id, obtained_at);
CREATE INDEX lookup_blocks_unchecked ON lookup_blocks(id) WHERE answers_checked = 0;
CREATE INDEX lookup_queue_order ON lookup_queue(next_at, class);

-- Re-check calls per provider and UTC day, so `recheck.max_per_day` holds across restarts: each
-- call's share is reserved before it is made and given back when the call doesn't count (none
-- made, rejected, or its result discarded).
CREATE TABLE lookup_recheck_days (
    provider_id TEXT NOT NULL,
    day TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (provider_id, day)
) STRICT, WITHOUT ROWID;

-- Each provider's last lookup_verdicts.changed_seq: it only increases (retention deleting the
-- rows with the newest numbers never lets a later write reuse a number a verdict set published).
CREATE TABLE lookup_verdict_seq (
    provider_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL
) STRICT;

-- The q records whose lookup effects (re-check deadlines, answers checked against Blocks) core
-- applied, per edge and boot as seq ranges ([[first, last], …] JSON), written in the same
-- transaction as the effects, so an edge's resend after a failure applies them exactly once
-- (README §2 Restarts). Kept for the log retention window.
CREATE TABLE lookup_ingested (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_ingested_updated ON lookup_ingested(updated_at);

-- The answers (edge, boot, seq) a provider's category_answered alert has counted for a name
-- (core.md §7, §9 Dedupe), so an answer counts once: a later Block row's scan, or the answer's
-- own ingest after a scan found it, adds it no more. The newest few hundred per (provider, name)
-- by ts, kept for the log retention window (lookups::answered).
CREATE TABLE lookup_answers_counted (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    PRIMARY KEY (provider_id, name, edge_id, boot, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_answers_counted_ts ON lookup_answers_counted(ts);

-- Real answers no query record holds (check records, decision record 0042) in profiles alerting
-- on some provider's Blocks: per (name, profile, edge), how many arrived and when, so a Block of
-- the name stored later raises category_answered for them (lookups::answered). counted_json holds,
-- per provider, how many of the row's answers its alert has counted. Kept for the log retention
-- window (by last_seen), at most lookups::answered::MAX_UNRECORDED_ROWS rows.
CREATE TABLE lookup_unrecorded (
    name TEXT NOT NULL,
    profile TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL,
    counted_json TEXT NOT NULL,
    PRIMARY KEY (name, profile, edge_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_unrecorded_last_seen ON lookup_unrecorded(last_seen);

-- Verdict sets (core.md §7, bundles.md §4–§5): what each provider's current head holds. checksum
-- is the set checksum after the chain (hex), deltas_json the head's delta list, published_seq
-- the newest lookup_verdicts.changed_seq the head includes; overlay_entries and overlay_bytes
-- what its chain costs an edge's overlay budget (edge.md §17).
CREATE TABLE verdict_set_state (
    provider_id TEXT PRIMARY KEY,
    generation TEXT NOT NULL,
    head_id TEXT NOT NULL,
    base_id TEXT NOT NULL,
    base_bytes INTEGER NOT NULL,
    index_id TEXT NOT NULL,
    index_bytes INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    deltas_json TEXT NOT NULL,
    published_seq INTEGER NOT NULL,
    base_records INTEGER NOT NULL,
    overlay_entries INTEGER NOT NULL,
    overlay_bytes INTEGER NOT NULL,
    base_at TEXT NOT NULL,
    published_at TEXT NOT NULL
) STRICT;

-- The current head's delta chain by name: each name's record value as the edge's overlay
-- holds it, or null for a delete. Emptied when the base is rebuilt.
CREATE TABLE verdict_set_overlay (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    value BLOB,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;

-- The blobs each verdict-set version names (head, base, deltas): a blob is collected once no
-- retained version names it (storage.md §4). last_used_at / superseded_at as for bundle
-- versions.
CREATE TABLE verdict_set_blobs (
    provider_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (provider_id, head_id, blake3)
) STRICT, WITHOUT ROWID;
CREATE INDEX verdict_set_blobs_blob ON verdict_set_blobs(blake3);

-- The dataset this file holds (decision record 0240): one row, made at the first start and
-- replaced by each instance recovery, so a UI tab that read another dataset can tell (GET
-- identity) and its changes are refused (409 dataset_replaced).
CREATE TABLE dataset (
    id TEXT NOT NULL,
    since TEXT NOT NULL,
    source TEXT NOT NULL
) STRICT;

-- DNSSEC admission (core.md §8): the q records admitted whose analysis hasn't marked them done
-- yet, so a batch that runs again admits, counts and joins each record once. Deleted once the
-- analysis is done with them; a key a stop left behind goes with the log retention window.
CREATE TABLE dnssec_admitted (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX dnssec_queue_unstamped ON dnssec_queue(id) WHERE stamped = 0;
CREATE INDEX crosscheck_queue_unstamped ON crosscheck_queue(qname, qtype) WHERE stamped = 0;

-- The LAN CA's root (core.md §11, security.md §2; lanca::rotation): one row, the current root
-- (its key and certificate are lanca/ca.{key,crt}). A rotation replaces the row and keeps no
-- previous root (decision record 0041). The new row is the rotation's commit point: at start,
-- the root staged in lanca/next-<hex>/ (the hex of its fingerprint) is put in place when this row
-- names it; every other staged root is discarded.
CREATE TABLE lanca_roots (
    fingerprint TEXT PRIMARY KEY,
    cert_pem TEXT NOT NULL,
    zones_json TEXT NOT NULL,
    created_at TEXT NOT NULL
) STRICT;

-- bundle_cold_share (core.md §9 Thresholds): per bundle with a cold part, since when its 24 h
-- cold share has been past 1 % (above_since), or back at or below it while its alert is open
-- (below_since), so the kind's threshold holds across restarts (README §2 Restarts). A row
-- goes when neither holds, or with its bundle's cold part.
CREATE TABLE cold_share_state (
    bundle_id TEXT PRIMARY KEY,
    above_since TEXT,
    below_since TEXT
) STRICT, WITHOUT ROWID;

-- bundle_psl_hits (compiler::guard, #49): the rules of each (bundle, feed) that block a public
-- suffix below the top level, the durable affected set behind that pair's one grouped
-- `bundle_guardrail` (`bundle_guardrail:{bundle}:public_suffix:{feed}`). A row goes when its rule
-- leaves the bundle (or the feed, or the bundle, goes). alerted: the alert has shown this rule's
-- suffix; a suffix no row of which is alerted is newly affected and reopens a resolved alert.
CREATE TABLE bundle_psl_hits (
    bundle_id TEXT NOT NULL,
    feed_id TEXT NOT NULL,
    rule_hash TEXT NOT NULL,
    suffix TEXT NOT NULL,
    identity_json TEXT NOT NULL,
    alerted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, feed_id, rule_hash)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_psl_hits_suffix ON bundle_psl_hits(bundle_id, feed_id, suffix);

-- preset_pending (feeds::presets, #76): a preset install whose feeds a listing adds later (a
-- GitHub provider's files exist only once it has listed them). One row per preset provider, so
-- at most one per shipped preset. source: the provider's source key at install; files_json: the
-- preset's files with no feed yet, each attached to bundle_id when its feed appears; state:
-- 'waiting', or why it stopped ('source_changed', 'bundle_missing', 'refused', with detail) until
-- the preset is installed again or the provider deleted. The row goes once every file has its feed.
CREATE TABLE preset_pending (
    provider_id TEXT PRIMARY KEY,
    preset_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    source TEXT NOT NULL,
    files_json TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting',
    detail TEXT,
    created_at TEXT NOT NULL
) STRICT;
"#;

/// `metrics.db`'s tables and indexes.
const METRICS_SQL: &str = r#"
CREATE TABLE series (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    UNIQUE (name, labels_json)
) STRICT;

-- ts: Unix milliseconds.
CREATE TABLE points (
    series_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    value REAL NOT NULL
) STRICT;
CREATE INDEX points_series_ts ON points(series_id, ts);
CREATE INDEX points_ts ON points(ts);

-- buckets: the JSON bucket array of one histogram sample (api.md §3).
CREATE TABLE histograms (
    series_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    buckets TEXT NOT NULL,
    sum REAL NOT NULL,
    count INTEGER NOT NULL
) STRICT;
CREATE INDEX histograms_series_ts ON histograms(series_id, ts);
CREATE INDEX histograms_ts ON histograms(ts);

CREATE TABLE samples (
    edge_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    boot TEXT NOT NULL,
    up_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX samples_edge_ts ON samples(edge_id, ts);
CREATE INDEX samples_ts ON samples(ts);

CREATE INDEX samples_edge_boot ON samples(edge_id, boot, ts);

-- The last core.db metric_outbox id applied to points (source `core`), written in the same
-- transaction as those points, so a restart between the two databases' commits counts each
-- outbox row once.
CREATE TABLE outbox_applied (
    source TEXT PRIMARY KEY,
    last_id INTEGER NOT NULL
) STRICT;
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// Every table of `core.db`, sorted.
    const CORE_TABLES: &[&str] = &[
        "activation_query_bounds",
        "activation_windows",
        "alert_evidence",
        "alert_evidence_answers",
        "alert_evidence_counts",
        "alert_evidence_rules",
        "alert_history",
        "alerts",
        "blobs",
        "browser_lists",
        "bundle_build_blobs",
        "bundle_builds",
        "bundle_feeds",
        "bundle_ip_shards",
        "bundle_key_hits",
        "bundle_psl_hits",
        "bundle_shards",
        "bundle_store",
        "bundle_version_blobs",
        "bundle_versions",
        "bundles",
        "clients",
        "cold_share_state",
        "config_changes",
        "crosscheck_queue",
        "crosscheck_seen",
        "dataset",
        "dnssec_admitted",
        "dnssec_queue",
        "dnssec_results",
        "edge_boots",
        "edge_configs",
        "edge_envelopes",
        "edge_events",
        "edge_grants",
        "edge_keys",
        "edge_manifests",
        "edge_named",
        "edge_pending",
        "edge_pins",
        "edge_releases",
        "edge_requests",
        "edge_status",
        "edges",
        "entry_ids",
        "feed_changes",
        "feed_checks",
        "feed_imports",
        "feed_provider_checks",
        "feed_provider_state",
        "feed_providers",
        "feed_purges",
        "feed_run_ids",
        "feed_runs",
        "feed_runs_open",
        "feed_segments",
        "feed_state",
        "feed_store",
        "feeds",
        "forward_zones",
        "lanca_roots",
        "listener_edges",
        "listeners",
        "log_clamped",
        "log_progress",
        "lookup_answers_counted",
        "lookup_blocks",
        "lookup_ingested",
        "lookup_providers",
        "lookup_queue",
        "lookup_recheck_days",
        "lookup_trace_queries",
        "lookup_trace_results",
        "lookup_unrecorded",
        "lookup_verdict_seq",
        "lookup_verdicts",
        "manual_files",
        "metric_outbox",
        "networks",
        "policy_drops",
        "preset_pending",
        "profiles",
        "proxies",
        "rate_limit_pauses",
        "retro_progress",
        "retro_runs",
        "retro_values",
        "safety_checks",
        "secrets",
        "settings",
        "store_seq",
        "temp_allows",
        "tier_dry_runs",
        "trial_pending",
        "trust_stores",
        "ui_account",
        "upstream_groups",
        "upstreams",
        "verdict_set_blobs",
        "verdict_set_overlay",
        "verdict_set_state",
        "verdict_sets",
        "warning_pairing",
        "warning_rechecks",
        "warnings",
        "wire_examples",
    ];

    /// Every table of `metrics.db`, sorted.
    const METRICS_TABLES: &[&str] = &["histograms", "outbox_applied", "points", "samples", "series"];

    fn fresh(dir: &Path) -> (DbOptions, DbOptions) {
        let (core, metrics) = (DbOptions::core(dir), DbOptions::metrics(dir));
        create_fresh(&core, &CORE).unwrap();
        create_fresh(&metrics, &METRICS).unwrap();
        (core, metrics)
    }

    /// `(name, strict)` of every table, sorted by name.
    fn tables(c: &Connection) -> Vec<(String, bool)> {
        let mut st = c
            .prepare(
                "SELECT name, strict FROM pragma_table_list WHERE schema = 'main' AND name NOT LIKE 'sqlite_%' \
                 ORDER BY name",
            )
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The baselines create exactly the listed tables, every one STRICT, with the version and
    /// `auto_vacuum = INCREMENTAL` (core.md §3) in place.
    #[test]
    fn the_baselines_create_every_table() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        for (opts, s, want) in [(&core, &CORE, CORE_TABLES), (&metrics, &METRICS, METRICS_TABLES)] {
            let c = Connection::open(&opts.path).unwrap();
            let got = tables(&c);
            let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, want, "{}", s.name);
            for (n, strict) in &got {
                assert!(strict, "{}: {n} isn't STRICT", s.name);
            }
            assert_eq!(user_version(&c).unwrap(), s.version, "{}", s.name);
            let av: i64 = c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
            assert_eq!(av, 2, "{}", s.name);
        }
        check_databases(d.path()).unwrap();
    }

    /// `create` refuses a database that holds a schema already, and changes nothing.
    #[test]
    fn create_refuses_a_database_with_a_schema() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let e = create_fresh(&core, &CORE).unwrap_err();
        assert!(format!("{e:#}").contains("already holds a schema"), "{e:#}");
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE t(x INTEGER)").unwrap();
        assert!(create(&mut c, &METRICS).is_err());
        assert!(c.prepare("SELECT * FROM series").is_err(), "nothing was created");
    }

    /// storage.md §5: a file of another version, older or newer, is refused (exit 78, naming the
    /// file and both versions) and left as it is; nothing is migrated.
    #[test]
    fn another_version_is_refused_and_left_alone() {
        for v in [0, CORE.version - 1, CORE.version + 1] {
            let d = tempfile::tempdir().unwrap();
            let (core, _) = fresh(d.path());
            Connection::open(&core.path)
                .unwrap()
                .pragma_update(None, "user_version", v)
                .unwrap();
            let e = check_databases(d.path()).unwrap_err();
            assert_eq!(e.code, 78);
            assert!(e.message.contains("core.db"), "{}", e.message);
            assert!(
                e.message.contains(&format!("schema version {v};")),
                "{}",
                e.message
            );
            assert!(
                e.message
                    .contains(&format!("reads version {} only", CORE.version)),
                "{}",
                e.message
            );
            assert_eq!(user_version(&Connection::open(&core.path).unwrap()).unwrap(), v);
        }
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        Connection::open(&metrics.path)
            .unwrap()
            .pragma_update(None, "user_version", METRICS.version + 1)
            .unwrap();
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("metrics.db"), "{}", e.message);
    }

    /// A missing `core.db` is refused (the marker says an instance lives here); a missing
    /// `metrics.db` is created empty at its version.
    #[test]
    fn a_missing_core_db_is_refused_and_a_missing_metrics_db_created() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        std::fs::remove_file(&metrics.path).unwrap();
        check_databases(d.path()).unwrap();
        let c = Connection::open(&metrics.path).unwrap();
        assert_eq!(user_version(&c).unwrap(), METRICS.version);
        assert_eq!(tables(&c).len(), METRICS_TABLES.len());
        std::fs::remove_file(&core.path).unwrap();
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("missing"), "{}", e.message);
        assert!(!core.path.exists(), "the check never creates core.db");
    }
}
