//! Reading and writing the configuration in `core.db`, and applying changes.
//!
//! A change runs entirely inside one writer transaction: load the model, apply the change in
//! memory, validate the whole model, refuse if the change introduces an error, write the
//! entity's rows, journal a redacted diff (core.md §2, storage.md §3).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::journal;
use super::model::*;
use super::secrets::{self, SecretsKey};
use super::system;
use super::validate::{self, Issue, Severity};
use crate::error::{CoreError, CoreResult};
use crate::settings;

// ---------------------------------------------------------------------------------------------
// Helpers

fn json<T: DeserializeOwned + Default>(what: &str, s: Option<String>) -> T {
    match s {
        None => T::default(),
        Some(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
            tracing::warn!(what, error = %e, "unreadable stored JSON; using the default");
            T::default()
        }),
    }
}

fn enum_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

fn parse_enum<T: DeserializeOwned + Default>(s: &str) -> T {
    serde_json::from_value(Value::String(s.to_string())).unwrap_or_default()
}

/// A nullable JSON column: `None` for NULL, JSON null or text that doesn't parse.
fn opt_json(s: Option<String>) -> Option<Value> {
    s.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(|v| !v.is_null())
}

/// A stored intent: `None` for SQL NULL; text that doesn't parse is kept as a JSON string, so it
/// never resolves (the row keeps its last definition) and is never rewritten as something else.
fn intent_json(s: Option<String>) -> Option<Value> {
    let s = s?;
    match serde_json::from_str::<Value>(&s) {
        Ok(Value::Null) => None,
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(error = %e, "a stored intent can't be read; keeping the last definition");
            Some(Value::String(s))
        }
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}

// ---------------------------------------------------------------------------------------------
// Loading

/// Whether the edge id is registered, without loading its settings.
pub(crate) fn edge_exists(conn: &Connection, edge: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM edges WHERE id = ?1", [edge], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Loads the whole model (settings included).
pub fn load_model(conn: &Connection) -> Result<Model> {
    load_parts(conn, None)
}

/// Loads the settings and one kind's entities only (listing and reading one collection needn't
/// materialise the whole model; README §2, Bounded).
pub fn load_kind(conn: &Connection, kind: EntityKind) -> Result<Model> {
    load_parts(conn, Some(kind))
}

pub fn load_selected(
    conn: &Connection,
    only: Option<EntityKind>,
    modules: &crate::modules::Catalogues,
) -> Result<Model> {
    let mut m = load_parts(conn, only)?;
    m.modules = modules.clone();
    // Live defaults (#12): each lookup provider resolved again from its intent, with this
    // release's code defaults and presets.
    let providers = std::mem::take(&mut m.lookup_providers);
    m.lookup_providers = providers
        .into_iter()
        .map(|(id, p)| (id, super::live::refreshed(modules, p)))
        .collect();
    // Feed providers and feeds (#70, `feed_live`), the same way.
    refresh_feeds(&mut m, modules);
    Ok(m)
}

/// Each feed provider and feed of `m` resolved again from its intent (`feed_live`).
fn refresh_feeds(m: &mut Model, modules: &crate::modules::Catalogues) {
    let providers = std::mem::take(&mut m.feed_providers);
    m.feed_providers = providers
        .into_iter()
        .map(|(id, p)| (id, super::feed_live::refreshed_provider(modules, p)))
        .collect();
    let feeds = std::mem::take(&mut m.feeds);
    m.feeds = feeds
        .into_iter()
        .map(|(id, f)| (id, super::feed_live::refreshed_feed(f)))
        .collect();
}

/// Writes each lookup provider's effective definition into its typed columns where it no longer
/// matches what they hold (#12): a release with other defaults or presets changes the
/// definitions of providers that inherit them, and SQL readers of those columns (verdict
/// retention's `cache_json`) see the change too. Run at start, before the runtime reads them.
/// Returns the providers whose definition changed.
pub fn refresh_effective(tx: &Transaction<'_>, modules: &crate::modules::Catalogues) -> Result<Vec<String>> {
    let raw = load_parts(tx, Some(EntityKind::LookupProvider))?;
    let mut changed = Vec::new();
    for (id, p) in raw.lookup_providers {
        let now = super::live::refreshed(modules, p.clone());
        if now != p {
            write_provider(tx, &now)?;
            changed.push(id);
        }
    }
    // Upstreams and groups (#12, `net_live`): `load_parts` resolves them from their intents;
    // their rows are brought in line here.
    // A row whose intent can't be read keeps its text: it isn't rewritten.
    let unreadable = |s: &Option<Value>| matches!(s, Some(Value::String(_)));
    let m = load_parts(tx, Some(EntityKind::Upstream))?;
    for u in m
        .upstreams
        .values()
        .filter(|u| u.owner.is_none() && !unreadable(&u.stored))
    {
        write_upstream(tx, u)?;
    }
    for g in m.upstream_groups.values().filter(|g| !unreadable(&g.stored)) {
        write_group(tx, g)?;
    }
    Ok(changed)
}

/// What [`refresh_feeds_effective`] changed at a start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeedsRefreshed {
    pub providers: Vec<String>,
    pub feeds: Vec<String>,
}

/// Brings each feed provider's and feed's rows in line with its intent as this release resolves
/// it (#70, `feed_live`), with the effects of an edit: a feed provider whose source changed
/// gets new source generations and its scheduling state starts over, one whose trigger changed
/// has its schedule derived again, and its selection is applied again (so a waiting preset
/// install stops when its source changed, as for an edit); a feed whose parsing changed
/// re-ingests and one whose gates changed judges its waiting run again, from the rows, when the
/// feeds runtime loads them. Run at start, before the runtime reads them. Rows whose intent
/// can't be read or doesn't resolve keep their definition.
pub fn refresh_feeds_effective(
    tx: &Transaction<'_>,
    modules: &crate::modules::Catalogues,
) -> Result<FeedsRefreshed> {
    // Feeds come with their providers.
    let mut before = load_parts(tx, Some(EntityKind::Feed))?;
    before.modules = modules.clone();
    let mut after = before.clone();
    refresh_feeds(&mut after, modules);
    let mut out = FeedsRefreshed::default();
    // What a definition runs with, without its intent: a row adopted with no recorded intent
    // gets one written, and is no change of its own.
    let feed_of = |f: &FeedDef| FeedDef {
        stored: None,
        ..f.clone()
    };
    let provider_of = |p: &FeedProviderDef| FeedProviderDef {
        stored: None,
        ..p.clone()
    };
    for (id, f) in &after.feeds {
        let Some(old) = before.feeds.get(id) else { continue };
        if feed_of(old) != feed_of(f) {
            out.feeds.push(id.clone());
        }
        if old != f {
            write_feed(tx, f)?;
        }
    }
    let mut sources = Vec::new();
    for (id, p) in &after.feed_providers {
        let Some(old) = before.feed_providers.get(id) else {
            continue;
        };
        if provider_of(old) == provider_of(p) {
            if old != p {
                write_feed_provider(tx, p)?;
            }
            continue;
        }
        // Its row, a new source generation, the scheduling state, as an edit's.
        persist_provider(tx, &before, &after, id)?;
        out.providers.push(id.clone());
        if old.module != p.module || old.config != p.config {
            sources.push(id.clone());
        }
    }
    // A waiting preset install whose source changed stops, as an edit's save stops it. Nothing
    // else of the selection moves: `files` and `exclude` are the provider's own and never change
    // here, so no feed is created or deleted at start.
    for id in &sources {
        crate::feeds::presets::complete_in(tx, id, modules)?;
    }
    Ok(out)
}

fn load_parts(conn: &Connection, only: Option<EntityKind>) -> Result<Model> {
    // Feeds come with their providers (the feeds runtime and the feed pages need both).
    // Upstreams come with their groups: a group preset's members are built from the group
    // (`net_live::add_owned`).
    let want = |k: EntityKind| {
        only.is_none_or(|o| {
            o == k
                || (o == EntityKind::Feed && k == EntityKind::FeedProvider)
                || (o == EntityKind::Upstream && k == EntityKind::UpstreamGroup)
        })
    };
    let mut m = Model {
        settings: settings::load(conn)?,
        ..Model::default()
    };

    if want(EntityKind::Edge) {
        let mut st =
            conn.prepare("SELECT id, name, key_sha256, platform, settings_json, created_at FROM edges")?;
        let rows = st.query_map([], |r| {
            Ok(EdgeDef {
                id: r.get(0)?,
                name: r.get(1)?,
                key: r.get(2)?,
                platform: parse_enum(&r.get::<_, String>(3)?),
                settings: json("edge settings", r.get(4)?),
                created_at: r.get(5)?,
            })
        })?;
        for e in rows {
            let e = e?;
            m.edges.insert(e.id.clone(), e);
        }
    }

    if want(EntityKind::Listener) {
        let mut assign: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut st =
            conn.prepare("SELECT listener_id, edge_id FROM listener_edges ORDER BY listener_id, edge_id")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (l, e) = row?;
            assign.entry(l).or_default().push(e);
        }
        let mut st = conn.prepare(
            "SELECT id, name, proto, bind, interfaces_json, tls_json, api, ips_json, limits_json FROM listeners",
        )?;
        let rows = st.query_map([], |r| {
            Ok(ListenerDef {
                id: r.get(0)?,
                name: r.get(1)?,
                proto: parse_enum(&r.get::<_, String>(2)?),
                bind: r.get(3)?,
                interfaces: json("listener interfaces", r.get(4)?),
                tls: r
                    .get::<_, Option<String>>(5)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                api: r.get::<_, i64>(6)? != 0,
                ips: json("listener ips", r.get(7)?),
                limits: json("listener limits", r.get(8)?),
                edges: vec![],
            })
        })?;
        for l in rows {
            let mut l = l?;
            l.edges = assign.remove(&l.id).unwrap_or_default();
            m.listeners.insert(l.id.clone(), l);
        }
    }

    if want(EntityKind::Client) {
        let mut st = conn.prepare(
            "SELECT name, position, macs_json, source_ips_json, profile, tags_json FROM clients ORDER BY position, name",
        )?;
        let rows = st.query_map([], |r| {
            Ok(ClientDef {
                name: r.get(0)?,
                position: u32::try_from(r.get::<_, i64>(1)?).ok(),
                macs: json("client macs", r.get(2)?),
                source_ips: json("client source_ips", r.get(3)?),
                profile: r.get(4)?,
                tags: json("client tags", r.get(5)?),
            })
        })?;
        for c in rows {
            m.clients.push(c?);
        }
    }

    if want(EntityKind::Profile) {
        let mut st = conn.prepare("SELECT id, name, system, body_json FROM profiles")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (id, name, system, body) = row?;
            let mut p: ProfileDef = json("profile body", Some(body));
            p.id = id;
            p.name = name;
            p.system = system != 0;
            m.profiles.insert(p.id.clone(), p);
        }
    }

    if want(EntityKind::Upstream) {
        let mut st = conn.prepare(
            "SELECT id, name, protocol, ip, port, tls_host, path, trust_store_id, operator, preset_json, intent_json, block_page_ips_json FROM upstreams",
        )?;
        let rows = st.query_map([], |r| {
            Ok(UpstreamDef {
                proxy: DirectConnection,
                id: r.get(0)?,
                name: r.get(1)?,
                protocol: parse_enum(&r.get::<_, String>(2)?),
                ip: r
                    .get::<_, String>(3)?
                    .parse()
                    .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])),
                port: u16::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                tls_host: r.get(5)?,
                path: r.get(6)?,
                trust_store: r.get(7)?,
                operator: r.get(8)?,
                preset: opt_json(r.get(9)?),
                owner: None,
                stored: intent_json(r.get(10)?),
                block_page_ips: opt_json(r.get(11)?)
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default(),
            })
        })?;
        for u in rows {
            // Live defaults (#12): resolved again from its intent with this release's presets.
            let u = super::net_live::refreshed_upstream(u?);
            m.upstreams.insert(u.id.clone(), u);
        }
    }

    if want(EntityKind::Proxy) {
        let mut st = conn.prepare("SELECT body_json FROM proxies")?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            let p: ProxyDef = serde_json::from_str(&row?)?;
            m.proxies.insert(p.id.clone(), p);
        }
    }
    if want(EntityKind::TrustStore) {
        let mut st = conn.prepare("SELECT id, name, pem, mozilla_roots FROM trust_stores")?;
        let rows = st.query_map([], |r| {
            Ok(TrustStoreDef {
                id: r.get(0)?,
                name: r.get(1)?,
                pem: r.get(2)?,
                mozilla_roots: r.get::<_, i64>(3)? != 0,
                certificates: vec![],
            })
        })?;
        for t in rows {
            let t = t?;
            m.trust_stores.insert(t.id.clone(), t);
        }
    }
    if want(EntityKind::Network) {
        let mut st = conn.prepare("SELECT body_json FROM networks")?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            let n: NetworkDef = serde_json::from_str(&row?)?;
            m.networks.insert(n.id.clone(), n);
        }
    }
    if want(EntityKind::UpstreamGroup) {
        let mut st =
            conn.prepare("SELECT id, name, strategy, optimistic, members_json, preset_json, exclude_json, intent_json, owned_json FROM upstream_groups")?;
        let rows = st.query_map([], |r| {
            Ok(UpstreamGroupDef {
                proxy: DirectConnection,
                id: r.get(0)?,
                name: r.get(1)?,
                strategy: parse_enum(&r.get::<_, String>(2)?),
                optimistic: r.get::<_, i64>(3)? != 0,
                upstreams: json("group members", r.get(4)?),
                preset: opt_json(r.get(5)?),
                exclude: opt_json(r.get(6)?)
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default(),
                members: vec![],
                stored: intent_json(r.get(7)?),
                owned_last: opt_json(r.get(8)?)
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default(),
            })
        })?;
        for g in rows {
            let g = super::net_live::refreshed_group(g?);
            m.upstream_groups.insert(g.id.clone(), g);
        }
        if want(EntityKind::Upstream) {
            super::net_live::add_owned(&mut m);
        }
    }

    if want(EntityKind::ForwardZone) {
        let mut st = conn.prepare("SELECT id, zone, group_id, fallback FROM forward_zones")?;
        let rows = st.query_map([], |r| {
            Ok(ForwardZoneDef {
                id: r.get(0)?,
                zone: r.get(1)?,
                group: r.get(2)?,
                fallback: parse_enum(&r.get::<_, String>(3)?),
            })
        })?;
        for z in rows {
            let z = z?;
            m.forward_zones.insert(z.id.clone(), z);
        }
    }

    if want(EntityKind::FeedProvider) {
        let mut listings =
            conn.prepare("SELECT provider_id FROM feed_provider_state WHERE listing_json IS NOT NULL")?;
        m.listed_providers = listings
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = conn.prepare(
            "SELECT id, name, enabled, system, module, config_json, trigger_json, files_json, exclude_json, proxy_id,
                    trust_store_id, preset_json, intent_json
             FROM feed_providers",
        )?;
        let rows = st.query_map([], |r| {
            let id: String = r.get(0)?;
            Ok(FeedProviderDef {
                system: r.get::<_, i64>(3)? != 0 || system::is_system(EntityKind::FeedProvider, &id),
                id,
                name: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                module: r.get(4)?,
                config: json("feed provider config", r.get(5)?),
                trigger: json("feed provider trigger", r.get(6)?),
                files: json("feed provider files", r.get(7)?),
                exclude: json("feed provider exclude", r.get(8)?),
                proxy: r.get(9)?,
                trust_store: r.get(10)?,
                preset: opt_json(r.get(11)?),
                // SQL NULL: a row written without an intent (adopted); text that doesn't read is
                // kept as it is, so the provider keeps its definition (`intent_json`).
                stored: intent_json(r.get(12)?),
            })
        })?;
        for p in rows {
            let p = p?;
            m.feed_providers.insert(p.id.clone(), p);
        }
    }

    if want(EntityKind::Feed) {
        let mut st = conn.prepare(
            "SELECT id, name, category, enabled, provider_id, file, format, format_options_json,
                    modes_json, rule_policy_json, update_gates_json, safety_check_against_json, intent_json FROM feeds",
        )?;
        let rows = st.query_map([], |r| {
            let id: String = r.get(0)?;
            Ok(FeedDef {
                system: system::is_system(EntityKind::Feed, &id),
                id,
                name: r.get(1)?,
                category: parse_enum(&r.get::<_, String>(2)?),
                enabled: r.get::<_, i64>(3)? != 0,
                provider: r.get(4)?,
                file: r.get(5)?,
                format: parse_enum(&r.get::<_, String>(6)?),
                format_options: json("feed format_options", r.get(7)?),
                modes: json("feed modes", r.get(8)?),
                rule_policy: json("feed rule_policy", r.get(9)?),
                update_gates: json("feed update_gates", r.get(10)?),
                safety_check_against: r
                    .get::<_, Option<String>>(11)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                stored: intent_json(r.get(12)?),
            })
        })?;
        for f in rows {
            let f = f?;
            m.feeds.insert(f.id.clone(), f);
        }
    }

    if want(EntityKind::Bundle) {
        let mut feeds: BTreeMap<String, Vec<BundleFeed>> = BTreeMap::new();
        let mut st = conn.prepare(
            "SELECT bundle_id, feed_id, rule_types_json, tier FROM bundle_feeds ORDER BY bundle_id, position, feed_id",
        )?;
        for row in st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (b, f, rt, tier) = row?;
            let tier = match tier.as_str() {
                "cold" => Some(Tier::Cold),
                "auto" => Some(Tier::Auto),
                _ => None, // `hot` is the default
            };
            feeds.entry(b).or_default().push(BundleFeed {
                feed: f,
                rule_types: rt.and_then(|s| serde_json::from_str(&s).ok()),
                tier,
            });
        }
        let mut st =
            conn.prepare(r#"SELECT id, name, system, "purpose", max_shard_keys, hot_max_mib FROM bundles"#)?;
        let rows = st.query_map([], |r| {
            Ok(BundleDef {
                id: r.get(0)?,
                name: r.get(1)?,
                system: r.get::<_, i64>(2)? != 0,
                purpose: parse_enum(&r.get::<_, String>(3)?),
                max_shard_keys: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                hot_max_mib: r.get::<_, Option<i64>>(5)?.and_then(|v| u32::try_from(v).ok()),
                feeds: vec![],
            })
        })?;
        for b in rows {
            let mut b = b?;
            b.feeds = feeds.remove(&b.id).unwrap_or_default();
            m.bundles.insert(b.id.clone(), b);
        }
    }

    if want(EntityKind::LookupProvider) {
        let mut st = conn.prepare(
            "SELECT id, name, module, config_json, before_answer_timeout_ms, after_answer_timeout_ms, fail_mode, retries,
                    recheck_json, scope_json, cache_json, limits_json, breaker_json, after_answer_max_attempts,
                    category, cache_generation, preset_json, last_self_test_json, intent_json, trust_store_id
             FROM lookup_providers",
        )?;
        let rows = st.query_map([], |r| {
            let mut settings = picket_api::edge_config::LookupSettings {
                before_answer_timeout_ms: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(150),
                after_answer_timeout_ms: u32::try_from(r.get::<_, i64>(5)?).unwrap_or(10_000),
                fail_mode: parse_enum(&r.get::<_, String>(6)?),
                retries: r.get::<_, i64>(7)? != 0,
                ..Default::default()
            };
            settings.recheck = json("provider recheck", r.get(8)?);
            settings.scope = json("provider scope", r.get(9)?);
            settings.cache = json("provider cache", r.get(10)?);
            settings.limits = json("provider limits", r.get(11)?);
            settings.breaker = json("provider breaker", r.get(12)?);
            settings.after_answer_max_attempts = u32::try_from(r.get::<_, i64>(13)?).unwrap_or(5);
            Ok(LookupProviderDef {
                proxy: DirectConnection,
                trust_store: r.get(19)?,
                id: r.get(0)?,
                name: r.get(1)?,
                module: r.get(2)?,
                config: json("provider config", r.get(3)?),
                settings,
                category: parse_enum(&r.get::<_, String>(14)?),
                cache_generation: r.get(15)?,
                preset: r
                    .get::<_, Option<String>>(16)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                last_self_test: r
                    .get::<_, Option<String>>(17)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                // SQL NULL: a row written without an intent (adopted). Text that doesn't read is
                // kept as it is (a string, which never resolves), so the provider keeps its
                // definition and nothing overwrites the intent with adopted overrides.
                stored: r.get::<_, Option<String>>(18)?.map(|s| {
                    serde_json::from_str(&s).unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "a lookup provider's stored intent doesn't read; keeping its last definition");
                        Value::String(s)
                    })
                }),
            })
        })?;
        for p in rows {
            let p = p?;
            m.lookup_providers.insert(p.id.clone(), p);
        }
    }

    if want(EntityKind::Secret) {
        let mut st = conn.prepare("SELECT name, length(value_enc) FROM secrets")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (name, len) = row?;
            m.secrets.insert(
                name.clone(),
                SecretMeta {
                    name,
                    has_value: len > 1,
                },
            );
        }
    }
    Ok(m)
}

// ---------------------------------------------------------------------------------------------
// Writing rows (no validation: callers validate first)

pub fn write_edge(tx: &Transaction<'_>, e: &EdgeDef) -> Result<()> {
    tx.execute(
        "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, key_sha256 = excluded.key_sha256,
            platform = excluded.platform, settings_json = excluded.settings_json",
        params![
            e.id,
            e.name,
            e.key,
            enum_str(&e.platform),
            to_json(&e.settings)?,
            e.created_at.clone().unwrap_or_else(crate::util::now_ts)
        ],
    )?;
    Ok(())
}

pub fn write_listener(tx: &Transaction<'_>, l: &ListenerDef) -> Result<()> {
    tx.execute(
        "INSERT INTO listeners(id, name, proto, bind, interfaces_json, tls_json, api, ips_json, limits_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, proto = excluded.proto, bind = excluded.bind,
            interfaces_json = excluded.interfaces_json, tls_json = excluded.tls_json, api = excluded.api,
            ips_json = excluded.ips_json, limits_json = excluded.limits_json",
        params![
            l.id,
            l.name,
            enum_str(&l.proto),
            l.bind,
            to_json(&l.interfaces)?,
            l.tls.as_ref().map(to_json).transpose()?,
            l.api as i64,
            to_json(&l.ips)?,
            to_json(&l.limits)?
        ],
    )?;
    tx.execute("DELETE FROM listener_edges WHERE listener_id = ?1", [&l.id])?;
    for e in &l.edges {
        tx.execute(
            "INSERT OR IGNORE INTO listener_edges(listener_id, edge_id) VALUES (?1, ?2)",
            params![l.id, e],
        )?;
    }
    Ok(())
}

pub fn write_client(tx: &Transaction<'_>, c: &ClientDef) -> Result<()> {
    let macs: Vec<String> = c
        .macs
        .iter()
        .map(|m| crate::net::normalize_mac(m).unwrap_or_else(|| m.clone()))
        .collect();
    tx.execute(
        "INSERT INTO clients(name, position, macs_json, source_ips_json, profile, tags_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(name) DO UPDATE SET position = excluded.position, macs_json = excluded.macs_json,
            source_ips_json = excluded.source_ips_json, profile = excluded.profile, tags_json = excluded.tags_json",
        params![
            c.name,
            i64::from(c.position.unwrap_or(0)),
            to_json(&macs)?,
            to_json(&c.source_ips)?,
            c.profile,
            to_json(&c.tags)?
        ],
    )?;
    Ok(())
}

pub fn write_profile(tx: &Transaction<'_>, p: &ProfileDef) -> Result<()> {
    let mut body = serde_json::to_value(p)?;
    if let Value::Object(m) = &mut body {
        m.remove("id");
        m.remove("name");
        m.remove("system");
    }
    tx.execute(
        "INSERT INTO profiles(id, name, system, body_json) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, body_json = excluded.body_json",
        params![p.id, p.name, p.system as i64, serde_json::to_string(&body)?],
    )?;
    Ok(())
}

/// Writes an upstream's row (its effective definition, preset and intent). A group's owned
/// member is never stored: every read builds it from the group (`net_live`).
pub fn write_upstream(tx: &Transaction<'_>, u: &UpstreamDef) -> Result<()> {
    if u.owner.is_some() {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO upstreams(id, name, protocol, ip, port, tls_host, path, trust_store_id, operator, preset_json, intent_json, block_page_ips_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, protocol = excluded.protocol, ip = excluded.ip,
            port = excluded.port, tls_host = excluded.tls_host, path = excluded.path,
            trust_store_id = excluded.trust_store_id, operator = excluded.operator,
            preset_json = excluded.preset_json, intent_json = excluded.intent_json,
            block_page_ips_json = excluded.block_page_ips_json",
        params![
            u.id,
            u.name,
            enum_str(&u.protocol),
            u.ip.to_string(),
            i64::from(u.port),
            u.tls_host,
            u.path,
            u.trust_store,
            u.operator,
            u.preset.as_ref().map(to_json).transpose()?,
            to_json(&super::net_live::stored_of_upstream(u))?,
            to_json(&u.block_page_ips)?
        ],
    )?;
    Ok(())
}

pub fn write_proxy(tx: &Transaction<'_>, p: &ProxyDef) -> Result<()> {
    tx.execute(
        "INSERT INTO proxies(id, body_json) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET body_json = excluded.body_json",
        params![p.id, to_json(p)?],
    )?;
    Ok(())
}

pub fn write_trust_store(tx: &Transaction<'_>, t: &TrustStoreDef) -> Result<()> {
    tx.execute(
        "INSERT INTO trust_stores(id, name, pem, mozilla_roots) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, pem = excluded.pem,
             mozilla_roots = excluded.mozilla_roots",
        params![t.id, t.name, t.pem, i64::from(t.mozilla_roots)],
    )?;
    Ok(())
}

/// Stores one of the admin's networks (the built-in ones are never stored).
pub fn write_network(tx: &Transaction<'_>, n: &NetworkDef) -> Result<()> {
    tx.execute(
        "INSERT INTO networks(id, body_json) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET body_json = excluded.body_json",
        params![n.id, to_json(n)?],
    )?;
    Ok(())
}

pub fn write_group(tx: &Transaction<'_>, g: &UpstreamGroupDef) -> Result<()> {
    tx.execute(
        "INSERT INTO upstream_groups(id, name, strategy, optimistic, members_json, preset_json, exclude_json, intent_json, owned_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, strategy = excluded.strategy,
            optimistic = excluded.optimistic, members_json = excluded.members_json,
            preset_json = excluded.preset_json, exclude_json = excluded.exclude_json, intent_json = excluded.intent_json,
            owned_json = excluded.owned_json",
        params![
            g.id,
            g.name,
            enum_str(&g.strategy),
            g.optimistic as i64,
            to_json(&g.upstreams)?,
            g.preset.as_ref().map(to_json).transpose()?,
            to_json(&g.exclude)?,
            to_json(&super::net_live::stored_of_group(g))?,
            to_json(&super::net_live::owned(g))?
        ],
    )?;
    Ok(())
}

pub fn write_zone(tx: &Transaction<'_>, z: &ForwardZoneDef) -> Result<()> {
    tx.execute(
        "INSERT INTO forward_zones(id, zone, group_id, fallback) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET zone = excluded.zone, group_id = excluded.group_id, fallback = excluded.fallback",
        params![z.id, z.zone, z.group, enum_str(&z.fallback)],
    )?;
    Ok(())
}

/// Writes a feed's row. A feed's `provider` and `file` never change: an update keeps the stored
/// ones (validation refuses a change before this).
pub fn write_feed(tx: &Transaction<'_>, f: &FeedDef) -> Result<()> {
    tx.execute(
        "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format, format_options_json,
                           modes_json, rule_policy_json, update_gates_json, safety_check_against_json, intent_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, category = excluded.category, enabled = excluded.enabled,
            format = excluded.format, format_options_json = excluded.format_options_json,
            modes_json = excluded.modes_json, rule_policy_json = excluded.rule_policy_json,
            update_gates_json = excluded.update_gates_json, safety_check_against_json = excluded.safety_check_against_json,
            intent_json = excluded.intent_json",
        params![
            f.id,
            f.name,
            f.category.as_str(),
            f.enabled as i64,
            f.provider,
            f.file,
            enum_str(&f.format),
            to_json(&f.format_options)?,
            to_json(&f.modes)?,
            to_json(&f.rule_policy.resolved(f.is_manual()))?,
            to_json(&f.update_gates)?,
            f.safety_check_against.as_ref().map(to_json).transpose()?,
            to_json(&super::feed_live::stored_of_feed(f))?
        ],
    )?;
    Ok(())
}

pub fn write_feed_provider(tx: &Transaction<'_>, p: &FeedProviderDef) -> Result<()> {
    tx.execute(
        "INSERT INTO feed_providers(id, name, enabled, system, module, config_json, trigger_json, files_json, exclude_json, proxy_id,
            trust_store_id, preset_json, intent_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, enabled = excluded.enabled, module = excluded.module,
            config_json = excluded.config_json, trigger_json = excluded.trigger_json, files_json = excluded.files_json,
            exclude_json = excluded.exclude_json, proxy_id = excluded.proxy_id, trust_store_id = excluded.trust_store_id,
            preset_json = excluded.preset_json, intent_json = excluded.intent_json",
        params![
            p.id,
            p.name,
            p.enabled as i64,
            p.system as i64,
            p.module,
            to_json(&p.config)?,
            to_json(&p.trigger)?,
            to_json(&p.files)?,
            to_json(&p.exclude)?,
            p.proxy,
            p.trust_store,
            p.preset.as_ref().map(to_json).transpose()?,
            to_json(&super::feed_live::stored_of_provider(p))?
        ],
    )?;
    tx.execute(
        "INSERT INTO feed_provider_state(provider_id) VALUES (?1) ON CONFLICT(provider_id) DO NOTHING",
        [&p.id],
    )?;
    Ok(())
}

pub fn write_bundle(tx: &Transaction<'_>, b: &BundleDef) -> Result<()> {
    tx.execute(
        r#"INSERT INTO bundles(id, name, system, "purpose", max_shard_keys, hot_max_mib) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
           ON CONFLICT(id) DO UPDATE SET name = excluded.name, "purpose" = excluded."purpose",
              max_shard_keys = excluded.max_shard_keys, hot_max_mib = excluded.hot_max_mib"#,
        params![
            b.id,
            b.name,
            b.system as i64,
            b.purpose.as_str(),
            i64::try_from(b.max_shard_keys).unwrap_or(i64::MAX),
            b.hot_max_mib.map(i64::from)
        ],
    )?;
    tx.execute("DELETE FROM bundle_feeds WHERE bundle_id = ?1", [&b.id])?;
    for (i, f) in b.feeds.iter().enumerate() {
        tx.execute(
            "INSERT OR IGNORE INTO bundle_feeds(bundle_id, feed_id, rule_types_json, tier, position) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                b.id,
                f.feed,
                f.rule_types.as_ref().map(to_json).transpose()?,
                f.tier.unwrap_or(Tier::Hot).as_str(),
                i
            ],
        )?;
    }
    Ok(())
}

pub fn write_provider(tx: &Transaction<'_>, p: &LookupProviderDef) -> Result<()> {
    let s = &p.settings;
    tx.execute(
        "INSERT INTO lookup_providers(id, name, module, config_json, before_answer_timeout_ms, after_answer_timeout_ms, fail_mode,
            retries, recheck_json, scope_json, cache_json, limits_json, breaker_json, after_answer_max_attempts, category,
            cache_generation, preset_json, last_self_test_json, intent_json, trust_store_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, module = excluded.module,
            config_json = excluded.config_json, before_answer_timeout_ms = excluded.before_answer_timeout_ms,
            after_answer_timeout_ms = excluded.after_answer_timeout_ms, fail_mode = excluded.fail_mode, retries = excluded.retries,
            recheck_json = excluded.recheck_json, scope_json = excluded.scope_json, cache_json = excluded.cache_json,
            limits_json = excluded.limits_json, breaker_json = excluded.breaker_json,
            after_answer_max_attempts = excluded.after_answer_max_attempts, category = excluded.category,
            cache_generation = excluded.cache_generation, preset_json = excluded.preset_json,
            intent_json = excluded.intent_json, trust_store_id = excluded.trust_store_id",
        params![
            p.id,
            p.name,
            p.module,
            to_json(&p.config)?,
            i64::from(s.before_answer_timeout_ms),
            i64::from(s.after_answer_timeout_ms),
            enum_str(&s.fail_mode),
            s.retries as i64,
            to_json(&s.recheck)?,
            to_json(&s.scope)?,
            to_json(&s.cache)?,
            to_json(&s.limits)?,
            to_json(&s.breaker)?,
            i64::from(s.after_answer_max_attempts),
            p.category.as_str(),
            p.cache_generation,
            p.preset.as_ref().map(to_json).transpose()?,
            p.last_self_test.as_ref().map(to_json).transpose()?,
            to_json(&super::live::stored_of(p))?,
            p.trust_store
        ],
    )?;
    Ok(())
}

/// Stores a manual feed's file as a blob and points `manual_files` at it. `version` is the
/// first 16 hex characters of the file's BLAKE3, so only a save that changes the file changes
/// it (providers.md §3).
pub fn write_manual_file(
    tx: &Transaction<'_>,
    data_dir: &Path,
    feed_id: &str,
    content: &[u8],
) -> Result<String> {
    let b3 = crate::blobs::put(tx, data_dir, crate::blobs::kind::MANUAL_FILE, content)?;
    let version = picket_api::ids::short_id(&b3).to_string();
    tx.execute(
        "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(feed_id) DO UPDATE SET blob = excluded.blob, version = excluded.version, saved_at = excluded.saved_at",
        params![feed_id, b3, version, crate::feeds::manual::next_saved_at(tx, feed_id)?],
    )?;
    Ok(version)
}

/// True when the manual feed has a current file.
pub fn has_manual_file(conn: &Connection, feed_id: &str) -> Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM manual_files WHERE feed_id = ?1", [feed_id], |_| {
            Ok(())
        })
        .optional()?
        .is_some())
}

/// Reads a manual feed's current file.
pub fn read_manual_file(conn: &Connection, data_dir: &Path, feed_id: &str) -> Result<Option<Vec<u8>>> {
    let blob: Option<String> = conn
        .query_row(
            "SELECT blob FROM manual_files WHERE feed_id = ?1",
            [feed_id],
            |r| r.get(0),
        )
        .optional()?;
    match blob {
        Some(b) => crate::blobs::read(conn, data_dir, &b),
        None => Ok(None),
    }
}

fn delete_rows(tx: &Transaction<'_>, kind: EntityKind, id: &str) -> Result<()> {
    match kind {
        EntityKind::Edge => {
            tx.execute("DELETE FROM edges WHERE id = ?1", [id])?;
            tx.execute("DELETE FROM listener_edges WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM edge_status WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM edge_requests WHERE edge_id = ?1", [id])?;
            // Grants wait for their edge as requests do (A-26): an edge added later under the
            // same id must not receive them.
            tx.execute("DELETE FROM edge_grants WHERE edge_id = ?1", [id])?;
            // storage.md §4: deleting an edge drops its pins.
            tx.execute("DELETE FROM edge_pins WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM edge_named WHERE edge_id = ?1", [id])?;
            // Decision record 0131: its secrets key, the envelopes sealed to it and its manifests
            // go with it. An edge added later under the same id reports its own key and gets
            // new manifests; nothing else reads these. Its configs stay for the query records
            // that name them (retention).
            tx.execute("DELETE FROM edge_keys WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM edge_envelopes WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM edge_manifests WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM activation_query_bounds WHERE edge_id = ?1", [id])?;
            tx.execute("DELETE FROM activation_windows WHERE edge_id = ?1", [id])?;
        }
        EntityKind::Listener => {
            tx.execute("DELETE FROM listeners WHERE id = ?1", [id])?;
            tx.execute("DELETE FROM listener_edges WHERE listener_id = ?1", [id])?;
        }
        EntityKind::Client => {
            tx.execute("DELETE FROM clients WHERE name = ?1", [id])?;
        }
        EntityKind::Profile => {
            tx.execute("DELETE FROM profiles WHERE id = ?1", [id])?;
        }
        EntityKind::Upstream => {
            tx.execute("DELETE FROM upstreams WHERE id = ?1", [id])?;
        }
        EntityKind::Proxy => {
            tx.execute("DELETE FROM proxies WHERE id = ?1", [id])?;
        }
        EntityKind::TrustStore => {
            tx.execute("DELETE FROM trust_stores WHERE id = ?1", [id])?;
        }
        EntityKind::Network => {
            tx.execute("DELETE FROM networks WHERE id = ?1", [id])?;
        }
        EntityKind::UpstreamGroup => {
            tx.execute("DELETE FROM upstream_groups WHERE id = ?1", [id])?;
        }
        EntityKind::ForwardZone => {
            tx.execute("DELETE FROM forward_zones WHERE id = ?1", [id])?;
        }
        EntityKind::FeedProvider => {
            tx.execute("DELETE FROM feed_providers WHERE id = ?1", [id])?;
            tx.execute("DELETE FROM feed_provider_state WHERE provider_id = ?1", [id])?;
            // A preset install waiting for the provider's feeds goes with it.
            tx.execute("DELETE FROM preset_pending WHERE provider_id = ?1", [id])?;
        }
        EntityKind::Feed => {
            tx.execute("DELETE FROM feeds WHERE id = ?1", [id])?;
            tx.execute("DELETE FROM manual_files WHERE feed_id = ?1", [id])?;
            tx.execute("DELETE FROM feed_state WHERE feed_id = ?1", [id])?;
            // Its imports waiting for their runs go with it (feeds.md §4: bound to the feed they
            // were checked against), so nothing pins their blobs for retention (storage.md §4).
            tx.execute("DELETE FROM feed_imports WHERE feed_id = ?1", [id])?;
            // Its entries and runs are retired by a purge recorded with the deletion, so a feed
            // created again with this id starts clean (storage.md §4; `feeds::purge`).
            crate::feeds::purge::schedule_in(tx, id)?;
        }
        EntityKind::Bundle => {
            tx.execute("DELETE FROM bundles WHERE id = ?1", [id])?;
            tx.execute("DELETE FROM bundle_feeds WHERE bundle_id = ?1", [id])?;
            // A preset install waiting to attach feeds to it ends here, visibly: a bundle made
            // again with this id is not the one the install meant.
            tx.execute(
                "UPDATE preset_pending SET state = 'bundle_missing' WHERE bundle_id = ?1 AND state = 'waiting'",
                [id],
            )?;
        }
        EntityKind::LookupProvider => {
            // providers.md §4: deleting a provider deletes its queue items and verdicts.
            tx.execute("DELETE FROM lookup_providers WHERE id = ?1", [id])?;
            tx.execute("DELETE FROM lookup_queue WHERE provider_id = ?1", [id])?;
            tx.execute("DELETE FROM lookup_verdicts WHERE provider_id = ?1", [id])?;
            tx.execute("DELETE FROM lookup_blocks WHERE provider_id = ?1", [id])?;
        }
        EntityKind::Secret => {
            tx.execute("DELETE FROM secrets WHERE name = ?1", [id])?;
        }
        EntityKind::Settings => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Changes

/// Who made a change (for the journal).
#[derive(Clone, Debug, Default)]
pub struct Actor {
    /// `ui`, `cli`, `system`, …
    pub source: String,
    pub ip: Option<String>,
}

impl Actor {
    pub fn ui(ip: Option<String>) -> Self {
        Self {
            source: "ui".into(),
            ip,
        }
    }
    pub fn cli() -> Self {
        Self {
            source: "cli".into(),
            ip: None,
        }
    }
}

/// A change to one entity.
#[derive(Clone, Debug)]
pub enum Op {
    Create(Value),
    /// Replace the entity with this id by the body (read-only fields are kept).
    Update(String, Value),
    Delete(String),
}

/// What a change produced.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct Outcome {
    pub id: String,
    /// The entity as stored (null after a delete).
    pub entity: Option<Value>,
    /// Warnings about the configuration after the change.
    pub warnings: Vec<Issue>,
    /// Feed provider saves: the feeds core created for files its `files` now selects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds_added: Vec<String>,
    /// Feed provider saves: the feeds deleted because `files` or `exclude` stopped selecting
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds_deleted: Vec<String>,
    /// What must now happen for the change to take effect (UI need A-3): null where core did
    /// not work it out (a change that never reached the configuration).
    pub effects: Option<Effects>,
    /// The configuration before and after the change, from its own transaction, for
    /// [`crate::edges::effects`].
    #[serde(skip)]
    #[schemars(skip)]
    pub models: Option<std::sync::Arc<(Model, Model)>>,
}

/// What a configuration change sets in motion (UI need A-3), so a page can follow exactly this
/// change and stop when it is done.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Effects {
    /// Bundles whose definition as the compiler reads it changed (members, their rule types
    /// and tiers, the action, the limits): each is built again before its edges get it.
    pub builds: Vec<String>,
    /// Edges whose configuration object changes: now, or once one of `builds` has a new head
    /// (the edge's config names that bundle).
    pub edges: Vec<String>,
    /// Nothing to deliver: no build and no edge.
    pub none: bool,
}

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::Invalid(msg.into())
}

fn parse<T: DeserializeOwned>(kind: EntityKind, v: Value) -> CoreResult<T> {
    if !v.is_object() {
        return Err(invalid(format!("a {} must be a JSON object", kind.as_str())));
    }
    serde_json::from_value(v).map_err(|e| invalid(format!("invalid {}: {e}", kind.as_str())))
}

/// Takes the id from the path, checks the body doesn't name another.
fn take_id(kind: EntityKind, body_id: &str, path_id: &str) -> CoreResult<String> {
    if !body_id.is_empty() && body_id != path_id {
        return Err(invalid(format!(
            "a {} id never changes ({path_id:?} can't become {body_id:?}); create a new one instead",
            kind.as_str()
        )));
    }
    Ok(path_id.to_string())
}

/// What a save may do beyond the change itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SaveOpts {
    /// Lookup providers: **Clear cached verdicts on save** (providers.md §4); only `Some(true)`
    /// clears them (#189).
    pub clear_cached_verdicts: Option<bool>,
    /// Feed providers: the admin confirmed deleting the feeds an edit to `files` or `exclude`
    /// stops selecting (feeds.md §1 "asks first, then deletes them").
    pub delete_unselected: bool,
}

/// A hello is evidence only for the key that actually sent it. Restoring a backup
/// can replace a registration while preserving its operational status row.
pub(crate) fn lookup_report(
    conn: &Connection,
    edge: &str,
    key: Option<&str>,
) -> Result<Option<crate::edges::hub::HelloInfo>> {
    let mut report = conn.prepare_cached(
        "SELECT s.hello_json FROM edge_status s JOIN edges e ON e.id = s.edge_id
         WHERE e.id = ?1 AND (?2 IS NULL OR e.key_sha256 = ?2)
           AND json_extract(s.hello_json, '$.reported_key') = e.key_sha256",
    )?;
    let raw: Option<String> = report.query_row(params![edge, key], |r| r.get(0)).optional()?;
    raw.map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(Into::into)
}

/// An unreported identity may be registered or restored. Its synchronous providers stay gated
/// at render and delivery until its first authenticated hello lists their modules.
pub fn edge_module_issues(conn: &Connection, model: &Model) -> Result<Vec<Issue>> {
    let mut issues = Vec::new();
    let required = crate::lookups::sync_providers(model);
    if required.is_empty() {
        return Ok(issues);
    }
    for edge in model.edges.values() {
        let Some(hello) = lookup_report(conn, &edge.id, Some(&edge.key))? else {
            continue;
        };
        let modules = Some(hello.lookup_modules.as_slice());
        for id in &required {
            let provider = &model.lookup_providers[id];
            if !crate::edges::render::supports_lookup(modules, &provider.module) {
                issues.push(Issue { severity: validate::Severity::Error, entity: "edge".into(), id:edge.id.clone(), field:None, code:"unavailable_lookup_module".into(),
                    message: format!("edge {:?} needs module {:?} for synchronous lookup provider {id:?}; install the module on that edge or change the attachment",edge.id,provider.module) });
            }
        }
    }
    Ok(issues)
}

/// Applies a change in `tx` and returns its outcome; the caller commits.
pub fn apply(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    clear_cached_verdicts: Option<bool>,
) -> CoreResult<Outcome> {
    apply_with(
        tx,
        kind,
        op,
        actor,
        SaveOpts {
            clear_cached_verdicts,
            ..SaveOpts::default()
        },
    )
}

/// [`apply`] with every save option.
pub fn apply_with(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
) -> CoreResult<Outcome> {
    apply_selected(tx, kind, op, actor, opts, &Default::default())
}

pub fn apply_selected(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
    modules: &crate::modules::Catalogues,
) -> CoreResult<Outcome> {
    let before = load_selected(tx, None, modules)?;
    // Admission: a create past its kind's cap is refused before any work (README §2, Bounded).
    if matches!(op, Op::Create(_)) && before.count(kind) >= validate::max_entities(kind) {
        return Err(CoreError::Validation(vec![validate::too_many(kind)]));
    }
    let mut after = before.clone();
    let saves = !matches!(op, Op::Delete(_));
    // What a save converted on the way in, for the UI.
    let mut notes: Vec<String> = Vec::new();
    // A provider whose `exclude` a feed deletion extended (feeds.md §1).
    let mut excluded_by: Option<String> = None;
    // Feeds an edit of their provider's `files` or `exclude` stopped selecting, deleted with it.
    let mut unselected: Vec<String> = Vec::new();
    let id = match op {
        Op::Delete(id) => {
            if kind == EntityKind::Network {
                super::networks::refuse_delete(&before, &id)?;
            }
            if system::is_system(kind, &id)
                || (kind == EntityKind::FeedProvider
                    && before.feed_providers.get(&id).is_some_and(|p| p.system))
            {
                return Err(CoreError::Forbidden(format!(
                    "{} {id:?} is a system object: it can be edited but not deleted",
                    kind.as_str()
                )));
            }
            if before.entity_value(kind, &id).is_none() {
                return Err(CoreError::NotFound(format!("no {} {id:?}", kind.as_str())));
            }
            if kind == EntityKind::Upstream
                && let Some(owner) = before.upstreams.get(&id).and_then(|u| u.owner.as_deref())
            {
                return Err(CoreError::Conflict(format!(
                    "upstream {id:?} is a member of group {owner:?}'s preset: leave it out of that group instead (exclude its slot)"
                )));
            }
            if kind == EntityKind::Proxy {
                let users: Vec<_> = before
                    .feed_providers
                    .values()
                    .filter(|p| p.proxy.as_deref() == Some(id.as_str()))
                    .map(|p| p.id.as_str())
                    .collect();
                if !users.is_empty() {
                    return Err(CoreError::Conflict(format!(
                        "proxy {id:?} is used by feed providers {}",
                        users.join(", ")
                    )));
                }
            }
            if kind == EntityKind::TrustStore {
                // Decision record 0220: a store is never deleted while something trusts it (its
                // "Used by", from the references graph).
                let users: Vec<String> = super::refs::of(&before, kind, &id)
                    .used_by
                    .iter()
                    .map(|r| format!("{} {:?}", r.kind.as_str().replace('_', " "), r.id))
                    .collect();
                if !users.is_empty() {
                    return Err(CoreError::Conflict(format!(
                        "trust store {id:?} is used by {}: choose another trust store there first",
                        users.join(", ")
                    )));
                }
            }
            if kind == EntityKind::FeedProvider {
                // providers.md §2: a provider can't be deleted while a feed uses it.
                let feeds: Vec<&str> = before
                    .feeds
                    .values()
                    .filter(|f| f.provider.as_deref() == Some(id.as_str()))
                    .map(|f| f.id.as_str())
                    .collect();
                if !feeds.is_empty() {
                    return Err(CoreError::Conflict(format!(
                        "feed provider {id:?} still has feeds ({}); delete them first (Export keeps a feed's entries and dates)",
                        feeds.join(", ")
                    )));
                }
            }
            if kind == EntityKind::Feed
                && let Some(f) = before.feeds.get(&id)
                && let (Some(p), Some(file)) = (&f.provider, &f.file)
                && let Some(pd) = after.feed_providers.get_mut(p)
                && !pd
                    .exclude
                    .iter()
                    .any(|x| crate::modules::download::glob::matches(x, file))
            {
                // Deleting a provider feed adds its file to the provider's `exclude`, so it
                // doesn't come back (feeds.md §1): as a literal, which excludes no sibling.
                pd.exclude.push(crate::modules::download::glob::escape(file));
                excluded_by = Some(p.clone());
            }
            remove(&mut after, kind, &id);
            if kind == EntityKind::Feed {
                // feeds.md §1: deleting a feed that bundles take removes it from them (the UI
                // asks first, naming them).
                for b in after.bundles.values_mut() {
                    b.feeds.retain(|f| f.feed != id);
                }
            }
            if kind == EntityKind::Edge {
                // The listener assignment is a relation: deleting the edge drops it.
                for l in after.listeners.values_mut() {
                    l.edges.retain(|e| e != &id);
                }
            }
            id
        }
        Op::Create(body) => insert(
            &mut after,
            kind,
            body,
            None,
            opts.clear_cached_verdicts,
            &mut notes,
        )?,
        Op::Update(id, body) => {
            if before.entity_value(kind, &id).is_none() {
                return Err(CoreError::NotFound(format!("no {} {id:?}", kind.as_str())));
            }
            insert(
                &mut after,
                kind,
                body,
                Some(&id),
                opts.clear_cached_verdicts,
                &mut notes,
            )?
        }
    };
    if kind == EntityKind::FeedProvider && saves {
        unselected = crate::feeds::select::unselected(&after, &id);
        if !unselected.is_empty() {
            if !opts.delete_unselected {
                return Err(CoreError::Conflict(format!(
                    "this edit stops selecting feeds {}; they will be deleted: save again with delete_unselected=true to confirm",
                    unselected.join(", ")
                )));
            }
            for f in &unselected {
                if system::is_system(EntityKind::Feed, f) {
                    return Err(CoreError::Forbidden(format!("feed {f:?} is a system feed")));
                }
                after.feeds.remove(f);
                for b in after.bundles.values_mut() {
                    b.feeds.retain(|x| &x.feed != f);
                }
            }
        }
    }
    let mut errors = validate::change_errors(&before, &after);
    if matches!(
        kind,
        EntityKind::Profile | EntityKind::LookupProvider | EntityKind::Edge
    ) {
        errors.extend(validate::new_errors(
            &edge_module_issues(tx, &before)?,
            &edge_module_issues(tx, &after)?,
        ));
    }
    if saves {
        // A save of a provider that still holds a credential in clear is refused even when an
        // older release stored it (README §2 Secrets): it can't keep it or swap it for another.
        for i in validate::credential_issues(&after, kind, &id) {
            if !errors.contains(&i) {
                errors.push(i);
            }
        }
        if matches!(
            kind,
            EntityKind::LookupProvider
                | EntityKind::Upstream
                | EntityKind::UpstreamGroup
                | EntityKind::FeedProvider
        ) {
            for i in validate::preset_issues(&after, kind, &id) {
                if !errors.iter().any(|e| e.code == i.code && e.id == i.id) {
                    errors.push(i);
                }
            }
        }
    }
    if !errors.is_empty() {
        return Err(CoreError::Validation(errors));
    }
    persist(tx, &before, &after, kind, &id)?;
    // Bundles a deleted feed left (feeds.md §1), journaled each.
    if matches!(kind, EntityKind::Feed | EntityKind::FeedProvider) {
        for (bid, b) in &after.bundles {
            if before.bundles.get(bid) != Some(b) {
                write_bundle(tx, b)?;
                journal::record(
                    tx,
                    actor.ip.as_deref(),
                    &actor.source,
                    EntityKind::Bundle,
                    bid,
                    &journal::diff(
                        before.entity_value(EntityKind::Bundle, bid).as_ref(),
                        after.entity_value(EntityKind::Bundle, bid).as_ref(),
                    ),
                )?;
            }
        }
    }
    for f in &unselected {
        delete_rows(tx, EntityKind::Feed, f)?;
        journal::record(
            tx,
            actor.ip.as_deref(),
            &actor.source,
            EntityKind::Feed,
            f,
            &serde_json::json!({"op": "delete", "by": "provider files no longer select it", "provider": id}),
        )?;
    }
    if let Some(p) = &excluded_by {
        write_feed_provider(tx, &after.feed_providers[p])?;
        journal::record(
            tx,
            actor.ip.as_deref(),
            &actor.source,
            EntityKind::FeedProvider,
            p,
            &journal::diff(
                before.entity_value(EntityKind::FeedProvider, p).as_ref(),
                after.entity_value(EntityKind::FeedProvider, p).as_ref(),
            ),
        )?;
    }
    let b = before.entity_value(kind, &id);
    let a = after.entity_value(kind, &id);
    journal::record(
        tx,
        actor.ip.as_deref(),
        &actor.source,
        kind,
        &id,
        &journal::diff(b.as_ref(), a.as_ref()),
    )?;
    // A provider save creates the feeds its `files` now select (feeds.md §1), journaled each.
    let mut feeds_added = Vec::new();
    let mut feeds_skipped = Vec::new();
    let mut feeds_over_limit = Vec::new();
    if kind == EntityKind::FeedProvider && saves {
        let applied = crate::feeds::select::apply_in(tx, &mut after, &id, None).map_err(CoreError::Other)?;
        feeds_added = applied.created;
        feeds_skipped = applied.skipped;
        feeds_over_limit = applied.capacity_skipped;
    }
    // A change that left fewer feeds makes room for files skipped for lack of it (feeds.md §1).
    crate::feeds::select::retry_capacity_in(tx, &mut after, before.count(EntityKind::Feed))
        .map_err(CoreError::Other)?;
    let mut warnings = warnings_for(&after, kind, &id);
    for n in notes {
        warnings.push(Issue {
            severity: Severity::Warning,
            entity: kind.as_str().into(),
            id: id.clone(),
            field: Some("config".into()),
            code: "converted".into(),
            message: n,
        });
    }
    if !feeds_skipped.is_empty() {
        warnings.push(Issue {
            severity: Severity::Warning,
            entity: kind.as_str().into(),
            id: id.clone(),
            field: Some("files".into()),
            code: "feed_cap".into(),
            message: format!(
                "the provider reached feeds.max_per_provider ({}); {} selected files got no feed",
                after.settings.feeds.max_per_provider,
                feeds_skipped.len()
            ),
        });
    }
    if !feeds_over_limit.is_empty() {
        warnings.push(Issue {
            severity: Severity::Warning,
            entity: kind.as_str().into(),
            id: id.clone(),
            field: Some("files".into()),
            code: "feed_limit".into(),
            message: format!(
                "the configuration holds as many feeds as it may ({}); {} selected files got no feed: delete feeds you don't use or select fewer files",
                validate::max_entities(EntityKind::Feed),
                feeds_over_limit.len()
            ),
        });
    }
    Ok(Outcome {
        warnings,
        entity: a.map(|v| for_ui(kind, v)),
        id,
        feeds_added,
        feeds_deleted: unselected,
        effects: None,
        models: None,
    })
}

/// An entity as the UI API returns it: a credential written in clear in a provider config (an
/// older release's save; saves refuse them now) is masked (README §2 Secrets; security.md §4).
pub fn for_ui(kind: EntityKind, mut v: Value) -> Value {
    for f in kind.credential_masked_fields() {
        if let Some(x) = v.get_mut(*f) {
            *x = super::credentials::mask(x);
        }
    }
    // A trust store's certificates as parsed (subject, issuer, validity), for the UI.
    if kind == EntityKind::TrustStore
        && let Some(pem) = v.get("pem").and_then(Value::as_str)
    {
        let certs = super::trust::summaries(pem);
        if let Some(o) = v.as_object_mut() {
            o.insert(
                "certificates".into(),
                serde_json::to_value(certs).unwrap_or(Value::Null),
            );
        }
    }
    v
}

/// One entity as the UI API returns it ([`for_ui`]).
pub fn entity_for_ui(m: &Model, kind: EntityKind, id: &str) -> Option<Value> {
    m.entity_value(kind, id).map(|v| for_ui(kind, v))
}

/// Refuses a model change that introduces errors.
pub fn check(before: &Model, after: &Model) -> CoreResult<()> {
    let new = validate::change_errors(before, after);
    if new.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Validation(new))
    }
}

fn warnings_for(m: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    validate::model_issues(m)
        .into_iter()
        .filter(|i| i.severity == Severity::Warning && i.entity == kind.as_str() && i.id == id)
        .collect()
}

fn remove(m: &mut Model, kind: EntityKind, id: &str) {
    match kind {
        EntityKind::Edge => drop(m.edges.remove(id)),
        EntityKind::Listener => drop(m.listeners.remove(id)),
        EntityKind::Client => m.clients.retain(|c| c.name != id),
        EntityKind::Profile => drop(m.profiles.remove(id)),
        EntityKind::Upstream => drop(m.upstreams.remove(id)),
        EntityKind::Proxy => drop(m.proxies.remove(id)),
        EntityKind::TrustStore => drop(m.trust_stores.remove(id)),
        EntityKind::Network => drop(m.networks.remove(id)),
        EntityKind::UpstreamGroup => {
            m.upstream_groups.remove(id);
            // Its owned members go with it.
            super::net_live::add_owned(m);
        }
        EntityKind::ForwardZone => drop(m.forward_zones.remove(id)),
        EntityKind::FeedProvider => drop(m.feed_providers.remove(id)),
        EntityKind::Feed => drop(m.feeds.remove(id)),
        EntityKind::Bundle => drop(m.bundles.remove(id)),
        EntityKind::LookupProvider => drop(m.lookup_providers.remove(id)),
        EntityKind::Secret => drop(m.secrets.remove(id)),
        EntityKind::Settings => {}
    }
}

/// Creates (`path_id` None) or replaces an entity in the model; returns its id.
fn insert(
    m: &mut Model,
    kind: EntityKind,
    body: Value,
    path_id: Option<&str>,
    clear: Option<bool>,
    notes: &mut Vec<String>,
) -> CoreResult<String> {
    let creating = path_id.is_none();
    let exists = |m: &Model, id: &str| m.entity_value(kind, id).is_some();
    macro_rules! resolve_id {
        ($e:expr, $field:ident) => {{
            match path_id {
                Some(p) => $e.$field = take_id(kind, &$e.$field, p)?,
                None => {
                    if $e.$field.is_empty() {
                        return Err(invalid(format!("a new {} needs an id", kind.as_str())));
                    }
                    if exists(m, &$e.$field) {
                        return Err(CoreError::Conflict(format!(
                            "{} {:?} already exists",
                            kind.as_str(),
                            $e.$field
                        )));
                    }
                }
            }
            $e.$field.clone()
        }};
    }
    let id = match kind {
        EntityKind::Edge => {
            let mut e: EdgeDef = parse(kind, body)?;
            if creating && e.id.is_empty() {
                e.id = format!("e-{}", crate::util::random_hex(4));
            }
            let id = resolve_id!(e, id);
            e.created_at = match m.edges.get(&id) {
                Some(old) => old.created_at.clone(),
                None => Some(crate::util::now_ts()),
            };
            m.edges.insert(id.clone(), e);
            id
        }
        EntityKind::Listener => {
            let mut l: ListenerDef = parse(kind, body)?;
            let id = resolve_id!(l, id);
            l.edges.sort();
            l.edges.dedup();
            m.listeners.insert(id.clone(), l);
            id
        }
        EntityKind::Client => {
            let mut c: ClientDef = parse(kind, body)?;
            let id = resolve_id!(c, name);
            c.macs = c
                .macs
                .iter()
                .map(|x| crate::net::normalize_mac(x).unwrap_or_else(|| x.clone()))
                .collect();
            let old_pos = m.clients.iter().find(|x| x.name == id).and_then(|x| x.position);
            let next = m
                .clients
                .iter()
                .filter_map(|x| x.position)
                .max()
                .map_or(0, |p| p.saturating_add(1));
            c.position = Some(c.position.or(old_pos).unwrap_or(next));
            m.clients.retain(|x| x.name != id);
            m.clients.push(c);
            m.clients
                .sort_by(|a, b| a.position.cmp(&b.position).then(a.name.cmp(&b.name)));
            id
        }
        EntityKind::Profile => {
            let mut p: ProfileDef = parse(kind, body)?;
            let id = resolve_id!(p, id);
            p.system = system::is_system(kind, &id);
            m.profiles.insert(id.clone(), p);
            id
        }
        EntityKind::Upstream => {
            // Live defaults (#12): the body is the upstream's intent (`net_live`).
            if !body.is_object() {
                return Err(invalid(format!("a {} must be a JSON object", kind.as_str())));
            }
            let (managed, stored) = super::net_live::split(super::net_live::Kind::Upstream, &body);
            let mut u = super::net_live::resolve_upstream(&managed, &stored)
                .map_err(|e| invalid(crate::util::sanitize_for_message(&e, 400)))?
                .0;
            let id = resolve_id!(u, id);
            if let Some(owner) = m.upstreams.get(&id).and_then(|o| o.owner.clone()) {
                return Err(invalid(format!(
                    "upstream {id} is a member of group {owner}'s preset: change the group (leave the member out, or add your own upstreams)"
                )));
            }
            m.upstreams.insert(id.clone(), u);
            id
        }
        EntityKind::Proxy => {
            let mut body = body;
            if let (Some(id), Some(fields)) = (path_id, body.as_object_mut()) {
                fields.entry("id").or_insert_with(|| Value::String(id.into()));
            }
            let mut p: ProxyDef = parse(kind, body)?;
            let id = resolve_id!(p, id);
            m.proxies.insert(id.clone(), p);
            id
        }
        EntityKind::TrustStore => {
            let mut body = body;
            if let (Some(id), Some(fields)) = (path_id, body.as_object_mut()) {
                fields.entry("id").or_insert_with(|| Value::String(id.into()));
            }
            let mut t: TrustStoreDef = parse(kind, body)?;
            let id = resolve_id!(t, id);
            // Read-only: what a read shows of the certificates is worked out from the PEM.
            t.certificates.clear();
            // Stored as plain PEM, so every reader takes exactly what validation took.
            t.pem = super::trust::normalized(&t.pem);
            m.trust_stores.insert(id.clone(), t);
            id
        }
        EntityKind::Network => {
            if let Some(p) = path_id.filter(|p| super::networks::is_builtin(p)) {
                return Err(CoreError::Forbidden(format!(
                    "network {p:?} is built in: it can't be edited or deleted"
                )));
            }
            let mut body = body;
            if let (Some(id), Some(fields)) = (path_id, body.as_object_mut()) {
                fields.entry("id").or_insert_with(|| Value::String(id.into()));
            }
            let mut n: NetworkDef = parse(kind, body)?;
            let id = resolve_id!(n, id);
            n.system = false;
            n.entries = n
                .entries
                .iter()
                .map(|e| super::networks::normalize_entry(e))
                .collect();
            m.networks.insert(id.clone(), n);
            id
        }
        EntityKind::UpstreamGroup => {
            // Live defaults (#12): the body is the group's intent (`net_live`); its preset's
            // members are built again in the model.
            if !body.is_object() {
                return Err(invalid(format!("a {} must be a JSON object", kind.as_str())));
            }
            let mut body = body;
            // The path's id, also over an empty one: the members' ids are built from it.
            if let (Some(id), Some(fields)) = (path_id, body.as_object_mut())
                && fields.get("id").and_then(Value::as_str).is_none_or(str::is_empty)
            {
                fields.insert("id".into(), Value::String(id.into()));
            }
            let (managed, stored) = super::net_live::split(super::net_live::Kind::Group, &body);
            let mut g = super::net_live::resolve_group(&managed, &stored)
                .map_err(|e| invalid(crate::util::sanitize_for_message(&e, 400)))?
                .0;
            let id = resolve_id!(g, id);
            m.upstream_groups.insert(id.clone(), g);
            super::net_live::add_owned(m);
            id
        }
        EntityKind::ForwardZone => {
            let mut z: ForwardZoneDef = parse(kind, body)?;
            let id = resolve_id!(z, id);
            z.zone = z.zone.trim_end_matches('.').to_string();
            m.forward_zones.insert(id.clone(), z);
            id
        }
        EntityKind::FeedProvider => {
            // Live defaults (#70): the body is the provider's intent (`feed_live`). Its `config`
            // keys and `trigger` are stored as overrides; the definition is resolved from the
            // code defaults, the feed preset it names and those overrides.
            if !body.is_object() {
                return Err(invalid(format!("a {} must be a JSON object", kind.as_str())));
            }
            let (managed, stored) = super::feed_live::split_provider(&body);
            let mut p = super::feed_live::resolve_provider(&m.modules, &managed, &stored)
                .map_err(|e| invalid(crate::util::sanitize_for_message(&e, 400)))?
                .0;
            let id = resolve_id!(p, id);
            p.system = system::is_system(kind, &id) || m.feed_providers.get(&id).is_some_and(|o| o.system);
            // Only a save that sets the address here or changes the preset approves a move of
            // its credentials to another host (#70, `feed_live::kept_source`).
            if let Some(old) = m.feed_providers.get(&id) {
                p = super::feed_live::kept_source(&m.modules, old, p);
            }
            // The module's stored form of the config; a config it refuses is reported by
            // validation. A key it changes is set here.
            if let Ok(n) = m.modules.downloads.normalize(&p.module, &p.config)
                && n.config != p.config
            {
                super::feed_live::with_normalized_config(&mut p, n.config);
                notes.extend(n.notice);
            }
            m.feed_providers.insert(id.clone(), p);
            id
        }
        EntityKind::Feed => {
            // Live defaults (#70): the body is the feed's intent (`feed_live`): its own fields
            // and the parsing settings and update gates it sets.
            if !body.is_object() {
                return Err(invalid(format!("a {} must be a JSON object", kind.as_str())));
            }
            let (mut managed, stored) = super::feed_live::split_feed(&body);
            if let Some(p) = path_id {
                // A manual feed's defaults depend on the stored provider (none), not the body's.
                if let Some(old) = m.feeds.get(p) {
                    for (k, v) in [("provider", &old.provider), ("file", &old.file)] {
                        // Left out (or null): the stored one. Anything else stays for the checks
                        // below (another value, a value of the wrong type).
                        if managed.get(k).is_none_or(Value::is_null) {
                            managed.insert(k.into(), serde_json::to_value(v).unwrap_or(Value::Null));
                        }
                    }
                }
            }
            let mut f = super::feed_live::resolve_feed(&managed, &stored)
                .map_err(|e| invalid(crate::util::sanitize_for_message(&e, 400)))?
                .0;
            let id = resolve_id!(f, id);
            match m.feeds.get(&id) {
                None => {
                    // feeds.md §1: nobody adds a provider feed but its provider's `files`.
                    if f.provider.is_some() || f.file.is_some() {
                        return Err(invalid(
                            "a provider feed is added by its provider's files: add the file to the provider's files (or add it by URL); POST feeds creates manual feeds",
                        ));
                    }
                }
                Some(old) => {
                    // A feed's provider and file never change (feeds.md §1): kept as stored.
                    let other_provider = f.provider.is_some() && f.provider != old.provider;
                    let other_file = f.file.is_some() && f.file != old.file;
                    if other_provider || other_file {
                        return Err(invalid(
                            "a feed's provider and file never change; Export and Import carry its entries to another feed",
                        ));
                    }
                    f.provider = old.provider.clone();
                    f.file = old.file.clone();
                }
            }
            f.system = system::is_system(kind, &id);
            f.rule_policy = f.rule_policy.resolved(f.is_manual());
            m.feeds.insert(id.clone(), f);
            id
        }
        EntityKind::Bundle => {
            let mut b: BundleDef = parse(kind, body)?;
            let id = resolve_id!(b, id);
            b.system = system::is_system(kind, &id);
            // `hot` is the default tier; store it as unset so non-block bundles stay clean.
            for f in &mut b.feeds {
                if f.tier == Some(Tier::Hot) && b.purpose == BundlePurpose::Block {
                    f.tier = None;
                }
            }
            m.bundles.insert(id.clone(), b);
            id
        }
        EntityKind::LookupProvider => {
            // Live defaults (#12): the body is the provider's intent. What it sends is stored
            // as overrides (a field it leaves out inherits; a full object overrides every
            // field); the definition is resolved from the code defaults, the preset it names and
            // those overrides.
            let (managed, stored) = super::live::split(&body);
            if !body.is_object() {
                return Err(invalid(format!("a {} must be a JSON object", kind.as_str())));
            }
            let mut p = super::live::resolve(&m.modules, &managed, &stored)
                .map_err(|e| invalid(crate::util::sanitize_for_message(&e, 400)))?
                .0;
            let id = resolve_id!(p, id);
            match m.lookup_providers.get(&id) {
                None => p.cache_generation = picket_api::ids::new_id64(),
                Some(old) => {
                    // providers.md §4: **Clear cached verdicts on save**. Only an explicit `true`
                    // clears (#189): a save that doesn't ask keeps the verdicts, a config change
                    // included, so what the form shows (unticked, its option left out) is what
                    // the save does. Proposing the tick when the config changed is the form's.
                    let clear = clear.unwrap_or(false);
                    p.cache_generation = if clear {
                        picket_api::ids::new_id64()
                    } else {
                        old.cache_generation.clone()
                    };
                    p.last_self_test = old.last_self_test.clone();
                }
            }
            m.lookup_providers.insert(id.clone(), p);
            id
        }
        EntityKind::Secret | EntityKind::Settings => {
            return Err(invalid("use the secrets or settings endpoints"));
        }
    };
    Ok(id)
}

/// Writes the rows of the changed entity (and of listeners an edge delete touched).
fn persist(tx: &Transaction<'_>, before: &Model, after: &Model, kind: EntityKind, id: &str) -> Result<()> {
    let gone = after.entity_value(kind, id).is_none();
    if gone {
        delete_rows(tx, kind, id)?;
        return Ok(());
    }
    match kind {
        EntityKind::Edge => {
            let e = &after.edges[id];
            write_edge(tx, e)?;
            // A registered (or replaced) key is no longer pending (core.md §4), in the same
            // transaction as the registration.
            tx.execute("DELETE FROM edge_pending WHERE key_sha256 = ?1", [&e.key])?;
        }
        EntityKind::Listener => write_listener(tx, &after.listeners[id])?,
        EntityKind::Client => {
            if let Some(c) = after.clients.iter().find(|c| c.name == id) {
                write_client(tx, c)?;
            }
        }
        EntityKind::Profile => write_profile(tx, &after.profiles[id])?,
        EntityKind::Upstream => write_upstream(tx, &after.upstreams[id])?,
        EntityKind::Proxy => {
            let proxy = &after.proxies[id];
            write_proxy(tx, proxy)?;
            if before.proxies.get(id).is_some_and(|old| {
                old.address != proxy.address
                    || old.authentication != proxy.authentication
                    || old.protocol != proxy.protocol
                    || old.tls_server_name != proxy.tls_server_name
                    || old.trust_store != proxy.trust_store
            }) {
                invalidate_proxy_consumers(tx, id)?;
            }
        }
        EntityKind::TrustStore => {
            let store = &after.trust_stores[id];
            write_trust_store(tx, store)?;
            if before
                .trust_stores
                .get(id)
                .is_some_and(|old| old.pem != store.pem || old.mozilla_roots != store.mozilla_roots)
            {
                invalidate_trust_store_consumers(tx, after, id)?;
            }
        }
        EntityKind::Network => write_network(tx, &after.networks[id])?,
        EntityKind::UpstreamGroup => write_group(tx, &after.upstream_groups[id])?,
        EntityKind::ForwardZone => write_zone(tx, &after.forward_zones[id])?,
        EntityKind::FeedProvider => persist_provider(tx, before, after, id)?,
        EntityKind::Feed => {
            write_feed(tx, &after.feeds[id])?;
            let created = !before.feeds.contains_key(id);
            if after.feeds[id].is_manual() && created {
                tx.execute("DELETE FROM manual_files WHERE feed_id = ?1", [id])?;
            }
            // A new source generation and model epoch for a new feed (one created again with a
            // deleted feed's id too), in this transaction: a check or run that started before
            // stores nothing it observed (`feeds::store::source_current`).
            if created {
                crate::feeds::store::new_source_gen(tx, id)?;
                tx.execute(
                    "UPDATE feed_state SET epoch_at = ?2 WHERE feed_id = ?1",
                    params![id, crate::util::now_ts()],
                )?;
            }
        }
        EntityKind::Bundle => write_bundle(tx, &after.bundles[id])?,
        EntityKind::LookupProvider => {
            let p = &after.lookup_providers[id];
            write_provider(tx, p)?;
            if let Some(old) = before.lookup_providers.get(id)
                && old.cache_generation != p.cache_generation
            {
                // A generation change deletes verdicts and tombstones alike (core.md §7), and the
                // Blocks kept for alerts (providers.md §4: an old generation is never used).
                tx.execute("DELETE FROM lookup_verdicts WHERE provider_id = ?1", [id])?;
                tx.execute("DELETE FROM lookup_blocks WHERE provider_id = ?1", [id])?;
            }
        }
        EntityKind::Secret | EntityKind::Settings => {}
    }
    Ok(())
}

/// Discard in-flight observations and HTTP validators when a shared route changes.
fn invalidate_proxy_consumers(tx: &Transaction<'_>, proxy: &str) -> Result<()> {
    let mut providers = tx.prepare("SELECT id FROM feed_providers WHERE proxy_id = ?1")?;
    let ids: Vec<String> = providers
        .query_map([proxy], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        invalidate_provider_route(tx, &id)?;
    }
    Ok(())
}

/// A provider whose connection route changed (its proxy, the proxy's settings or trust, or its
/// own trust store): a new source and route generation, so checks, redirects and SQS
/// connections in flight stop and pooled clients are rebuilt.
fn invalidate_provider_route(tx: &Transaction<'_>, id: &str) -> Result<()> {
    invalidate_provider_source(tx, id, false)?;
    tx.execute(
        "UPDATE feed_provider_state SET proxy_gen = proxy_gen + 1 WHERE provider_id = ?1",
        [id],
    )?;
    crate::feeds::store::new_provider_list_gen(tx, id)?;
    let mut feeds = tx.prepare("SELECT id FROM feeds WHERE provider_id = ?1")?;
    let feed_ids: Vec<String> = feeds
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for feed in feed_ids {
        invalidate_feed_source(tx, &feed)?;
    }
    Ok(())
}

/// A trust store whose certificates changed: every feed provider that trusts it, directly or
/// through its HTTPS proxy, gets a new route ([`invalidate_provider_route`]).
fn invalidate_trust_store_consumers(tx: &Transaction<'_>, after: &Model, store: &str) -> Result<()> {
    let mut providers = tx.prepare("SELECT id FROM feed_providers WHERE trust_store_id = ?1")?;
    let ids: Vec<String> = providers
        .query_map([store], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        invalidate_provider_route(tx, &id)?;
    }
    for proxy in after
        .proxies
        .values()
        .filter(|p| p.trust_store.as_deref() == Some(store))
    {
        invalidate_proxy_consumers(tx, &proxy.id)?;
    }
    Ok(())
}

fn invalidate_provider_source(tx: &Transaction<'_>, id: &str, created: bool) -> Result<()> {
    crate::feeds::store::new_provider_source_gen(tx, id)?;
    // The check of the old source no longer holds the new one back: a restart before the next
    // check starts the provider as a live edit does (no last check, so no `min_interval` wait).
    tx.execute(
        "UPDATE feed_provider_state SET state_json = NULL, next_check_at = NULL, due_cause = ?2, last_check_at = NULL
         WHERE provider_id = ?1",
        params![id, if created { "first" } else { "edit" }],
    )?;
    Ok(())
}

fn invalidate_feed_source(tx: &Transaction<'_>, id: &str) -> Result<()> {
    tx.execute(
        "UPDATE feed_state SET last_json = NULL, next_check_at = NULL WHERE feed_id = ?1",
        [id],
    )?;
    crate::feeds::store::new_source_gen(tx, id)?;
    Ok(())
}

/// A new model epoch for a feed whose provider points elsewhere now (feed-scheduling.md §4): a
/// fresh model, warm start and seen_blake3; the staleness reference is dropped (§8), and so is
/// the old source's `! Expires:` floor (a new source's list says its own).
fn new_model_epoch(tx: &Transaction<'_>, feed: &str) -> Result<()> {
    tx.execute(
        "UPDATE feed_state SET epoch_at = ?2, seen_blake3 = NULL, stale_ref_json = NULL,
            warm_started_at = NULL, warm_span_at = NULL, learner_json = NULL, next_ask_at = NULL,
            expires_s = NULL
         WHERE feed_id = ?1",
        params![feed, crate::util::now_ts()],
    )?;
    Ok(())
}

/// Writes a feed provider and what its edit changes (feeds.md §3 "Editing a feed provider"): a
/// new `module` or `config` clears the `last` of the provider and of each of its feeds, gives
/// them new source generations and makes the provider due at once; one that points elsewhere
/// (the module's `epoch_key`) also starts a new model epoch for each feed and drops the listing.
/// An edit of `files` or `exclude` of a module that lists files, with no whole listing to apply
/// it to (one limited to the patterns, or none), resets the provider's state, so it lists again;
/// with one, any wait before listing again ends unless that listing is current
/// ([`crate::modules::download::DownloadModule::state_for_selection_edit`]).
fn persist_provider(tx: &Transaction<'_>, before: &Model, after: &Model, id: &str) -> Result<()> {
    let p = &after.feed_providers[id];
    write_feed_provider(tx, p)?;
    let old = before.feed_providers.get(id);
    let reg = &after.modules.downloads;
    let key = |d: &FeedProviderDef| {
        reg.get(&d.module)
            .map(|m| format!("{}|{}", d.module, m.epoch_key(&d.config)))
            .unwrap_or_default()
    };
    let created = old.is_none();
    let route_changed = old.is_some_and(|o| o.proxy != p.proxy || o.trust_store != p.trust_store);
    let source_changed = route_changed || old.is_some_and(|o| o.module != p.module || o.config != p.config);
    let elsewhere = old.is_some_and(|o| key(o) != key(p));
    if created || source_changed {
        invalidate_provider_source(tx, id, created)?;
        if route_changed {
            tx.execute(
                "UPDATE feed_provider_state SET proxy_gen = proxy_gen + 1 WHERE provider_id = ?1",
                [id],
            )?;
        }
        if elsewhere || reg.get(&p.module).is_some_and(|m| !m.can_list(&p.config)) {
            // What the old source's listing selected and skipped goes with it: the new source's
            // first listing (or, for a provider that never lists, the selection right after)
            // decides them again, so no warning keeps the old source's files. The last `k` choice
            // replayed the old source's history.
            tx.execute(
                "UPDATE feed_provider_state SET listing_json = NULL, skipped_json = NULL,
                     capacity_skipped_json = NULL, k_choice_json = CASE WHEN ?2 THEN NULL ELSE k_choice_json END
                 WHERE provider_id = ?1",
                params![id, elsewhere],
            )?;
        }
        for f in after.feeds.values().filter(|f| f.provider.as_deref() == Some(id)) {
            invalidate_feed_source(tx, &f.id)?;
            if elsewhere {
                new_model_epoch(tx, &f.id)?;
            }
        }
    }
    let selection_changed = old.is_some_and(|o| o.files != p.files || o.exclude != p.exclude);
    if created || source_changed || selection_changed {
        // A check listing for the old selection or source stores no provider state or listing
        // and adds no feeds (`feeds::store::provider_list_current`).
        crate::feeds::store::new_provider_list_gen(tx, id)?;
    }
    let module = reg.get(&p.module).filter(|m| m.can_list(&p.config));
    if selection_changed && let Some(m) = module {
        if crate::feeds::select::stored_listing(tx, id)?.is_none_or(|l| !l.whole) {
            // Without a whole listing to apply the new patterns to (one limited to the old ones,
            // or none: a walk that couldn't finish, whose retry delay lives in the state), list
            // again at once (feeds.md §3: `files` and `exclude` edits apply at once; providers.md
            // §2).
            tx.execute(
                "UPDATE feed_provider_state SET state_json = NULL, next_check_at = NULL, due_cause = 'edit' WHERE provider_id = ?1",
                [id],
            )?;
        } else {
            // A whole listing is kept, but a newer one that couldn't finish may be waiting for
            // its retry (an older head's listing beside a failed walk at the current head): the
            // module ends that wait, and the provider lists again at once, so the edit isn't
            // applied to an obsolete listing alone.
            let state: Option<String> = tx
                .query_row(
                    "SELECT state_json FROM feed_provider_state WHERE provider_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let cleared = state
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|s| m.state_for_selection_edit(&s));
            if let Some(new) = cleared {
                tx.execute(
                    "UPDATE feed_provider_state SET state_json = ?2, next_check_at = NULL, due_cause = 'edit' WHERE provider_id = ?1",
                    params![id, serde_json::to_string(&new)?],
                )?;
            }
        }
    }
    let trigger_changed = old.is_some_and(|o| o.trigger != p.trigger);
    if trigger_changed || old.is_some_and(|o| o.enabled != p.enabled) {
        // A poller must lose its receipts even if two edits restore identical settings
        // before the next runtime reload. A route-only edit keeps the same owner.
        tx.execute(
            "UPDATE feed_provider_state SET trigger_gen = trigger_gen + 1 WHERE provider_id = ?1",
            [id],
        )?;
    }
    if trigger_changed {
        // Mark the provider's schedule dirty atomically with the trigger edit so a restart before
        // `trigger_edited` persists its re-derived asks and `next_check_at` recovers on startup.
        tx.execute(
            "UPDATE feed_provider_state SET schedule_dirty = 1 WHERE provider_id = ?1",
            [id],
        )?;
    }
    Ok(())
}

/// Moves clients into the given order (every client named once).
pub fn reorder_clients(tx: &Transaction<'_>, names: &[String], actor: &Actor) -> CoreResult<()> {
    let before = load_model(tx)?;
    let mut current: Vec<&str> = before.clients.iter().map(|c| c.name.as_str()).collect();
    let mut wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    current.sort_unstable();
    wanted.sort_unstable();
    if current != wanted {
        return Err(invalid("the order must name every client exactly once"));
    }
    for (i, n) in names.iter().enumerate() {
        tx.execute("UPDATE clients SET position = ?1 WHERE name = ?2", params![i, n])?;
    }
    journal::record(
        tx,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Client,
        "*",
        &serde_json::json!({"op": "reorder", "order": names}),
    )?;
    Ok(())
}

/// The error code (`409`) of a settings write based on settings that changed since they were
/// read: its `base_version` is no longer the settings' version (ui/API-NEEDS A-50).
pub const SETTINGS_CHANGED: &str = "settings_changed";

/// Refuses a settings write whose `base` isn't `current`'s version (`409`,
/// [`SETTINGS_CHANGED`]); a write without one is unconditional.
pub fn check_settings_base(current: &crate::settings::Settings, base: Option<&str>) -> CoreResult<()> {
    let Some(base) = base else {
        return Ok(());
    };
    let now = settings::version(current);
    if now == base {
        return Ok(());
    }
    Err(CoreError::ConflictCode(
        SETTINGS_CHANGED,
        format!(
            "the settings changed since they were read (version {base}, now {now}); load them again and \
             make the change on the current values. Nothing changed"
        ),
    ))
}

/// Applies a settings patch (partial nested object; `null` resets a key).
pub fn apply_settings(
    tx: &Transaction<'_>,
    patch: &Value,
    actor: &Actor,
    allow_read_only: bool,
) -> CoreResult<crate::settings::Settings> {
    apply_settings_from(tx, patch, actor, allow_read_only, None, &Default::default())
}

/// [`apply_settings`] of a patch made from the settings at version `base`: refused (`409`) when
/// they changed since ([`check_settings_base`]), checked in the write's own transaction.
pub fn apply_settings_from(
    tx: &Transaction<'_>,
    patch: &Value,
    actor: &Actor,
    allow_read_only: bool,
    base: Option<&str>,
    modules: &crate::modules::Catalogues,
) -> CoreResult<crate::settings::Settings> {
    let before = load_selected(tx, None, modules)?;
    check_settings_base(&before.settings, base)?;
    let (new, rows) = settings::apply_patch(&before.settings, patch, allow_read_only)
        .map_err(|e| invalid(format!("{e:#}")))?;
    let mut after = before.clone();
    after.settings = new.clone();
    check(&before, &after)?;
    settings::write_rows(tx, &rows).map_err(CoreError::Other)?;
    let b = serde_json::to_value(settings::flat(&before.settings)).ok();
    let a = serde_json::to_value(settings::flat(&new)).ok();
    journal::record(
        tx,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Settings,
        "settings",
        &journal::diff(b.as_ref(), a.as_ref()),
    )?;
    Ok(new)
}

/// Sets a secret's value (write-only). The journal records that it changed, never the value.
pub fn set_secret(
    tx: &Transaction<'_>,
    key: Option<&SecretsKey>,
    name: &str,
    value: &str,
    actor: &Actor,
) -> CoreResult<()> {
    if !validate::is_slug(name) {
        return Err(invalid(format!(
            "{name:?} is not a valid secret name (1–64 of a-z, 0-9, - and _)"
        )));
    }
    if value.is_empty() {
        return Err(invalid(
            "a secret value can't be empty; delete the secret instead",
        ));
    }
    let sealed = secrets::seal(key, name, value).map_err(|e| invalid(format!("{e:#}")))?;
    let existed: bool = tx
        .query_row("SELECT 1 FROM secrets WHERE name = ?1", [name], |_| Ok(()))
        .optional()?
        .is_some();
    if !existed {
        let n: i64 = tx.query_row("SELECT count(*) FROM secrets", [], |r| r.get(0))?;
        if usize::try_from(n).unwrap_or(usize::MAX) >= validate::max_entities(EntityKind::Secret) {
            return Err(CoreError::Validation(vec![validate::too_many(
                EntityKind::Secret,
            )]));
        }
    }
    // A new revision with every value set, the same value included: edges report the revision
    // they use, so a rotation is done only once they use this one (#169).
    tx.execute(
        "INSERT INTO secrets(name, value_enc, revision, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(name) DO UPDATE SET value_enc = excluded.value_enc, revision = excluded.revision,
            updated_at = excluded.updated_at",
        params![name, sealed, picket_api::ids::new_id64(), crate::util::now_ts()],
    )?;
    // Wake affected SQS long polls/backoff and retire their pools without resetting feed validators.
    tx.execute(
        "UPDATE feed_provider_state SET proxy_gen = proxy_gen + 1 WHERE provider_id IN
         (SELECT f.id FROM feed_providers f JOIN proxies p ON p.id = f.proxy_id
          WHERE json_extract(p.body_json, '$.authentication.username_secret') = ?1
             OR json_extract(p.body_json, '$.authentication.password_secret') = ?1)",
        [format!("${{secret:{name}}}")],
    )?;
    journal::record(
        tx,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Secret,
        name,
        &serde_json::json!({"op": if existed { "update" } else { "create" }, "value": "<redacted>"}),
    )?;
    Ok(())
}

/// Deletes a secret; refused while a lookup provider or a feed references it.
pub fn delete_secret(tx: &Transaction<'_>, name: &str, actor: &Actor) -> CoreResult<()> {
    let m = load_model(tx)?;
    if !m.secrets.contains_key(name) {
        return Err(CoreError::NotFound(format!("no secret {name:?}")));
    }
    if let Some(p) = m
        .lookup_providers
        .values()
        .find(|p| p.secret_refs().iter().any(|r| r == name))
    {
        return Err(CoreError::Conflict(format!(
            "lookup provider {:?} references secret {name:?}",
            p.id
        )));
    }
    if let Some(p) = m
        .feed_providers
        .values()
        .find(|p| p.secret_refs().iter().any(|r| r == name))
    {
        return Err(CoreError::Conflict(format!(
            "feed provider {:?} references secret {name:?}",
            p.id
        )));
    }
    if let Some(proxy) = m.proxies.values().find(|p| {
        p.authentication
            .as_ref()
            .is_some_and(|auth| auth.secret_fields().any(|(_, secret)| secret == name))
    }) {
        return Err(CoreError::Conflict(format!(
            "proxy {:?} references secret {name:?}",
            proxy.id
        )));
    }
    delete_rows(tx, EntityKind::Secret, name)?;
    journal::record(
        tx,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Secret,
        name,
        &serde_json::json!({"op": "delete"}),
    )?;
    Ok(())
}

/// Lists entity values of `kind` as the UI API returns them ([`for_ui`]), in id order (clients
/// in position order).
pub fn list_values(m: &Model, kind: EntityKind) -> Vec<(String, Value)> {
    entity_values(m, kind)
        .into_iter()
        .map(|(id, v)| (id, for_ui(kind, v)))
        .collect()
}

fn entity_values(m: &Model, kind: EntityKind) -> Vec<(String, Value)> {
    fn vals<T: Serialize>(map: &BTreeMap<String, T>) -> Vec<(String, Value)> {
        map.iter()
            .filter_map(|(k, v)| serde_json::to_value(v).ok().map(|v| (k.clone(), v)))
            .collect()
    }
    match kind {
        EntityKind::Edge => vals(&m.edges),
        EntityKind::Listener => vals(&m.listeners),
        EntityKind::Client => m
            .clients
            .iter()
            .filter_map(|c| serde_json::to_value(c).ok().map(|v| (c.name.clone(), v)))
            .collect(),
        EntityKind::Profile => vals(&m.profiles),
        EntityKind::Upstream => vals(&m.upstreams),
        EntityKind::Proxy => vals(&m.proxies),
        EntityKind::TrustStore => vals(&m.trust_stores),
        EntityKind::Network => super::networks::all(m)
            .filter_map(|n| serde_json::to_value(n).ok().map(|v| (n.id.clone(), v)))
            .collect(),
        EntityKind::UpstreamGroup => vals(&m.upstream_groups),
        EntityKind::ForwardZone => vals(&m.forward_zones),
        EntityKind::FeedProvider => vals(&m.feed_providers),
        EntityKind::Feed => vals(&m.feeds),
        EntityKind::Bundle => vals(&m.bundles),
        EntityKind::LookupProvider => vals(&m.lookup_providers),
        EntityKind::Secret => vals(&m.secrets),
        EntityKind::Settings => vec![],
    }
}

/// Opens a connection and runs `f` in a transaction (CLI tools, tests).
pub fn with_tx<T>(conn: &mut Connection, f: impl FnOnce(&Transaction<'_>) -> CoreResult<T>) -> CoreResult<T> {
    let tx = conn.transaction().context("begin").map_err(CoreError::Other)?;
    let v = f(&tx)?;
    tx.commit()?;
    Ok(v)
}
