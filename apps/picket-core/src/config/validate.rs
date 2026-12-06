//! Validation of the whole configuration (core.md §2 and the sections it links).
//!
//! Saves check model-wide rules and the affected edges' object bounds with the change applied,
//! so rules that relate two entities hold in either save order ("whichever change comes second")
//! and one bad reference rejects the save. A save is refused only when it introduces an error
//! the model didn't have before (`config::store`); an existing problem never blocks unrelated
//! changes. The UI lists all current problems from [`validate`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use picket_api::edge_config::{BlockResponseType, ListenerProto, LookupTiming, Platform, UpstreamProtocol};
use picket_api::edge_limits;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::*;
use super::system;
use crate::lanca::{is_dns_name, is_ldh_label, name_under_zones};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "IssueSeverity")]
pub enum Severity {
    Error,
    Warning,
}

/// One problem found in the configuration.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct Issue {
    pub severity: Severity,
    /// The entity kind (`profile`, `listener`, `settings`, …).
    pub entity: String,
    /// The entity's id (a setting's key for `settings`).
    pub id: String,
    /// The field, when one is at fault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// A stable code for the rule.
    pub code: String,
    pub message: String,
}

impl Issue {
    /// The identity used to tell a new problem from an existing one.
    pub fn key(&self) -> (Severity, &str, &str, Option<&str>, &str, &str) {
        (
            self.severity,
            &self.entity,
            &self.id,
            self.field.as_deref(),
            &self.code,
            &self.message,
        )
    }
}

struct Out(Vec<Issue>);

impl Out {
    fn err(&mut self, entity: &str, id: &str, field: Option<&str>, code: &str, message: String) {
        self.push(Severity::Error, entity, id, field, code, message);
    }
    fn warn(&mut self, entity: &str, id: &str, field: Option<&str>, code: &str, message: String) {
        self.push(Severity::Warning, entity, id, field, code, message);
    }
    fn push(
        &mut self,
        severity: Severity,
        entity: &str,
        id: &str,
        field: Option<&str>,
        code: &str,
        message: String,
    ) {
        self.0.push(Issue {
            severity,
            entity: entity.into(),
            id: id.into(),
            field: field.map(str::to_string),
            code: code.into(),
            message,
        });
    }
}

/// Bounds on collections (README §2: everything is bounded).
pub const MAX_ENTITIES: usize = 10_000;
pub const MAX_LIST: usize = 4096;
pub const MAX_NAME: usize = 128;

/// Entities per kind (README §2, Bounded). Every save loads, validates and clones the whole
/// model, and an edge's config carries every profile and client and what they reference, so
/// each kind has a cap; a create past it is refused. The spec leaves the numbers open; these
/// are far above what one household's Picket needs. Clients are what one edge runs
/// ([`edge_limits::CLIENTS`]): every edge gets every client.
pub fn max_entities(kind: EntityKind) -> usize {
    match kind {
        EntityKind::Edge => MAX_ENTITIES,
        EntityKind::Client => edge_limits::CLIENTS,
        EntityKind::Proxy
        | EntityKind::Network
        | EntityKind::Listener
        | EntityKind::Profile
        | EntityKind::UpstreamGroup => 256,
        EntityKind::Upstream | EntityKind::Bundle | EntityKind::Secret => 512,
        EntityKind::ForwardZone | EntityKind::Feed => 1024,
        // 256, plus one per feed (1,024): an `http` provider is one URL, so each feed of its
        // own URL takes a provider of its own.
        EntityKind::FeedProvider => 1280,
        EntityKind::LookupProvider => 64,
        EntityKind::TrustStore => super::trust::MAX_STORES,
        EntityKind::Settings => 1,
    }
}

// Every edge gets every profile: core never holds more than one edge runs.
const _: () = assert!(256 <= edge_limits::PROFILES);
// `check_cidrs` bounds a client's `source_ips` to no more than an edge reads.
const _: () = assert!(MAX_LIST <= edge_limits::CLIENT_SOURCES);

/// The issue a model with too many entities of `kind` has.
pub fn too_many(kind: EntityKind) -> Issue {
    Issue {
        severity: Severity::Error,
        entity: kind.as_str().into(),
        id: String::new(),
        field: None,
        code: "too_many".into(),
        message: format!(
            "too many entities of kind {} (at most {})",
            kind.as_str(),
            max_entities(kind)
        ),
    }
}

const ALL_KINDS: &[EntityKind] = &[
    EntityKind::Edge,
    EntityKind::Listener,
    EntityKind::Client,
    EntityKind::Profile,
    EntityKind::Upstream,
    EntityKind::Proxy,
    EntityKind::TrustStore,
    EntityKind::Network,
    EntityKind::UpstreamGroup,
    EntityKind::ForwardZone,
    EntityKind::FeedProvider,
    EntityKind::Feed,
    EntityKind::Bundle,
    EntityKind::LookupProvider,
    EntityKind::Secret,
];

fn count_rules(m: &Model, o: &mut Out) {
    for k in ALL_KINDS {
        if m.count(*k) > max_entities(*k) {
            o.0.push(too_many(*k));
        }
    }
}

/// The largest configuration (settings, entities and secret names, as JSON) a save leaves
/// (README §2 Bounded): 12 MiB, a policy choice that keeps every configuration small next to the
/// feeds and history core stores, and within what an edge config is rendered from.
pub const MAX_CONFIG_BYTES: u64 = 12 * 1024 * 1024;

/// A configuration past [`MAX_CONFIG_BYTES`].
fn size_rules(m: &Model, o: &mut Out) {
    /// Counts what is written.
    struct Count(u64);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut n = Count(0);
    // The export also carries each lookup provider's intent beside its definition (#12).
    let intents: BTreeMap<&String, serde_json::Value> = m
        .lookup_providers
        .iter()
        .map(|(id, p)| (id, super::live::stored_of(p)))
        .collect();
    // And each upstream's and group's (owned members aren't exported).
    let net_intents: BTreeMap<String, serde_json::Value> = m
        .upstreams
        .values()
        .filter(|u| u.owner.is_none())
        .map(|u| (format!("u:{}", u.id), super::net_live::stored_of_upstream(u)))
        .chain(
            m.upstream_groups
                .values()
                .map(|g| (format!("g:{}", g.id), super::net_live::stored_of_group(g))),
        )
        .collect();
    // And each feed provider's and feed's intent (#70), as the export writes them.
    let feed_provider_intents: BTreeMap<&String, serde_json::Value> = m
        .feed_providers
        .iter()
        .map(|(id, p)| {
            (
                id,
                super::feed_live::masked_provider(&super::feed_live::stored_of_provider(p)),
            )
        })
        .collect();
    let feed_intents: BTreeMap<&String, serde_json::Value> = m
        .feeds
        .iter()
        .map(|(id, f)| (id, super::feed_live::stored_of_feed(f)))
        .collect();
    let parts: [&dyn erased::Json; 20] = [
        &m.settings,
        &m.edges,
        &m.listeners,
        &m.clients,
        &m.profiles,
        &m.upstreams,
        &m.proxies,
        &m.trust_stores,
        &m.networks,
        &m.upstream_groups,
        &m.forward_zones,
        &m.feed_providers,
        &feed_provider_intents,
        &m.feeds,
        &feed_intents,
        &m.bundles,
        &m.lookup_providers,
        &intents,
        &net_intents,
        &m.secrets,
    ];
    for p in parts {
        p.write_to(&mut n);
        if n.0 > MAX_CONFIG_BYTES {
            o.err(
                "settings",
                "",
                None,
                "too_large",
                format!(
                    "the configuration is larger than {} MiB as JSON, the most core keeps: remove clients, tags or other entities",
                    MAX_CONFIG_BYTES / (1024 * 1024)
                ),
            );
            return;
        }
    }
}

/// Serialising parts of different types through one list.
mod erased {
    pub trait Json {
        fn write_to(&self, w: &mut dyn std::io::Write);
    }
    impl<T: serde::Serialize> Json for T {
        fn write_to(&self, w: &mut dyn std::io::Write) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing canonical JSON into infallible hash sink"
            )]
            let _ = serde_json::to_writer(w, self);
        }
    }
}

/// A provider config holding a credential in clear instead of a `${secret:name}` reference
/// (README §2 Secrets; security.md §4).
fn literal_credential_rule(o: &mut Out, entity: &str, id: &str, field: &str, cfg: &serde_json::Value) {
    if let Some(path) = super::credentials::find_literal(cfg) {
        o.err(
            entity,
            id,
            Some(field),
            "literal_credential",
            format!(
                "{field}.{path} may hold a credential in clear; store it as a secret and write ${{secret:name}} there (a header map takes literal values only for {})",
                super::credentials::LITERAL_HEADERS.join(", ")
            ),
        );
    }
}

/// The `literal_credential` errors of one feed or lookup provider. A save of that entity is
/// refused while it has any, even if an older release stored them (README §2 Secrets): a save
/// can't keep a credential in clear or swap it for another.
#[deny(clippy::wildcard_enum_match_arm)]
/// A saved lookup provider, upstream, group or feed provider naming a preset this release can't
/// build (#12, #70): refused on its own save even when it was already so (a save would store a definition without the preset's
/// servers and rules, which a later start would keep). Other saves aren't held up by it.
pub fn preset_issues(m: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    use super::net_live::{Kind, preset_layer};
    let mut o = Out(Vec::new());
    let why = match kind {
        EntityKind::LookupProvider => m
            .lookup_providers
            .get(id)
            .and_then(|p| super::live::preset_layer(&m.modules, &p.module, p.preset.as_ref()).err()),
        EntityKind::Upstream => m
            .upstreams
            .get(id)
            .and_then(|u| preset_layer(Kind::Upstream, u.preset.as_ref()).err()),
        EntityKind::UpstreamGroup => m
            .upstream_groups
            .get(id)
            .and_then(|g| preset_layer(Kind::Group, g.preset.as_ref()).err()),
        EntityKind::FeedProvider => m
            .feed_providers
            .get(id)
            .and_then(|p| super::feed_live::preset_layer(&p.module, p.preset.as_ref()).err()),
        EntityKind::Edge
        | EntityKind::Listener
        | EntityKind::Client
        | EntityKind::Profile
        | EntityKind::Proxy
        | EntityKind::TrustStore
        | EntityKind::Network
        | EntityKind::ForwardZone
        | EntityKind::Feed
        | EntityKind::Bundle
        | EntityKind::Secret
        | EntityKind::Settings => None,
    };
    if let Some(why) = why {
        o.err(
            kind.as_str(),
            id,
            Some("preset"),
            "bad_preset",
            if kind == EntityKind::FeedProvider {
                format!("{why}; pick another preset or remove it")
            } else {
                format!("{why}; change its parameters, pick another preset or detach it")
            },
        );
    }
    o.0
}

pub fn credential_issues(m: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    match kind {
        EntityKind::FeedProvider => {
            if let Some(p) = m.feed_providers.get(id) {
                literal_credential_rule(&mut o, "feed_provider", id, "config", &p.config);
            }
        }
        EntityKind::LookupProvider => {
            if let Some(p) = m.lookup_providers.get(id) {
                provider_credential_rules(&mut o, id, p);
            }
        }
        EntityKind::Edge
        | EntityKind::Listener
        | EntityKind::Client
        | EntityKind::Profile
        | EntityKind::Upstream
        | EntityKind::Proxy
        | EntityKind::TrustStore
        | EntityKind::Network
        | EntityKind::UpstreamGroup
        | EntityKind::ForwardZone
        | EntityKind::Feed
        | EntityKind::Bundle
        | EntityKind::Secret
        | EntityKind::Settings => {}
    }
    o.0
}

/// A lookup provider's config and its preset's parameters (they build the config).
fn provider_credential_rules(o: &mut Out, id: &str, p: &super::model::LookupProviderDef) {
    literal_credential_rule(o, "lookup_provider", id, "config", &p.config);
    if let Some(preset) = &p.preset {
        literal_credential_rule(o, "lookup_provider", id, "preset", preset);
    }
}

/// Validates the whole model. Errors and warnings, sorted.
pub fn validate(m: &Model) -> Vec<Issue> {
    validate_edges(m, m.edges.keys().map(String::as_str))
}

/// Model rules alone, including every warning. Object checks only produce errors.
pub(crate) fn model_issues(m: &Model) -> Vec<Issue> {
    validate_edges(m, std::iter::empty())
}

/// Checks the new model's affected edge objects first. Passing object checks never render the
/// old model. Only failing objects need their old counterpart checked to distinguish existing
/// errors from those a change introduces; unrelated edges and warning collection never render.
pub fn change_errors(before: &Model, after: &Model) -> Vec<Issue> {
    let shared_changed = before.clients != after.clients
        || before.profiles != after.profiles
        || before.networks != after.networks
        || before.upstreams != after.upstreams
        || before.trust_stores != after.trust_stores
        || before.upstream_groups != after.upstream_groups
        || before.forward_zones != after.forward_zones
        || before.lookup_providers != after.lookup_providers
        || before.bundles != after.bundles
        || before.settings.default_profile != after.settings.default_profile
        || before.settings.retention.query_logs != after.settings.retention.query_logs;
    let listeners_changed = before.listeners != after.listeners;
    let affected = after.edges.iter().filter_map(|(id, edge)| {
        (shared_changed
            || before.edges.get(id) != Some(edge)
            || (listeners_changed
                && !before
                    .listeners
                    .values()
                    .filter(|l| l.edges.contains(id))
                    .eq(after.listeners.values().filter(|l| l.edges.contains(id)))))
        .then_some(id.as_str())
    });
    let after_issues = validate_edges(after, affected);
    let failing_before: BTreeSet<&str> = after_issues
        .iter()
        .filter(|i| {
            i.entity == "edge"
                && matches!(i.code.as_str(), "config_too_large" | "too_many_secrets")
                && before.edges.contains_key(&i.id)
        })
        .map(|i| i.id.as_str())
        .collect();
    new_errors(&validate_edges(before, failing_before), &after_issues)
}

fn validate_edges<'a>(m: &Model, edges: impl IntoIterator<Item = &'a str>) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    count_rules(m, &mut o);
    size_rules(m, &mut o);
    settings_rules(m, &mut o);
    edge_rules(m, &mut o);
    listener_rules(m, &mut o);
    client_rules(m, &mut o);
    profile_rules(m, &mut o);
    upstream_rules(m, &mut o);
    proxy_rules(m, &mut o);
    trust_store_rules(m, &mut o);
    group_rules(m, &mut o);
    edge_upstream_rules(m, &mut o);
    zone_rules(m, &mut o);
    feed_provider_rules(m, &mut o);
    feed_rules(m, &mut o);
    bundle_rules(m, &mut o);
    provider_rules(m, &mut o);
    secret_rules(m, &mut o);
    trial_scope_rules(m, &mut o);
    o.0.extend(super::networks::issues(m));
    edge_object_rules(m, edges, &mut o);
    let mut v = o.0;
    v.sort();
    v.dedup();
    v
}

/// The errors of `after` that `before` didn't have: the ones a save introduces.
pub fn new_errors(before: &[Issue], after: &[Issue]) -> Vec<Issue> {
    let old: HashSet<_> = before
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(Issue::key)
        .collect();
    after
        .iter()
        .filter(|i| i.severity == Severity::Error && !old.contains(&i.key()))
        .cloned()
        .collect()
}

/// An id usable in URLs and object keys: 1–64 of `a-z0-9-_`, starting with a letter or digit.
pub fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A display name: 1–128 characters without control characters.
pub fn is_display_name(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_NAME && !s.chars().any(char::is_control)
}

/// A profile id: a DNS label (lowercase letters, digits, hyphens) not ending in `-all`
/// (core.md §2).
pub fn is_profile_id(s: &str) -> bool {
    is_ldh_label(s) && !s.ends_with("-all")
}

/// A zone name: labels of `a-z0-9-_` (forward zones may hold service labels).
fn is_zone_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// An interface name as Linux accepts it: 1–15 bytes, no `/`, whitespace or `:`.
fn is_ifname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.bytes().all(|b| b.is_ascii_graphic() && b != b'/' && b != b':')
}

/// A client name must not read as an address range or a MAC: `admitted_sources` mixes all three
/// (core.md §2). It also has no leading or trailing whitespace.
pub fn client_name_problem(name: &str) -> Option<&'static str> {
    if name.trim() != name {
        return Some("a client name can't start or end with whitespace");
    }
    if crate::net::parse_net(name).is_some() || crate::net::normalize_mac(name).is_some() {
        return Some(
            "a client name can't look like an address, a range or a MAC (admitted_sources would read it as one)",
        );
    }
    None
}

/// An operator name: 1–64 of letters, digits, `.`, `_` and `-` (`cloudflare`, `quad9`, …).
pub fn is_operator(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Ids (for clients: names) the API's own paths take. `GET /edges/pending` lists the keys
/// waiting for approval and `PUT /clients/order` reorders the clients, so an edge or client so
/// named couldn't be read, replaced or deleted at `/edges/{id}` or `/clients/{name}`: those
/// requests would reach the other operation. Refused when the entity is saved.
pub const RESERVED_IDS: &[(&str, &str)] = &[("edge", "pending"), ("client", "order")];

/// Why `id` can't name an `entity`, when the API uses it for a path of its own.
fn check_reserved(o: &mut Out, entity: &str, id: &str, field: &str) {
    if RESERVED_IDS.contains(&(entity, id)) {
        o.err(
            entity,
            id,
            Some(field),
            "reserved_id",
            format!(
                "{id:?} can't be used as the {field} of a {entity}: the API uses /{entity}s/{id} for \
                 something else"
            ),
        );
    }
}

/// `--` is kept for a group preset's members (`<group>--<slot>`, `config::presets`).
fn reserved_sep(o: &mut Out, entity: &str, id: &str) {
    if id.contains(super::presets::OWNED_SEP) {
        o.err(
            entity,
            id,
            Some("id"),
            "bad_id",
            format!("{id:?}: \"--\" is kept for the members of a group's preset"),
        );
    }
}

fn check_id(o: &mut Out, entity: &str, id: &str) {
    if !is_slug(id) {
        o.err(
            entity,
            id,
            Some("id"),
            "bad_id",
            format!("{id:?} is not a valid id (1–64 of a-z, 0-9, - and _)"),
        );
    }
    check_reserved(o, entity, id, "id");
}

fn check_name(o: &mut Out, entity: &str, id: &str, name: &str) {
    if !is_display_name(name) {
        o.err(
            entity,
            id,
            Some("name"),
            "bad_name",
            "the name must be 1–128 characters without control characters".into(),
        );
    }
}

fn check_len<T>(o: &mut Out, entity: &str, id: &str, field: &str, list: &[T]) {
    if list.len() > MAX_LIST {
        o.err(
            entity,
            id,
            Some(field),
            "too_many",
            format!("{field} holds more than {MAX_LIST} items"),
        );
    }
}

/// A list longer than one edge uses ([`edge_limits`]): the edge would cut it, so it is refused
/// here (#172).
fn check_edge_len(o: &mut Out, entity: &str, id: &str, field: &str, len: usize, max: usize) {
    if len > max {
        o.err(
            entity,
            id,
            Some(field),
            "too_many",
            format!("{field} holds more than {max} items, the most an edge uses"),
        );
    }
}

/// A number outside the range an edge runs ([`edge_limits`]): the edge would lower or raise it,
/// so it is refused here (#172).
fn check_edge_range<T: PartialOrd + std::fmt::Display>(
    o: &mut Out,
    entity: &str,
    id: &str,
    field: &str,
    v: T,
    r: &std::ops::RangeInclusive<T>,
) {
    if !r.contains(&v) {
        o.err(
            entity,
            id,
            Some(field),
            "range",
            format!("{field} must be {}–{}", r.start(), r.end()),
        );
    }
}

fn check_cidrs(o: &mut Out, entity: &str, id: &str, field: &str, list: &[String]) {
    check_len(o, entity, id, field, list);
    for c in list {
        if crate::net::parse_net(c).is_none() {
            o.err(
                entity,
                id,
                Some(field),
                "bad_cidr",
                format!("{c:?} is not an address range"),
            );
        }
    }
}

fn dupes<'a>(items: impl IntoIterator<Item = &'a String>) -> Vec<&'a String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for i in items {
        if !seen.insert(i) {
            out.push(i);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

fn settings_rules(m: &Model, o: &mut Out) {
    for (key, msg) in crate::settings::validate(&m.settings) {
        o.err("settings", &key, None, "bad_setting", msg);
    }
    let s = &m.settings;
    if let Some(p) = &s.default_profile
        && !m.profiles.contains_key(p)
    {
        o.err(
            "settings",
            "default_profile",
            None,
            "unknown_profile",
            format!("default_profile names no profile {p:?}"),
        );
    }
    // #11, #72: core's resolver, the cross-check and the DNSSEC audit name shared upstream groups,
    // all DoT or DoH. The audit has no independence rule: its queries carry DO=1 and CD=1 and
    // core validates against the root trust anchor, so who returns the data can't change a verdict.
    if let Some(g) = s.resolver.group() {
        core_group_rules(m, o, "resolver", g, "core's resolver");
    }
    if let Some(g) = &s.crosscheck.group {
        core_group_rules(m, o, "crosscheck", g, "the cross-check");
        crosscheck_independence(m, o, g);
    }
    if !s.dnssec.group.trim().is_empty() {
        core_group_rules(m, o, "dnssec", &s.dnssec.group, "the DNSSEC audit");
    }
}

/// A group core itself asks (its resolver, the cross-check, the DNSSEC audit): it exists, has 1 to
/// [`MAX_CORE_GROUP_MEMBERS`](super::shared::MAX_CORE_GROUP_MEMBERS) members, and every member
/// is DoT or DoH (core never sends these names in clear).
fn core_group_rules(m: &Model, o: &mut Out, key: &str, group: &str, what: &str) {
    let Some(def) = m.upstream_groups.get(group) else {
        o.err(
            "settings",
            key,
            Some("group"),
            "unknown_upstream_group",
            format!("{what} names no upstream group {group:?}"),
        );
        return;
    };
    let max = super::shared::MAX_CORE_GROUP_MEMBERS;
    if def.upstreams.is_empty() || def.upstreams.len() > max {
        o.err(
            "settings",
            key,
            Some("group"),
            "group_size",
            format!(
                "upstream group {group:?} has {} members; {what} takes a group of 1 to {max} (each is tried in turn before a name fails)",
                def.upstreams.len()
            ),
        );
    }
    for u in def.upstreams.iter().filter_map(|u| m.upstreams.get(u)) {
        if !u.protocol.is_encrypted() {
            o.err(
                "settings",
                key,
                Some("group"),
                "group_not_encrypted",
                format!(
                    "upstream group {group:?} holds plain upstream {:?}; {what} takes DoT and DoH upstreams only",
                    u.id
                ),
            );
        }
    }
}

/// The cross-check's members are independent of the upstreams that forward queries
/// (core.md §8; #11): none of them, and none run by the same operator, at the same IP or under
/// the same registrable TLS domain. Only forwarding upstreams count (a profile's group and its
/// forward zones' groups), so the checker's own upstreams, kept in the shared registry, never
/// conflict with themselves.
fn crosscheck_independence(m: &Model, o: &mut Out, group: &str) {
    let Some(members) = super::shared::group_members(m, group) else {
        return;
    };
    let forwarding = super::shared::forwarding_upstreams(m);
    for c in members {
        let c_op = c.operator.as_deref().map(str::trim).unwrap_or("");
        let c_domain = c.tls_host.as_deref().and_then(registrable_domain);
        for (fid, groups) in &forwarding {
            let Some(f) = m.upstreams.get(fid) else { continue };
            let via = groups.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
            if f.id == c.id {
                o.err("settings", "crosscheck", Some("group"), "crosscheck_forwards",
                    format!("upstream {:?} answers the cross-check and also forwards queries (group {via}); the cross-check needs upstreams that don't", c.id));
                continue;
            }
            if let Some(op) = &f.operator
                && !c_op.is_empty()
                && op.trim().eq_ignore_ascii_case(c_op)
            {
                o.err("settings", "crosscheck", Some("group"), "crosscheck_operator",
                    format!("cross-check upstream {:?} is run by {c_op:?}, who also runs forwarding upstream {:?} (group {via}); pick one run by another operator", c.id, f.id));
            }
            if crate::net::canonical_ip(f.ip) == crate::net::canonical_ip(c.ip) {
                o.err(
                    "settings",
                    "crosscheck",
                    Some("group"),
                    "crosscheck_ip",
                    format!(
                        "cross-check upstream {:?} has the IP {} of forwarding upstream {:?} (group {via})",
                        c.id, c.ip, f.id
                    ),
                );
            }
            if let (Some(h), Some(cd)) = (&f.tls_host, &c_domain)
                && registrable_domain(h).as_ref() == Some(cd)
            {
                o.err("settings", "crosscheck", Some("group"), "crosscheck_domain",
                    format!("cross-check upstream {:?}'s TLS host shares the registrable domain {cd:?} with forwarding upstream {:?} (group {via})", c.id, f.id));
            }
        }
    }
}

fn edge_rules(m: &Model, o: &mut Out) {
    let e = "edge";
    let mut names = BTreeMap::new();
    let mut keys = BTreeMap::new();
    for (id, edge) in &m.edges {
        check_id(o, e, id);
        check_name(o, e, id, &edge.name);
        if let Some(other) = names.insert(edge.name.to_lowercase(), id) {
            o.err(
                e,
                id,
                Some("name"),
                "duplicate_name",
                format!("edge {other:?} already has the name {:?}", edge.name),
            );
        }
        match picket_api::ids::parse_fingerprint(&edge.key) {
            Some(h) => {
                if let Some(other) = keys.insert(h, id) {
                    o.err(
                        e,
                        id,
                        Some("key"),
                        "duplicate_key",
                        format!("edge {other:?} already has this key"),
                    );
                }
            }
            None => o.err(
                e,
                id,
                Some("key"),
                "bad_key",
                "the key must be a SHA256:… fingerprint from `picket-edge key`".into(),
            ),
        }
        let s = &edge.settings;
        if !(16..=65_536).contains(&s.bundle_budget_mib) {
            o.err(
                e,
                id,
                Some("bundle_budget_mib"),
                "range",
                "bundle_budget_mib must be 16–65536".into(),
            );
        }
        if let Some(b) = s.overlay_budget_mib
            && !(1..=4096).contains(&b)
        {
            o.err(
                e,
                id,
                Some("overlay_budget_mib"),
                "range",
                "overlay_budget_mib must be 1–4096".into(),
            );
        }
        if !(1..=4096).contains(&s.verdict_budget_mib) {
            o.err(
                e,
                id,
                Some("verdict_budget_mib"),
                "range",
                "verdict_budget_mib must be 1–4096".into(),
            );
        }
        let fw = &s.firewall;
        check_edge_len(
            o,
            e,
            id,
            "firewall.interfaces",
            fw.interfaces.len(),
            edge_limits::FIREWALL_INTERFACES,
        );
        let mut ifs = HashSet::new();
        for i in &fw.interfaces {
            if !is_ifname(&i.name) {
                o.err(
                    e,
                    id,
                    Some("firewall.interfaces"),
                    "bad_interface",
                    format!("{:?} is not an interface name", i.name),
                );
            }
            if !ifs.insert(&i.name) {
                o.err(
                    e,
                    id,
                    Some("firewall.interfaces"),
                    "duplicate_interface",
                    format!("interface {:?} is listed twice", i.name),
                );
            }
        }
        if fw.ack_wait_ms > 2000 {
            o.err(
                e,
                id,
                Some("firewall.ack_wait_ms"),
                "range",
                "ack_wait_ms must be at most 2000".into(),
            );
        }
        if let Some(r) = &s.unifi.redirect {
            // edge.md §9: a redirect needs the helper, which needs firewall interfaces.
            if fw.interfaces.is_empty() {
                o.err(e, id, Some("unifi.redirect"), "redirect_needs_firewall",
                    "a UniFi redirect needs firewall interfaces (the helper checks it); add interfaces or remove the redirect".into());
            }
            if edge.platform != Platform::Unifi {
                o.err(
                    e,
                    id,
                    Some("unifi.redirect"),
                    "redirect_not_unifi",
                    "UniFi options apply only to platform unifi".into(),
                );
            }
            if r.interfaces.is_empty() {
                o.err(
                    e,
                    id,
                    Some("unifi.redirect.interfaces"),
                    "redirect_empty",
                    "the redirect needs the networks its rule covers".into(),
                );
            }
            check_edge_len(
                o,
                e,
                id,
                "unifi.redirect.interfaces",
                r.interfaces.len(),
                edge_limits::FIREWALL_INTERFACES,
            );
            for i in &r.interfaces {
                if !is_ifname(i) {
                    o.err(
                        e,
                        id,
                        Some("unifi.redirect.interfaces"),
                        "bad_interface",
                        format!("{i:?} is not an interface name"),
                    );
                }
            }
            // edge-unifi.md §3: all in one `dns` listener's interfaces on this edge.
            let covered = m.listeners.values().any(|l| {
                l.proto == ListenerProto::Dns
                    && l.edges.iter().any(|x| x == id)
                    && r.interfaces.iter().all(|i| l.interfaces.contains(i))
            });
            if !r.interfaces.is_empty() && !covered {
                o.err(e, id, Some("unifi.redirect.interfaces"), "redirect_listener",
                    "the redirect's interfaces must all be in one dns listener's interfaces assigned to this edge".into());
            }
        }
        let c = &s.cache;
        check_edge_range(
            o,
            e,
            id,
            "cache.size_mib",
            c.size_mib,
            &edge_limits::CACHE_SIZE_MIB,
        );
        check_edge_range(
            o,
            e,
            id,
            "cache.stale_ttl_s",
            c.stale_ttl_s,
            &edge_limits::CACHE_STALE_TTL_S,
        );
        check_edge_range(
            o,
            e,
            id,
            "cache.stale_max_s",
            c.stale_max_s,
            &(0..=edge_limits::TTL_MAX_S),
        );
        check_edge_range(
            o,
            e,
            id,
            "cache.prefetch_min_hits",
            c.prefetch_min_hits,
            &edge_limits::CACHE_PREFETCH_MIN_HITS,
        );
        let l = &s.logging;
        check_edge_range(
            o,
            e,
            id,
            "logging.spool_after_s",
            l.spool_after_s,
            &edge_limits::LOG_SPOOL_AFTER_S,
        );
        check_edge_range(
            o,
            e,
            id,
            "logging.spool_max_mib",
            l.spool_max_mib,
            &edge_limits::LOG_SPOOL_MIB,
        );
        if let Some(v) = l.ssd_spool_max_mib {
            check_edge_range(
                o,
                e,
                id,
                "logging.ssd_spool_max_mib",
                v,
                &edge_limits::LOG_SPOOL_MIB,
            );
        }
        check_edge_range(
            o,
            e,
            id,
            "logging.batch_max",
            l.batch_max,
            &edge_limits::LOG_BATCH_MAX,
        );
        check_edge_range(
            o,
            e,
            id,
            "limits.client_qps",
            s.limits.client_qps,
            &edge_limits::CLIENT_QPS,
        );
        check_edge_range(
            o,
            e,
            id,
            "limits.client_inflight",
            s.limits.client_inflight,
            &edge_limits::CLIENT_INFLIGHT,
        );
        // Every listener assigned to this edge is in its config (`edges::render`).
        let listeners = m
            .listeners
            .values()
            .filter(|l| l.edges.iter().any(|x| x == id))
            .count();
        if listeners > edge_limits::LISTENERS {
            o.err(
                e,
                id,
                None,
                "too_many_listeners",
                format!(
                    "more than {} listeners are assigned to this edge, the most an edge runs",
                    edge_limits::LISTENERS
                ),
            );
        }
        let max_rrset = u32::from(picket_wire::answer::MAX_SECTION_RECORDS);
        if s.limits.max_rrset_records > max_rrset {
            o.err(
                e,
                id,
                Some("limits"),
                "range",
                format!("limits: max_rrset_records is 0 (no limit) or 1–{max_rrset}"),
            );
        }
        // Warn when the sync providers' RAM tiers pass verdict_budget_mib (core.md §4).
        let total: u64 = sync_providers(m)
            .iter()
            .filter_map(|p| m.lookup_providers.get(*p))
            .map(|p| u64::from(p.settings.cache.max_mib))
            .sum();
        if total > u64::from(s.verdict_budget_mib) {
            o.warn(e, id, Some("verdict_budget_mib"), "verdict_budget",
                format!("this edge's sync lookup providers take {total} MiB of RAM tier, above its verdict_budget_mib ({})", s.verdict_budget_mib));
        }
    }
}

/// Every provider any profile attaches `before_answer` (every edge gets every profile).
fn sync_providers(m: &Model) -> BTreeSet<&str> {
    m.profiles
        .values()
        .flat_map(|p| p.edge.lookup_providers.iter())
        .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        .map(|a| a.provider.as_str())
        .collect()
}

fn listener_rules(m: &Model, o: &mut Out) {
    let e = "listener";
    let zones = &m.settings.lanca.zones;
    let core_addresses: HashSet<IpAddr> = m
        .settings
        .web
        .addresses
        .iter()
        .filter_map(|a| a.parse().ok())
        .map(crate::net::canonical_ip)
        .collect();
    let mut binds: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for (id, l) in &m.listeners {
        check_id(o, e, id);
        check_name(o, e, id, &l.name);
        match l.bind.parse::<SocketAddr>() {
            Ok(sa) if sa.port() != 0 => {}
            _ => o.err(
                e,
                id,
                Some("bind"),
                "bad_bind",
                format!("{:?} is not ip:port (e.g. [::]:5335 or 192.168.1.1:853)", l.bind),
            ),
        }
        // edge.md §16 "Not an open resolver": a wildcard bind must be restricted by `interfaces`.
        // The edge refuses to open one that isn't, so a listener assigned to an edge is refused
        // here, at save time, rather than found later from a `listener_failed` alert.
        let wildcard = l
            .bind
            .parse::<SocketAddr>()
            .is_ok_and(|sa| picket_api::is_unspecified(sa.ip()));
        if wildcard && l.interfaces.is_empty() && !l.edges.is_empty() {
            o.err(
                e,
                id,
                Some("interfaces"),
                "open_wildcard",
                format!(
                    "{} listens on every address: list the LAN interfaces it serves (e.g. br0), or bind a LAN address (edge.md §16: not an open resolver)",
                    l.bind
                ),
            );
        }
        check_edge_len(
            o,
            e,
            id,
            "interfaces",
            l.interfaces.len(),
            edge_limits::LISTENER_INTERFACES,
        );
        check_edge_len(o, e, id, "ips", l.ips.len(), edge_limits::LISTENER_IPS);
        for i in &l.interfaces {
            if !is_ifname(i) {
                o.err(
                    e,
                    id,
                    Some("interfaces"),
                    "bad_interface",
                    format!("{i:?} is not an interface name"),
                );
            }
        }
        for ip in &l.ips {
            if picket_api::is_unspecified(*ip) {
                o.err(
                    e,
                    id,
                    Some("ips"),
                    "bad_ip",
                    "a listener IP can't be unspecified".into(),
                );
            }
        }
        match (l.proto, &l.tls) {
            (ListenerProto::Dns, Some(_)) => o.err(
                e,
                id,
                Some("tls"),
                "tls_on_dns",
                "a dns listener has no TLS".into(),
            ),
            (ListenerProto::Dot | ListenerProto::Doh, None) => o.err(
                e,
                id,
                Some("tls"),
                "tls_missing",
                "DoT and DoH listeners need TLS (managed or files)".into(),
            ),
            (_, Some(t)) => match (&t.managed, &t.cert_file, &t.key_file) {
                (Some(name), None, None) => {
                    // The IP SANs its edge's certificate would carry (`listener_sans`: its `ips`,
                    // or a specific bind while `ips` is empty, in the LAN ranges) must not cover a
                    // declared core address; `POST /v1/csr` refuses them too (core.md §2).
                    let field = if l.ips.is_empty() { "bind" } else { "ips" };
                    let sans = crate::edge_api::api::listener_sans(l).map(|(_, ips)| ips);
                    for ip in sans.unwrap_or_default() {
                        if core_addresses.contains(&ip) {
                            o.err(
                                e,
                                id,
                                Some(field),
                                "managed_ip_conflict",
                                format!("{ip} is one of core's own addresses (web.addresses)"),
                            );
                        }
                    }
                    // core.md §2: managed listener names must be under lanca.zones.
                    let n = name.to_ascii_lowercase();
                    if n.starts_with("*.") || !is_dns_name(&n) {
                        o.err(
                            e,
                            id,
                            Some("tls.managed"),
                            "bad_name",
                            format!("{name:?} is not a DNS name"),
                        );
                    } else if !name_under_zones(&n, zones) {
                        o.err(
                            e,
                            id,
                            Some("tls.managed"),
                            "outside_lanca_zones",
                            format!(
                                "{name:?} is not under lanca.zones ({}); the LAN CA can't sign it",
                                zones.join(", ")
                            ),
                        );
                    } else if let Some(problem) = managed_name_conflict(&n, zones, &m.settings.web.names) {
                        o.err(e, id, Some("tls.managed"), "managed_name_conflict", problem);
                    }
                }
                (None, Some(c), Some(k)) => {
                    if !c.starts_with('/') || !k.starts_with('/') {
                        o.err(
                            e,
                            id,
                            Some("tls"),
                            "bad_path",
                            "cert_file and key_file must be absolute paths on the edge".into(),
                        );
                    }
                }
                _ => o.err(
                    e,
                    id,
                    Some("tls"),
                    "bad_tls",
                    "set either managed, or both cert_file and key_file".into(),
                ),
            },
            (ListenerProto::Dns, None) => {}
        }
        if l.api && l.proto != ListenerProto::Doh {
            o.err(
                e,
                id,
                Some("api"),
                "api_not_doh",
                "only DoH listeners serve the bypass API".into(),
            );
        }
        let lim = &l.limits;
        check_edge_range(
            o,
            e,
            id,
            "limits.max_connections",
            lim.max_connections,
            &edge_limits::LISTENER_MAX_CONNECTIONS,
        );
        check_edge_range(
            o,
            e,
            id,
            "limits.udp_payload",
            lim.udp_payload,
            &edge_limits::LISTENER_UDP_PAYLOAD,
        );
        check_edge_range(
            o,
            e,
            id,
            "limits.idle_timeout_ms",
            lim.idle_timeout_ms,
            &edge_limits::LISTENER_IDLE_TIMEOUT_MS,
        );
        for d in dupes(&l.edges) {
            o.err(
                e,
                id,
                Some("edges"),
                "duplicate",
                format!("edge {d:?} is listed twice"),
            );
        }
        for edge in &l.edges {
            if !m.edges.contains_key(edge) {
                o.err(e, id, Some("edges"), "unknown_edge", format!("no edge {edge:?}"));
            } else if let Some(other) = binds.insert((edge.as_str(), l.bind.as_str()), id.as_str())
                && proto_overlap(m.listeners.get(other).map(|x| x.proto), l.proto)
            {
                o.err(
                    e,
                    id,
                    Some("bind"),
                    "bind_conflict",
                    format!("listener {other:?} already binds {} on edge {edge:?}", l.bind),
                );
            }
        }
    }
    // A bind missing from an edge's reported `allowed_binds` is flagged from the edges' last
    // hellos ([`allowed_binds`], with the configuration issues).
}

/// Listeners whose bind an assigned edge's reported `allowed_binds` doesn't hold (core.md §4:
/// core flags them; the edge also refuses them and reports): warnings, from each edge's last
/// `hello` (`reported`: edge id → its `allowed_binds`; an edge that never reported is skipped).
pub fn allowed_binds(m: &Model, reported: &BTreeMap<String, Vec<String>>) -> Vec<Issue> {
    let mut out = Vec::new();
    for (id, l) in &m.listeners {
        for edge in &l.edges {
            let Some(allowed) = reported.get(edge) else {
                continue;
            };
            if allowed.iter().any(|b| b == "*" || *b == l.bind) {
                continue;
            }
            let name = m
                .edges
                .get(edge)
                .map(|e| e.name.as_str())
                .unwrap_or(edge.as_str());
            out.push(Issue {
                severity: Severity::Warning,
                entity: "listener".into(),
                id: id.clone(),
                field: Some("bind".into()),
                code: "bind_not_allowed".into(),
                message: format!(
                    "edge {name:?} doesn't allow binding {} (its allowed_binds): it won't open this listener",
                    l.bind
                ),
            });
        }
    }
    out
}

/// Why a managed listener name can't be used: its certificate (SANs `name` and `*.name`, edge.md
/// §5) would cover a whole zone or one of core's own `web.names`, so the edge holding it could
/// present a LAN-CA certificate for core's UI. Edges are untrusted (README §2), so the name must
/// sit strictly under a zone and its wildcard must not reach `web.names`; checked whichever of
/// the listener and `web.names` changes second.
fn managed_name_conflict(name: &str, zones: &[String], web_names: &[String]) -> Option<String> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if zones
        .iter()
        .any(|z| z.trim_end_matches('.').eq_ignore_ascii_case(&n))
    {
        return Some(format!(
            "{name:?} is a lanca zone itself; its certificate's *.{n} would cover every name in the zone, \
             core's included: use a name under it (e.g. dns.{n})"
        ));
    }
    for w in web_names {
        let w = w.trim_end_matches('.').to_ascii_lowercase();
        let covered = w == n || w.split_once('.').is_some_and(|(_, parent)| parent == n);
        if covered {
            return Some(format!(
                "{name:?}'s certificate (with *.{n}) would cover core's own name {w:?} (web.names)"
            ));
        }
    }
    None
}

fn proto_overlap(_a: Option<ListenerProto>, _b: ListenerProto) -> bool {
    // Every protocol binds TCP on its port, so two listeners on one ip:port always collide.
    true
}

fn client_rules(m: &Model, o: &mut Out) {
    let e = "client";
    let mut names = HashSet::new();
    let mut macs: BTreeMap<String, &str> = BTreeMap::new();
    for c in &m.clients {
        let id = c.name.as_str();
        check_name(o, e, id, &c.name);
        if let Some(msg) = client_name_problem(&c.name) {
            o.err(e, id, Some("name"), "bad_client_name", msg.into());
        }
        check_reserved(o, e, id, "name");
        if !names.insert(c.name.as_str()) {
            o.err(
                e,
                id,
                Some("name"),
                "duplicate_name",
                format!("two clients are named {:?}", c.name),
            );
        }
        if c.macs.is_empty() && c.source_ips.is_empty() {
            o.err(
                e,
                id,
                None,
                "no_devices",
                "a client names its devices by macs or source_ips".into(),
            );
        }
        check_edge_len(o, e, id, "macs", c.macs.len(), edge_limits::CLIENT_SOURCES);
        for mac in &c.macs {
            match crate::net::normalize_mac(mac) {
                Some(n) => {
                    if let Some(other) = macs.insert(n.clone(), id)
                        && other != id
                    {
                        o.err(
                            e,
                            id,
                            Some("macs"),
                            "duplicate_mac",
                            format!("{n} is already client {other:?}'s"),
                        );
                    }
                }
                None => o.err(
                    e,
                    id,
                    Some("macs"),
                    "bad_mac",
                    format!("{mac:?} is not a MAC address"),
                ),
            }
        }
        // At most what an edge reads: `check_cidrs` refuses more than MAX_LIST (asserted above).
        check_cidrs(o, e, id, "source_ips", &c.source_ips);
        if let Some(p) = &c.profile
            && !m.profiles.contains_key(p)
        {
            o.err(
                e,
                id,
                Some("profile"),
                "unknown_profile",
                format!("no profile {p:?}"),
            );
        }
        check_edge_len(o, e, id, "tags", c.tags.len(), edge_limits::CLIENT_TAGS);
        for t in &c.tags {
            if t.is_empty()
                || t.len() > 64
                || t.chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || ch == ',' || ch == '|')
            {
                o.err(
                    e,
                    id,
                    Some("tags"),
                    "bad_tag",
                    format!("{t:?} is not a tag (1–64 characters, no spaces, commas or |)"),
                );
            }
        }
    }
}

fn profile_rules(m: &Model, o: &mut Out) {
    let e = "profile";
    for (id, p) in &m.profiles {
        if !is_profile_id(id) {
            o.err(e, id, Some("id"), "bad_profile_id",
                format!("{id:?} is not a profile id: a DNS label (lowercase letters, digits, hyphens) not ending in -all"));
        }
        check_name(o, e, id, &p.name);
        // `admitted_sources`: `config::networks`.
        let ep = &p.edge;
        for (field, list, want) in [
            ("allow", &ep.allow, BundlePurpose::Allow),
            ("block", &ep.block, BundlePurpose::Block),
        ] {
            check_len(o, e, id, field, list);
            for d in dupes(list) {
                o.err(
                    e,
                    id,
                    Some(field),
                    "duplicate",
                    format!("bundle {d:?} is listed twice"),
                );
            }
            for b in list {
                match m.bundles.get(b) {
                    None => o.err(e, id, Some(field), "unknown_bundle", format!("no bundle {b:?}")),
                    Some(def) if def.purpose != want => o.err(
                        e,
                        id,
                        Some(field),
                        "wrong_action",
                        format!(
                            "{b:?} is a {} bundle; {field} takes only {} bundles",
                            def.purpose.as_str(),
                            want.as_str()
                        ),
                    ),
                    _ => {}
                }
            }
        }
        for d in dupes(&p.trial_bundles) {
            o.err(
                e,
                id,
                Some("trial_bundles"),
                "duplicate",
                format!("bundle {d:?} is listed twice"),
            );
        }
        for b in &p.trial_bundles {
            match m.bundles.get(b) {
                None => o.err(
                    e,
                    id,
                    Some("trial_bundles"),
                    "unknown_bundle",
                    format!("no bundle {b:?}"),
                ),
                Some(def) if def.purpose != BundlePurpose::Block => o.err(
                    e,
                    id,
                    Some("trial_bundles"),
                    "trial_not_block",
                    format!("{b:?} isn't a block bundle; only block bundles go on trial"),
                ),
                _ => {}
            }
            if ep.block.contains(b) {
                o.err(
                    e,
                    id,
                    Some("trial_bundles"),
                    "trial_in_block",
                    format!("{b:?} is also in this profile's block list; enforce it or trial it, not both"),
                );
            }
        }
        check_edge_len(
            o,
            e,
            id,
            "forward_zones",
            ep.forward_zones.len(),
            edge_limits::PROFILE_FORWARD_ZONES,
        );
        // Two forward zones may route one zone (different profiles, different groups), but one
        // profile can't list both: the route would be ambiguous.
        let mut routed: BTreeMap<String, &str> = BTreeMap::new();
        for z in &ep.forward_zones {
            match m.forward_zones.get(z) {
                None => o.err(
                    e,
                    id,
                    Some("forward_zones"),
                    "unknown_zone",
                    format!("no forward zone {z:?}"),
                ),
                Some(def) => {
                    let name = def.zone.trim_end_matches('.').to_ascii_lowercase();
                    if let Some(other) = routed.insert(name, z.as_str())
                        && other != z
                    {
                        o.err(
                            e,
                            id,
                            Some("forward_zones"),
                            "duplicate_zone",
                            format!("forward zones {other:?} and {z:?} both route {:?}", def.zone),
                        );
                    }
                }
            }
        }
        let sync = ep
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
            .count();
        if sync > edge_limits::PROFILE_SYNC_ATTACHMENTS {
            o.err(
                e,
                id,
                Some("lookup_providers"),
                "too_many",
                format!(
                    "more than {} lookup providers are attached sync, the most an edge uses",
                    edge_limits::PROFILE_SYNC_ATTACHMENTS
                ),
            );
        }
        let mut attached = HashSet::new();
        for a in &ep.lookup_providers {
            if !attached.insert(&a.provider) {
                o.err(
                    e,
                    id,
                    Some("lookup_providers"),
                    "duplicate",
                    format!("provider {:?} is attached twice", a.provider),
                );
            }
            if !m.lookup_providers.contains_key(&a.provider) {
                o.err(
                    e,
                    id,
                    Some("lookup_providers"),
                    "unknown_provider",
                    format!("no lookup provider {:?}", a.provider),
                );
            }
            for (field, list) in [
                ("lookup_providers.include_bundles", &a.include_bundles),
                ("lookup_providers.exclude_bundles", &a.exclude_bundles),
            ] {
                scope_bundles(m, o, e, id, field, list);
            }
        }
        if !m.upstream_groups.contains_key(&ep.upstream_group) {
            o.err(
                e,
                id,
                Some("upstream_group"),
                "unknown_group",
                format!("no upstream group {:?}", ep.upstream_group),
            );
        }
        if !(1..=10_000).contains(&ep.before_answer_budget_ms) {
            o.err(
                e,
                id,
                Some("before_answer_budget_ms"),
                "range",
                "before_answer_budget_ms must be 1–10000".into(),
            );
        }
        if ep.ttl.min > ep.ttl.max || ep.ttl.max > edge_limits::TTL_MAX_S {
            o.err(
                e,
                id,
                Some("ttl"),
                "range",
                format!("ttl.min must be ≤ ttl.max ≤ {}", edge_limits::TTL_MAX_S),
            );
        }
        let br = &ep.block_response;
        if br.kind == BlockResponseType::CustomIp && br.ipv4.is_none() && br.ipv6.is_none() {
            o.err(
                e,
                id,
                Some("block_response"),
                "custom_ip_missing",
                "custom_ip needs ipv4 and/or ipv6".into(),
            );
        }
        if br.ttl > 86_400 {
            o.err(
                e,
                id,
                Some("block_response.ttl"),
                "range",
                "block_response.ttl must be ≤ 86400".into(),
            );
        } else if br.ttl > picket_api::edge_config::MAX_BLOCK_TTL_S {
            // The edge lowers it so a browser's cached block answer expires inside a 15 min allow.
            o.warn(
                e,
                id,
                Some("block_response.ttl"),
                "block_ttl_capped",
                format!(
                    "block_response.ttl {} is above {} s: the edge serves blocked answers with {} s, so a temporary allow can reach a browser that cached the block",
                    br.ttl,
                    picket_api::edge_config::MAX_BLOCK_TTL_S,
                    picket_api::edge_config::MAX_BLOCK_TTL_S
                ),
            );
        }
        if ep.firewall.grace_s > 86_400 {
            o.err(
                e,
                id,
                Some("firewall.grace_s"),
                "range",
                "firewall.grace_s must be ≤ 86400".into(),
            );
        }
        if ep.firewall.confirm_before_answer {
            if !ep.firewall.add_entries {
                o.err(
                    e,
                    id,
                    Some("firewall.confirm_before_answer"),
                    "confirm_without_entries",
                    "firewall.confirm_before_answer needs firewall.add_entries: without entries there is nothing to confirm".into(),
                );
            } else if ep.ttl.min <= ep.ttl.max && ep.firewall.grace_s < ep.ttl.max {
                // An entry is acked until answer + TTL + grace_s. A client asks again when its
                // TTL has run out, for an answer it may hold up to ttl.max: the entry covers
                // that without the helper only when grace_s ≥ ttl.max. Below it such answers
                // wait for a new ack each time (and fail when it doesn't come); at 0 nearly
                // every answer does.
                o.warn(
                    e,
                    id,
                    Some("firewall.grace_s"),
                    "confirm_short_grace",
                    format!(
                        "firewall.confirm_before_answer with grace_s {} below ttl.max {}: a client asking again as its TTL runs out waits for the helper to confirm the entry anew (up to the edge's firewall.ack_wait_ms) and gets SERVFAIL when it doesn't in time; with grace_s at ttl.max or more, the entry already confirmed covers the new answer",
                        ep.firewall.grace_s, ep.ttl.max
                    ),
                );
            }
        }
        let bp = &ep.temporary_allows;
        // Within the longest timeout a firewall entry holds, so an IP allow never outlives it.
        let longest = edge_limits::BYPASS_MAX_DURATION_S;
        if bp.max_duration.as_secs() < 60
            || bp.max_duration.as_secs() > longest
            || bp.max_active > 10_000
            || bp.rate_per_hour > 10_000
        {
            o.err(
                e,
                id,
                Some("temporary_allows"),
                "range",
                format!(
                    "temporary_allows: max_duration 1m–{}, max_active and rate_per_hour ≤ 10000",
                    picket_api::duration::DurationStr::secs(longest)
                ),
            );
        } else if bp.self_service
            && br.ttl <= 86_400
            && bp.max_duration.as_secs() < picket_api::edge_config::min_allow_for_block_s(br.ttl)
        {
            // An allow of a fresh block would end while browsers still use its cached answer:
            // the edge refuses those (`too_short`), so such a profile could lift no fresh block
            // (#50).
            let need = picket_api::edge_config::min_allow_for_block_s(br.ttl);
            o.err(
                e,
                id,
                Some("temporary_allows.max_duration"),
                "bypass_shorter_than_block_hold",
                format!(
                    "temporary_allows.max_duration {} s is shorter than the {need} s a temporary allow needs to outlast the cached block answer (block_response.ttl {} s, plus 5 s slack and 5 s for the reload; at least 60 s): raise temporary_allows.max_duration to {need} s or more, or lower block_response.ttl",
                    bp.max_duration.as_secs(),
                    br.ttl.min(picket_api::edge_config::MAX_BLOCK_TTL_S),
                ),
            );
        }
        for c in &p.traffic_alerts.feed_categories {
            if !["security", "privacy", "mixed"].contains(&c.as_str()) {
                o.err(
                    e,
                    id,
                    Some("traffic_alerts.feed_categories"),
                    "bad_category",
                    format!("{c:?} is not a category (security, privacy, mixed)"),
                );
            }
        }
        if let Some(list) = &p.traffic_alerts.lookup_providers {
            for lp in list {
                if !m.lookup_providers.contains_key(lp) {
                    o.err(
                        e,
                        id,
                        Some("traffic_alerts.lookup_providers"),
                        "unknown_provider",
                        format!("no lookup provider {lp:?}"),
                    );
                }
            }
        }
        if p.admitted_sources.is_empty() {
            o.warn(
                e,
                id,
                Some("admitted_sources"),
                "no_sources",
                "admitted_sources is empty: the profile admits no one".into(),
            );
        }
        if br.kind == BlockResponseType::CustomIp && ep.firewall.add_entries {
            // core.md §12: block answers open no firewall entries.
            o.warn(e, id, Some("block_response"), "custom_ip_firewall",
                "under firewall enforce, clients reach the block-page host only if it is on their own subnet or in the edge's always_reachable".into());
        }
    }
}

/// The refusal of a format a download module doesn't write (providers.md §3).
fn unsupported_format(module: &str, formats: &[FeedFormat]) -> String {
    let names: Vec<&str> = formats.iter().map(|f| f.as_str()).collect();
    format!("a {module} feed's format must be {}", names.join(" or "))
}

/// Lookup scope bundles: exist, and are neither warn bundles nor cold-capable block bundles
/// (edge.md §10), checked whichever side changes.
fn scope_bundles(m: &Model, o: &mut Out, entity: &str, id: &str, field: &str, list: &[String]) {
    check_len(o, entity, id, field, list);
    for b in list {
        match m.bundles.get(b) {
            None => o.err(entity, id, Some(field), "unknown_bundle", format!("no bundle {b:?}")),
            Some(def) if def.purpose == BundlePurpose::Reference => o.err(entity, id, Some(field), "scope_warn",
                format!("{b:?} is a warn bundle; lookup scopes can't name warn bundles")),
            Some(def) if def.cold_capable() => o.err(entity, id, Some(field), "scope_cold",
                format!("{b:?} can have a cold part (tier cold, or auto with hot_max_mib); lookup scopes can't name it")),
            _ => {}
        }
    }
}

/// A profile's trial bundles can't be in the scope of its `before_answer` attachments or of their
/// providers (core.md §2), whichever change comes second.
fn trial_scope_rules(m: &Model, o: &mut Out) {
    for (id, p) in &m.profiles {
        for a in p
            .edge
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        {
            let provider = m.lookup_providers.get(&a.provider);
            for t in &p.trial_bundles {
                let in_attachment = a.include_bundles.contains(t) || a.exclude_bundles.contains(t);
                let in_provider = provider.is_some_and(|lp| {
                    lp.settings.scope.include_bundles.contains(t)
                        || lp.settings.scope.exclude_bundles.contains(t)
                });
                if in_attachment || in_provider {
                    let whose = if in_attachment {
                        "its sync attachment of"
                    } else {
                        "the scope of sync provider"
                    };
                    o.err(
                        "profile",
                        id,
                        Some("trial_bundles"),
                        "trial_in_sync_scope",
                        format!(
                            "trial bundle {t:?} is in {whose} {:?}; the edge would need it for that scope",
                            a.provider
                        ),
                    );
                }
            }
        }
    }
}

/// True for an IPv6 link-local address (`fe80::/10`).
fn is_link_local(ip: IpAddr) -> bool {
    matches!(crate::net::canonical_ip(ip), IpAddr::V6(v6) if v6.is_unicast_link_local())
}

fn upstream_rules(m: &Model, o: &mut Out) {
    let e = "upstream";
    for (id, u) in &m.upstreams {
        // A group's owned member (`<group>--<slot>`) is the group's: its id is checked there.
        if u.owner.is_none() {
            check_id(o, e, id);
            reserved_sep(o, e, id);
        }
        check_name(o, e, id, &u.name);
        if u.owner.is_none()
            && let Err(why) =
                super::net_live::preset_layer(super::net_live::Kind::Upstream, u.preset.as_ref())
        {
            o.warn(
                e,
                id,
                Some("preset"),
                "bad_preset",
                format!("{why}; the upstream keeps its last definition"),
            );
        }
        block_page_rules(o, id, u);
        address_rules(o, id, u);
        operator_rule(o, id, u);
        transport_rules(o, id, u);
        if let Some(ts) = &u.trust_store {
            if !u.protocol.is_encrypted() {
                o.err(
                    e,
                    id,
                    Some("trust_store"),
                    "trust_store_plain",
                    "only DoT and DoH upstreams check a certificate: remove the trust store from this udp or tcp upstream".into(),
                );
            }
            trust_store_ref(m, o, e, id, ts);
        }
    }
}

/// An upstream's block page addresses: at most 16, each once.
fn block_page_rules(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    if u.block_page_ips.len() > 16 {
        o.err(
            e,
            id,
            Some("block_page_ips"),
            "too_many",
            "an upstream has at most 16 block page addresses".into(),
        );
    }
    let canon: Vec<String> = u
        .block_page_ips
        .iter()
        .map(|ip| ip.to_canonical().to_string())
        .collect();
    for d in dupes(&canon) {
        o.err(
            e,
            id,
            Some("block_page_ips"),
            "duplicate",
            format!("block page address {d} is listed twice"),
        );
    }
}

/// An upstream's IP and port: an address it can be reached at, never resolved.
fn address_rules(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    if picket_api::is_unspecified(u.ip) {
        o.err(
            e,
            id,
            Some("ip"),
            "bad_ip",
            "an upstream needs an IP (it is never resolved)".into(),
        );
    }
    if u.port == 0 {
        o.err(e, id, Some("port"), "range", "the port can't be 0".into());
    }
    // An IPv6 link-local address is reachable only through the interface it is scoped to,
    // which an upstream (an IP and a port) can't say: the edge's socket would carry no scope
    // and every query would fail (EINVAL), whatever the protocol.
    if is_link_local(u.ip) {
        o.err(
            e,
            id,
            Some("ip"),
            "link_local",
            "an IPv6 link-local address (fe80::/10) needs an interface scope, which an upstream can't carry; use the resolver's ULA, private or global address, or 127.0.0.1/::1 for one beside the edge".into(),
        );
    }
}

/// edge.md §6: presets fill `operator`, and a custom endpoint must set it.
fn operator_rule(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    match u.operator.as_deref().map(str::trim) {
        None | Some("") => o.err(
            e,
            id,
            Some("operator"),
            "operator_missing",
            "set the operator who runs this upstream (cloudflare, quad9, lan, …)".into(),
        ),
        Some(op) if !is_operator(op) => o.err(
            e,
            id,
            Some("operator"),
            "bad_operator",
            "the operator is 1–64 of letters, digits, '.', '_' and '-'".into(),
        ),
        Some(_) => {}
    }
}

/// What an upstream's protocol needs: a TLS name for DoT and DoH, a private or loopback IP for
/// udp and tcp (edge.md §6), and a path for DoH only.
fn transport_rules(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    if u.protocol.is_encrypted() {
        if !u
            .tls_host
            .as_deref()
            .is_some_and(|h| is_dns_name(&h.to_ascii_lowercase()))
        {
            o.err(
                e,
                id,
                Some("tls_host"),
                "tls_host_missing",
                "DoT and DoH upstreams need a TLS host name".into(),
            );
        }
    } else {
        let ip = crate::net::canonical_ip(u.ip);
        let local = ip.is_loopback() || crate::net::is_lan_ip(&ip) || is_link_local(ip);
        if !local {
            o.err(
                e,
                id,
                Some("ip"),
                "plain_public",
                "udp and tcp upstreams only go to private or loopback IPs".into(),
            );
        }
    }
    match (&u.protocol, &u.path) {
        (UpstreamProtocol::Doh, Some(p)) if !picket_api::edge_config::is_doh_path(p) => o.err(
            e,
            id,
            Some("path"),
            "bad_path",
            format!(
                "the DoH path must be {} (default /dns-query)",
                picket_api::edge_config::DOH_PATH_RULE
            ),
        ),
        (UpstreamProtocol::Doh, _) | (_, None) => {}
        (_, Some(_)) => o.err(
            e,
            id,
            Some("path"),
            "path_not_doh",
            "only DoH upstreams have a path".into(),
        ),
    }
}

/// A `trust_store` reference to a store that doesn't exist.
fn trust_store_ref(m: &Model, o: &mut Out, entity: &str, id: &str, store: &str) {
    if !m.trust_stores.contains_key(store) {
        // A store is named by its id (certificates pasted here instead aren't quoted back).
        let message = if is_slug(store) {
            format!("trust store {store:?} doesn't exist")
        } else {
            "trust_store names a trust store by its id; add the certificates under Trust stores".into()
        };
        o.err(entity, id, Some("trust_store"), "unknown_trust_store", message);
    }
}

/// Each trust store's certificates (`config::trust`): `CERTIFICATE` blocks only, each a root
/// rustls accepts, within the bounds an edge reads; a warning for one that has expired or expires
/// within 30 days.
fn trust_store_rules(m: &Model, o: &mut Out) {
    let e = "trust_store";
    let now = crate::util::now().as_second();
    for (id, t) in &m.trust_stores {
        check_id(o, e, id);
        check_name(o, e, id, &t.name);
        match super::trust::check(&t.pem, t.mozilla_roots) {
            Err(why) => o.err(e, id, Some("pem"), "bad_trust_store", why),
            Ok(certs) => {
                let soon = now.saturating_add(super::trust::EXPIRY_WARNING_DAYS * 86_400);
                for (i, c) in certs.iter().enumerate() {
                    if c.not_after <= now {
                        o.warn(
                            e,
                            id,
                            Some("pem"),
                            "certificate_expired",
                            format!(
                                "certificate {} ({}) expired on {}: replace it (servers it vouches for are still accepted while their own certificates are valid)",
                                i + 1,
                                c.summary.subject,
                                c.summary.not_after
                            ),
                        );
                    } else if c.not_after <= soon {
                        o.warn(
                            e,
                            id,
                            Some("pem"),
                            "certificate_expiring",
                            format!(
                                "certificate {} ({}) expires on {}: add its replacement before then",
                                i + 1,
                                c.summary.subject,
                                c.summary.not_after
                            ),
                        );
                    }
                }
            }
        }
    }
}

fn proxy_rules(m: &Model, o: &mut Out) {
    for (id, p) in &m.proxies {
        check_id(o, "proxy", id);
        check_name(o, "proxy", id, &p.name);
        let ip = crate::net::canonical_ip(p.address.ip());
        if p.address.port() == 0
            || picket_api::is_unspecified(ip)
            || ip.is_multicast()
            || ip == std::net::Ipv4Addr::BROADCAST
        {
            o.err(
                "proxy",
                id,
                Some("address"),
                "bad_address",
                "Use a unicast proxy IP and a nonzero TCP port.".into(),
            );
        }
        if let Some(name) = &p.tls_server_name
            && (p.protocol != ProxyProtocol::Https || !picket_download::client::valid_tls_name(name))
        {
            o.err(
                "proxy",
                id,
                Some("tls_server_name"),
                "bad_tls_server_name",
                "Enter a DNS certificate name for an HTTPS proxy, or omit the name.".into(),
            );
        }
        if let Some(auth) = &p.authentication {
            check_proxy_auth(m, o, id, p.protocol, auth);
        }
        // Only an HTTPS proxy presents a certificate of its own (decision record 0220).
        if let Some(ts) = &p.trust_store {
            trust_store_ref(m, o, "proxy", id, ts);
            if p.protocol != ProxyProtocol::Https {
                o.err(
                    "proxy",
                    id,
                    Some("trust_store"),
                    "trust_store_not_https",
                    "only an HTTPS proxy has a certificate of its own to check: remove the trust store, or make it an HTTPS proxy".into(),
                );
            }
        }
    }
    for (id, p) in &m.feed_providers {
        if p.proxy
            .as_ref()
            .is_some_and(|route| !m.proxies.contains_key(route))
        {
            o.err(
                "feed_provider",
                id,
                Some("proxy"),
                "unknown_proxy",
                "The selected proxy does not exist.".into(),
            );
        }
    }
}

fn check_proxy_auth(m: &Model, o: &mut Out, id: &str, protocol: ProxyProtocol, auth: &ProxyAuth) {
    if let ProxyAuth::PlainUsername { username, .. } = auth {
        let error = if !(1..=255).contains(&username.len()) {
            Some("A proxy username must contain 1–255 UTF-8 bytes.")
        } else if protocol != ProxyProtocol::Socks5
            && (username.contains(':') || username.chars().any(char::is_control))
        {
            Some("Basic proxy authentication forbids colons and control characters in the username.")
        } else {
            None
        };
        if let Some(message) = error {
            o.err(
                "proxy",
                id,
                Some("authentication.username"),
                "bad_username",
                message.into(),
            );
        }
    }
    for (field, name) in auth.secret_fields() {
        if !m.secrets.get(name).is_some_and(|secret| secret.has_value) {
            o.warn(
                "proxy", id, Some(field), "secret_missing",
                format!("Proxy secret {name:?} has no local value. A secret source must supply it before the proxy can be used."),
            );
        }
    }
}

fn group_rules(m: &Model, o: &mut Out) {
    let e = "upstream_group";
    for (id, g) in &m.upstream_groups {
        check_id(o, e, id);
        reserved_sep(o, e, id);
        check_name(o, e, id, &g.name);
        owned_rules(m, o, id, g);
        if g.upstreams.is_empty() {
            o.err(
                e,
                id,
                Some("upstreams"),
                "empty_group",
                "a group needs at least one upstream".into(),
            );
        }
        check_edge_len(
            o,
            e,
            id,
            "upstreams",
            g.upstreams.len(),
            edge_limits::GROUP_UPSTREAMS,
        );
        for d in dupes(&g.upstreams) {
            o.err(
                e,
                id,
                Some("upstreams"),
                "duplicate",
                format!("upstream {d:?} is listed twice"),
            );
        }
        let mut plain = false;
        let mut encrypted = false;
        for u in &g.upstreams {
            match m.upstreams.get(u) {
                None => o.err(
                    e,
                    id,
                    Some("upstreams"),
                    "unknown_upstream",
                    format!("no upstream {u:?}"),
                ),
                Some(def) if def.protocol.is_encrypted() => encrypted = true,
                Some(_) => plain = true,
            }
        }
        // core.md §2: a plain group keeps the client's DO, so mixing is refused.
        if plain && encrypted {
            o.err(
                e,
                id,
                Some("upstreams"),
                "mixed_group",
                "a group's upstreams must be all plain (udp, tcp) or all encrypted (DoT, DoH)".into(),
            );
        }
    }
}

/// A group's preset members (#12, `net_live`): ids that fit, slots it excludes that its preset
/// has, and upstreams of its own that aren't another group's members.
fn owned_rules(m: &Model, o: &mut Out, id: &str, g: &UpstreamGroupDef) {
    let e = "upstream_group";
    let preset = match super::net_live::preset_layer(super::net_live::Kind::Group, g.preset.as_ref()) {
        Ok(p) => p,
        Err(why) => {
            // Refused on the group's own save (`preset_issues`); here it keeps its last members.
            o.warn(
                e,
                id,
                Some("preset"),
                "bad_preset",
                format!("{why}; the group keeps the members it last had"),
            );
            None
        }
    };
    if let Some(p) = &preset {
        if id.len() > super::presets::MAX_PRESET_GROUP_ID {
            o.err(
                e,
                id,
                Some("id"),
                "bad_id",
                format!(
                    "a group that names a preset has an id of at most {} characters (its members' ids are <group>--<slot>)",
                    super::presets::MAX_PRESET_GROUP_ID
                ),
            );
        }
        for x in &g.exclude {
            if !p.members.iter().any(|mb| &mb.slot == x) {
                o.warn(
                    e,
                    id,
                    Some("exclude"),
                    "unknown_slot",
                    format!(
                        "preset {:?} has no member {x:?} (this release may have removed it)",
                        p.id
                    ),
                );
            }
        }
    }
    for u in g.upstreams.iter().filter(|u| !g.members.contains(*u)) {
        if let Some(owner) = m.upstreams.get(u).and_then(|d| d.owner.as_deref()) {
            o.err(
                e,
                id,
                Some("upstreams"),
                "owned_member",
                format!(
                    "upstream {u:?} is a member of group {owner:?}'s preset: name that group where it's used, or add an upstream of your own from the same preset"
                ),
            );
        }
    }
}

/// Every edge gets the upstreams of every group its profiles and their forward zones use
/// ([`crate::edges::render::edge_groups`]): no more than one edge runs (#172).
fn edge_upstream_rules(m: &Model, o: &mut Out) {
    let groups = crate::edges::render::edge_groups(m);
    let upstreams: BTreeSet<&str> = groups
        .iter()
        .filter_map(|g| m.upstream_groups.get(g))
        .flat_map(|g| g.upstreams.iter())
        .filter(|u| m.upstreams.contains_key(*u))
        .map(String::as_str)
        .collect();
    if upstreams.len() > edge_limits::UPSTREAMS {
        o.err(
            "upstream_group",
            "",
            Some("upstreams"),
            "too_many_upstreams",
            format!(
                "the profiles' upstream groups and forward zones use more than {} upstreams, the most an edge runs",
                edge_limits::UPSTREAMS
            ),
        );
    }
}

/// Room left in an edge's config bounds, at save time, for what only exists when core publishes
/// it (core's addresses). Requests, the release offer and the envelope travel beside the config,
/// in its manifest and envelope (decision record 0131), and the manifest is bounded alike when
/// it is rendered. What still passes the bounds then is held back by the publisher
/// ([`crate::edges::render::RenderError::TooLarge`]).
pub const EDGE_OBJECT_ROOM_BYTES: u64 = 256 << 10;
pub const EDGE_OBJECT_ROOM_VALUES: usize = 2_048;

/// Each edge's config object, rendered from the model alone with a head for every bundle and
/// verdict set it names ([`crate::edges::render::EdgeState::of_model`]), within what an edge
/// accepts ([`edge_limits::check_object`]) with room for what is added when core publishes it.
fn edge_object_rules<'a>(m: &Model, edges: impl IntoIterator<Item = &'a str>, o: &mut Out) {
    let mut edges = edges.into_iter().peekable();
    if edges.peek().is_none() {
        return;
    }
    let state = crate::edges::render::EdgeState::of_model(m);
    for id in edges {
        let rendered = crate::edges::render(m, id, &state);
        // The secrets its config references, each in its envelope (decision record 0131): an
        // edge opens one of at most `MAX_SECRETS`.
        let secrets = rendered.as_ref().map_or(0, |r| {
            r.secrets.len() + r.missing_secrets.len() + r.unavailable_secrets.len()
        });
        if secrets > picket_api::envelope::MAX_SECRETS {
            o.err(
                "edge",
                id,
                None,
                "too_many_secrets",
                format!(
                    "this edge's lookup providers reference {secrets} secrets, more than the {} an edge accepts: detach providers from its profiles, or have them share secrets",
                    picket_api::envelope::MAX_SECRETS
                ),
            );
        }
        let fits = match rendered {
            Ok(r) => edge_limits::check_object_within(
                &r.config_bytes,
                edge_limits::CONFIG_BYTES - EDGE_OBJECT_ROOM_BYTES,
                edge_limits::CONFIG_VALUES - EDGE_OBJECT_ROOM_VALUES,
            )
            .is_ok(),
            Err(crate::edges::render::RenderError::TooLarge { .. }) => false,
            Err(_) => true,
        };
        if !fits {
            o.err(
                "edge",
                id,
                None,
                "config_too_large",
                format!(
                    "this edge's configuration would be larger than an edge accepts ({} MiB, {} values, less room for core's addresses): remove clients, addresses, tags or listeners",
                    edge_limits::CONFIG_BYTES >> 20,
                    edge_limits::CONFIG_VALUES
                ),
            );
        }
    }
}

fn zone_rules(m: &Model, o: &mut Out) {
    let e = "forward_zone";
    for (id, z) in &m.forward_zones {
        check_id(o, e, id);
        let name = z.zone.trim_end_matches('.').to_ascii_lowercase();
        if !is_zone_name(&name) || name != z.zone {
            o.err(
                e,
                id,
                Some("zone"),
                "bad_zone",
                format!("{:?} is not a lowercase zone name without a trailing dot", z.zone),
            );
        }
        if !m.upstream_groups.contains_key(&z.group) {
            o.err(
                e,
                id,
                Some("group"),
                "unknown_group",
                format!("no upstream group {:?}", z.group),
            );
        }
    }
}

/// The most `files` and `exclude` entries a provider may have.
const MAX_FILE_ENTRIES: usize = 256;

/// `https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>` (feed-scheduling.md §7):
/// the region, account and queue.
pub fn parse_queue_url(url: &str) -> Option<(String, String, String)> {
    let rest = url.strip_prefix("https://sqs.")?;
    let (region, rest) = rest.split_once(".amazonaws.com/")?;
    let (account, queue) = rest.split_once('/')?;
    let region_ok = !region.is_empty()
        && region.len() <= 32
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let account_ok = account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
    // SQS queue names: 1–80 of a-z, A-Z, 0-9, - and _ (`.fifo` suffix for FIFO queues).
    let name = queue.strip_suffix(".fifo").unwrap_or(queue);
    let queue_ok = !name.is_empty()
        && queue.len() <= 80
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (region_ok && account_ok && queue_ok)
        .then(|| (region.to_string(), account.to_string(), queue.to_string()))
}

fn feed_provider_rules(m: &Model, o: &mut Out) {
    let e = "feed_provider";
    let reg = &m.modules.downloads;
    let mut queues: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    // Every provider's location once, for the overlap warnings below.
    let overlaps = crate::feeds::select::Overlaps::new(m);
    for (id, p) in &m.feed_providers {
        check_id(o, e, id);
        check_name(o, e, id, &p.name);
        let module = reg.get(&p.module);
        if module.is_none() {
            o.err(
                e,
                id,
                Some("module"),
                "unknown_module",
                format!(
                    "{:?} is not a download module ({})",
                    p.module,
                    reg.ids().collect::<Vec<_>>().join(", ")
                ),
            );
        }
        if !p.config.is_object() || p.config.to_string().len() > 64 * 1024 {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                "config must be a JSON object (≤ 64 KiB)".into(),
            );
        }
        literal_credential_rule(o, e, id, "config", &p.config);
        // The feed preset it inherits from (#70): one this release ships, of its module.
        if module.is_some()
            && let Err(why) = super::feed_live::preset_layer(&p.module, p.preset.as_ref())
        {
            o.err(e, id, Some("preset"), "bad_preset", why);
        }
        if let Some(ts) = &p.trust_store {
            trust_store_ref(m, o, e, id, ts);
        }
        for name in p.secret_refs() {
            match m.secrets.get(&name) {
                Some(sm) if sm.has_value => {}
                _ => o.warn(
                    e,
                    id,
                    Some("config"),
                    "secret_missing",
                    format!("secret {name:?} has no value yet"),
                ),
            }
        }
        // The module's own check of its Config (providers.md §1–§3).
        if let Some(md) = &module
            && p.config.is_object()
            && let Err(msg) = md.normalize_config(&p.config)
        {
            o.err(e, id, Some("config"), "bad_config", msg);
        }
        // Triggers (feed-scheduling.md).
        let min_interval = p.trigger.min_interval();
        if min_interval.as_secs() < 60 || min_interval.as_secs() > 7 * 86_400 {
            o.err(
                e,
                id,
                Some("trigger.min_interval"),
                "range",
                "min_interval must be 1m–7d".into(),
            );
        }
        match &p.trigger {
            Trigger::Dynamic { .. } => {}
            Trigger::Cron { cron, jitter, .. } => {
                // With the parser's reason (picket_lookup::cron's module docs: a name outside
                // its field says which).
                let max = picket_lookup::selftest::MAX_CRON;
                let refusal = if cron.len() > max {
                    Some(format!("the cron expression is over {max} bytes"))
                } else {
                    picket_lookup::cron::parse(cron)
                        .err()
                        .map(|why| format!("{cron:?} is not a cron expression: {why}"))
                };
                if let Some(refusal) = refusal {
                    o.err(e, id, Some("trigger.cron"), "bad_cron", refusal);
                }
                if jitter.as_secs() > 86_400 {
                    o.err(
                        e,
                        id,
                        Some("trigger.jitter"),
                        "range",
                        "jitter must be ≤ 1d".into(),
                    );
                }
            }
            Trigger::Sqs {
                queue_url,
                access_key_id,
                secret_access_key,
                backstop,
                ..
            } => {
                if parse_queue_url(queue_url).is_none() {
                    o.err(
                        e,
                        id,
                        Some("trigger.queue_url"),
                        "bad_queue_url",
                        "queue_url must be https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>".into(),
                    );
                } else {
                    queues.entry(queue_url.as_str()).or_default().push(id.as_str());
                }
                // The access key id identifies the key and may be typed; a value holding a
                // reference is that one reference.
                let literal_id = !access_key_id.contains("${")
                    && (16..=128).contains(&access_key_id.len())
                    && access_key_id.bytes().all(|b| b.is_ascii_alphanumeric());
                if !literal_id && !crate::modules::download::is_secret_ref(access_key_id) {
                    o.err(
                        e,
                        id,
                        Some("trigger.access_key_id"),
                        "bad_access_key_id",
                        "trigger.access_key_id is an access key id (16 to 128 letters and digits) or a ${secret:name} reference".into(),
                    );
                }
                if !crate::modules::download::is_secret_ref(secret_access_key) {
                    o.err(
                        e,
                        id,
                        Some("trigger.secret_access_key"),
                        "secret_required",
                        "trigger.secret_access_key takes a ${secret:name} reference".into(),
                    );
                }
                if backstop.as_secs() < 60 || backstop.as_secs() > 7 * 86_400 {
                    o.err(
                        e,
                        id,
                        Some("trigger.backstop"),
                        "range",
                        "backstop must be 1m–7d".into(),
                    );
                }
            }
        }
        // `files` and `exclude` (feeds.md §1).
        if p.files.len() > MAX_FILE_ENTRIES || p.exclude.len() > MAX_FILE_ENTRIES {
            o.err(
                e,
                id,
                Some("files"),
                "too_many",
                format!("at most {MAX_FILE_ENTRIES} files and exclude entries"),
            );
        }
        // Auto-detected sources start as their historic single file. Explicit
        // archive sources and sources with a confirmed listing allow member selection.
        let fixed = module.as_ref().and_then(|md| md.fixed_file_for(&p.config));
        let lists = module.as_ref().is_some_and(|md| md.can_list(&p.config))
            && (fixed.is_none() || m.listed_providers.contains(id));
        let mut seen = HashSet::new();
        for (i, f) in p.files.iter().enumerate() {
            let field = format!("files[{i}]");
            if !seen.insert(f.pattern.as_str()) {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "duplicate",
                    format!("{:?} is listed twice", f.pattern),
                );
            }
            if !lists && crate::modules::download::glob::is_glob(&f.pattern) {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "glob_needs_listing",
                    format!("{} doesn't list files: files takes paths, not globs", p.module),
                );
            }
            // No file name is empty or blank, whatever the module (alphamountain_threat_1000's and
            // http's one file have names too).
            if f.pattern.trim().is_empty() {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "empty_file",
                    "a files entry can't be empty or only spaces: name a file (or, for a module that lists files, a glob)"
                        .into(),
                );
            } else if !lists
                && let Some(file) = fixed
                && file != f.pattern
            {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "bad_file",
                    format!("this provider has one file, {file:?}"),
                );
            } else if let Some(md) = &module
                && let Err(msg) = md.check_file(&p.config, &f.pattern, true)
            {
                o.err(e, id, Some(&field), "bad_file", msg);
            }
            if let Err(msg) = crate::feeds::select::check_template(f.feed.as_ref()) {
                o.err(e, id, Some(&format!("{field}.feed")), "bad_feed", msg);
            }
            // providers.md §3: a module may write its files in some formats only
            // (`alphamountain_threat_1000`: plain). A missing or unknown format is `bad_feed`.
            if let Some(md) = &module
                && let Some(fmt) = f
                    .feed
                    .as_ref()
                    .and_then(|t| t.get("format"))
                    .and_then(|v| serde_json::from_value::<FeedFormat>(v.clone()).ok())
                && !md.formats().contains(&fmt)
            {
                o.err(
                    e,
                    id,
                    Some(&format!("{field}.feed.format")),
                    "format_not_supported",
                    unsupported_format(&p.module, md.formats()),
                );
            }
            // A file is a name: secrets go in the config (headers), never in a file (an http
            // URL's query is config, checked as such).
            if f.pattern.contains("${") {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "bad_file",
                    "a file can't reference a secret; put it in a header".into(),
                );
            }
            // The warn bundles a new feed would name must be warn bundles (feeds.md §1).
            if let Some(ws) = f
                .feed
                .as_ref()
                .and_then(|t| t.get("safety_check_against"))
                .and_then(|w| w.as_array())
            {
                for w in ws.iter().filter_map(|w| w.as_str()) {
                    if m.bundles
                        .get(w)
                        .is_none_or(|b| b.purpose != BundlePurpose::Reference)
                    {
                        o.err(
                            e,
                            id,
                            Some(&format!("{field}.feed.safety_check_against")),
                            "safety_check_against_not_warn",
                            format!("{w:?} isn't a warn bundle"),
                        );
                    }
                }
            }
        }
        for (i, x) in p.exclude.iter().enumerate() {
            if let Err(msg) = crate::modules::download::glob::check(x) {
                o.err(e, id, Some(&format!("exclude[{i}]")), "bad_glob", msg);
            }
        }
        // providers.md §2: overlapping providers save with a warning naming the other.
        let others = overlaps.of(p);
        if !others.is_empty() {
            let what = if module
                .as_ref()
                .is_some_and(|md| md.fixed_file_for(&p.config).is_some())
            {
                "has the same URL"
            } else {
                "covers the same files"
            };
            o.warn(
                e,
                id,
                Some("config"),
                "overlap",
                format!(
                    "feed provider {} {what}; their feeds stay separate, each downloaded on its own",
                    others.join(", ")
                ),
            );
        }
        // feeds.md §1: the feed of a provider of one fixed file (http, alphaMountain) takes the
        // provider's id, so another feed can't have it while that feed is still to be added.
        if let Some(md) = &module
            && let Some(file) = md.fixed_file_for(&p.config)
            && crate::feeds::select::selects(p, md.as_ref(), file).is_some()
            && !m
                .feeds
                .values()
                .any(|f| f.provider.as_deref() == Some(p.id.as_str()))
            && let Some(other) = m.feeds.get(&p.id)
        {
            o.err(
                e,
                id,
                Some("id"),
                "id_taken",
                format!(
                    "feed {:?} exists and isn't this provider's: a {} provider's feed takes the provider's id; pick another id, or delete that feed",
                    other.id, p.module
                ),
            );
        }
    }
    // feed-scheduling.md §7: one provider per queue (consumers take each other's messages).
    for (url, ids) in queues {
        if ids.len() > 1 {
            for id in &ids {
                let others: Vec<&str> = ids.iter().copied().filter(|x| x != id).collect();
                o.err(
                    e,
                    id,
                    Some("trigger.queue_url"),
                    "queue_shared",
                    format!(
                        "feed provider {} already reads {url}; each SQS queue may have one feed provider",
                        others.join(", ")
                    ),
                );
            }
        }
    }
}

/// The rules on a feed's parsing settings and update gates alone (#70: what a release's new
/// defaults could break in a feed that sets some of them itself).
fn feed_setting_rules(o: &mut Out, id: &str, f: &FeedDef) {
    let e = "feed";
    if f.format_options.domains_as.is_some() && f.format != FeedFormat::Plain {
        o.err(
            e,
            id,
            Some("format_options.domains_as"),
            "plain_only",
            "domains_as applies to the plain format only".into(),
        );
    }
    for (field, spec) in [
        ("modes.dns", &f.modes.dns),
        ("modes.ip", &f.modes.ip),
        ("modes.browser", &f.modes.browser),
    ] {
        if let Some(x) = spec.expire_after {
            if spec.mode != Mode::Aggregate {
                o.err(
                    e,
                    id,
                    Some(field),
                    "expire_needs_aggregate",
                    "expire_after applies to aggregate mode only".into(),
                );
            }
            if x.as_secs() < 3600 || x.as_secs() > 366 * 86_400 {
                o.err(e, id, Some(field), "range", "expire_after must be 1h–366d".into());
            }
        }
    }
    let s = &f.update_gates;
    let ratio_ok = |r: f64| r.is_finite() && (0.0..=1.0).contains(&r);
    if !ratio_ok(s.max_change_ratio) || !ratio_ok(s.max_parse_error_ratio) {
        o.err(
            e,
            id,
            Some("update_gates"),
            "range",
            "ratios must be between 0 and 1".into(),
        );
    }
    if s.reject_drop_ratio.is_some_and(|r| !ratio_ok(r) || r <= 0.0) {
        o.err(
            e,
            id,
            Some("update_gates.reject_drop_ratio"),
            "range",
            "reject_drop_ratio must be above 0 and at most 1".into(),
        );
    }
    if let (Some(a), Some(b)) = (s.min_entries, s.max_entries)
        && a > b
    {
        o.err(
            e,
            id,
            Some("update_gates"),
            "range",
            "min_entries must be ≤ max_entries".into(),
        );
    }
    if s.confirm_after.as_secs() > 7 * 86_400 {
        o.err(
            e,
            id,
            Some("update_gates.confirm_after"),
            "range",
            "confirm_after must be ≤ 7d".into(),
        );
    }
}

/// The errors of a feed's parsing settings and update gates alone (see [`feed_setting_rules`]).
pub fn feed_setting_issues(f: &FeedDef) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    feed_setting_rules(&mut o, &f.id, f);
    o.0.into_iter()
        .filter(|i| i.severity == Severity::Error)
        .collect()
}

fn feed_rules(m: &Model, o: &mut Out) {
    let e = "feed";
    let reg = &m.modules.downloads;
    let mut files: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
    for (id, f) in &m.feeds {
        check_id(o, e, id);
        check_name(o, e, id, &f.name);
        match (&f.provider, &f.file) {
            (None, None) => {}
            (Some(_), Some(file)) if file.trim().is_empty() => o.err(
                e,
                id,
                Some("file"),
                "empty_file",
                "a provider feed's file can't be empty or only spaces: name the file it reads".into(),
            ),
            (Some(p), Some(file)) => {
                files
                    .entry((p.as_str(), file.as_str()))
                    .or_default()
                    .push(id.as_str());
                match m.feed_providers.get(p) {
                    None => o.err(
                        e,
                        id,
                        Some("provider"),
                        "unknown_provider",
                        format!("no feed provider {p:?}"),
                    ),
                    Some(pd) => {
                        if let Some(md) = reg.get(&pd.module) {
                            if let Err(msg) = md.check_file(&pd.config, file, false) {
                                o.err(e, id, Some("file"), "bad_file", msg);
                            }
                            // providers.md §3: a module may write its files in some formats
                            // only (`alphamountain_threat_1000`: plain).
                            if !md.formats().contains(&f.format) {
                                o.err(
                                    e,
                                    id,
                                    Some("format"),
                                    "format_not_supported",
                                    unsupported_format(&pd.module, md.formats()),
                                );
                            }
                        }
                    }
                }
            }
            _ => o.err(
                e,
                id,
                Some("file"),
                "provider_and_file",
                "a provider feed has both provider and file; a manual feed neither".into(),
            ),
        }
        if f.system && !f.is_manual() {
            o.err(
                e,
                id,
                Some("provider"),
                "system_feed_manual",
                "system feeds stay manual feeds".into(),
            );
        }
        feed_setting_rules(o, id, f);
        // feeds.md §1: safety_check_against names only warn bundles.
        for w in f.effective_safety_check_against() {
            match m.bundles.get(&w) {
                Some(b) if b.purpose == BundlePurpose::Reference => {}
                Some(b) => o.err(
                    e,
                    id,
                    Some("safety_check_against"),
                    "safety_check_against_not_warn",
                    format!(
                        "{w:?} is a {} bundle; safety_check_against names only warn bundles",
                        b.purpose.as_str()
                    ),
                ),
                None => o.err(
                    e,
                    id,
                    Some("safety_check_against"),
                    "unknown_bundle",
                    format!("no bundle {w:?}"),
                ),
            }
        }
    }
    // providers.md §2: two feeds of one provider can't name the same file.
    for ((p, file), ids) in files {
        if ids.len() > 1 {
            for id in &ids {
                o.err(
                    e,
                    id,
                    Some("file"),
                    "duplicate_file",
                    format!(
                        "feeds {} of provider {p:?} name the same file {file:?}",
                        ids.join(", ")
                    ),
                );
            }
        }
    }
}

fn bundle_rules(m: &Model, o: &mut Out) {
    let e = "bundle";
    for (id, b) in &m.bundles {
        check_id(o, e, id);
        check_name(o, e, id, &b.name);
        if b.max_shard_keys > 100_000_000 {
            o.err(
                e,
                id,
                Some("max_shard_keys"),
                "range",
                "max_shard_keys must be ≤ 100000000".into(),
            );
        }
        check_len(o, e, id, "feeds", &b.feeds);
        let mut seen = HashSet::new();
        for bf in &b.feeds {
            if !seen.insert(&bf.feed) {
                o.err(
                    e,
                    id,
                    Some("feeds"),
                    "duplicate",
                    format!("feed {:?} is listed twice", bf.feed),
                );
            }
            if !m.feeds.contains_key(&bf.feed) {
                o.err(
                    e,
                    id,
                    Some("feeds"),
                    "unknown_feed",
                    format!("no feed {:?}", bf.feed),
                );
            }
            if let Some(rt) = &bf.rule_types {
                if rt.is_empty() {
                    o.err(
                        e,
                        id,
                        Some("feeds.rule_types"),
                        "empty",
                        "rule_types can't be empty; leave it out for every type".into(),
                    );
                }
                if rt.iter().collect::<BTreeSet<_>>().len() != rt.len() {
                    o.err(
                        e,
                        id,
                        Some("feeds.rule_types"),
                        "duplicate",
                        format!("feed {:?}: a rule type is listed twice", bf.feed),
                    );
                }
                if b.purpose == BundlePurpose::LookupScope && rt.iter().any(|t| *t != RuleType::Dns) {
                    o.warn(
                        e,
                        id,
                        Some("feeds.rule_types"),
                        "scope_dns_only",
                        "only dns rules count in a scope bundle".into(),
                    );
                }
            }
            // bundles.md §1: tier and hot_max_mib only on block bundles.
            if bf.tier.is_some() && b.purpose != BundlePurpose::Block {
                o.err(
                    e,
                    id,
                    Some("feeds.tier"),
                    "tier_not_block",
                    "tier applies to block bundles only".into(),
                );
            }
        }
        if let Some(h) = b.hot_max_mib {
            if b.purpose != BundlePurpose::Block {
                o.err(
                    e,
                    id,
                    Some("hot_max_mib"),
                    "tier_not_block",
                    "hot_max_mib applies to block bundles only".into(),
                );
            }
            if h == 0 || h > 65_536 {
                o.err(
                    e,
                    id,
                    Some("hot_max_mib"),
                    "range",
                    "hot_max_mib must be 1–65536".into(),
                );
            }
        }
        if let Some(want) = system::system_bundle_action(id)
            && b.purpose != want
        {
            o.err(
                e,
                id,
                Some("purpose"),
                "system_action",
                format!("system bundle {id:?} stays a {} bundle", want.as_str()),
            );
        }
    }
}

fn provider_rules(m: &Model, o: &mut Out) {
    let e = "lookup_provider";
    for (id, p) in &m.lookup_providers {
        check_id(o, e, id);
        check_name(o, e, id, &p.name);
        let registry = &m.modules.lookups;
        let known = registry.contains(&p.module);
        if !known {
            o.err(
                e,
                id,
                Some("module"),
                "unknown_module",
                format!(
                    "{:?} is not a lookup module ({})",
                    p.module,
                    registry.ids().collect::<Vec<_>>().join(", ")
                ),
            );
        }
        if !p.config.is_object() || p.config.to_string().len() > 64 * 1024 {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                "config must be a JSON object (≤ 64 KiB)".into(),
            );
        }
        provider_credential_rules(o, id, p);
        if let Some(ts) = &p.trust_store {
            trust_store_ref(m, o, e, id, ts);
            if p.module == picket_lookup::modules::dns::ID {
                o.err(
                    e,
                    id,
                    Some("trust_store"),
                    "trust_store_dns",
                    "a dns provider makes no HTTPS request: its servers carry their own trust (an upstream's trust store, or an inline server's)".into(),
                );
            }
        }
        // The preset it inherits from (#12): one this release builds from its parameters.
        if known && let Err(why) = super::live::preset_layer(&m.modules, &p.module, p.preset.as_ref()) {
            o.err(e, id, Some("preset"), "bad_preset", why);
        }
        // A `dns` provider's config as stored, before a group is resolved: every key known at any
        // depth (a misspelt server setting, or anything beside `group` in a group reference, is
        // refused rather than ignored).
        if p.module == picket_lookup::modules::dns::ID
            && p.config.is_object()
            && let Err(err) = serde_json::from_value::<picket_lookup::modules::dns::RawConfig>(
                picket_lookup::secrets::with_placeholders(&p.config).unwrap_or_else(|_| p.config.clone()),
            )
        {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                crate::util::sanitize_for_message(&err.to_string(), 400),
            );
        }
        // A `dns` provider's shared upstream group (#11): it exists, and its members can serve
        // as the provider's servers; the config is then checked as it runs, with them.
        let runs = match super::shared::lookup_group(p) {
            Some(g) if !m.upstream_groups.contains_key(g) => {
                o.err(
                    e,
                    id,
                    Some("config.servers.group"),
                    "unknown_upstream_group",
                    format!("servers names no upstream group {g:?}"),
                );
                None
            }
            Some(_) => match super::shared::runtime_lookup_config(m, p) {
                Ok(c) => Some(c),
                Err(why) => {
                    o.err(e, id, Some("config.servers.group"), "lookup_group", why);
                    None
                }
            },
            // A `dns` provider names a shared group (#11, #12): no servers of its own, and so
            // no plain DNS to public resolvers (groups only take those on private addresses).
            None if p.module == picket_lookup::modules::dns::ID => {
                o.err(
                    e,
                    id,
                    Some("config.servers"),
                    "servers_group_only",
                    "servers: choose an upstream group (a dns lookup provider asks a shared group's members; make one from the Quad9, NextDNS or Cloudflare preset, or of your own upstreams)".into(),
                );
                None
            }
            None => Some(p.config.clone()),
        };
        // The transport follows the group's members (`shared::runtime_lookup_config`).
        if p.module == picket_lookup::modules::dns::ID
            && p.stored
                .as_ref()
                .and_then(|s| s.get("config"))
                .is_some_and(|c| c.get("transport").is_some())
        {
            o.err(
                e,
                id,
                Some("config.transport"),
                "transport_from_group",
                "transport follows the upstream group's members: leave it out".into(),
            );
        }
        // The config against the module's `Config` (providers.md §1, §4): `${secret:name}`
        // references well formed, and the config parsing with placeholders in their place, so a
        // message never quotes a secret's value.
        if known
            && p.config.is_object()
            && let Some(runs) = &runs
            && let Err(err) = registry.validate_config(&p.module, runs)
        {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                crate::util::sanitize_for_message(&err.to_string(), 400),
            );
        }
        if !picket_api::ids::is_id64(&p.cache_generation) {
            o.err(
                e,
                id,
                Some("cache_generation"),
                "bad_generation",
                "cache_generation must be 16 hex characters".into(),
            );
        }
        let s = &p.settings;
        if !(1..=10_000).contains(&s.before_answer_timeout_ms)
            || !(1..=120_000).contains(&s.after_answer_timeout_ms)
        {
            o.err(
                e,
                id,
                Some("timeouts"),
                "range",
                "before_answer_timeout_ms 1–10000, after_answer_timeout_ms 1–120000".into(),
            );
        }
        if !(1..=50).contains(&s.after_answer_max_attempts) {
            o.err(
                e,
                id,
                Some("after_answer_max_attempts"),
                "range",
                "after_answer_max_attempts must be 1–50".into(),
            );
        }
        let ttl_cap = 30 * 86_400;
        let c = &s.cache;
        if [c.block_ttl_s, c.clean_ttl_s, c.unknown_ttl_s, c.error_ttl_s]
            .iter()
            .any(|t| *t > ttl_cap)
        {
            o.err(
                e,
                id,
                Some("cache"),
                "ttl_cap",
                "verdict TTLs are capped at 30 days".into(),
            );
        }
        if c.max_mib == 0 || c.max_mib > 1024 {
            o.err(
                e,
                id,
                Some("cache.max_mib"),
                "range",
                "cache.max_mib must be 1–1024".into(),
            );
        }
        let l = &s.limits;
        if l.max_inflight == 0 || l.rps == 0 || l.burst == 0 || l.max_inflight > 10_000 {
            o.err(
                e,
                id,
                Some("limits"),
                "range",
                "limits must be above 0 (max_inflight ≤ 10000)".into(),
            );
        }
        let b = &s.breaker;
        if b.failures == 0 || b.open_s == 0 || b.half_open == 0 {
            o.err(
                e,
                id,
                Some("breaker"),
                "range",
                "breaker settings must be above 0".into(),
            );
        }
        let r = &s.recheck;
        if r.after.len() > 16
            || r.after
                .iter()
                .any(|d| d.as_secs() == 0 || d.as_secs() > 30 * 86_400)
            || r.jitter.as_secs() > 86_400
        {
            o.err(
                e,
                id,
                Some("recheck"),
                "range",
                "recheck: at most 16 delays of 1s–30d, jitter ≤ 1d".into(),
            );
        }
        for q in &s.scope.qtypes {
            if q.is_empty()
                || q.len() > 10
                || !q.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                o.err(
                    e,
                    id,
                    Some("scope.qtypes"),
                    "bad_qtype",
                    format!("{q:?} is not a query type (e.g. A, AAAA, HTTPS)"),
                );
            }
        }
        scope_bundles(m, o, e, id, "scope.include_bundles", &s.scope.include_bundles);
        scope_bundles(m, o, e, id, "scope.exclude_bundles", &s.scope.exclude_bundles);
        for name in p.secret_refs() {
            match m.secrets.get(&name) {
                Some(sm) if sm.has_value => {}
                _ => o.warn(
                    e,
                    id,
                    Some("config"),
                    "secret_missing",
                    format!("secret {name:?} has no value yet"),
                ),
            }
        }
    }
}

fn secret_rules(m: &Model, o: &mut Out) {
    for name in m.secrets.keys() {
        if !is_slug(name) {
            o.err(
                "secret",
                name,
                Some("name"),
                "bad_id",
                format!("{name:?} is not a valid secret name (1–64 of a-z, 0-9, - and _)"),
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Registrable domains

pub use crate::psl::registrable_domain;

#[cfg(test)]
mod tests {
    use super::*;

    /// The export writes a feed provider's config twice, in its definition and in its intent
    /// (#70): a configuration whose export would pass the cap that way is refused.
    #[test]
    fn the_size_cap_counts_feed_intents() {
        let big = "x".repeat(usize::try_from(MAX_CONFIG_BYTES).unwrap() / 20 * 11);
        let mut m = Model::default();
        let config = serde_json::json!({"note": big});
        m.feed_providers.insert(
            "p".into(),
            FeedProviderDef {
                id: "p".into(),
                config: config.clone(),
                stored: Some(serde_json::json!({"config": config})),
                ..Default::default()
            },
        );
        let refused = |m: &Model| {
            let mut o = Out(Vec::new());
            size_rules(m, &mut o);
            o.0.iter().any(|i| i.code == "too_large")
        };
        assert!(refused(&m), "counted once it fits; twice it does not");
        m.feed_providers.get_mut("p").unwrap().stored = Some(serde_json::json!({}));
        assert!(!refused(&m));
    }

    #[test]
    fn registrable_domains_follow_the_full_list() {
        // Suffixes outside any short built-in list (core.md §9 groups alerts by them).
        assert_eq!(
            registrable_domain("a.shop.com.ng").as_deref(),
            Some("shop.com.ng")
        );
        assert_eq!(registrable_domain("x.y.gov.in").as_deref(), Some("y.gov.in"));
        assert_eq!(
            registrable_domain("blog.blogspot.com").as_deref(),
            Some("blog.blogspot.com")
        );
        // A public suffix has no registrable domain.
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("com"), None);
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("dns.quad9.net").unwrap(), "quad9.net");
        assert_eq!(registrable_domain("dns10.quad9.net").unwrap(), "quad9.net");
        assert_eq!(registrable_domain("one.one.one.one").unwrap(), "one.one");
        assert_eq!(
            registrable_domain("cloudflare-dns.com").unwrap(),
            "cloudflare-dns.com"
        );
        assert_eq!(registrable_domain("dns.example.co.uk").unwrap(), "example.co.uk");
        assert_eq!(registrable_domain("dns.google").unwrap(), "dns.google");
    }

    /// `update_gates.reject_drop_ratio` is null (off) or in (0, 1]: 0 would reject every run.
    #[test]
    fn reject_drop_ratio_range() {
        let mut m = Model::default();
        let issues = |m: &Model| {
            validate(m)
                .into_iter()
                .filter(|i| i.field.as_deref() == Some("update_gates.reject_drop_ratio"))
                .count()
        };
        for (v, refused) in [
            (None, false),
            (Some(0.99), false),
            (Some(1.0), false),
            (Some(0.0), true),
            (Some(-0.5), true),
            (Some(1.5), true),
            (Some(f64::NAN), true),
        ] {
            let mut feed = FeedDef {
                id: "f".into(),
                name: "f".into(),
                ..Default::default()
            };
            feed.update_gates.reject_drop_ratio = v;
            m.feeds.insert("f".into(), feed);
            assert_eq!(issues(&m), usize::from(refused), "{v:?}");
        }
    }

    /// `limits.max_rrset_records` is 0 (no limit) or up to picket-wire's section bound.
    #[test]
    fn max_rrset_records_range() {
        let mut m = Model::default();
        let issues = |m: &Model| {
            validate(m)
                .into_iter()
                .filter(|i| i.field.as_deref() == Some("limits") && i.message.contains("max_rrset_records"))
                .count()
        };
        for (v, refused) in [(0, false), (1, false), (256, false), (1024, false), (1025, true)] {
            let mut edge = EdgeDef {
                id: "e1".into(),
                name: "e1".into(),
                ..Default::default()
            };
            edge.settings.limits.max_rrset_records = v;
            m.edges.insert("e1".into(), edge);
            assert_eq!(issues(&m), usize::from(refused), "{v}");
        }
    }

    /// ER6 (edge.md §16 "Not an open resolver"): a listener on a wildcard address with no
    /// `interfaces` is refused at save time once it is assigned to an edge (the edge would refuse
    /// to open it); a specific address, `interfaces`, or no edge yet is fine.
    #[test]
    fn wildcard_listeners_on_edges_need_interfaces() {
        let mut m = Model::default();
        m.edges.insert(
            "e1".into(),
            EdgeDef {
                id: "e1".into(),
                name: "e1".into(),
                ..Default::default()
            },
        );
        let open = |m: &Model| {
            validate(m)
                .into_iter()
                .filter(|i| i.code == "open_wildcard")
                .map(|i| (i.id, i.severity, i.field))
                .collect::<Vec<_>>()
        };
        for (bind, interfaces, edges, refused) in [
            ("[::]:5335", vec![], vec!["e1"], true),
            ("0.0.0.0:53", vec![], vec!["e1"], true),
            ("[::ffff:0.0.0.0]:53", vec![], vec!["e1"], true),
            ("[::]:5335", vec!["br0"], vec!["e1"], false),
            ("192.168.1.1:53", vec![], vec!["e1"], false),
            ("[::]:5335", vec![], vec![], false),
        ] {
            m.listeners.insert(
                "l".into(),
                ListenerDef {
                    id: "l".into(),
                    name: "l".into(),
                    bind: bind.into(),
                    interfaces: interfaces.into_iter().map(String::from).collect(),
                    edges: edges.into_iter().map(String::from).collect(),
                    ..Default::default()
                },
            );
            let want = if refused {
                vec![("l".to_owned(), Severity::Error, Some("interfaces".to_owned()))]
            } else {
                vec![]
            };
            assert_eq!(open(&m), want, "{bind}");
        }
    }

    #[test]
    fn ids() {
        assert!(is_profile_id("kids"));
        assert!(is_profile_id("a-1"));
        assert!(!is_profile_id("kids-all"));
        assert!(!is_profile_id("Kids"));
        assert!(!is_profile_id("a_b"));
        assert!(!is_profile_id("-a"));
        assert!(is_slug("cf-dot"));
        assert!(!is_slug("Cf"));
        assert!(!is_slug(""));
        assert!(is_zone_name("_tcp.example"));
        assert!(is_zone_name("1.168.192.in-addr.arpa"));
    }
}
