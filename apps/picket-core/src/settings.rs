//! Settings (core.md §11) with their defaults, typed accessors and validation.
//!
//! Stored in `core.db` `settings(key, value_json)`, one row per setting key in [`KEYS`] (dotted
//! paths such as `web.port`, or whole objects such as `crosscheck`). A missing row means the
//! default. The UI API reads the whole nested [`Settings`] and writes a partial nested object;
//! `null` at a setting key resets it to its default.
//!
//! Cross-entity rules (`default_profile`, `dnssec.group`, `web.names` under `lanca.zones`,
//! the cross-check resolver's independence from the upstreams) are checked with the whole model
//! in `config::validate`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::{Context, Result, anyhow, bail};
use picket_api::DurationStr;
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::model::NetworkRef;

// Compiled-in release public keys (`release_keys`, core.md §11; build-and-test.md §1),
// populated at build time from `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE`.
include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// The compiled-in firmware minimums (`packaging/firmware.json`, see build.rs).
pub const FIRMWARE_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/firmware.json"));

/// Every stored setting key. A key is the dotted path of a field of [`Settings`].
pub const KEYS: &[&str] = &[
    "web.port",
    "web.tls",
    "web.cert_file",
    "web.key_file",
    "web.names",
    "web.addresses",
    "web.http_port",
    "web.allow_networks",
    "web.session_idle",
    "web.session_lifetime",
    "lists.allow_networks",
    "lists.profile_recheck_interval",
    "metrics.allow_networks",
    "edge_api.port",
    "lanca.zones",
    "retention.query_logs",
    "retention.metrics",
    "retention.bundle_versions",
    "retention.raw_downloads",
    "retention.raw_downloads_previous",
    "retention.feed_entries",
    "retention.feed_runs",
    "retention.feed_checks",
    "retention.lookup_blocks",
    "retention.dnssec_results",
    "retention.temp_allows",
    "retention.config_changes",
    "retention.edge_events",
    "retention.safety_findings",
    "resolver",
    "feeds.max_download_mib",
    "feeds.max_per_provider",
    "lookups.verdict_delta_s",
    "dnssec.audit.enabled",
    "dnssec.group",
    "dnssec.dedupe_window",
    "dnssec.max_per_minute",
    "crosscheck",
    "alerts.evidence_per_alert",
    "alerts.evidence_total_mib",
    "alerts.delays",
    "alerts.feed_stale_days",
    "edges.min_firmware",
    "default_profile",
];

/// Keys a plain settings patch may not change: `lanca.zones` stays with the LAN CA's root, so
/// only a rotation changes it, with the new root (core.md §11, `lanca::rotation`).
pub const READ_ONLY_KEYS: &[&str] = &["lanca.zones"];

/// All settings.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Settings {
    pub web: WebSettings,
    pub lists: ListsSettings,
    pub metrics: MetricsSettings,
    pub edge_api: EdgeApiSettings,
    pub lanca: LancaSettings,
    pub retention: RetentionSettings,
    /// Core's own resolver for feed, SQS and lookup-provider hostnames: `system` (the host's), or
    /// `{"group": "<id>"}`, a shared upstream group whose members are all DoT or DoH (README §3).
    pub resolver: Resolver,
    pub feeds: FeedsSettings,
    pub lookups: LookupsSettings,
    pub dnssec: DnssecSettings,
    pub crosscheck: Crosscheck,
    pub alerts: AlertsSettings,
    pub edges: EdgesSettings,
    /// The profile for clients no DoH path, DoT name or client entry assigns (edge.md §5).
    pub default_profile: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WebTls {
    /// A LAN-CA certificate for `web.names` and core's local and declared IPs in the LAN ranges.
    #[default]
    Managed,
    /// `web.cert_file` and `web.key_file`.
    File,
    /// Plain HTTP: credentials cross the network in clear.
    Off,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WebSettings {
    /// The web port (UI, UI API, lists, `/healthz`, `/metrics`).
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub port: u16,
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub tls: WebTls,
    /// PEM certificate chain for `web.tls = file`.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub cert_file: Option<String>,
    /// PEM private key for `web.tls = file`.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub key_file: Option<String>,
    /// Core's own names, under `lanca.zones`: the web certificate and the `Host` allowlist.
    pub names: Vec<String>,
    /// Additional reachable IP literals for the Host allowlist. RFC1918/ULA addresses also enter
    /// the managed certificate; other addresses need a file certificate or a configured DNS name
    /// for verified HTTPS. This does not change binding or client access.
    pub addresses: Vec<String>,
    /// Optional plain-HTTP port for `/lists/*` and the LAN CA root.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub http_port: Option<u16>,
    /// Networks that may reach the UI, the UI API and `/healthz`; everything else is refused.
    /// Their address ranges apply (MAC addresses don't). Default: everyone.
    pub allow_networks: Vec<NetworkRef>,
    /// A UI sign-in ends this long after the last request it made, from any open tab (the UI's
    /// live updates don't count): 5m to 7d. Applies at once, to current sessions too.
    pub session_idle: DurationStr,
    /// A UI sign-in ends this long after it began, however active: at least `web.session_idle`,
    /// at most 30d. Applies at once: a value shorter than this browser's session has lasted signs
    /// it out at its next request.
    pub session_lifetime: DurationStr,
}

impl Default for WebSettings {
    fn default() -> Self {
        Self {
            port: picket_api::edge_api::DEFAULT_WEB_PORT,
            tls: WebTls::Managed,
            cert_file: None,
            key_file: None,
            names: vec![],
            addresses: vec![],
            http_port: None,
            allow_networks: everyone(),
            session_idle: DurationStr::hours(1),
            session_lifetime: DurationStr::hours(12),
        }
    }
}

fn everyone() -> Vec<NetworkRef> {
    vec![NetworkRef::everyone()]
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ListsSettings {
    /// Networks that may fetch browser lists, the LAN CA root and the extension downloads. Their
    /// address ranges apply (MAC addresses don't). Default: everyone.
    pub allow_networks: Vec<NetworkRef>,
    /// The most often a DNS change rebuilds a profile's pruned browser list.
    pub profile_recheck_interval: DurationStr,
}

impl Default for ListsSettings {
    fn default() -> Self {
        Self {
            allow_networks: everyone(),
            profile_recheck_interval: DurationStr::minutes(30),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MetricsSettings {
    /// Networks that may read `GET /metrics`; none (the default) turns the export off. Their
    /// address ranges apply (MAC addresses don't).
    pub allow_networks: Vec<NetworkRef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeApiSettings {
    /// The edge API port (mTLS).
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub port: u16,
}

impl Default for EdgeApiSettings {
    fn default() -> Self {
        Self {
            port: picket_api::edge_api::DEFAULT_EDGE_PORT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LancaSettings {
    /// The DNS names the LAN CA may sign (core.md §11; default `home.arpa`), first set at `init`.
    /// Changing them rotates the LAN CA to a new root that every device must trust again: a
    /// `PUT settings` with other zones and `lanca.rotate_from` naming the current root
    /// (`lanca.fingerprint`). Nothing holds a rotation up: each edge re-issues from the new root,
    /// an offline one when it reconnects (`lanca.listeners` shows where each listener stands).
    pub zones: Vec<String>,
}

impl Default for LancaSettings {
    fn default() -> Self {
        Self {
            zones: vec!["home.arpa".into()],
        }
    }
}

/// Retention windows per data class (storage.md §4; default 72 h, feed checks 60 days).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RetentionSettings {
    /// Query logs, attribution and would-blocks; also published configs, tombstones and edge spools.
    pub query_logs: DurationStr,
    pub metrics: DurationStr,
    /// Bundle and verdict-set versions after the last edge stopped using them.
    pub bundle_versions: DurationStr,
    /// How long a feed's earlier downloads may be kept. The download its entries were last
    /// read from is always kept.
    pub raw_downloads: DurationStr,
    /// The most earlier downloads kept per feed (0 to 64), the newest first.
    #[schemars(range(max = 64))]
    pub raw_downloads_previous: u32,
    /// Feed entries a run removed: how long a moment in the past can still be explained.
    pub feed_entries: DurationStr,
    pub feed_runs: DurationStr,
    /// Feed checks and changes.
    pub feed_checks: DurationStr,
    pub lookup_blocks: DurationStr,
    pub dnssec_results: DurationStr,
    pub temp_allows: DurationStr,
    pub config_changes: DurationStr,
    pub edge_events: DurationStr,
    /// Resolved list safety findings and policy drops.
    pub safety_findings: DurationStr,
}

impl Default for RetentionSettings {
    fn default() -> Self {
        let d = DurationStr::hours(72);
        Self {
            query_logs: d,
            metrics: d,
            bundle_versions: d,
            raw_downloads: d,
            raw_downloads_previous: 2,
            feed_entries: d,
            feed_runs: d,
            feed_checks: DurationStr::days(60),
            lookup_blocks: d,
            dnssec_results: d,
            temp_allows: d,
            config_changes: d,
            edge_events: d,
            safety_findings: d,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ResolverName {
    /// The host's resolver.
    #[default]
    System,
}

pub use picket_download::client::resolver::{EncryptedProtocol, ResolverGroup, ResolverUpstream};

/// A shared upstream group by id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupRef {
    /// The upstream group's id.
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub group: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Resolver {
    Named(ResolverName),
    /// An upstream group whose members are all DoT or DoH: core asks them in the group's order
    /// (`failover`) or fastest first (`fastest`), skipping one that failed for 30 s.
    Group(GroupRef),
}

impl Resolver {
    /// The upstream group named, if any.
    pub fn group(&self) -> Option<&str> {
        match self {
            Self::Group(g) => Some(&g.group),
            Self::Named(_) => None,
        }
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::Named(ResolverName::System)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FeedsSettings {
    /// The download size cap, counted decoded.
    pub max_download_mib: u32,
    /// The most feeds one feed provider may have (feeds.md §1).
    pub max_per_provider: u32,
}

impl Default for FeedsSettings {
    fn default() -> Self {
        Self {
            max_download_mib: 256,
            max_per_provider: 50,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupsSettings {
    /// The verdict-set delta interval in seconds.
    pub verdict_delta_s: u32,
}

impl Default for LookupsSettings {
    fn default() -> Self {
        Self { verdict_delta_s: 300 }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DnssecSettings {
    pub audit: DnssecAudit,
    /// The upstream group the audit's chain and fallback queries go to, from core: all DoT or DoH
    /// members, asked in the group's order (#72). It sees every audited name unfiltered. By
    /// default the system `cloudflare` group.
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub group: String,
    pub dedupe_window: DurationStr,
    /// Network requests per minute (chain lookups and fallback queries).
    pub max_per_minute: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DnssecAudit {
    pub enabled: bool,
}

impl Default for DnssecAudit {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl Default for DnssecSettings {
    fn default() -> Self {
        Self {
            audit: DnssecAudit::default(),
            group: crate::config::system::CLOUDFLARE_GROUP.into(),
            dedupe_window: DurationStr::hours(24),
            max_per_minute: 120,
        }
    }
}

/// The cross-check of unsigned answers (core.md §8). Off by default: the resolver sees every
/// name checked.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Crosscheck {
    pub enabled: bool,
    /// The upstream group that answers the cross-check: all DoT or DoH members, asked in the
    /// group's order. Each member must be independent of every upstream that forwards queries
    /// (a profile's or a forward zone's group): another operator, IP and registrable TLS domain,
    /// and not one of them (core.md §8).
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub group: Option<String>,
    pub negative: bool,
    pub sinkhole: bool,
    pub dedupe_window: DurationStr,
    pub max_per_minute: u32,
}

impl Default for Crosscheck {
    fn default() -> Self {
        Self {
            enabled: false,
            group: None,
            negative: true,
            sinkhole: true,
            dedupe_window: DurationStr::hours(24),
            max_per_minute: 60,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AlertsSettings {
    pub evidence_per_alert: u32,
    pub evidence_total_mib: u32,
    /// Alert kind → how long its condition must hold before it fires (core.md §9), 0 (at once)
    /// to 7d; 0 never disables an alert. Only kinds that wait on a condition take one
    /// (`delay.applicable` in GET alert-kinds); a delay for any other kind is refused (422).
    /// Kinds not listed use core.md §9's defaults: `edge_offline` 5 min; `edge_upstream_down`,
    /// `edge_redirect_missing`, `edge_fw_layout_unknown` and `edge_fw_catch_all` 2 min;
    /// `edge_helper_unreachable` 1 min; `edge_ssd_unavailable` and `lanca_listener_other_root`
    /// 10 min; `edge_cold_unchecked` and `upstream_invalid_spike` 5 min; `feed_down`,
    /// `feed_provider_down`, `feed_provider_trigger_down` and `dnssec_unavailable` 60 min;
    /// `lookup_provider_down` 15 min; any other kind at once.
    // The defaults: alerts::delayed (a test checks the list above).
    pub delays: BTreeMap<String, DurationStr>,
    /// The days per false `feed_stale` alert its threshold allows (feed-scheduling.md §8).
    pub feed_stale_days: u32,
}

impl Default for AlertsSettings {
    fn default() -> Self {
        Self {
            evidence_per_alert: 1000,
            evidence_total_mib: 128,
            delays: BTreeMap::new(),
            feed_stale_days: 30,
        }
    }
}

impl AlertsSettings {
    /// The effective delay of `kind`: the stored one, else its default (`crate::alerts::kinds`:
    /// only a kind that waits for one can ask).
    pub fn threshold(&self, kind: crate::alerts::Delayed) -> std::time::Duration {
        self.delays
            .get(kind.kind())
            .map(|d| d.as_duration())
            .unwrap_or_else(|| std::time::Duration::from_secs(kind.default_s()))
    }

    /// Whether `kind` has a stored delay.
    pub fn overridden(&self, kind: &str) -> bool {
        self.delays.contains_key(kind)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FirmwareMin {
    /// The UniFi hardware target (e.g. `UCGF`).
    pub target: String,
    /// The minimum UniFi OS version.
    pub min: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgesSettings {
    /// Minimum UniFi OS version per target; a release or an admin raises it.
    pub min_firmware: Vec<FirmwareMin>,
}

impl Default for EdgesSettings {
    fn default() -> Self {
        Self {
            min_firmware: compiled_min_firmware(),
        }
    }
}

impl EdgesSettings {
    /// The minimum each target must run: the higher of the release's compiled-in minimum and
    /// the admin's (core.md §11: a release or an admin raises it, never lowers it). Targets in
    /// target order.
    pub fn effective_min_firmware(&self) -> Vec<FirmwareMin> {
        self.effective_min_firmware_with(&compiled_min_firmware())
    }

    /// [`Self::effective_min_firmware`] against a given compiled-in list (tests).
    pub fn effective_min_firmware_with(&self, compiled: &[FirmwareMin]) -> Vec<FirmwareMin> {
        let mut out: BTreeMap<String, (Vec<u64>, String)> = BTreeMap::new();
        for m in compiled.iter().chain(self.min_firmware.iter()) {
            let Some(v) = parse_firmware_version(&m.min) else {
                continue;
            };
            match out.get(&m.target) {
                Some((cur, _)) if *cur >= v => {}
                _ => {
                    out.insert(m.target.clone(), (v, m.min.clone()));
                }
            }
        }
        out.into_iter()
            .map(|(target, (_, min))| FirmwareMin { target, min })
            .collect()
    }
}

/// The compiled-in `packaging/firmware.json`.
#[expect(
    clippy::expect_used,
    reason = "build.rs fails the build unless firmware.json is a non-empty array of {target, min}"
)]
pub fn compiled_min_firmware() -> Vec<FirmwareMin> {
    serde_json::from_str(FIRMWARE_JSON).expect("build.rs validated firmware.json")
}

/// Compiled-in release keys (minisign public key lines), for display and verification.
pub fn release_keys() -> Vec<String> {
    RELEASE_KEYS.iter().map(|l| (*l).to_string()).collect()
}

// ---------------------------------------------------------------------------------------------
// Storage

/// Settings whose default is more open than what an admin may have set: who may reach the web
/// port, the lists and the metrics export, the resolver core asks (system DNS), and the group the
/// DNSSEC audit sends every audited name to (#72: Cloudflare's by default, where an admin may have
/// chosen a resolver of their own to keep those names). A stored row of one that can't be read
/// must never fall back to its default: [`unreadable_fail_closed`].
pub const FAIL_CLOSED: &[&str] = &[
    "web.allow_networks",
    "lists.allow_networks",
    "metrics.allow_networks",
    "resolver",
    "dnssec.group",
];

/// The [`FAIL_CLOSED`] settings whose stored row can't be read (not JSON, or not a value of its
/// type): the shared references refuse to load while any is, so the web guard answers 503 and
/// core's resolver builds no client rather than using the open default (decision record 0220).
pub fn unreadable_fail_closed(conn: &Connection) -> Result<Vec<String>> {
    let mut st = conn.prepare("SELECT key, value_json FROM settings")?;
    let rows = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let defaults = serde_json::to_value(Settings::default())?;
    let mut bad: Vec<String> = rows
        .into_iter()
        .filter(|(k, _)| FAIL_CLOSED.contains(&k.as_str()))
        .filter(|(k, value)| {
            let Ok(v) = serde_json::from_str::<Value>(value) else {
                return true;
            };
            let mut trial = defaults.clone();
            set_path(&mut trial, k, v);
            serde_json::from_value::<Settings>(trial).is_err()
        })
        .map(|(k, _)| k)
        .collect();
    bad.sort();
    Ok(bad)
}

#[cfg(test)]
mod fail_closed_tests {
    use super::*;

    /// A stored access list, resolver or DNSSEC audit group that can't be read is reported, never
    /// its open default.
    #[test]
    fn unreadable_access_lists_and_resolvers_are_reported() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL)")
            .unwrap();
        assert!(unreadable_fail_closed(&c).unwrap().is_empty());
        c.execute_batch(
            "INSERT INTO settings VALUES ('web.allow_networks', '{oops'), ('resolver', '42'),
             ('lists.allow_networks', '[{\"network\": \"private\"}]'), ('dnssec.audit.enabled', 'nope'),
             ('dnssec.group', '42')",
        )
        .unwrap();
        assert_eq!(
            unreadable_fail_closed(&c).unwrap(),
            ["dnssec.group", "resolver", "web.allow_networks"]
        );
    }
}

/// Reads every setting row over the defaults.
pub fn load(conn: &Connection) -> Result<Settings> {
    let mut st = conn.prepare("SELECT key, value_json FROM settings")?;
    let rows = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut tree = serde_json::to_value(Settings::default())?;
    for (key, value) in rows {
        if !KEYS.contains(&key.as_str()) {
            continue; // a newer release's key: kept in the table, ignored here
        }
        let v: Value = match serde_json::from_str(&value) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(key, error = %e, "unreadable setting; using its default");
                continue;
            }
        };
        set_path(&mut tree, &key, v);
    }
    match serde_json::from_value::<Settings>(tree.clone()) {
        Ok(s) => Ok(s),
        Err(e) => {
            // One bad row must not stop core: fall back per key.
            tracing::warn!(error = %e, "stored settings don't parse together; dropping bad keys");
            let mut tree = serde_json::to_value(Settings::default())?;
            let mut st = conn.prepare("SELECT key, value_json FROM settings")?;
            let rows = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (key, value) in rows {
                if !KEYS.contains(&key.as_str()) {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(&value) else {
                    continue;
                };
                let mut trial = tree.clone();
                set_path(&mut trial, &key, v);
                if serde_json::from_value::<Settings>(trial.clone()).is_ok() {
                    tree = trial;
                }
            }
            Ok(serde_json::from_value(tree)?)
        }
    }
}

/// One stored row change: `None` deletes the row (back to the default).
pub type RowChange = (String, Option<Value>);

/// Applies a partial nested settings object. Returns the new settings and the rows to write.
pub fn apply_patch(
    current: &Settings,
    patch: &Value,
    allow_read_only: bool,
) -> Result<(Settings, Vec<RowChange>)> {
    let mut changes = Vec::new();
    collect_changes(patch, "", &mut changes)?;
    let mut tree = serde_json::to_value(current)?;
    let defaults = serde_json::to_value(Settings::default())?;
    for (key, v) in &mut changes {
        if key == "web.addresses"
            && let Some(value) = v.as_mut()
        {
            let addresses: Vec<String> =
                serde_json::from_value(value.clone()).context("invalid web.addresses")?;
            *value = serde_json::to_value(normalize_web_addresses(&addresses)?)?;
        }
        if !allow_read_only && READ_ONLY_KEYS.contains(&key.as_str()) {
            bail!("{key} can't be changed here: it is fixed at init and stays with the LAN CA");
        }
        let value = match v {
            Some(v) => v.clone(),
            None => get_path(&defaults, key).cloned().unwrap_or(Value::Null),
        };
        set_path(&mut tree, key, value);
    }
    let new: Settings = serde_json::from_value(tree).context("invalid settings")?;
    Ok((new, changes))
}

fn collect_changes(v: &Value, prefix: &str, out: &mut Vec<RowChange>) -> Result<()> {
    let Value::Object(map) = v else {
        bail!("settings must be a JSON object");
    };
    for (k, val) in map {
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        if KEYS.contains(&key.as_str()) {
            out.push((key, if val.is_null() { None } else { Some(val.clone()) }));
        } else if KEYS.iter().any(|known| known.starts_with(&format!("{key}."))) && val.is_object() {
            collect_changes(val, &key, out)?;
        } else {
            bail!("unknown setting {key}");
        }
    }
    Ok(())
}

/// Writes row changes inside the caller's transaction.
pub fn write_rows(tx: &rusqlite::Transaction<'_>, rows: &[RowChange]) -> Result<()> {
    for (key, v) in rows {
        match v {
            Some(v) => {
                tx.execute(
                    "INSERT INTO settings(key, value_json) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                    rusqlite::params![key, serde_json::to_string(v)?],
                )?;
            }
            None => {
                tx.execute("DELETE FROM settings WHERE key = ?1", [key])?;
            }
        }
    }
    Ok(())
}

/// The settings' version (`SettingsView.version`, `PUT settings?base_version=…`; ui/API-NEEDS
/// A-50): a hash of every key's effective value, so it changes with every write that changes a
/// value (a LAN CA rotation included) and stays with one that changes nothing.
pub fn version(settings: &Settings) -> String {
    let bytes = serde_json::to_vec(&flat(settings)).unwrap_or_default();
    blake3::hash(&bytes).to_hex()[..16].to_string()
}

/// The effective value of every key, flat (used for config-change diffs).
pub fn flat(settings: &Settings) -> BTreeMap<String, Value> {
    let tree = serde_json::to_value(settings).unwrap_or(Value::Null);
    KEYS.iter()
        .map(|k| (k.to_string(), get_path(&tree, k).cloned().unwrap_or(Value::Null)))
        .collect()
}

fn set_path(tree: &mut Value, key: &str, v: Value) {
    let mut cur = tree;
    let parts: Vec<&str> = key.split('.').collect();
    for (i, p) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            if let Value::Object(m) = cur {
                m.insert((*p).to_string(), v);
            }
            return;
        }
        if !cur.get(*p).is_some_and(Value::is_object) {
            if let Value::Object(m) = cur {
                m.insert((*p).to_string(), Value::Object(Default::default()));
            } else {
                return;
            }
        }
        match cur.get_mut(*p) {
            Some(next) => cur = next,
            None => return,
        }
    }
}

fn get_path<'a>(tree: &'a Value, key: &str) -> Option<&'a Value> {
    key.split('.').try_fold(tree, |cur, p| cur.get(p))
}

// ---------------------------------------------------------------------------------------------
// Validation of settings on their own

/// Parse exact reachable address literals and normalize IPv4-mapped IPv6 to IPv4.
pub fn normalize_web_addresses(addresses: &[String]) -> Result<Vec<String>> {
    if addresses.len() > crate::config::validate::MAX_LIST {
        bail!("web.addresses has too many entries");
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for address in addresses {
        let ip = address
            .parse::<IpAddr>()
            .map(crate::net::canonical_ip)
            .map_err(|_| anyhow!("{address:?} is not an IP address literal"))?;
        if picket_api::is_unspecified(ip)
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            bail!("{address:?} is not a unicast address");
        }
        let canonical = ip.to_string();
        if seen.insert(ip) {
            out.push(canonical);
        }
    }
    Ok(out)
}

/// A settings problem: the key and a message.
pub type SettingIssue = (String, String);

/// Checks every setting's range and syntax (cross-entity rules live in `config::validate`).
pub fn validate(s: &Settings) -> Vec<SettingIssue> {
    let mut out: Vec<SettingIssue> = Vec::new();
    let mut err = |k: &str, m: String| out.push((k.to_string(), m));

    if s.web.port == 0 {
        err("web.port", "the web port can't be 0".into());
    }
    if s.edge_api.port == 0 {
        err("edge_api.port", "the edge API port can't be 0".into());
    }
    if s.web.port == s.edge_api.port {
        err(
            "edge_api.port",
            "the edge API port must differ from the web port".into(),
        );
    }
    if let Some(p) = s.web.http_port
        && (p == 0 || p == s.web.port || p == s.edge_api.port)
    {
        err(
            "web.http_port",
            "the plain-HTTP port must be set and differ from the web and edge API ports".into(),
        );
    }
    if s.web.tls == WebTls::File {
        for (k, v) in [
            ("web.cert_file", &s.web.cert_file),
            ("web.key_file", &s.web.key_file),
        ] {
            match v {
                Some(p) if p.starts_with('/') => {}
                _ => err(k, format!("{k} must be an absolute path when web.tls is file")),
            }
        }
    }
    if let Err(e) = normalize_web_addresses(&s.web.addresses) {
        err("web.addresses", e.to_string());
    }
    let (idle, lifetime) = (s.web.session_idle.as_secs(), s.web.session_lifetime.as_secs());
    if !(300..=7 * 86_400).contains(&idle) {
        err("web.session_idle", "must be between 5m and 7d".into());
    }
    if lifetime < idle || lifetime > 30 * 86_400 {
        err(
            "web.session_lifetime",
            "must be at least web.session_idle and at most 30d".into(),
        );
    }
    if s.lists.profile_recheck_interval.as_secs() < 60 {
        err("lists.profile_recheck_interval", "must be at least 1m".into());
    }
    match crate::lanca::normalize_zones(&s.lanca.zones) {
        Ok(z) => {
            for n in &s.web.names {
                if !crate::lanca::name_under_zones(n, &z) || n.starts_with("*.") {
                    err(
                        "web.names",
                        format!("{n:?} is not a name under lanca.zones ({})", z.join(", ")),
                    );
                }
            }
        }
        Err(e) => err("lanca.zones", e.to_string()),
    }
    let r = &s.retention;
    for (k, d) in [
        ("retention.query_logs", r.query_logs),
        ("retention.metrics", r.metrics),
        ("retention.bundle_versions", r.bundle_versions),
        ("retention.raw_downloads", r.raw_downloads),
        ("retention.feed_entries", r.feed_entries),
        ("retention.feed_runs", r.feed_runs),
        ("retention.feed_checks", r.feed_checks),
        ("retention.lookup_blocks", r.lookup_blocks),
        ("retention.dnssec_results", r.dnssec_results),
        ("retention.temp_allows", r.temp_allows),
        ("retention.config_changes", r.config_changes),
        ("retention.edge_events", r.edge_events),
        ("retention.safety_findings", r.safety_findings),
    ] {
        if d.as_secs() < 3600 || d.as_secs() > 366 * 86_400 {
            err(k, "a retention window must be between 1h and 366d".into());
        }
    }
    // The group itself (that it exists and is all DoT or DoH) is checked with the model
    // (`config::validate`).
    if let Resolver::Group(g) = &s.resolver
        && g.group.trim().is_empty()
    {
        err("resolver", "name the upstream group".into());
    }
    if r.raw_downloads_previous > 64 {
        err(
            "retention.raw_downloads_previous",
            "must be between 0 and 64".into(),
        );
    }
    if !(1..=4096).contains(&s.feeds.max_download_mib) {
        err("feeds.max_download_mib", "must be between 1 and 4096".into());
    }
    if !(1..=1000).contains(&s.feeds.max_per_provider) {
        err("feeds.max_per_provider", "must be between 1 and 1000".into());
    }
    if !(10..=86_400).contains(&s.lookups.verdict_delta_s) {
        err("lookups.verdict_delta_s", "must be between 10 and 86400".into());
    }
    if s.dnssec.group.trim().is_empty() {
        err("dnssec.group", "name the upstream group".into());
    }
    check_window("dnssec.dedupe_window", s.dnssec.dedupe_window, &mut err);
    if !(1..=100_000).contains(&s.dnssec.max_per_minute) {
        err("dnssec.max_per_minute", "must be between 1 and 100000".into());
    }
    let c = &s.crosscheck;
    match c.group.as_deref().map(str::trim) {
        Some("") => err("crosscheck", "name the cross-check's upstream group".into()),
        None if c.enabled => err("crosscheck", "the cross-check needs an upstream group".into()),
        _ => {}
    }
    check_window("crosscheck", c.dedupe_window, &mut err);
    if !(1..=100_000).contains(&c.max_per_minute) {
        err("crosscheck", "max_per_minute must be between 1 and 100000".into());
    }
    if !(10..=100_000).contains(&s.alerts.evidence_per_alert) {
        err(
            "alerts.evidence_per_alert",
            "must be between 10 and 100000".into(),
        );
    }
    if !(1..=65_536).contains(&s.alerts.evidence_total_mib) {
        err("alerts.evidence_total_mib", "must be between 1 and 65536".into());
    }
    if !(1..=3650).contains(&s.alerts.feed_stale_days) {
        err("alerts.feed_stale_days", "must be between 1 and 3650".into());
    }
    for (kind, d) in &s.alerts.delays {
        match crate::alerts::kinds::get(kind).map(|k| k.delay) {
            None => err("alerts.delays", format!("unknown alert kind {kind:?}")),
            // #127: a delay the kind's raise never reads would be accepted and change nothing.
            Some(crate::alerts::kinds::Delay::Immediate(why)) => err(
                "alerts.delays",
                format!("{kind} takes no delay: {why} Remove it from alerts.delays."),
            ),
            Some(crate::alerts::kinds::Delay::Waits(_)) => {}
        }
        if d.as_secs() > crate::alerts::kinds::MAX_DELAY_S {
            err("alerts.delays", format!("the threshold of {kind} is over 7d"));
        }
    }
    let compiled = compiled_min_firmware();
    for m in &s.edges.min_firmware {
        if m.target.trim().is_empty() || m.target.len() > 64 {
            err("edges.min_firmware", "each entry needs a target".into());
        }
        let Some(v) = parse_firmware_version(&m.min) else {
            err("edges.min_firmware", format!("{:?} is not a version", m.min));
            continue;
        };
        if let Some(c) = compiled.iter().find(|c| c.target == m.target)
            && let Some(cv) = parse_firmware_version(&c.min)
            && v < cv
        {
            err(
                "edges.min_firmware",
                format!(
                    "{} can't go below the release's minimum {} (it can only be raised)",
                    m.target, c.min
                ),
            );
        }
    }
    // A target left out keeps its compiled-in minimum (`EdgesSettings::effective_min_firmware`).
    out
}

fn check_window(key: &str, d: DurationStr, err: &mut impl FnMut(&str, String)) {
    if d.as_secs() < 60 || d.as_secs() > 30 * 86_400 {
        err(key, "the dedupe window must be between 1m and 30d".into());
    }
}

/// Parses a UniFi OS version such as `6.0.17` (leading `v` allowed) into numeric parts.
pub fn parse_firmware_version(s: &str) -> Option<Vec<u64>> {
    let s = s.trim().trim_start_matches('v');
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    s.split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()
}

/// Shortcut: the settings as a JSON value.
pub fn to_value(s: &Settings) -> Value {
    serde_json::to_value(s).unwrap_or(Value::Null)
}

/// Reads one setting row's value (for tools and tests).
pub fn get_row(conn: &Connection, key: &str) -> Result<Option<Value>> {
    let v: Option<String> = conn
        .query_row("SELECT value_json FROM settings WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })?;
    v.map(|s| serde_json::from_str(&s).map_err(|e| anyhow!(e)))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_address_patch_canonicalizes_each_written_row() {
        let patch = serde_json::json!({"web": {"addresses": ["192.168.1.1"]}, "web.addresses": ["::ffff:192.168.1.2", "192.168.1.2"]});
        let (s, rows) = apply_patch(&Settings::default(), &patch, false).unwrap();
        assert_eq!(s.web.addresses, ["192.168.1.2"]);
        assert_eq!(rows.last().unwrap().1, Some(serde_json::json!(["192.168.1.2"])));
    }

    #[test]
    fn web_address_literals_are_validated_and_canonicalized() {
        let values = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            normalize_web_addresses(&values(&["192.168.1.5", "::ffff:192.168.1.5", "FD00:0:0::1"])).unwrap(),
            values(&["192.168.1.5", "fd00::1"])
        );
        for bad in [
            "example.com",
            "https://10.0.0.1",
            "10.0.0.1:443",
            "10.0.0.0/8",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            " 10.0.0.1",
        ] {
            assert!(normalize_web_addresses(&values(&[bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn resolver_is_system_or_a_group() {
        let r: Resolver = serde_json::from_value(serde_json::json!({"group": "quad9"})).unwrap();
        assert_eq!(r.group(), Some("quad9"));
        let r: Resolver = serde_json::from_value(serde_json::json!("system")).unwrap();
        assert_eq!(r.group(), None);
        // The inline upstream form is gone (#11): an endpoint is a shared upstream now.
        assert!(
            serde_json::from_value::<Resolver>(
                serde_json::json!({"protocol": "dot", "ip": "9.9.9.9", "tls_host": "dns.quad9.net"})
            )
            .is_err()
        );
        let s = Settings {
            resolver: Resolver::Group(GroupRef { group: " ".into() }),
            ..Default::default()
        };
        assert!(validate(&s).iter().any(|(k, _)| k == "resolver"));
    }

    #[test]
    fn defaults_roundtrip_and_are_valid() {
        let s = Settings::default();
        assert_eq!(s.web.port, 8443);
        assert_eq!(s.edge_api.port, 7443);
        assert_eq!(s.lanca.zones, vec!["home.arpa"]);
        assert_eq!(s.retention.query_logs.as_secs(), 72 * 3600);
        assert_eq!(s.retention.feed_checks.as_secs(), 60 * 86_400);
        assert!(!s.crosscheck.enabled);
        assert_eq!(s.edges.min_firmware[0].target, "UCGF");
        assert!(validate(&s).is_empty(), "{:?}", validate(&s));
        let v = serde_json::to_value(&s).unwrap();
        let back: Settings = serde_json::from_value(v).unwrap();
        assert_eq!(s, back);
        assert_eq!(serde_json::to_value(&s.resolver).unwrap(), "system");
        assert_eq!(
            s.alerts.threshold(crate::alerts::delayed::EDGE_OFFLINE).as_secs(),
            300
        );
        assert_eq!(
            s.alerts
                .threshold(crate::alerts::delayed::EDGE_FW_DRIFT)
                .as_secs(),
            0
        );
    }

    #[test]
    fn every_key_is_a_path() {
        let tree = serde_json::to_value(Settings::default()).unwrap();
        for k in KEYS {
            assert!(get_path(&tree, k).is_some(), "{k}");
        }
    }

    #[test]
    fn patch_and_reset() {
        let s = Settings::default();
        let (s2, rows) = apply_patch(&s, &serde_json::json!({"web": {"port": 9443}}), false).unwrap();
        assert_eq!(s2.web.port, 9443);
        assert_eq!(
            rows,
            vec![("web.port".to_string(), Some(serde_json::json!(9443)))]
        );
        let (s3, rows) = apply_patch(&s2, &serde_json::json!({"web": {"port": null}}), false).unwrap();
        assert_eq!(s3.web.port, 8443);
        assert_eq!(rows[0].1, None);
        assert!(apply_patch(&s, &serde_json::json!({"web": {"nope": 1}}), false).is_err());
        assert!(apply_patch(&s, &serde_json::json!({"lanca": {"zones": ["x.arpa"]}}), false).is_err());
        assert!(apply_patch(&s, &serde_json::json!({"web": {"port": "x"}}), false).is_err());
        let (s4, _) = apply_patch(
            &s,
            &serde_json::json!({"crosscheck": {"enabled": true, "group": "quad9-10"}}),
            false,
        )
        .unwrap();
        assert!(s4.crosscheck.enabled);
        assert_eq!(s4.crosscheck.group.as_deref(), Some("quad9-10"));
        assert!(validate(&s4).is_empty());
        let (s5, _) = apply_patch(&s, &serde_json::json!({"crosscheck": {"enabled": true}}), false).unwrap();
        assert!(
            validate(&s5)
                .iter()
                .any(|(k, m)| k == "crosscheck" && m.contains("upstream group"))
        );
    }

    #[test]
    fn validation_catches_bad_values() {
        let mut s = Settings::default();
        s.web.names = vec!["core.example.com".into()];
        s.edge_api.port = 8443;
        s.crosscheck.enabled = true;
        s.edges.min_firmware = vec![FirmwareMin {
            target: "UCGF".into(),
            min: "5.0.0".into(),
        }];
        let issues = validate(&s);
        let keys: Vec<&str> = issues.iter().map(|(k, _)| k.as_str()).collect();
        for k in ["web.names", "edge_api.port", "crosscheck", "edges.min_firmware"] {
            assert!(keys.contains(&k), "{k} in {issues:?}");
        }
    }

    #[test]
    fn session_limits_are_bounded() {
        let check = |idle: DurationStr, lifetime: DurationStr| {
            let mut s = Settings::default();
            s.web.session_idle = idle;
            s.web.session_lifetime = lifetime;
            validate(&s).into_iter().map(|(k, _)| k).collect::<Vec<_>>()
        };
        assert!(validate(&Settings::default()).is_empty());
        assert!(check(DurationStr::minutes(5), DurationStr::minutes(5)).is_empty());
        assert!(check(DurationStr::days(7), DurationStr::days(30)).is_empty());
        assert_eq!(
            check(DurationStr::minutes(4), DurationStr::hours(1)),
            ["web.session_idle"]
        );
        assert_eq!(
            check(DurationStr::days(8), DurationStr::days(30)),
            ["web.session_idle"]
        );
        assert_eq!(
            check(DurationStr::hours(2), DurationStr::hours(1)),
            ["web.session_lifetime"]
        );
        assert_eq!(
            check(DurationStr::hours(1), DurationStr::days(31)),
            ["web.session_lifetime"]
        );
    }

    #[test]
    fn compiled_firmware_is_packaging_firmware_json() {
        // build.rs copies packaging/firmware.json verbatim (no fallback policy).
        assert_eq!(FIRMWARE_JSON, include_str!("../../../packaging/firmware.json"));
        assert!(!compiled_min_firmware().is_empty());
    }

    #[test]
    fn compiled_firmware_minimum_always_applies() {
        // core.md §11: "a release or an admin raises it": the effective minimum per target is
        // the higher of the compiled-in one and the admin's.
        let fm = |t: &str, v: &str| FirmwareMin {
            target: t.into(),
            min: v.into(),
        };
        let compiled = vec![fm("UCGF", "6.1.0")];
        let mut e = EdgesSettings {
            min_firmware: vec![fm("UCGF", "6.0.20")],
        };
        // Stored by an admin under an older release, then this release raised the minimum.
        assert_eq!(
            e.effective_min_firmware_with(&compiled),
            vec![fm("UCGF", "6.1.0")]
        );
        e.min_firmware = vec![fm("UCGF", "6.2.0")];
        assert_eq!(
            e.effective_min_firmware_with(&compiled),
            vec![fm("UCGF", "6.2.0")]
        );
        e.min_firmware = vec![fm("UDMPRO", "4.0.0")];
        assert_eq!(
            e.effective_min_firmware_with(&compiled),
            vec![fm("UCGF", "6.1.0"), fm("UDMPRO", "4.0.0")]
        );
        // Leaving a target out isn't an error: its compiled minimum applies anyway.
        let mut s = Settings::default();
        s.edges.min_firmware = vec![];
        assert!(validate(&s).is_empty(), "{:?}", validate(&s));
        assert_eq!(s.edges.effective_min_firmware(), compiled_min_firmware());
    }

    #[test]
    fn storage_roundtrip() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL)")
            .unwrap();
        let mut c = c;
        let (s, rows) = apply_patch(
            &Settings::default(),
            &serde_json::json!({"retention": {"query_logs": "48h"}, "default_profile": "kids"}),
            false,
        )
        .unwrap();
        let tx = c.transaction().unwrap();
        write_rows(&tx, &rows).unwrap();
        tx.commit().unwrap();
        // A newer release's key and a bad row don't break loading.
        c.execute("INSERT INTO settings VALUES ('future.key', '1')", [])
            .unwrap();
        let loaded = load(&c).unwrap();
        assert_eq!(loaded, s);
        c.execute(
            "UPDATE settings SET value_json = '\"bogus\"' WHERE key = 'retention.query_logs'",
            [],
        )
        .unwrap();
        let loaded = load(&c).unwrap();
        assert_eq!(loaded.retention.query_logs.as_secs(), 72 * 3600);
        assert_eq!(loaded.default_profile.as_deref(), Some("kids"));
    }

    #[test]
    fn compiled_release_keys_are_valid() {
        for k in release_keys() {
            assert!(minisign_verify::PublicKey::from_base64(&k).is_ok(), "{k:?}");
        }
    }

    #[allow(dead_code, reason = "build script entrypoints are called from build.rs")]
    mod release_key_build_support {
        include!("../../../build-support/release_keys.rs");

        #[test]
        fn parses_single_multi_and_pub_file_formats() {
            let k1 = minisign::KeyPair::generate_unencrypted_keypair()
                .unwrap()
                .pk
                .to_base64();
            let k2 = minisign::KeyPair::generate_unencrypted_keypair()
                .unwrap()
                .pk
                .to_base64();

            assert_eq!(parse_release_keys(&k1).unwrap(), vec![k1.clone()]);
            assert_eq!(
                parse_release_keys(&format!("untrusted comment: test\n{k1}\n")).unwrap(),
                vec![k1.clone()]
            );
            assert_eq!(
                parse_release_keys(&format!("{k1}, {k2}\n{k1}")).unwrap(),
                vec![k1.clone(), k2.clone()]
            );
            assert_eq!(
                parse_release_keys(&format!(
                    "untrusted comment: old\n{k1}\n\nuntrusted comment: new\n{k2}\n"
                ))
                .unwrap(),
                vec![k1, k2]
            );
            assert!(
                parse_release_keys("untrusted comment: only\n")
                    .unwrap()
                    .is_empty()
            );
        }

        #[test]
        fn rejects_invalid_keys_and_require_flags() {
            for bad in ["not-base64!", "Zm9v", "RWRn", "AAAA"] {
                assert!(parse_release_keys(bad).is_err(), "{bad:?}");
            }
            assert!(!parse_require_flag(None).unwrap());
            assert!(!parse_require_flag(Some("")).unwrap());
            assert!(!parse_require_flag(Some("0")).unwrap());
            assert!(!parse_require_flag(Some("false")).unwrap());
            assert!(parse_require_flag(Some("1")).unwrap());
            assert!(parse_require_flag(Some("TRUE")).unwrap());
            assert!(parse_require_flag(Some("yes")).is_err());
        }
    }
}
