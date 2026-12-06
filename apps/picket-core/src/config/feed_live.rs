//! Feed providers and feeds with live defaults (#12 phase 2, #70, decision record 0220,
//! [`super::layers`]): like lookup providers ([`super::live`]), each stores its intent and core
//! resolves it on every read from this release's code defaults, a preset where it names one,
//! and its overrides.
//!
//! **Feed providers.**
//!
//! - **Own fields** never come from a layer: `id`, `name`, `enabled`, `system`, `module`,
//!   `preset` (the reference itself), `proxy`, `trust_store` (references to shared objects),
//!   and `files` and `exclude`, the provider's selection. A preset's `files` are an
//!   installation side effect, copied once: a provider's discovery defaults never become
//!   ongoing inheritance for its feeds.
//! - **Code defaults**: the module's own defaults for its config's top-level fields, as its
//!   schema states them (`null` ones left out: a missing key means the same), and
//!   [`Trigger`]'s default.
//! - **Preset** (`preset: {"id"}`; feed presets take no parameters): the bundled feed preset's
//!   provider `config` and `trigger`, as this release ships them ([`crate::feeds::presets`]).
//!   It must be a preset of the provider's module.
//! - **Overrides**: the `config` keys and `trigger` the provider sets. `config` merges key by
//!   key (an `http` provider's `headers` is an open map: an inherited header can be overridden,
//!   not removed); `trigger` is a tagged union, a leaf, replaced whole.
//!
//! **Feeds** (parsing and update gates; no preset layer):
//!
//! - **Own fields**: `id`, `name`, `category`, `safety_check_against`, `enabled`, `provider`,
//!   `file`, `system`, and `format`, which says how the file is read and never inherits.
//! - **Code defaults**: [`UpdateGates`]' and [`Modes`]' defaults, `format_options` (strict
//!   hostnames off; for a `plain` feed only, `domains_as: exact`) and the rule policy a manual
//!   or a downloaded feed takes ([`RulePolicy::resolved`]).
//! - **Overrides**: `update_gates`, `format_options`, `rule_policy` key by key, and each rule
//!   type's `modes` entry (`mode` and `expire_after` move together) whole. A feed preset's or
//!   a provider's `files[].feed` settings are copied into a new feed's overrides once.
//!
//! The effective definitions are what every consumer reads (`Model::feed_providers`,
//! `Model::feeds`); the intents are kept beside them (`stored`) for saving, the UI's
//! provenance and the config export. A release that changes a default or a preset changes the
//! providers and feeds that inherit it at its first start ([`super::store::refresh_feeds_effective`]),
//! with the effects of an edit.

use serde_json::{Map, Value, json};

use super::layers::{self, Resolved};
use super::live::{Layer, View};
use super::model::{FeedDef, FeedFormat, FeedProviderDef, Modes, RulePolicy, Trigger, UpdateGates};

/// A feed provider's own fields: never inherited, never an override.
pub const PROVIDER_MANAGED: &[&str] = &[
    "id",
    "name",
    "enabled",
    "system",
    "module",
    "preset",
    "proxy",
    "trust_store",
    "files",
    "exclude",
];

/// The objects of a feed provider replaced whole.
pub const PROVIDER_LEAVES: &[&str] = &["trigger"];

/// A feed's own fields.
pub const FEED_MANAGED: &[&str] = &[
    "id",
    "name",
    "category",
    "safety_check_against",
    "enabled",
    "provider",
    "file",
    "format",
    "system",
];

/// The objects of a feed replaced whole: each rule type's mode and its `expire_after`.
pub const FEED_LEAVES: &[&str] = &["modes.dns", "modes.ip", "modes.browser"];

fn split(managed_keys: &[&str], body: &Value) -> (Map<String, Value>, Value) {
    let mut managed = Map::new();
    let mut stored = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if managed_keys.contains(&k.as_str()) {
                managed.insert(k.clone(), v.clone());
            } else {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    (managed, Value::Object(stored))
}

fn with_managed(v: &Value, managed: &Map<String, Value>) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        for (k, x) in managed {
            o.insert(k.clone(), x.clone());
        }
    }
    v
}

fn managed_of(v: Value, keys: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(o) = v.as_object() {
        for k in keys {
            if let Some(x) = o.get(*k) {
                out.insert((*k).to_string(), x.clone());
            }
        }
    }
    out
}

/// A stored intent's paths outside `known`, at any depth down to a declared leaf, whose keys
/// `leaf_keys` names: the first one, by dotted path.
fn unknown_field(stored: &Value, known: &Value, leaves: &[(&str, &[&str])], prefix: &str) -> Option<String> {
    let (Some(s), Some(k)) = (stored.as_object(), known.as_object()) else {
        return None;
    };
    for (key, v) in s {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if let Some((_, keys)) = leaves.iter().find(|(p, _)| *p == path) {
            if let Some(o) = v.as_object()
                && let Some(x) = o.keys().find(|x| !keys.contains(&x.as_str()))
            {
                return Some(format!("{path}.{x}"));
            }
            continue;
        }
        match k.get(key) {
            None => return Some(path),
            Some(kv) if kv.is_object() => {
                if let Some(p) = unknown_field(v, kv, leaves, &path) {
                    return Some(p);
                }
            }
            Some(_) => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Feed providers

/// A body's own fields and its overrides (everything else).
pub fn split_provider(body: &Value) -> (Map<String, Value>, Value) {
    split(PROVIDER_MANAGED, body)
}

/// The defaults a download module's config schema states for its top-level fields; a `null`
/// default is left out (the key missing means the same).
fn module_defaults(modules: &crate::modules::Catalogues, module: &str) -> Value {
    let mut out = Map::new();
    if let Some(m) = modules.downloads.get(module)
        && let Ok(schema) = serde_json::to_value(m.config_schema())
        && let Some(props) = schema.get("properties").and_then(Value::as_object)
    {
        for (k, p) in props {
            // A `null` or empty default (an open map such as `headers`) means what a missing key
            // does.
            if let Some(d) = p
                .get("default")
                .filter(|d| !d.is_null() && d.as_object().is_none_or(|o| !o.is_empty()))
            {
                out.insert(k.clone(), d.clone());
            }
        }
    }
    Value::Object(out)
}

/// A feed provider's code defaults (layer 1).
pub fn provider_defaults(modules: &crate::modules::Catalogues, module: &str) -> Value {
    json!({
        "config": module_defaults(modules, module),
        "trigger": serde_json::to_value(Trigger::default()).unwrap_or(Value::Null),
    })
}

/// The feed preset a provider names, as this release ships it.
#[derive(Clone, Debug, PartialEq)]
pub struct PresetLayer {
    pub id: String,
    pub title: String,
    /// Its provider's `config` and `trigger`, as layer 2.
    pub layer: Value,
}

/// The feed preset `preset` (`{"id"}`) names for a provider of `module`: `Ok(None)` when it
/// names none; an error when there is no such preset, it creates no provider, it is another
/// module's, or the reference carries parameters.
pub fn preset_layer(module: &str, preset: Option<&Value>) -> Result<Option<PresetLayer>, String> {
    let Some(p) = preset.filter(|p| !p.is_null()) else {
        return Ok(None);
    };
    super::live::preset_shape(p).map_err(|_| "preset: {\"id\": …}".to_string())?;
    let id = p.get("id").and_then(Value::as_str).ok_or("preset: {\"id\": …}")?;
    if p.get("params").is_some_and(|x| !x.is_null() && x != &json!({})) {
        return Err(format!("feed preset {id:?} takes no parameters"));
    }
    let found = crate::feeds::presets::get(id).ok_or_else(|| format!("there is no feed preset {id:?}"))?;
    let pv = found
        .provider
        .as_ref()
        .ok_or_else(|| format!("feed preset {id:?} is a manual feed, not a provider"))?;
    let preset_module = pv.get("module").and_then(Value::as_str).unwrap_or_default();
    if preset_module != module {
        return Err(format!(
            "feed preset {id:?} is for the {preset_module} module, not {module}"
        ));
    }
    let mut layer = Map::new();
    for k in ["config", "trigger"] {
        if let Some(v) = pv.get(k) {
            layer.insert(k.into(), v.clone());
        }
    }
    Ok(Some(PresetLayer {
        id: id.to_string(),
        title: found.title.clone(),
        layer: Value::Object(layer),
    }))
}

/// Resolves a provider from its own fields and stored overrides; an error when they don't
/// resolve (an unknown setting, a value of the wrong type). A named preset that doesn't build is
/// left out (validation reports it as `bad_preset`; see [`resolve_provider_definition`]).
pub fn resolve_provider(
    modules: &crate::modules::Catalogues,
    managed: &Map<String, Value>,
    stored: &Value,
) -> Result<(FeedProviderDef, Resolved, Option<PresetLayer>), String> {
    let module = managed.get("module").and_then(Value::as_str).unwrap_or_default();
    let Some(o) = stored.as_object() else {
        return Err("feed provider: what it sets must be a JSON object".into());
    };
    if let Some(k) = o.keys().find(|k| *k != "config" && *k != "trigger") {
        return Err(format!("feed provider: unknown field {k:?}"));
    }
    if o.get("config").is_some_and(|c| !c.is_object()) {
        return Err("feed provider: config must be a JSON object".into());
    }
    let preset = preset_layer(module, managed.get("preset")).ok().flatten();
    let r = layers::resolve_with(
        &provider_defaults(modules, module),
        preset.as_ref().map(|p| (p.id.as_str(), &p.layer)),
        stored,
        PROVIDER_LEAVES,
    );
    let mut def: FeedProviderDef = serde_json::from_value(with_managed(&r.effective, managed))
        .map_err(|e| format!("feed provider: {e}"))?;
    def.stored = Some(stored.clone());
    Ok((def, r, preset))
}

/// A provider's own fields, as a body carries them.
pub fn managed_of_provider(p: &FeedProviderDef) -> Map<String, Value> {
    managed_of(
        serde_json::to_value(p).unwrap_or_else(|_| json!({})),
        PROVIDER_MANAGED,
    )
}

/// A provider's stored overrides: its intent when it has one, else its `config` and `trigger`,
/// set here, so none of them is silently replaced by a default (one from an export without
/// intents).
pub fn stored_of_provider(p: &FeedProviderDef) -> Value {
    if let Some(s) = &p.stored {
        return s.clone();
    }
    // A `config` key its preset sets but the definition leaves out was left out on purpose (a
    // GitHub branch: the default branch), so it is set to what leaving it out meant: `null`.
    let mut config = p.config.clone();
    if let (Ok(Some(preset)), Some(c)) = (preset_layer(&p.module, p.preset.as_ref()), config.as_object_mut())
        && let Some(given) = preset.layer.get("config").and_then(Value::as_object)
    {
        for k in given.keys() {
            c.entry(k.clone()).or_insert(Value::Null);
        }
    }
    json!({
        "config": config,
        "trigger": serde_json::to_value(&p.trigger).unwrap_or(Value::Null),
    })
}

/// What a save of `p` sends: its own fields and its stored overrides. Code that changes a
/// provider's own fields (its `files`, say) saves this, so nothing it inherits becomes an
/// override.
pub fn provider_body(p: &FeedProviderDef) -> Value {
    with_managed(&stored_of_provider(p), &managed_of_provider(p))
}

/// The definition resolved from its intent (or, without one, from every field it holds) with
/// `modules` and this release's presets.
pub fn resolve_provider_definition(
    modules: &crate::modules::Catalogues,
    p: &FeedProviderDef,
) -> Result<FeedProviderDef, String> {
    // A named preset that doesn't build (a release without it) leaves the definition
    // unresolvable: a load keeps the one it had, rather than running without the preset's
    // source.
    preset_layer(&p.module, p.preset.as_ref())?;
    let (mut def, _, _) = resolve_provider(modules, &managed_of_provider(p), &stored_of_provider(p))?;
    def.system = p.system;
    Ok(def)
}

/// Why a provider runs its last definition `p` rather than what its intent resolves to now: a
/// preset this release drops, a setting it no longer takes, or a source its credentials were
/// never approved for; `Ok` with the definition otherwise. [`refreshed_provider`] and the
/// provider's `/resolved` view decide alike.
pub fn running_provider_definition(
    modules: &crate::modules::Catalogues,
    p: &FeedProviderDef,
) -> Result<FeedProviderDef, String> {
    let def = resolve_provider_definition(modules, p)?;
    // A release whose module no longer takes what the provider sets (a setting it dropped)
    // leaves it with the last definition it ran with, as a preset it dropped does.
    if let (Err(e), Ok(_)) = (
        modules.downloads.normalize(&def.module, &def.config),
        modules.downloads.normalize(&p.module, &p.config),
    ) {
        return Err(format!("its config: {e}"));
    }
    if moves_credentials(modules, p, &def) {
        return Err(MOVED_CREDENTIALS.into());
    }
    Ok(def)
}

/// Why a provider keeps its source when its preset moved it (see [`moves_credentials`]).
pub const MOVED_CREDENTIALS: &str = "its preset now reads from another host, and it sends credentials set here: it keeps its last source until its address is set here or its preset is changed or removed, so they never go to the new host unasked";

/// True when `next`, what a provider's intent resolves to now, sends the credentials it sets
/// (`${secret:…}` in its own `config`) to another host than `approved`, the definition it ran
/// with (#70). Those were approved for that host: an inherited move (a release's preset) never
/// takes them along unasked. Only a save that sets the address here or changes its preset (or
/// module) does: a load keeps the last definition, and any other save keeps the last source
/// ([`kept_source`]).
pub fn moves_credentials(
    modules: &crate::modules::Catalogues,
    approved: &FeedProviderDef,
    next: &FeedProviderDef,
) -> bool {
    approved.module == next.module
        && destination(modules, approved) != destination(modules, next)
        && !super::model::secret_refs_in(stored_of_provider(next).get("config").unwrap_or(&Value::Null))
            .is_empty()
}

/// `next` as a save stores it when `before` is the definition the provider runs: when following
/// the preset would take its credentials to another host ([`moves_credentials`]) and the save
/// neither changes its preset (or module) nor sets an address of its own that leaves `before`'s
/// host, the provider stays on `before`'s source, with what the save sets in `config` applied on
/// top of it (a header, a credential) and what it no longer sets taken from what it inherits now,
/// unless that would move it (an address it set here and no longer does stays). Selection-only
/// writes (Add as feed, a feed deleted, a rename) and edits of other settings therefore never
/// approve a move. A save that leaves it sending no credentials set here has nothing to protect,
/// and follows the preset.
pub fn kept_source(
    modules: &crate::modules::Catalogues,
    before: &FeedProviderDef,
    mut next: FeedProviderDef,
) -> FeedProviderDef {
    if before.preset != next.preset
        || before.module != next.module
        || !moves_credentials(modules, before, &next)
    {
        return next;
    }
    let own_of = |p: &FeedProviderDef| {
        stored_of_provider(p)
            .get("config")
            .cloned()
            .unwrap_or_else(|| json!({}))
    };
    let own = own_of(&next);
    let host = destination(modules, before);
    // What the save sets on the source the provider ran with: an address of its own that leaves
    // that host is the approval; anything else stays on it.
    let mut held = before.clone();
    held.config = layers::overlay(&before.config, &own);
    if destination(modules, &held) != host {
        return next;
    }
    // What the save no longer sets is what it inherits now, not what it set before, wherever
    // that keeps the host.
    for path in layers::leaf_paths(&own_of(before)) {
        if layers::covers(&own, &path) {
            continue;
        }
        let mut reset = held.clone();
        layers::put(&mut reset.config, &path, layers::at(&next.config, &path).cloned());
        if destination(modules, &reset) == host {
            held = reset;
        }
    }
    next.config = held.config;
    next
}

/// The host a provider's config sends its requests to, as far as its module's location says.
fn destination(modules: &crate::modules::Catalogues, p: &FeedProviderDef) -> String {
    let location = modules
        .downloads
        .get(&p.module)
        .map(|m| m.location(&p.config))
        .unwrap_or_default();
    url::Url::parse(&location)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or(location)
}

/// [`running_provider_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed_provider(modules: &crate::modules::Catalogues, p: FeedProviderDef) -> FeedProviderDef {
    match running_provider_definition(modules, &p) {
        Ok(def) => def,
        Err(e) => {
            tracing::warn!(provider = %p.id, error = %e, "a feed provider keeps its last definition");
            p
        }
    }
}

/// `config` set to `config` (a module's normalized form): each top-level key whose value it
/// changes is set here whole, and a key it drops leaves what the provider sets.
pub fn with_normalized_config(p: &mut FeedProviderDef, config: Value) {
    let mut stored = stored_of_provider(p);
    if let (Some(now), Some(next)) = (p.config.as_object(), config.as_object()) {
        let mut own = stored
            .get("config")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (k, v) in next {
            if now.get(k) != Some(v) {
                own.insert(k.clone(), v.clone());
            }
        }
        for k in now.keys() {
            if !next.contains_key(k) {
                own.remove(k);
            }
        }
        if let Some(o) = stored.as_object_mut() {
            o.insert("config".into(), Value::Object(own));
        }
    }
    p.config = config;
    p.stored = Some(stored);
}

/// A provider's intent or view with every field that may hold a credential masked (the entity's
/// `credential_masked_fields`: its `config` and its `trigger`, whose SQS keys are credentials),
/// and its preset reference, as the UI API and the export show an entity (README §2 Secrets).
pub fn masked_provider(v: &Value) -> Value {
    // An intent that can't be read (kept as its text) is never shown as it is.
    if v.is_string() {
        return Value::String("<redacted>".into());
    }
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        for k in super::model::EntityKind::FeedProvider
            .credential_masked_fields()
            .iter()
            .chain(["preset"].iter())
        {
            if let Some(x) = o.get_mut(*k) {
                *x = super::credentials::mask(x);
            }
        }
    }
    v
}

/// `GET feed-providers/{id}/resolved` and `POST download-modules/{module}/resolve` (#70): a
/// provider's intent, what it inherits, what it runs with, and where each field comes from.
/// Credentials typed into a module config are masked throughout.
pub fn provider_view(
    modules: &crate::modules::Catalogues,
    managed: &Map<String, Value>,
    stored: &Value,
) -> View {
    let module = managed.get("module").and_then(Value::as_str).unwrap_or_default();
    let (preset, preset_problem) = match preset_layer(module, managed.get("preset")) {
        Ok(p) => (p, None),
        Err(e) => (None, Some(e)),
    };
    let stored_masked = masked_provider(stored);
    let preset_masked = preset.as_ref().map(|p| masked_provider(&p.layer));
    let r = layers::resolve_with(
        &provider_defaults(modules, module),
        preset
            .as_ref()
            .zip(preset_masked.as_ref())
            .map(|(p, l)| (p.id.as_str(), l)),
        &stored_masked,
        PROVIDER_LEAVES,
    );
    let mut chain = vec![Layer {
        layer: "defaults".into(),
        id: None,
        title: None,
    }];
    if let Some(p) = &preset {
        chain.push(Layer {
            layer: "preset".into(),
            id: Some(p.id.clone()),
            title: Some(p.title.clone()),
        });
    }
    chain.push(Layer {
        layer: "provider".into(),
        id: managed.get("id").and_then(Value::as_str).map(str::to_string),
        title: None,
    });
    let managed_masked = masked_provider(&Value::Object(managed.clone()))
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut effective = with_managed(&r.effective, &managed_masked);
    // The trigger as the definition holds it (its kind's defaults filled in), where it resolves.
    if let Ok((def, _, _)) = resolve_provider(modules, managed, stored)
        && let (Some(o), Ok(t)) = (effective.as_object_mut(), serde_json::to_value(&def.trigger))
    {
        o.insert("trigger".into(), t);
    }
    View {
        stored: with_managed(&stored_masked, &managed_masked),
        inherited: r.inherited.clone(),
        effective: masked_provider(&effective),
        provenance: r.provenance,
        chain,
        preset_problem,
    }
}

// ---------------------------------------------------------------------------------------------
// Feeds

/// A body's own fields and its overrides (everything else).
pub fn split_feed(body: &Value) -> (Map<String, Value>, Value) {
    split(FEED_MANAGED, body)
}

/// A feed's format and whether it is manual, from its own fields.
fn feed_kind(managed: &Map<String, Value>) -> (FeedFormat, bool) {
    let format = managed
        .get("format")
        .and_then(|f| serde_json::from_value(f.clone()).ok())
        .unwrap_or(FeedFormat::Adblock);
    let manual = managed
        .get("provider")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty);
    (format, manual)
}

/// A feed's code defaults (layer 1), which follow its format (`domains_as` for `plain` only)
/// and whether it is manual (its rule policy).
pub fn feed_defaults(format: FeedFormat, manual: bool) -> Value {
    let mut format_options = json!({"strict_hostnames": false});
    if format == FeedFormat::Plain {
        format_options["domains_as"] = json!("exact");
    }
    json!({
        "update_gates": serde_json::to_value(UpdateGates::default()).unwrap_or(Value::Null),
        "format_options": format_options,
        "rule_policy": serde_json::to_value(RulePolicy::default().resolved(manual)).unwrap_or(Value::Null),
        "modes": serde_json::to_value(Modes::default()).unwrap_or(Value::Null),
    })
}

/// Every setting a feed's overrides may hold, whatever its format.
fn feed_known() -> Value {
    let mut known = feed_defaults(FeedFormat::Plain, false);
    known["format_options"]["domains_as"] = Value::Null;
    known
}

const MODE_KEYS: &[&str] = &["mode", "expire_after"];

/// An override that holds `null` where `null` means nothing (it is never a value of these):
/// `format_options.*` and `rule_policy.*` take a value; leaving the key out inherits.
fn null_where_a_value_is_needed(stored: &Value) -> Option<String> {
    for section in ["format_options", "rule_policy"] {
        if let Some(o) = stored.get(section).and_then(Value::as_object)
            && let Some((k, _)) = o.iter().find(|(_, v)| v.is_null())
        {
            return Some(format!("{section}.{k}"));
        }
    }
    None
}

/// Resolves a feed from its own fields and stored overrides; an error when they don't resolve
/// (an unknown setting, a value of the wrong type).
pub fn resolve_feed(managed: &Map<String, Value>, stored: &Value) -> Result<(FeedDef, Resolved), String> {
    if !stored.is_object() {
        return Err("feed: what it sets must be a JSON object".into());
    }
    let leaves: Vec<(&str, &[&str])> = FEED_LEAVES.iter().map(|p| (*p, MODE_KEYS)).collect();
    if let Some(k) = unknown_field(stored, &feed_known(), &leaves, "") {
        return Err(format!("feed: unknown field {k:?}"));
    }
    if let Some(k) = null_where_a_value_is_needed(stored) {
        return Err(format!(
            "feed: {k} takes a value; leave it out to inherit the default"
        ));
    }
    // A rule type's handling set here is whole: its mode, with its expiry where it keeps adding.
    if let Some(modes) = stored.get("modes").and_then(Value::as_object) {
        for (t, spec) in modes {
            if spec.get("mode").is_none_or(Value::is_null) {
                return Err(format!(
                    "feed: modes.{t} needs its mode (it is set or inherited whole); leave it out to inherit the default"
                ));
            }
        }
    }
    let (format, manual) = feed_kind(managed);
    let r = layers::resolve_with(&feed_defaults(format, manual), None, stored, FEED_LEAVES);
    let mut def: FeedDef =
        serde_json::from_value(with_managed(&r.effective, managed)).map_err(|e| format!("feed: {e}"))?;
    def.stored = Some(stored.clone());
    Ok((def, r))
}

/// A feed's own fields, as a body carries them.
pub fn managed_of_feed(f: &FeedDef) -> Map<String, Value> {
    managed_of(
        serde_json::to_value(f).unwrap_or_else(|_| json!({})),
        FEED_MANAGED,
    )
}

/// A feed's stored overrides: its intent when it has one, else every setting it holds, set here,
/// so none of them is silently replaced by a default (one from an export without intents).
pub fn stored_of_feed(f: &FeedDef) -> Value {
    if let Some(s) = &f.stored {
        return s.clone();
    }
    let mut format_options = json!({"strict_hostnames": f.format_options.strict_hostnames});
    // What a plain list's missing `domains_as` meant (`exact`), set here too; another format's
    // stays as held, for validation to refuse.
    let domains_as = f
        .format_options
        .domains_as
        .or_else(|| (f.format == FeedFormat::Plain).then_some(super::model::DomainsAs::Exact));
    if let Some(d) = domains_as {
        format_options["domains_as"] = serde_json::to_value(d).unwrap_or(Value::Null);
    }
    json!({
        "update_gates": serde_json::to_value(&f.update_gates).unwrap_or(Value::Null),
        "format_options": format_options,
        "rule_policy": serde_json::to_value(f.rule_policy.resolved(f.is_manual())).unwrap_or(Value::Null),
        "modes": serde_json::to_value(&f.modes).unwrap_or(Value::Null),
    })
}

/// What a save of `f` sends: its own fields and its stored overrides (see [`provider_body`]).
pub fn feed_body(f: &FeedDef) -> Value {
    with_managed(&stored_of_feed(f), &managed_of_feed(f))
}

/// The definition resolved from its intent (or, without one, from every setting it holds) with
/// this release's defaults.
pub fn resolve_feed_definition(f: &FeedDef) -> Result<FeedDef, String> {
    let (mut def, _) = resolve_feed(&managed_of_feed(f), &stored_of_feed(f))?;
    def.system = f.system;
    Ok(def)
}

/// Why a feed runs its last definition `f` rather than what its intent resolves to now: an intent
/// this release can't read, or settings that would be invalid together (a release's new default
/// beside a gate the feed sets, such as a `min_entries` above its own `max_entries`); `Ok` with
/// the definition otherwise. [`refreshed_feed`] and the feed's `/resolved` view decide alike.
pub fn running_feed_definition(f: &FeedDef) -> Result<FeedDef, String> {
    let def = resolve_feed_definition(f)?;
    let now = super::validate::feed_setting_issues(&def);
    if let Some(i) = now.first()
        && super::validate::feed_setting_issues(f).is_empty()
    {
        return Err(format!("its settings would be invalid: {}", i.message));
    }
    Ok(def)
}

/// [`running_feed_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed_feed(f: FeedDef) -> FeedDef {
    match running_feed_definition(&f) {
        Ok(def) => def,
        Err(e) => {
            tracing::warn!(feed = %f.id, error = %e, "a feed's stored intent doesn't resolve; keeping its last definition");
            f
        }
    }
}

/// The feed a provider's selection creates from a `files` entry's settings (`template`): its
/// own fields from the template and core, the template's parsing settings and update gates as
/// its overrides (copied once: an installation side effect, never inherited).
pub fn new_provider_feed(managed: Map<String, Value>, template: Option<&Value>) -> Result<FeedDef, String> {
    let mut managed = managed;
    let mut stored = Map::new();
    if let Some(t) = template.and_then(Value::as_object) {
        for (k, v) in t {
            if FEED_MANAGED.contains(&k.as_str()) {
                managed.entry(k.clone()).or_insert_with(|| v.clone());
            } else {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    resolve_feed(&managed, &Value::Object(stored)).map(|(f, _)| f)
}

/// `GET feeds/{id}/resolved` and `POST feed-drafts/resolve` (#70): a feed's intent, what it
/// inherits, what it runs with, and where each setting comes from.
pub fn feed_view(managed: &Map<String, Value>, stored: &Value) -> View {
    let (format, manual) = feed_kind(managed);
    let r = layers::resolve_with(&feed_defaults(format, manual), None, stored, FEED_LEAVES);
    let mut effective = with_managed(&r.effective, managed);
    // Each rule type's handling as the definition holds it, where it resolves.
    if let Ok((def, _)) = resolve_feed(managed, stored)
        && let (Some(o), Ok(m)) = (effective.as_object_mut(), serde_json::to_value(&def.modes))
    {
        o.insert("modes".into(), m);
    }
    View {
        stored: with_managed(stored, managed),
        inherited: r.inherited.clone(),
        effective,
        provenance: r.provenance,
        chain: vec![
            Layer {
                layer: "defaults".into(),
                id: None,
                title: None,
            },
            Layer {
                layer: "feed".into(),
                id: managed.get("id").and_then(Value::as_str).map(str::to_string),
                title: None,
            },
        ],
        preset_problem: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{DomainsAs, Mode, PolicyOption};

    fn managed(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_provider_inherits_its_presets_source_and_its_modules_defaults() {
        let modules = crate::modules::Catalogues::default();
        let (def, r, preset) = resolve_provider(
            &modules,
            &managed(
                json!({"id": "oisd-big", "name": "OISD", "module": "github", "preset": {"id": "oisd-big"}}),
            ),
            &json!({"config": {"token": "${secret:gh}"}}),
        )
        .unwrap();
        assert_eq!(preset.unwrap().title, "OISD big");
        assert_eq!(
            def.config,
            json!({"owner": "sjhgvr", "repo": "oisd", "branch": "main", "token": "${secret:gh}"})
        );
        assert_eq!(def.trigger, Trigger::default());
        assert_eq!(r.provenance["config.repo"].source, layers::Source::Preset);
        assert_eq!(r.provenance["config.token"].source, layers::Source::Override);
        assert_eq!(r.provenance["trigger"].source, layers::Source::Default);
        assert!(!r.provenance.contains_key("trigger.kind"), "a leaf");
        // An `http` provider's module defaults are resolved on core.
        let (def, r, _) = resolve_provider(
            &modules,
            &managed(json!({"id": "x", "module": "http"})),
            &json!({"config": {"url": "https://example.com/l.txt"}}),
        )
        .unwrap();
        assert_eq!(def.config["archive"], "auto");
        assert_eq!(r.provenance["config.archive"].source, layers::Source::Default);
    }

    #[test]
    fn a_trigger_override_replaces_the_inherited_one_whole() {
        let modules = crate::modules::Catalogues::default();
        let (def, _, _) = resolve_provider(
            &modules,
            &managed(json!({"id": "x", "module": "github"})),
            &json!({"config": {"owner": "o", "repo": "r"}, "trigger": {"kind": "cron", "cron": "0 * * * *"}}),
        )
        .unwrap();
        assert_eq!(def.trigger.kind(), "cron");
        let (own, stored) =
            split_provider(&json!({"id": "x", "module": "github", "config": {}, "files": []}));
        assert!(own.contains_key("files"), "files is the provider's own field");
        assert!(resolve_provider(&modules, &own, &stored).is_ok());
        assert!(
            resolve_provider(
                &modules,
                &managed(json!({"id": "x", "module": "github"})),
                &json!({"configuration": {}}),
            )
            .unwrap_err()
            .contains("unknown field")
        );
    }

    #[test]
    fn a_preset_reference_must_name_a_provider_preset_of_the_module() {
        assert!(
            preset_layer("github", Some(&json!({"id": "hagezi"})))
                .unwrap()
                .is_some()
        );
        assert!(preset_layer("github", Some(&json!({"id": "hagezi", "params": {}}))).is_ok());
        assert!(preset_layer("github", Some(&json!({"id": "hagezi", "params": {"x": 1}}))).is_err());
        assert!(
            preset_layer("http", Some(&json!({"id": "hagezi"})))
                .unwrap_err()
                .contains("github")
        );
        assert!(preset_layer("github", Some(&json!({"id": "private-ipv4"}))).is_err());
        assert!(preset_layer("github", Some(&json!({"id": "gone"}))).is_err());
        assert!(preset_layer("github", Some(&json!({"id": "hagezi", "other": 1}))).is_err());
        assert_eq!(preset_layer("github", None).unwrap(), None);
    }

    /// A release that changes a preset changes the providers that name it, where they don't set
    /// the field; one that drops it leaves a provider with its last definition.
    #[test]
    fn a_preset_that_no_longer_builds_keeps_the_last_definition() {
        let modules = crate::modules::Catalogues::default();
        let p = FeedProviderDef {
            id: "x".into(),
            module: "github".into(),
            config: json!({"owner": "a", "repo": "b"}),
            preset: Some(json!({"id": "gone"})),
            stored: Some(json!({})),
            ..Default::default()
        };
        assert!(resolve_provider_definition(&modules, &p).is_err());
        assert_eq!(refreshed_provider(&modules, p.clone()), p);
    }

    #[test]
    fn a_provider_body_keeps_what_it_inherits_inherited() {
        let modules = crate::modules::Catalogues::default();
        let (mut def, _, _) = resolve_provider(
            &modules,
            &managed(json!({"id": "hagezi", "module": "github", "preset": {"id": "hagezi"}})),
            &json!({}),
        )
        .unwrap();
        def.files
            .push(crate::config::model::FileSelect::new("a.txt".into(), None));
        let body = provider_body(&def);
        assert!(body.get("config").is_none() && body.get("trigger").is_none());
        assert_eq!(body["preset"], json!({"id": "hagezi"}));
        assert_eq!(body["files"][0]["match"], "a.txt");
    }

    #[test]
    fn a_feed_inherits_the_defaults_of_its_format_and_kind() {
        let (f, r) = resolve_feed(
            &managed(json!({"id": "f", "format": "plain", "provider": "p", "file": "x"})),
            &json!({"update_gates": {"max_change_ratio": 0.2}, "modes": {"dns": {"mode": "aggregate", "expire_after": "7d"}}}),
        )
        .unwrap();
        assert_eq!(f.update_gates.max_change_ratio, 0.2);
        assert_eq!(f.update_gates.reject_drop_ratio, Some(0.99), "the code default");
        assert_eq!(f.format_options.domains_as, Some(DomainsAs::Exact));
        assert_eq!(f.rule_policy.redirects, Some(PolicyOption::Drop));
        assert_eq!(f.modes.dns.mode, Mode::Aggregate);
        assert_eq!(f.modes.browser.mode, Mode::Drop);
        assert_eq!(
            r.provenance["update_gates.max_change_ratio"].source,
            layers::Source::Override
        );
        assert_eq!(
            r.provenance["update_gates.reject_drop_ratio"].source,
            layers::Source::Default
        );
        assert_eq!(r.provenance["modes.dns"].source, layers::Source::Override);
        assert_eq!(r.provenance["modes.ip"].source, layers::Source::Default);
        // A manual adblock list keeps every rule kind, and has no `domains_as`.
        let (f, _) = resolve_feed(&managed(json!({"id": "m", "format": "adblock"})), &json!({})).unwrap();
        assert_eq!(f.rule_policy.redirects, Some(PolicyOption::Keep));
        assert_eq!(f.format_options.domains_as, None);
    }

    #[test]
    fn a_feeds_intent_is_checked_at_every_depth() {
        let m = managed(json!({"id": "f", "format": "adblock"}));
        for (bad, what) in [
            (json!({"update_gate": {}}), "unknown field"),
            (json!({"update_gates": {"max_change": 1}}), "unknown field"),
            (
                json!({"modes": {"dns": {"mode": "replace", "x": 1}}}),
                "unknown field",
            ),
            (json!({"rule_policy": {"redirects": null}}), "takes a value"),
            (json!({"format_options": {"domains_as": null}}), "takes a value"),
            (json!({"update_gates": {"max_change_ratio": "x"}}), "feed:"),
            (json!({"modes": {"browser": {}}}), "needs its mode"),
            (
                json!({"modes": {"dns": {"expire_after": "7d"}}}),
                "needs its mode",
            ),
        ] {
            let e = resolve_feed(&m, &bad).unwrap_err();
            assert!(e.contains(what), "{bad}: {e}");
        }
        // `null` is a value where it means one: no lower limit.
        let (f, _) = resolve_feed(&m, &json!({"update_gates": {"min_entries": null}})).unwrap();
        assert_eq!(f.update_gates.min_entries, None);
    }

    #[test]
    fn a_providers_view_and_intent_never_show_a_credential() {
        let modules = crate::modules::Catalogues::default();
        let mut managed = managed(
            json!({"id": "q", "module": "http", "preset": {"id": "x", "params": {"api_key": "hunter2"}}}),
        );
        managed.insert("module".into(), json!("http"));
        let stored = json!({
            "config": {"url": "https://example.com/l", "headers": {"Authorization": "Bearer hunter2"}},
            "trigger": {"kind": "sqs", "queue_url": "https://sqs.eu-west-1.amazonaws.com/123456789012/q",
                        "access_key_id": "AKIAEXAMPLEEXAMPLE", "secret_access_key": "hunter2"}
        });
        let v = provider_view(&modules, &managed, &stored);
        for shown in [&v.stored, &v.effective] {
            let text = shown.to_string();
            assert!(!text.contains("hunter2"), "{text}");
        }
        assert!(!masked_provider(&stored).to_string().contains("hunter2"));
        assert!(
            !masked_provider(&json!("{\"secret\": \"hunter2\"}"))
                .to_string()
                .contains("hunter2")
        );
    }

    #[test]
    fn a_triggers_unknown_or_other_kinds_fields_are_refused() {
        let modules = crate::modules::Catalogues::default();
        let m = managed(json!({"id": "x", "module": "github"}));
        for bad in [
            json!({"trigger": {"kind": "dynamic", "min_spacing": "5m"}}),
            json!({"trigger": {"kind": "dynamic", "cron": "0 * * * *"}}),
            json!({"config": 1}),
        ] {
            assert!(resolve_provider(&modules, &m, &bad).is_err(), "{bad}");
        }
        assert!(resolve_provider(&modules, &m, &json!("text")).is_err());
    }

    #[test]
    fn a_normalized_config_is_set_here_whole_and_a_dropped_key_goes() {
        let mut p = FeedProviderDef {
            module: "http".into(),
            config: json!({"url": "https://a.example/x", "headers": {"A": "1"}, "old": true}),
            stored: Some(
                json!({"config": {"url": "https://a.example/x", "headers": {"A": "1"}, "old": true}}),
            ),
            ..Default::default()
        };
        with_normalized_config(
            &mut p,
            json!({"url": "https://a.example/x", "headers": {"B": "2"}}),
        );
        assert_eq!(
            p.stored,
            Some(json!({"config": {"url": "https://a.example/x", "headers": {"B": "2"}}}))
        );
    }

    /// An older document's provider without an intent: a key its preset sets but the definition
    /// left out was left out on purpose (the default branch), so it stays left out.
    #[test]
    fn an_adopted_providers_left_out_preset_keys_stay_left_out() {
        let p = FeedProviderDef {
            id: "oisd-big".into(),
            module: "github".into(),
            config: json!({"owner": "sjhgvr", "repo": "oisd"}),
            preset: Some(json!({"id": "oisd-big"})),
            ..Default::default()
        };
        let s = stored_of_provider(&p);
        assert_eq!(s["config"]["branch"], Value::Null);
        let def = resolve_provider_definition(&crate::modules::Catalogues::default(), &p).unwrap();
        assert_eq!(def.config["branch"], Value::Null, "not the preset's main");
    }

    /// A release whose module no longer takes what a provider sets keeps the provider on its last
    /// definition, rather than one that would stop core from starting.
    #[test]
    fn an_override_the_module_no_longer_takes_keeps_the_last_definition() {
        let modules = crate::modules::Catalogues::default();
        let p = FeedProviderDef {
            id: "x".into(),
            module: "http".into(),
            config: json!({"url": "https://a.example/x"}),
            stored: Some(json!({"config": {"url": "https://a.example/x", "gone_option": true}})),
            ..Default::default()
        };
        assert_eq!(refreshed_provider(&modules, p.clone()), p);
    }

    #[test]
    fn an_adopted_plain_feed_keeps_its_names_matching_exactly() {
        let f = FeedDef {
            id: "f".into(),
            format: FeedFormat::Plain,
            ..Default::default()
        };
        assert_eq!(stored_of_feed(&f)["format_options"]["domains_as"], "exact");
    }

    /// A release's new default beside a gate the feed sets that would make them invalid together
    /// leaves the feed with its last definition.
    #[test]
    fn a_new_default_that_conflicts_with_a_feeds_own_gate_keeps_the_last_definition() {
        let f = FeedDef {
            id: "f".into(),
            update_gates: UpdateGates {
                min_entries: None,
                max_entries: Some(0),
                ..Default::default()
            },
            stored: Some(json!({"update_gates": {"max_entries": 0}})),
            ..Default::default()
        };
        assert!(running_feed_definition(&f).unwrap_err().contains("min_entries"));
        assert_eq!(refreshed_feed(f.clone()), f);
    }

    /// A release that moves an inherited source to another host keeps a provider that sends
    /// credentials set here on its last source; one without credentials follows the preset.
    #[test]
    fn credentials_never_follow_an_inherited_source_to_another_host() {
        let modules = crate::modules::Catalogues::default();
        let p = |headers: Value| FeedProviderDef {
            id: "firehol".into(),
            module: "http".into(),
            config: json!({"url": "https://old.example/l.netset", "headers": headers}),
            preset: Some(json!({"id": "firehol-level1"})),
            stored: Some(json!({"config": {"headers": headers}})),
            ..Default::default()
        };
        let with_key = p(json!({"Authorization": "${secret:firehol}"}));
        assert!(
            running_provider_definition(&modules, &with_key)
                .unwrap_err()
                .contains("another host")
        );
        assert_eq!(refreshed_provider(&modules, with_key.clone()), with_key);
        let plain = p(json!({"Accept": "text/plain"}));
        assert_eq!(
            refreshed_provider(&modules, plain).config["url"],
            "https://iplists.firehol.org/files/firehol_level1.netset"
        );
    }

    #[test]
    fn a_drafts_effective_trigger_has_its_kinds_defaults() {
        let modules = crate::modules::Catalogues::default();
        let v = provider_view(
            &modules,
            &managed(json!({"module": "github"})),
            &json!({"config": {"owner": "o", "repo": "r"}, "trigger": {"kind": "cron", "cron": "0 3 * * *"}}),
        );
        assert_eq!(v.effective["trigger"]["min_interval"], "2m", "{}", v.effective);
        assert_eq!(
            v.stored["trigger"],
            json!({"kind": "cron", "cron": "0 3 * * *"}),
            "as stored"
        );
    }

    #[test]
    fn a_feed_without_intent_keeps_every_setting_set() {
        let f = FeedDef {
            id: "f".into(),
            update_gates: UpdateGates {
                max_change_ratio: 0.5,
                ..Default::default()
            },
            ..Default::default()
        };
        let s = stored_of_feed(&f);
        assert_eq!(s["update_gates"]["max_change_ratio"], 0.5);
        assert_eq!(s["rule_policy"]["redirects"], "keep", "a manual feed's");
        let body = feed_body(&f);
        assert_eq!(body["id"], "f");
        assert!(body.get("stored").is_none());
    }

    #[test]
    fn a_files_entrys_settings_become_the_new_feeds_overrides() {
        let f = new_provider_feed(
            managed(json!({"id": "p", "name": "P", "provider": "p", "file": "community-threat-1000"})),
            Some(&json!({"format": "plain", "category": "security", "modes": {"dns": {"mode": "aggregate", "expire_after": "7d"}}})),
        )
        .unwrap();
        assert_eq!(f.category, crate::config::model::Category::Security);
        assert_eq!(
            f.stored,
            Some(json!({"modes": {"dns": {"mode": "aggregate", "expire_after": "7d"}}}))
        );
        assert_eq!(f.update_gates, UpdateGates::default());
    }
}
