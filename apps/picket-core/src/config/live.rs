//! Lookup providers with live defaults (#12, decision record 0220, [`super::layers`]): a provider
//! stores its intent (the settings and module config the admin set, and the preset it names);
//! core resolves it on every read from the release's code defaults, the preset as this release
//! builds it, and the overrides.
//!
//! - **Managed** fields never inherit: `id`, `name`, `module`, `cache_generation`, `preset` (the
//!   reference itself), `last_self_test`, `trust_store`.
//! - **Code defaults**: [`LookupSettings`](picket_api::edge_config::LookupSettings)' defaults,
//!   `category: security` and an empty module config (the module applies its own defaults to
//!   fields it is not given).
//! - **Preset** (`preset: {"id", "params"}`): the module's preset with that id, built from its
//!   parameters by this release: its module config and the category it suggests. Installing a
//!   preset has no other effect, and naming one is not a copy: a release that changes the
//!   preset changes every provider that names it, field by field, where the provider didn't set
//!   the field itself.
//! - **Overrides**: anything else the provider stores.
//!
//! The effective definition is what every consumer reads (`Model::lookup_providers`); the
//! intent is kept beside it ([`LookupProviderDef::stored`]) for saving, the UI's provenance and
//! the config export. Core's lookup clients and the edges' configs follow the effective one, so
//! a change of defaults or presets reaches them at the next start with no save.

use serde_json::{Map, Value, json};

use super::layers::{self, Resolved};
use super::model::LookupProviderDef;

/// The fields a provider's layers never set.
/// `proxy` is reserved (#14): it goes to the definition, which refuses any value but null.
/// `trust_store` is a reference to a shared trust store (`config::trust`), like the provider's
/// identity: a preset never chooses whom the provider trusts.
pub const MANAGED: &[&str] = &[
    "id",
    "name",
    "module",
    "cache_generation",
    "preset",
    "last_self_test",
    "proxy",
    "trust_store",
];

/// The code defaults (layer 1): the provider settings' defaults, and the module's own defaults
/// for its config's top-level fields, as its schema states them (`transport`, `qtype`, `rules`
/// for `dns`). Core resolves them itself, so the effective config it shows and sends to edges
/// doesn't depend on which release reads it, and a release that changes one changes the config
/// the edges get.
pub fn defaults(modules: &crate::modules::Catalogues, module: &str) -> Value {
    let mut v = serde_json::to_value(LookupProviderDef::default()).unwrap_or_else(|_| json!({}));
    if let Some(o) = v.as_object_mut() {
        for k in MANAGED {
            o.remove(*k);
        }
        o.insert("config".into(), module_defaults(modules, module));
    }
    v
}

/// The defaults a module's config schema states for its top-level fields.
fn module_defaults(modules: &crate::modules::Catalogues, module: &str) -> Value {
    let mut out = Map::new();
    if let Some(m) = modules.lookups.get(module)
        && let Ok(schema) = serde_json::to_value(m.config_schema())
        && let Some(props) = schema.get("properties").and_then(Value::as_object)
    {
        for (k, p) in props {
            // A `dns` provider's transport follows its group's members (#11): not a default.
            if module == picket_lookup::modules::dns::ID && k == "transport" {
                continue;
            }
            if let Some(d) = p.get("default") {
                out.insert(k.clone(), d.clone());
            }
        }
    }
    Value::Object(out)
}

/// The first stored field the provider has no such setting for, by dotted path: settings are
/// checked at every depth (an unknown one would be kept and never read, and stored verbatim);
/// the module config is the module's to check.
fn unknown_field(stored: &Value, defaults: &Value, prefix: &str) -> Option<String> {
    let (Some(s), Some(d)) = (stored.as_object(), defaults.as_object()) else {
        return None;
    };
    for (k, v) in s {
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match d.get(k) {
            None => return Some(path),
            Some(_) if path == "config" => {}
            Some(dv) if v.is_object() && dv.is_object() => {
                if let Some(p) = unknown_field(v, dv, &path) {
                    return Some(p);
                }
            }
            Some(_) => {}
        }
    }
    None
}

/// The preset a provider names, built by this release.
#[derive(Clone, Debug, PartialEq)]
pub struct PresetLayer {
    pub id: String,
    pub title: String,
    /// Its module config and suggested category, as layer 2.
    pub layer: Value,
}

/// Builds the preset `preset` (`{"id", "params"}`) names for `module`: `Ok(None)` when it names
/// none, an error when the module has no such preset or its parameters don't build.
pub fn preset_layer(
    modules: &crate::modules::Catalogues,
    module: &str,
    preset: Option<&Value>,
) -> Result<Option<PresetLayer>, String> {
    let Some(p) = preset.filter(|p| !p.is_null()) else {
        return Ok(None);
    };
    preset_shape(p)?;
    let id = p
        .get("id")
        .and_then(Value::as_str)
        .ok_or("preset: {\"id\": …, \"params\": …}")?;
    let found = modules
        .lookups
        .presets(module)
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| format!("module {module:?} has no preset {id:?}"))?;
    let params = p.get("params").cloned().unwrap_or(Value::Null);
    let (config, category) = (found.build)(&params).map_err(|e| {
        format!(
            "preset {id:?}: {}",
            crate::util::sanitize_for_message(&format!("{e:#}"), 300)
        )
    })?;
    let mut layer = Map::new();
    layer.insert("config".into(), config);
    if let Some(c) = category {
        layer.insert("category".into(), serde_json::to_value(c).unwrap_or(Value::Null));
    }
    Ok(Some(PresetLayer {
        id: id.to_string(),
        title: found.title.to_string(),
        layer: Value::Object(layer),
    }))
}

/// A preset reference is `{"id", "params"}` and nothing else: a field beside them would be stored
/// and exported unread (a credential pasted there would leave in clear).
pub fn preset_shape(p: &Value) -> Result<(), String> {
    match p.as_object() {
        Some(o) if o.keys().all(|k| k == "id" || k == "params") => Ok(()),
        Some(_) => Err("preset: only \"id\" and \"params\"".into()),
        None => Err("preset: {\"id\": …, \"params\": …}".into()),
    }
}

/// A body's managed fields and its overrides (everything else). A body that isn't an object has
/// neither.
pub fn split(body: &Value) -> (Map<String, Value>, Value) {
    let mut managed = Map::new();
    let mut stored = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if MANAGED.contains(&k.as_str()) {
                managed.insert(k.clone(), v.clone());
            } else {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    (managed, Value::Object(stored))
}

/// Resolves a provider from its managed fields and stored overrides; an error when they don't
/// resolve (an unknown setting, a value of the wrong type). A named preset that doesn't build is
/// left out (validation reports it as `bad_preset`; see [`resolve_definition`]).
pub fn resolve(
    modules: &crate::modules::Catalogues,
    managed: &Map<String, Value>,
    stored: &Value,
) -> Result<(LookupProviderDef, Resolved, Option<PresetLayer>), String> {
    let module = managed.get("module").and_then(Value::as_str).unwrap_or_default();
    let defaults = defaults(modules, module);
    if let Some(k) = unknown_field(stored, &defaults, "") {
        return Err(format!("lookup provider: unknown field {k:?}"));
    }
    // A preset that is named but doesn't build is left out here, so a save gets validation's
    // full report (`bad_preset` beside any other problem); `resolve_definition` refuses it.
    let preset = preset_layer(modules, module, managed.get("preset"))
        .ok()
        .flatten();
    let r = layers::resolve(
        &defaults,
        preset.as_ref().map(|p| (p.id.as_str(), &p.layer)),
        stored,
    );
    let mut full = r.effective.clone();
    if let Some(o) = full.as_object_mut() {
        for (k, v) in managed {
            o.insert(k.clone(), v.clone());
        }
    }
    let mut def: LookupProviderDef =
        serde_json::from_value(full).map_err(|e| format!("lookup provider: {e}"))?;
    def.stored = Some(stored.clone());
    Ok((def, r, preset))
}

/// One layer of a provider's chain, first to last.
#[derive(Clone, Debug, PartialEq, serde::Serialize, schemars::JsonSchema)]
pub struct Layer {
    /// `defaults` (the release's code defaults), `preset` or `provider` (its own overrides).
    pub layer: String,
    /// The preset's or the provider's id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The preset's title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// `GET lookup-providers/{id}/resolved` and `POST lookup-modules/{module}/resolve` (#12, UI need A-11):
/// a provider's intent, what it inherits, what it runs with, and where each field comes from.
/// Credentials typed into a module config are masked throughout, as in any entity the UI reads.
#[derive(Clone, Debug, PartialEq, serde::Serialize, schemars::JsonSchema)]
pub struct View {
    /// What the provider stores: its managed fields (`id`, `name`, `module`, `preset`, …) and
    /// its overrides. A save sends this form: a field it leaves out inherits; a field it holds
    /// is set here, even when its value equals the inherited one.
    pub stored: Value,
    /// What it would run with without its overrides (the code defaults, then its preset): the
    /// value Reset brings back, field by field.
    pub inherited: Value,
    /// The definition it runs with.
    pub effective: Value,
    /// Each leaf field's source, by dotted path (`cache.block_ttl_s`, `config.servers`); lists
    /// are leaves. A key's `~` is written `~0` and its `.` `~1` (`config.headers.X~1Api~1Key`).
    /// Managed fields are left out.
    pub provenance: std::collections::BTreeMap<String, layers::Provenance>,
    /// The layers, first to last.
    pub chain: Vec<Layer>,
    /// Why the preset it names isn't applied (no such preset, parameters that don't build), if so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_problem: Option<String>,
}

fn masked_config(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(c) = v.get_mut("config") {
        *c = super::credentials::mask(c);
    }
    v
}

/// The view of a provider's intent (see [`View`]).
pub fn view(modules: &crate::modules::Catalogues, managed: &Map<String, Value>, stored: &Value) -> View {
    let module = managed.get("module").and_then(Value::as_str).unwrap_or_default();
    let (preset, preset_problem) = match preset_layer(modules, module, managed.get("preset")) {
        Ok(p) => (p, None),
        Err(e) => (None, Some(e)),
    };
    let stored_masked = masked_config(stored);
    let preset_masked = preset.as_ref().map(|p| masked_config(&p.layer));
    let r = layers::resolve(
        &defaults(modules, module),
        preset
            .as_ref()
            .zip(preset_masked.as_ref())
            .map(|(p, l)| (p.id.as_str(), l)),
        &stored_masked,
    );
    let with_managed = |v: &Value| {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            for (k, x) in managed {
                let x = if k == "preset" {
                    super::credentials::mask(x)
                } else {
                    x.clone()
                };
                o.insert(k.clone(), x);
            }
        }
        v
    };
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
    View {
        stored: with_managed(&stored_masked),
        inherited: r.inherited.clone(),
        effective: with_managed(&r.effective),
        provenance: r.provenance,
        chain,
        preset_problem,
    }
}

/// The managed fields of a definition, as a body carries them.
pub fn managed_of(p: &LookupProviderDef) -> Map<String, Value> {
    let v = serde_json::to_value(p).unwrap_or_else(|_| json!({}));
    let mut out = Map::new();
    if let Some(o) = v.as_object() {
        for k in MANAGED {
            if let Some(x) = o.get(*k) {
                out.insert((*k).to_string(), x.clone());
            }
        }
    }
    out
}

/// A provider's stored overrides: its intent when it has one, else every inheritable field of
/// the definition (see [`adopted`]).
pub fn stored_of(p: &LookupProviderDef) -> Value {
    if let Some(s) = &p.stored {
        return s.clone();
    }
    let (_, stored) = split(&serde_json::to_value(p).unwrap_or_else(|_| json!({})));
    stored
}

/// The intent of a definition that has none (one from before #12, or from an export without
/// intents): every field it holds, set here, so none of them is silently replaced by a default.
/// A module config field its preset sets but the definition leaves out was left out on
/// purpose (rules removed, a self-test turned off), so it is set to what leaving it out meant:
/// the module's default, or `null`. The definition keeps its old behaviour until the admin
/// resets fields to inherit.
pub fn adopted(modules: &crate::modules::Catalogues, p: &LookupProviderDef) -> Value {
    let mut stored = stored_of(&LookupProviderDef {
        stored: None,
        ..p.clone()
    });
    let module_defaults = module_defaults(modules, &p.module);
    if let Ok(Some(preset)) = preset_layer(modules, &p.module, p.preset.as_ref())
        && let (Some(preset_cfg), Some(cfg)) = (
            preset.layer.get("config").and_then(Value::as_object),
            stored.get_mut("config").and_then(Value::as_object_mut),
        )
    {
        for k in preset_cfg.keys() {
            if !cfg.contains_key(k) {
                cfg.insert(k.clone(), module_defaults.get(k).cloned().unwrap_or(Value::Null));
            }
        }
    }
    stored
}

/// The definition resolved from its intent (or, without one, from [`adopted`]) with `modules`:
/// this release's defaults and presets.
pub fn resolve_definition(
    modules: &crate::modules::Catalogues,
    p: &LookupProviderDef,
) -> Result<LookupProviderDef, String> {
    // A named preset that doesn't build (a release without it, parameters it refuses) leaves the
    // definition unresolvable: a load keeps the one it had (`refreshed`) and a recovery refuses
    // the backup, rather than running without the preset's settings (for `dns`, its rules).
    preset_layer(modules, &p.module, p.preset.as_ref())?;
    let stored = match &p.stored {
        Some(s) => s.clone(),
        None => adopted(modules, p),
    };
    resolve(modules, &managed_of(p), &stored).map(|(def, _, _)| def)
}

/// [`resolve_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed(modules: &crate::modules::Catalogues, p: LookupProviderDef) -> LookupProviderDef {
    match resolve_definition(modules, &p) {
        Ok(def) => def,
        Err(e) => {
            tracing::warn!(provider = %p.id, error = %e, "a lookup provider's stored intent doesn't resolve; keeping its last definition");
            p
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed(preset: Value) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("id".into(), json!("q9"));
        m.insert("name".into(), json!("Quad9"));
        m.insert("module".into(), json!("dns"));
        m.insert("cache_generation".into(), json!("0123456789abcdef"));
        m.insert("preset".into(), preset);
        m
    }

    #[test]
    fn defaults_then_preset_then_overrides() {
        let modules = crate::modules::Catalogues::default();
        let (def, r, preset) = resolve(
            &modules,
            &managed(json!({"id": "quad9", "params": {}})),
            &json!({"cache": {"clean_ttl_s": 60}, "config": {"rules": [], "servers": {"group": "q9"}}}),
        )
        .unwrap();
        assert_eq!(preset.unwrap().title, "Quad9");
        assert_eq!(
            def.config["self_test"]["name"], "isitblocked.org",
            "from the preset"
        );
        assert_eq!(
            def.config["servers"],
            json!({"group": "q9"}),
            "the provider's group"
        );
        assert!(def.config.get("transport").is_none(), "the group's members say");
        assert_eq!(def.config["rules"], json!([]), "overridden whole");
        assert_eq!(def.settings.cache.clean_ttl_s, 60);
        assert_eq!(def.settings.cache.block_ttl_s, 86_400, "the code default");
        assert_eq!(def.settings.before_answer_timeout_ms, 150);
        assert_eq!(
            r.provenance["config.servers.group"].source,
            layers::Source::Override
        );
        assert_eq!(
            r.provenance["config.self_test.name"].source,
            layers::Source::Preset
        );
        assert_eq!(r.provenance["cache.block_ttl_s"].source, layers::Source::Default);
        assert_eq!(r.provenance["cache.clean_ttl_s"].source, layers::Source::Override);
        assert_eq!(
            r.provenance["config.rules"]
                .inherited
                .as_ref()
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            def.stored,
            Some(json!({"cache": {"clean_ttl_s": 60}, "config": {"rules": [], "servers": {"group": "q9"}}}))
        );
        // Without a preset: the code defaults and the overrides.
        let (def, _, preset) = resolve(
            &modules,
            &managed(Value::Null),
            &json!({"config": {"servers": {"group": "lan"}}}),
        )
        .unwrap();
        assert!(preset.is_none());
        assert_eq!(def.category, crate::config::model::Category::Security);
        assert_eq!(
            def.config["rules"],
            json!([]),
            "the module's own default, resolved on core"
        );
        assert_eq!(def.config["qtype"], "A");
    }

    /// A preset the release can't build leaves the provider unresolvable: a load keeps the
    /// definition it had, never one without the preset's settings.
    #[test]
    fn a_preset_that_no_longer_builds_keeps_the_last_definition() {
        let modules = crate::modules::Catalogues::default();
        let (def, _, _) = resolve(
            &modules,
            &managed(json!({"id": "quad9", "params": {}})),
            &json!({}),
        )
        .unwrap();
        assert_eq!(def.config["rules"].as_array().unwrap().len(), 4);
        assert!(
            resolve_definition(
                &modules,
                &LookupProviderDef {
                    preset: Some(json!({"id": "gone"})),
                    ..def.clone()
                }
            )
            .is_err()
        );
        let renamed = LookupProviderDef {
            preset: Some(json!({"id": "gone", "params": {}})),
            ..def.clone()
        };
        assert_eq!(refreshed(&modules, renamed.clone()), renamed, "kept as it was");
    }

    #[test]
    fn a_definition_without_intent_keeps_every_field_as_set() {
        let p = LookupProviderDef {
            id: "x".into(),
            module: "dns".into(),
            config: json!({"servers": [{"ip": "192.0.2.1", "tls_host": "a.example"}]}),
            ..Default::default()
        };
        let s = stored_of(&p);
        assert_eq!(
            s["before_answer_timeout_ms"], 150,
            "a materialised default stays set"
        );
        assert!(s.get("id").is_none() && s.get("cache_generation").is_none());
    }
}
