//! The UI API's OpenAPI 3.1 document (api.md §7, `/api/ui/v1/openapi.json`) and the route list
//! it describes.
//!
//! **One definition.** Every UI API route is added to a [`Routes`] list together with its
//! operation ([`Op`]): method, path, summary, the Rust types of its request body, response and
//! query string, and its documented errors. `web::api::routes` assembles the list; the router
//! serves exactly it and [`document`] describes exactly it, so a route can't be served
//! undocumented or documented unserved. Body and response schemas come from the Rust types
//! (`schemars`, JSON Schema 2020-12, which OpenAPI 3.1 uses as is), so a field's doc comment is
//! its description, the UI's tooltip text (core.md §12), and the provider config forms use the
//! same schemas. A query parameter's name, type, closed set of values, bounds, description and
//! whether it is required come from the query struct the handler reads (`ApiQuery`), path
//! parameters from the path.
//!
//! **Export and drift.** `picket-core openapi` prints [`document_pretty`] without an instance;
//! `ui/scripts/update-openapi.sh` writes it to `ui/src/api/openapi.json` and generates
//! `ui/src/api/schema.d.ts` from it. A unit test here fails when the committed document differs
//! from the code's, and CI's UI job fails when `schema.d.ts` differs from the committed document.
//!
//! **Adding a route:** add it with its `Op` where the module's other routes are (`routes()`), with
//! `.body::<T>()`, `.ok::<T>()` (or [`page`], [`list`]), `.query::<Q>()` and `.err(..)` as the
//! handler reads and answers.

use std::sync::OnceLock;

use axum::handler::Handler;
use axum::routing::{MethodFilter, MethodRouter};
use schemars::JsonSchema;
use schemars::generate::{SchemaGenerator, SchemaSettings};
use serde_json::{Map, Value, json};

use crate::state::SharedState;

pub(crate) const PREFIX: &str = "/api/ui/v1";

/// The security scheme of the TLS session cookie.
const SESSION_SCHEME: &str = "session";
/// The security scheme of the plain HTTP session cookie.
const PLAIN_SESSION_SCHEME: &str = "sessionPlain";
/// The security scheme of the `X-Picket-UI: 1` header every mutating operation needs.
const UI_SCHEME: &str = "ui";

/// Builds a schema into the document's components and returns the schema to place: usually a
/// `$ref`.
pub type SchemaFn = fn(&mut Components) -> Value;

/// The HTTP method of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

impl Method {
    /// The key the document uses for it.
    fn key(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Delete => "delete",
        }
    }

    /// Whether core's guard requires `X-Picket-UI: 1` for it (`web::protect::is_mutating`).
    fn mutating(self) -> bool {
        !matches!(self, Self::Get)
    }

    fn filter(self) -> MethodFilter {
        match self {
            Self::Get => MethodFilter::GET,
            Self::Post => MethodFilter::POST,
            Self::Put => MethodFilter::PUT,
            Self::Delete => MethodFilter::DELETE,
        }
    }
}

/// A request or response body: its media types and schema.
#[derive(Clone, Copy)]
pub struct Content {
    media: &'static [&'static str],
    schema: SchemaFn,
}

const JSON: &[&str] = &["application/json"];

/// One documented operation; [`Routes::route`] serves it.
pub struct Op {
    method: Method,
    /// Under [`PREFIX`].
    path: String,
    id: String,
    summary: String,
    tag: &'static str,
    /// The request body's media types, each with its schema (none: no body).
    body: Vec<Content>,
    status: &'static str,
    status_desc: &'static str,
    ok: Option<Content>,
    query: Option<fn(&mut Components) -> Vec<Value>>,
    /// Error responses documented by status, each naming its `error.code`s (api.md §2 error
    /// shape); every other error is the `default` response.
    errors: Vec<(&'static str, &'static str)>,
    /// Components the operation's contract names without referencing them (`MetricSeries`).
    uses: Vec<SchemaFn>,
    /// Needs no session (signing in and out; `web::protect` decides, a test compares).
    public: bool,
}

impl Op {
    fn new(
        method: Method,
        path: impl Into<String>,
        id: impl Into<String>,
        summary: impl Into<String>,
        tag: &'static str,
    ) -> Self {
        Self {
            method,
            path: path.into(),
            id: id.into(),
            summary: summary.into(),
            tag,
            body: Vec::new(),
            status: "200",
            status_desc: "Success",
            ok: None,
            query: None,
            errors: Vec::new(),
            uses: Vec::new(),
            public: false,
        }
    }

    /// The operation needs no session: no `security`, no `401` for a missing one.
    pub fn public(mut self) -> Self {
        self.public = true;
        self
    }

    pub fn get(
        path: impl Into<String>,
        id: impl Into<String>,
        summary: impl Into<String>,
        tag: &'static str,
    ) -> Self {
        Self::new(Method::Get, path, id, summary, tag)
    }

    pub fn post(
        path: impl Into<String>,
        id: impl Into<String>,
        summary: impl Into<String>,
        tag: &'static str,
    ) -> Self {
        Self::new(Method::Post, path, id, summary, tag)
    }

    pub fn put(
        path: impl Into<String>,
        id: impl Into<String>,
        summary: impl Into<String>,
        tag: &'static str,
    ) -> Self {
        Self::new(Method::Put, path, id, summary, tag)
    }

    pub fn delete(
        path: impl Into<String>,
        id: impl Into<String>,
        summary: impl Into<String>,
        tag: &'static str,
    ) -> Self {
        Self::new(Method::Delete, path, id, summary, tag)
    }

    /// A JSON request body of type `T` (what the handler's `ApiJson` reads).
    pub fn body<T: JsonSchema>(self) -> Self {
        self.body_with(schema::<T>)
    }

    /// A JSON request body with this schema.
    pub fn body_with(mut self, schema: SchemaFn) -> Self {
        self.body.push(Content { media: JSON, schema });
        self
    }

    /// A request body of other media types (a file sent as it is), any one of `media`; beside a
    /// JSON body when both are declared (the `Content-Type` says which was sent).
    pub fn body_raw(mut self, media: &'static [&'static str], schema: SchemaFn) -> Self {
        self.body.push(Content { media, schema });
        self
    }

    /// The success response: JSON of type `T`.
    pub fn ok<T: JsonSchema>(self) -> Self {
        self.ok_with(schema::<T>)
    }

    /// The success response: JSON with this schema.
    pub fn ok_with(mut self, schema: SchemaFn) -> Self {
        self.ok = Some(Content { media: JSON, schema });
        self
    }

    /// The success response: other media types.
    pub fn ok_raw(mut self, media: &'static [&'static str], schema: SchemaFn) -> Self {
        self.ok = Some(Content { media, schema });
        self
    }

    /// The success status (default `200`).
    pub fn status(mut self, status: &'static str) -> Self {
        self.status = status;
        self
    }

    /// The success response's description (default "Success").
    pub fn status_desc(mut self, desc: &'static str) -> Self {
        self.status_desc = desc;
        self
    }

    /// Success is `204` without a body.
    pub fn no_content(mut self) -> Self {
        self.status = "204";
        self.ok = None;
        self
    }

    /// The query string the handler reads (`ApiQuery<Q>`): each field of `Q` is a parameter.
    pub fn query<Q: JsonSchema>(mut self) -> Self {
        self.query = Some(query_params::<Q>);
        self
    }

    /// Documents an error response: its status and what each of its `error.code`s means.
    pub fn err(mut self, status: &'static str, desc: &'static str) -> Self {
        self.errors.push((status, desc));
        self
    }

    /// A component the operation's contract names (in a description) without a `$ref`.
    pub fn uses(mut self, schema: SchemaFn) -> Self {
        self.uses.push(schema);
        self
    }

    pub fn method(&self) -> Method {
        self.method
    }

    /// The path under `/api/ui/v1`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The operation as the document holds it.
    fn render(&self, c: &mut Components) -> Value {
        let mut params: Vec<Value> = self
            .path
            .split('/')
            .filter_map(|seg| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .map(|name| json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        if let Some(q) = self.query {
            params.extend(q(c));
        }
        if self.method.mutating() {
            params.push(json!({"$ref": "#/components/parameters/UiMutationHeader"}));
        }
        let mut op = json!({
            "operationId": self.id,
            "summary": self.summary,
            "tags": [self.tag],
        });
        if !params.is_empty() {
            op["parameters"] = Value::Array(params);
        }
        if !self.body.is_empty() {
            let mut media = Map::new();
            for b in &self.body {
                if let Value::Object(m) = content(c, b) {
                    media.extend(m);
                }
            }
            op["requestBody"] = json!({"required": true, "content": media});
        }
        let mut responses = Map::new();
        let mut ok = json!({"description": self.status_desc});
        if let Some(body) = &self.ok {
            ok["content"] = content(c, body);
        }
        responses.insert(self.status.into(), ok);
        let error = c.define("Error", crate::web::error::error_schema);
        let error = json!({"application/json": {"schema": error}});
        // The guard asks every mutating request for `X-Picket-UI: 1` before it looks for a
        // session, signing in and out included: the `ui` scheme, with the session where one is
        // needed (both apply together).
        match (self.public, self.method.mutating()) {
            (true, true) => op["security"] = json!([{UI_SCHEME: []}]),
            (true, false) => op["security"] = json!([]),
            (false, true) => {
                op["security"] = json!([
                    {SESSION_SCHEME: [], UI_SCHEME: []},
                    {PLAIN_SESSION_SCHEME: [], UI_SCHEME: []},
                ]);
            }
            (false, false) => {}
        }
        if !self.public {
            responses.insert(
                "401".into(),
                json!({"$ref": "#/components/responses/Unauthenticated"}),
            );
        }
        for (status, desc) in &self.errors {
            responses.insert(
                (*status).into(),
                json!({"description": desc, "content": error.clone()}),
            );
        }
        responses.insert(
            "default".into(),
            json!({"description": "Error", "content": error}),
        );
        op["responses"] = Value::Object(responses);
        for f in &self.uses {
            f(c);
        }
        op
    }
}

fn content(c: &mut Components, body: &Content) -> Value {
    let schema = (body.schema)(c);
    Value::Object(
        body.media
            .iter()
            .map(|m| ((*m).to_string(), json!({"schema": schema.clone()})))
            .collect(),
    )
}

/// The UI API's routes, each with its operation: the router serves them and the document
/// describes them.
pub struct Routes {
    entries: Vec<(Op, MethodRouter<SharedState>)>,
}

impl Default for Routes {
    fn default() -> Self {
        Self::new()
    }
}

impl Routes {
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Serves `handler` for `op`'s method and path.
    pub fn route<H, T>(self, op: Op, handler: H) -> Self
    where
        H: Handler<T, SharedState>,
        T: 'static,
    {
        self.route_with(op, handler, |m| m)
    }

    /// [`Self::route`] with layers on the handler's method router (a body limit of its own).
    pub fn route_with<H, T>(
        mut self,
        op: Op,
        handler: H,
        layers: impl FnOnce(MethodRouter<SharedState>) -> MethodRouter<SharedState>,
    ) -> Self
    where
        H: Handler<T, SharedState>,
        T: 'static,
    {
        let m = layers(axum::routing::on(op.method.filter(), handler));
        self.entries.push((op, m));
        self
    }

    pub fn merge(mut self, other: Routes) -> Self {
        self.entries.extend(other.entries);
        self
    }

    pub fn ops(&self) -> impl Iterator<Item = &Op> {
        self.entries.iter().map(|(op, _)| op)
    }

    /// The router of every route (paths under `/api/ui/v1`, which `web::router` nests it at).
    pub fn into_router(self) -> axum::Router<SharedState> {
        self.entries
            .into_iter()
            .fold(axum::Router::new(), |r, (op, m)| r.route(&op.path, m))
    }
}

/// The document's component schemas while it is built.
pub struct Components {
    generator: SchemaGenerator,
    /// Components made here rather than derived from a type (pages, lists, hand-written shapes).
    made: Map<String, Value>,
}

impl Components {
    fn new() -> Self {
        let generator = SchemaSettings::draft2020_12()
            .with(|s| {
                s.definitions_path = "/components/schemas".into();
                s.meta_schema = None;
            })
            .into_generator();
        Self {
            generator,
            made: Map::new(),
        }
    }

    /// `T`'s schema: a `$ref` to its component (added on first use), or the inline schema of a
    /// type that is never referenced (`Vec<T>`, `String`).
    pub fn schema<T: JsonSchema>(&mut self) -> Value {
        self.generator.subschema_for::<T>().to_value()
    }

    /// A component made here, named `name` and built once (by `make`); returns its `$ref`.
    pub fn define(&mut self, name: &str, make: impl FnOnce(&mut Self) -> Value) -> Value {
        if !self.made.contains_key(name) {
            // A placeholder first, so a component that refers to itself doesn't recurse.
            self.made.insert(name.into(), Value::Bool(true));
            let v = make(self);
            self.made.insert(name.into(), v);
        }
        json!({"$ref": format!("#/components/schemas/{name}")})
    }

    /// Replaces the description of a component made here.
    pub fn describe(&mut self, name: &str, text: &str) {
        if let Some(c) = self.made.get_mut(name).and_then(Value::as_object_mut) {
            c.insert("description".into(), json!(text));
        }
    }

    /// Every component derived from a type so far (unresolved `$ref`s point here).
    pub fn derived(&self) -> &Map<String, Value> {
        self.generator.definitions()
    }

    fn into_map(mut self) -> Map<String, Value> {
        let mut m = self.generator.take_definitions(true);
        m.extend(self.made);
        m
    }
}

/// `T`'s schema ([`Components::schema`]), as a [`SchemaFn`].
pub fn schema<T: JsonSchema>(c: &mut Components) -> Value {
    c.schema::<T>()
}

/// The component name a `$ref` schema names.
fn ref_name(v: &Value) -> Option<&str> {
    v.get("$ref")?.as_str()?.strip_prefix("#/components/schemas/")
}

/// `<T>Page`: a page of `T` items (`web::api::Page`, cursor pagination).
pub fn page<T: JsonSchema>(c: &mut Components) -> Value {
    let item = c.schema::<T>();
    let name = format!(
        "{}Page",
        ref_name(&item).map_or_else(|| T::schema_name().into_owned(), str::to_string)
    );
    let desc = format!(
        "A page of {} items (cursor pagination).",
        name.trim_end_matches("Page")
    );
    c.define(&name, |_| {
        json!({
            "type": "object",
            "description": desc,
            "properties": {
                "items": {"type": "array", "items": item},
                "next_cursor": {"type": ["string", "null"], "description": "Pass as `cursor` for the next page; null on the last page."}
            },
            "required": ["items", "next_cursor"]
        })
    })
}

/// `Empty`: a JSON body the handler ignores (the UI sends `{}`).
pub fn empty(c: &mut Components) -> Value {
    c.define("Empty", |_| {
        json!({"type": "object", "description": "An empty JSON object, ignored: the operation takes no input."})
    })
}

/// `<T>List`: an array of `T` (a list answered whole).
pub fn list<T: JsonSchema>(c: &mut Components) -> Value {
    let item = c.schema::<T>();
    let name = format!(
        "{}List",
        ref_name(&item).map_or_else(|| T::schema_name().into_owned(), str::to_string)
    );
    c.define(&name, |_| json!({"type": "array", "items": item}))
}

/// The query parameters of a query struct: one per property of its schema (flattened structs
/// included), each with the field's doc comment as its description and its schema reduced to
/// what a query string holds ([`param_schema`]); required when the field isn't an `Option` (nor
/// defaulted).
fn query_params<Q: JsonSchema>(c: &mut Components) -> Vec<Value> {
    let root = c.generator.root_schema_for::<Q>().to_value();
    let required: Vec<&str> = root["required"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(props) = root["properties"].as_object() else {
        return Vec::new();
    };
    props
        .iter()
        .map(|(name, s)| {
            let resolved = resolve(c.derived(), s);
            let mut p = json!({
                "name": name,
                "in": "query",
                "required": required.contains(&name.as_str()),
                "schema": param_schema(c.derived(), s),
            });
            if let Some(d) = s.get("description").or_else(|| resolved.get("description")) {
                p["description"] = d.clone();
            }
            p
        })
        .collect()
}

/// Follows a `$ref` (and `Option`'s `anyOf: [T, null]`) to the schema it names.
fn resolve(defs: &Map<String, Value>, s: &Value) -> Value {
    let mut cur = s.clone();
    for _ in 0..8 {
        if let Some(name) = ref_name(&cur) {
            cur = defs.get(name).cloned().unwrap_or(Value::Null);
            continue;
        }
        let non_null: Vec<&Value> = cur["anyOf"]
            .as_array()
            .map(|a| a.iter().filter(|v| v["type"] != "null").collect())
            .unwrap_or_default();
        if let [one] = non_null[..] {
            cur = one.clone();
            continue;
        }
        break;
    }
    cur
}

/// A query parameter's schema as a query string holds it: its type without `null` (left out is
/// what an `Option` means here), its closed set of values as an `enum` (a Rust enum's variants
/// too), and its bounds. Formats and descriptions are left out (the description is the
/// parameter's).
fn param_schema(defs: &Map<String, Value>, s: &Value) -> Value {
    let s = resolve(defs, s);
    let mut out = Map::new();
    let ty = match &s["type"] {
        Value::Array(a) => {
            let t: Vec<&Value> = a.iter().filter(|t| *t != "null").collect();
            match t[..] {
                [one] => one.clone(),
                _ => Value::Array(t.into_iter().cloned().collect()),
            }
        }
        Value::Null => Value::Null,
        t => t.clone(),
    };
    let consts: Vec<Value> = s["oneOf"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.get("const").cloned()).collect())
        .unwrap_or_default();
    let values: Option<Vec<Value>> = s["enum"]
        .as_array()
        .map(|a| a.iter().filter(|v| !v.is_null()).cloned().collect())
        .or((!consts.is_empty()).then_some(consts));
    match (ty, &values) {
        (Value::Null, Some(_)) => {
            out.insert("type".into(), json!("string"));
        }
        (Value::Null, None) => {}
        (t, _) => {
            out.insert("type".into(), t);
        }
    }
    if let Some(v) = values {
        out.insert("enum".into(), Value::Array(v));
    }
    for k in ["minimum", "maximum"] {
        if let Some(v) = s.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    Value::Object(out)
}

/// A schemars transform (`#[schemars(transform = sent_always)]`) for a response type that sends
/// every field, null where it has no value: each property is required, so the UI's generated
/// type has no optional fields (api.md §7). Only for types that never skip a field (a test
/// serialises each one).
pub fn sent_always(schema: &mut schemars::Schema) {
    let Some(obj) = schema.as_object_mut() else { return };
    let keys: Vec<Value> = obj
        .get("properties")
        .and_then(Value::as_object)
        .map(|p| p.keys().cloned().map(Value::String).collect())
        .unwrap_or_default();
    if !keys.is_empty() {
        obj.insert("required".into(), Value::Array(keys));
    }
}

/// The catalog of every series core records or receives (core.md §10, `metrics::HEARTBEAT_SERIES`
/// and `metrics::CORE_SERIES`): the base names `GET metrics` takes, as an enum, with each one's
/// kind and label keys under `x-picket-series`. The UI's types and its check that it renders every
/// series are generated from it. `GET metrics` names it ([`Op::uses`]).
pub fn metric_series(c: &mut Components) -> Value {
    c.define("MetricSeries", |_| metric_series_schema())
}

fn metric_series_schema() -> Value {
    let all: Vec<&crate::metrics::Series> = crate::metrics::all_series().collect();
    let entry = |s: &crate::metrics::Series| {
        let kind = serde_json::to_value(s.kind).unwrap_or(Value::Null);
        let family = crate::metrics::export::family(s);
        (
            s.name.to_string(),
            json!({"kind": kind, "labels": s.labels, "family": family}),
        )
    };
    let info: Map<String, Value> = all.iter().map(|s| entry(s)).collect();
    let export_only: Map<String, Value> = crate::metrics::export::export_only().map(|s| entry(&s)).collect();
    json!({
        "type": "string",
        "description": "A series core records (core.md §10), by its base name: a heartbeat field path \
            with map keys left out (`upstream.queries`; ask `upstream.<id>.queries` for one key), or \
            core's own series name. A histogram (`histogram`, `corehistogram`) is charted as \
            `<name>.p50` or `<name>.p99`. `x-picket-series` gives each one's kind, label keys and \
            Prometheus family in `GET /metrics`; `x-picket-export-only` the families only the export \
            holds (the job lanes, `GET jobs`; each bundle's current version's statistics, `GET \
            bundles/{id}/versions`).",
        "enum": all.iter().map(|s| s.name).collect::<Vec<_>>(),
        "x-picket-series": info,
        "x-picket-export-only": export_only,
    })
}

/// `SettingsPatch`, a `PUT settings` body as `settings::apply_patch` reads it (api.md §7): each
/// settings key (`settings::KEYS`) is its Settings schema or `null`, which resets it to the
/// default; the groups above the keys are objects of their parts, never `null` (refused). Dotted
/// keys (`"web.port"`) work too, so a group doesn't forbid other properties. `lanca.rotate_from`
/// asks for a LAN CA rotation (core.md §11).
pub fn settings_patch(c: &mut Components) -> Value {
    c.schema::<crate::settings::Settings>();
    let schemas = c.derived().clone();
    c.define("SettingsPatch", |_| settings_patch_schema(&schemas))
}

fn settings_patch_schema(schemas: &Map<String, Value>) -> Value {
    let resolve = |n: &Value| -> Value {
        n["$ref"]
            .as_str()
            .and_then(|r| r.strip_prefix("#/components/schemas/"))
            .and_then(|name| schemas.get(name))
            .cloned()
            .unwrap_or_else(|| n.clone())
    };
    let group = || json!({"type": "object", "properties": {}});
    let mut root = group();
    root["description"] = json!(
        "A PUT settings body: any part of Settings as a nested (or dotted) partial object, null resetting a key to its default, plus lanca.rotate_from to ask for a LAN CA rotation (core.md §11)."
    );
    let settings = resolve(&json!({"$ref": "#/components/schemas/Settings"}));
    for key in crate::settings::KEYS {
        let parts: Vec<&str> = key.split('.').collect();
        let (mut full, mut node) = (settings.clone(), &mut root);
        for (i, part) in parts.iter().enumerate() {
            let own = full["properties"][*part].clone();
            let Some(props) = node["properties"].as_object_mut() else {
                break;
            };
            if i + 1 == parts.len() {
                let mut leaf = json!({"anyOf": [own, {"type": "null"}]});
                if let Some(d) = resolve(&own).get("description") {
                    leaf["description"] = d.clone();
                }
                props.insert((*part).to_string(), leaf);
                break;
            }
            full = resolve(&own);
            let next = props.entry((*part).to_string()).or_insert_with(group);
            if let Some(d) = full.get("description") {
                next["description"] = d.clone();
            }
            node = next;
        }
    }
    root["properties"]["lanca"]["properties"]["rotate_from"] = json!({
        "type": ["string", "null"],
        "description": "With other lanca.zones: the current LAN CA root's fingerprint (lanca.fingerprint in GET settings), confirming a rotation to a new root that every device must trust again. Other zones without it, or with null (the same as leaving it out), are refused (422); a root that is no longer the current one is refused (409, error.code lanca_root_changed). Ignored when lanca.zones doesn't change."
    });
    root
}

/// Builds the document from the routes `web::api::routes` serves.
pub fn document() -> Value {
    document_of(&super::api::routes())
}

/// The document of a route list.
fn document_of(routes: &Routes) -> Value {
    let mut c = Components::new();
    let mut ops: Vec<&Op> = routes.ops().collect();
    ops.sort_by(|a, b| (&a.path, a.method).cmp(&(&b.path, b.method)));
    let mut paths = Map::new();
    for op in ops {
        let rendered = op.render(&mut c);
        let item = paths
            .entry(format!("{PREFIX}{}", op.path))
            .or_insert_with(|| json!({}));
        item[op.method.key()] = rendered;
    }
    let error = c.define("Error", crate::web::error::error_schema);
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Picket core UI API",
            "version": picket_api::release_version(),
            "description": "The UI API of picket-core (api.md §7). Every operation but signing in and out needs a session: `POST session` checks the administrator's password and sets the session cookie, which the browser then sends. Mutating requests need `X-Picket-UI: 1` and, when the browser sends an Origin, the page's own. Bodies are JSON (`application/json`), except a feed's file, sent as it is (`text/plain` or `application/octet-stream`); another media type is 415.",
        },
        "paths": paths,
        "components": {
            "schemas": c.into_map(),
            "parameters": {
                "UiMutationHeader": {
                    "name": "X-Picket-UI",
                    "in": "header",
                    "required": true,
                    "schema": {"type": "string", "const": "1"},
                },
            },
            "responses": {
                "Unauthenticated": {
                    "description": "No current session, by `error.code`: `unauthenticated`: the request carried no session cookie. `session_expired`: its cookie names no current session (signed out, idle or lifetime expiry, a password change, a restart); the response clears the cookie. Sign in again (`POST session`).",
                    "content": {"application/json": {"schema": error}},
                },
            },
            "securitySchemes": {
                UI_SCHEME: {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Picket-UI",
                    "description": "Every mutating operation (POST, PUT, DELETE), signing in and out included, needs the header `X-Picket-UI: 1`, with exactly that value. Core checks it before the session or the body and refuses a request without it with 403 (`error.code` `forbidden`). A cross-site form can't set it, and setting it from another origin needs a CORS preflight, which core refuses.",
                },
                SESSION_SCHEME: {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": super::session::TLS_COOKIE,
                    "description": "The Secure, HttpOnly session cookie set over TLS (SameSite=Strict, Path=/).",
                },
                PLAIN_SESSION_SCHEME: {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": super::session::PLAIN_COOKIE,
                    "description": "The HttpOnly session cookie set when web.tls is off (SameSite=Strict, Path=/).",
                },
            },
        },
        "security": [{SESSION_SCHEME: []}, {PLAIN_SESSION_SCHEME: []}],
    })
}

/// The document as JSON text, built once.
pub fn document_json() -> String {
    static DOC: OnceLock<String> = OnceLock::new();
    DOC.get_or_init(|| serde_json::to_string(&document()).unwrap_or_else(|_| "{}".into()))
        .clone()
}

/// The document as `picket-core openapi` prints it and `ui/src/api/openapi.json` holds it: pretty
/// JSON (keys sorted, two-space indents) and a final newline, so a regenerated copy diffs cleanly.
pub fn document_pretty() -> String {
    let mut s = serde_json::to_string_pretty(&document()).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::api::ENTITY_ROUTES;

    #[test]
    fn metric_series_lists_every_series_with_its_kind_and_labels() {
        let d = document();
        let m = &d["components"]["schemas"]["MetricSeries"];
        let names: Vec<&str> = m["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            names.len(),
            crate::metrics::HEARTBEAT_SERIES.len() + crate::metrics::CORE_SERIES.len()
        );
        for s in crate::metrics::all_series() {
            assert!(names.contains(&s.name), "{}", s.name);
            assert_eq!(
                m["x-picket-series"][s.name]["labels"],
                json!(s.labels),
                "{}",
                s.name
            );
        }
        assert_eq!(m["x-picket-series"]["lookup_call_ms"]["kind"], "corehistogram");
        assert_eq!(
            m["x-picket-series"]["feed_records"]["family"],
            "picket_feed_records"
        );
        assert_eq!(
            m["x-picket-series"]["log_records"]["family"],
            "picket_log_records_total"
        );
        assert_eq!(
            m["x-picket-export-only"]["bundle_hot_keys"]["labels"],
            json!(["bundle"])
        );
        assert_eq!(
            m["x-picket-export-only"]["metrics_dropped"]["family"],
            "picket_metrics_dropped_total"
        );
        assert_eq!(m["x-picket-series"]["upstream.rtt_ms"]["kind"], "histogram");
    }

    /// #145: the UI's copy of this document (ui/src/api/openapi.json, which ui/src/api/schema.d.ts
    /// is generated from) is exactly the code's, byte for byte: a route, field, description or
    /// series changed here without regenerating the copy fails CI. The first differing line is
    /// shown; ui/scripts/update-openapi.sh regenerates both files.
    #[test]
    fn the_uis_document_is_the_codes() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/src/api/openapi.json");
        let ui = std::fs::read_to_string(&path).unwrap();
        let code = document_pretty();
        if ui != code {
            let (n, (a, b)) = ui
                .lines()
                .chain(std::iter::repeat(""))
                .zip(code.lines().chain(std::iter::repeat("")))
                .enumerate()
                .find(|(_, (a, b))| a != b)
                .unwrap_or((0, ("", "")));
            panic!(
                "ui/src/api/openapi.json differs from the code's document at line {}:\n  committed: {a}\n  code:      {b}\nrun ui/scripts/update-openapi.sh and commit both files",
                n + 1
            );
        }
    }

    /// The router serves exactly the documented operations: each (path, method) once (axum
    /// refuses an overlap when the router is built), each operation id once.
    #[test]
    fn every_route_is_served_and_documented_once() {
        let routes = crate::web::api::routes();
        let mut seen = std::collections::BTreeSet::new();
        let mut ids = std::collections::BTreeSet::new();
        for op in routes.ops() {
            assert!(op.path.starts_with('/'), "{}", op.path);
            assert!(
                seen.insert((op.path.clone(), op.method)),
                "{:?} {} twice",
                op.method,
                op.path
            );
            assert!(ids.insert(op.id.clone()), "operation id {} twice", op.id);
        }
        let d = document();
        let documented: usize = d["paths"]
            .as_object()
            .unwrap()
            .values()
            .map(|item| item.as_object().unwrap().len())
            .sum();
        assert_eq!(documented, seen.len());
        let _router = crate::web::api::router();
    }

    fn http_method(m: Method) -> axum::http::Method {
        match m {
            Method::Get => axum::http::Method::GET,
            Method::Post => axum::http::Method::POST,
            Method::Put => axum::http::Method::PUT,
            Method::Delete => axum::http::Method::DELETE,
        }
    }

    /// The session and mutation-header requirements match the request guard.
    #[test]
    fn operation_protections_match_the_guard() {
        let doc = document();
        let header = &doc["components"]["parameters"]["UiMutationHeader"];
        assert_eq!(header["name"], "X-Picket-UI");
        assert_eq!(header["in"], "header");
        assert_eq!(header["required"], true);
        assert_eq!(header["schema"], json!({"type": "string", "const": "1"}));

        let mut public = Vec::new();
        for op in crate::web::api::routes().ops() {
            let method = http_method(op.method);
            let path = format!("{PREFIX}{}", op.path);
            assert_eq!(
                op.public,
                crate::web::protect::signs_in_or_out(&method, &path),
                "{method} {path}"
            );
            let rendered = &doc["paths"][&path][op.method.key()];
            let mutating = crate::web::protect::is_mutating(&method);
            let headers = rendered["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["$ref"] == "#/components/parameters/UiMutationHeader")
                .count();
            assert_eq!(headers, usize::from(mutating), "{method} {path}");
            let security = match (op.public, mutating) {
                (true, true) => Some(json!([{UI_SCHEME: []}])),
                (true, false) => Some(json!([])),
                (false, true) => Some(json!([
                    {SESSION_SCHEME: [], UI_SCHEME: []},
                    {PLAIN_SESSION_SCHEME: [], UI_SCHEME: []},
                ])),
                (false, false) => None,
            };
            assert_eq!(rendered.get("security"), security.as_ref(), "{method} {path}");
            if op.public {
                public.push(op.id.clone());
            }
        }
        assert_eq!(public, ["signIn", "signOut"]);
    }

    /// #145: every operation the guard refuses without `X-Picket-UI: 1` (each mutating one,
    /// signing in and out included) requires the `ui` header scheme, together with the session
    /// where the guard wants one; no other operation names it. A generated client therefore sends
    /// the header exactly where core asks for it.
    #[test]
    fn mutations_require_the_ui_header_as_the_guard_does() {
        let d = document();
        let scheme = &d["components"]["securitySchemes"][UI_SCHEME];
        assert_eq!(scheme["type"], "apiKey");
        assert_eq!(scheme["in"], "header");
        assert_eq!(scheme["name"], "X-Picket-UI");
        assert!(
            scheme["description"]
                .as_str()
                .unwrap()
                .contains("`X-Picket-UI: 1`")
        );
        let mut mutations = Vec::new();
        for op in crate::web::api::routes().ops() {
            let method = http_method(op.method);
            let path = format!("{PREFIX}{}", op.path);
            let rendered = &d["paths"][&path][op.method.key()];
            // An operation's own `security` replaces the document's.
            let alternatives = rendered
                .get("security")
                .unwrap_or(&d["security"])
                .as_array()
                .unwrap();
            let header = crate::web::protect::is_mutating(&method);
            assert!(
                alternatives.iter().all(|a| a.get(UI_SCHEME).is_some() == header),
                "{method} {path}"
            );
            if header {
                mutations.push(op.id.clone());
            }
        }
        for id in [
            "signIn",
            "signOut",
            "createProfiles",
            "putSettings",
            "deleteProfiles",
        ] {
            assert!(mutations.iter().any(|m| m == id), "{id}");
        }
        let sign_in = &d["paths"][format!("{PREFIX}/session")]["post"];
        assert_eq!(sign_in["security"], json!([{UI_SCHEME: []}]));
        assert!(
            d["paths"][format!("{PREFIX}/profiles")]["get"]
                .get("security")
                .is_none()
        );
    }

    #[test]
    fn either_transport_cookie_authenticates_a_session() {
        let d = document();
        assert_eq!(
            d["security"],
            json!([{SESSION_SCHEME: []}, {PLAIN_SESSION_SCHEME: []}])
        );
        for (scheme, cookie) in [
            (SESSION_SCHEME, crate::web::session::TLS_COOKIE),
            (PLAIN_SESSION_SCHEME, crate::web::session::PLAIN_COOKIE),
        ] {
            let s = &d["components"]["securitySchemes"][scheme];
            assert_eq!(s["type"], "apiKey");
            assert_eq!(s["in"], "cookie");
            assert_eq!(s["name"], cookie);
        }
    }

    #[test]
    fn document_is_3_1_and_complete() {
        let d = document();
        assert_eq!(d["openapi"], "3.1.0");
        let paths = d["paths"].as_object().unwrap();
        for r in ENTITY_ROUTES {
            assert!(paths.contains_key(&format!("{PREFIX}/{}", r.path)), "{}", r.path);
            assert!(
                paths.contains_key(&format!("{PREFIX}/{}/{{id}}", r.path)),
                "{}",
                r.path
            );
        }
        assert!(paths.contains_key("/api/ui/v1/edges/pending/{fp}/approve"));
        for p in [
            "/api/ui/v1/feed-providers/{id}/check",
            "/api/ui/v1/feed-providers/{id}/files",
            "/api/ui/v1/feed-providers/{id}/listing",
            "/api/ui/v1/download-modules",
            "/api/ui/v1/feeds/{id}/export",
            "/api/ui/v1/feeds/import",
            "/api/ui/v1/feeds/{id}/import",
            "/api/ui/v1/feeds/{id}/file",
            "/api/ui/v1/feeds/{id}/file/lines",
            "/api/ui/v1/feed-presets",
            "/api/ui/v1/bundle-status",
            "/api/ui/v1/bundles/{id}/status",
            "/api/ui/v1/bundles/{id}/versions",
            "/api/ui/v1/bundles/{id}/safety-findings",
            "/api/ui/v1/bundles/{id}/public-suffixes",
            "/api/ui/v1/bundles/{id}/build",
            "/api/ui/v1/bundles/{id}/explain",
            "/api/ui/v1/browser-lists",
            "/api/ui/v1/lookup-modules",
            "/api/ui/v1/lookup-modules/{module}/presets/{preset}",
            "/api/ui/v1/lookup-providers/{id}/flush",
            "/api/ui/v1/lookup-providers/{id}/test",
            "/api/ui/v1/lookup-providers/{id}/status",
            "/api/ui/v1/temp-allows",
        ] {
            assert!(paths.contains_key(p), "{p}");
        }
        let schemas = d["components"]["schemas"].as_object().unwrap();
        for s in [
            "ProfileDef",
            "FeedDef",
            "FeedProviderDef",
            "Settings",
            "Alert",
            "Error",
            "ProfileDefPage",
            "Issue",
            "BundleDetail",
            "Explanation",
            "VersionViewPage",
        ] {
            assert!(schemas.contains_key(s), "{s}");
        }
        // Every $ref resolves.
        let text = serde_json::to_string(&d).unwrap();
        for part in text.split("\"$ref\":\"#/components/schemas/").skip(1) {
            let name = part.split('"').next().unwrap();
            assert!(schemas.contains_key(name), "dangling $ref {name}");
        }
        // Field descriptions (UI tooltips) come through.
        let p = serde_json::to_string(&schemas["ProfileDef"]).unwrap();
        assert!(p.contains("trial"), "{p}");

        // Profile lookup provider fields use consistent naming and carry descriptions.
        let profile_props = schemas["ProfileDef"]["properties"].as_object().unwrap();
        for old in ["lookups", "lookup_budget_ms", "alert_providers"] {
            assert!(!profile_props.contains_key(old), "ProfileDef still has {old}");
        }
        for field in ["lookup_providers", "before_answer_budget_ms", "traffic_alerts"] {
            let desc = profile_props[field]["description"].as_str().unwrap_or_default();
            assert!(!desc.is_empty(), "ProfileDef.{field} missing description");
        }
        let att_props = schemas["LookupAttachment"]["properties"].as_object().unwrap();
        for field in ["provider", "timing", "include_bundles", "exclude_bundles"] {
            let desc = att_props[field]["description"].as_str().unwrap_or_default();
            assert!(!desc.is_empty(), "LookupAttachment.{field} missing description");
        }
        let mode_variants = schemas["LookupTiming"]["oneOf"].as_array().unwrap();
        assert_eq!(mode_variants.len(), 2);
        for v in mode_variants {
            let desc = v["description"].as_str().unwrap_or_default();
            assert!(!desc.is_empty(), "LookupTiming variant missing description: {v}");
        }
    }
}

#[cfg(test)]
mod name_tests {
    #[test]
    fn same_named_types_stay_apart() {
        let d = super::document();
        let s = &d["components"]["schemas"];
        let issue = serde_json::to_string(&s["Issue"]).unwrap();
        let alert = serde_json::to_string(&s["Alert"]).unwrap();
        // Issue.severity is error|warning; Alert.severity is info|warning|critical.
        let issue_ref = s["Issue"]["properties"]["severity"]["$ref"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let alert_ref = s["Alert"]["properties"]["severity"]["$ref"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert_ne!(issue_ref, alert_ref, "{issue}\n{alert}");
    }
}

#[cfg(test)]
mod tooltip_tests {
    /// F8 (core.md §12 Rule policy controls): each rule-policy switch's description, the UI's
    /// tooltip, names the rules it covers with an example, what `keep` lets the feed do and its
    /// default (manual feeds keep all three); `browser_changes` also says it has no effect while
    /// the `browser` mode is `drop`.
    #[test]
    fn rule_policy_switches_describe_their_rules_keep_and_default() {
        let d = super::document();
        let props = &d["components"]["schemas"]["RulePolicy"]["properties"];
        for (field, covers, default) in [
            (
                "redirects",
                "$dnsrewrite",
                "Default `drop` (manual feeds: `keep`)",
            ),
            ("client_rules", "$client", "Default `drop` (manual feeds: `keep`)"),
            ("browser_changes", "+js(", "Default `keep`"),
        ] {
            let desc = props[field]["description"].as_str().unwrap_or_default();
            assert!(desc.contains(covers), "{field}: {desc}");
            assert!(desc.contains("`keep` lets the feed"), "{field}: {desc}");
            assert!(desc.contains(default), "{field}: {desc}");
        }
        let b = props["browser_changes"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(
            b.contains("No effect while the feed's `browser` mode is `drop`"),
            "{b}"
        );
        // The job event's data is documented too (api.md §7 UI WebSocket).
        let job = &d["components"]["schemas"]["JobEvent"]["properties"];
        for k in [
            "phase",
            "run",
            "job",
            "outcome",
            "ms",
            "coalesced",
            "dropped",
            "heavy_running",
            "light_depth",
        ] {
            assert!(job.get(k).is_some(), "JobEvent.{k}: {job}");
        }
    }

    /// C10 (api.md §7: the UI's client is generated from the document): query parameters carry
    /// their type, their closed set of values and whether they are required; evidence items and
    /// cross-check queue items are typed schemas; every UI event's data is in `UiEventFrame`.
    #[test]
    fn parameters_events_and_items_are_typed() {
        let d = super::document();
        let param = |path: &str, method: &str, name: &str| -> serde_json::Value {
            d["paths"][format!("/api/ui/v1{path}")][method]["parameters"]
                .as_array()
                .unwrap_or_else(|| panic!("{path}: no parameters"))
                .iter()
                .find(|p| p["name"] == name)
                .cloned()
                .unwrap_or_else(|| panic!("{path} {name}"))
        };
        let top = param("/top", "get", "kind");
        assert_eq!(top["required"], true, "{top}");
        assert_eq!(
            top["schema"]["enum"],
            serde_json::json!(["blocked", "allowed", "clients"])
        );
        let w = param("/top", "get", "window");
        assert_eq!(w["required"], false);
        assert_eq!(w["schema"]["enum"], serde_json::json!(["1h", "6h", "24h", "72h"]));
        assert_eq!(param("/top", "get", "limit")["schema"]["type"], "integer");
        assert_eq!(param("/trial-results", "get", "profile")["required"], true);
        assert_eq!(param("/metrics", "get", "series")["required"], true);
        let kinds = param("/alerts", "get", "kind");
        assert!(
            kinds["schema"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == "category_blocked"),
            "{kinds}"
        );
        assert_eq!(
            param("/temp-allows", "get", "state")["schema"]["enum"],
            serde_json::json!(["active", "recent", "all"])
        );
        assert_eq!(
            param("/feeds/{id}/import", "post", "redirects")["schema"]["enum"],
            serde_json::json!(["drop", "keep"])
        );
        assert_eq!(param("/feeds/{id}/entries", "get", "id")["required"], true);
        assert_eq!(
            param("/lookup-providers/{id}", "put", "clear_cached_verdicts")["schema"]["type"],
            "boolean"
        );
        // Evidence paging.
        assert_eq!(
            param("/alerts/{id}/evidence", "get", "limit")["schema"]["type"],
            "integer"
        );
        param("/alerts/{id}/evidence", "get", "cursor");
        let s = &d["components"]["schemas"];
        let items = serde_json::to_string(&s["EvidenceView"]["properties"]["items"]).unwrap();
        assert!(items.contains("EvidenceRecord"), "{items}");
        for k in ["qname", "lookups", "versions", "response", "decision"] {
            assert!(
                serde_json::to_string(&s["EvidenceRecord"]).unwrap().contains(k),
                "EvidenceRecord.{k}"
            );
        }
        for k in ["next_cursor", "total"] {
            assert!(
                s["EvidenceView"]["properties"].get(k).is_some(),
                "EvidenceView.{k}"
            );
        }
        let cc = serde_json::to_string(&s["DnssecQueue"]["properties"]["crosscheck_items"]).unwrap();
        assert!(cc.contains("CrosscheckQueueItem"), "{cc}");
        // The event union: one variant per frame type, its data a component.
        let variants = s["UiEventFrame"]["oneOf"].as_array().unwrap();
        let types = super::super::events::FRAME_TYPES;
        assert_eq!(variants.len(), types.len());
        for (v, (t, _)) in variants.iter().zip(types) {
            assert_eq!(v["properties"]["type"]["const"], *t);
            let data = v["properties"]["data"]["$ref"].as_str().unwrap_or_default();
            let name = data.strip_prefix("#/components/schemas/").unwrap_or_default();
            assert!(s.get(name).is_some(), "{t}: {data}");
        }
        let frame = serde_json::to_string(&s["UiEventFrame"]).unwrap();
        for t in ["temp_allow", "dnssec"] {
            assert!(frame.contains(t), "{t}");
        }
        assert!(
            !frame.contains("\"restore\""),
            "an instance recovery restarts core: no event"
        );
        assert!(s["TempAllowView"]["properties"]["state"].is_object());
        assert!(s["Device"]["properties"]["macs"].is_object());
    }

    /// The largest `limit` an operation's handler accepts (`web::api::limit_param`), by path.
    fn limit_max(path: &str) -> usize {
        match path {
            "/top" => crate::logs::query::TOP_MAX,
            "/alerts/{id}/evidence" => crate::logs::query::EVIDENCE_PAGE_MAX,
            "/logs" => crate::logs::query::MAX_LIMIT,
            "/dnssec/queue" | "/dnssec/results" => crate::dnssec::api::MAX_LIST,
            "/devices" => crate::logs::api::DEVICES_MAX,
            _ => crate::web::api::MAX_LIMIT,
        }
    }

    /// F7 (api.md §7: the UI's client is generated from the document): every `limit` declares
    /// 1 to the maximum its handler accepts (`top` 100, the rest 500), and every numeric parameter
    /// has both bounds, none of them 0 (the handlers refuse 0).
    #[test]
    fn numeric_parameters_declare_the_bounds_core_enforces() {
        let d = super::document();
        let mut limits = 0;
        for (path, item) in d["paths"].as_object().unwrap() {
            for (method, op) in item.as_object().unwrap() {
                for p in op["parameters"].as_array().into_iter().flatten() {
                    let s = &p["schema"];
                    if s["type"] == "integer" || s["type"] == "number" {
                        assert!(s["minimum"].as_f64().unwrap() > 0.0, "{method} {path}: {p}");
                        assert!(s["maximum"].as_f64().is_some(), "{method} {path}: {p}");
                    }
                    if p["name"] == "limit" {
                        limits += 1;
                        let rel = path.trim_start_matches(super::PREFIX);
                        assert_eq!(s["type"], "integer", "{path}");
                        assert_eq!(s["minimum"], 1, "{path}");
                        assert_eq!(s["maximum"], limit_max(rel), "{path}");
                    }
                }
            }
        }
        assert!(limits >= 25, "{limits} limit parameters");
        let max = |path: &str| {
            d["paths"][format!("/api/ui/v1{path}")]["get"]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "limit")
                .unwrap()["schema"]["maximum"]
                .clone()
        };
        assert_eq!(max("/top"), 100);
        assert_eq!(max("/alerts/{id}/evidence"), 500);
        assert_eq!(max("/dnssec/queue"), 500);
        assert_eq!(max("/feeds"), 500);
        let bt = &d["paths"]["/api/ui/v1/feed-providers/{id}/backtest"]["get"]["parameters"];
        let p = |n: &str| bt.as_array().unwrap().iter().find(|p| p["name"] == n).unwrap()["schema"].clone();
        assert_eq!(
            p("days"),
            serde_json::json!({"type": "integer", "minimum": 1, "maximum": 60})
        );
        assert_eq!(
            p("k"),
            serde_json::json!({"type": "number", "minimum": 0.1, "maximum": 50.0})
        );
    }

    /// The UI follow-ups F1, F2, F4, F6, F8, F9 and F10 (api.md §7: the UI's types are generated
    /// from the document): the settings 409 names both codes; Alert.edge says what null means;
    /// LancaEvent.event is an enum (`rotated` alone) and names the previous root; rotate_from is nullable; a
    /// recovery's operation and the dataset are typed; the new events are in the union; and no
    /// description says the LAN CA zones are fixed at init, or misdescribes the cross-check queue
    /// or the issues "page".
    #[test]
    fn followups_are_documented() {
        let d = super::document();
        let s = &d["components"]["schemas"];
        let text = |v: &serde_json::Value| serde_json::to_string(v).unwrap();
        // F1
        let put = &d["paths"]["/api/ui/v1/settings"]["put"]["responses"];
        let conflict = put["409"]["description"].as_str().unwrap_or_default();
        assert!(
            conflict.contains("`lanca_root_changed`") && conflict.contains("`settings_changed`"),
            "{conflict}"
        );
        assert!(put["422"].is_object() && put["503"].is_object(), "{put}");
        // F2
        let edge = s["Alert"]["properties"]["edge"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(
            edge.contains("Null when") && edge.contains("several edges") && edge.contains("details"),
            "{edge}"
        );
        // F4
        let ev = text(&s["LancaEventKind"]);
        assert!(
            ev.contains("\"rotated\"") && !ev.contains("\"previous_dropped\""),
            "{ev}"
        );
        assert_eq!(
            s["LancaEvent"]["properties"]["event"]["$ref"],
            "#/components/schemas/LancaEventKind"
        );
        assert!(s["LancaEvent"]["properties"]["previous"].is_object());
        // F6
        assert_eq!(
            s["SettingsPatch"]["properties"]["lanca"]["properties"]["rotate_from"]["type"],
            serde_json::json!(["string", "null"])
        );
        // F8: the recovery's operation says where it stands (decision record 0240).
        assert!(s["Operation"]["properties"]["phase"].is_object());
        assert!(s["RecoveryView"]["properties"]["dataset"].is_object());
        assert!(s["IdentityInfo"]["properties"]["dataset"].is_object());
        // F9
        let frame = text(&s["UiEventFrame"]);
        for (t, data) in [
            ("dnssec_queued", "DnssecQueuedEvent"),
            ("lanca_served", "LancaServedEvent"),
        ] {
            assert!(frame.contains(&format!("\"const\":\"{t}\"")), "{t}");
            assert!(s[data].is_object(), "{data}");
        }
        // F10
        let zones = s["LancaSettings"]["properties"]["zones"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(zones.contains("rotates"), "{zones}");
        let all = text(&d);
        assert!(
            !all.contains("may sign, set at `init`"),
            "stale LAN CA zones text"
        );
        let cc = s["CrosscheckQueueItem"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(!cc.starts_with("The queue for the UI"), "{cc}");
        assert!(cc.contains("cross-check"), "{cc}");
        let issues = s["IssuePage"]["description"].as_str().unwrap_or_default();
        assert!(issues.contains("one page"), "{issues}");
    }

    /// api.md §7 (the UI's client is generated from the document): the coalesced `alert` and
    /// `feed_run` events' data with their bounded lists, every `dnssec_queued` count, and a
    /// record's lookup detail as an object (providers.md §4), as an alert holds it.
    #[test]
    fn coalesced_events_and_lookup_detail_are_described() {
        let d = super::document();
        let s = &d["components"]["schemas"];
        let frame = serde_json::to_string(&s["UiEventFrame"]).unwrap();
        assert!(frame.contains("\"#/components/schemas/AlertEvent\""), "{frame}");
        for (schema, fields) in [
            ("AlertEvent", &["alerts", "alerts_truncated", "changes"][..]),
            ("AlertEventItem", &["id", "kind", "state", "count", "deleted"]),
            ("FeedRunEvent", &["runs", "runs_truncated", "stored"]),
            (
                "FeedRunItem",
                &[
                    "feed",
                    "run",
                    "kind",
                    "status",
                    "gate",
                    "version",
                    "saved_at",
                    "source_run",
                ],
            ),
            (
                "DnssecQueuedEvent",
                &[
                    "validation",
                    "crosscheck",
                    "joined",
                    "retried",
                    "waiting",
                    "crosscheck_retried",
                    "crosscheck_ended",
                    "dropped",
                    "stamped",
                ],
            ),
        ] {
            for f in fields {
                assert!(s[schema]["properties"][f].is_object(), "{schema}.{f}");
            }
        }
        let alerts = serde_json::to_string(&s["AlertEvent"]["properties"]["alerts"]).unwrap();
        assert!(alerts.contains("AlertEventItem"), "{alerts}");
        let runs = serde_json::to_string(&s["FeedRunEvent"]["properties"]["runs"]).unwrap();
        assert!(runs.contains("FeedRunItem"), "{runs}");
        let detail = &s["LookupView"]["properties"]["detail"];
        assert!(detail.is_object(), "{detail}");
        assert!(
            !serde_json::to_string(detail).unwrap().contains("\"string\""),
            "an object, not JSON text: {detail}"
        );
    }

    /// K3 and K4 (api.md §7: the UI's types are generated from the document): descriptions give
    /// the numbers, never a Rust doc link (`[`NAME`]`); the coalesced events' bounds and what
    /// `changes` counts are stated; the nullable fields core always sends are required; and a
    /// lookup's `detail` is an object or null, as core sends it.
    #[test]
    fn descriptions_bounds_and_required_fields_say_what_core_sends() {
        use crate::web::events::{
            COALESCE_GAP, MAX_EVENT_ALERTS, MAX_EVENT_EDGES, MAX_EVENT_RUNS, MAX_PENDING_JOB_REPORTS,
        };
        let d = super::document();
        let s = &d["components"]["schemas"];
        // No description anywhere holds a Rust doc link.
        fn links(v: &serde_json::Value, path: &str, out: &mut Vec<String>) {
            match v {
                serde_json::Value::Object(m) => {
                    for (k, x) in m {
                        if k == "description"
                            && let Some(t) = x.as_str()
                            && t.contains("[`")
                        {
                            out.push(format!("{path}: {t}"));
                        }
                        links(x, &format!("{path}/{k}"), out);
                    }
                }
                serde_json::Value::Array(a) => {
                    for (i, x) in a.iter().enumerate() {
                        links(x, &format!("{path}/{i}"), out);
                    }
                }
                _ => {}
            }
        }
        let mut found = Vec::new();
        links(&d, "", &mut found);
        assert!(
            found.is_empty(),
            "Rust doc links in descriptions:\n{}",
            found.join("\n")
        );
        // A description with its doc comment's line breaks as spaces.
        let desc = |schema: &str, field: Option<&str>| {
            let v = match field {
                Some(f) => &s[schema]["properties"][f]["description"],
                None => &s[schema]["description"],
            };
            v.as_str()
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        // The bounds, as numbers.
        for (schema, field, n) in [
            ("AlertEvent", "alerts", MAX_EVENT_ALERTS),
            ("FeedRunEvent", "runs", MAX_EVENT_RUNS),
            ("TempAllowEvent", "edges", MAX_EVENT_EDGES),
            ("LancaServedEvent", "edges", MAX_EVENT_EDGES),
            ("JobEvent", "dropped", MAX_PENDING_JOB_REPORTS),
        ] {
            let t = desc(schema, Some(field));
            assert!(t.contains(&format!("at most {n}")), "{schema}.{field}: {t}");
        }
        for (schema, field, text) in [
            (
                "TriggerState",
                Some("recent_ids"),
                format!("at most {}", crate::feeds::sqs::RECENT_IDS),
            ),
            (
                "DryRun",
                Some("started_at"),
                format!("{} minutes", crate::compiler::tier::DRY_RUN_HOLD.as_secs() / 60),
            ),
        ] {
            let t = desc(schema, field);
            assert!(t.contains(&text), "{schema}.{field:?} ({text}): {t}");
        }
        // Alert delays: every kind's default, as core.md §9's table gives it.
        let t = desc("AlertsSettings", Some("delays"));
        for d in crate::alerts::KINDS {
            let kind = d.kind;
            let mins = match d.delay {
                crate::alerts::kinds::Delay::Waits(w) => w.default_s() / 60,
                crate::alerts::kinds::Delay::Immediate(_) => 0,
            };
            if mins == 0 {
                assert!(!t.contains(&format!("`{kind}`")), "{kind} fires at once: {t}");
                continue;
            }
            let at = t
                .find(&format!("`{kind}`"))
                .unwrap_or_else(|| panic!("{kind}: {t}"));
            let rest = &t[at..];
            let stated = rest[..rest.find(" min").unwrap()]
                .rsplit(' ')
                .next()
                .unwrap()
                .to_string();
            assert_eq!(stated, mins.to_string(), "{kind}: {t}");
        }
        assert_eq!(COALESCE_GAP, std::time::Duration::from_secs(1));
        for schema in [
            "AlertEvent",
            "FeedRunEvent",
            "TempAllowEvent",
            "DnssecEvent",
            "DnssecQueuedEvent",
            "LancaServedEvent",
        ] {
            let t = desc(schema, None);
            assert!(t.contains("one a second"), "{schema}: {t}");
        }
        // What `changes` counts: every note, details-only updates and re-resolving included.
        let changes = desc("AlertEvent", Some("changes"));
        for needle in ["details", "resolved again", "evidence", "deletion"] {
            assert!(
                changes.contains(needle),
                "AlertEvent.changes ({needle}): {changes}"
            );
        }
        // Nullable fields core always sends are required.
        let required = |schema: &str| -> Vec<String> {
            serde_json::from_value(s[schema]["required"].clone()).unwrap_or_default()
        };
        for (schema, fields) in [
            ("AlertEvent", &["alerts", "alerts_truncated", "changes"][..]),
            ("AlertEventItem", &["id", "kind", "state", "count", "deleted"]),
            ("FeedRunEvent", &["runs", "runs_truncated", "stored"]),
            (
                "FeedRunItem",
                &[
                    "feed",
                    "run",
                    "kind",
                    "status",
                    "gate",
                    "version",
                    "saved_at",
                    "source_run",
                ],
            ),
            ("LookupView", &["detail"]),
        ] {
            let r = required(schema);
            for f in fields {
                assert!(r.iter().any(|x| x == f), "{schema}.{f} required: {r:?}");
            }
        }
        // What `sent_always` marks required is sent: each type serialised with every optional
        // field empty holds every required key.
        let sent: [(&str, serde_json::Value); 5] = [
            (
                "AlertEvent",
                serde_json::to_value(crate::web::events::AlertEvent::default()).unwrap(),
            ),
            (
                "AlertEventItem",
                serde_json::to_value(crate::web::events::AlertEventItem::deleted(1, "k".into(), 1)).unwrap(),
            ),
            (
                "FeedRunEvent",
                serde_json::to_value(crate::web::events::FeedRunEvent::default()).unwrap(),
            ),
            (
                "FeedRunItem",
                serde_json::to_value(crate::web::events::FeedRunItem {
                    feed: "f".into(),
                    run: 1,
                    kind: "download".into(),
                    status: "accepted".into(),
                    gate: None,
                    version: None,
                    saved_at: None,
                    source_run: None,
                })
                .unwrap(),
            ),
            (
                "LookupView",
                serde_json::to_value(crate::logs::query::LookupView {
                    provider: "p".into(),
                    verdict: None,
                    score: None,
                    reason: None,
                    detail: None,
                    source: "cache".into(),
                    ms: None,
                    timed_out: false,
                    retry: false,
                })
                .unwrap(),
            ),
        ];
        for (schema, v) in sent {
            for f in required(schema) {
                assert!(v.get(&f).is_some(), "{schema}.{f} is required but not sent: {v}");
            }
        }
        // AlertEventItem.state is still nullable (null once deleted), as are FeedRunItem's.
        let text = |v: &serde_json::Value| serde_json::to_string(v).unwrap();
        assert!(text(&s["AlertEventItem"]["properties"]["state"]).contains("null"));
        for f in ["gate", "version", "saved_at", "source_run"] {
            assert!(text(&s["FeedRunItem"]["properties"][f]).contains("null"), "{f}");
        }
        // A lookup's detail: an object, or null.
        assert_eq!(
            s["LookupView"]["properties"]["detail"]["type"],
            serde_json::json!(["object", "null"]),
            "{}",
            s["LookupView"]["properties"]["detail"]
        );
    }

    /// X6 (api.md §7): both import operations declare every query setting they accept and check,
    /// not only describe them.
    #[test]
    fn both_import_operations_declare_each_setting() {
        let d = super::document();
        for path in ["/api/ui/v1/feeds/import", "/api/ui/v1/feeds/{id}/import"] {
            let names: Vec<&str> = d["paths"][path]["post"]["parameters"]
                .as_array()
                .unwrap_or_else(|| panic!("{path}: no parameters"))
                .iter()
                .filter(|p| p["in"] == "query")
                .filter_map(|p| p["name"].as_str())
                .collect();
            for k in [
                "format",
                "domains_as",
                "strict_hostnames",
                "category",
                "safety_check_against",
                "redirects",
                "client_rules",
                "browser_changes",
            ] {
                assert!(names.contains(&k), "{path} {k}: {names:?}");
            }
        }
    }
}

#[cfg(test)]
mod settings_patch_tests {
    use serde_json::{Value, json};

    fn admits_null(n: &Value) -> bool {
        n["type"] == "null"
            || n["type"].as_array().is_some_and(|a| a.contains(&json!("null")))
            || n["anyOf"].as_array().is_some_and(|a| a.iter().any(admits_null))
    }

    /// Follows a `#/components/schemas/…` reference.
    fn resolve<'a>(schemas: &'a Value, n: &'a Value) -> &'a Value {
        match n["$ref"]
            .as_str()
            .and_then(|r| r.strip_prefix("#/components/schemas/"))
        {
            Some(name) => &schemas[name],
            None => n,
        }
    }

    /// api.md §7 (the UI's client is generated from the document): `PUT settings` takes any part
    /// of Settings with `null` resetting a key (`{"web": {"port": null}}`), so in `SettingsPatch`
    /// every settings key admits `null` besides its own schema, and the groups above it are
    /// objects (a group isn't a key: `null` there is refused). `lanca.rotate_from` rides along.
    #[test]
    fn every_settings_key_takes_a_null_reset() {
        let d = super::document();
        let schemas = &d["components"]["schemas"];
        let patch = &schemas["SettingsPatch"];
        for key in crate::settings::KEYS {
            let (mut node, mut full) = (patch, resolve(schemas, &schemas["Settings"]));
            let parts: Vec<&str> = key.split('.').collect();
            for (i, p) in parts.iter().enumerate() {
                assert_eq!(node["type"], "object", "{key}: the group above {p}");
                node = &node["properties"][*p];
                full = resolve(schemas, &full["properties"][*p]);
                assert!(node.is_object(), "{key}: no {p} in SettingsPatch");
                assert!(full.is_object(), "{key}: no {p} in Settings");
                if i + 1 < parts.len() {
                    assert!(!admits_null(node), "{key}: the group {p} isn't nullable");
                }
            }
            assert!(admits_null(node), "{key} takes null (a reset)");
            let own = node["anyOf"]
                .as_array()
                .and_then(|a| a.iter().find(|b| b["type"] != "null"))
                .unwrap_or_else(|| panic!("{key}: {node}"));
            assert_eq!(resolve(schemas, own), full, "{key}: its value is as in Settings");
        }
        assert_eq!(
            patch["properties"]["lanca"]["properties"]["rotate_from"]["type"],
            json!(["string", "null"])
        );
    }
}
