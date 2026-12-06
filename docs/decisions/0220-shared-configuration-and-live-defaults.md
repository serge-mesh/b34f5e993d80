# 0220. Shared DNS configuration and live defaults

Issues: #11 (shared configuration), #12 (live defaults and provenance). Related: #14 and PR #38
(outbound proxies, decision record 0210), #5 (UI), #7 (edge interfaces), #9 (protection
scope).

This record is the first phase of both issues. It settles the contracts they share and delivers
one focused slice of each:

- **#11:** DNS consumers reference shared upstream groups.
- **#12:** lookup providers store their intent and inherit live defaults.

It also records adopt, defer or reject decisions for everything else the issues list. Both issues
stay open for the later phases. Phase 2 of #12 (#70) is in "Feed providers and feeds (phase 2, #70)"
below.

## Upgrading

`core.db` goes from schema 24 to 25: `lookup_providers.intent_json`, `upstreams.preset_json` and
`intent_json`, `upstream_groups.preset_json`, `exclude_json` and `intent_json`, and the
`trust_stores` and `networks` tables ("Named trust stores" and "Networks" below). As before
(README, Existing installs), nothing is migrated: start from a fresh data directory.

The export format version doesn't change (1, or 2 for a configuration with a proxy, decision record
0210). It gains optional fields, `configuration.lookup_provider_intents`, `upstream_intents`,
`upstream_group_intents`, `trust_stores` and `networks`, which a release without them ignores.
Picket is pre-release, so documents written before this change aren't converted: an inline
resolver, an inline `crosscheck.resolver` or a `dns` provider's own server list is refused like any
other invalid setting.

Phase 2 (#70) takes `core.db` from schema 26 to 27: `feed_providers.preset_json` and
`intent_json`, and `feeds.intent_json`. Nothing is migrated, as above. (The configuration export
#70 extended went with the live restore, decision record 0240; an instance backup carries the
intents as `core.db` holds them.)

Address lists aren't converted either. A profile's `admitted_sources`, an edge's
`firewall.always_reachable` and `firewall.exempt_sources`, and the settings `*.allow_cidrs` held
addresses before; they now hold references to networks, and the settings are renamed
`*.allow_networks`. A document that holds them as addresses is refused, before anything is
replaced.

## Part 1: references to shared upstream groups (#11)

### The model

Upstreams stay the building blocks: one endpoint by IP, with its TLS name, path, trust store and
operator. Upstream groups are the shared, named object that consumers reference.

| Consumer | Before | Now |
| --- | --- | --- |
| Core's resolver (feed downloads, SQS, HTTP lookup providers on core) | `resolver`: `system` or one inline DoT/DoH server | `resolver`: `"system"` or `{"group": "<id>"}` |
| `dns` lookup provider verdict queries | `config.servers`: an inline list | `config.servers`: `{"group": "<id>"}` only |
| Cross-check | `crosscheck.resolver`: one inline server and an operator | `crosscheck.group`: `"<id>"` |
| Edge forwarding, forward zones | groups | unchanged |

The inline forms of `resolver`, `crosscheck.resolver` and a `dns` provider's `servers` are gone.
Keeping them would leave two ways to define the same endpoint, and an inline copy has no "Used by"
entry and no trust or route propagation. The explicit `system` resolver stays. A `dns` provider
names a group only, so it can no longer ask plain DNS of a public resolver: a group refuses udp and
tcp members outside private and loopback addresses (`plain_public`).

References are resolved on core, by the pure functions in `config::shared`. Validation, the edge
renderer, core's lookup clients and the published snapshot all use those same functions.
Management references never reach an edge. An edge receives the members themselves, with each
member's protocol, TLS name, path and trust store, so it activates and restarts without core.

`config::refs` reports each reference with its own role:

- `core_resolver` (`settings.resolver`)
- `crosscheck` (`settings.crosscheck.group`)
- `verdict_servers` (a lookup provider's `config.servers.group`)

Each appears in "Used by", and deleting a group that is still referenced is refused
(`unknown_upstream_group`).

### What each consumer takes from a group

A group's membership and order are shared. Its execution behaviour is not shared blindly. Each
consumer keeps what its job needs:

| | Core's resolver | `dns` verdict queries | Cross-check | DNSSEC audit (#72) |
| --- | --- | --- | --- | --- |
| Members | DoT/DoH only (`group_not_encrypted`) | all plain or all encrypted, each with its own protocol | DoT/DoH only | DoT/DoH only |
| Size | 1 to 8 (`group_size`) | 1 to 8 (`lookup_group`) | 1 to 8 | 1 to 8 |
| Order | `failover`: the group's order. `fastest`: the lowest smoothed answer time first, unmeasured members before measured ones | the group's order | the group's order | the group's order |
| Failure | a member that failed is skipped for 30 s; every member is tried before a lookup fails | the module's own 30 s skip and per-server deadline split | a member that timed out is passed over for 30 s; each query takes one `max_per_minute` token | as the cross-check, through the same client (`dnssec::group`): a member that failed is passed over for 30 s. No member reachable: the item waits; a failure after connecting: retried with backoff |
| Not applied | `optimistic`, hedging, breakers | strategy, `optimistic` | strategy, `optimistic` | strategy, `optimistic`; no independence rule |
| Trust | one hickory resolver per member with its own roots: one member's private CA never vouches for another member's name | per server | per member (it was always the Mozilla roots before) | per member |
| Hosts file | never read: the group answers every name | n/a | n/a | n/a |
| Time | 2.5 s per member, one attempt each; a lookup the HTTP client's deadline cancels counts against the member being asked | the module's per-server split of the call's deadline | 3 attempts per item, each starting from the next member in the group's order | 10 s per request; an item's backoff and attempts as before (decision record 0040) |

Groups may hold 16 upstreams. The limit of 8 for these consumers bounds the time one name can
take, because each member is tried in turn (README §2 Bounded). The `dns` module already had that
bound.

**Verdict queries** keep the module's query construction: A or AAAA, RD set, DO and CD clear, no
ECS, and RFC 8467 padding when encrypted. They also keep its answer checks and rules.

**A `dns` provider names a group, and only a group** (`servers: {"group": …}`,
`servers_group_only`). It has no server list and no `transport` of its own
(`transport_from_group`): the provider's kind follows the members, so an encrypted group stays
encrypted, and plain and encrypted servers never mix. There is no "servers listed here" choice in
the UI: the picker offers the groups, and "New upstream group" makes one in place, from a preset
or of the admin's own upstreams. Plain DNS to a public resolver is therefore not offered at all: a
group refuses udp and tcp members outside private and loopback addresses (`plain_public`, edge.md
§6), because their answers cross the internet unencrypted and unauthenticated. A LAN resolver
(the router, a Pi-hole) stays possible as a plain group. The module's own presets (`quad9`,
`nextdns`) say what the service's answers mean (rules, query type, self-test) and leave the
servers to the group; the runtime config core expands still lists the servers, so the module and
the edges are unchanged.

**Cross-check independence** is checked for each member against the upstreams that forward
queries: the members of every profile's group and of the groups its forward zones use. A member
may not be one of those upstreams (`crosscheck_forwards`). It also may not share an operator
(`crosscheck_operator`), an IP (`crosscheck_ip`) or a registrable TLS domain
(`crosscheck_domain`) with one of them. Upstreams that only sit in the registry don't count, so
the checker's own upstreams never conflict with themselves. Every profile counts. The check is
conservative on purpose: what core judges is the answers of forwarding groups.

The same rule applies again at query time, against **who actually answered**. An edge logs the
answering upstream with each answer: its id, IP, TLS name and operator, as the edge's
configuration held them (core renders `operator` to edges for this; the cache key carries the
group's generation, so a cached answer's upstream still has those settings). A queue item keeps
who answered every record that joined it, apart from its 20 example records and carried from the
DNSSEC queue into the negative check, bounded at 64. The checker must be independent of each of
them, as the edge logged it and as core holds that upstream now. When who answered isn't known
in full (a record that doesn't say, such as an answer the edge made itself, or more than the
bound) the check ends with no answer, never judged by the group's current members, which may not
be who answered; so does a check with no independent member. The test runs when a member is picked, again in the transaction
that stores the result (a record that joined while the query was out sends the item back to be
checked by a member independent of it too), and so the alert, which names each group, stands.

The alert names the group and the member that answered, from the snapshot the query used. An edit
made while a query is in flight therefore never relabels its answer, and a group edit stops the
checks that a turn has not started yet.

### Propagation

An edit to an upstream or a group is an edit to every consumer's effective configuration:

- **Core's resolver and the cross-check.** After each commit, whatever entity it touched, the
  config writer reads the shared references again and publishes a snapshot (`ConfigStore::refs`).
  The feed HTTP client, the lookup clients' options and the SQS connector are keyed on the
  *resolved* member list, not the reference, so a membership or endpoint edit rebuilds them. A
  group that disappears, holds a plain member or exceeds the size resolves to no member: the
  client refuses to build. Core never silently falls back to the host's resolver.
- **`dns` providers.** Core's lookup clients compare the expanded config, and edges render it.
  A group edit is therefore a config change for both. On core the provider's per-provider state
  starts over (`ServerHealth`, pool), exactly as for a direct edit, and its self-test runs, as on
  a save. On edges the config id changes and the edge activates the new servers.
- **Verdict caches** are kept, as for a direct edit of the servers without **Clear cached
  verdicts on save**. A verdict that the old servers gave is used until it expires. In-flight
  lookups finish on the servers they started with. A verdict cached before the edit can't be told
  from one cached after, which is the same as for a direct edit today.
- Runtime state is never merged across consumers. Each provider keeps its own breaker, token
  bucket, `ServerHealth` and pool, core's resolver keeps its own member health, and the
  cross-check keeps its own skip list.

## Part 2: live defaults and provenance (#12)

### The model

An object that adopts live defaults stores its **intent**: the fields the admin set, and an
optional preset reference with its parameters. Core resolves what it runs with on every read,
from three layers:

1. **Code defaults**, as this release ships them.
2. **The preset**, built by this release from the reference and its parameters.
3. **The object's overrides.**

`config::layers` holds the shared mechanism, with these merge rules:

- Objects merge key by key, at any depth.
- Strings, numbers, booleans, `null` and arrays are leaves. A leaf is replaced whole, and so is
  a value of another JSON type. For example, `servers` as a list or as `{"group": …}` is one
  choice either way, and preset rules never merge item by item with the admin's rules.
- A missing key inherits. A present key is an override, even when it equals the inherited value.
  `false`, `0`, `""`, `[]` and `null` are values: `recheck.max_per_day: null` means no daily cap,
  and `config.self_test: null` turns a preset's self-test off. Resetting a field removes its key.
  This is the opposite of a settings patch, where `null` resets a key, and the API descriptions
  say so.
- Identity, relationships, secret values, runtime state and computed values are **managed** and
  never come from a layer.
- Fields that only make sense together move together. A `dns` provider no longer has such a pair:
  its `servers` name a group, and the group's members say how they are asked (no `transport` of
  the provider's own). An area that adopts live defaults declares its couplings, and its tagged
  unions and open maps, before it relies on key-by-key merging. A feed provider's `trigger`, for example, must be a leaf. An open map such
  as `http_json`'s `headers` merges key by key, so an inherited key can be overridden but not
  removed; `http_json` has no presets, so nothing is inherited there today.

`resolve` returns three things: the effective value, the inherited value (layers 1 and 2, which
is what Reset brings back), and each leaf's provenance (`default`, `preset` with the preset's id,
or `override` with the inherited value beside it).

### Lookup providers (this phase)

- **Managed:** `id`, `name`, `module`, `cache_generation`, `preset` (the reference),
  `last_self_test`.
- **Code defaults:** `LookupSettings`' defaults, `category: security`, and the module's own
  defaults for its config's top-level fields, as its schema states them (`qtype` and `rules` for
  `dns`; its transport is the group's members', never a default). Core resolves them itself, so the effective config and the edges' copy hold
  them explicitly and don't depend on which release reads them. Unknown settings are refused at
  every depth, so nothing is stored that is never read.
- **Preset:** `preset: {"id", "params"}`. The layer is the module config that preset builds and
  the category it suggests. Naming a preset is a live reference, not a copy. Installing one has
  no other side effect, which keeps installation separate from inheritance. A preset id the
  module doesn't have, or parameters that don't build, are refused on save. If a release drops or
  changes a preset so that a provider's reference no longer builds, the provider keeps the
  effective definition it had: its rows aren't refreshed, and it shows as a configuration issue
  (`bad_preset`) until its preset or parameters are changed or it is detached. It never runs
  without the preset's settings (for `dns`, its rules, query type and self-test; the servers are
  always the provider's group).
- **Storage:** `lookup_providers.intent_json` holds the overrides. The typed columns hold the
  effective definition and are rewritten with every save and at every start
  (`config::store::refresh_effective`). SQL readers of those columns, such as verdict retention's
  `cache_json`, therefore follow a release's new defaults too.
- **API:** `POST` and `PUT lookup-providers` take the intent. A field left out inherits, and a
  full object sets every field, which is how an older client behaves. `GET lookup-providers/{id}`
  returns the effective definition, as before. `GET lookup-providers/{id}/resolved` and
  `POST lookup-modules/{module}/resolve` (for a draft) return:
  - `stored`
  - `inherited`
  - `effective`
  - `provenance`, by dotted path
  - `chain`: the layers, defaults first, with the preset's id and title. It names no release:
    the defaults and the preset are always the running release's (shown on every page), and the
    export's `core_version` records which release resolved a document's definitions.
  - `preset_problem`

  This is UI need A-11's shape. Credentials typed into a module config are masked throughout, as
  everywhere else.
- **Runtime:** core's lookup clients and the edges read the effective definition. A release that
  changes a default or a preset changes every provider that inherits it at its first start, with
  no save, and never a field a provider set itself. The edges get a new config id. Core's clients
  are new at start; the change doesn't trigger a self-test of its own, and the next scheduled one
  runs. Cached verdicts are kept, as for a direct edit without **Clear cached verdicts on save**:
  a verdict the old preset gave is used until it expires, and **Flush** on the provider's page
  has every name asked again.
- **Export:** `lookup_providers` keeps the effective definitions, and `lookup_provider_intents`
  adds each provider's intent. The document's `core_version` says which release resolved the
  definitions. A restore stores the intent and resolves it with the restoring release's
  defaults and presets. An intent that a save would refuse makes the restore refuse the
  document before anything is replaced.
- **UI:** the provider form reads `/resolved` and shows each field as "Default", "From preset …"
  or "Set here", with the inherited value and **Reset**. It sends only the overrides, so saving
  unrelated edits never turns an inherited value into an override. The page shows the chain
  (Defaults → preset → this provider). This replaces "The preset changed / Take the preset's
  settings": a preset's changes now arrive on their own.

### Upstreams and groups (this phase)

Upstreams and upstream groups take the same layering (`config::net_live`): code defaults ←
preset ← what the entity sets, with `GET upstreams/{id}/resolved`, `GET
upstream-groups/{id}/resolved` and draft forms (`POST upstream-drafts/resolve`, `POST
upstream-group-drafts/resolve`) for the UI's provenance. `id`, `name` and `preset` are managed.

- **Upstream presets** (`GET upstream-presets`: `cloudflare`, `quad9`, `nextdns`) set one of the
  service's resolver addresses by a stable slot (`v4a`, `v4b`, `v6a`, `v6b`) over DoT or DoH:
  `protocol`, `ip`, `port`, `tls_host`, `path` and `operator`. NextDNS takes the profile ID. A
  release that changes the service's address in a slot, its TLS name or its path changes every
  upstream that names it, where the upstream doesn't set the field itself.
- **Group presets** (`GET upstream-group-presets`: `cloudflare`, `quad9 {transport}`, `nextdns
  {profile, transport}`) set `strategy` and `optimistic`, and give the group its **members**:
  each an upstream preset under a stable slot. The group owns them: upstreams `<group>--<slot>`
  (`owner` names the group), built from their presets on every read and never stored, edited or
  deleted on their own, nor named by another group (`owned_member`). `--` is kept out of every
  other id, and a group that names a preset has an id of at most 54 characters, so the members'
  ids fit. The group leaves members out by slot (`exclude`; a slot a later release drops is a
  warning) and adds its own upstreams (`upstreams` in what it stores). Its effective `upstreams`
  are the members first, then its own, so leaving the IPv6 members out still follows the
  preset's other changes. Members take no overrides of their own: an admin who needs a different
  trust store or port adds an upstream of their own from the same preset. Removing the preset
  removes its members; a consumer left without members is refused as before (`empty_group`).
- **The system `cloudflare` group** names the `cloudflare` group preset: four DoT addresses and DoH
  to 1.1.1.1, as before, now as owned members `cloudflare--dot-v4a` … `cloudflare--doh-v4a`.
- **Export** keeps each upstream's and group's intent (`upstream_intents`,
  `upstream_group_intents`) beside the effective definitions, and leaves owned members out:
  restore resolves the intents with the restoring release's presets and builds the members again.
- A named preset that doesn't build is refused on the entity's own save (`bad_preset`); a load keeps
  the last definition.

### Feed providers and feeds (phase 2, #70)

Feed providers and feeds take the same layering (`config::feed_live`) and the same surface: the
stored intent, `GET …/resolved`, draft views, the export's intents, and the UI's marking. A feed
provider's `trigger` and each of a feed's `modes.dns`, `modes.ip` and `modes.browser` are declared
leaves (`layers::resolve_with`): an override replaces the inherited value whole and has one
provenance entry. An override therefore never keeps a field of another variant (a cron trigger's
`cron` under a `dynamic` one), nor a mode's expiry without its mode.

**Feed providers.**

- **Own fields** (never inherited): `id`, `name`, `enabled`, `system`, `module`, `preset` (the
  reference), `proxy`, `trust_store`, `files` and `exclude`.
- **Code defaults:** the module's defaults for its config's top-level fields, as its schema states
  them (a `null` default is left out: a missing key means the same), and the trigger's default
  (`dynamic`, at most every 2 minutes).
- **Preset:** `preset: {"id"}` names a bundled feed preset of the provider's module. Feed presets
  take no parameters. The layer is the preset provider's `config` and `trigger`.
  - Installing a preset creates its provider with the reference and its `files`, and nothing of its
    source. The provider inherits the preset's source and schedule as each release ships them.
  - The preset's `files`, and each entry's `feed` settings, are installation side effects, copied
    once. A new feed's settings from a `files` entry become that feed's overrides, and a later
    change to the entry or the preset never reaches the feed. A provider's discovery defaults never
    become ongoing inheritance.
  - Another module's preset, an unknown one, or parameters are refused on save (`bad_preset`). A
    release that drops a preset leaves the provider with the last definition it resolved, as for
    lookup providers.
  - Installing a preset again leaves an existing provider's reference as it is.
- **Overrides:** the `config` keys and the `trigger` the provider sets.
  - `config` merges key by key. An `http` provider's `headers` is an open map: an inherited header
    can be overridden, not removed.
  - GitHub's `branch: null` is a value: the repository's default branch, over a preset's branch.
  - Remove preset in the UI keeps what the preset gave, set here, so the provider goes on reading
    the same source.
- **Effects:** an inherited source or trigger change seen at start (`store::refresh_feeds_effective`)
  is persisted as an edit is:
  - new source generations for the provider and its feeds, and its scheduling state starts over,
    its last check included, so it is checked at once as after a live edit. For another source,
    its listing, its feeds' model epochs and the old list's `! Expires:` floor go too;
  - a changed trigger's schedule is derived again (`trigger_gen`, `schedule_dirty`);
  - a waiting `preset_pending` intent whose source changed stops (`source_changed`), as for an
    edit. Nothing else of the selection is applied again: `files` and `exclude` never change at
    start, so no feed is created or deleted then.

  A row adopted without a recorded intent gets one written and is no change of its own. A stored
  intent this release can't take leaves the provider or feed with the last definition it ran
  with, as a dropped preset does, so core still starts:
  - a module setting the release dropped, or a value of the wrong type;
  - a feed's settings that would be invalid together, such as a new default `min_entries` above a
    `max_entries` the feed sets;
  - a provider whose preset now reads from another host while it sends credentials set here
    (`${secret:…}` in its own `config`): those were approved for the old host, so it keeps its
    last source. Its view says why (`preset_problem`). Only a save that sets an address of its own
    that leaves the old host, or changes its preset, takes it elsewhere. Any other save (a rename,
    Add as feed, a feed deleted, another `config` setting such as a header) keeps the old source,
    with what it sets applied on top and what it no longer sets inherited (except an address it
    takes out: that stays, as taking one out sets none). A save that takes out the last credential set here
    has nothing left to protect: the provider then follows its preset to the new host.

  The `/resolved` views decide alike and show the definition core runs.

  No bundled preset or default sets an `sqs` trigger, so an inherited trigger change never starts
  or stops an SQS task.

**Feeds** (parsing and update gates; no preset layer).

- **Own fields:** `id`, `name`, `category`, `safety_check_against`, `enabled`, `provider`, `file`,
  `system`, and `format`, which says how the file is read and never inherits.
- **Code defaults:** they follow the format and the kind, so a format change brings its own.
  - `update_gates` and `modes`: the code's defaults.
  - `format_options`: strict hostnames off, and `domains_as: exact` for a `plain` feed only.
  - `rule_policy`: a manual list keeps all three kinds of rule; a downloaded feed drops redirects
    and client rules.
- **Overrides:** `update_gates`, `format_options` and `rule_policy` key by key, and each of
  `modes.dns`, `modes.ip` and `modes.browser` whole.
  - `null` is a value where it means one: `min_entries: null` is no lower limit.
  - `format_options.*` and `rule_policy.*` take a value. `null` there is refused, since it would
    only mean "the default": leave the key out instead.
  - A `domains_as` set on a feed that isn't `plain` is refused (`plain_only`), as before.
- **Effects:** an inherited gate change applies from the feed's next run, and a held or rejected
  run is judged again, as after a gate edit. An inherited parsing change (`format_options`,
  `rule_policy`, `modes`) re-ingests the feed's latest applied file. Both are derived from durable
  state when the feeds runtime loads the refreshed rows (the parameters stored on the latest applied
  run and on the waiting one), so a start-time change is handled the way an edit is.

**API:**

- `POST` and `PUT feed-providers` and `feeds` take the intent. A field left out inherits; a full
  object sets every field.
- Code that changes a provider's or a feed's own fields (Add as feed, a preset install bringing
  files back, a review's Disable) saves its intent, so nothing it inherits becomes an override.
- `GET feed-providers/{id}/resolved`, `POST download-modules/{module}/resolve`,
  `GET feeds/{id}/resolved` and `POST feed-drafts/resolve` answer the view lookup providers have.
  A feed draft's `format` and `provider` decide its defaults.
- Unknown settings are refused at every depth, a trigger's fields of another kind included, and
  a rule type's `modes` entry needs its `mode`.
- The views mask a provider's `config`, `trigger` and `preset` as `GET feed-providers/{id}`
  masks the entity.

**UI:** the feed provider and feed forms read `/resolved` and mark each setting "Default", "From
preset …" or "Set here", with Reset. A provider's page shows the chain, with Change preset… and
Remove preset. For feeds, this replaces the comparisons with defaults (rule handling's, for
example).

### Adoption of earlier data

Matching an old default doesn't prove that a value was inherited. A row with no recorded intent
(`intent_json` NULL) therefore stores every field it holds as an override, so none of its settings
is silently replaced. A module config field that a lookup provider's preset sets but the provider
left out was left out on purpose (rules removed, a self-test turned off), so it is set to what
leaving it out meant: the module's default, or `null`. A feed provider or a feed without an
intent stores its `config` and `trigger`, or every parsing setting and
gate, as set here, the same way. A bulk "reset everything to inherited" is
not offered yet; fields and sections reset one by one. After that, later default and preset
changes reach whatever it inherits.

## What else the issues list

| Item | Decision |
| --- | --- |
| **Named address sets** (survey of values typed where they are used: profile admitted sources, edge firewall addresses, Settings allow lists) | **Adopted, this phase.** See "Networks" below: a profile's admitted sources, an edge's two firewall lists and the three web-port allow lists name networks; a profile's admitted sources may also name client entries. Left typed where they are used: a client entry's own addresses and MACs (they are the entry), listener addresses and binds (they describe the edge), and `dnssec.source_ips` (it describes core itself; removed by #72, since the DNSSEC audit no longer goes through an edge). |
| **Named trust stores** (#11 core scope, and the HTTPS-proxy comment) | **Implemented in this change; augment implemented by #73 (below).** A trust store (`trust_stores`, `/trust-stores`, `config::trust`) is a named object of trust anchors only: `CERTIFICATE` PEM blocks, 1 to 256 of them in at most 64 KiB, each a root rustls accepts (the CA flag isn't required). Validation reads every PEM section and refuses any other block (a private key above all) and any text outside the blocks, so nothing but certificates is stored, exported or sent to an edge. At most 64 stores. A store's certificates are the only roots for what names it; no store means the public roots (Mozilla's list). (#73 changed this: see "Trust stores that add to the public roots" below.) Consumers name a store by id: upstreams (DoT and DoH only; `trust_store_plain` refuses one on udp or tcp), and so core's resolver, `dns` providers and the cross-check through their groups; feed providers' downloads (SQS keeps the public roots); HTTP lookup providers (`http_json`; a managed field, never inherited from a preset; `trust_store_dns` refuses one on a `dns` provider, whose servers carry their own trust); and HTTPS proxies (#38) for their own certificate (`trust_store_not_https` refuses one on a SOCKS5 or plain HTTP proxy). A proxy's store verifies the proxy's certificate against its TLS name or IP; the provider's store verifies the destination inside the tunnel. reqwest checks both hops with one TLS configuration, so the client's verifier holds two: the proxy's own name is checked against the proxy's roots and every other name against the destination's, and a destination with the proxy's own name is refused, so a proxy's CA never vouches for a destination nor a provider's for the proxy. References resolve to PEM on core (`trust::pem_of`): edge manifests carry an upstream's and a sync lookup provider's certificates inline (edges restart offline, and the rendered config's size bound is checked as for any edit); core's resolver members, cross-check members and `dns` servers carry them in the published `Refs`, compared by value, so a rotation rebuilds those clients; a lookup provider gets new connections when its store's certificates change, and a feed provider's next check builds a new client. A reference to a store that is gone resolves to no certificate, so nothing falls back to the public roots. The store gets references (role `trust`), "Used by", and deletion refused while referenced (409, naming the users). An instance backup carries the stores (decision record 0240). Core raises `trust_store_certificate_expiring` (warning, within 30 days) and `trust_store_certificate_expired` (critical) for each certificate of a store something uses, keyed by store and certificate fingerprint, checked at start, after each configuration change and daily; each resolves when the certificate leaves the store, or the store is deleted or unused. |
| **Proxy routes through groups** (#11 and #12 comments, #14, PR #38) | **Contract set here and in 0210's "Remaining integration", to be implemented in #14.** Until #14 adds an HTTP(S) CONNECT stream connector for DNS, a group takes SOCKS5 routes only (0210). Nothing in this change sends DNS through a proxy: #38's proxies route feed downloads and SQS, and a direct provider route now follows the resolved group (its route guard compares the group's members). A group carries a route (direct or a named proxy). Connection identity is (group, member, route, trust). The same endpoint in two groups with different proxies gets two connections, two pools and two health records. Core's resolver already builds one resolver per member, per resolved group, and the expanded `dns` config keeps `group` and each server's `upstream`. Core's resolver's members don't carry their upstream id yet; #14 adds the id and the route to them, so feeds' client cache, which compares the resolved group, keys on the route too. The edge pool, keyed by upstream id today, keys routed members by (group, upstream). UDP members are refused in a proxied group. DoT and DoH dial through the route and keep the destination TLS name and trust. A provider's HTTP route stays independent of its DNS group's route. The API, export and picker distinguish an inherited route, explicit direct, and a named proxy, with provenance (#12). An offline proxy fails its consumer with no direct query. |
| **Trust stores that add to the public roots** (#73) | **Implemented.** A store's `mozilla_roots`, on by default, makes what names it trust Mozilla's roots plus the store's certificates; off, the certificates alone (the earlier behaviour). Picket is pre-release, so the default flipped with no migration (`core.db` schema 26 adds `trust_stores.mozilla_roots`). The setting is the store's, not each reference's: a consumer that needs the other policy names a second store. It applies to every consumer: upstreams (DoT, DoH), feed providers' downloads, HTTP lookup providers and an HTTPS proxy's own certificate (the proxy hop and the destination keep separate roots). A store with the setting on may hold no certificate (it then runs as the public roots alone); one with it off and no certificate is refused (`bad_trust_store`). `TRUST_STORE_CERTS` counts the store's own certificates only. Edge config carries the setting as `mozilla_roots` beside the store's PEM (an upstream's, a lookup provider's, a `dns` server's), never the Mozilla bundle as PEM: it would exceed `TRUST_STORE_CERTS`, and edges have the roots compiled in. Missing (an older core), it means the certificates alone. Expiry alerts, rotation and "Used by" are unchanged; expiry alerts cover the store's own certificates, not Mozilla's. The UI states the effective roots ("Mozilla's roots + 2 certificates", "1 certificate only"). **Mozilla's roots, as Picket trusts them** (`picket_api::roots`, one list for core and edges, with or without a store): `webpki-roots` less the roots CCADB gives a "Distrust for TLS After Date", matched on the SHA-256 of their public key (Izenpe.com, 2026-04-15; Autoridad de Certificacion Firmaprofesional CIF A62634068, 2026-08-06; emSign Root CA - G1, 2026-11-16). webpki can't express a cutoff, so `webpki-roots` keeps such a root until 398 days after the date (rustls/webpki-roots#84) and would accept certificates Firefox rejects. Dropping them is stricter than Firefox (certificates issued before the date are refused too); an admin who still needs one adds it to a trust store. Entries are added by hand when Mozilla sets a date, and a test fails once `webpki-roots` no longer holds a listed root, so the entry goes in the bump that drops it. **Out of scope:** the OS trust store (edge upstreams verify on the edge host and other consumers on core's, so one store would mean different roots on different machines; core's container has no `ca-certificates` through its package; firmware stores are vendor-managed; it would need a reload policy). A CA pushed by IT is imported into a store instead. |
| **DNSSEC audit resolver** (#11 discussion) | **Implemented by #72.** Audits resolve from core through `dnssec.group` (default: the system `cloudflare` group), a shared group of DoT or DoH members, as the cross-check does and through the same client; the edge listener path, `dnssec.listener`, `dnssec.source_ips` and the `dnssec-validator` profile are gone (no export of them can be restored: the live restore is gone, decision record 0240). Network perspective: core's (core and edge are separate devices, so core's queries pass the gateway's forward path like any other host's, and only ever to the group's members). LAN CA rotation: nothing to coordinate, since audits no longer trust the LAN CA. The contract is decision record 0040's "Vantage point". |
| **Browser-list rebuild pacing** (`lists.profile_recheck_interval`) | **Keep it global.** It bounds aggregate rebuild work for the installation. A per-profile override waits for settings to adopt #12's provenance, and one must never remove the installation-wide bound. |
| **Feed redirect destinations** | **No change, boundary recorded.** Redirects stay HTTPS-only and bounded, credential headers go with the first request only, and private or loopback destinations are accepted, so deliberately configured LAN feeds keep working. A connect-time destination policy belongs with the trust-store and proxy work, because the resolver path, rebinding and custom trust decide what it can check. Neither those nor this change widens the boundary. |
| Portable listeners, edge-local assignments (#7) | **Defer** to #7's interface work. |
| Stable client identity, typed selectors (#9) | **Defer** to #9. |
| Reusable connection, credential and TLS settings (#74) | **Reject.** Credentials are `${secret:name}` references to shared secrets, and trust stores, proxies and upstream groups are shared objects, so a consumer repeats only its header lines and host. A shared connection object would add an entity, references, export and edge delivery, and another inheritance layer over presets, to save about one line per consumer. No outbound consumer needs a client certificate; one that does gets its own issue. |
| Reusable schedules, single-consumer SQS fan-out | **Reject for now.** Adaptive scheduling and history are per source, and no repeated configuration justifies it yet. |
| Upstream operator and provider metadata (#75) | **Reject.** An upstream's `operator` is a validated name (1 to 64 letters, digits, `.`, `_` and `-`) that its preset fills in, and consumers reach it through the upstream. The cross-check compares operators ignoring case and also refuses a shared IP or registrable TLS domain, so a mistyped operator doesn't make two upstreams of one service look independent. An operator object would add an entity, references and export without changing behaviour. No other repeated provider metadata has been found; one that is gets its own issue. |
| Alert settings on profile attachments (#75) | **Reject a shared alert policy.** A profile's `traffic_alerts` defaults already follow the installation: they alert on `security` feed categories and on every lookup provider whose category is `security` (`lookup_providers: null`). Profiles repeat these settings only where an admin customised them. If an installation-wide default for every profile is needed, it belongs to #12 phase 3 ("profile behaviour" below), resolved through `config::layers`, not to a new policy object. |
| Templates for feed processing, lookups, profiles or edge settings (#75) | **Reject.** Presets are the live layer and ship with the release. A linked template made by an admin would be a second preset layer, the inheritance chain this record avoids. A copy is already covered: Duplicate starts a profile as a copy of another, separate from then on, and a feed preset's `files` entries seed each new feed once ("Feed providers' live defaults" below). Layers replace arrays whole, so a profile, which is mostly lists, would stop inheriting a list at its first edit anyway. Machine-local values stay out of anything shared (#7). |
| **Feed providers' live defaults** (#12 phase 2) | **Adopted in #70** ("Feed providers and feeds (phase 2, #70)"). `config` and `trigger` inherit from a recorded preset reference, and `trigger` is a leaf (a tagged union). `files` and `exclude` stay installation side effects, copied once, and a provider's discovery defaults never become ongoing inheritance for existing feeds. An inherited source or trigger change at start gets the same effects as an edit: a new source generation, the scheduling state and the `preset_pending` intent. |
| **Feed parsing and update gates** (moved from #71 to #70) | **Adopted in #70**, with feed providers: code defaults ← the feed's overrides, no preset layer; `format` is the feed's own; each rule type's mode and expiry move together. An inherited parsing change at start re-ingests the feed, and a gate change applies from its next run. |
| Other areas (#12 phase 3, #71) | Candidates, each to be reviewed before adoption: profile behaviour, edge settings, timeout and limit settings, and settings themselves (which already store sparse rows: `SettingsView.stored`). Upstreams and groups are adopted in this change (Part 2, "Upstreams and groups"). |

### Networks

A network is a named set of 1 to 256 entries: address ranges (CIDR), single addresses and MAC
addresses (`networks {id, name, entries}`, CRUD at `/networks`). Three are built in, come from
code, are listed with `system: true` and can't be edited or deleted; their ids are reserved:
`everyone` (`0.0.0.0/0`, `::/0`), `private` (RFC 1918, carrier-grade NAT's `100.64.0.0/10`,
`fc00::/7` and both link-local ranges, built from the constants `crate::net`'s LAN and link-local
checks use) and `this-machine` (`127.0.0.0/8`, `::1/128`).

| Consumer | Stored | What it runs with |
| --- | --- | --- |
| A profile's `admitted_sources` | `{"network": "<id>"}` or `{"client": "<name>"}` items, default `[{"network": "everyone"}]` | The edge's `admitted_sources`: each network's entries and each client entry's name, in order, each once, as the edge always read them |
| An edge's `firewall.always_reachable` and `firewall.exempt_sources` | `{"network": "<id>"}` items | The networks' address ranges. MAC addresses don't apply (a warning, `macs_ignored`). Client entries aren't offered, because the edge matches these lists by address only |
| `web.allow_networks`, `lists.allow_networks`, `metrics.allow_networks` | `{"network": "<id>"}` items; by default everyone, everyone and none | The networks' address ranges, resolved with the shared references after every commit (`Refs::allow`) and enforced by the web guard |

**References only, expanded on core.** The edge wire format is unchanged. `config::networks`
expands references for the renderer, the web guard, validation and core's own view of which
profile admits a device (`logs::protection`). A query preview turns a published config's strings
back into references to compare the same way. An edit to a network is therefore an edit to every
consumer: the edges get new configs and activate them, and the allow lists apply from the next
request. If reading the references fails after a commit, the guard refuses every request (`503`)
until they are read again: in the background (after 1 s, doubling to a minute, until a read
succeeds) or by the next commit's publication, whichever comes first, so a transient fault
doesn't lock the admin out until a restart. It doesn't enforce lists it can't know.

**Validation.** Entries must parse, and each may appear once. A reference must name a network or a
client entry that exists (`unknown_network`, `unknown_client`), and may appear once. An expansion
past what its consumer takes is refused against the consumer, naming the networks and their sizes,
whether the profile's save or the network's brings it there:

- an edge's `PROFILE_SOURCES` (4,096) for admitted sources;
- the new `FIREWALL_NETS` (4,096) for each firewall list. It names the cut the edge already made,
  which the edge now also reports in its journal;
- 1,024 ranges for an allow list, as before.

"Used by" lists each reference with its role (`admits`, `always_reachable`, `firewall_exempt`,
`allow_list`). A network that something names can't be deleted (`409`, naming what names it).

**Export and restore.** `configuration.networks` holds the admin's networks. The built-in ones come
with the release. A restore validates the whole document, references included, before it replaces
anything.
