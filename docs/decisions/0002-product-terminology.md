# 0002 — Product terminology

Status: applied. The UI rework (#123) and the configuration, API and edge protocol
renames in §6 are applied (#246). UI labels and explanations live in
`ui/src/lib/terms.ts`.

Issues: #132 (terminology review), #139 (network-edge wording), with input from #123, #126,
#128, #129 and #180.

## 1. Context

Names in Picket often describe an internal object or a processing stage. They do not say where
the thing applies, when it takes effect, or whether it can change a DNS reply. The code keeps
these distinctions; forms, badges, filters, API fields and the extension's text do not always.
The cases that lead to wrong configuration or a wrong reading of live state are:

- "warning", "warninglist" and "alert" used for reference data, rule-quality findings, alert
  records and severity alike;
- `sync` / `async` describing execution, where the user needs "can this change the reply";
- a profile's `log` setting, which also decides what core can analyse at all;
- five different things called "allow";
- "applied" used for a feed run although no edge may be enforcing it yet;
- "client" used for a configured entry, an observed device and a source address;
- "DNSSEC enabled", which reads as protection before delivery but is an audit after it.

## 2. The four questions

Every user-facing object, setting and status answers four questions. Where a label alone cannot,
the surrounding text (a paired badge, a one-line description, a status chain) does.

| Question | Vocabulary |
|---|---|
| **What is it?** | The object nouns of §3. One noun per concept, used everywhere. |
| **Where does it apply?** | *Scope* words: **installation** (core and every edge), **edge**, **profile**, **device**, **feed provider**, **feed**, **bundle**. Limits say "per edge" or "on core" explicitly. |
| **When does it take effect?** | The *lifecycle* words of §4: saved → built → published → applied. |
| **Does it change replies?** | **Enforcing** (can change what a device gets) or **Observing** (never changes a reply; produces findings, results or alerts). |

"Enforcing" and "observing" are the two words for the fourth question. `sync`/`async`,
"trial", "audit", "warn", "monitor" are all presented with one of them beside it.

## 3. Object vocabulary

Decision per term: **keep** (label unchanged), **qualify** (keep, always with the stated
qualifier), **rename** (new UI label; API rename proposed in §6 where the field name is the
problem).

### Infrastructure

| Term | Decision | Meaning and usage |
|---|---|---|
| **Core** | keep | The management app. |
| **Edge** | keep | A managed enforcement node: the general role, the protocol and API name. |
| **Network edge** | new qualifier (#139) | An edge that provides DNS filtering for the devices of a network. Today's only kind. It need not route traffic or have firewall enforcement on. Used in introductions and descriptions; the page title, API and protocol stay "edge". A future **host edge** protects the one device it runs on. If a discriminator is ever needed it is `network \| host`, derived from the platform until a platform supports both. |
| **Platform** | keep | The implementation an edge runs on (`unifi`, `debian`). |
| **Gateway** | qualify | Only the UniFi device itself ("UniFi gateway"). Never a synonym for edge. |
| **Firewall** | qualify | Only the optional destination-firewall subsystem on an edge (ipset/iptables; `enforce`, `monitor`, `off`). Never the edge. |
| **Listener** | keep | A DNS endpoint an edge serves (plain, DoT, DoH) on chosen interfaces. |
| **Upstream** | qualify | One resolver endpoint. Always "upstream" for the endpoint and **upstream group** for the ordered set a profile or consumer uses. A field that selects a group is labelled "Upstream group". |
| **Forward zone** | keep | Names sent to specific resolvers instead of the upstream group. |
| **LAN CA** | keep | Picket's local certificate authority for edge listeners. "Root" for its certificate; "zones" for the names it may issue for. |
| **Secret** | keep | A named, write-only credential value referenced from configuration (#122). |

### Who is asking

| Term | Decision | Meaning and usage |
|---|---|---|
| **Device** | keep | Something observed making DNS requests on an edge. Identified by, in order: the client that names it, its MAC, its source address. Devices are *observed*, never configured. |
| **Client** | qualify | A *configured* entry that names one or more devices (by MAC or address range), may tag them, and may assign a profile. Always "client" for the entry, never for an address or for an observed device. In running text: "the client *Kids tablet* names this device". Kept rather than renamed because `$client` rules in feeds use the entry's name. Help text for rule authors says the whole truth: "`$client` matches a client's name, or an address or range". |
| **Source address** | rename (was "client" in query records) | The address a request came from. The log field `client` is shown as "Source address". |
| **Profile** | keep | The protection a request gets: block and allow bundles, lookup providers, upstream group, reply and logging behaviour. |
| **Profile selection** | new | Why a request got a profile: *the listener's endpoint named it* (DoH path, DoT name), *a client assigned it*, or *the default profile*. Shown wherever a profile is shown for a device or a request. |
| **Admitted sources** | rename (was "Allowed sources") | Who may use a profile at all. Not an allow rule: it does not unblock names. |

### Lists

| Term | Decision | Meaning and usage |
|---|---|---|
| **Feed provider** | keep | A source Picket checks for files (a repository, a URL, a queue-triggered source). |
| **File** | keep | Something a provider lists. Browsing files reads metadata only. |
| **Feed** | keep | One file's rules as Picket ingests them, or a manual list edited in Picket. "Add as feed" changes configuration; browsing does not. |
| **Bundle** | keep | Feeds compiled together for one purpose and delivered as a unit. The feed/bundle distinction stays; no synonym ("collection", "list group") is introduced. |
| **Bundle purpose** | rename (was "Action") | What a bundle is for. Choices: **Block**, **Allow**, **Lookup scope** (was `scope`), **Reference** (was `warn`). A reference bundle never blocks or allows; it is what list safety checks compare against. |
| **Category** | qualify | A feed's classification: Security, Privacy, Mixed. On a provider's file rule the same field is **Default category for new feeds** — it does not reclassify existing feeds. |
| **Format** | keep | How a file is parsed: Adblock, Hosts, Plain domains, MISP warninglist. A format is not a purpose: a MISP-warninglist feed becomes reference data only by being in a reference bundle. |
| **Rule types** | keep | DNS, IP, Browser: the kinds of entries a feed stores and a bundle takes. |
| **Tier** | qualify | Where a block bundle's entries live on an edge: **In memory** (`hot`), **On disk** (`cold`), **Automatic by use** (`intelligent-tiering`). Shown only on block bundles. |
| **Update gates** | rename (was "Sanity") | The checks a downloaded update must pass before it replaces a feed's content. Not "safety gates": "safety" is reserved for list safety checks, which appear on the same feed pages. |
| **Browser list** | qualify | A subscription for a browser content blocker published per profile. Both variants hold only the profile's *browser rules*; neither holds DNS blocks. Named by what they contain: **All browser rules** (was "full": for a browser that may resolve elsewhere, and the one offered first, #181) and **Browser rules Picket DNS doesn't already cover** (was "pruned"/"profile list": for a browser that always resolves through Picket; it leaves out rules whose host DNS already blocks, and may write a rule in the form the browser needs, so it is not described as "all minus"). Help text states the limits on both: **names Picket blocks only by DNS are in neither list**, so a browser that resolves elsewhere is protected only for the rules the list holds; and another blocker rule can still block a name Picket allows. |

### Checks, findings and alerts

| Term | Decision | Meaning and usage |
|---|---|---|
| **List safety check** | rename (was "Warninglists", "warn_on", "warning") | *Observing.* Compares a block feed's entries with reference bundles (and allow bundles a profile pairs with it) when bundles build. Needs no traffic. |
| **Safety finding** | rename (was "warning") | One result of a list safety check. Two kinds, worded differently because their effect differs: **Also on a reference list** ("also on reference list X; still blocks" — advisory, the entry keeps blocking) and **Overridden by an allow bundle** ("allow bundle Y overrides this block where a profile uses both" — the entry does *not* block for those profiles). Neither shows that any device asked for the name. |
| **Reference bundle** | rename (was "warn bundle", "warninglist") | See Bundle purpose. The nav entry "Warninglists" goes away; reference bundles are bundles, and their findings appear under Lists → Safety checks and on the feeds they concern. |
| **Traffic alert rule** | rename (was `alert_categories`, `alert_lookup_providers`) | *Observing.* A profile's choice of which blocked or later-found-bad requests raise an alert: by feed category and by lookup provider. Covers both requests blocked at the time and requests answered earlier that a later list entry or verdict marks as bad ("found later"). |
| **Alert** | keep | A record that something needs review. Every alert shows three separate facts: its **area**, its **severity** and its **state**. |
| **Alert area** | new | **Traffic** (a device made a request), **Lists** (rule quality: safety findings, broad rules, dropped rules, held updates, new feeds), **System health** (edges, core, providers, storage). Replaces reading the kind identifier. The API's `type` (`security`/`operational`) stays as a secondary field. |
| **Severity** | keep | Info, Warning, Critical. Never called "warning list" or "warn". |
| **Lookup provider** | keep | An external reputation service asked about names. |
| **Lookup timing** | rename (was `mode: sync/async`) | **Before answering — enforcing** (the edge waits for a verdict, within a time budget, and can block) and **After answering — observing** (core checks after the answer, whether or not the query log keeps the query; can only alert). |
| **Lookup scope** | qualify | Which names are sent to a provider. Exists on the provider and on a profile's attachment; an exclusion on either wins and each non-empty include list must match, so an attachment can narrow but not widen. Forms show the **effective scope**. |
| **Lookup limits** | qualify | Request rate, burst and in-flight limits are "per provider, per running edge and core"; the daily cap is "core rechecks only". Never "provider limit" alone. |
| **Trial** | keep, qualify | *Observing.* A block bundle attached to a profile "on trial" is compiled and compared on core with the queries that profile logs; it is never sent to an edge and never changes a reply. Results are **would-have-blocked** matches, not blocks. |
| **DNSSEC audit** | rename (was "DNSSEC", "DNSSEC enabled") | *Observing.* Core re-validates answers after delivery. Results say what was checked: **the captured answer** or **a fresh lookup** (fallback). Distinct from, and compatible with, a **validating upstream**, which is *enforcing* at the resolver. The status badge reads "Audit on" / "Audit off", never "DNSSEC enabled". |
| **Cross-check** | keep | *Observing.* Core compares an answer with independent resolvers. |

### Allowing things

Five different things were all "allow". Each gets its own name and always states its reach.

| Term | Decision | Where it applies / when |
|---|---|---|
| **Allow rule** | qualify | A permanent rule added to an allow feed. Reach: every profile that uses a bundle containing that feed, on every edge, once the bundle is built, published and applied. The UI states the profiles affected before saving. |
| **Temporary allow** | rename (was "Bypass", "Bypass API") | A time-limited exception for one device on one edge, made from the block page, the extension or the UI. Takes effect when that edge confirms it. Does not change any list. A browser content blocker may still block the name. |
| **Admitted sources** | rename | See above: who may use a profile. |
| **Always-reachable destinations** | rename (was firewall `static_allow`) | Destinations the edge firewall never blocks. Firewall only; unrelated to DNS decisions. |
| **Firewall-exempt sources** | rename (was `exempt_sources`) | Devices the edge firewall does not police. |

Firewall grant scope (`per_client_ip`) is labelled **Per device (its known addresses)** with the
help text "the device that asked, plus its other addresses when its MAC is known; otherwise only
the address that asked", against **Everyone on the edge** (`global`).

### Query log

The profile setting `query_log` (was `log`, then `query_reporting`) is labelled **Query log**. It
decides which of the profile's queries core keeps as records, and so what reads them: the query log,
device and profile views, traffic alerts, the DNSSEC audit, trials and alert evidence. It doesn't
decide which checks run: after-answer lookups, re-checks, retries and the alerts for answers a
lookup provider marks bad take the queries they need under every choice (decision record 0042, #21),
and the check of a rule update takes every query served during it (decision record 0043, #32).
Checks are processing, not logging. The field's help says so: "Checks always receive what they need,
including every query during a rule update (of those the log doesn't keep, about 100,000 per update;
the check reports the rest as not kept). Anything the log doesn't keep is dropped once checked;
while a late report about the update could still change its check, it stays until the query log
retention. Copies an alert keeps as evidence stay until the alert is deleted."

| Choice | Label | Stated consequences |
|---|---|---|
| `all` | All queries | Every query is kept: query log, device and profile views, traffic alerts including "found later", DNSSEC audit, trials and alert evidence all work. |
| `blocked_and_problems` | Blocked and problem queries | Kept: blocks, rewrites, refusals, answers the firewall replaced with SERVFAIL, queries whose lookup failed or timed out, and queries with an unchecked on-disk lookup. Not kept: ordinary allowed queries — so the query log, device views, "found later" alerts from feeds, DNSSEC audit and trials see almost nothing of them. Lookups still check them; an unlogged answer a provider marks bad still alerts, adding no evidence. During a rule update every query reaches core, with the device's address, for the update's check, and is kept only until it is checked. |
| `none` | No queries | No queries are kept. Temporary-allow audit events (target, device, profile) still reach core. Lookups still check queries; an answer a provider marks bad still alerts, adding no evidence. During a rule update every query reaches core, with the device's address, for the update's check, and is kept only until it is checked. Nothing else above works for this profile. |

For queries it doesn't keep, the help says what core still gets (name, type and profile, never the
device), who is asked (the lookup providers, about names in their scope), which providers' alerts
still take the answers (those the traffic alerts name; with none named, the security providers the
profile attaches), and what core keeps for the checks (names, verdicts, and per name, profile and
edge a count of answers and the first and last time). It also says that during a rule update the
edge sends every query with the device's address, that core keeps the ones the choice doesn't only
until the update is checked (at most for the query log retention) where nothing else reads them,
and that an alert the check raises keeps copies of its records until the alert is deleted (decision
record 0043). The words "Nothing from this profile reaches core", "Only blocked
queries are logged", "core stores nowhere" and "no allow-side coverage" are not used.

## 4. Lifecycle vocabulary

Two chains, never mixed. "Applied" and "active" are reserved for edges.

**List content** (feed provider → feed):

| Stage | Word | Meaning |
|---|---|---|
| Provider | **Checked** | Picket asked the source whether files changed. |
| Feed | **Downloaded** | A file's new content was fetched. A manual list is **Saved** instead (shown as "Saved in editor", not "Download"). |
| Feed update | **Accepted** (was run status `applied`) | The update passed its gates and is now the feed's content. Says nothing about edges. |
| | **Held** | The update failed a gate that a later confirming download can pass. The previous content stays in use. Shows what happens next and when. |
| | **Rejected** | The update failed a gate that confirmation cannot pass. The previous content stays in use. |
| | **Entries expired** (run status `expired`) | Not an outcome of a held update: the hourly sweep removed entries past their lifetime from a feed that keeps entries for a limited time. It changes the feed's content and counts as accepted content. A held update has no timeout of its own; it waits until a later download confirms or replaces it. |
| | **Failed** | The check or download itself did not complete (no update to judge). |

A **feed update** (was "run") is one processing of a download or save. "Runs" stays as the
technical name in history tables and the API.

**Configuration and bundles** (core → edges), shown everywhere as one status chain:

| Stage | Word | Meaning |
|---|---|---|
| 1 | **Saved** | Core stored the change. |
| 2 | **Built** | The bundle compiled with current feed content (not shown for changes that need no build). |
| 3 | **Published** | Core now serves this version to edges. |
| 4 | **Applied** | An edge reports it is running this version. Always with a count and names: "Applied on 2 of 3 edges · *garage* offline, last seen 3 h ago". |

A chain never shows a later stage as done while an earlier one is unknown, and "Applied" is
never inferred from "Published". An edge that has not reported is **Not confirmed**, never
failed. An edge that is not connected is **Offline, not applied yet**, with when it was last
seen: the chain *waits* for it ("On 2 of 3 edges; waiting for 1 offline edge") and is not shown
as in progress, because that can take days.

**Live** and **Paused** describe a time range: live, the interval moves forward and new data is
read; paused, it holds. The connection between the browser and core is **Connected**,
**Connecting** or **Reconnecting**, and is never called "live".

**Data states** (charts, counts, lists): **No data yet**, **Not retained**, **Stale** (last value
older than expected, with its age), **Partial** (a known limit cut the result), **Unavailable**
(the source failed) and a real **0** are six different things and are worded differently.

**Setting provenance**: every effective value is one of **Set here**, **From preset _name_**,
**Default** (with the value), **Managed by Picket** (computed or protected; not editable).
"Not set" and "core's default" are not used on their own. **Reset** removes "Set here".

## 5. Wording rules

1. Enum values are never shown raw or merely humanised. Each has a label and a one-line
   explanation in `ui/src/lib/terms.ts`; a test fails when the API document gains an enum value
   without one.
2. A value shown without its field gets a paired badge: `Format | Adblock`, `Purpose | Block`.
3. An action says its reach before it runs: which profiles, devices or edges it affects.
4. Cache actions name their scope: "Flush this provider's verdicts on every edge" and "Flush this
   edge's answer cache".
5. Export and restore say what they do: "Export configuration", "Restore configuration
   (replaces the current one)", and once #143 lands "Instance backup" and "Recover instance".
   (Decision record 0240: Settings → Backup and recovery offers "Download a backup" and "Recover
   from a backup".)
6. A threshold in alert settings is a **Delay before alerting** ("how long the condition must
   last"), never a metric value. Zero is "Alert immediately", not "off".
7. The same four-question check applies to extension text and CLI help. The extension block page
   already states an edge allow's limits correctly; the options page adopts the browser-list
   wording of §3.

### Keeping it consistent

- **Now:** `ui/src/lib/terms.ts` is the single UI source for labels, explanations and the
  enforcing/observing marker. Pages do not write their own enum labels.
- **Proposed (API-NEEDS A-12):** core attaches presentation metadata to its schema (`title`, `description`
  and an `x-picket` object with `enforcing`, `scope`, enum labels) so generated forms, the CLI
  and the extension read the same text. `terms.ts` then becomes a thin fallback.
- This record is the reference for documentation and review.

## 6. Applied configuration and API renames

Applied in #246. No installs exist, so the old names have no compatibility aliases. Listed in
order of how much misreading the current name causes.

| # | Previous | Applied | Why |
|---|---|---|---|
| R1 | `RunStatus::applied` (feed runs) | `accepted` | "Applied" must mean an edge runs it. "Accepted" then means *passed its gates* only: the import path's comments and messages that say "after the import was accepted" (meaning received, `feeds/ingest.rs`) should say "received". `RunStatus::expired` → `entries_expired`. |
| R2 | `LookupAttachment.mode: sync \| async` | `timing: before_answer \| after_answer` | States whether the reply can change. `sync_lookup_budget_ms` → `before_answer_budget_ms`; `sync_timeout_ms` → `before_answer_timeout_ms`; `async_timeout_ms` and `async_max_attempts` → `after_answer_timeout_ms` and `after_answer_max_attempts`. The lookup queue reason is `after_answer`. |
| R3 | `ProfileDef.log: full \| blocked \| off` | `query_log: all \| blocked_and_problems \| none` | It selects which queries core keeps; `blocked` admits more than blocks. Named `query_reporting` until #21, which read as what reaches core: checks still take unlogged queries (decision record 0042). |
| R4 | `BundleDef.action` with `warn`, `scope` | `purpose` with `block \| allow \| lookup_scope \| reference` | A reference bundle takes no action. |
| R5 | `FeedDef.warn_on` | `safety_check_against` | Names the check and its direction. |
| R6 | `/warninglists`, `Warninglist`, `/bundles/{id}/warnings`, `WarningView` | `/safety-findings` (by reference bundle), `SafetyFinding` | One noun for the finding; "warning" is a severity. Finding pages use `findings`, reference summaries and alert details use `open_findings`, and the retention setting is `retention.safety_findings`. |
| R7 | Alert kinds `bundle_warning`, `warninglist_hit` | `bundle_guardrail`, `safety_finding` | As R6. |
| R8 | `ProfileDef.alert_categories`, `alert_lookup_providers` | `traffic_alerts: { feed_categories, lookup_providers }` | Says what is alerted on; the description must mention "found later" requests. |
| R9 | `ProfileDef.bypass`, `BypassMode: off \| self` | `temporary_allows: { self_service: bool, … }` | One name with the Temporary allows page and API. |
| R10 | `ProfileDef.allowed_sources` | `admitted_sources` | Not an allow rule. |
| R11 | `ProfileDef.upstream` | `upstream_group` | It holds a group id. |
| R12 | `LogRecord.client`, `AllowView.client`, `TempAllowView.client`; the `client` filter of `GET logs`; the `client_ip` parameter of `GET bundles/{id}/explain` | `source_addr` | "Client" is the configured entry. Edge query, allow and grant records, stored temporary allows, traffic-alert details and edge explain output use `source_addr` too. `explain`'s `client` parameter (a client name for `$client` rules) stays. |
| R13 | `RunKind::download` for a manual save | add `save` | A save is not a download. |
| R14 | `FirewallConfig.static_allow`, `exempt_sources` | `always_reachable`, `exempt_sources` (keep) | "Allow" is overloaded. |
| R15 | `FwGranularity::per_client_ip` | `per_device` | Known MAC-owned addresses are included. |
| R16 | `Sanity` (schema and field `sanity`) | `UpdateGates` / `update_gates` | Generated labels read "Sanity". |
| R17 | `Tier::intelligent-tiering` | `auto` | Generated label; hyphenated enum. |
| R18 | `FileSelect.category` (provider file rule) | `default_category` | Does not reclassify existing feeds. |
| R19 | `settings.alerts.thresholds` | `settings.alerts.delays` | They are durations a condition must hold, not metric thresholds (#127). |
| R20 | `BrowserListView` variants `pruned`, `full`; the served `<profile>-full.txt` and its "(full)" title | `not_covered_by_dns`, `all`; path and title to match | Named by content. Neither list holds DNS blocks. |
| R21 | DNSSEC settings `enabled` | `audit.enabled` (or `audit_enabled`) | Not protection before delivery (#180). |

Retained on purpose: `edge`, `feed`, `bundle`, `profile`, `client` (configured entry),
`listener`, `upstream`, `upstream-groups`, `temp-allows`, `trial_bundles`, `category`, `format`,
all route and binary names (#139).

## 7. Options considered

- **Rename "client" to "device group" or "known device".** Rejected: a client may be one MAC or
  an address range, `$client`/`$ctag` rules already use the word with this meaning, and the
  ambiguity is removed more cheaply by never using "client" for an address or an observed device.
- **Merge list safety checks into alerts.** Rejected: a finding exists without traffic and has
  its own lifecycle (it resolves when the entry or reference changes). Findings can raise an
  alert, which then carries area "Lists" and links back to the finding.
- **Keep `sync`/`async` and explain them.** Rejected: the label is the place where a wrong
  expectation forms; the execution detail belongs in the description.
- **Blanket rename of API fields to match every label.** Rejected (#132 asks for targeted
  renames): §6 lists only names that mislead.
- **Make the "full" browser list also carry the profile's DNS blocks**, so that "Browser rules +
  DNS blocks" (this record's first wording) would be true. Rejected: a profile's DNS blocks run to
  millions of names, past `lists::MAX_RULES` and what content blockers handle well; #132 asks for
  descriptions that match behaviour, and #181 owns which list is offered first. The labels now say
  what the lists hold.

## 8. Consequences and follow-ups

- The nav has no "Warninglists" entry; "Temporary allows" replaces every "bypass" label.
- Old labels disappear from tests; new tests assert the §3–§5 wording through `terms.ts`.
- Follow-ups: (a) done in #246, §6 applied with OpenAPI regeneration; (b) stream 1E applies §5.7 to
  the extension; (c) API-NEEDS A-12 (presentation metadata) and A-9 (alert-kind catalogue with area and
  delay applicability, #127); (d) user testing of "Reference bundle" and "Safety finding",
  the two coined terms, before release.
- #139 immediate scope is applied with this record: the README introduction and the Edges page
  description use network-edge wording.
