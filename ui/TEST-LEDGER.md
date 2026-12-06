# Test ledger

When a page is replaced, the tests that targeted the old page are rewritten or deleted. This
file records each one: what it protected, and where that is protected now (or why it no longer
applies). A test stays out of this file when only an address, a title or a label in it changed.

Add to it in the same commit that deletes or rewrites a test. Newest replacement first.

## Instance backup and recovery replace the configuration export and restore — #81 (decision record 0240)

Settings → Backup and recovery downloads an instance backup and recovers from one; core restarts
to install it. There is no live restore, so no `restore` event, restore generation or ordering of
events around one: a page tells a recovered core by its identity's `dataset` when its socket opens
again (`app-shell.tsx`), reads everything again as replaced (`resync(qc, true)`), and its changes
carry the dataset it loaded with (`X-Picket-Dataset`), which core refuses once replaced.

| Where the test was | What became of it |
| --- | --- |
| `features/settings/backup.test.tsx` › every export, preview, gate and restore outcome test | Rewritten for the new page in the same file: the backup's download and refusal, the recovery's confirmation, its operation followed through validating, accepted, restarting and completed, a refused backup, a refused upload |
| `pages/review-fixes-6b2.test.tsx` › U3: a restore resets what the manual editor knows of its file's saves | `features/feeds/manual-file-replaced.test.tsx`, triggered by the replacement (`resync(qc, true)`) instead of a `restore` event; the tests of an event sent ahead of the restore's own, and of the restoring tab's answer, no longer apply |
| `pages/review-fixes-5d5.test.tsx` › R1–R4 (the restoring tab's wait for its event; reads and saves overtaken by a restore) | No longer apply: a recovery restarts core, which ends every socket and every request in flight |
| `pages/review-fixes-9c3.test.tsx` › U2: the restoring tab's wait for its restore's own event is bounded | No longer applies (no restore event) |
| `pages/review-fixes-w5.test.tsx` › Z4: the restore reads format_version wherever the document's top level has it | No longer applies (no export document) |
| `pages/ui-cf2.test.tsx` › reads everything again on core's restore event | Replaced by `components/layout/core-changes.test.tsx` › on a reconnect to a recovered core: reads everything again and says so |
| `pages/ui-cf3.test.tsx` › P5: the restoring tab knows its own restore event by the generation | No longer applies; the contract checks a recovery's answer instead (`test/contract-frames-and-answers.test.ts`) |
| `pages/wave5-ops.test.tsx` › config export and restore | No longer applies |

Added: `components/layout/core-changes.test.tsx` › a dataset another than the one the page read
(the banner, the re-read, the header a page's changes carry).

The history-named test files (`pages/review-fixes*.test.tsx`, `pages/ui-c*.test.tsx`,
`pages/wave5-ops.test.tsx`, `pages/final2-fixes.test.tsx`, `pages/core-followups.test.tsx`) are
split by block into behaviour-named files beside what they test (#19); their tests only moved,
and lost the review codes from their titles.

## Feed providers' and feeds' live defaults — #70 (decision record 0220)

Feed providers and feeds store their intent: their forms read `/resolved` and send only what is
set here. Mock cores resolve them as core's `config::feed_live` does (`test/feed-core.ts`, with
declared leaves in `test/layers.ts`): a feed's defaults for its format and kind, a provider's module
defaults, its trigger's default and the feed preset it names. `mockApi` answers the views of the
feeds and providers a test serves, taking as their intent what differs from what they inherit (what
a form of this UI saved), and the draft endpoints.

| Where the test is | What changed |
| --- | --- |
| `pages/feed-rename.test.tsx` › saves a manual feed's new name alone… / › renames a provider feed… | The body is the feed's intent with the new name (its own fields and what it sets), not the whole feed |
| `features/feeds/pages.test.tsx` › offers each kind of rule beyond a plain block with its default… | The inherited option shows its value ("Drop"), marked Default, instead of "(the default for …)" |
| `features/feeds/pages.test.tsx` › calls a rule option that states its default the default… | Reset is named with what it brings back (`/^Reset Rules for single devices/`) |

Added: `features/lists/inherit.test.ts` › declared leaves (paths, what is set here, a save, Save mine
over it); `features/feed-providers/pages.test.tsx` › a provider's live defaults (the chain, origins,
Remove preset keeping the preset's source, the trigger as one value);
`features/feeds/pages.test.tsx` › a feed's live defaults (gate origins, Reset, a sparse save).

## DNSSEC audits from core, and trust stores that add to Mozilla's roots — #72, #73

The `dnssec-validator` system profile, `dnssec.listener` and `dnssec.source_ips` are gone: the
audit asks `dnssec.group`, an encrypted upstream group, from core. A trust store trusts Mozilla's
roots beside its certificates unless `mozilla_roots` is off, and pages say what it trusts.

| Where the test is | What changed |
| --- | --- |
| `features/profiles/model.test.ts` › says what Picket holds fixed on the DNSSEC validator, over any derived provenance | Deleted: no profile has fields Picket holds fixed |
| `features/profiles/model.test.ts` › checks the lifetimes of the DNSSEC validator's profile too | Deleted: the lifetimes of every profile are checked by › checks every limit of a field the form shows |
| `features/profiles/protection.test.tsx` › shows the DNSSEC validator's profile as filtering nothing by design | Deleted: no profile is unfiltered by design |
| `features/profiles/settings.test.tsx` › shows what Picket holds fixed on the DNSSEC validator's profile read-only | Deleted, as above |
| `features/profiles/settings.test.tsx` › checks the DNSSEC validator's lifetimes before sending | Now on an ordinary profile (`kids`): › checks the lifetimes before sending |
| `features/profiles/profiles.test.tsx` › lists each profile with who gets it, what it blocks with and what is on trial | No longer checks the validator's row ("Nothing, by design") |
| `features/upstreams/upstreams.test.tsx` › a listener is needed by the DNSSEC audit that names it and by a redirect only it serves | Only the redirect: › a listener is needed by a redirect only it serves |
| `features/upstreams/upstreams.test.tsx` › lists core's resolver, the cross-check and the dns lookup providers that name it | Also the DNSSEC audit, with the users joined as a list ("A, B and C") |
| `features/trust-stores/trust-stores.test.tsx` › lists each store with its certificates, first expiry and what uses it | Checks what each store trusts ("2 certificates only", "Mozilla's roots + 1 certificate") |
| `features/trust-stores/trust-stores.test.tsx` › creates a store from pasted certificates | A new store sends `mozilla_roots: true`, and says what it trusts |
| `features/trust-stores/trust-stores.test.tsx` › on an upstream: the public authorities by default, a saved store, or one made in place | The picker says what the chosen store trusts |

Added: in `features/settings/settings.test.tsx` › Audits names the DNSSEC audit's upstream group;
in `features/trust-stores/trust-stores.test.tsx` › makes a store of its certificates only, or of
Mozilla's roots alone, and the helpers' `effectiveRoots` and `pemProblem` with the flag; the group
users test's audit that is off.

## Sonar major code smells in the UI

The network picker's three sections (Built-in networks, Your networks, Clients) are named lists
instead of lists with `role="group"` (Sonar S6819); the section around each keeps the same name.
`withoutSecretSyntax` finds ", as `${secret:…}`" without a pattern that backtracks (S8786).

| Where the test is | What changed |
| --- | --- |
| `features/networks/networks.test.tsx` › shows the profile's admitted sources as chips, Everyone by default, and saves references | Queries each section as a `list` by its name instead of a `group` |

Added: `lib/secret-refs.test.ts` › reads a long hostile description in linear time (100,000
spaces, which the old pattern took seconds over), and a case with a comma and spaces before "as".

## A forward zone's and a profile's upstream group in the group picker

A forward zone's group and a profile's upstream group are chosen with the group picker
(`features/upstreams/group-picker.tsx`) instead of a select: the chosen group read-only with
Change, the searchable dialog with "New upstream group". Both take any group core takes, plain or
encrypted (`forwardingGroupProblem`); a group with no upstreams, a mix of plain and encrypted, or
an upstream that does not exist is listed, not offered.

| Where the test is | What changed |
| --- | --- |
| `features/upstreams/upstreams.test.tsx` › says it routes nothing until a profile lists it, and is created with the id its zone gives | Picks Cloudflare in the dialog (after a search) instead of the combobox; checks a plain group is offered, a mixed one is not with why, and the chosen group is shown with Change |

Added: in `features/upstreams/upstreams.test.tsx` › a forward zone asks for a group before it is
created, and the error summary lands on the picker, and the unit test of the group rules covers
`forwardingGroupProblem`; in `features/profiles/settings.test.tsx` › chooses its upstream group in
the searchable dialog, plain or encrypted, never a dropdown.

## Block page addresses belong to upstreams — #11 (decision record 0220)

Core dropped the setting `crosscheck.block_page_ips`: each upstream states its own
`block_page_ips`. Settings no longer offers "Block page addresses", and the settings fixtures
(`test/fixtures/core.json`, `w5.json`) lose the key. `features/settings/model.test.ts` › takes
only addresses, not ranges, as the cross-check's block page addresses is deleted: core checks an
upstream's addresses as it parses them (a list of `IpAddr`).

## Optional blocks switch, the group picker shows its group, preset parameters as a radio group

An optional block of a schema form (a `dns` provider's Self test) is switched with the app's
Switch (named by its label, "On: with the settings below" / "Off") instead of a "Set" checkbox;
the group picker shows the chosen group read-only (name, id, its upstreams' count and kind, its
preset) with Change, and "Choose an upstream group…" while none is, in place of a select-like
button; a preset's two-value parameter (Transport) is `Choice`, and the ad-hoc `Segmented` is gone.

| Where the test is | What changed |
| --- | --- |
| `components/schema-form/schema-form.test.tsx` › toggles a nullable object between unset (null) and its defaults | Renamed "switches a nullable object, named by its label and saying On or Off, between null and its defaults": a switch, and Off is null again |
| `features/settings/settings.test.tsx` › the resolver's group picker tests | The chosen group is the button's description ("Quad9 quad9 · 1 upstream, encrypted"), the button says Change; none chosen reads "Choose an upstream group…" |
| `features/lookup-providers/pages.test.tsx` › the servers group picker tests | As above; also checks there is no combobox |

Added: in `features/lookup-providers/pages.test.tsx` › turns the preset's self test off with its
switch (null over the preset's, Set here, Reset); `scripts/layout.test.mjs` checks the Transport
parameter's rows against the preset choice's in the new-group dialog at phone width.

## Secret fields everywhere, no reference syntax — #122

Every setting that takes a stored secret uses `SecretField` (always a secret) or
`TextOrSecretField` (text or a secret) with the "Choose a secret" dialog
(`features/secrets/secret-fields.tsx`); the menu beside a text box (`secret-picker.tsx`), the
proxy's secret dropdowns, the Secrets page's "Copy the reference" and every mention of the
reference syntax are gone. Schema forms hand secret fields to the page through
`SecretControlContext` instead of `SecretPickerContext`, and `insertReference` (a reference put
after typed text) went with it: a secret field holds exactly one reference.

| Where the test is | What changed |
| --- | --- |
| `features/secrets/secret-picker.test.tsx` (3 tests) | Moved to `secret-fields.test.tsx`: the dialog (search over 55 secrets, "No value", uses, "No secret" only when optional, a new secret stored and chosen, a refused one), each field kind, and the places: an http_json provider's headers, the GitHub token, the SQS trigger, an http feed's headers |
| `components/schema-form/schema-form.test.tsx` › shows the page's picker beside a field… / › shows no picker… / › puts a reference in place… | Replaced by › hands the page each field whose description names a secret…, › asks for text or a secret where the description offers both…, › shows text boxes where the page gives no secret fields; `insertReference` deleted |
| `features/proxies/proxies.test.tsx` › switches an existing proxy between a literal username and a global secret | Renamed "…typed username and a stored secret, and keeps the password a secret": Change, "Type a value instead" and "Use a secret" in place of the dropdowns and "Enter as text" |
| `features/proxies/proxies.test.tsx` › disables inline creation when the list of global secrets cannot be read | Replaced by › says the secrets cannot be read in the picker, with Retry, and keeps the chosen ones |
| `features/proxies/proxies.test.tsx` › creates global secrets from both required credential fields | Renamed "stores new secrets from both credential fields and chooses them", through the dialog's "+ New secret" |
| `features/secrets/secrets.test.tsx` › says where each value comes from, copies a reference… | Renamed "…never the reference syntax…": no Copy button, no syntax on the page |
| `demo/system.test.ts` › lists metadata for seeded… secrets | The demo seeds 52 secrets (`DEMO_SECRETS`) |

Added: `lib/secret-refs.test.ts` (references, which headers and fields always take a secret, core's
descriptions without the syntax). Core: an SQS trigger's access key id may be typed
(`tests/validation.rs`). `scripts/layout.test.mjs` covers the dialog at phone width.

## Named trust stores — #11 (decision record 0220)

An upstream's trust store is a reference to a named store chosen with a picker, no longer PEM
typed into the upstream's form; feed providers, HTTP lookup providers and HTTPS proxies choose one
the same way. No test targeted the upstream's PEM textarea. `features/alerts/kinds.test.ts` › all
kinds of core's API document have a label now counts 67: core added
`trust_store_certificate_expiring` and `trust_store_certificate_expired` (labels in `lib/terms.ts`,
words in `features/attention`, the catalogue captured in `test/fixtures/alert-kinds.json`). New:
`features/trust-stores/trust-stores.test.tsx` (the list, a store's pages, the refused delete, the
picker on an upstream, a feed provider, an HTTP lookup provider and an HTTPS proxy). A lookup
provider's intent leaves out a managed field that is empty (`features/lists/inherit.ts`
`intentOf`): `preset: null` still detaches, and no trust store is sent as no key. Merged with
upstreams' live defaults: an upstream's trust store is one of its overrides (core's `net_live`),
with its source and Reset like the endpoint's fields; the picker test on an upstream also resets it.

## Upstreams' and groups' live defaults, group-only `dns` servers, Presets — #11, #12 (decision record 0220)

Upstreams and groups store their intent and inherit from presets; a `dns` lookup provider's
servers are an upstream group and nothing else; block page addresses moved from Settings onto
upstreams. Mock cores now resolve as core's `config::layers` does, `inherited_from` and
`inherited_path` included (`test/layers.ts`); `test/net-model.ts` builds the presets and keeps
upstreams and groups as intents (also the demo's), `test/net-core.ts` serves it to tests, and
`mockApi` answers the upstream and group views and drafts from the entities it serves. The fixtures'
`cf-dot-*` / `cf-doh` upstreams are the system group's members `cloudflare--…`; the `dns` defaults
capture holds the module's `qtype` and `rules` (no `transport`).

| Where the test is | What changed |
| --- | --- |
| `features/upstreams/upstreams.test.tsx` › leads with the groups… | Members link to `cloudflare--dot-v4a`; also checks the preset badges and "From group Cloudflare" |
| `features/upstreams/upstreams.test.tsx` › shows only what applies to its protocol, and sends none of what does not | Against a preset upstream (`q9-ecs`): the body is the stored form, the TLS name it set sent as none for plain DNS |
| `features/upstreams/upstreams.test.tsx` › names its problems by field before sending anything | Renamed "…and sends only what it sets": "No preset" by default; protocol and port inherit and are not sent |
| `features/upstreams/upstreams.test.tsx` › a half-typed port is a draft… / › in a group it cannot be deleted… | On `q9-ecs`, which the Quad9 group lists (the system group's members are read-only) |
| `features/upstreams/upstreams.test.tsx` › orders its upstreams, refuses a mix of encrypted and plain in place, and saves the order | Renamed "a group of its own upstreams orders them…": a group with no preset; the body is its stored form |
| `features/upstreams/upstreams.test.tsx` › keeps the keyboard focus in its list of upstreams… | On a group of five own upstreams |
| `features/upstreams/upstreams.test.tsx` › a new group needs an upstream… | "Start empty" by default; the body is `{id, name, preset: null, upstreams}` |
| `features/upstreams/upstreams.test.tsx` › warns, before saving, that core's resolver and a lookup provider would refuse… | The extra upstreams are added as the group's own, after its preset's five members |
| `features/lookup-providers/pages.test.tsx` › offers the module's list or a group, takes no transport with a group… | Replaced by "asks for one upstream group, with no server list and no transport…" (`servers_group_only`) |
| `features/lookup-providers/pages.test.tsx` › sets the transport here with the servers it lists… / › forgets a list typed while servers came from a group… | Deleted: a `dns` provider lists no servers and stores no transport (`transport_from_group`) |
| `features/lookup-providers/pages.test.tsx` › changes or detaches the preset of a saved provider… | Replaced by "changes or removes the preset of a saved provider, previewing what changes…" (Change preset…, Remove preset) |
| `features/lookup-providers/pages.test.tsx` › names a preset core cannot apply by its reference, and offers to detach it | Renamed "…offers to remove it": Remove preset instead of Detach |
| `features/lookup-providers/pages.test.tsx` › is created from a name and a module… / › inherits from a preset… / › keeps a setting set here when the preset changes… / › puts the module and the preset back on Discard… | A group is chosen (required); the origin checked is a module setting the preset gives (`qtype`, `rules`); the second makes the group from the Quad9 group preset in place; the third changes to a preset the mock core cannot build |
| `features/lookup-providers/pages.test.tsx` › shows the chain it inherits from, and resets the connection… | "Preset: Quad9 (quad9)" in the chain; Reset the connection keeps the provider's group |
| `features/lookup-providers/pages.test.tsx` and `features/lists/inherit.test.ts` (live defaults) | Bodies carry the provider's group; Reset says what it brings back ("Reset to 86,400 seconds (default)") |
| `features/settings/settings.test.tsx` › the group picker tests | Rows read name then id; a new group made in place starts empty and saves its stored form ("Create and choose") |
| `features/settings/model.test.ts` › takes only addresses, not ranges, as the cross-check's block page addresses | Deleted with the setting: block page addresses are each upstream's (on its page, inheritable from its preset) |

Added: `test/layers.test.ts` (the mocks' provenance, the `dns` module defaults, group members and
upstream overrides), `features/presets/presets.test.tsx` (each kind's presets with parameters, what
they set and Used by; a badge leads to its entry), `demo/net.test.ts` (draft views apply their
overrides in the demo; the system group's members), and in `features/upstreams/upstreams.test.tsx`
› where each upstream field comes from with Reset, › a new upstream from a preset, › Change preset…
and Remove preset on an upstream, › a group's member read-only, › a group's preset members with
Leave out, its own upstreams and the strategy with Reset, › removing a group's preset warns its
members go, › a new group from the NextDNS preset; in `features/lookup-providers/pages.test.tsx` ›
a NextDNS provider's new group starts on the NextDNS group preset; in `features/lists/inherit.test.ts`
› upstream and group layers, preset references, section tallies. `scripts/layout.test.mjs` covers
the Presets tabs, a group's preset members, the upstream page and the new-group dialog at phone width.

## Networks: shared address sets — part of #11 (decision record 0220, "Networks")

A profile's admitted sources, an edge's firewall lists and Settings' allow lists name networks
(and, for admitted sources, client entries) instead of holding addresses; the settings keys are
`web.allow_networks`, `lists.allow_networks` and `metrics.allow_networks`. The fixtures
(`test/fixtures/core.json`, `w5.json`) were changed by hand to core's new shapes (stored profiles,
settings and the export; edges' rendered configs keep the expanded strings), and `core.json`
gains `/networks` with core's built-in networks.

| Where the test is | What changed |
| --- | --- |
| `features/edges/edges.test.tsx` › an edge's settings, checked before saving › accepts the captured edge and names each range core checks | The firewall lists name networks: the address check moved to the network's own form, and a list of references passes |
| `features/settings/model.test.ts` › takes only IP addresses written out as this server's extra addresses, not ranges | The allow lists name networks; their ranges are checked on the network |
| `features/profiles/model.test.ts` › fills in core's defaults, and sends back the saved profile's own keys | The default admitted sources are `[{network: "everyone"}]` |
| `lib/provenance.test.ts` › reads a field's stated default… › gives a copy each time… › refuses a path that names no field… | The default and the comparison are of references |
| `lib/schema.test.ts` › fills a new profile from the schema's defaults | The default admitted sources are `[{network: "everyone"}]` |
| `features/queries/context.test.tsx` › the profile the client list gives a source, in the edge's order (unit) | `chooseProfile` takes the networks and expands a profile's references as core does; the test's profiles hold their ranges as a network of their own |

Added: `features/networks/networks.test.tsx` › networks (unit): expanding references as core does,
the summaries, what uses a network; › the Networks page: the built-in networks marked, entries in
brief, Used by; a built-in network read-only; making a network with MAC addresses in core's form
and its problems before a save; a network in use not deleted; › the network picker: chips,
"Everyone" by default, the dialog's groups and search, toggling, saving references; a new network
made in place and chosen; an empty metrics list reads that the export is off. `scripts/layout.test.mjs`
covers `/networks`, `/networks/home-lan` and `/new/network`.

## Shared upstream groups and lookup providers' live defaults — #11, #12 (decision record 0220)

Core's resolver, the cross-check and a `dns` lookup provider's servers name shared upstream
groups instead of an inline endpoint, and a lookup provider stores its intent (its managed fields
and overrides) and inherits the rest. Lookup provider mocks keep intents and resolve them as core
does (`test/lookup-core.ts`, with the layers captured from core); `mockApi` answers a draft's
`POST /lookup-modules/{module}/resolve` and a provider served without a view the same way, and
`mutations()` leaves out that read-only call.

| Where the test is | What changed |
| --- | --- |
| `features/settings/settings.test.tsx` › Audits shows the cross-check's details only while it is on, and sends the cross-check whole | Renamed "…with its upstream group (#11)": picks a group (plain and over-8 groups listed, not offered; its upstreams shown with operators) instead of the Quad9 DoT button, and the body carries `group` instead of `resolver` |
| `features/settings/settings.test.tsx` › says at the cross-check's switch that its values are shown while it is on | Picks the Quad9 group instead of the DoT button |
| `features/settings/settings.test.tsx` › shows a configured encrypted resolver with its saved endpoint | Replaced by "shows core's resolver as a shared upstream group with its upstreams, and offers only encrypted groups of up to 8 (#11)": no endpoint is typed in Settings any more |
| `features/settings/model.test.ts` › checks an encrypted resolver as core does: an address, a port, a TLS name, a DoH path from / | Replaced by "asks for the shared upstream group core's resolver and the cross-check name, as core does (#11)": the endpoint is the group's upstreams', checked on the upstream's own form |
| `lib/schema.test.ts` › handles a union of a const and an object (core's resolver) | The object variant is `{"group": …}` |
| `features/status/status.test.tsx` › charts the cross-check only while it is on… | The settings' cross-check names a `group` |
| `features/upstreams/upstreams.test.tsx` › the built-in group can be changed but offers no delete; its users are on the page | The list is "What uses it": it holds core's resolver, the cross-check and lookup providers too |
| `features/lookup-providers/pages.test.tsx` › builds the connection settings from a preset and saves the preset with it | Replaced by "inherits from a preset: shows what it gives, and saves only the reference with what is set here (#12)": nothing is copied from the preset (no Fill step) |
| `features/lookup-providers/pages.test.tsx` › is created from a name and a module core lists, and takes its id from the name | The body is exactly the intent: id, name, module, `preset: null` |
| `features/lookup-providers/pages.test.tsx` › says where each limit counts, saves one change, and sends Clear cached verdicts only when ticked… | Also checks the body is the managed fields and the one setting changed |
| `features/lookup-providers/pages.test.tsx` › a change saved elsewhere while a setting is edited asks: Load the latest or Save mine over it | The merged body is checked as an intent |
| `pages/review-fixes-r3.test.tsx` › W1 › keeps a lookup provider's form draft when its page's refetch fails | The provider's resolved view is served, and fails, with it |
| (PresetCheck: "The preset changed / Take the preset's settings") | Had no test of its own; replaced by the Inherits from panel, tested in › shows the chain it inherits from, and resets the connection to the preset with a save of its own |
| `features/lookup-providers/pages.test.tsx` › keeps a setting set here when the preset changes under it, and says when the preset does not build (#12) | The problem is worded "Core cannot apply this preset: …" (it also names a preset the module lacks) |
| `features/lookup-providers/pages.test.tsx` › says why a preset it names is not applied | The mock core's chain has no preset layer for a preset that does not build, as core's: the banner names the preset from the stored reference |

Added: `features/lists/inherit.test.ts` (paths set here, what a save sends, merging intents,
where an inherited value comes from); in `features/lookup-providers/pages.test.tsx` › live
defaults (provenance, sparse saves, Reset per field and of a module setting, the chain and Reset
the connection to the preset, a preset not applied, Save mine over it on intents), › a new
provider keeps a setting set here when its preset changes and says when the preset does not
build, › a dns provider's servers from a shared upstream group (the list or a group, no
transport with a group, the plain-DNS warning, `providerWarnings`); in
`features/settings/settings.test.tsx` › a cross-check group whose upstreams forward queries is
refused, › core's resolver sent as a group reference; in `features/upstreams/upstreams.test.tsx`
› core's resolver, the cross-check and dns lookup providers among what uses a group, › the
warning before saving a group they would refuse, › the group rules and the cross-check's
independence (units).

Added after the PR reviews: in `features/lists/inherit.test.ts` › comparing intents strictly
(`sameJson`: an explicit `null` is never a key left out, at any depth; `put` leaves no own
property behind) and › Save mine over it keeps a null set here apart from a key left out; in
`features/lookup-providers/pages.test.tsx` › an explicit null reset elsewhere makes a save from
before it ask first, › a saved provider's preset changed or detached (the draft's view read from
core), › a preset core cannot apply named by its reference, with Detach, › servers listed here
set the transport here too, › Discard changes on a new provider puts the module and the preset
back; in `features/upstreams/upstreams.test.tsx` › never says nothing uses a group while the
settings or the lookup providers are unread.

The group picker became a searchable dialog with a new group made in place, as the proxy picker
(#38): the tests that chose a group from a select (`features/settings/settings.test.tsx`: the
cross-check, core's resolver; `features/lookup-providers/pages.test.tsx`: a dns provider's
servers) open the dialog and choose a group's button; a group not offered is a disabled button
with why. Added: `settings.test.tsx` › makes a new upstream group from the picker without leaving
the page, and chooses it; the cross-check test also searches by an upstream's address and checks
that the error summary's link lands on the group while the cross-check is on. `features/upstreams/upstreams.test.tsx` › finds cross-check upstreams that are not independent… also checks that an upstream which forwards queries itself is said once, not compared with its own group's other upstreams.

Added for the CodeRabbit review: `features/lists/inherit.test.ts` › Save mine over it keeps a
reset here a reset when the other side turned the same setting from a list into a group or back,
and keeps the whole object set here against a leaf set there (merged slot by slot);
`features/settings/settings.test.tsx` › a new group from the picker that this use refuses is made
but not chosen, with why, › no group is offered until the upstreams are read, with Retry;
`features/lookup-providers/pages.test.tsx` › a list typed while servers came from a group is
forgotten once the draft is discarded.

## Interface inventory on the edge page, in the pickers and for saved listeners — #7

Tests whose expectations changed because the pages now say more of what core reports. The
title stays.

| Where the test is | What changed |
| --- | --- |
| `features/listeners/listeners.test.tsx` › never calls a permitted address working: what core could not check… | A stale report is "offline" only when the edge's status says so: the offline case sets `online: false`, and a stale report of an edge core still counts online is "core has not heard from it recently" |
| `features/listeners/listeners.test.tsx` › reads an edge's interfaces as core serves them, for the pickers… | An `unavailable` report keeps core's last read (`items`) instead of reading as `{ state: "unavailable" }` alone; a stale report with no interfaces stays stale |

## Core serves what the UI worked around (API-NEEDS, decision record 0070) — part of #123

Tests whose expectations changed because core now states what the page used to say it could not
know. The title stays unless the table says otherwise.

| Where the test is | What changed |
| --- | --- |
| `features/profiles/settings.test.tsx` › shows the profile's changes among the journal's newest rows, in words, and says what it read | Renamed "reads the profile's own changes from the journal (A-32)…": the read names the profile (`entity`, `entity_id`) and the mock filters as core does |
| `features/profiles/settings.test.tsx` › says that older changes are not searched when the journal holds more than was read | Renamed "says where older changes are when the profile has more than were read": nothing is searched any more |
| `features/profiles/protection.test.tsx`, `features/profiles/trials.test.tsx` (a trial's start not found) | "not among the profile's last 200 recorded changes" instead of the journal's last 200 rows |
| `features/edges/edges.test.tsx` › an update core refuses because the edge turned out to be newer… | The mock refuses with core's `409 would_downgrade` (#184); the page no longer reads the status to tell why |
| `features/listeners/listeners.test.tsx` › asks core to check the draft on its edges, once the address has stood… | Runs on a clock the test moves and expects exactly one check for an address typed in one go (it allowed two) |
| `features/overview/overview.test.tsx` › conditions on their way to an alert (five tests of `watchedConditions`) | Deleted with `watchedConditions`: core works out the conditions (`GET /attention` `watched`, A-20, A-51; core's attention tests). Replaced by "conditions on their way to an alert, as core states them (A-20, A-51)", which words core's answer, the restart case included |
| `features/attention/attention.test.tsx` › the edges as a source › says the edges' conditions could not be checked when the edges cannot be read… | Renamed "…when core's attention cannot be read…": the source is `GET /attention` |
| `features/attention/attention.test.tsx` › more open alerts than one read returns › says at least 20,000… | Renamed "says core's exact count, and that the list past the first 20,000 may be incomplete…": the count is core's |
| `features/overview/overview.test.tsx` › Overview › does not say nothing needs attention while a condition is on its way to an alert | The condition comes from core's `watched`, and says when the alert opens by core's time |
| `features/devices/devices.test.tsx` › a device › says which profile it gets and why, what the profile does, and what it asked for | Compares the configuration with what its records got and how the edge chose (`[data-slot=observed]`, A-4) instead of its last query |
| `features/devices/devices.test.tsx` › a device › with no client entry follows the default profile, and offers an entry rather than a silent one | The difference is explained by the records' way (a listener endpoint) instead of "changed, or an endpoint" |
| `features/devices/protection.test.ts` › protection › counts the devices an entry names and those a profile reaches by the same rule | Who gets a profile is core's `configured`; the test gives it and checks the filter |
| `features/profiles/model.test.ts` › who a profile reaches, and what a change does › counts the client entries that assign it and the seen devices that get it, never endpoint users | The devices carry core's `configured` |
| `features/profiles/profiles.test.tsx` (Overview, and the impact of a staged change) and `features/profiles/trials.test.tsx` › deciding a trial › enforces for the whole profile… | The endpoint sentence is core's count ("No device chose it by its DoH URL or DoT name…") instead of "not counted" |
| `features/rollout/rollout.test.tsx` › what one edge was served and what it runs › says failed only for the version the edge reported it could not apply | Renamed "says failed when core says the edge refused that version, with the edge's own words": failure is core's rollout item (`state: failed`, `reason`, `detail`, A-3), no longer matched from `activation_failed` events by head and time |
| `features/rollout/rollout.test.tsx` › each edge's state for a bundle version, and the tests of one edge's versions | Statuses are built as core's rollout items instead of `named` rows; the expectations are the same, with core's reason words for a version not yet applied |
| `features/bundles/pages.test.tsx` › safety checks › lists findings with what each means, and says what is not checked and what 'none' cannot prove | Renamed "…whether each check ran, and what is not checked": it expects each pair's state from core's `safety_checks` (checked, skipped with the limit passed, waiting with why) instead of the sentence that core does not say (A-42). New beside it: "counts a block bundle's findings by kind and narrows them by kind on core's side" (A-40) |
| `features/feeds/pages.test.tsx` › a held update (journey 4) › is said on the overview with what the feed uses meanwhile, and opens with why, what happens next and what can be done | The sheet states when the hold began and the earliest confirmation (`pending_update`, A-7) instead of "not shown", and offers Accept and Discard instead of "not available"; accepting is protected by "accepts the update reviewed by its content after asking…" beside it |

## Investigate (replaces Alerts, Temporary allows and the DNSSEC page; adds Check a name) — `src/features/{alerts,temporary-allows,dnssec,check,queries}/`

`pages/alerts.tsx`, `pages/temporary-allows.tsx` and `pages/dnssec.tsx` are replaced by feature
code on the shared patterns. Their tests left the round-named files under `pages/` for four
feature files; in each, the tests of one old file sit in one describe (the name after the file
below), with the old describe inside it, so the helpers of different rounds cannot collide.
`pages/public-suffixes.test.tsx`, `pages/wave5-logs.test.tsx` and
`pages/tls-version-refused.test.tsx` held nothing else and are gone. "Same name" means the test's
title is unchanged; what it expects of the page changed only where the second table says so.

| Where the test was | Where it is now |
| --- | --- |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › polls the first page of temporary allows with two pages loaded: a new allow from the extension shows, the older page stays | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows past their first page: only the first page is read again › same name |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › refreshes the first page on focus with two pages loaded (when stale), not every page | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows past their first page: only the first page is read again › same name |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › drops a first-page read that a refetch overtook: an allow that ended doesn't come back | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows past their first page: only the first page is read again › same name |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › sends no first-page read while Load more is out, and drops one that Load more overtakes (its pages replace the data) | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows past their first page: only the first page is read again › same name |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › shows a failed first-page refresh above the loaded rows, until a refresh succeeds | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows past their first page: only the first page is read again › same name |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › does the same for DNSSEC results: a new result shows by polling with older results loaded | `features/dnssec/dnssec.test.tsx` › DNSSEC results past their first page: only the first page is read again › same name |
| `pages/final2-fixes.test.tsx` › G1: a paged list past its first page still shows new rows, reading only its first page › stops reading once the page is left | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows past their first page: only the first page is read again › same name |
| `pages/flows.test.tsx` › text from outside core is rendered as text (core.md §12) › shows an edge name with markup and control characters literally | `features/alerts/alerts.test.tsx` › the alert list: outside text, and deleting a selection › same name |
| `pages/flows.test.tsx` › alerts › deletes selected alerts in bulk | `features/alerts/alerts.test.tsx` › the alert list: outside text, and deleting a selection › same name |
| `pages/public-suffixes.test.tsx` › public_suffix warnings › show the counts, the preview, what's new, and every suffix with its rules page by page | `features/alerts/findings.test.tsx` › a bundle's public suffixes › same name |
| `pages/review-fixes-6b2.test.tsx` › U1: a view that polls only while the event socket is down reads once more when it first opens (Codex UD1) › the DNSSEC queue and results: one more read each, then none (events keep them fresh) | `features/dnssec/dnssec.test.tsx` › the DNSSEC queue and results read once more when the event socket first opens › same name |
| `pages/review-fixes-6b2.test.tsx` › U1: a view that polls only while the event socket is down reads once more when it first opens (Codex UD1) › the queue's first read still out when the socket opens: it lands, then one more read follows | `features/dnssec/dnssec.test.tsx` › the DNSSEC queue and results read once more when the event socket first opens › same name |
| `pages/review-fixes-6b2.test.tsx` › U1: a view that polls only while the event socket is down reads once more when it first opens (Codex UD1) › the temporary allows: one more read | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows read once more when the event socket first opens › same name |
| `pages/review-fixes-6b2.test.tsx` › U6: core 4e4f53d's document and events › reads an open alert's evidence again when an alert event lists it for new evidence alone (same state and count) | `features/alerts/evidence.test.tsx` › an alert event for new evidence alone reads the evidence again › same name |
| `pages/review-fixes-95e.test.tsx` › V1: a stream of events faster than one read › DNSSEC events every 100 ms against 150 ms queue reads: the queue shows during the stream, and each later read lands too (Codex FC1, scaled) | `features/dnssec/dnssec.test.tsx` › DNSSEC events faster than one read of the queue › same name |
| `pages/review-fixes-95e.test.tsx` › V1: a stream of events faster than one read › an alert's own event during its first evidence read: that read's copies show, then the evidence is read once more | `features/alerts/evidence.test.tsx` › evidence reads and events that overlap › same name |
| `pages/review-fixes-95e.test.tsx` › GO1: Load more while an event's evidence refresh is out › is held until the refresh lands, so the new copies come; then it loads the older page (Opus GO1) | `features/alerts/evidence.test.tsx` › evidence reads and events that overlap › same name |
| `pages/review-fixes-9c3.test.tsx` › Core's polish: no temporary_allow setting, 408, the new alert kinds (polish-core-report A1, A2, C3) › a bundle_cold_share alert shows the share against its limit and each deciding feed's share, linked | `features/alerts/findings.test.tsx` › a bundle's cold share › same name |
| `pages/review-fixes-b3c.test.tsx` › U5: an event during a first read in flight reads again after it › an alert's own event during its first evidence read reads the evidence again after it | `features/alerts/evidence.test.tsx` › an alert's own event during the first evidence read › same name |
| `pages/review-fixes-c58.test.tsx` › V3: a dnssec event reads only the results lists it concerns, the newest page alone past one page › reads the newest page alone for a list with three pages loaded, and joins it to them | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › same name |
| `pages/review-fixes-c58.test.tsx` › V3: a dnssec event reads only the results lists it concerns, the newest page alone past one page › reads nothing for outcomes the list doesn't show; every outcome's list reads | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › same name |
| `pages/review-fixes-c58.test.tsx` › V3: a dnssec event reads only the results lists it concerns, the newest page alone past one page › under an event a second and slow pages, reads don't cancel each other: the list updates during the burst, throttled | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › same name |
| `pages/review-fixes-c58.test.tsx` › V3: a dnssec event reads only the results lists it concerns, the newest page alone past one page › a newest-page read dropped because the list changed meanwhile is made again | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › same name |
| `pages/review-fixes-c58.test.tsx` › V3: a dnssec event reads only the results lists it concerns, the newest page alone past one page › events while a read is due add none: one read per gap, then quiet | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › same name |
| `pages/review-fixes-c58.test.tsx` › V4: an open evidence copy stays with its record when newer copies come first › keeps the selected record open, and its reply's wire, when a newer copy shifts the rows | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V4: an open evidence copy stays with its record when newer copies come first › names copies by core's record (edge, boot, seq), each once (unit) | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V5: a whole-evidence download checks it read one run of copies › retries a bounded number of times when the pages' total and copies differ, then says so | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V5: a whole-evidence download checks it read one run of copies › a read that copies came into is read again, and the next consistent read is the download | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V5: a whole-evidence download checks it read one run of copies › a run is one count: pages agreeing on a total they don't hold, or a head whose total moved, are read again | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V5: a whole-evidence download checks it read one run of copies › one page is one snapshot: read once, nothing more | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V5: a whole-evidence download checks it read one run of copies › saves what it read and warns when the evidence kept changing | `features/alerts/evidence.test.tsx` › an open copy stays with its record; a download is one run of copies › same name |
| `pages/review-fixes-c58.test.tsx` › V7: 'several edges' for every kind raised from records; allows' states as of the edges' reports › says 'several edges' for dnssec_bogus, upstream_disagrees and category_answered alerts that name none (unit) | `features/alerts/alerts.test.tsx` › what an alert is about: several edges › same name |
| `pages/review-fixes-r3.test.tsx` › W1: a failed refetch never takes away a draft (core.md §12) › keeps an alert shown, with the error, when its refetch fails | `features/alerts/alerts.test.tsx` › an alert's page: a failed refetch, and adding its name to a block list › same name |
| `pages/review-fixes-r3.test.tsx` › W7: a missed or one-click change marks a closed editor's file stale › marks manual-block stale after an alert's Add to manual block feed | `features/alerts/alerts.test.tsx` › an alert's page: a failed refetch, and adding its name to a block list › same name |
| `pages/review-fixes-w5.test.tsx` › Z2: temporary allows and DNSSEC results follow core › polls while the event socket isn't open (core's events say what changed once it is), while one page is loaded | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows poll only while the event socket is down, and keep their rows on an error › same name |
| `pages/review-fixes-w5.test.tsx` › Z3: alert evidence is read again only for its own alert, at most every 30 s › ignores other alerts' events and reads its own alert's evidence once now and once at the end of the interval | `features/alerts/evidence.test.tsx` › evidence is read again only for its own alert, at most every 30 s › same name |
| `pages/review-fixes-w5.test.tsx` › Z5: paged lists keep their rows on an error › does the same for temporary allows and DNSSEC results: TanStack's refetch of every page is off past one page (G1 reads the first) | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows poll only while the event socket is down, and keep their rows on an error › same name |
| `pages/review-fixes-w5.test.tsx` › Z9: the small ones › shows a wire-mismatch example's SVCB hints with domain's answers (core counts them as answers) | `features/alerts/findings.test.tsx` › a wire-mismatch example's address hints › same name |
| `pages/review-fixes.test.tsx` › UI13: alert selection follows the filter › clears the selection on a filter change, so Delete never takes hidden alerts | `features/alerts/alerts.test.tsx` › the selection follows the filter › same name |
| `pages/ui-c58.test.tsx` › P3: evidence newest stored first (core c58ba80) › lists the copy stored last first, though its event time is older, then the older copies | `features/alerts/evidence.test.tsx` › evidence copies, newest stored first › same name |
| `pages/ui-c58.test.tsx` › P3: evidence newest stored first (core c58ba80) › says when newer copies were stored after the first page was read, and shows them from a fresh first page | `features/alerts/evidence.test.tsx` › evidence copies, newest stored first › same name |
| `pages/ui-c58.test.tsx` › P5: devices' MACs, alerts of several edges, lookup blocks, a restore's warnings › an alert raised from several edges' records names none: 'several edges', and each copy its edge | `features/alerts/alerts.test.tsx` › an alert raised from several edges' records › same name |
| `pages/ui-c58.test.tsx` › P5: devices' MACs, alerts of several edges, lookup blocks, a restore's warnings › knows an alert of several edges from one about no edge (unit) | `features/alerts/alerts.test.tsx` › an alert raised from several edges' records › same name |
| `pages/ui-c58.test.tsx` › P5: devices' MACs, alerts of several edges, lookup blocks, a restore's warnings › shows what blocked a category_blocked alert: a lookup provider's verdict, or the feeds | `features/alerts/findings.test.tsx` › what blocked a request › same name |
| `pages/ui-c58.test.tsx` › P5: devices' MACs, alerts of several edges, lookup blocks, a restore's warnings › reads a category_blocked alert's feeds and providers defensively (unit) | `features/alerts/findings.test.tsx` › what blocked a request › same name |
| `pages/ui-cf2.test.tsx` › P3: live events (temp_allow, dnssec, restore) and what still polls › shows a revoke's acknowledgement when core's temp_allow event arrives, with no polling while the socket is open | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows: core's events, the revoked state, and who an allow is for › same name |
| `pages/ui-cf2.test.tsx` › P3: live events (temp_allow, dnssec, restore) and what still polls › reads DNSSEC results and the queue again on a dnssec event; dnssec_queued reads the queue alone; alerts of any kind neither (core a3eb6d5) | `features/dnssec/dnssec.test.tsx` › DNSSEC results and the queue follow core's events, and poll only without them › same name |
| `pages/ui-cf2.test.tsx` › P3: live events (temp_allow, dnssec, restore) and what still polls › polls DNSSEC results and the queue only while the socket is down, even while the queue holds checks (every change to it sends an event: core a3eb6d5) | `features/dnssec/dnssec.test.tsx` › DNSSEC results and the queue follow core's events, and poll only without them › same name |
| `pages/ui-cf2.test.tsx` › P4: evidence paged with core's cursor (newest stored first since core c58ba80) › shows the first page with core's total, and loads older copies from its cursor | `features/alerts/evidence.test.tsx` › evidence paged with core's cursor › same name |
| `pages/ui-cf2.test.tsx` › P4: evidence paged with core's cursor (newest stored first since core c58ba80) › keeps the copies when Load older fails, with Retry for that page | `features/alerts/evidence.test.tsx` › evidence paged with core's cursor › same name |
| `pages/ui-cf2.test.tsx` › P4: evidence paged with core's cursor (newest stored first since core c58ba80) › downloads every page (at most 500 copies a request), joined | `features/alerts/evidence.test.tsx` › evidence paged with core's cursor › same name |
| `pages/ui-cf2.test.tsx` › P4: evidence paged with core's cursor (newest stored first since core c58ba80) › reads the loaded pages again for its own alert's events only, at most every 30 s | `features/alerts/evidence.test.tsx` › evidence paged with core's cursor › same name |
| `pages/ui-cf2.test.tsx` › P4: evidence paged with core's cursor (newest stored first since core c58ba80) › joins pages: the first page's breakdown and rule, every copy, each answer once, the last page's total and cursor (unit) | `features/alerts/evidence.test.tsx` › evidence paged with core's cursor › same name |
| `pages/ui-cf2.test.tsx` › P5: temporary allows: the revoked state, who an allow is for, and the profile view's allows › lists a revoked allow under Recent with when the edge acknowledged it, its id, device and address, and no Revoke | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows: core's events, the revoked state, and who an allow is for › same name |
| `pages/ui-cf2.test.tsx` › P5: temporary allows: the revoked state, who an allow is for, and the profile view's allows › shows a pending revoke on an active allow, without Revoke; an active allow without one offers it | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows: core's events, the revoked state, and who an allow is for › same name |
| `pages/ui-cf2.test.tsx` › P7: parameters typed by core's OpenAPI document › offers the alert kinds core's document lists and sends the one chosen | `features/alerts/alerts.test.tsx` › the kind filter › (see the second table) |
| `pages/ui-cf3.test.tsx` › P4: dnssec_queued (coalesced) › dnssec_queued reads the DNSSEC queue again, not the results | `features/dnssec/dnssec.test.tsx` › dnssec_queued reads the queue alone › same name |
| `pages/ui-cf4.test.tsx` › C2: the coalesced alert event (core a3eb6d5) › reads an alert's evidence when the event lists it, not deleted, or lists only some; not for other alerts nor once it is deleted | `features/alerts/evidence.test.tsx` › evidence and the coalesced alert event › same name |
| `pages/wave5-logs.test.tsx` › alert evidence (GET alerts/{id}/evidence) › shows what a security alert copies, its counts and copies, and saves the evidence | `features/alerts/evidence.test.tsx` › what an alert copies, its counts and copies › same name |
| `pages/wave5-logs.test.tsx` › alert evidence (GET alerts/{id}/evidence) › saves an answer the copies reference, and counts past 1,000 distinct as others | `features/alerts/evidence.test.tsx` › what an alert copies, its counts and copies › same name |
| `pages/wave5-logs.test.tsx` › alert evidence (GET alerts/{id}/evidence) › compares a wire_mismatch example with domain's decode and saves it as a fuzz case | `features/alerts/findings.test.tsx` › wire-mismatch examples, and alerts without evidence › same name |
| `pages/wave5-logs.test.tsx` › alert evidence (GET alerts/{id}/evidence) › shows a decode error and keeps no evidence section for an alert without evidence | `features/alerts/findings.test.tsx` › wire-mismatch examples, and alerts without evidence › same name |
| `pages/wave5-ops.test.tsx` › temporary allows (GET temp-allows) › lists active and recent allows by core's state filter, and revokes an active one | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows: core's state filter, the revoke and paging › same name |
| `pages/wave5-ops.test.tsx` › temporary allows (GET temp-allows) › shows a pending revoke and pages with core's cursor | `features/temporary-allows/temporary-allows.test.tsx` › temporary allows: core's state filter, the revoke and paging › same name |
| `pages/wave5-ops.test.tsx` › DNSSEC (GET dnssec/queue, GET dnssec/results) › shows the queue with its depth and what shares each check | `features/dnssec/dnssec.test.tsx` › DNSSEC: the queue, results by outcome, and paging › same name |
| `pages/wave5-ops.test.tsx` › DNSSEC (GET dnssec/queue, GET dnssec/results) › shows Bogus results by default, every outcome on request, and pages with core's cursor | `features/dnssec/dnssec.test.tsx` › DNSSEC: the queue, results by outcome, and paging › same name |
| `pages/tls-version-refused.test.tsx` › edge_tls_version_refused: the device, the listener, what it offered, and what to do › a named device on DoT offering TLS 1.2 | `features/alerts/findings.test.tsx` › a refused TLS version › same name |
| `pages/tls-version-refused.test.tsx` › edge_tls_version_refused: the device, the listener, what it offered, and what to do › an unnamed device on DoH, no SNI, offering TLS 1.1 or older | `features/alerts/findings.test.tsx` › a refused TLS version › same name |
| `pages/tls-version-refused.test.tsx` › edge_tls_version_refused: the device, the listener, what it offered, and what to do › a device behind a client name, told apart by its MAC; a version list without any TLS version the UI knows | `features/alerts/findings.test.tsx` › a refused TLS version › renamed "…; a version list without TLS 1.3": the edge reports what rustls says (#157, decision record 0090) |
| `pages/tls-version-refused.test.tsx` › edge_tls_version_refused: the device, the listener, what it offered, and what to do › what a newer edge reports that this UI doesn't know is shown as given, with the general hint | `features/alerts/findings.test.tsx` › a refused TLS version › same name |
| `pages/tls-version-refused.test.tsx` › edge_tls_version_refused: the device, the listener, what it offered, and what to do › a value naming an Object.prototype member is unknown, not a lookup into the prototype (review r10 U6) | `features/alerts/findings.test.tsx` › a refused TLS version › same name |
| `pages/review-fixes-c58.test.tsx` › V3: a dnssec event reads only the results lists it concerns… › an event while older results are loading waits for them, and doesn't cancel the load | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › V3 › same name |
| `pages/review-fixes-c58.test.tsx` › V3 › a list with one page loaded reads it again whole: rows pushed past the page leave | `features/dnssec/dnssec.test.tsx` › a dnssec event reads only the results lists it concerns › V3 › same name |

`pages/review-fixes-c58.test.tsx` keeps V3's unit test of `dnssecResultsChanged` (it is about
`api/events.ts`, not a page).

Tests whose expectations changed with the pages:

| Test | It expected | It expects now |
| --- | --- | --- |
| `alerts.test.tsx` › deletes selected alerts in bulk | The alert in the one list; "Select all" | The alert on its area's tab (`/alerts?tab=health`); the table's "Select all rows" |
| `alerts.test.tsx` › P7 › offers the alert kinds core's document lists and sends the one chosen | Every kind as its identifier in one filter; the kind sent with every read | Now "…by the tab they belong to…": the kinds of the tab, by their labels; the open alerts are read whole and filtered in the browser, and `kind=` is sent for resolved alerts, which are paged (a second test, "sends the kind to core for resolved alerts") |
| `alerts.test.tsx` › marks manual-block stale after an alert's Add to manual block feed | A button that adds the rule at once | The dialog that names the profiles the rule changes, confirmed with "Add the block rule" |
| `alerts.test.tsx` › clears the selection on a filter change… | State option "resolved" | "Resolved" |
| `evidence.test.tsx` › keeps the selected record open, and its reply's wire, when a newer copy shifts the rows (and the tests that open a copy) | The copy expands under its row | The copy opens in a sheet over the page, by its record's id in the URL; its JSON is under "The copy as core stored it"; the link to the record in Queries is in the sheet's heading |
| `temporary-allows.test.tsx` › P5 › lists a revoked allow under Recent…, shows a pending revoke on an active allow… · `wave5-ops` › lists active and recent allows by core's state filter… | States as core's words in lower case ("revoked", "expired", "revoke pending"); a button named "Revoke"; "None." in an empty table | States in the page's words ("Revoked", "Expired", "Revoke requested"), read from the State column (the state is written once more under the name for phone width); the button is named with the allow ("Revoke ads.example for tablet"), and a confirmation precedes the request; no table when nothing is in force ("No temporary allow is in force.") |
| `dnssec.test.tsx` › shows Bogus results by default, every outcome on request, and pages with core's cursor · V3's two page tests | Results as a list; "Bogus" | Results as a table (a header row more); the outcome as "Failed validation", with the validator's word beside it |
| `features/queries/query-log.test.tsx` › the record's "At the time" | "cloudflare · cloudflare-dot" and "0 ms" as two values | "cloudflare-dot, group cloudflare" and "answered in 0 ms" in one sentence, with "from the cache" or "stale" when the answer was |
| `pages/metrics-coverage.test.tsx` › `/dnssec` | Waits for the chart "Validation queue" | "Checks waiting" |
| `pages/review-fixes-6b2.test.tsx` › views that never poll read once more too…; a reconnect still reads everything | Two reads of `/alerts` when the socket opens (the list's and the badge's) | One: the list of open alerts and the badge share one read |
| `pages/review-fixes-9c3.test.tsx` › U1 › the open-alerts badge and the alert list: one more read each, then none | Rendered at `/alerts` | At `/alerts?state=resolved`, where the list has a read of its own: the open alerts are listed from the badge's read |
| `pages/review-fixes-95e.test.tsx` › the source scan for raw text | Scanned `pages/*.tsx` | Also `features/{alerts,dnssec,temporary-allows,queries}/*.tsx`, tests left out |

After the code review of the area, tests whose expectations changed:

| Test | It expected | It expects now |
| --- | --- | --- |
| `alerts.test.tsx` › the history note (count 2,500 against one row) | A note whenever `count` exceeded the rows | Replaced by four tests: every change core records has its words; no gap for a count above the rows (one row stands for several raises); a gap marked after the first row at 1,000 rows; details core did not keep, in core's shape (`{"truncated": true}` alone) |
| `alerts.test.tsx` › resolves a selection one alert at a time… | "The list is read again once" as a comment | The reads of `/alerts` are counted: one more |
| `temporary-allows.test.tsx` › says a revoke that failed was not requested, and keeps the allow as it was | A 409 "the allow has ended" left the row Active | A 500 leaves the row and reads nothing again; a new test covers the 409, which reads the lists again |
| `devices.test.tsx` › lists its temporary allows with their state… · lists its devices' temporary allows with whose each is and its state | Core's state words | The words of the Temporary allows page ("Revoked", "Expired", "Revoke requested"), from one function |
| `preview.test.ts` › trials | Not counted after any replaced answer | Counted after a rewrite that answers with records, not after one that refuses; the decision carries `records` |
| `context.test.tsx` › which profile the client list gives the source now | The entry found by its ranges | The edge's order: MAC entry by the logged name, range entries by the most specific range, the default; entries passed over are listed |

New tests after the review:

- `features/queries/context.test.tsx`: the chooser (`chooser.ts`) case by case, with the review's
  scenario (a device named by a MAC entry while a range entry with another profile holds its
  address); a MAC entry without a profile falls through to the ranges, then the default; "the edge
  was using an older version" when core's build is older than the record; only the profile's
  bundles are listed under "Since then".
- `features/queries/query-log.test.tsx`: "With today's lists" asks about the name or address the
  bundle matched in the answer, and asks nothing when the record does not hold it; a source
  address and a device keyed by another address match no record, without a request.
- `features/check/preview.test.ts`: a lookup provider is asked only for the query types of its
  scope, never for ANY; a provider or a bundle that does not exist is skipped, and a missing
  bundle does not make the rest unknown; the 200,000-rule caveat for every statement; the
  source-address caveat.
- `features/check/check.test.tsx`: the source address is sent as `source_addr`, refused when it is
  no address and dropped from a link; the bundles are not asked again on a return to the window
  (the test fails with the old query options); the statement is in a status region; a 404 from
  Explain is a skipped step; a provider's query types and a provider that does not exist, from
  the provider list; a name from a link in its request form.
- `features/alerts/alerts.test.tsx`: with four pages loaded, five alert events a second apart
  read nothing, then every page once after the gap, and a change on a later page shows (the test
  reads 24 times without the fix); "Resolve N" counts open alerts; removing the edge filter keeps
  focus in the filters; a kind core does not list is named in the filter; the alert page checks
  the name asked for and links the domain's queries apart; "All alerts" opens the busiest tab.
- `features/alerts/evidence.test.tsx`: a copy says what decided it in the record page's words,
  and at phone width its time is neither a column nor a line of the disclosure.
- `features/temporary-allows/temporary-allows.test.tsx`: a revoke refused with 409 reads the
  lists again and the row leaves "In force".
- `components/patterns/patterns.test.tsx` › a column hidden below sm: the heading and cells are
  hidden, and the disclosure neither spans nor lists it.

New tests, by what they protect:

- `features/check/preview.test.ts`: the case table of the edge's ladder (filter.rs): the first
  allow decides and ends the ladder; an allow bundle's block rule allows nothing; the first block
  bundle that blocks decides; a rewrite or a host mapping is a replaced answer, never a block; an
  exception passes over its own bundle only; "no rule" with its caveats; a bundle that could not
  be read makes what follows unknown; forward zones and special names before any list; trials,
  lookups within their scope, the checks of the answer; Explain's content against the built
  version; the shape of core's preview answer (A-16).
- `features/check/check.test.tsx`: the page: one statement about the profile's lists, then the
  steps; "no rule", not "allowed"; no guess past a bundle that could not be checked; the client
  entry's name and tags passed on; an address refused; the state in the URL.
- `features/queries/name-rule.test.tsx`: whom a rule added to a manual list reaches, and what the
  same line does in a bundle of another kind; the dialog from a blocked and from an answered
  record; "not known" when the profiles cannot be read.
- `features/queries/context.test.tsx`: a recorded bundle version against the built head; the
  profile's changes since a record, and "not changed" only when the rows read reach back past it;
  which profile the client list gives the source now.
- `features/queries/query-log.test.tsx`: a device keyed by its address is searched by its key
  (`device=`, A-60: until core matched the key it was sent as `client=`, and the tests said so),
  the list says what that finds and links to every query from the address; a source address is
  sent as the source; two different addresses are both sent and the page says why core's list is
  empty (it used to answer that itself, without asking); a named device or a MAC is searched as
  the device. The links that follow the same change: `alerts.test.tsx` › a device named only by
  its address is searched by its key…, `temporary-allows.test.tsx` › … an address-only device by
  its key too, `profiles/trials.test.tsx` (the trial's devices).
- `features/queries/reason.test.ts`: an exception is worded as an exception; the filters of an
  address key.
- `features/alerts/kinds.test.ts`: all 60 kinds of core's API document have a label and their
  own sentence of what they mean, and the UI names none the document does not; the captured
  catalogue (`test/fixtures/alert-kinds.json`, a real `GET /alert-kinds`) lists the same kinds,
  each in an area with a tab; a kind added later is shown with the catalogue's title and area,
  and without the catalogue with its identifier as words; a catalogue that cannot be read leaves
  the labels; Settings' delays use the same labels; which alerts keep evidence is the
  catalogue's `keeps_evidence`.
- `features/alerts/alerts.test.tsx` › the alerts pages: the three tabs with their open counts,
  "at least" and "not known"; a kind's link lands on its tab; origin and kind on each row and on
  the alert's page; the read's bounds said on the page; the order held while rows are selected;
  resolving a selection with its progress and failures; the history note when core kept fewer
  rows than raises.
- `features/temporary-allows/temporary-allows.test.tsx` › the temporary allows page: what an
  allow is and where one is made; the confirmation of a revoke, a failed revoke, one edge's
  allows by the URL, the links to the device and to its queries, each state in words.
- `features/dnssec/dnssec.test.tsx` › the DNSSEC audit page: that it changes no reply; "Now" with
  the open alerts; the audit turned off; each outcome in words with the validator's detail; a
  result opened by its id in the URL, and one not among those loaded.
- `components/patterns/patterns.test.tsx` › object tabs: a count that is not exact is "at least
  N", one that could not be read says why; a tab change keeps the page's other state and drops
  what belongs to the tab left. › detail sheet: the sheet takes the focus itself when it opens.
- `lib/terms.test.ts`: every alert kind has a label; every area core files an alert under has a
  tab's words.

### After A-9: the kinds, their areas and what they keep come from core

`GET /alert-kinds`, `Alert.area` and `GET /alerts?area=` replace the UI's own area map
(`ALERT_KIND_AREA`, `alertArea`), its rule of which kinds keep evidence and its list of kinds
raised from records. The mock API answers `GET /alert-kinds` with the captured catalogue unless a
test routes it, `alertsRoute` (`test/mock-api.ts`) applies core's filters, and the answer check
(`test/contract.ts` `answerViolations`) refuses a listed or opened alert whose `area` is not its
kind's in the catalogue, so a test cannot file `feed_stale` under Lists (`test/alerts.ts`
`areaOfKind` gives the builders the area).

| Test (`features/alerts/alerts.test.tsx`) | What it protected | What became of it |
| --- | --- | --- |
| offers the alert kinds core's document lists, by the tab they belong to, and sends the one chosen | The kind filter holds the tab's kinds | offers the alert kinds of core's catalogue, by the tab they belong to, and sends the one chosen with the tab's area |
| a link that names a kind lands on that kind's tab; changing tab drops the kind, not the other filters | `/alerts?kind=…` opens the right tab | Same, with the tab taken from the catalogue. Adds: a link that names a kind under another tab is led to the kind's own; resolved alerts are not asked for the wrong area meanwhile |
| resolved alerts of a tab are read on through core's pages of every area, and the page says what they are out of | A tab of resolved alerts filled although core could not filter by area | resolved alerts of a tab are asked from core by area: every page holds this tab's alerts, and Load more reads the next. The read-on and its "N in this tab among M read" are gone with their reason |
| stops reading on at a bound, says how far it read, and reads further when asked | The read-on did not run away | Removed with the read-on. Its place: shows 200 open alerts at first and more on request, without another read |
| reads the list's state from the URL: a kind decides the tab, and what is no value is dropped (unit) | The URL's state | the tab as named, the kind beside it…: the kind's tab needs the catalogue, so the page decides it, not the parser |
| (new) | — | a kind core adds later is still shown: the catalogue's title where this version has no label, on the tab of the catalogue's area |
| (new) | — | when the catalogue cannot be read, the tabs still file each alert by its own area and the kind filter offers the kinds on screen |
| (new, unit) | — | without the catalogue, takes an alert about a device's request as raised from records, and no other |
| (new) evidence core did not keep (A-52) | — | says 'Evidence not retained' with why and what would keep it, above the copies it still asks for · says how many answers of the latest raise have no record when the rest is kept · says nothing of the kind when every answer has its record, or for another alert's evidence · a kind raised from query records that keeps no copy says where the records are |

The alert builders of `components/layout/shell.test.tsx`, `features/{attention,overview,status,
dnssec,feed-providers,settings}` gained `area`, as core sends it; `test/fixtures/w5.json`'s alerts
got it by hand (their kinds' areas), `test/fixtures/alert-kinds.json` is a real capture.

## Lists and lookups (replaces the feed provider, feed, bundle, warninglist and lookup provider pages) — `src/features/feed-providers/`, `feeds/`, `bundles/`, `safety-checks/`, `lookup-providers/`, `lists/`

| Old test | What it protected | Now |
| --- | --- | --- |
| `pages/flows.test.tsx` › feed providers › puts new feeds awaiting review first, and adds one to a bundle | New feeds are found first on the provider's page and can be put in a bundle from there | `features/feed-providers/pages.test.tsx` › reviewing what a provider discovered › lists the feeds that are on and in no bundle, whatever the alerts say…; › adds several feeds to a bundle with one save of the bundle, says what happened, and moves focus to it. The list is read from the configuration, not from the review queue's alerts |
| `pages/review-fixes.test.tsx` › UI6c › keeps both feeds when two are added quickly | Two adds in a row did not lose one, because each read the bundle fresh | The behaviour changed: several feeds are one save of the bundle (same test as above, which asserts exactly one bundle `PUT` holding every feed). One feed from its own page still reads the bundle fresh: `features/feeds/pages.test.tsx` › a feed's page › says a feed in no bundle is used nowhere, and adds it to a bundle with one save and the outcome on the page |
| `pages/review-fixes.test.tsx` › UI8 › lets the admin edit the id, and refuses one core would refuse | A typed id is kept, and an id core would refuse is refused before it is sent | `features/feed-providers/new-provider.test.tsx` › lets the admin type the id, refuses one core would refuse without sending it, and sends the module's one file with its feed's settings |
| `pages/provider-id-feedback.test.tsx` › shows core's id_taken beside the id until the id changes, then creates under the new one | Core's refusal of an id is shown at the id field and leaves when the id changes | `features/feed-providers/new-provider.test.tsx` › the same name |
| `pages/provider-id-feedback.test.tsx` › drops the refusal when renaming changes the derived id, and shows it again for the refused id | The refusal follows the id that follows the name | `features/feed-providers/new-provider.test.tsx` › drops the refusal when renaming changes the id that follows the name. The second half no longer applies: the form does not remember a refused id, so typing it again shows no error until core refuses the save again |
| `pages/preset-pending.test.tsx` › shows the pending state in the dialog and a waiting toast for an install that isn't done | An install that waits for its feeds says so, and is not reported as done | `features/feed-providers/presets.test.tsx` › shows the pending state on the page, and keeps what an install did under the preset (no dialog and no toast: the outcome stays under the preset) |
| `pages/review-fixes.test.tsx` › UI5 › shows the warning with Export, and asks before saving | A format change says it replaces the feed's entries and asks before it is saved | `features/feeds/pages.test.tsx` › a feed's settings › asks before a format change replaces the feed's entries, and sends nothing when the answer is no |
| `pages/flows.test.tsx` › rule policy switches › shows each option's default and the OpenAPI description, and saves a drop | Each rule option shows its default and a choice is saved | `features/feeds/pages.test.tsx` › a feed's settings › offers each kind of rule beyond a plain block with its default, saves a choice, and leaves out what cannot apply |
| `pages/rule-policy.test.tsx` › knows each option's default | The default of each option for a downloaded feed and for a manual list | `features/feeds/pages.test.tsx` › rule handling defaults › knows each option's default… (unit) |
| `pages/rule-policy.test.tsx` › shows defaults for a downloaded feed, notes browser mode drop, and sets an explicit value | Defaults shown; an option that cannot have an effect said; "Use default" | The settings test above. An option that cannot apply is left out (DESIGN §6.8) instead of noted; Reset on the setting replaces "Use default" (`components/patterns/patterns.test.tsx` covers Reset). `components/common/rule-policy.tsx` is deleted |
| `pages/core-followups.test.tsx` › F8 › shows core's text alone, without the UI's own default and browser-mode lines | The tooltip held core's description only | No longer applies: there is no tooltip. Each rule setting is explained in place, which the settings test above reads |
| `pages/core-followups.test.tsx` › F2: safety_check_against for a new feed › starts from the category's default when it stops following it | Choosing reference bundles starts from what the category gives | `features/feeds/pages.test.tsx` › importing a file into a new list › starts the chosen reference bundles from what the category gives |
| `pages/core-followups.test.tsx` › F1 › shows core's issues in the dialog and keeps it open | Core's refusal of an import setting stays with the form | `features/feeds/pages.test.tsx` › importing a file into a new list › keeps core's refusal, with its problems, in the form; another file clears it and the import goes through |
| `pages/core-followups.test.tsx` › F2 › offers both for a plain list and sends only what is set | What a plain list may set at import, and that only set values are sent | `features/feeds/pages.test.tsx` › importing a file into a new list › offers a plain list its rule handling and reference bundles, and sends only what is set |
| `pages/core-followups.test.tsx` › F2 › sends none for an export, and only safety_check_against (with the category) for a MISP list without picket_feed | What each kind of file sends at import | `features/feeds/pages.test.tsx` › importing a file into a new list › sends a MISP list only its category and reference bundles, and an export nothing it declares itself |
| `pages/review-fixes.test.tsx` › UI8 › creates a lookup provider from a name alone | The id follows the name on creation | `features/lookup-providers/pages.test.tsx` › is created from a name and a module core lists, and takes its id from the name |
| `pages/wave5-ops.test.tsx` › lookup providers › shows core's status: calls, errors, latency, queue, verdicts, the verdict set and the last self-test | The status as core reports it | `features/lookup-providers/pages.test.tsx` › shows core's status in words: calls, failures, latency, verdicts, the published set and the last self-test |
| `pages/wave5-ops.test.tsx` › lookup providers › runs Test now and says the result; shows core's refusal when the module has no self-test | Test now, its result and a refusal | `features/lookup-providers/pages.test.tsx` › runs Test now and keeps the result on the page; shows core's refusal when the module has no self-test |
| `pages/wave5-ops.test.tsx` › lookup providers › flushes on every edge and core and names the new cache generation | The flush request and its outcome | `features/lookup-providers/pages.test.tsx` › flushes on every edge and core and names the new generation of verdicts |
| `pages/wave5-ops.test.tsx` › lookup providers › builds a new provider's config from a preset and saves the preset with it | A preset fills the module's settings and is saved with the provider | `features/lookup-providers/pages.test.tsx` › builds the connection settings from a preset and saves the preset with it |
| `pages/wave5-ops.test.tsx` › lookup providers › charts core's own per-provider series beside the edges' ones | Which series the charts ask for | `features/lookup-providers/pages.test.tsx` › charts core's own per-provider series beside the edges' ones, at the old address too |
| `pages/ui-c58.test.tsx` › P4 › says core is still loading the saved settings, and Retry runs the test once it has | A `409` from Test now is said as "still loading", with Retry | `features/lookup-providers/pages.test.tsx` › says core is still loading the saved settings (409), and Retry runs the test once it has. The unit tests of P4 stay in `ui-c58.test.tsx` |
| `pages/review-fixes-e9a.test.tsx` › X5 › an entity form's unparsed JSON keeps its tab mounted and counts as its changes: Discard changes drops it | Text a control holds that is not a value yet is a draft | `features/lookup-providers/pages.test.tsx` › unparsed JSON stays, out of sight, while another tab shows, is not saved, and Discard changes drops it |
| `pages/review-fixes-e9a.test.tsx` › X5 › a change saved elsewhere doesn't replace unparsed JSON: the form asks, Keep my changes keeps the text, Reload drops it | A change made elsewhere never takes such text away | `features/lookup-providers/pages.test.tsx` › a change saved elsewhere does not replace unparsed JSON: the text stays and the other fields follow core. The behaviour changed: text alone raises no question (it is not a value, so nothing conflicts); a setting edited meanwhile does, in › a change saved elsewhere while a setting is edited asks: Load the latest or Save mine over it |
| `pages/review-fixes-9c3.test.tsx` › V1 › an entity sheet with unsaved changes asks before Escape closes it: Keep editing keeps the draft, Discard closes; a clean one closes at once | A form with a draft asks before it is closed (the Network area had pointed this test at the new-bundle sheet, the last sheet form left) | A new bundle is a page, so there is no sheet to close. The same promise for the page: `features/bundles/pages.test.tsx` › a new bundle › asks before leaving with a draft: Keep editing keeps it, Discard leaves; a clean form leaves at once |
| `pages/review-fixes-e9a.test.tsx` › X5 › a bundle's number field with text that isn't a number asks too (the text is the form's value) | Text in a number field that is not a number is unsaved work (the Network area had pointed this test at the bundle sheet, the last sheet form left) | `features/bundles/pages.test.tsx` › a bundle's settings › counts a number field's text that is not a number as unsaved work, does not save past it, and Discard changes drops it. There is no sheet to close any more: the tab is marked, Save refuses with the reason, and leaving the page asks as for any draft |

Moved whole, with the new addresses and words: `pages/provider-listing.test.tsx` to
`features/feed-providers/listing.test.tsx` (the file browser is the Files tab's "Every file
listed", `?tab=files&show=all`; its outcomes are text on the page where a toast was spied on; the
tests that opened the "Paste a feed URL" and "New provider" dialogs open `/new/feed-provider`),
`pages/planning-budget.test.tsx` to `features/feed-providers/planning-budget.test.tsx`, and the
unit test of `pages/preset-pending.test.tsx` to `features/feed-providers/presets.test.tsx`.

Kept in place with only an address, a label or an import changed:
`core-followups.test.tsx` (F6 Build now: "Waiting for its turn", "Building now", "Finished in
2 s"; Check now: "Checking now", "Check finished", "finished in 800 ms"; the provider's schedule
is under "When it is checked"); `review-fixes-r4.test.tsx` (J1 and J2 import
`features/bundles/bundle-page` and `features/feed-providers/provider-page`; a check's job reads
"updating", "finished in"); `ui-cf4.test.tsx` (the same words); `ui-cf3.test.tsx` (the backtest's
constants come from `features/feed-providers/data`); `review-fixes.test.tsx` (UI7 reads "Load
more findings" on a bundle's Safety findings tab and on the Safety checks page; UI11 reads "cannot
be deleted while it has feeds"); `review-fixes-9c3.test.tsx` (V2 uses a provider that is on and
reads "Checks working" and "Not known"); `review-fixes-95e.test.tsx` (GO1's scan of every "Load
more" also reads `features/**` and the collection table's `more` form); `wave5-ops.test.tsx` (the
dry run is at `?tab=advanced`); `metrics-coverage.test.tsx` (`/bundles/block-common?tab=advanced`,
`/feeds/manual-block?tab=advanced`); `feed-rename.test.tsx`, `review-fixes-6b2.test.tsx`,
`review-fixes-r2.test.tsx`, `review-fixes-r3.test.tsx` (the manual list editor and its saves: a
run is an "update", "Status" is "Overview", the import and the new manual list are pages at
`/new/feed`, the restore notice is text on the page); `review-fixes-5d5.test.tsx` (the editor's
tests there: an "update", the "Overview" tab);
`features/profiles/protection.test.tsx` and `trials.test.tsx` (a bundle's findings link is
`?tab=findings`; `?tab=warnings` still opens it).

New behaviour with tests of its own (`features/*/pages.test.tsx` of the five areas,
`features/feed-providers/new-provider.test.tsx`): the collections with state, use and what waits;
old tab addresses opening the tab that holds their content; a held update (why, the two ways it is
judged again, that it can still be rejected, what can be done), an old update number followed to
the update that came of it, a rejected update and the outcomes no gate judged; the review read
from the configuration; a bulk delete as one provider save after a preview; turning a feed off
from its row; files that got no feed with why and "the first N of M"; a settings save that would
delete feeds named and asked; a provider with feeds not deletable; the Files tab kept while the
download modules are still being read; the provider's checks drawn per hour; deleting a feed, a
bundle or a lookup provider, or what still names it; a bundle's purpose deciding which settings
exist; Build now refused and kept on the page; a trial started from a bundle; the Safety checks
page (what is compared, what is not, what "none recorded" cannot prove); one form kept across an
object's tabs with the tabs marked.

After the core feeds stream (#185, #194, #195): `lib/feed-formats.test.ts` (the formats are
core's; a module's formats, default feed and the sentence that says why fewer are offered; what
a format reads with); `features/feed-providers/new-provider.test.tsx`, `pages.test.tsx` and
`listing.test.tsx` (only the module's formats in the new-provider form, a file entry and the
Add-as-feed picker; a new pattern from the default feed; core's `format_not_supported` at the
format); `features/feeds/pages.test.tsx` (a provider feed's formats; a spelt-out default neither
warns nor asks; an export's declared format in the import dialog, and an export that reads
another way is not sent). Changed with core: `features/feeds/pages.test.tsx` › asks before a
format change no longer expects "Import can merge them back" but the two ways back;
`test/contract.ts` compares an export's options with the feed's as they take effect, and
`pages/core-followups.test.tsx` › "models an import into a feed" expects core's new words, and
`pages/review-fixes-r4.test.tsx` › J4 › "refuses an export whose format_options aren't the
feed's" is "…don't read as the feed's": a plain export that leaves domains_as out is taken by a
feed that says exact.
`pages/metrics-coverage.test.tsx` has no exceptions again: `features/status/status.test.tsx`
covers the two series the Status page now draws.

## System (replaces Overview, System status and Settings) — `src/features/{overview,status,settings,secrets,history,attention}/`

The dashboard, `pages/system.tsx` and `pages/settings.tsx` are replaced. Their tests left the
round-named files under `pages/` and are grouped by what they protect. A test whose page changed
in more than its address is in the second table.

| Where the test was | Where it is now |
| --- | --- |
| `pages/flows.test.tsx` › dashboard › computes totals from heartbeat series and shows the top panels from the query log | `features/overview/overview.test.tsx` › Overview › computes totals from the edges' counters and shows the top lists from the query log |
| `pages/flows.test.tsx` › dashboard › keeps the range and edge in links to Queries | `overview.test.tsx` › keeps the range and edge in links to Queries and to a device |
| `pages/core-followups.test.tsx` › F6 › System shows the lanes and the heavy jobs that ended from events | `features/status/status.test.tsx` › Status: work › shows the job queues and the long jobs that finished, from core's events, without another read |
| `pages/core-followups.test.tsx` › F6 › System polls the lanes every 5 s while the event socket is down, every 30 s while it is open | `status.test.tsx` › reads the job queues every 5 s while this page hears nothing from core, every 30 s while it does |
| `pages/review-fixes-9c3.test.tsx` › V4 › the change journal keeps its rows and the open diff when the next page fails; Retry loads it | `features/history/history.test.tsx` › keeps its rows and the open change when the next page fails; Retry loads it |
| `pages/review-fixes-r3.test.tsx` › W1 › keeps a settings draft when a refetch fails | `features/settings/settings.test.tsx` › the settings draft › keeps the draft when a later read of the settings fails |
| `pages/review-fixes-r3.test.tsx` › W8 › queues the page's settings saves, so the second re-reads after the first landed | `settings.test.tsx` › queues settings saves, so the second re-reads after the first landed and sends nothing over it |
| `pages/review-fixes-r3.test.tsx` › W8 › saves when only sections it doesn't cover changed | `settings.test.tsx` › re-reads before it saves: … another key's change does not stop the save |
| `pages/wave5-ops.test.tsx` › the Web and access form… › has no zones control: a change there would be a new root | `settings.test.tsx` › the tabs › Access has no control for the LAN CA's zones… |
| `pages/wave5-ops.test.tsx` › … › edits reachable addresses | `settings.test.tsx` › Access edits the extra addresses of this server, and sends the list whole |
| `pages/wave5-ops.test.tsx` › … › saves other web settings without sending the zones | `settings.test.tsx` › is one draft across the tabs… (the save names the changed keys only) and `model.test.ts` › what a save sends |
| `lib/misc.test.ts` › settings saves › send only the changed top-level keys | `features/settings/model.test.ts` › what a save sends › names only the changed keys, each whole, nested as core takes them |
| `pages/review-fixes-9c3.test.tsx` › Core's polish › Settings → Alerts offers no temporary-allow alert | `model.test.ts` › delays before alerting › offers a delay for the stated kinds only… |
| `pages/wave5-ops.test.tsx` › config export and restore › downloads the export under core's file name · `pages/review-fixes-w5.test.tsx` › Z7 › saves the whole document once it has arrived | `features/settings/backup.test.tsx` › Export configuration › downloads the export under core's file name, says when, and says what an export leaves out |
| `pages/wave5-ops.test.tsx` › … › runs one export at a time from the page | `backup.test.tsx` › runs one export at a time, and Cancel ends it without saving a file |
| `pages/review-fixes-w5.test.tsx` › Z7 › shows how much has arrived of core's Content-Length, and Cancel ends the download… | `backup.test.tsx` › same name |
| `pages/wave5-ops.test.tsx` › … › explains each refusal of the export: one at a time, disk space, a part too large | `backup.test.tsx` › an export file › says each refusal of the export and the restore in words; Export configuration › explains core's refusal of an export on the page |
| `pages/wave5-ops.test.tsx` › … › restores a document a real core wrote and lists the secrets still missing and core's warnings · `pages/ui-c58.test.tsx` › P5 › shows a restore's warning that the edges' configs couldn't be rendered… · `pages/review-fixes-r2.test.tsx` › V8 › restores a config export saved with a BOM · `pages/review-fixes.test.tsx` › UI9 › restores a config export from the file as it is… | `backup.test.tsx` › Restore configuration › sends the file as it is, without a byte-order mark, and keeps the outcome on the page: missing secrets and core's warnings |
| `pages/wave5-ops.test.tsx` › … › shows core's restore refusals: one at a time, size, disk space, other zones, a bad reference with its issues · `pages/review-fixes-9c3.test.tsx` › a restore whose upload stalled (408 timeout) says nothing was changed… | `backup.test.tsx` › says nothing was changed for each of core's refusals, with the problems it named, and does not re-read as after a restore |
| `pages/wave5-ops.test.tsx` › … › refuses before sending what core would refuse: a feed export, not an export, larger than 1 GiB · `pages/review-fixes-w5.test.tsx` › Z4 › refuses a document whose top level has no format_version, and only warns when it can't tell | `backup.test.tsx` › refuses before sending a file core would refuse: other LAN CA zones, a feed export, not an export, larger than 1 GiB; and only warns when it cannot tell |
| `pages/review-fixes-w5.test.tsx` › Z4 › offers Restore for an export with sorted keys (format_version past the first 4 KiB)… | `backup.test.tsx` › an export file › is told from its top level, wherever format_version stands, without reading the whole file |
| `pages/review-fixes-w5.test.tsx` › Z1 › reads everything again after an error that isn't one of core's refusals…, not after a refusal | `backup.test.tsx` › without an answer says it is not known whether the restore ran, reads everything again, and says so when core reports a restore (and the refusals test above) |
| `pages/review-fixes-w5.test.tsx` › Z1 › shows the restored secrets, marks every cached read stale, and drops a cached manual file… | `backup.test.tsx` › same name |
| `pages/final2-fixes.test.tsx` › G2 › the sidebar shows the restored open alerts when its first read was still out at the restore | `backup.test.tsx` › the navigation shows the restored open alerts when its first read was still out at the restore |
| `pages/ui-cf3.test.tsx` › P5 › the restoring tab re-reads everything once, whichever of core's answer and its event comes first | `backup.test.tsx` › re-reads everything once for a restore when core's answer comes before its event; › …when core's event comes before its answer |
| `pages/review-fixes-6b2.test.tsx` › U3 (all three) · `pages/review-fixes-5d5.test.tsx` › R1 › an event of a later restore ends the wait too…; Settings: a socket that reconnects while the restore is out…; Settings: a socket open throughout waits for it | `backup.test.tsx` › the tab that restored waits for the restore's own event before placing runs again (six tests, same names) |

These changed in what they expect, or no longer apply:

| Test | What it protected | What changed |
| --- | --- | --- |
| `pages/review-fixes.test.tsx` › UI6b › keeps the draft and offers reload or keep-mine; a clean form follows | A settings draft is not replaced by a change made elsewhere, and a clean form shows the new values | The draft is the shared form's (`patterns/form.tsx`): it keeps its values while dirty, and the conflict is raised at save, not on arrival. `settings.test.tsx` › re-reads before it saves… and › keeps the draft when a later read of the settings fails |
| `pages/review-fixes-r3.test.tsx` › W8 › re-reads the settings in its turn and sends nothing when a section it covers changed; Keep my changes keeps both | A save does not revert what another admin changed | Checked per stored key, not per section; "Keep my changes" (a merge) is "Save mine over it", which sends only the keys this draft changed. Same test as above, which asserts the second save's body |
| `pages/review-fixes-9c3.test.tsx` › V1 › a settings tab with unsaved changes keeps them while another tab shows; a clean one isn't kept | A tab switch does not drop a draft | There is one draft for every form tab, so nothing is kept or dropped per tab: `settings.test.tsx` › is one draft across the tabs: a tab says it holds changes, and one save sends every changed key |
| `pages/review-fixes-e9a.test.tsx` › X5 › Settings → Alerts keeps a threshold key typed but not added while another tab shows; Discard changes drops it | Text typed into the "add a kind" box counted as a draft | The box is gone: no alert kind is typed (#127). A delay is a typed duration on a listed kind; `settings.test.tsx` › Alerts offers a delay before alerting for the kinds core states one for, and Reset sends the map without the kind |
| `pages/review-fixes.test.tsx` › UI9 › …never through the text box | A large export is not pasted through a textarea | The restore takes a file only; there is no text box to bypass |
| `pages/wave5-ops.test.tsx` › … › shows core's restore refusals: … other zones | Core's refusal of a file with other LAN CA zones is explained | Also refused before sending when the page can read the file: `backup.test.tsx` › refuses before sending a file core would refuse: other LAN CA zones… |
| `pages/review-fixes-w5.test.tsx` › Z1 › shows the restored secrets… | After a restore the page shows core's secrets, not the cached ones | The secrets are a page (`/secrets`): the test starts there, restores under Settings and follows the outcome's "open Secrets" link. A secret without a value reads "No value" where it read "missing" |

`pages/smoke.test.tsx` gained `/secrets` and `/history`, and expects their headings at the old
Settings tabs' addresses. `pages/core-followups.test.tsx`, `pages/final2-fixes.test.tsx` and
`pages/metrics-coverage.test.tsx` changed only in a label or an import.

New behaviour with tests of its own: what waits without an alert and the list's completeness
(`features/attention/attention.test.tsx`); conditions on their way to an alert, a total that could
not be read, the attention list on Overview and in the top bar (`overview.test.tsx`); the evidence
limit with its headroom, the disk chart without a guessed level, the open alert linked from a
chart, the "Now" panel (`status.test.tsx`); the registry of stored keys against core's document,
Reset as `null`, the 13 stated delays (`model.test.ts`); the lock-out confirmation, core's refusal
shown at its setting on another tab (`settings.test.tsx`); what a restore removes compared with
the current state (a secret value the file carries, shorter sign-in limits, zones compared as core
compares them), the export gate, the outcome standing alone and taking the focus, a request that
ended before the whole file was sent ("nothing was changed") against one whose answer was lost
after it, core's report overruling either, the tab working without the settings, the export's
progress announced by quarters (`backup.test.tsx`); core's bounds for every setting, a problem in
a setting that is not shown, the session read again after a save (`model.test.ts`,
`settings.test.tsx`); the change opening with its region named and focused (`history.test.tsx`);
an empty list that is being watched, edges as a source, the minute's re-read of what no event
announces (`overview.test.tsx`, `attention.test.tsx`); the password
form and each refusal (`password.test.tsx`); secrets' users, Delete only when unused, names used
but not stored (`features/secrets/secrets.test.tsx`).

## LAN CA (replaces Settings → LAN CA) — `src/features/lan-ca/`

The rotation's state machine moved unchanged (`features/lan-ca/rotation.ts` holds the functions
`pages/lanca.tsx` exported, under the same names). Its tests moved with it, out of the round-named
files under `pages/` into the feature, grouped by what they protect. Every test keeps its name; the
helpers the five files each had a copy of are one module, `features/lan-ca/testing.ts`.

| Where the tests were | Where they are (`features/lan-ca/`) |
| --- | --- |
| `pages/ui-cf2.test.tsx` › P2 › shows the current root…; changes the zones after a warning… | `rotation.test.tsx` › the current root and a zones change |
| `pages/ui-c58.test.tsx` › P2 › a dirty draft whose root another change replaced…; its own rotation shows at once…; Reload drops the draft…; a root replaced while the confirmation is open… | `rotation.test.tsx` › a draft and the root it was edited against |
| `pages/review-fixes-b3c.test.tsx` › U1 (all) | `rotation.test.tsx` › this page's rotation, its event and settings read first, then core's answer |
| `pages/review-fixes-c58.test.tsx` › V1 (all) | `rotation.test.tsx` › a rotation whose answer is lost is judged by the root core has afterwards |
| `pages/ui-cf3.test.tsx` › P2 (all) | `refusals.test.tsx` › PUT settings' two 409s, each with its words and action |
| `pages/review-fixes-b3c.test.tsx` › U2 (all) | `refusals.test.tsx` › Reload settings after a replaced root, when the settings can't be read |
| `pages/ui-c58.test.tsx` › P2 › shows core's 409 for a root replaced meanwhile…; tells core's refusals apart… · `pages/ui-cf2.test.tsx` › P2 › shows core's 409 for a previous root in use…; shows core's 422 in words… · `pages/review-fixes-b3c.test.tsx` › U4 › a conflict refusal whose wait is over… | `refusals.test.tsx` › core's refusals in words |
| `pages/ui-c58.test.tsx` › P2 › offers no change while core's clock isn't synchronised… · `pages/review-fixes-c58.test.tsx` › V2 (all) | `refusals.test.tsx` › while core's clock isn't synchronised |
| `pages/ui-cf3.test.tsx` › P3 (all) | `events.test.tsx` › the lanca event names the previous root |
| `pages/ui-cf2.test.tsx` › P2 › says an edge still on the old root is offline…; reads the settings again when an edge still on the old root comes online… · `pages/ui-c58.test.tsx` › P2 › names the listeners not yet on the current root…; a lanca event reads the settings and the identity again… · `pages/ui-cf3.test.tsx` › P4 › lanca_served reads the LAN CA view again… · `pages/review-fixes-b3c.test.tsx` › U5 › a final lanca_served and previous_dropped during the first settings read… | `events.test.tsx` › the edges' progress on the current root |
| `pages/review-fixes-b3c.test.tsx` › U4 › 'The rotation finished' doesn't outlive the LAN CA tab…; a later rotation ends it | `events.test.tsx` › the notices of a finished rotation end when they no longer apply |
| `pages/review-fixes-c58.test.tsx` › V6 (all) | `lan-ca.test.tsx` › what a rotation does to this browser and the devices |
| `pages/ui-cf2.test.tsx` › P2 › links the Identity tab's LAN CA to it… | `lan-ca.test.tsx` › the page |

Not moved, because they are not about the page: `pages/ui-c58.test.tsx` › P6 and
`pages/ui-cf3.test.tsx` › P9 (the contract the mocks check, `lanca.rotate_from` among it), and
`pages/wave5-ops.test.tsx` › the Web and access form leaves the LAN CA's zones to… (the Settings
form). `pages/ui-cf3.test.tsx` › P4 keeps its `dnssec_queued` test and is named for it.

Most of the moved tests changed only in the address they open (`/lan-ca`) and the module they
import. These changed in what they expect:

| Test | What it protects | What changed |
| --- | --- | --- |
| `pages/review-fixes-9c3.test.tsx` › V1 › the LAN CA's zones and an edge's settings keep their drafts while another tab shows (LAN CA half) | A zones draft is not lost by looking elsewhere | The LAN CA is a page, not a tab: `lan-ca.test.tsx` › the page › a zones draft asks before the page is left; Keep editing keeps it |
| says an edge still on the old root is offline (it re-issues when it reconnects)… | An offline edge's state and what happens next | "Offline" and "it asks for certificates from the current root when it reconnects" are text in the row, where they were a badge with a tooltip |
| changes the zones after a warning… | One PUT with the root it replaces, then the new root and the old one's edges | The edge's state reads "Online" |
| shows core's 422 in words: the names to move first… | Core's refusal for names the zones would orphan, and for zones it won't take | Runs with the listeners unreadable: when the page knows the names in use it lists them before the change and sends nothing (`lan-ca.test.tsx` › names in use the new zones would not cover) |
| links the Identity tab's LAN CA to it… | The Identity tab leads to the LAN CA | The link goes to `/lan-ca`; new beside it: its old address under Settings leads to the page |
| a dirty draft whose root another change replaced… | Nothing is sent until Reload or Keep my zones; the change then names the current root | Its mock of core keeps the root its answer made (the result is shown for the root core has) |
| says this browser loses the page on its next connection… (V6) | What a change does to this browser, by `web.tls` | The step no longer promises "download it on this page" after the change: `lan-ca.test.tsx` › the new root can't be installed beforehand… |

New behaviour with tests of its own in `features/lan-ca/lan-ca.test.tsx`: the effect on this
browser by where core's web certificate comes from, and the ways back in, stated on the page and
in the confirmation before anything is sent; the confirmation's focus on Cancel; the new root
fetched the moment core answers, checked against the fingerprint core reported, saved or copied
from the page; the result taking the focus and staying; leaving asked about until the root is
saved or copied; a failed fetch said and retried; a root replaced elsewhere held too; nothing
asked when core's certificate comes from files; names in use the new zones leave out, with where
to rename each; edge certificates apart from device trust.

### After #160: a rotation keeps no previous root

Core drops the old root at once (decision record 0041): `lanca.previous`, `lanca.can_rotate`, the
`409 conflict` for a previous root in use and the `previous_dropped` event are gone, and
`lanca.listeners` says what each assigned managed listener serves now. The tests that protected
the wait are gone with the wait; the others were rewritten against the listeners table.

| Test (in `features/lan-ca/` unless said) | What it protected | What became of it |
| --- | --- | --- |
| `events.test.tsx` › the lanca event names the previous root › captured: rotated names…, previous_dropped the root dropped | Both kinds of `lanca` event are read | `events.test.tsx` › the lanca event names the root a rotation replaced › captured: … it is the one kind core sends (a `previous_dropped` frame is not a `lanca` event any more) |
| … › this tab's rotation names the root it replaced; previous_dropped says the rotation finished… | The page says when the edges are done | … › lanca_served then shows the listener on the new root, with no notice to wait for: the table is the progress, there is no "finished" notice |
| `events.test.tsx` › the edges' progress on the current root › says an edge still on the old root is offline…, and allows a change once none is · names the listeners not yet on the current root; previous_dropped… | Who is still on the old root, and that a change waits for them | `events.test.tsx` › what each listener serves › says each state in words with what happens next… · an offline edge's listener is 'not known', and it does not keep the zones from changing · the confirmation lists no listeners when every one is on the current root. Nothing waits: the confirmation lists the listeners that are behind and still offers the change |
| … › reads the settings again when an edge still on the old root comes online or goes offline, not on its heartbeats or for others | The previous root's edge list followed `edge_status` | Removed: core sends `lanca_served` when a session starts or ends (#160), so `edge_status` reads nothing of the LAN CA. Its place: … › lanca_served reads the LAN CA view again…; an edge's status events read nothing of it |
| … › a final lanca_served and previous_dropped during the first settings read… (Codex) | A late answer does not undo a newer one | Kept for `lanca_served` alone |
| `events.test.tsx` › the notices of a finished rotation end when they no longer apply (both) | "The rotation finished" did not outlive its reason | Removed with the notice |
| `lan-ca.test.tsx` › says no edge serves a replaced root when none does | An empty state for the previous root | `lan-ca.test.tsx` › says so when no listener has a LAN CA certificate, without a table |
| `refusals.test.tsx` › PUT settings' two 409s… › captured: … a previous root in use `conflict` · conflict: says to wait… · `refusals.test.tsx` › core's refusals in words › shows core's 409 for a previous root in use… · a conflict refusal whose wait is over… | Core's `409 conflict` in words, and when the wait ended | Removed: core has no such refusal. `refusals.test.tsx` › … › captured: a replaced root is `lanca_root_changed`; core has no 409 for listeners that are behind asserts the mock contract refuses a `409 conflict` there |
| `refusals.test.tsx` › tells core's refusals apart: replaced root, previous root in use, clock, orphans, others (unit) | Each refusal has its own words | Same without "in use"; adds that only the clock keeps a change from being offered |
| `rotation.test.tsx` › changes the zones after a warning: … then the new root and the old one's edges | One PUT, then the result | … then the new root and what each listener serves; nothing holds up the next change |
| `pages/ui-c58.test.tsx` › P6 › models PUT settings' refusal codes: 409 lanca_root_changed or conflict… | The mock's refusal codes are core's | 409 is `lanca_root_changed` or `settings_changed` (A-50); `conflict` is a violation |

The captures behind them (`test/fixtures/w5.json`: the settings views and the `lanca` events) were
changed by hand to core 5ef64b0's shape, not recaptured (`test/core-w5.ts` says which).

### After A-50: a settings save names the version it was decided on

Core refuses a `PUT /settings?base_version=` when the settings moved since (`409
settings_changed`), so the page's own read-before-write is gone (`useSaveSettings` no longer takes
`unchanged`).

| Test (`features/settings/settings.test.tsx`) | What it protected | What became of it |
| --- | --- | --- |
| re-reads before it saves: a setting changed elsewhere is not overwritten unasked, and another key's change does not stop the save | A save does not revert another admin's change; "Save mine over it" sends only the draft's keys | sends the version the draft was edited from; when the settings moved, reads them again, keeps the draft and says what changed. Core's check is on the whole settings, so another key's change does stop the save now: the page lists what changed, and "Save mine over it" (the draft's keys, no base) keeps it. The second half (the same key changed elsewhere) asserts the clash is named and "Load the latest" shows core's value |
| (new) | — | follows a change to a setting the form does not hold: the save goes again on the settings' new version, unasked (the default profile, the LAN CA's zones) |
| (new) | — | says so when core refuses for changed settings and they cannot be read again; the draft stays |
| queues settings saves, so the second re-reads after the first landed and sends nothing over it | Two saves in a row do not write over each other | queues settings saves: the second, decided on the same version, is refused by core once the first landed, with the settings as they are now. Both are sent; core refuses the second |

## Profiles and trials (replaces the profile pages and the trial bundle view) — `src/features/profiles/`

| Old test | What it protected | Now |
| --- | --- | --- |
| `pages/flows.test.tsx` › profiles › creates a profile with the protections and opens it | The create request (headers, body) and landing on the new profile | `features/profiles/profiles.test.tsx` › creating a profile › derives the id from the name until the id is typed, creates it and opens it |
| `pages/flows.test.tsx` › profiles › shows core's validation issues next to their fields | A problem core names is shown on its field, which is marked invalid | `features/profiles/profiles.test.tsx` › creating a profile › puts core's problem on its field, in the summary, and marks the field; for a field on another tab: › a profile's page › takes a problem's link in the summary to its field on another tab |
| `pages/flows.test.tsx` › profiles › warns when the block response is custom_ip | The warning that blocked answers open no firewall entry | `features/profiles/settings.test.tsx` › a profile's settings › renders only the settings that apply, and warns on a closed section about what is in it (the warning shows while the section is closed) |
| `pages/flows.test.tsx` › profiles › labels lookup provider fields clearly and saves attached lookup providers | Field names; the saved body uses core's current fields and none of the older names | `features/profiles/protection.test.tsx` › protection lists › attaches a lookup provider, says whether it can block, and saves it as core reads it. "Sync lookup budget (ms)" is "Lookup time budget" and is shown only while a lookup is asked before answering; "Alert lookup providers" is "Lookup providers that alert" (`settings.test.tsx` › says which lookup providers alert now…) |
| `pages/flows.test.tsx` › profiles › keeps the focus on a moved lookup provider, so repeated moves from the keyboard keep moving it | Keyboard reordering keeps the focus on the moved row, and passes it to the row's other button at an end | `features/profiles/protection.test.tsx` › protection lists › keeps the focus on a moved row, announces its place once, and says what the order changes (one list component serves block bundles, allow bundles and lookup providers) |
| `pages/review-fixes.test.tsx` › UI6a › keeps Enforce when the profile is renamed and saved afterwards | A clean form follows the saved profile, so a later save does not undo an enforcement | `features/profiles/settings.test.tsx` › a profile changed elsewhere › follows core while nothing is unsaved, so a later save keeps what was changed elsewhere |
| `pages/review-fixes.test.tsx` › UI6a › keeps a dirty draft when the profile changes elsewhere, and keeps the admin's changes on top | A draft survives a change made elsewhere, which is said; saving keeps both | `features/profiles/settings.test.tsx` › a profile changed elsewhere › keeps the draft and says so when the profile changes under it; Load the latest drops the draft; › keeps the reader's changes on top of an enforcement that arrived under the draft. "Keep my changes" then "Save" is one step now: "Save mine over it" |
| `pages/review-fixes-r2.test.tsx` › V1 › runs Enforce after a form save still in flight, so neither undoes the other | Writes to one profile take turns | `features/profiles/writes.test.tsx` › writes to one profile › runs Enforce after a form save still in flight, and refuses it rather than undo the save. The profile page no longer has an Enforce that writes beside the form (it is staged in the draft), so the two writes are made at the API layer the form and the trial page share; Enforce now carries its base, so it is refused rather than applied on top |
| `pages/review-fixes-r2.test.tsx` › V1 › sends a form save queued behind an action only if the entity is still its base; else it says it changed | A form save is not sent over a profile that changed since the form was opened | `features/profiles/settings.test.tsx` › a profile changed elsewhere › does not save over a change it has not seen; saving mine keeps the other change where the two do not meet; and › says in words what saving mine replaces when both sides changed the lists core checks together |
| `pages/review-fixes-r3.test.tsx` › W1 › keeps an entity form's draft, says the refresh failed, and Retry keeps it | A failed refresh never takes a draft away | `features/profiles/profiles.test.tsx` › a profile's page › keeps the draft when a refresh of the profile fails, says so, and Retry keeps it |
| `pages/review-fixes-9c3.test.tsx` › V6 › a profile's block bundles: a group named by its field, its add control naming the field too | The ordered lists are named groups and their add controls name the field | `features/profiles/protection.test.tsx` › protection lists › names each list's controls by the list and the row they act on. The field's label names the group ("Block bundles"), not the add control |
| `pages/wave5-logs.test.tsx` › trial bundle view › shows the would-blocks by name with their rules, the devices, and core's own limits | Trial results as core sends them: names, matching rules, devices; the request's parameters; what the check cannot see | `features/profiles/trials.test.tsx` › a trial's results › shows what the bundle would have blocked by name with the matching rules, the devices, and what a trial checks. Core's three limit sentences are said in the UI's words; a sentence core adds later is shown as core words it (› shows a limit core states that the UI does not already say) |
| `pages/review-fixes-w5.test.tsx` › Z9 › keeps the trial check's limits on the page while trial-results loads or fails | What a trial checks stays readable when the results cannot be read; the UI's list matches core's | `features/profiles/trials.test.tsx` › a trial's results › keeps what a trial checks on the page, and counts from the metric, while the results cannot be read. `TRIAL_LIMITS` (a copy of core's sentences) is gone: the first trials test asserts that core's captured sentences are all covered (no "Core adds") |
| `pages/ui-cf2.test.tsx` › P6 › charts the selected edge's would-blocks (core counts them per edge), without a note | The chosen edge is sent to the metric and to trial-results | `features/profiles/trials.test.tsx` › a trial's results › asks core for the chosen edge's results and the chosen edge's metric |
| `pages/ui-cf2.test.tsx` › P6 › counts would-blocks from the edge's graph while trial-results can't be read | The total falls back to the metric, summed from core's captured per-edge line | `features/profiles/trials.test.tsx` › a trial's results › counts from the chosen edge's metric as core records it (per edge, profile and bundle) |

Kept in place with only an address or a label changed: `review-fixes.test.tsx` › gives a new
profile a DNS-label id from its name; `review-fixes-r2.test.tsx` › V10 › in an entity create form;
`metrics-coverage.test.tsx` (the trial page is at `/profiles/default/trials/block-common`, its
chart is "Would have blocked over time"); `smoke.test.tsx` (both trial addresses);
`features/devices/devices.test.tsx` › a device › says which profile it gets… (the trial link now
carries `?device=`).

New behaviour with tests of its own: the collection and its columns; a copy of a profile
(`/new/profile?from=`); the Overview (who gets the profile, the addresses that select it, its
attention callouts); one draft across the tabs with the tabs marked and the impact said on each;
provenance and Reset per setting, what a closed section says, settings that do not apply left
out, the DNSSEC validator's fixed values shown read-only; a trial's start time, "waiting for the
first build", the coverage by query log; the limits of a trial's figures (lower-bound
total, 100-or-more lists, no device count past the caps); Enforce and Stop with their
confirmations and the stale profile asked again; deleting, or what still names the profile; the
History tab; core's warnings on a save (`features/profiles/*.test.tsx`, `model.test.ts`).

## Edges (replaces Edges and the edge page) — `src/features/edges/`

| Old test | What it protected | Now |
| --- | --- | --- |
| `pages/flows.test.tsx` › edges › requests a DNS cache flush and shows it pending until applied | The flush request's body and header; the request shown waiting | `features/edges/edges.test.tsx` › an edge's page › asks the edge to flush its answer cache and shows the request waiting until the edge did it; › a flush core refuses says so where it was asked, with core's reason |
| `pages/flows.test.tsx` › edges › adds an edge by key | The body of `POST /edges` | `features/edges/edges.test.tsx` › a new edge › is added by the key its machine printed, with core's own fingerprint to compare on the edge |
| `pages/review-fixes-9c3.test.tsx` › V1 › the LAN CA's zones and an edge's settings keep their drafts while another tab shows (edge half) | A settings draft survives a look at another tab | `features/edges/edges.test.tsx` › an edge's settings › keep their draft while another tab shows, and say so; › keep their draft when the page's refresh fails |
| `pages/smoke.test.tsx` › `/edges/e-cacc845b?tab=system`, `listeners`, `events`, `config` | Each tab of the edge page renders | Kept: the old addresses still open (read as Traffic, Overview, History, Advanced), and the five new tabs, `/edges?tab=waiting` and `/new/edge` are added; `features/edges/edges.test.tsx` › the edge pages' addresses; › opens the old page's tab addresses on the tab that holds their content |

`pages/metrics-coverage.test.tsx` and `pages/review-fixes-r3.test.tsx` open the edge page and pass
unchanged (`cpuPercent`, `spoolAge` and `firewallFill` moved to `features/edges/charts.ts`).

New behaviour with tests of its own in `features/edges/edges.test.tsx`: connection, conditions and
configuration state per edge in words; keys waiting for approval shown whole and as claims; a key
approved only while it is waiting and after it was compared, its claimed name never filled in by
itself; listeners per edge with what the edge reports; versions core published against what the
edge runs; limits drawn only where known; History in sentences; settings with where each value
comes from, the managed ones, and only what applies to the platform; a save followed to the edge;
core's problems on their settings; the delete that lists the listeners losing the edge.

After #184 (`release_state`): `an edge's page` › offers an update only when core offers another
release than the edge runs became › offers an update only when core says one is next, and says
what happens to the offered release otherwise (the page no longer compares the two versions; the
request's body is `{}`; no action with updates turned off on the device). New: › an older release
than the edge runs is installed only as a downgrade, after a confirmation that names it (Cancel
asks nothing; confirmed, `{downgrade: true}`) · an update core refuses because the edge turned
out to be newer asks for the downgrade instead of failing (409) · another 409 for an update is
core's refusal in its own words, with no question. The test's route models `install_now`'s
refusal; `features/network/testing.ts` `releaseState` builds the field, and the captured status
(`test/fixtures/core.json`) got `release_state` and `interfaces` by hand, as core sends them for
an edge that never connected.

## Listeners (replaces the listeners table and its sheet) — `src/features/listeners/`

No old test targeted the listeners page beyond `pages/smoke.test.tsx`, which still opens
`/listeners` and now `/new/listener` too.

New behaviour with tests of their own in `features/listeners/listeners.test.tsx`: what is known
about a draft listener on each edge (the address compared as exact text with what the edge
permits; "may open it" never shown as working; the interface inventory of API-NEEDS A-13 read
when present); per edge after saving: opened, failed with the edge's reason, refused, or not
reported yet; only the fields the protocol has; a LAN CA name under the zones; core's problems on
their fields; a delete refused while the DNSSEC audit or a redirect needs the listener.

After A-13 was served (`POST /listener-checks`, `EdgeStatusView.interfaces`): the draft's check
is core's, so the unit tests give `checkDraftOnEdge` core's answer for the edge's status
(`features/network/testing.ts` `listenerFit`, a model of core's `check_listener`; `networkCore`
answers the endpoint with it, and the mock API's default is a core whose edges reported nothing).
› never calls a permitted address working… now says why core could not check (no report yet, the
edge cannot list its interfaces, offline, a report cut short, core still checking or not
reachable), where it said "edges do not report their interfaces yet". › with an edge's interfaces
reported… became › says which interface or address core found the edge to lack, and 'nothing in
the way' only for a current report that holds them. New: › reads an edge's interfaces as core
serves them, for the pickers…; `a listener's page` › asks core to check the draft on its edges,
once the address has stood… · says so when core cannot check the draft, and still lets it be
saved. `mutations()` (`test/mock-api.ts`) leaves the check out: it changes nothing.
`features/devices/devices.test.tsx` › does not send a name core reserves, and puts core's own
reserved_id refusal on the name (`test/contract.ts` refuses a client named `order` and an edge
with the id `pending`). `features/feeds/pages.test.tsx` › does not warn or ask when a plain
list's default is spelt out… became › shows the way a plain list's names match when it says none
(the name itself), and warns and asks only for another way: the select shows the option in
effect, so choosing it is no change and nothing is saved.

## Upstreams (replaces the three-tab upstreams page and its sheets) — `src/features/upstreams/`

| Old test | What it protected | Now |
| --- | --- | --- |
| `pages/review-fixes-9c3.test.tsx` › V1 › an entity sheet with unsaved changes asks before Escape closes it… (on an upstream's sheet) | A sheet with a draft asks before closing | Kept in place then on the last sheet left (a new bundle), which is a page too now: see this test's row under Lists and lookups. For an upstream, now a page: `features/upstreams/upstreams.test.tsx` › an upstream › a half-typed port is a draft: leaving asks, Keep editing keeps it, Discard leaves; a clean form leaves at once |
| `pages/review-fixes-e9a.test.tsx` › an upstream's port with text that isn't a number asks too | Text a number field can't read counts as a draft | Kept in place on a bundle's number field; for an upstream's port, the test above |
| `pages/smoke.test.tsx` › `/upstreams?tab=groups` | The groups tab renders | Kept: the address opens the one page; `features/upstreams/upstreams.test.tsx` › the Upstreams page › the old tab addresses and the bare collections land on the one page |

New behaviour with tests of its own in `features/upstreams/upstreams.test.tsx`: groups first with
their upstreams in place and what uses each object; only the fields the protocol has; problems
named by field; an object in use not deletable, with links to what uses it; the built-in group
without a delete; a group's order and its refusal of mixed transports; a forward zone that routes
nothing until a profile lists it; the "used by" derivations for every Network object.

## Queries (replaces the query log) — `src/features/queries/`

| Old test | What it protected | Now |
| --- | --- | --- |
| `pages/wave5-logs.test.tsx` › query log search › lists core's records newest first with the reason and the checks' findings | The list shows core's records in order with decision, reason and check findings | `features/queries/query-log.test.tsx` › the list › lists core's records newest first with the decision in words, why, and the checks' findings |
| `pages/wave5-logs.test.tsx` › query log search › sends the search as core reads it, and pages with core's cursor | Filter parameter names and cursor paging | `features/queries/query-log.test.tsx` › the list › sends the filters as core reads them, and pages with core's cursor |
| `pages/wave5-logs.test.tsx` › query log detail › shows the attribution with roles, the replay's decisive step and the self-check | Matched rules with roles, decisive step, self-check | `features/queries/query-log.test.tsx` › a record › shows the rules that matched with their roles, the replay's decisive step and the self-check |
| `pages/wave5-logs.test.tsx` › query log detail › says what cancelled an overridden rule and which versions are gone | Overridden rules and versions no longer kept | `features/queries/query-log.test.tsx` › a record › says what cancelled an overridden rule and which versions are gone |
| `pages/wave5-logs.test.tsx` › query log detail › shows the reply from the upstream answer and saves the answer's wire | Reply and upstream answer, saving the wire bytes | `features/queries/query-log.test.tsx` › a record › shows the reply from the upstream answer and saves the answer's wire |
| `pages/wave5-logs.test.tsx` › query log detail › shows a trial bundle's would-block and each lookup's verdict | Trial results and lookup verdicts on a record | `features/queries/query-log.test.tsx` › a record › shows a trial bundle's would-block as observing, and each lookup's verdict |
| `pages/review-fixes-6b2.test.tsx` › U6 › shows a lookup's score and time of 0, and no detail for null | A zero is shown as zero; no detail block for null | Kept in place, moved to `/queries` and the table named "Queries" |
| `pages/ui-cf3.test.tsx` › P8 › shows a lookup's score in the query log as core sends it (0.97) | Decimal scores are not rounded | Kept in place, moved to `/queries` |
| `pages/ui-cf4.test.tsx` › C5 › shows it as JSON text, never as markup | A lookup's detail is shown as JSON text | Kept in place, moved to `/queries` |
| `pages/review-fixes-w5.test.tsx` › Z5 › keeps a record's detail when reading it again fails | A failed re-read keeps the record on screen with the error | Kept in place, moved to `/queries`; the section it looks for is now "Rules that matched" |
| `pages/flows.test.tsx` › keeps the window and edge in links to the query log | Overview links carry the time range and edge | Kept in place, renamed "keeps the range and edge in links to Queries": `/queries`, `range=`, `name=` |

New behaviour with tests of its own in `features/queries/query-log.test.tsx`: the default range and
the interval it states; an exact interval from the URL shown as pinned; why nothing is listed;
old `/query-log` links (`window`, `qname`, `client`); the record over the list with its id in the
URL and as a page of its own; the verdict sentence; "With today's lists" kept apart from the
record; a lookup provider as the decider.

## Devices and clients (replaces Clients, the device view and the profile's devices view) — `src/features/devices/`

| Old test | What it protected | Now |
| --- | --- | --- |
| `pages/wave5-logs.test.tsx` › devices … › lists the devices in the logs, and adds one no client names | Seen devices list; adding one as a client | `features/devices/devices.test.tsx` › seen devices › lists each device with the profile it gets and how; › a new client from a seen device (three tests) |
| `pages/wave5-logs.test.tsx` › devices … › shows a device's queries, block rate, top names with their bundle, and temporary allows | A device's activity | `features/devices/devices.test.tsx` › a device › says which profile it gets and why, what the profile does, and what it asked for |
| `pages/wave5-logs.test.tsx` › devices … › shows a profile's devices | A profile's devices and their activity | `features/devices/devices.test.tsx` › a profile's devices › says who gets the profile and what its devices asked for |
| `pages/ui-cf2.test.tsx` › P5 › lists a profile's devices' allows with whose each is and its state; the device view shows the state too | Temporary allows in both views with state and owner | `features/devices/devices.test.tsx` › a profile's devices › lists its devices' temporary allows with whose each is and its state; › a device › lists its temporary allows with their state, without repeating whose they are |
| `pages/ui-cf2.test.tsx` › P6 › shows the MACs core knows for a device; a MAC-keyed device is added as a client by its MAC | MAC display; a MAC-keyed device starts an entry by its MAC | `features/devices/devices.test.tsx` › seen devices › lists each device…; › a new client from a seen device › starts from a MAC-keyed device by its MAC alone |
| `pages/ui-cf3.test.tsx` › P7 › shows no MAC for them; adds a former client's device under its name by its addresses, never offers one a client names | Nothing inferred about MACs; a former client's device; no offer for a named device | `features/devices/devices.test.tsx` › a new client from a seen device › starts from an address-keyed device by its addresses, never the MAC logged there…; › offers a former client's device under its name, by its addresses; › seen devices › lists each device… (no "Add as client" on a named device) |
| `pages/review-fixes-c58.test.tsx` › V7 › the device and profile views say an allow's state is as of the edge's last report | The caveat on an allow's state | `features/devices/devices.test.tsx` › a device › says which profile it gets and why… (asserts the sentence) |
| `pages/review-fixes-9c3.test.tsx` › V1 › the clients page's sheet asks too | Closing the client sheet with a draft asks first | The client form is a page now (`/new/client`, `/clients/$clientName`), so there is no sheet to close. The same promise for a page: `features/devices/devices.test.tsx` › a new client from a seen device › asks before a link drops unsaved changes, and counts a tag typed but not added |
| `pages/review-fixes-e9a.test.tsx` › X5 › an entity sheet asks before Escape drops a tag typed but not added | Text typed into a tag input counts as a draft | Same test as the row above. The other X5 tests (profile and listener sheets) are unchanged |
| `pages/core-followups.test.tsx` › F7 › renders the device view from the path too (bookmarks keep ?key=) | Old addresses `/clients/device/<key>` and `/clients/device?key=` | No longer applies. A device is at `/devices/$deviceKey`; `/clients/device` is not kept because the static segment would hide the client named "device" (DESIGN §5). Dots and colons in the key are covered by `pages/smoke.test.tsx` (`/devices/da:a1:19:00:00:01`) and the device tests (`/devices/192.0.2.11`) |
| `pages/review-fixes.test.tsx` › UI12 › links with ?key= and renders the view from it | Same old address form | No longer applies, as above |

New behaviour with tests of its own in `features/devices/devices.test.tsx`: the profile a device
gets and how it is derived ("Not known yet" while the client list is unread); the impact shown
before a profile change or a default-profile change is saved; the default profile saved only on
Save; a change followed to the edges after saving; `/clients` sent to `/devices`.

## Bundles (delivery and feeds on the bundle page) — `src/features/bundles/`

No old test was deleted by that step: the "Feeds" tab was folded into "Overview" (`?tab=feeds`
still opens it), and `pages/smoke.test.tsx` opens both addresses. The rest of the bundle page was
replaced later: see "Lists and lookups" above.

## After the review of the groundwork — shared patterns, shell, derivations

No test was deleted. These expectations changed with the behaviour, in
`features/devices/devices.test.tsx`:

| Test | Was | Now, and why |
| --- | --- | --- |
| seen devices › lists each device with the profile it gets and how | A device the log names "tablet" was shown under the entry tablet's profile, whatever the entry lists now | The profile comes from the client list as it is now; a second MAC the log still calls "tablet" but no entry lists gets the default profile, and the row says "its last queries were logged as client tablet" |
| a device › says which profile it gets and why… | "Gets the profile p1 because the client entry tablet, which names this device, assigns it." | "By the current configuration it gets the profile p1 because the client entry tablet, which lists its MAC address, assigns it.", with the last query's recorded profile beside it and whether the two agree |
| a device › shows what a profile change does before it is saved… | "The entry tablet also names 1 other seen device" (counted by the log's name); Applied stage "in progress" while the only edge is offline | "The entry tablet names no other seen device" (counted by what the entry lists now); Applied stage "waiting", "On 0 of 1 edge; waiting for 1 offline edge", the edge "Offline, not applied yet"; the outcome of the save stays on the page |
| a device › with no client entry follows the default profile… | The sentence alone | Also: the last query was answered under another profile, and the page says that differs from the current configuration |
| clients and the default profile › reorders the list… | A per-row "Edit" link; the order saved | The name links to the entry; the outcome "Order saved: lan is now number 1" stays on the page |
| clients and the default profile › changes the default profile only on Save… | 4 seen devices affected | 5: the device above now counts among those no entry names |
| a profile's devices › says who gets the profile… | 2 devices get the profile | 1, for the same reason |

`pages/final2-fixes.test.tsx` › G2 › the sidebar shows the restored open alerts…: the figure's
label is "1 open alert" for one (was "1 open alerts").

New tests, by what they protect:

- `components/patterns/patterns.test.tsx`: the collection table (column priorities and the row
  disclosure, sorting, selection with the bulk bar, load-more, the empty state); a field's help,
  error and required state on the control itself; a setting's provenance and Reset; the form
  shell (summary focused after a failed save, core's field errors including a path inside a
  list, a conflict and "Save mine over it", a newer saved value under a clean and under a dirty
  form); the impact note; an outcome that stays, with every issue; the typed inputs; the detail
  sheet returning focus; the Applied stage and the edge list with an offline edge.
- `routes/routes.test.ts`: every literal link target in the sources is a route; the old
  addresses that are kept; every sidebar item is a route in a known group; the item a path
  belongs to, with owned paths; an area's item appears from its declaration alone.
- `components/layout/shell.test.tsx`: the alert figure in words and "?" when unread; the
  connection indicator's words; the sign-in over the page on `session_expired`, a refused
  password, reading again after signing in, signing out; no sign-out and no request at startup
  without a session; which 401s and 403s do not ask for the password; the page-error states
  (code gone after an update, any other failure); the tab's title.
- `features/rollout/rollout.test.tsx`: an edge counts only once core names a configuration newer
  than the save, by baseline or by time; "unaffected or unpublished" after the settle time;
  offline and unread edges; when a rollout has settled; bundle versions per edge; the follow
  store; the follow clock (polls, turns late, stops).
- `features/devices/protection.test.ts`: source ranges for both address families; the entry that
  names a device (MAC before range, list order); protection from current configuration with the
  log's name as evidence; the counts derived from it.
- `features/queries/reason.test.ts`: a reason in words for every kind core reports and for none;
  the page's URL state, old parameter names included; the filters under core's names.
- `features/queries/query-log.test.tsx` › live and paused: reads repeat while live; paused holds
  the interval with both bounds and does not read again; an exact interval is read once.
- `features/bundles/bundles.test.tsx`: several feeds picked and added together; what the change
  does before it is saved; a refused save kept on the page with core's reasons; removal staged
  until Save; the change followed afterwards.
- `lib/time-range.test.ts`: `tz` in a link made in UTC; the one parser of range, zone and edge;
  a typed time that happened twice.
