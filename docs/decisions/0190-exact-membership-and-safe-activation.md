# 0190: Exact membership and safe activation

Issue: #153, step 7
(#271). Implementation baseline: `8f60b8a9`.

## Context

A hash collision could make a query match another name or make a delta delete the wrong
entry. Even with exact membership, swapping the shard with an exception before the shard
with its block can briefly block a name that both complete revisions allow. Cyclic dependencies
between shards defeat a fixed swap order. Loading both revisions whole would avoid this window
but can exceed the edge's memory. The original reproductions and publication trace are in
a92d0bd, results.

## Options

| Representation | Decision and evidence |
|---|---|
| Exact overlays | Keep the key bytes for comparisons, including tombstones and staged operations. On the real feed diff this cost 47.5 B/entry against 30.0 for hash slots. [Overlay measurements](../../tools/plan153/overlay.md) |
| Cold pages | Front coding with restarts every 16 rows and no row cap used 11.92 B/key and averaged 13.5 row comparisons for both hits and misses. The capped prototype used 20.51 B/key. The hashfull control used 69 B/key. [Page measurements](../../tools/plan153/pages.md) |
| SQLite cold shards | Reject the extra dependency and per-database cache. At scale13 the local lookup p99 was 24.6 µs against 1.8 µs for the page primitive. SQLite control, components.csv in evidence.zip |
| Delta encoding | Choose gzip binary with front-coded keys. The prototype found plain binary larger on the wire than JSON on real keys. At the replay-ready boundary front coding matched plain binary's peak memory and used 51.0% and 42.8% less than JSON in the two cases. The earlier 81–88% saving measured cumulative allocation. [Prototype](../../tools/plan153/deltas.md), [decoder gate and live trials](../../tools/plan153/delta-replay-gate.md) |
| IP and rich data | Switch IP range deltas to gzip binary codec 2 (`PKTD\x02\x03`, `FORMAT` 5 → 6), replacing JSON lines so key, verdict and IP deltas share one bounded binary framing with fixed-width little-endian addresses and one op-table allocation. Measured through the production listed path against the retired codec (§7 item 4), codec 2 takes 0.51–0.81× the wire and decodes 1.8–12.2× faster, with 6–8 allocations a shard against 4.0–5.2 per operation: settled. Keep `rich.json` (`format: 1`) and reject a binary `rich` wire format (#67): the §7 item 5 baseline charged 4.7–6.1× its `rich.json` bytes (`5.39×` on 1 rule / 92 B) and took 22–25 ms to parse a list with `$denyallow` PSL entities (estimated `58–62%` of a small activation's CPU including drop). Replacing per-rule heap `RichRule` trees with flat-arena `RichSegment` storage (64 B inline + 96 B `Arc` shell), lookup-only 12 B/node `PublicSuffixTrie`s, per-allocation budgeted streaming parse with `scratch` peak hints, and a bounded cross-update `EntityCache` brings charged RAM down to `0.35–0.47×` JSON on the 10k fixtures and `1.74×` (`160 B` incl. `Arc`) on 1 rule / 92 B, cold parse peaks from `1.33–12.97 MB` down to `86.7 KB–1.38 MB` (`0.57–0.85×` JSON), and standalone parse time (drop excluded) to `0.37–0.97 ms` without entities (estimated `0.2–2.2%` of realistic HaGeZi activation CPU) and `0.54–1.23 ms` warm with 8 PSL entities (estimated `0.4–3.7%`; `7.38–7.91 ms` when 1 of 8 entities changes, `9.97–10.58 ms` cold on first boot; paired end-to-end activation deltas also include fetch, verify, storage and rebinding): settled. [Range control](../../tools/plan153/delta-replay-gate.md), [§7 items 4 and 5](../../tools/plan153/section7.md) |
| FST validation | Keep the current validator. The local node-once control used 490 MiB and 40.9 s against 137 MiB and 5.2 s for the current validator. components.csv in evidence.zip |
| Base replacement | Keep incremental overlays; reject whole-base replacement by default and retiring overlays. Over 69 HaGeZi revisions (27 days), replacing the whole cold base at every revision wrote 153 MB of cold files against 2.8 MB of overlay deltas at the 16 MiB budget the edge ships with (54×; 45× by `/proc/self/io` `write_bytes`, which rounds to pages) and 43.6 MB with compactions at 1 MiB (3.5×), and a front-coded base rewrites in 0.35× the bytes of a legacy one. On one update the edge itself wrote 17× as much for a base replacement as for a layered delta. Those are cold files only, so journal and hot-shard writes come on top of both sides, and the 1 MiB margin may be narrower under production's shard caps; the 16 MiB one carries the decision. Fixed partitions stay undecided: the simulation never split or merged a shard, but under shard caps unlike production's, which says nothing either way (#29). So do physical writes, journal included, front-coded against legacy (#29). [§7 item 2](../../tools/plan153/section7.md) |

## Decision

**Version boundaries.** Sources are `picket_bundle::FORMAT`, `page.rs::FRONT_CODEC`,
`delta/codec.rs` and `apps/picket-core/src/db/schema.rs`. A head format change invalidates
core's incremental build input. Page files, binary deltas and rich JSON have independent formats.

| Change | Versions | Reason |
|---|---|---|
| Exact keys (2a, eb47a0ef) | core.db 14 → 15 | Charge overlay key bytes in bundle_shards. |
| Cold pages (2b) | cold page codec 1 → 2, FORMAT stays 1 | Front-coded rows and a cold.idx blob in the existing manifest. |
| Verdict names (2c) | verdict page codec 1 → 2, FORMAT 1 → 2, core.db 15 → 16 | Verdict manifest carries base_idx, deltas carry names, verdict_set_overlay stores names. |
| Binary deltas (3) | unversioned JSON lines → delta codec 2, FORMAT 2 → 3 | DeltaRef supplies ops and raw for bounded replay. |
| Part budgets (4a) | FORMAT 3 → 4 | Per-part resident and scratch hints for preflight. |
| Override layers (5) | FORMAT 4 → 5 | Overrides reference and costs, answers_digest, has_answers and ranked answer order. |
| Binary IP range deltas | unversioned JSON lines → delta codec 2 (`PKTD\x02\x03`), FORMAT 5 → 6 | Unified binary framing with fixed-width LE IPv4/IPv6 addresses, varint values and single pre-admitted op-table allocation. |
| Separate delivery channels | core.db 16 → 17 | Store edge manifests and secret envelopes independently (0131). |
| Terminology (#246) | core.db 17 → 18 | Rename feed gate, safety check, bundle purpose and lookup timing columns. |
| Transition replay (6b) | core.db 18 → 19 | Persist activation_windows for checking logged queries. |

**Exact reads.** Hashes route a lookup. Equality compares the entire key. Cold and verdict bases
use sorted front-coded pages with whole restart keys, checked offsets and per-page checksums.
The verified resident directory selects one page. Its entries are shortest separating prefixes
rather than the plan's full first keys ([0140](0140-shortest-page-separators.md)).
Cold manifests name the directory as `cold.idx`. Verdict manifests name it as `base_idx`.
Verdict bases, checksums and overlays use log-text names. Verdict rows use variable-length
prefix and tail lengths. Binary key (`PKTD\x02\x00`/`\x01`), verdict (`PKTD\x02\x02`) and IP
range (`PKTD\x02\x03`) deltas group sorted upserts then sorted deletes, restart prefix
compression between key/verdict groups, enforce strictly sorted disjoint ranges within each IP
delta group (allowing upserts and deletes to overlap across groups for run value changes, splits
and merges), and bound decompression and allocation from the frame and reference before applying
operations.

An IP range delta (`PKTD\x02\x03`) is a single gzip member containing little-endian fields in
order: magic `"PKTD"` (4 B), version `2` (1 B), kind `3` (1 B), `up` (`u32`), `del` (`u32`),
`ip_shard` (`u32`: `0..=255` for IPv4 first octet, `256` for IPv6), `seq` (`u64`), `base`
(32 B BLAKE3), `prev_checksum` (`u128`), `new_checksum` (`u128`), `bundle` (`u8` len + UTF-8),
and `created_at` (`u8` len + UTF-8), followed by `up` upserts (`first` `W` B, `last` `W` B,
canonical LEB128 varint `value`) and `del` deletes (`first` `W` B, `last` `W` B), where `W = 4`
for IPv4 and `W = 16` for IPv6. Writers reject reserved top 16 value bits; readers mask them
via `Value::from_stored`.

**Compiler and layers.** A block or lookup-scope head names a canonical allow-only
`overrides.bin` containing keys, rich exceptions and their entities, admitted allow patterns
and IP allow runs. Allow heads use a retained version instead. The reader checks the blob and
its declared costs. Answer-side exceptions belong with rewrites and mappings. The compiler
hashes answer rules with their conditions and ranked order into `answers_digest` and records
their presence in `has_answers`. Allow and answer keys stay hot and allow patterns receive
admission first. Core updates the previous head's allow/rich side index from changed keys and
runs. The index is a retained blob in `BuildState.override_index`, a departure from the planned
KV file. Bundle stats expose its compiled overrides' resident cost as `overrides_bytes`.
See [0160](0160-the-layer-within-a-bundle.md) for the compiler, warning and layer invariants.

**Admission and publication.** The edge plans the whole object before fetching part payloads.
It costs the target steady state, overlays, serving and retained parts, build scratch, lingering
readers and undo headroom. Hints bound admission and the loader enforces its allowance.
[0150](0150-activation-budget-planner.md) records the allocation model and in-memory verdict
delta runs. [0170](0170-the-whole-object-planner.md) records the overlay floor, taint closure
and forward/undo batch fit. Coupled policy changes stage together. Independent changes can
publish earlier under allow unions and override layers. The executed batches, degraded fallback
and automatic undo are described in the [operator notes](../edge-activation.md).
Secrets arrive separately and no longer feed activation taint ([0131](0131-delivery-channels-and-secrets.md)).

**Replay and retention.** A query uses one published snapshot. Its attempt ID associates a late
record with the right window. For attribution, a mixed bundle names its layer heads in
`BundleParts.transition` and its retained version as a nested `BundleParts.previous`.
`Versions.transitional` supplies the served allow lists for profiles that differ from the config.
Core's `versions_heads` retains those heads and `running_heads` includes them in exports.
Transition checking separately replays complete endpoint revisions and pins the manifests,
configs, bundle and verdict heads needed by pending windows. See `logs/transition_check.rs`.
[0180](0180-object-level-activation-and-the-revert.md) records the nested representation, the
backoff-only revert retry, the mid-move cold-shard limitation, and the joint review's fixes
and owner acceptances.

## Consequences

The bundle test kit's seed-scoped forced-hash guard makes collisions reproducible.
The reference queries and transition corpus live in `crates/picket-bundle/tests/common`.
The edge test kit observes publications through `BundleTuning.observe`. The object gate checks
the intermediate publications and undo as well as complete revisions.

0180 lists the gaps in that gate: verdict sets and attached provider scopes, a target superseded
before its attempt starts, a successor arriving during pending undo, restart mid-attempt and
mid-revert, response-stage CNAME chains, and client/ctag contexts. Its degraded variant omits
queries whose profile lists a split bundle, including union-mode and transitional-runtime coverage.

The hosted-runner campaign of [§7](../plans/153-activation-plan.md)
([`section7.md`](../../tools/plan153/section7.md), at `main` `aa1b531`) settles IP range deltas and
whole-base replacement, above. #67 is also settled without changing the `rich.json` wire format
(`FORMAT` stays 6; because Picket is pre-release with no deployed pre-#67 edges, head `ram` hints
reflect the compact reader directly rather than preserving compatibility with the retired tree
layout at `check_ram`): flat-arena `RichSegment` storage and lookup-only packed `PublicSuffixTrie`s
keep charged RAM at `0.35–0.47×` JSON on the 10k fixtures and `1.74×` (`160 B` incl. `Arc`) on 1
rule / 92 B (all under `2×`), and cold parse peaks at `0.57–0.85×` JSON (matching global-allocator
live peaks within `0.25%` and covered by `rich_cost` / `overrides_entry` `scratch` hints). On
realistic HaGeZi (`old.txt` → `new.txt`) + 10k rich-rule activations (`33–45 ms` delta, `137–188 ms`
base replacement), standalone parse time with drop excluded is `0.37–0.97 ms` without entities and
`0.54–1.23 ms` warm with `EntityCache` (an estimated `0.2–3.7%` of activation CPU, derived from
separate standalone parse and activation measurements rather than an isolated in-activation CPU
breakdown); paired A/B live activations (`rich.json` changed vs unchanged, measuring end-to-end
activation deltas including blob fetch, verification, storage and shard rebinding) show
`+0.47–8.72 ms` on HaGeZi workloads and `+2.43–4.42 ms` on tiny standalone 10k-only bundles
(`5.97–8.13 ms` total activation, where standalone warm parse is an estimated `~15%`).
The campaign does not settle the rest, and #29 stays open for it: whether the gzip binary domain
deltas regress the update window (the campaign compared each update with an idle window on the same
build, never with `d309166` or another codec), cold-probe CPU on a UniFi-class gateway (its arm64
runner timed reads, not CPU, and isn't one), physical writes with the journal and fixed partitions,
batch counts, per-batch peaks and the revert on real configs and a cold store (the campaign padded
every case and reverted from a warm one), and the activation counts from deployed edges. Whether
`BATCH_RESERVE` covers what it should is #88 (the RSS it was measured against also grew with the
query traffic). #68 has landed.
