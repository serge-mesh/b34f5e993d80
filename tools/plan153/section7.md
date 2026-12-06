# Plan 153 §7: what the hosted-runner campaign measured, and what it couldn't

Issue #29. The raw output of each run is under `results/`, with its machine metadata, and
[`results/summary.md`](results/summary.md) holds the hosted figures for both runs, generated from
those files by `summarise.py`. The tables here are trimmed from it, and a prose figure is either in
it or worked out from figures that are, as the text says; one that disagrees with `summary.md` is
an error in this file. Items 1, 2 and 4–7 quote the x86_64 run unless they say otherwise. Times are
median [min–max] over the repeats stated; counts are as the run wrote them.

## Where each decision stands

| §7 item | Rule | Where it stands |
|---|---|---|
| 4. IP range deltas | JSON lines against binary | **Settled**: codec 2 (#69) wins on wire, decode time and allocations. |
| 2. Writes and compaction | how much more exact overlays compact; front-coded against legacy writes | **Whole-base replacement by default and retiring overlays: rejected** on writes. Physical writes, journal included, and fixed partitions: open. |
| 5. Rich-rule cost | binary pays past ~5% of activation CPU or 2× charged RAM | **RAM past 2× on every modifier-heavy fixture**, and, by estimate, CPU past 5% for lists with PSL entities: #67. The no-entity CPU shares are inflated by their test's small denominator. |
| 6. Overrides, batches, revert | sizes, batches, peaks, revert time | **Sizes recorded.** Batch counts and per-batch peaks come from padded configs, and the revert from a warm store: real configs and a cold store are open. |
| 7. `status.activations` | the counts §9 item 3 reads | **The counters that fired work**; several never fired. Which taints to narrow would need deployed edges, and Picket won't have any: closed. |
| 1. The update window | RSS, CPU, DNS p99 against `d309166`; does `BATCH_RESERVE` cover RSS | **Accepted on absolute cost** (no uncontended machine is available): 44–69 ms of CPU for a delta and 149 ms for a base replacement, under 2 MiB of RSS, no query lost or wrong. The comparison with `d309166` is closed unmeasured. `BATCH_RESERVE`: #88. |
| 3. ARM cold probe CPU | cold-probe CPU on a UniFi-class gateway | **Settled on the supported Cortex-A73 gateway.** Front coding adds about 5 µs of CPU per end-to-end cold hit. |

#29 stays open for item 2's physical writes and fixed partitions, item 6 on real configs and a
cold store, and item 7's scripted boot. "What would settle the rest", at the end, lists the
method each needs. Decision record 0190 records the settled outcomes.

## The runs

| | x86_64 | arm64 |
|---|---|---|
| runner | GitHub-hosted `ubuntu-latest` | GitHub-hosted `ubuntu-24.04-arm` |
| CPU, from the run's metadata | AMD EPYC 7763, 4 cores | not recorded (aarch64 `/proc/cpuinfo` has no model name; the harness now records `lscpu`) |
| measured | `06179bb` | `a3c177a` |
| product | `main` at `aa1b531`; the commits on top touch only `tools/plan153/` | the same |
| production `picket-edge` | built apart, with no `testkit` in any compiled artifact's features (Cargo's own record), SHA-256 in `machine.txt` | the same |

Both runners are shared with other tenants: every time is an upper bound, and most live-window
rows say so themselves (`contended reps` below). Builds differ slightly between the two
architectures, because a pattern's cost is a regex's in-memory size, which the build records and
which depends on the target: the AdGuard filter's `pattern_cost` is 2,653,906 B on x86_64 and
2,653,866 B on arm64, so the two runs' `overrides.bin` files differ too. A loader compares the
cost a file carries with the cost its head carries, both written by the same build, so this is a
difference between two builds, never a refusal at load.

The live load is five query classes, 20% each: hits, blocked subdomains, misses, exact-only
subdomain misses, and a name the activation layer's `@@` exception allows. The harness asserts
that no query times out or answers wrongly; a violation would have failed the run.

## Item 1 — the update window

Five repeats of each variant, x86_64. Each update variant has a control with the same budget and
no update, and the same companion bundles except for `base_layered_tight` (below). `net activation
CPU` is the window's scheduler CPU less what the control spends serving the same load for the same
time.

| variant | peak RSS KiB | RSS over window start KiB | window ms | window samples | window p99 µs | whole-run p99 µs | net activation CPU ms | contended reps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `no_update_384` | 29328 [29152–29576] | 452 [256–992] | 502 | 502 | 413 [376–1796] | 403 [396–548] | — | 5 |
| `delta_fast_384` | 29828 [29304–30012] | 940 [752–1240] | 67 [66–70] | 67 | 1849 [806–5240] | 424 [397–455] | 43.5 [42.7–47.2] | 3 |
| `no_update_tight` | 52044 [51532–52788] | 0 [0–0] | 501 | 501 | 403 [387–432] | 422 [402–450] | — | 4 |
| `delta_layered_tight` | 52420 [52188–52628] | 604 [356–648] | 83 [83–85] | 84 | 1078 [1025–3325] | 414 [407–421] | 52.6 [51.7–54.1] | 4 |
| `base_layered_tight` | 52532 [52004–52776] | 1968 [1880–2188] | 202 [198–282] | 202 | 894 [692–4176] | 417 [408–452] | 149.1 [146.3–158.1] | 5 |
| `no_update_128_companions` | 158172 [157980–158552] | 744 [0–792] | 502 | 502 | 447 [413–467] | 423 [414–530] | — | 5 |
| `delta_layered_128_companions` | 157640 [156792–158000] | 632 [196–980] | 84 [83–86] | 85 | 1299 [899–4639] | 446 [431–469] | 55.3 [53.1–56.5] | 5 |
| `no_update_384_companions` | 415748 [415192–417600] | 0 [0–620] | 502 | 502 | 455 [424–490] | 454 [447–473] | — | 3 |
| `delta_layered_384_companions` | 416796 [415528–417716] | 584 [328–640] | 102 [100–107] | 102 | 1326 [834–6313] | 460 [456–506] | 68.8 [63.6–70.7] | 5 |

**What it shows.** A delta update costs 44–69 ms of CPU on top of serving the load, and a base
replacement 149 ms — 2.8 times a layered delta on the same 24 MiB budget, while the edge writes
4,882,432 B against the delta's 286,720 B (17×). Over the whole run, p99 moves from 403–454 µs in
the controls to 414–460 µs with an update in it.

**What it can't show.**
- *CPU to the millisecond.* The scheduler CPU sums the edge's threads at the window's start and
  end, so a thread that exits inside the window takes its CPU with it and the figure reads low.
  A thread whose `sched` file can't be read is left out of that sweep without a word: left out of
  the start, the figure reads high; out of the end, low. Nothing in the run says whether either
  happened. The same holds for item 5's activations.
- *Regression.* The rule compares against `d309166`. No baseline ran — not `d309166` on its own
  format, and not another delta codec on this build — so the window's cost is measured against an
  idle window, which says what an update costs, not whether the format change made it cost more.
- *The window's p99.* An update window holds 66–107 queries, or 198–282 for the base replacement.
  The harness takes the sample at rank ⌈0.99 n⌉, so an update's "p99" is one of its three slowest
  queries, its slowest below 100; a control's 502 make a real p99. The two columns aren't comparable, and the update rows' tail
  (up to 6.3 ms) is a maximum on a contended runner, sender lag p99 running 1.1–2.0 ms throughout.
- *RSS against the control.* The load sends 1,000 queries a second, and one in five is a name the
  cache hasn't seen, so RSS grows
  without any update: an idle control rose by up to 992 KiB in its 500 ms. And `base_layered_tight`
  is set against a control with other companion bundles (its activation starts at 50,344 KiB
  against the control's 52,044, 1.7 MiB lower), so its 2 MiB
  rise within the window is the cleaner figure for a base replacement.

**`BATCH_RESERVE` against RSS** — the rule's second half — gives a mixed picture, and #88 has it.
In the live window, `base_layered_tight` overshoots the reserve in all five repeats (503,316 B
reserve; 773,841–1,089,233 B of RSS over the plan's peak) and every delta variant stays inside it.
In the in-process check (`heap_verify`, no query traffic) it is the other way round for HaGeZi:

| case | reserve B | RSS over plan peak B | covers RSS | live heap over plan peak B | covers live heap |
|---|---:|---:|---|---:|---|
| `hagezi_delta_layered_tight` | 503,316 | 866,382 | no | 477,636 | yes |
| `hagezi_delta_layered_128mib` | 2,684,354 | 321,614 | yes | 465,595 | yes |
| `hagezi_delta_layered_384mib` | 8,053,063 | 14,414 | yes | 517,990 | yes |
| `hagezi_base_layered_tight` | 503,316 | −282,721 | yes | 52,395 | yes |
| `adguard_delta_tight` | 4,026,531 | −888,840 | yes | −745,879 | yes |
| `adguard_base_tight` | 503,316 | 641,131 | no | 143,338 | yes |

The live heap stays inside the reserve in every case, so the memory the plan accounts for is
right. One caveat: `heap_verify` plans each case with the standalone planner and default inputs
(nothing outside the bundles, no verdict sets), not the inputs the runtime used, and checks only
that the batch counts agree, so its plan peak could differ from the runtime's; and its sampler
can miss the last publication's observation, so its own peak could read low. What overshoots is RSS — allocator retention — on a delta in one case and a base in
another, and in the live window that RSS also carries the cache growth above. arm64 agrees in
kind (4 of 25 live rows short: three base replacements and one tight delta). The reserve was never
meant to model allocator retention; whether it should is #88's question, and the figure it would
have to cover is not calibrated by these runs.

## Item 2 — writes and how often compaction runs

**Compaction** over 69 pinned HaGeZi revisions, 27.2 days, simulated per revision (x86_64; the
simulation is deterministic, so arm64's table is identical):

| mode | overlay MiB, shared | bundles | compactions | hot rebuilds | cold rebuilds | split/merge | peak overlay B |
|---|---:|---:|---:|---:|---:|---:|---:|
| exact | 16 | 1 | 0 | 0 | 0 | 0 | 16,416,454 |
| slot-only | 16 | 1 | 0 | 0 | 0 | 0 | 9,848,088 |
| exact | 16 | 4 | 27 | 17 | 26 | 0 | 24,098,632 |
| slot-only | 16 | 4 | 13 | 7 | 14 | 0 | 21,660,672 |
| exact | 4 | 1 | 27 | 17 | 26 | 0 | 6,024,658 |
| slot-only | 4 | 1 | 13 | 7 | 14 | 0 | 5,415,168 |
| exact | 2 | 1 | 34 | 46 | 47 | 0 | 4,188,819 |
| slot-only | 2 | 1 | 29 | 23 | 32 | 0 | 3,256,560 |
| exact | 1 | 1 | 47 | 93 | 76 | 0 | 3,377,874 |
| slot-only | 1 | 1 | 36 | 56 | 54 | 0 | 2,263,272 |
| exact | 4 | 4 | 47 | 93 | 76 | 0 | 13,511,496 |
| slot-only | 4 | 4 | 36 | 56 | 54 | 0 | 9,053,088 |
| exact | none | 1 | 68 | 1088 | 272 | 0 | 2,430,651 |
| slot-only | none | 1 | 68 | 1088 | 272 | 0 | 1,446,096 |

Exact entries peak at 1.1–1.7× the overlay bytes of slot-only ones. Where the budget compacts at
all, exact overlays compact 1.2–2.1× as often: twice as often at 4 MiB a bundle, 1.2–1.3× at 1 and
2 MiB. The budget is shared: four bundles sharing 16 MiB compact exactly as one bundle with 4 MiB,
and four sharing 4 MiB as one with 1 MiB, so the budget each bundle gets is what matters. At 16 MiB
for one bundle neither scheme compacts within the 27.2 days, but the exact overlay peaks at
15.66 MiB, 97.9% of the budget (it ends at 15.39 MiB), 2.8 days short of the 30-day age backstop:
the trace is too short to say it never compacts.

**Writes**, one run each. `logical B` is what the files hold; `write_bytes` is what `/proc/self/io`
counted, rounded to pages. The four-bundle run shares 4 MiB, so it is the 1 MiB run four times over:

| run | codec | base logical B | delta logical B | logical B | write_bytes | files |
|---|---|---:|---:|---:|---:|---:|
| 16 MiB, 1 bundle | codec 2 | 0 | 2,833,531 | 2,833,531 | 3,428,352 | 272 |
| 16 MiB, 1 bundle | legacy | 0 | 2,944,770 | 2,944,770 | 3,522,560 | 272 |
| 1 MiB, 1 bundle | codec 2 | 42,613,662 | 987,775 | 43,601,437 | 44,720,128 | 500 |
| 1 MiB, 1 bundle | legacy | 69,504,064 | 1,458,298 | 70,962,362 | 71,802,880 | 380 |
| 4 MiB shared, 4 bundles | codec 2 | 170,454,648 | 3,951,100 | 174,405,748 | 178,880,512 | 2000 |
| 4 MiB shared, 4 bundles | legacy | 278,016,256 | 5,833,192 | 283,849,448 | 287,211,520 | 1520 |
| whole base every revision | codec 2 | 153,331,291 | 0 | 153,331,291 | 155,639,808 | 1088 |

A cold base replaced by an identical one, three repeats: legacy writes 41,251,081 B in 3 files
(32.4 [32.1–32.9] ms), front-coded 14,287,450 B in 4 files (15.2 [14.7–20.3] ms) — **0.35× the
bytes**. Where compaction runs, front-coded writes 0.61× the logical bytes legacy does (0.62× by
`write_bytes`; the 1 MiB run and its four-bundle copy), because every rebuilt base is a third the
size; at 16 MiB, with no compaction, the deltas alone differ little (0.96×, 0.97×).

**Replacing the whole base at every revision** writes 153 MB of cold files (156 MB by
`write_bytes`): 54× the 16 MiB run's logical bytes and 45× its `write_bytes`, where the overlay
never compacted, and 3.5× the 1 MiB run, which compacted 47 times. The 16 MiB figure is the one
that carries the decision, because 16 MiB is the budget the edge ships with, and item 1's edge
writes point the same way (17× for one update). The 1 MiB margin is the less certain: under
production's shard caps a compaction rewrites more of the cold base than here, so that gap could
be narrower. Either way it settles whole-base replacement as the default, and settles retiring
overlays with it, since a retired overlay is a base rewrite at every revision.

**Limits.** `/proc/self/io` counts the process's file data, rounded to pages: the filesystem's
journal writes, which two `fsync`s a file make real, happen in kernel threads and aren't in it,
and front-coded writes a third more files. Only cold shards are written — no hot shards, heads or
`overrides.bin`. The simulation caps shards at 16,384 hot and 65,536 cold keys with even hash
tiering, where production allows a million and tiers by policy; it never split or merged a shard,
which, under those caps, says nothing about fixed partitions. So front-coded against legacy on the
device, and exact against slot-only at 4 MiB a bundle where exact overlays compact twice as often,
are open.

## Item 3 — cold-probe CPU on the supported gateway

The UniFi gateway has four Cortex-A73 cores and an internal NVMe SSD. On this device,
front coding added about 5 µs of thread CPU to an end-to-end cold hit in all three layouts.
End-to-end misses cost less than 2 µs of CPU at the median with either format because the
resident filter can answer a miss without reading a page.

Each cell gives the median [min–max] of round means, in **µs per probe**. Warm decode used
15 rounds over preselected in-memory pages. Each cold case used eight accepted rounds.
The forced-read path bypassed the filter. The end-to-end path included hashing, shard selection,
the overlay and filter, and (for front-coded positives) the production separator directory and
page reader. Legacy positives used the reconstructed hash-page reader. CPU uses the thread clock.
Wall time includes storage waits.

| Keys / shards | Measurement | Legacy hit | Front-coded hit | Legacy miss | Front-coded miss |
|---|---|---:|---:|---:|---:|
| 1.09M / 1 | Warm decode CPU | 1.66 [1.64–2.14] | 5.11 [5.08–5.77] | 1.68 [1.67–1.71] | 4.96 [4.95–5.03] |
| 1.09M / 1 | Forced-read CPU | 15.38 [15.11–15.76] | 20.14 [19.83–21.17] | 15.29 [15.04–15.99] | 20.04 [19.94–21.37] |
| 1.09M / 1 | End-to-end CPU | 15.59 [15.49–15.91] | 20.59 [20.34–21.42] | 1.44 [1.36–1.54] | 1.53 [1.48–1.58] |
| 1.09M / 1 | End-to-end wall | 75.77 [75.26–77.22] | 80.99 [80.45–84.43] | 2.52 [2.46–2.65] | 2.60 [2.55–2.72] |
| 1.09M / 16 | Warm decode CPU | 1.69 [1.68–1.72] | 4.90 [4.88–5.02] | 1.72 [1.71–1.79] | 4.86 [4.84–4.95] |
| 1.09M / 16 | Forced-read CPU | 15.62 [15.38–17.15] | 20.22 [19.83–20.91] | 15.63 [15.21–16.12] | 20.16 [19.82–20.98] |
| 1.09M / 16 | End-to-end CPU | 16.14 [15.82–19.88] | 21.46 [20.17–23.98] | 0.74 [0.70–0.86] | 0.74 [0.67–0.77] |
| 1.09M / 16 | End-to-end wall | 77.46 [76.17–82.43] | 82.73 [81.82–86.52] | 0.71 [0.67–0.84] | 0.71 [0.64–0.74] |
| 282k / 1 | Warm decode CPU | 1.63 [1.62–1.64] | 4.85 [4.81–4.89] | 1.64 [1.63–1.67] | 4.75 [4.73–4.77] |
| 282k / 1 | Forced-read CPU | 16.16 [15.76–17.10] | 21.42 [20.44–22.48] | 16.54 [16.01–17.37] | 20.97 [20.64–22.32] |
| 282k / 1 | End-to-end CPU | 18.68 [16.62–19.56] | 23.79 [21.25–24.69] | 0.94 [0.86–1.13] | 0.92 [0.79–1.05] |
| 282k / 1 | End-to-end wall | 80.96 [77.76–90.10] | 85.95 [82.87–87.68] | 0.82 [0.73–0.99] | 0.78 [0.69–0.91] |

The cold rounds used 72 hits / 72 misses per round for the large single shard, 91 / 91 for
sixteen shards, and 22 / 20 for the small shard. The probe evicted its own synced files before
each round and required zero resident pages. Target pages within each file were at least
33 × 4 KiB apart, beyond the filesystem device's 128 KiB readahead. Each layout accepted
64 cold rounds and rejected zero across both formats, paths and query classes. These measurements
control the OS page cache. The SSD controller's internal cache state is unknown.

To reproduce, run only `arm-cold-probe keys_scale1.txt keys_old.txt <fresh NVMe directory>
--inpage-rounds 15 --cold-rounds 8` with util-linux `fincore` on PATH. Build and input hashes,
storage, frequency, memory and load are in the [gateway metadata](results/2026-12-06-unifi/machine_arm.txt).
The [raw samples](results/2026-12-06-unifi/arm_cold_probe.json) also include forced-read wall time.
The earlier hosted arm64 run remains in the [hosted summary](results/summary.md).

## Item 4 — IP range deltas, JSON lines against binary

Fifteen rounds, the first decoder rotating each round. The JSON side is the retired codec in
`delta::candidate`; the binary side is codec 2 as #69 shipped it. Both go through the production
path, `read_range_input` with a `DeltaRef` listing and an `Allowance`.

| case | ops | shards | wire, JSON → binary | allocations, JSON → binary | decode ms, JSON → binary | speed-up |
|---|---:|---:|---|---|---|---:|
| control v4 | 4100 | 1 | 36,242 → 22,792 (0.63×) | 16,412 → 8 | 2.396 [2.387–2.479] → 0.196 [0.194–0.216] | 12.2× |
| control v6 | 4100 | 1 | 34,233 → 22,989 (0.67×) | 16,412 → 8 | 2.691 [2.684–2.722] → 0.297 [0.294–0.307] | 9.1× |
| HaGeZi TIF v4 | 8001 | 200 | 101,205 → 51,555 (0.51×) | 34,006 → 1,202 | 6.315 [6.285–6.402] → 1.869 [1.851–1.889] | 3.4× |
| RIR US v4 | 531 | 64 | 15,230 → 8,457 (0.56×) | 2,766 → 386 | 0.790 [0.767–0.809] → 0.430 [0.429–0.442] | 1.8× |
| RIR US v6 | 198 | 1 | 1,507 → 1,224 (0.81×) | 804 → 8 | 0.135 [0.134–0.149] → 0.020 [0.019–0.021] | 6.9× |

Codec 2 takes 0.51–0.81× the wire, decodes 1.8–12.2× faster (2.0–14.4× on arm64), and makes 6–8
allocations a shard where JSON made 4.0–5.2 an operation. The two listed paths peak at about the
same live bytes, because the `DeltaRef` sizes both op tables up front; read without one, JSON
peaked at about 642 KB on the controls. **Settled**, as #69 had it.

## Item 5 — rich-rule cost

Fifteen rounds. `charged` is what `RichSegment` charges against the budget, which is what the edge
checks.

| fixture | rich rules | rich.json B | charged B | ratio | parse wall ms | peak live alloc B | allocations |
|---|---:|---:|---:|---:|---|---:|---:|
| `adguard_dns_filter` | 0 | 47 | 0 | — | — | 0 | 0 |
| 10k custom, shared, PSL entities | 1,285 | 2,191,675 | 13,165,376 | 6.01× | 22.23 [21.72–22.52] | 10,977,815 | 188,367 |
| 10k custom, shared, no entities | 1,285 | 143,488 | 668,992 | 4.66× | 1.00 [0.98–1.01] | 1,325,477 | 4,476 |
| 10k custom, unique, PSL entities | 3,037 | 2,426,514 | 14,679,104 | 6.05× | 24.64 [23.87–24.86] | 12,974,950 | 208,517 |
| 10k custom, unique, no entities | 3,037 | 325,767 | 1,930,432 | 5.93× | 2.87 [2.83–2.90] | 3,105,364 | 21,122 |

Parse as a share of an activation's scheduler CPU, five repeats. It is an estimate set from two
measurements, not a breakdown of one activation: the numerator parses and drops the segment in a
loop of its own, and the denominator is an activation of that bundle alone:

| fixture | delta update | base replacement |
|---|---:|---:|
| AdGuard filter + 1 rich rule | 0.019% | 0.008% |
| 10k custom, shared, no entities | 14.7% | 11.2% |
| 10k custom, unique, no entities | 30.2% | 25.1% |
| 10k custom, shared, PSL entities | **60.6%** | **58.4%** |
| 10k custom, unique, PSL entities | **62.2%** | **58.5%** |

**The RAM half fails, everywhere it can.** Every modifier-heavy fixture charges 4.7–6.1× its
`rich.json` bytes against the rule's 2×. Even one rich rule charges 5.39× (496 B for 92 B), which
is the per-rule structure, not anything the wire could fix; the parse also peaks at 1.6–2.0× what
it ends up charging on the no-entity fixtures.

**The CPU half fails for lists with PSL entities, as an estimate.** The rule is on the parse's
CPU, which no run measured inside an activation. The parse alone takes 22–25 ms of wall time in
the parse-only harness above, on fixtures two rules smaller than the activation's, and its
tick-based CPU reads 20 and 30 ms. Either is far past 5% of any activation measured here: 44–51 ms
of scheduler CPU for the bundle alone, 44–149 ms of net CPU in item 1. The table's 58–62% (55–62% on arm64) is parse
plus drop, 26–30 ms of scheduler CPU, against the bundle-alone activation; this campaign can't
separate the drop from the parse.

**For the lists without entities it is near the line.** The table's 11–30% (10–34% on arm64) sets
parse plus drop against a standalone 10k-rule bundle whose whole activation is 7–12 ms. Against
item 1's 44–149 ms, the parse alone (1.0 ms with shared rules, 2.9 ms with unique ones) is
0.7–2.3% and 1.9–6.6%: around the 5% line rather than far past it. The unique rules' 2.9 ms is
past it beside the three deltas of 44–55 ms (6.6%, 5.5%, 5.2%) and under it beside the 69 ms delta
and the 149 ms base replacement; the shared rules' 1.0 ms is under it beside all of them. Those set wall time from one harness against CPU from another, so they place
these lists near the line, not on one side of it.

**Where the cost lies is a hypothesis.** The RAM half is the in-memory structure by construction:
one rule charges 5.39× its JSON. The CPU figures time JSON deserialization together with building
rules and entity tries, and the PSL-entity fixtures carry 7–15 times the JSON of the others, so
they don't separate the wire's cost from the structure's. The working hypothesis is that
`RichRule`'s layout and the entity tries dominate, which is #67; a binary `rich` format waits until
#67 shows whether the in-memory fix alone brings these under the rule.

## Item 6 — `overrides.bin`, batches and the revert

| bundle | keys | `overrides.bin` B | layer RAM B | override keys | pattern cost B |
|---|---:|---:|---:|---:|---:|
| `adguard_dns_filter` | 198,863 | 663,974 | 747,256 | 11 | 2,653,906 |
| HaGeZi + AdGuard exceptions | 282,361 | 663,974 | 747,256 | 11 | 2,653,906 |
| HaGeZi + 10k custom | 292,351 | 72,125 | 77,968 | 2,000 | 0 |
| 10k custom (each shape) | 10,000 | 72,125 | 77,968 | 2,000 | 0 |

A realistic block bundle's layer is 78 KB to 747 KB resident; every measured transition held
1,494,554 B of layer with both heads' parts attached.

| case | mode | budget MiB | batches | reverting ms | attempt + revert ms |
|---|---|---:|---:|---|---|
| AdGuard | delta | 192 | 19 | 99 [97–105] | 151 [151–169] |
| AdGuard | delta | 384 | 19 | 102 [100–121] | 153 [152–187] |
| AdGuard | base | 24 | 4 | 80 [79–91] | 254 [237–304] |
| AdGuard | base | 384 | 5 | 70 [70–72] | 237 [234–288] |
| HaGeZi + AdGuard exc | delta | 192 | 36 | 85 [83–95] | 187 [185–220] |
| HaGeZi + AdGuard exc | delta | 384 | 36 | 87 [84–91] | 187 [185–237] |
| HaGeZi + AdGuard exc | base | 64 | 7 | 58 [56–63] | 269 [253–291] |
| HaGeZi + AdGuard exc | base | 384 | 35 | 87 [81–107] | 305 [300–341] |

**The revert** — from the failure to O published again — takes 58–102 ms (medians; 45–84 ms on
arm64), from a store the attempt had just written, so warm in the page cache: a best case, not a
cold disk. The whole attempt, its failure and its revert take 151–305 ms (134–286 ms on arm64).
The in-process check, a separate run, confirms each revert republished its batches and fetched no
old blob in all eight cases. Its padding differs, though: its HaGeZi base replacement at 384 MiB
planned 7 batches, not the 35 above.

**Per-batch peaks.** The largest batch peaks 2,920,456 B above the plan's start in seven cases and
3,020,680 B in the AdGuard base replacement at 24 MiB, whatever the bundle, mode or budget. A step
the padded cases share sets it, not the update, so it doesn't say what a batch costs on a real
config.

**The batch counts don't describe the planner on a real config.** Every case fills its budget
with companion bundles to force several batches, and `BATCH_RESERVE` is 2% of the budget: 8 MB at
384 MiB against 0.5–4.0 MB on the others. So the 384 MiB cases have *less* room to join a
step into a batch, and the 35 batches against 7 for the HaGeZi base replacement are that padding.
No unpadded large-budget case ran, so how many batches a real config takes there isn't measured.

## Item 7 — the `status.activations` counts

| | routine boot | injected-fault boot |
|---|---|---|
| modes | `one_batch` 4, `several` 3 | `one_batch` 1, `several` 1, `degraded` 1, `refused` 1 |
| batches per activation | 1: 4, 3–4: 2, 17+: 1 | 1: 1, 2: 1 |
| taints | `global_field` 2, `upstream` 2, `bundle_class` 1, `profile_field` 1 | `profile_field` 2, `global_field` 1, `upstream` 1 |
| reverts | none | 1 completed, 145 ms `reverting` |
| resumes, `recovery_unavailable` | 0, 0 | 0, 0 |
| `activation_unstaged` | none | `headroom` 1 |

The counters that fired report, and `by_mode.several` is populated — the counter #69 made
reachable. `by_mode.staged`, the `answer_rule`, `pattern_budget` and `closure` taints, failed
reverts, resumes, `recovery_unavailable` and `activation_unstaged` other than `headroom` never
fired, so their plumbing isn't tested here. Both boots are scripts that set off one taint of each kind they show, so the counts say the
plumbing works, not which taints a real fleet hits. §9 item 3's question — which to narrow — needs
deployed edges. (The script's step meant for `answer_rule` lands as `bundle_class`: an answer rule
needs an allow change beside it.)

## What would settle the rest

For #29, the measurements the method above couldn't make:

- **Item 1 is closed.** No uncontended machine is available, so it was decided on the figures
  above, as upper bounds: the absolute costs are small against the budget and the update rate,
  and a regression against `d309166` of a size these runners can't resolve wouldn't change any
  decision.
- **`BATCH_RESERVE` (#88).** Read the edge's peak from a cgroup v2 `memory.peak`, each case in a
  process of its own and with and without query load, and set it against the joining-step reserve
  the planner actually applies. (`heap_verify` ran its six cases in one process, so allocator
  retention carried over between them.)
- **Physical writes.** Count block-device writes, journal included (a loopback ext4 image and its
  `/sys/block` statistics on a runner, `nvme smart-log` on hardware); write hot shards, heads and
  `overrides.bin` too; use production's shard caps and tiering; replay at least 60 days so the
  16 MiB budget and the 30-day backstop both come into play. Compare front-coded with legacy, and
  exact with slot-only at 4 MiB a bundle. Fixed partitions get their answer from that run.
- **Rich-rule CPU in context.** Change `rich.json` inside a realistic activation and compare it with
  the same activation unchanged on the same build, the segment's drop outside the timer.
- **The revert from a cold store**, and batch counts and per-batch peaks on unpadded configs at 64,
  128 and 384 MiB.
- **Item 7: a scripted boot that fires the counters that never did** (an `answer_rule` taint needs
  an allow change beside it). Counts from deployed edges are closed: Picket won't have any.

**Harness defects to fix before the next campaign.** The gateway run above fixes the hosted cold probe's
tick clock and residency checks. The remaining findings from the hosted campaign follow.

- Scheduler CPU misses a thread that exits mid-window, and silently skips one whose `sched` file
  it can't read (item 1, *CPU to the millisecond*): a sweep should fail when its thread set
  changes or a read fails.
- `heap_verify` plans with default inputs (item 1, `BATCH_RESERVE`). Its per-batch peaks can also
  land in the next batch when a sample races a batch boundary; only whole-run peaks are quoted
  here.
- `heap_verify` can stop capturing before the publisher's last callback runs, and its sampler can
  return its peak before that callback's observation lands. A callback that never lands fails the
  run's count check, but one that lands late can pass the check and still be missing from the
  peak, so a passing run doesn't rule out a low in-process peak (item 1, `BATCH_RESERVE`).
  Synchronize the sampler with the callback.
- The revert check counts fetches of old blobs and of the old target head, not of old companion
  heads, so "no old blob fetched" covers blobs only.
- The rich-rule share falls back to wall time when a scheduler figure is missing. Not here: none
  was.
- `compaction-ssd` deletes and recreates two fixed directory names under the directory it is
  given, whatever they held, and `arm-cold-probe` overwrites fixed page-file names under its own. Both runners now hand it a directory inside their own per-run scratch,
  so that can't reach anything else; run on its own, it still can.

`run_campaign.sh` now runs the cold probe on aarch64 and records `lscpu`, and its binary check
fails closed. `run_unifi_arm.sh`, for the gateway run, predates those fixes: it skips the
companion variants and the in-process checks, names its files apart from what `summarise.py`
reads. The gateway item 3 run invoked the probe directly. The harness changes the rest would need are new work, not fixes to this run.
