# 0240: Instance backup and restart-based recovery

Issue: #81 (split from #13, part (a)). Related: #82 (portable configuration export and import),
#18 (the restore-generation check this replaces), #5 (recovery workflows), #17 (test coverage).

## Context

One JSON document served two purposes: recovering an instance and moving its configuration. The
document (`config::export`) held the configuration, manual feed files in base64 chunks, alerts and
their evidence, feed scheduling and check history, and the change journal, up to 1 GiB. A restore
read it with a custom streaming parser, then replayed it into `core.db` inside the running
process. That needed:

- a restore generation (`RestoreGate`) that every piece of background work took when it started
  and checked before it committed;
- refusing log batches while the restore emptied the partitions afterwards (`logs_pending`);
- holds on the heads each edge ran until the restored feeds had rebuilt (`restore_holds`);
- the applied version of each manual file replayed before its saved one (`restore_applied`);
- UI events flushed before a `restore` event, and generation-matching in every tab.

Feeds now live in segment files (decision records 0003 and 0060), so the JSON document no longer
held the state it had to rebuild. The feed stores were rebuilt from downloads, and bundles from
the rebuilt feeds, with holds keeping edges on their old policy meanwhile.

## Decision

Back up the instance physically, and recover it by restarting the process rather than replacing
its state while the process runs. Portable configuration is #82's.

### What a backup holds

A backup is one file, `picket-backup-<instance>-<time>.tar.zst`: a tar stream compressed as one
zstd frame with its content checksum. Compression is pure Rust (`ruzstd`), because the
dependency policy allows no C code beyond aws-lc-rs and SQLite. The stream holds:

| Entry | What |
|---|---|
| `manifest.json` | First, so a wrong file is refused before anything is unpacked. It names the format and its version, the release and `core.db` schema that wrote it, the instance (its marker's id, core's identity and LAN CA fingerprints), the number of entries and their total bytes, the size and BLAKE3 of every file but the bulk ones, and what the backup leaves out. |
| `data/core.db` | A consistent snapshot (`VACUUM INTO`). |
| `data/.picket-core-instance`, `data/secrets.key`, `data/identity/core.{key,crt}`, `data/lanca/ca.{key,crt}`, `data/lanca/web.{key,crt}` | The marker and the key material the recovery needs. |
| `data/blobs/<xx>/<blake3>[.gz]` | Every blob a `blobs` row names, in each form the store holds it. |
| `data/feeds/<dir>/<file>` | Every segment of an undamaged feed store, as `feed_segments` names it. |
| `data/bundles/<dir>/<file>` | Every file of an undamaged key set, as `bundle_store` names it. |

A backup leaves out the query logs, `metrics.db`, the browser lists (rebuilt at start), `tmp/`,
`staging/`, `recovery/` and `initial-password`. The snapshot holds empty the tables that follow
the logs or `metrics.db` (`recovery::backup::CLEARED`): progress through partitions by row id,
analysis waiting on records, transition windows, metric increments, `edge_events` and
`browser_lists`. The positions in the logs that kept rows hold are reset too
(`recovery::backup::RESET`): an alert's evidence backfill, and a running tier dry run, which starts
again. Kept, they would point into partitions that a recovered instance doesn't have, or into a
new partition with the same hour's name. A recovered instance starts with empty logs and
metrics, as a new instance does.

**Sensitive.** A backup holds `secrets.key` beside the secrets it opens, core's identity key and
the LAN CA's key. It is as sensitive as the data directory. Core never keeps a copy: the archive is
streamed to the admin as it is written, with `Cache-Control: no-store`, behind the UI's session.
Core doesn't encrypt it. Whoever stores it encrypts it at rest, as they would a copy of the data
directory (for example with `age`). Encryption by core with a passphrase can follow if it is
needed.

### Taking a backup while core runs

`VACUUM INTO` copies `core.db` as one read transaction sees it. Every other file the snapshot holds
is named by a row of that copy, and never changes once a committed row names it:

- a blob's name is its hash;
- a segment or key-set file is written whole and fsynced before the row that names it commits, and
  never written again (decision records 0003, 0060).

A hard link to each named file, taken after the copy, therefore has the bytes its row describes,
unless a later change has already removed the file. In that case the whole snapshot is taken again
(at most five times). The links cost no space until core removes the originals. The archive is
streamed from them, and they go when the download ends. The LAN CA's files are copied while the
rotation lock is held, and the web certificate's while its own lock is held.

So a backup doesn't stop core. Only one runs at a time, and it needs free space for its copy of
`core.db` and its write-ahead log plus a margin (`507` otherwise). A download that takes no data
for 60 s is ended. The offline `picket-core backup --output FILE` writes the same archive while
core is stopped. It refuses a data directory whose LAN CA files aren't the root `core.db` holds (a
core stopped during a LAN CA rotation, which its next start finishes).

### Recovery

1. **Receive.** `POST instance/recovery` (or `picket-core recover --archive FILE`, offline)
   streams the file into `recovery/uploads/`. The operation is written to `recovery/state.json`
   before the `202`, so a client that goes away afterwards abandons nothing. One whose upload
   ends early leaves nothing behind; one that loses the answer once the whole file arrived can't
   tell whether core took it, and reads `GET instance/recovery` (the UI does). The offline command validates the file where it is and
   records the operation once it is accepted or refused, so a stop halfway leaves nothing to
   resume.
2. **Validate** in the background, before anything changes:
   - the archive's bounds;
   - each entry: a ustar header of a regular file under a known path, not seen before. Any other
     header (a link, a directory, a PAX or GNU extension) is refused from the header, before any
     of its payload is read, and a feed file's gzip form unpacks to at most an entry's bound and
     what is left of the archive's (fuzzed: `fuzz/core` `backup_archive`);
   - the manifest's format and schema version;
   - free space for what it unpacks to;
   - every listed file against the manifest;
   - `core.db`: `integrity_check`, and its whole schema (tables, indexes, triggers, views)
     exactly this release's, read with `trusted_schema = OFF` and defensive mode;
   - every bulk file against the row that names it (size and BLAKE3; blobs by name, a feed
     file's gzip form by its text), with none missing and none extra;
   - the marker against the manifest;
   - the identity key against its certificate, and the fingerprint against the manifest;
   - the LAN CA key against its root, that root against the manifest and against `lanca_roots`
     (empty before an instance's first start);
   - each blob of a kind edges are served as its plain file;
   - every secret against `secrets.key`;
   - the configuration as this release loads it: every module a provider names in this build,
     and no dangling reference.

   A refused backup is `rejected` with the reason, and its files go. A stop during validation
   leaves the operation `validating`, and the next start validates it again.
3. **Restart.** An accepted backup makes core stop and, once its runtime has shut down (its tasks
   and blocking jobs end, for at most 10 s), execute itself again in place (`execve` of the same
   binary and arguments). No thread, task or open file of the old process survives, and
   the supervisor never sees core stop, so `Restart=on-failure` and Docker's `on-failure` policy
   need no change. If the exec fails, core exits 1 and the supervisor starts it.
4. **Install** at the next start, under the data directory's lock and before any database is
   opened (`recovery::at_start`). First, what stays local is written into the candidate's
   `core.db` (below), with a new dataset id. A current `core.db` that can't be read carries
   nothing: the recovery may be the remedy for it. Then the current instance is parked under
   `recovery/previous/<op>`, and the candidate is moved into its place. Each move is a rename on
   the same file system, and each step is recorded in `state.json` before it starts, so an
   interrupted install finishes at the next start. Moving `core.db-wal` and `core.db-shm` with
   `core.db` keeps the old log from ever being applied to the new database. The marker stays in
   place, rewritten, so every start finds one.
5. **Confirm or roll back.** The first start that reaches its ports marks the recovery
   `completed`. Until then a change from the UI or an edge's request is refused (`503 starting`)
   and feed triggers take nothing from their SQS queues, so a rollback never undoes one that was
   acknowledged. A start that fails before it exits 1, never 78, so the supervisor starts core
   again. A start that finds an install it didn't confirm (a failure, or a stop first) swaps the
   parked instance back, keeping the failed one in `recovery/failed/<op>`, and marks the recovery
   `failed` with the reason. It rolls back once, so a candidate that can't start never makes core
   loop.

Startup cleanup empties `tmp/`, `staging/` and `recovery/work/` only. Uploads, candidates and parked
instances survive it, and orphaned ones go.

**Disk.** Peak use is the live instance, the upload, the unpacked candidate (up to the manifest's
declared bytes; refused up front without room), and, after the install, the parked instance,
with what earlier recoveries keep: a parked instance within its window, and the instance a
failed recovery placed (`recovery/failed/`, 7 days). The parked instance is kept for 7 days
after a completed recovery, or until the next recovery is confirmed: within its 7 days, an
earlier one's parked instance stays through that recovery's install and first start, so a
failed recovery doesn't remove it. Later refused uploads don't shorten that (the history keeps
its operation while it lasts).
Compression doesn't reduce any of this.

**Compatibility.** A release restores only backups of its own `core.db` schema version, as `run`
opens only that version. There is no conversion: core never migrates a database. Moving between
schema versions is #82's portable configuration.

### What stays local

What the instance being replaced knows better than the backup:

- **The admin password** (`ui_account`). Whoever recovers is signed in with it. Recovering onto a
  new instance (`init`, then recover) keeps the new instance's password; a `core.db` without an
  account keeps the backup's.
- **Browser sessions** live in memory only (decision record 0009), so none survives the restart.
- **The edges' own state**, for every edge that both have with the same id and key:
  - `edge_status`, `edge_keys` and `edge_boots`: what the edge last reported;
  - `edge_requests`: pending commands such as an Update, a flush, or a revoke of a temporary allow;
  - `temp_allows` and `edge_grants`.

  An edge doesn't rewind when core does, so a revoke made after the backup is still sent, and a
  grant the edge made is still known.

The backup brings back everything else: configuration, secrets (they open with its own
`secrets.key`), core's identity and the LAN CA (edges and devices keep trusting it), feeds with
their stores, bundles with their versions and key sets, verdicts, lookups, alerts and their
evidence, and the change journal.

### Edges after a recovery

Core can come back behind edges that ran newer policy, or got requests the backup doesn't have.

- All edge objects are content-addressed (configs, bundle heads, verdict-set heads, manifests), so
  a rewound core never names an edge's newer object with an older one's id. Requests compare by id
  only.
- Every `edge_named` row is named again at the recovery, with no activation: none shows when it
  was applied until the edge reports that version active again. The rollout state follows each
  edge's last report, as after any restart: an object is applied when the edge last reported
  running that id, and ids are content-addressed, so that is the recovered object.
- The edge reconnects after the restart and reports what it runs and holds (`have`), and core
  reconciles from that report as usual. An edge added after the backup isn't in the recovered
  configuration: its key waits as a pending edge. An edge deleted after the backup comes back.

The bundle versions edges run are in the backup, along with their key sets and the feed stores
they were built from. Nothing has to be rebuilt before a complete bundle can be published again.
That was the purpose of `restore_holds`. The parts of a backup are mutually consistent, so they
need no holds. A damaged store is rebuilt as after any crash.

### Manual files

A manual feed's saved file, its runs (applied or rejected) and its store come from the same
snapshot. A rejected save stays the saved file, and the applied version stays applied. Nothing is
replayed, so a rejected save never becomes active.

### UI

`GET identity` carries the dataset id (`dataset`, a new one at every recovery). A page sends it
with each change (`X-Picket-Dataset`). A change made from another dataset is refused with
`409 dataset_replaced`, so a stale tab can never overwrite the recovered state. The check comes
after the session's: a recovery ends every session, so such a tab is asked to sign in first, and
a request without a session learns nothing about the dataset. A page takes no input until it
knows its dataset (it is inert while `GET identity` hasn't answered, with Retry when it fails),
so no draft is made without one. Core still takes a change without the header: tools and scripts
use the UI API without a page. Pages also compare
the id each time their event socket opens. A tab that was offline during the recovery notices on
reconnect, and discards what it read. Drafts stay in their forms: saving one is refused until it is
made again.

The `restore` UI event, its generation matching and the ordered flush of coalesced events before
it are gone. A recovery restarts core, which ends every socket, and a reconnect re-reads
everything.

### What was removed

- `config::export` and its streaming parser, and `feeds::restore` (the feed side of the
  document);
- `GET`/`PUT config/export`;
- `RestoreGate` and the restore generation that background work checked. Lookups, DNSSEC and the
  cross-check, log analysis, evidence, retro-match, trial checks, the transition replay, metric
  outboxes and bundle builds all used it;
- the log writer's refusal while the logs were emptied, and the `503` to log batches meanwhile;
- `restore_holds`, `restore_pending` and `restore_applied` (`core.db` schema version 28);
- the `restore` UI event.

Until #82 lands, there is no way to import a configuration. Picket is pre-release, so that gap is
accepted.

## Options considered

- **Keep the live restore and add the stores to the document.** This keeps every generation check
  and the post-commit cleanup, and the document would still be a logical replay of tables that can
  hold millions of rows. Rejected.
- **An internal supervisor that rebuilds the runtime in-process.** Core's work runs on detached
  tasks and dedicated writer threads, and cancelling them doesn't prove they have stopped. Only a
  new process does. Rejected.
- **A pointer file naming the live instance directory.** This is an atomic switch, but every path
  in core assumes the data directory itself. Renames recorded as journal steps give the same
  all-or-nothing result at start. Rejected.
- **Offline-only backups.** This is simpler, but the admin would have to stop core. The rows of the
  snapshot name files that never change once named, so an online snapshot is consistent without
  stopping anything. Rejected.

## Measurements

A release build on a 16-core x86_64 VM, on a synthetic 3.8 GB instance: a 1.6 GB `core.db` of
compressible configuration history, and 2 GiB of incompressible blobs (512 files of 4 MiB).

| Step | Time | Peak memory (RSS) | Disk |
| --- | --- | --- | --- |
| Offline backup | 39 s | 41 MiB or less | a 2.2 GB archive; the 1.6 GB `core.db` snapshot while it runs |
| Offline validation | 26 s | 41 MiB or less | the 2.2 GB upload and a 3.8 GB candidate |

Compression is single-threaded, at about 100 MB/s of instance data. Memory doesn't grow with the
instance's bytes: files are streamed, and the bounds in `archive::Limits` hold the decoder's
window. The backup's list of files grows with their number (a few hundred bytes each): the rows
are counted first (each names at least one file), so the list stays within twice
`Limits::entries`, and every file (each form of a blob, and the listed files, the optional ones
as if there) is counted against `Limits::entries` before any is linked.
