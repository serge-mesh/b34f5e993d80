# 0008: One baseline schema per database, refused instead of migrated

Issue: none (rework scope: "collapse the DB migrations into one baseline schema").

## Context

`core.db` and `metrics.db` were built by a list of migration steps in `db/migrate.rs` (seven for
`core.db`, two for `metrics.db`). `run` copied both files to `pre-migration/`, checked the free
space for the copies, applied any missing steps, and refused only a file newer than the binary.
Each step had tests that replayed it over the previous one. There are no existing installs
(README, Compatibility), so the steps only ever ran on development data directories, and reading
the schema meant reading every step in order.

## Options

1. Keep the steps.
2. One baseline per file, plus a step mechanism kept for later releases.
3. One baseline per file and an exact version check: a file of any other version is refused.

## Decision

Option 3. A mechanism without a step to run is untested code. When there are real installs, a
change that must keep their data can add what it needs then.

- `db/schema.rs` holds one `Schema { name, version, sql }` per file: `CORE` (version 8) and
  `METRICS` (version 3). Each SQL text is the schema the old steps produced, table for table and
  index for index (compared with SQLite's own description of a migrated file before the steps
  were deleted). The versions are above every old step's number, so a data directory written by
  a build with migrations is refused, not misread.
- `init` creates each file whole in one transaction, and `create` refuses a file that already
  holds a schema.
- `run` checks `PRAGMA user_version` of both files before opening them (`check_databases`). A
  file of another version, older or newer, exits 78 naming the file, the version found and the
  version this binary reads, and is left as it was. A missing `core.db` exits 78. A missing
  `metrics.db` is created empty, as before (it only holds chart data).
- `db/migrate.rs`, its step tests, the `pre-migration/` directory and its free-space check are
  gone. The schema tests check what `create` makes: every table is `STRICT`, the table lists of
  both files, the version, and that a second `create` is refused.

## Consequences

- A schema change edits `CORE_SQL` or `METRICS_SQL` and bumps the version. A data directory
  from before it is refused; it is replaced by `picket-core init` and a configuration export
  restored into it (`PUT config/export`). (Since decision record 0240 there is no configuration
  export to restore until #82's portable configuration lands; an instance backup restores only into
  a release of its own schema version.)
- Log partitions keep their own schema and were already never migrated; unchanged.
