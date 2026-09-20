# Supplemental SQL migrations

`drizzle-kit push` diffs `shared/schema.ts` only — it never executes the files in
this directory. `tools/apply-sql-migrations.cjs` does, on every deployment path,
recording each file's sha256 in a `schema_migrations` ledger so a re-run is cheap.
`0000_*` is drizzle's baseline dump and is skipped.

Two rules, both enforced by `tests/migration-index-concurrency.test.ts`.

## An index on a table the file did not create is built CONCURRENTLY

A plain `CREATE INDEX` takes a SHARE lock: reads continue, **every write blocks**
until the build finishes. The tables on a SIEM that most need indexes are the ones
under continuous write load, so an upgrade that builds one that way is an upgrade
that stops recording — for as long as the build takes, which for a trigram GIN on
`alerts.description` is not seconds.

Indexing a table the same file `CREATE TABLE`s is fine and stays plain: nothing
else can be writing to it yet, and the file keeps its all-or-nothing semantics.

The same goes for **dropping** one, and the lock is worse: a plain `DROP INDEX`
takes ACCESS EXCLUSIVE, so reads wait as well as writes, and a drop parked behind
one long-running SELECT queues every INSERT on that table behind itself for as
long as that read lasts. `DROP INDEX CONCURRENTLY IF EXISTS` — see `0033`, which
removes the four prefix-redundant indexes the 2.1313.0 audit found — is
independently re-runnable, which the next rule requires.

## A file containing CONCURRENTLY is applied statement-by-statement

`CREATE INDEX CONCURRENTLY` refuses to run inside a transaction block, and a
multi-statement query is one. The applier splits such files and runs each
statement in autocommit — so **every statement in a file that uses CONCURRENTLY
must be independently re-runnable** (`IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`,
a `DO` block that checks before it acts). The file is recorded as applied only
after all of it succeeds, so a partial apply re-runs from the top.

The splitter is a simple `;`-at-end-of-line scanner: it cannot see inside
dollar-quoted bodies, so a file may not mix `$$` with `CONCURRENTLY`. The applier
refuses that combination rather than mis-splitting it.

## Why the applier drops an invalid index before rebuilding

`CREATE INDEX CONCURRENTLY` does not roll back. When it fails — a cancelled
deploy, a lock timeout, a duplicate key, a full disk — the index stays behind with
`pg_index.indisvalid = false`, and re-running the identical `IF NOT EXISTS`
statement answers `relation already exists, skipping` and leaves it invalid.
Verified against PostgreSQL 16, not quoted from the manual.

Left alone, that means every later migration run reports success while the planner
ignores the index and the query it was built for is back to a sequential scan,
with nothing anywhere to say so. So the applier drops an invalid index of that
name first, and checks the rebuilt index came out valid before recording the file.

`indisvalid = false` is also how an in-progress build looks, so the sweep checks
`pg_locks` and refuses to drop an index another session is still building.

## Checking an install by hand

```sql
SELECT c.relname, n.nspname
  FROM pg_class c
  JOIN pg_index i ON i.indexrelid = c.oid
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE NOT i.indisvalid;
```

Any row is an index the planner will not use. Re-run `npm run db:migrate` — the
applier now clears and rebuilds it.
