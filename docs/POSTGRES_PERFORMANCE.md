# PostgreSQL — Index Hygiene and Performance

PostgreSQL is ExSIEM's **metadata store and warm tier**: all entities (offenses,
alerts, cases, rules, users, IOCs) plus a short raw-log window (default ~7 days)
before ClickHouse takes over as the raw store. `security_logs` is the 500k-EPS
ingest target, which makes it the one table where index count is a *throughput*
decision, not just a storage one.

## The structural problem: two declaration sites

Indexes are declared in **two places that don't know about each other**:

| Site | Applied by | Style |
| --- | --- | --- |
| `shared/schema.ts` | `npm run db:push` (Drizzle) | `index("name").on(cols)` |
| `server/dbOptimize.ts` | every server boot | `CREATE INDEX CONCURRENTLY IF NOT EXISTS` |

Both use "if not exists" semantics, so a duplicate never *errors* — it just
silently costs an extra index update on every insert, forever. That is exactly how
the redundancies below accumulated, and why the fix is a **ratchet**, not a
one-time cleanup.

```bash
DATABASE_URL=postgresql://…  npm run verify:pg-indexes
```

`tools/pg-index-audit.mjs` re-derives everything from `pg_index` — nothing is
hand-maintained — and exits non-zero when a new redundancy appears.

### Unindexed foreign keys

PostgreSQL does **not** index a foreign key automatically. Every `DELETE` (or key
`UPDATE`) of a **parent** row must then prove no child references it — a full scan
of the child table, per FK, per parent row.

`correlation_rules.created_by → users` was the expensive one: the child is 74 MB /
76,734 rows and grows with every tenant (`seedOutOfBoxRules` tops each one up), so
deleting a user — tenant offboarding, the cleanup tools — ran a **Parallel Seq Scan
of 9,413 buffers taking 60.6 ms on 4 workers**, getting linearly worse over time.

Indexes are a write cost too, so each addition was measured rather than assumed. On
a same-shape 76k-row clone:

| | FK check | `last_triggered` UPDATE |
| --- | --- | --- |
| no `created_by` index | 7.02 ms | 0.516 ms/row |
| with `created_by` index | **0.16 ms** | **0.383 ms/row** |

The hot write path did **not** regress — `created_by` never changes, so the
realtime pipeline's `last_triggered`/`trigger_count` bumps stay **HOT** (heap-only)
updates that skip index maintenance entirely. On the real table the FK check went
from 9,413 buffers / 60.6 ms to **2 buffers / 0.007 ms**.

Also indexed: the three `attack_path_edges` FKs, all `ON DELETE CASCADE` — a
cascade *must* locate its children, so the scan is on the delete path itself, and
the causality engine expires attack paths continuously.

**Deliberately not indexed** (the audit reports them as accepted, with reasons):
`alerts.{assigned_to, escalated_to, source_rule_id}` — `alerts` is written on every
detection, so three more indexes there is a permanent ingest cost paid for
user/rule deletions that are rare and already bounded by retention; and
`soar_playbooks.{created_by, last_modified_by}` — a 1 MB table where the scan is
cheaper than the index.

### Three detectors

1. **Exact duplicates** — same table, same key columns, same **access method**,
   same predicate/expressions. Sort *direction* is deliberately ignored, because
   a btree is scanned backward at no cost (see below).
2. **Prefix redundancy** — `(a)` is redundant when `(a, b)` exists with the same
   access method and predicate.
3. **Unindexed foreign keys** — single-column FKs whose child table has no index
   leading with that column (see above). Multi-column FKs are excluded: they need
   an index leading with the same columns in the same order, which is a judgement
   rather than a mechanical finding.

> **The access method is part of both keys on purpose.** `ioc_entries` carries a
> **btree** and a **GIN/trgm** index on the same `value` column. A column-only
> comparison calls them duplicates; they are nothing of the sort — the btree
> serves the live IOC matcher's exact lookups, the GIN serves substring search.
> Dropping either would cost real detection capability. This was a false positive
> in the first pass of the audit and is why the grouping includes `amname`.

## What was found and fixed (measured on a live 627k-row database)

`security_logs` carried **31 indexes — 649 MB of indexes against 568 MB of heap**,
i.e. more index than data, on the hottest write path in the product.

| Index | Verdict | Size |
| --- | --- | --- |
| `idx_security_logs_tenant_timestamp` `(tenant_id, timestamp)` | duplicate of `idx_security_logs_tenant_ts` `(tenant_id, timestamp DESC)` | 11 MB |
| `idx_security_logs_source_ip` `(source_ip)` | strict prefix of `(source_ip, category, timestamp)` | 10 MB |
| `idx_soar_executions_status` | orphan — byte-identical to `idx_soar_exec_status`, declared nowhere in code | — |
| `idx_soar_playbooks_tenant_enabled` | orphan — byte-identical to `idx_soar_playbooks_tenant` | — |

**Why ASC/DESC are interchangeable here.** With the leading column pinned by
equality (`tenant_id = ?`), a btree on `(tenant_id, timestamp DESC)` serves
`ORDER BY timestamp ASC` by scanning backward. `EXPLAIN` confirms it literally:

```
Q3: tenant + ASC order
  ->  Index Scan Backward using idx_security_logs_tenant_ts on security_logs
        Index Cond: ((tenant_id)::text = 'default'::text)
```

**Reads after the drop** — no regression, and one improvement:

| Query | Plan after drop | Time |
| --- | --- | --- |
| tenant + newest-first, LIMIT 50 | `Index Scan using idx_security_logs_tenant_ts` | 16.8 ms |
| bare `source_ip = ?` count | **`Index Only Scan`** using `..._source_ip_category_ts` | 0.77 ms |

The `source_ip` lookup got *faster* — the 3-column index covers the query, so it
became an index-only scan.

### Write throughput

A first attempt measured the real table by inserting and deleting in a loop; the
numbers degraded monotonically (2882 → 2124 → 1899 rows/s) because the benchmark's
own dead tuples and autovacuum churn dominated the signal. **That measurement was
discarded** rather than reported.

The controlled version isolates the variable: two identical scratch tables
differing *only* by the two removed indexes, three interleaved trials each so
drift affects both equally.

| Configuration | Median | Throughput |
| --- | --- | --- |
| 4 indexes (incl. the 2 redundant) | 1788 ms / 50k rows | 27,959 rows/s |
| 2 indexes (redundant removed) | 1416 ms / 50k rows | **35,309 rows/s** |

**26.3% faster inserts**, and every "without" trial beat its paired "with" trial
(`with=[1618,1788,2094]`, `without=[1093,1416,1599]`).

> Read that number for what it is: it isolates *those two indexes* on a 4-index
> table, where removing 2 halves the index maintenance. On the production table
> the same two are 2 of 31, so the marginal gain is proportionally smaller. The
> controlled experiment proves the *direction and mechanism*; it is not a claim
> that production ingest jumps 26%.

## Current configuration (this deployment)

```
shared_buffers        128 MB      effective_cache_size  8 GB
work_mem              64 MB       maintenance_work_mem  64 MB
random_page_cost      1.2         max_connections       300
default_statistics_target 200     jit                   on
synchronous_commit    on          wal_compression       off
```

`random_page_cost = 1.2` is correct for SSD/NVMe. `synchronous_commit` is
deliberately **on** database-wide, because losing a committed alert, audit or
lockout row on a crash is not an acceptable trade for ingest speed.

That scoping was described here before it was true: `db.ts` set
`synchronous_commit=off` on all three pools, so the alerts, audit and lockout
writes this paragraph promised to protect were exposed anyway. It is now
enforced, and asserted per-connection (`-c synchronous_commit=on`) rather than
inherited, so a `postgresql.conf` that sets it off cannot silently revoke it.

The COPY ingest pool is durable by default too: scoping alone was not enough, as
2 of 4 hard-kill soaks still lost ~380 acknowledged events depending only on
whether the crash landed just after a successful COPY commit. Sites that want
the throughput back set `INGEST_FAST_COMMIT=true`, which relaxes the log COPY
pool alone — measured at ~7.6% ingest throughput, against a loss window of
roughly half a second of logs on an unclean stop.

## What to do next

**1. `wal_compression` — DONE, but not for the reason first claimed.** ⚠️

An earlier revision of this document recommended `wal_compression` as a "direct
win for ingest". **Measurement disproved that**, and the correction is worth more
than the original advice.

`wal_compression` compresses **full-page images** — the copy of an entire page
WAL-logged on its *first modification after a checkpoint*. A bulk `INSERT`
allocates **new** pages, which carry no full-page image, so there is nothing to
compress. Measured on this schema (PG 16, `CHECKPOINT` before each run so FPIs are
genuinely paid, median of interleaved trials):

| Workload | WAL off | WAL zstd | Change |
| --- | --- | --- | --- |
| bulk `INSERT` 40k rows | 17.8 MB | 17.8 MB | **0.1% — no benefit** |
| `UPDATE` 40k rows | 30.3 MB | 13.7 MB | **55% less WAL** |

So it is genuinely valuable — on the **UPDATE-heavy** paths (offense/alert status
transitions, AI enrichment write-back, case updates, correlation-rule
`last_triggered` bumps), where WAL volume drives replication lag and PITR archive
size. It does approximately nothing for the append-only ingest path it was
originally credited to.

`scripts/pg-tune.sh` now sets it, version-aware: `zstd` on PG 15+, `on` (pglz) on
13/14, because the method names don't exist before 15 and an unknown value makes
the server **refuse to start** — a tuning script must never be able to do that.

**2. Raise `shared_buffers`.** 128 MB against an 8 GB `effective_cache_size` is
very low — the conventional starting point is ~25% of RAM. The hot table's indexes
alone are 730 MB, so almost nothing stays resident and the OS page cache is doing
work PostgreSQL could do better.

**3. Keep cutting `security_logs` indexes.** 29 remain. The audit only flags
*structural* redundancy; the bigger question is *unused* indexes, which needs
`pg_stat_user_indexes.idx_scan` accumulated over a representative period (stats are
reset by container restarts here, so this could not be measured). Candidates worth
checking first are the single-column btrees on low-cardinality columns —
`level`, `category`, `protocol`, `action` — which a bitmap scan rarely prefers over
the composite indexes that already lead with `tenant_id`.

**4. Consider BRIN over btree for time on the ingest table.** `idx_security_logs_ts_brin`
already exists at **88 kB** versus 11 MB for the btree equivalent. For append-only
time-series data BRIN is dramatically cheaper to maintain and adequate for range
scans; the btree is only needed where a *narrow* `LIMIT` must be satisfied without
a heap re-check.

**5. Partition `security_logs` by time.** It is already the largest table (1.2 GB
here, far larger in production) with a fixed warm-retention horizon. Native
declarative partitioning turns retention deletion into `DROP PARTITION` — an
instant metadata operation instead of a bulk `DELETE` that generates dead tuples
and vacuum pressure. `startPartitionScheduler` already exists in `dbOptimize`;
this is about making it the default for the warm tier.

**6. Add `pg_stat_statements` — DONE.** Without it, "which query is slow" is
guesswork — this audit had to reason from schema and `EXPLAIN` rather than from
measured top-N-by-total-time. `pg-tune.sh` now adds it to
`shared_preload_libraries` (postmaster-context, so it needs the restart the script
already performs) and `dbOptimize` creates the extension at boot.

One verified subtlety, because the intuitive guess is wrong: `CREATE EXTENSION
pg_stat_statements` **succeeds even when the module is not preloaded** — it is
only `SELECT`ing from the view that errors (`must be loaded via
shared_preload_libraries`). So creating it is harmless either way, but any consumer
must tolerate that error rather than treat "extension exists" as "data exists".

**7. Re-check the sub-1 MB prefix overlaps.** The audit found 38 more prefix
overlaps below the 1 MB reporting threshold. Individually trivial, but several sit
on write-path tables (`alerts`, `log_offense_mapping`, the hourly rollups) where
the cost is per-insert rather than per-byte.
