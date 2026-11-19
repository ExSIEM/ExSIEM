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

### Seven detectors

1. **Exact duplicates** — same table, same key columns, same **access method**,
   same predicate/expressions. Sort *direction* is deliberately ignored, because
   a btree is scanned backward at no cost (see below).
2. **Prefix redundancy** — `(a)` is redundant when `(a, b)` exists with the same
   access method and predicate.
3. **Unindexed foreign keys** — single-column FKs whose child table has no index
   leading with that column (see above). Multi-column FKs are excluded: they need
   an index leading with the same columns in the same order, which is a judgement
   rather than a mechanical finding.
4. **Declared partial, live full** — an index the source declares with a `WHERE`
   clause that exists in the database without one. Intent is parsed from *both*
   declaration sites, never a hand-maintained list. Only this one direction is
   reported: an index whose live predicate merely *differs* from the declared one
   is a judgement call and stays out of the ratchet.
5. **Declared vs live key columns** — the same name-only matching that drops a
   predicate drops trailing key columns just as quietly, and that costs reads
   rather than writes. Read from *all three* sites that can create an index,
   including `migrations/0001_performance.sql`; declarations the conservative
   parser cannot read (expressions, operator classes) are counted and reported
   rather than guessed at.
6. **Drop/recreate churn** — an index that `dbOptimize` drops at boot *and* a
   declaration site re-creates. `db:push` runs the Drizzle declarations on every
   deploy, so such an index is rebuilt and destroyed forever.
7. **Coverage survival** (`--explain-coverage`) — for the whole batch of dropped
   indexes at once, does every one still have a surviving index that leads with
   the same columns? A pairwise check cannot answer this: in a chain
   `(a) ⊂ (a,b) ⊂ (a,b,c)`, dropping the middle one leaves `(a)` looking covered
   by an index that is itself going away.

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

### What each `security_logs` index costs on insert (2026-11-16)

After the parser and normaliser work of the same day, parsing plus normalising
a line costs about 30 µs of application CPU. Writing the row costs 83–108 µs
through the real COPY path (`createSecurityLogBatch`, 25,000-row batches,
one connection, stock PG 16 on the same 2-core box) — so the write is now the
largest per-event cost, and almost all of it is PostgreSQL maintaining indexes.

Measured on a scratch copy (`LIKE security_logs INCLUDING ALL`), loading the
same 100,000 realistic rows (sshd, web access, firewall key=value, JSON
application log, with their normalised payloads) by `INSERT … SELECT`, table
recreated for every trial, best of three:

| Indexes present | Load time | Over primary key alone |
| --- | --- | --- |
| all 23 | 6,146 ms | +5,560 ms |
| primary key only | 586 ms | — |
| + `gin (message gin_trgm_ops)` | 2,578 ms | +1,992 ms |
| + `gin (normalized_payload jsonb_path_ops)` | 1,061 ms | +475 ms |
| + `(tenant_id, source_ip, timestamp)` | 913 ms | +327 ms |
| + `(tenant_id, lower(source_ip), timestamp)` | 899 ms | +313 ms |
| + `(tenant_id, timestamp DESC)` | 802 ms | +216 ms |
| + `(source_ip, category, timestamp)` | 798 ms | +212 ms |
| + `(tenant_id, source, timestamp)` | 779 ms | +193 ms |
| + `(tenant_id, category, timestamp DESC)` | 779 ms | +193 ms |
| + `(tenant_id, level, timestamp)` | 760 ms | +174 ms |
| + `(ai_priority_score)` | 727 ms | +141 ms |
| + `(tenant_id, destination_ip, timestamp)` | 710 ms | +124 ms |
| + `(action)` | 694 ms | +108 ms |
| each of the other eleven (partial, BRIN, `iocs` GIN) | 546–637 ms | under +55 ms |

Read it for what it is: each row is that index *alone* beside the primary key,
on a table that starts empty, so the figures rank the indexes and do not add up
to the total (together they contend for cache and WAL). The trigram index on
`message` is about a third of all index maintenance by itself.

**Tuning the trigram index's pending list does not help — measured, not applied.**
Same data, primary key plus the trigram index only, the deferred cleanup
(`gin_clean_pending_list`) counted in the total, best of three:

| Setting | Insert + cleanup |
| --- | --- |
| default (pending list 4 MB) | 2,623 + 28 = 2,651 ms |
| `work_mem` 64 MB | 2,670 + 27 = 2,697 ms |
| pending list 16 MB, `work_mem` 64 MB | 2,561 + 27 = 2,588 ms |
| pending list 64 MB, `work_mem` 128 MB | 2,127 + 341 = 2,468 ms |
| `fastupdate = off` | 18,012 ms |

The best case is 7% on this one index, paid for with a larger unmerged list
that every free-text search must scan first. Not worth it. `fastupdate` must
stay on.

No index was changed by this measurement. The two source-address indexes that
look alike are both in use: the realtime threshold fetch filters on
`lower(source_ip)` and the raw-column index cannot serve that. Retiring one
would mean guaranteeing a single spelling of every stored address on every
ingest path first.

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

## `CREATE INDEX ... IF NOT EXISTS` compares names, not definitions

The two-declaration-site problem has a second failure mode, and it is quieter than
redundancy. `IF NOT EXISTS` matches on the index **name alone**. If a name already
exists, the statement is skipped with a notice — however different its definition.
It never errors, never warns, and nothing downstream can tell.

So when `shared/schema.ts` declares a name **without** a predicate and
`server/dbOptimize.ts` declares the same name **with** one, `db:push` wins the race
and the partial index is never built. On this database that had happened to
**seven** indexes:

| Index | Declared predicate | Live |
| --- | --- | --- |
| `security_logs.idx_security_logs_tenant_user_ts` | `WHERE "user" IS NOT NULL` | full, 19.8 MB |
| `correlation_rules.idx_correlation_rules_tenant_enabled` | `WHERE is_enabled = true` | full, 2.0 MB |
| `log_offense_mapping.uq_log_offense_mapping_log_offense` | both cols `IS NOT NULL` | full, 0.9 MB |
| `soar_playbooks.idx_soar_playbooks_trigger` | `WHERE is_enabled = true` | full, 48 kB |
| `network_assets.idx_network_assets_tenant_ip` | both cols `IS NOT NULL` | full, 16 kB |
| `offense_artifacts.idx_offense_artifacts_expires` | `WHERE expires_at IS NOT NULL` | full, 16 kB |
| `credential_breaches.idx_cred_breaches_dedup` | `WHERE email_hash IS NOT NULL` | full, 8 kB |

The first one is the one that matters: it sits on `security_logs`, the 500k-EPS
ingest table. Of 627,775 rows, **5** have a non-NULL `user`. Every other entry in
that index is a NULL that no query can use — every predicate on the column in the
codebase is `=` or `ILIKE`, and neither can match NULL. After the rebuild it is
**16 kB**.

Two size numbers, because they answer different questions. The live index was
19.8 MB; a *freshly built* full index of the same shape is 4.7 MB. The difference
is accumulated bloat, so 19.8 MB is what the deployment was actually carrying and
4.7 MB is the honest steady-state comparison against 16 kB.

The cost that outlives both is on the write path. Interleaved trials, 120k rows,
one table with the full index and one with the partial, 5% of rows carrying a user:

| Index | Insert time | Throughput | Index size |
| --- | --- | --- | --- |
| full `(tenant, user, ts)` | 588 ms | 203,957 rows/s | 6024 kB |
| partial `WHERE user IS NOT NULL` | 289 ms | 414,925 rows/s | 328 kB |

**50.8% less insert time** — but read that as *the cost of that one index*, not an
end-to-end ingest number. These scratch tables carry a single index each;
`security_logs` carries 32, so this is one of 32 such costs, not half of ingest.

### The fix: build-then-swap, driven by the declaration

`optimizeDatabase()` now runs `reconcileDivergentPredicates()` before the create
loop. For each managed statement that declares a `WHERE`, it asks the catalog
whether the live index of that name has a predicate; if it does not, it rebuilds.

It **builds under a temporary name, then drops the old, then renames** — rather
than dropping first. Three of the seven are `UNIQUE`, and dropping first would
leave a window at every startup where the uniqueness they enforce is not enforced.
It also skips indexes that are already partial, so it does not churn a 500k-EPS
table's indexes on every boot: a second pass measured **4 ms**.

This replaces a pattern the file was already accumulating by hand — there was a
bespoke one-off reconciler for `idx_cred_breaches_dedup` (non-unique → unique) and
another for `uq_log_offense_mapping_log_offense`, written one index at a time while
six others diverged unnoticed.

Making a **unique** index partial is not free of consequences, and this was checked
rather than assumed. `ON CONFLICT` can only use a partial unique index as its
arbiter if the statement restates the predicate. Verified against the live database
with `EXPLAIN`, which plans (and so performs arbiter inference) without executing:

- `ON CONFLICT DO NOTHING` with no target — **fine**, no inference needed. This is
  what `offenseEvidence`, `darkWebMonitor`, and the seeders use.
- `assetDiscovery`'s `onConflictDoUpdate` with `targetWhere` — **inferred**.
- the same statement *without* `targetWhere` — **rejected**: *"there is no unique or
  exclusion constraint matching the ON CONFLICT specification"*.

`assetDiscovery` already passed `targetWhere`, and its comment already cited
`shared/schema.ts` as declaring the index partial. The application code had been
written against the intended schema all along; only the schema was wrong.

### The same mechanism also loses trailing key columns

Losing a predicate costs writes. Losing the tail of a composite costs **reads**,
and it is the more expensive half.

There is a *third* declaration site: `migrations/0001_performance.sql`, applied by
`db:push` after the Drizzle diff. On `ueba_anomalies`, both `dbOptimize.ts` and the
migration declare `idx_ueba_anomalies_tenant` as `(tenant_id, detected_at DESC)`.
`shared/schema.ts` declares it as a bare `(tenant_id)` — and runs first. All three
sites want the composite; **none of them can build it**.

Seven indexes were in that state, in two groups that need opposite fixes.

**Group A — the composite does not exist at all.** Rebuild to the declaration.

| Index | Declared | Live | Query it serves |
| --- | --- | --- | --- |
| `ueba_anomalies.idx_ueba_anomalies_tenant` | `(tenant_id, detected_at DESC)` | `(tenant_id)` | `getUebaAnomalies` |
| `ueba_anomalies.idx_ueba_anomalies_profile` | `(user_profile_id, detected_at DESC)` | `(user_profile_id)` | `getUebaAnomaliesForProfile` |
| `credential_breaches.idx_cred_breaches_domain` | `(domain_id, discovered_at DESC)` | `(domain_id)` | breach history by domain |
| `offenses.idx_offenses_tenant_status` | `(tenant_id, status, created_at DESC)` | `(tenant_id, status)` | offense dashboard |

Measured on 400k rows across 20 tenants, for the exact shape at
`storage.ts:7444` — `WHERE tenant_id = ? ORDER BY detected_at DESC LIMIT 50`:

| Index | Median | Buffers | Plan |
| --- | --- | --- | --- |
| `(tenant_id)` — live | **20.19 ms** | 8,546 | parallel seq scan → Gather Merge → sort |
| `(tenant_id, detected_at DESC)` — declared | **0.79 ms** | 53 | index scan, ordered, stops at 50 |

**25× on latency, 161× on pages touched.** The short index is not merely weaker —
the planner declines it outright and seq-scans, so it was pure write cost.

**Group B — a correct composite already exists under a different name.** Here
rebuilding would *manufacture a duplicate*; the fix is to drop the short index.

| Short index (from `schema.ts`) | Composite that already exists |
| --- | --- |
| `soar_playbook_executions.idx_soar_exec_tenant` | `idx_soar_executions_tenant (tenant_id, created_at DESC)` |
| `soar_playbook_executions.idx_soar_exec_playbook` | `idx_soar_executions_playbook (playbook_id, created_at DESC)` |
| `login_events.idx_login_events_user` | `idx_login_events_user_created (user_id, created_at DESC)` |

`dbOptimize` had been declaring these composites under the *short* names, which
could never run because `schema.ts` owned them. Those statements now use the
migration's names, so one shape has one name, and the short indexes are dropped.

`reconcileDivergentIndexes()` handles Group A mechanically, under two guards:

1. **Truncated prefix only.** Rebuild when the live keys are a strict prefix of the
   declared keys. A live index with *extra* or *different* columns may serve a
   query `dbOptimize` does not know about — that is a judgement, not a finding.
2. **Never when already covered.** If another btree on the table already has
   exactly the declared key list, skip. Without this, Group B would have been
   rebuilt into exact duplicates. Verified live by planting a decoy index with the
   declared shape: the reconciler left the short index alone, and rebuilt it as
   soon as the decoy was removed.

The column-list parser accepts only plain identifier lists and returns null for
expressions and operator classes — guessing `lower(source_ip)` or
`gin (message gin_trgm_ops)` would rebuild the wrong index. The audit reports how
many declarations it skipped (**14 of 110**) so that gap stays visible.

> **A bug found in this fix before it shipped.** The first version compared live
> key columns and silently matched nothing. `array_agg(a.attname)` yields `name[]`,
> a type node-postgres has no parser for, so the driver returns the raw string
> `"{tenant_id,status}"`; calling `.map` on it threw into the outer catch and the
> sweep reported success having done nothing. `::text` fixes it, and the invariant
> pins the cast. This is exactly the failure mode the whole document is about — a
> repair that reports success while doing nothing — reproduced inside the repair.

### The audit reported "none" while blind to two whole classes

A verification tool that answers "clean" is only worth what its coverage is worth.
Two blind spots in this one hid **28 redundant indexes**.

### 1. Comparing raw nodeTree text

Both the duplicate and prefix detectors compared `pg_index.indpred::text`. That is
the *raw parse tree*, and it embeds a `:location` field — the character offset of
the predicate inside its own `CREATE` statement:

```
idx_alerts_offense         … :varattnosyn 31 :location 91}  … :location 102}
idx_alerts_offense_tenant  … :varattnosyn 31 :location 98}  … :location 120}
```

Both predicates are `(offense_id IS NOT NULL)`. They are written in different
statements, so their offsets differ, so the text differs, so **every partial-index
pair fell out of the join**. `alerts` was carrying two — `idx_alerts_offense` ⊂
`idx_alerts_offense_tenant` and `idx_alerts_correlation_rule` ⊂
`idx_alerts_rule_created` — while the audit reported no redundant indexes.

`pg_get_expr(indpred, indrelid)` deparses to canonical SQL, which compares equal.

### 2. An absolute size floor

Prefix findings were gated at 1 MB, on the reasoning that a 16 kB index is noise.
But **size is a property of the dataset, not the schema**. On an empty or
development database every table is under the floor, so the audit printed `none`
and tucked the real answer into a parenthetical: *"34 sub-1 MB prefix overlaps not
flagged"*. Those overlaps were on `alerts`, `ioc_entries`, `login_events`,
`ueba_user_profiles`, `entity_profiles`, `agent_activity` — tables that are large
in production. A schema-level check has to answer the same way at any row count.

### What it was hiding, and the trade that settled it

Keeping a prefix-redundant index is not free either way, so it was measured rather
than argued. A 500k-row alerts-shaped table, `(tenant_id, status)` against
`(tenant_id, status, severity, created_at DESC)`:

| | With the short index | Long index only |
| --- | --- | --- |
| `count(*) WHERE tenant=? AND status=?` | 7.53 ms | 8.18 ms |
| insert 120k rows (interleaved) | 1471 ms | **1108 ms** |

The short index wins **8%** (0.66 ms) on the narrow count — real, not noise: it won
10 of 10 paired rounds. It costs **24.7%** of insert time. On `alerts`, written on
every detection, that is not a close call.

> A first pass measured the read side *sequentially* and reported 19%. The
> "wide top-50" query also appeared to improve, which the short index cannot
> affect — that tell exposed the number as cache warming, and the measurement was
> redone interleaved. 8% is the honest figure.

**28 indexes dropped**, 503 → 475. Before dropping anything, `--explain-coverage`
proved the batch as a whole: for each name, an index *not in the drop set* still
leads with the same columns and carries the same predicate. A pairwise check would
not have been enough — `ioc_entries` has a chain where `(tenant_id)` is covered by
`(tenant_id, type)`, which is itself being dropped; only the unique
`(tenant_id, type, value)` survives to cover both.

### 3. Dropping what a declaration site rebuilds

`DROP_HEAVY_INDEXES` is only safe when nothing declares the index. Nothing checked
that. `db:push` runs the Drizzle declarations on **every deploy**, so an index that
is both declared and dropped-at-boot is rebuilt and destroyed forever — three were
in that state, all on `security_logs`, where the rebuild is an index on a 568 MB
table.

The new detector found those three, **and three more that the change adding it was
about to introduce**: `idx_ioc_entries_tenant`, `idx_ioc_entries_tenant_type` and
`idx_ueba_profiles_tenant` are in `dbOptimize`'s *own* CREATE list, so it would
have dropped them at the top of `optimizeDatabase()` and rebuilt them seconds later
in the same function, on every boot.

`migrations/*.sql` is deliberately **excluded** from this detector. Those files are
checksum-ledgered and apply once, so a boot-time drop legitimately cleans up after
them — and editing one changes its checksum, which makes it re-run on every
existing install.

### 4. A hand-maintained list that was already stale

`KNOWN_DROPPED` — the set the audit forgives on a database that has not rebooted
since a fix — was eleven names typed by hand, and three from the previous change
were missing, so a not-yet-rebooted database failed CI for a fix that had already
shipped. It is now read out of `DROP_HEAVY_INDEXES`, and parsing zero names is
itself a finding.

## A correction: `CREATE EXTENSION pg_stat_statements` does not work here

An earlier revision of this document and a comment in `dbOptimize.ts` recorded that
`CREATE EXTENSION IF NOT EXISTS pg_stat_statements` *succeeds* even without the
`shared_preload_libraries` entry, leaving the extension "ready". That was verified
on a **superuser** connection, and it is not what the application does.

`pg_stat_statements` is not a *trusted* extension, so creating it requires
superuser. ExSIEM's role is not one, and the boot-time statement fails with
`permission denied to create extension` (SQLSTATE 42501) on every start. The error
is swallowed by the caller's catch, so it is harmless — but it never had the effect
claimed for it. `scripts/pg-tune.sh` now issues the `CREATE EXTENSION` itself, as
`postgres`, after the restart that activates the preload. That is the only point in
the deployment where it can actually succeed.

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

*Measured (2026-11-18, `tools/bench-partition-retention.sql`, PostgreSQL 16, 2
cores):* one million generated rows over ten days (504 MB), the same rows in a
plain table and in one partitioned by day, each with a `(tenant_id, timestamp)`
btree and a BRIN on time.

| | Plain table | Partitioned by day |
|---|---|---|
| Insert 1,000,000 rows | 9.2 s | 8.5 s |
| One tenant, newest day, newest 100 | 0.13–0.55 ms | 0.31–0.61 ms |
| One tenant, all ten days, count | 5.0 ms | 5.9 ms |
| Expire the oldest day (100,000 rows) | `DELETE` 208 ms + `VACUUM` 60 ms | `DROP` 34 ms |
| Size after expiring it | 504 MB (space reusable, not returned) | 454 MB (returned to the OS) |

What that says: partitioning costs nothing measurable on insert, and a fraction
of a millisecond on a search (the planner has ten partitions to rule out). What
it buys is on the way out — the expired day is gone at once and its disk comes
back, where the plain table keeps its size and needs a vacuum pass before the
space is even reusable. The `DELETE` is linear in the rows it removes; the
`DROP` is not.

What it does **not** say: the test table has two indexes where `security_logs`
has many more, so the real `DELETE` is dearer than 208 ms per 100,000 rows by an
amount not measured here; WAL volume was not measured; and one run on a
two-core machine is one run.

*Correction, same day.* The paragraph above ended "it is enough to say the
default is worth changing". It was not: ten partitions is ten days, and the
default retention is far longer. Measured again with **365 daily partitions**
(1.46 million rows, primary key `(id, timestamp)`, same machine):

| | Plain table | 365 daily partitions |
|---|---|---|
| Open one event by `id` alone | 0.1–0.6 ms | 15–21 ms |
| One tenant, last 24 h, newest 100 | 1.0 ms | 16–20 ms |
| One tenant, no time range, newest 100 | 0.4 ms | 13–14 ms |

Every statement that touches the table pays roughly 15 ms to plan across a
year of partitions, whether or not it names a time range — invisible to a
person, not to an engine that looks events up one at a time. Fewer, larger
partitions (weekly: 52) shrink that in proportion and give up day-exact
retention. And uniqueness changes meaning: the same `id` can be stored twice
if the two rows carry different timestamps.

**What making it the default actually takes** — none of it is done:

1. `security_logs`' primary key becomes `(id, timestamp)`; everything that
   relies on `id` alone being unique (upserts, de-duplication) is re-checked.
2. The foreign key from `log_offense_mapping.log_id` cannot point at a
   partitioned table keyed that way. It goes, and something else removes the
   mappings of expired events.
3. `drizzle-kit push` does not see a partitioned parent and tries to create
   the table again — so the table leaves `db:push`'s hands (the mechanism
   exists: `BOOT_CREATED_TABLES` in `drizzle.config.ts`) and every later column
   change to it becomes a SQL migration, with a gate that keeps it in step
   with `shared/schema.ts`.
4. New installs can start partitioned. **Existing installs have to be
   converted** — every stored event is copied into the new table, which needs
   the table's size again in free disk and, on a large install, hours. That is
   an operator's maintenance-window command, never something an upgrade does
   unasked.
5. The partition size is chosen from the retention period, not fixed at a day.
6. It excludes a TimescaleDB hypertable on the same table — one or the other.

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
