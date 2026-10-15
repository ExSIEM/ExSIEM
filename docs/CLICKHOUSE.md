# ClickHouse Tier — Architecture, Audit Findings, and Performance Roadmap

ClickHouse is ExSIEM's **raw event store and long-range query tier**. PostgreSQL holds
a short warm window (default ~7 days) plus all metadata; ClickHouse holds the full raw
horizon (`CH_RAW_TTL_DAYS`, default 90); the cold Parquet/object tier holds everything
past that. A single ExQL query fans out across all three and merges.

Everything here is verified against a **real engine**, not mocks:

```bash
pip install chdb                                  # chdb IS ClickHouse, as a library
python3 tools/ch-dev-server.py --port 8123 --data /tmp/chdata &
CLICKHOUSE_URL=http://localhost:8123 npm run verify:clickhouse
CLICKHOUSE_URL=http://localhost:8123 npx tsx tests/clickhouse-live.test.ts
```

Every ClickHouse defect this project has hit was invisible to unit tests and only
appeared against a live engine — the `Z`-suffix timestamp rejection, the strict
`DateTime64` parameter cast, the `hasToken` row-predicate that silently dropped
sub-word searches, the permanently-empty threat MV. Mocking the client reproduces
none of them.

## Components

| Component | File | Role |
| --- | --- | --- |
| Client + schema | `server/clickhouseClient.ts` | DDL, TTLs, projections, MVs, all queries/mutations |
| Dual-write | `server/batchLogWriter.ts` | CH is the raw store; PG's `rawPayload` is nulled once CH confirms |
| Long-range reads | `server/exqlEngine.ts` | Row fan-out + count fan-out, cold-tier gap-fill past the CH horizon |
| Health | `server/maintenanceMonitor.ts` | `disabled` when unconfigured (not a false green), `critical` when unreachable |
| Reparse | `server/reparseEngine.ts` | Bounded `ALTER … UPDATE` mutations |
| Retention | `server/retentionEngine.ts` | `deleteLogsOlderThan` so a purge/GDPR erasure reaches the CH mirror too |

## Schema shape

- `security_logs` — `MergeTree` (or `ReplicatedMergeTree` with `CH_REPLICATED=on`),
  `PARTITION BY toYYYYMM(timestamp)`, `ORDER BY (tenant_id, timestamp, source)`.
- Codecs: `timestamp` `DoubleDelta, ZSTD(1)` (near-monotonic within a part →
  deltas-of-deltas ≈ 0); `message`/`raw_line` `ZSTD(3)` (log text is highly
  repetitive — a large slice of $/PB at scale).
- `normalized_payload String` — the normalized document (the ExNorm ECS tree,
  [docs/EXNORM.md](EXNORM.md)) as JSON text, `''` when the row has none; added
  2026-10-14 and reconciled onto existing tables with `ADD COLUMN IF NOT EXISTS`.
  Selected on demand (`CHQueryOptions.withNormalized`), only when a query has a
  document predicate (`where process.name = …`) or projects a document field, so
  the entity-pivot projections below stay covering for everything else. Rows
  written before the column existed read as no document: a long-range document
  predicate refuses them and the plan says how many
  (`tests/a-document-predicate-holds-on-every-tier.test.ts`).
- Skip indexes: bloom on `source`/`source_ip`, `tokenbf_v1` on `message`.
- **Pivot projections** (`proj_by_source_ip`, `proj_by_user`) — alternate sort orders
  maintained inside the same parts, so "everything from IP X / user Y over 90 days"
  is an index lookup instead of a full scan of the time ordering. They exclude
  `raw_line` (the fattest column, never selected by `queryLogs`), so the storage
  overhead is a fraction of a second copy.
- Rollups: `eps_counters` (per-minute), `source_hourly`, `threat_hourly`, each fed by
  a materialized view.

> **Mutations do not fire materialized views.** AI enrichment is applied post-insert
> via `ALTER … UPDATE`, so every row entered `threat_hourly` with `ai_category=''`.
> `getThreatSummary` therefore aggregates the **base table**, not the MV. Do not
> "optimize" it back onto the MV without changing how enrichment is written.

## Audit findings (fixed here)

### 1. The exact-count scan was issued and then thrown away — performance

`queryLogs` always ran `SELECT count() … WHERE <filters>` in parallel with the rows
query. That count is an **unbounded scan of the whole filtered range** — with a
`search` term it reads the entire `message` column over that range — while the rows
query stops early at `LIMIT` using the `(tenant_id, timestamp)` primary key.

The ExQL row fan-out then **discarded it** whenever residual filters were present:

```ts
totalCount = tierResidualFilters.length > 0
  ? pgTotal + chFiltered.length   // chTotal never read
  : Math.max(pgTotal, chTotal);
```

Residual filters are the *common* SOC shapes — `action:denied`, `port:…`, `user:…`,
`protocol:…`, any `| where` — because ClickHouse only receives
`level`/`source`/`sourceIp`/`search` as push-downs. So `action:denied last 60d` paid
for a full-range scan whose answer was guaranteed to be dropped.

Measured on a 200k-row corpus through the chdb shim (90-day range + substring search):

| Query | Time | Scales with |
| --- | --- | --- |
| rows only, `LIMIT 100` | 22 ms | LIMIT |
| rows only, `LIMIT 5000` | 74 ms | LIMIT |
| **count only** | **72 ms** | **corpus/range — LIMIT-independent** |

For a typical UI page (`LIMIT 100`) the discarded count cost **3.3× the rows fetch it
accompanied**, and unlike the rows fetch its cost grows with retention.

**Fix:** `CHQueryOptions.withTotal` (default `true`, back-compatible). The fan-out
passes `withTotal: tierResidualFilters.length === 0` — it asks for the count only when
it will use it. A skipped count returns `total: -1` ("not computed"), never a fake `0`
a caller could mistake for an empty result, and the fan-out's total guards on
`chTotal < 0` so the two conditions cannot drift apart.

### 2. Rollup TTLs ignored the configurable raw horizon — correctness

`security_logs` has an operator-configurable TTL (`CH_RAW_TTL_DAYS`) **and** a
`MODIFY TTL` reconcile so an already-created table tracks a changed constant. The
three rollups had neither: hardcoded `30`/`90`/`90`-day TTLs and no reconcile.

Raising `CH_RAW_TTL_DAYS` to 365 therefore produced a raw store covering a year while
`eps_counters` silently expired at 30 days — a rollup outliving its purpose backwards.
A rollup is orders of magnitude smaller than the table it summarizes (SummingMergeTree
over minute/hour buckets), so there is no cost argument for aging it out sooner.

**Fix:** `_chRollupTtl(envVar, historicalDefault)` floors each rollup at
`max(historicalDefault, CH_RAW_TTL_DAYS)`, with `CH_EPS_TTL_DAYS`,
`CH_SOURCE_HOURLY_TTL_DAYS`, `CH_THREAT_HOURLY_TTL_DAYS` overrides — plus a
`MODIFY TTL … materialize_ttl_after_modify = 0` reconcile for each, so the **upgrade
path** works (`CREATE TABLE IF NOT EXISTS` is a no-op once the table exists, so
without the reconcile a changed horizon only ever reached fresh installs).

Proven end-to-end on a live engine: a simulated legacy install pinned at 30/90/90 was
reconciled to 365/365/365 by a single `initSchema()`.

> These three rollups currently have **no callers** in `server/` — `getTimeSeries`,
> `getSourceBreakdown` and `getEPS` are wired but unused. The defect was therefore
> latent, not user-visible. It is fixed because the trap is real: the first dashboard
> to read them would have silently shown a truncated history.

## Performance roadmap — what to do next

Ordered by expected value. Items 1–3 are the big ones.

**1. Make the exact count optional end-to-end (finish what §1 started).**
The count is still issued for the no-residual-filter path and for every
`countTotal`/`countBy` fan-out. ClickHouse offers cheaper answers when an exact one
isn't needed: `SELECT count() … SETTINGS max_rows_to_read = N` with
`read_overflow_mode = 'break'` gives a "≥ N" answer at bounded cost, and the UI could
render "10,000+" like every major search product. Reserve exact counts for exports
and reports, where they're actually load-bearing.

**2. Serve dashboard aggregates from the rollups, not the base table.**
`getEPS` computes `count()/60` over `security_logs` for the trailing minute; the
`eps_counters` MV already holds exactly that, pre-aggregated. Any endpoint that answers
"events over time", "top sources", "volume by level" should read the SummingMergeTree
rollup — typically 3–4 orders of magnitude fewer rows. Consider adding a
`daily_counters` rollup so year-scale dashboards never touch raw parts at all.

**3. Push more predicates down to ClickHouse.**
Today only `level`/`source`/`sourceIp`/`search` are pushed; everything else becomes a
*residual* filter applied in Node after transferring rows. That both wastes network
and forces the merge layer to over-fetch (`tierMergeNeed`). `action`, `port`,
`protocol`, `user`, `category`, `dest_ip` are all real, indexed columns —
`buildCountWhere` already supports `category`. Extending the row path's push-down set
to match would shrink transfers, let projections cover more queries, and eliminate
most of the residual-filter branch that motivated §1.

**4. Add a `bloom_filter` skip index on `user` and `dest_ip`.**
`source` and `source_ip` have one; `user` and `dest_ip` are equally common pivots.
Cheap to add, and they make §3's new push-downs actually fast.

**5. Turn on `CH_S3_TIER` in production and document a reference `storage.xml`.**
Native S3 tiering (`TTL … TO VOLUME 's3'`) keeps only the recent window on NVMe with
no query federation seam — one engine, one query language. It's the largest $/PB lever
after the codecs and it's already implemented; what's missing is a documented,
copy-pasteable disk/policy config so operators actually enable it.

**6. Consider `ORDER BY (tenant_id, toStartOfHour(timestamp), source)` + a finer
`index_granularity` for the hot partition.** The current ordering is good for range
scans; coarser time bucketing in the sort key improves compression of the sort columns
and lets the granule index prune harder on narrow time windows. Measure before
adopting — this is a table rebuild.

**7. Batch the enrichment mutations.** `applyReparseRow` issues one
`ALTER … UPDATE` per row. ClickHouse mutations rewrite whole parts; N single-row
mutations are pathological. Group rows by the field-tuple they set and issue one
mutation per distinct tuple with `WHERE id IN (…)` — `updateAIEnrichment` already does
exactly this and is the model to copy.

**8. Use `insert_deduplication_token` on the dual-write.** With
`ReplicatedMergeTree`, retried inserts are deduplicated by block checksum — but the
batch writer's retry path can reorder rows, changing the block and defeating it. An
explicit token derived from the batch id makes retries exactly-once regardless of
engine or ordering.

**9. Enable the query cache for dashboard queries.** ClickHouse's `use_query_cache`
with a short TTL is well suited to the repeated, identical, tenant-scoped aggregate
queries dashboards issue on a refresh interval. Scope it carefully — it must be keyed
per tenant, and never used for the ad-hoc analyst search path.

**10. Report tier timings in the query plan.** ExQL already returns `queryPlan.perTier`;
adding per-tier elapsed ms would make regressions like §1 visible from the UI instead of
requiring a benchmark to find.
