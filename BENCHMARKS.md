# ExSIEM End-to-End Cross-Tier Benchmark

**Version benchmarked:** 2.583.0 · **Date:** 2026-07-26 · **Harness:** [`tools/bench-cross-tier.ts`](tools/bench-cross-tier.ts)

This is a **reproducible, single-command benchmark of the real production code paths** — not a
microbenchmark and not a simulation. One run drives:

1. **Sustained ingest** through the production batch writer (`batchLogWriter` → batched
   PostgreSQL COPY, plus the ClickHouse dual-write) with zero-loss verification.
2. **The real storage tiering cycle** (hot → warm → cold): columnar Parquet export with
   per-column BROTLI compression, **AES-256-GCM encryption-at-rest**, uploaded over HTTP
   with SigV4 headers to an S3-compatible object store, then deleted from PostgreSQL.
3. **Real ExQL investigations** that fan out across PostgreSQL + ClickHouse + the remote
   cold tier (download → decrypt → decode → merge), including the tail/oldest-first
   paths that specifically select rows only the cold tier holds.
4. **Storage-footprint accounting** per tier, priced at public cloud list prices.

Run it yourself:

```bash
pip install chdb                       # embedded ClickHouse for the dev CH server
createdb exsiem_bench && DATABASE_URL=postgresql://…/exsiem_bench node tools/db-push.cjs --force
DATABASE_URL=postgresql://…/exsiem_bench npx tsx tools/bench-cross-tier.ts 100000 500000
```

## Environment

| | |
|---|---|
| Hardware | 4 vCPU (Intel Xeon @ 2.10GHz), 16 GB RAM — a small cloud VM, **not** a tuned server |
| Dataset | 600,000 events: 100k recent (hot) + 500k historical (8–97 days old), realistic mixed corpus (sshd auth failures, ASA firewall denies, web access, DNS, UFW) — avg raw message ≈ 207 bytes |
| Postgres | 16, stock configuration |
| ClickHouse | real ClickHouse engine via chdb behind `tools/ch-dev-server.py` (see honesty notes) |
| Object store | `tools/s3-shim.mjs` — local S3-compatible endpoint behind the real SigV4 + path-style client code (see honesty notes) |

## Results

### Ingest (sustained, zero-loss verified)

| Configuration | Events | Sustained EPS | Silent loss |
|---|---:|---:|---:|
| PostgreSQL COPY only | 100,000 | **19,025 events/s** | 0 |
| PG + ClickHouse dual-write | 100,000 | 9,651 events/s ¹ | 0 |
| PG + CH dual-write, 500k sustained | 500,000 | 6,348 events/s ¹ | 0 |

¹ Dual-write numbers are a **floor**: the dev CH server serializes every insert behind a
single embedded session (its own docstring says "throughput through this shim is a floor,
not a benchmark"). A real `clickhouse-server` ingests asynchronously and in parallel.

Every configuration verifies **persisted = accepted** — the writer's zero-drop SLO held
throughout (the same invariant `exsiem_ingest_dropped_total` monitors in production).

19k EPS on 4 stock vCPUs ≈ **1.6 billion events/day on a small VM** before any scale-out.

### Storage tiering (the real hot→warm→cold cycle)

| | |
|---|---:|
| Rows tiered warm→cold | 500,000 |
| Parquet objects produced | 100 (encrypted AES-256-GCM, BROTLI columnar) |
| Bytes on object store | **20.7 MB** |
| Same rows as NDJSON (uncompressed) | 364.9 MB |
| **Compression ratio** | **17.6×** |
| **Cold bytes per event** | **41.4 B** |
| PostgreSQL footprint before → after | 457.8 MB → 65.5 MB (tiered rows physically deleted) |
| Tiering throughput | 1,478 rows/s end-to-end (Parquet encode + BROTLI + encrypt + HTTP upload + PG delete) |

### Query latency (real ExQL, p50/p95 of 4 warm runs)

| Investigation | Tiers consulted | p50 | p95 |
|---|---|---:|---:|
| Recent window (`logs last 4h level:error \| head 100`) | hot_warm | **4 ms** | 7 ms |
| 95-day search (`logs last 95d level:error \| head 100`) | hot_warm + clickhouse | **81 ms** | 81 ms |
| 95-day needle (`"Failed password" action:denied`) | hot_warm + clickhouse | 196 ms | 211 ms |
| 95-day **tail** (oldest rows — cold tier must serve) | hot_warm + clickhouse + **cold_parquet** | 745 ms | 766 ms |
| 95-day oldest-first head (`sort timestamp asc`) | hot_warm + clickhouse + **cold_parquet** | 719 ms | 727 ms |
| 95-day source-IP pivot (2 matching rows in 600k) | hot_warm + clickhouse | 802 ms | 840 ms |

The three-tier queries include downloading the relevant encrypted Parquet objects from the
object store, decrypting, decoding, and merging into display order — sub-second for a
95-day investigation on this hardware.

### Storage economics (measured bytes × public list prices)

Priced at published us-east-1 rates (S3 Standard $0.023/GB-mo, S3 Glacier Instant
Retrieval $0.004/GB-mo, EBS gp3 $0.08/GB-mo). No competitor benchmarks are claimed —
these are **our measured bytes** at **public prices**.

| Tier | Bytes/event | **USD per BILLION events retained, per month** |
|---|---:|---:|
| Cold: Parquet on S3 Standard | 41.4 B | **$0.95** |
| Cold: Parquet on S3 Glacier IR | 41.4 B | **$0.17** |
| Hot: PostgreSQL on EBS gp3 | 655 B ² | $52.41 |

² Hot bytes/event includes all indexes; measured after `VACUUM FULL` on the 100k-row hot set.

What that means in practice: an install ingesting **1 billion events/month** (≈385 EPS
average) that keeps 7 days hot and **a full year cold** pays roughly **$11–12/month** in
cold storage at S3 list price — the searchable long-term retention that ingest-priced
SIEMs make cost-prohibitive is effectively free here. Storage is decoupled from compute:
retention length stops being a licensing decision.

## What this run proved beyond the numbers

The FIRST execution of this benchmark caught a **critical product defect** that 1,214
source-level regression invariants had never seen: the batch writer's COPY path wrote
`storage_tier` as NULL (COPY bypasses the column's `'hot'` default), and the tiering
engine matches `storage_tier = 'hot'` — so **every batch-ingested log was permanently
exempt from the retention lifecycle**: no rawPayload stripping, no cold export, no purge.
Fixed in this release (both write paths + the transition now heals NULL-tier backlogs).
That is exactly why this benchmark exists and runs the real pipeline instead of mocks.

## Honesty notes — read before quoting these numbers

- **ClickHouse runs behind a dev shim.** `tools/ch-dev-server.py` embeds the real
  ClickHouse engine (chdb) — storage format and query semantics are genuine — but its
  HTTP front door serializes inserts. Dual-write ingest EPS is a floor; CH query latency
  through the shim is not representative of a production `clickhouse-server`.
- **The object store is local.** `tools/s3-shim.mjs` exercises the full client path
  (SigV4 signing, path-style URLs, HTTP round-trips, SSRF-guarded fetch) but sits on
  local disk — cold-query latency excludes WAN round-trips to real S3 (typically
  +50–200 ms per object fetch, amortized by the per-query object cap).
- **Small hardware, mid-size dataset.** 600k events on 4 vCPUs. Numbers scale with
  hardware; bytes-per-event and compression ratios are the most transferable figures,
  wall-clock EPS the least. Petabyte-scale claims require a petabyte-scale run — this
  benchmark is designed so that run is the same command on bigger iron.
- **Synthetic (but realistic) corpus.** Five real log shapes with realistic cardinality;
  real-world compression ratios will vary with log mix (repetitive machine logs often
  compress better than this corpus, free-text worse).

---

## Case management under concurrent analysts (measured 2026-09-26)

The question this answers: *what happens when a whole SOC works the case queue at
once?* `tools/bench-case-analysts.ts` boots the real Express app in-process, seeds
one tenant with N analysts (distinct users) and 2,000 cases (30% offense-linked,
0–6 timeline rows and 0–3 evidence rows each), and drives the same requests the
Cases and Case Detail pages issue: queue + summary tiles + assignee list on mount,
open a case, comment, take next, change status/priority, search, assign, page,
resolve. Every write goes through the real routes, so every open rescores the
case, every comment bumps the counters, and every take-next contends on
`FOR UPDATE SKIP LOCKED`.

```bash
DATABASE_URL=… npx tsx tools/bench-case-analysts.ts --quota 0 --profiles 10,25,50 --cases 2000 --seconds 20 --think-ms 300 --diag
```

| | |
|---|---|
| Hardware | 4 vCPU / 16 GB container, Node 22, **one** server worker (production runs up to 8) |
| Postgres | 16, stock, on the **same** box; `pg_test_fsync` ≈ 0.2 ms per commit |
| Transport | loopback HTTP; latencies are end-to-end as the browser would see them minus the network |
| Method | nearest-rank percentiles, ms; 20 s per timed scenario; analysts start staggered over 2 s |

### Humanlike pace — one action every ~0.45 s per analyst (≈225 requests/min each, a fast clicker)

| Analysts | req/s | Open case p50 / p95 | Comment | Queue page | Take next | Status / priority | Search |
|---:|---:|---|---|---|---|---|---|
| 10 | 38 | **10 / 20** | 8 / 15 | 11 / 34 | 11 / 15 | 11 / 20 | 27 / 39 |
| 25 | 93 | **9 / 21** | 8 / 18 | 10 / 18 | 10 / 21 | 9 / 21 | 28 / 47 |
| 50 | 183 | **15 / 47** | 15 / 43 | 14 / 32 | 12 / 42 | 16 / 44 | 41 / 69 |

Zero server errors, zero transport errors, no DB-pool waiting at any size.

### Saturation — no think time at all (the ceiling of this box)

| Analysts | req/s | Open case p50 / p95 | Comment | Queue page | Take next | Status / priority | Search |
|---:|---:|---|---|---|---|---|---|
| 10 | 241 | 49 / 75 | 41 / 62 | 29 / 46 | 45 / 68 | 41 / 67 | 56 / 78 |
| 25 | 279 | 120 / 160 | 96 / 128 | 59 / 82 | 101 / 144 | 95 / 137 | 88 / 124 |
| 50 | 306 | 250 / 320 | 195 / 258 | 112 / 164 | 95 / 142 | 181 / 254 | 162 / 222 |

Throughput plateaus at **~300 requests/s** whatever the analyst count — that is the
4-vCPU box saturating (Postgres CPU on the queue page's `SELECT` + `COUNT(*)`, plus
WAL commits), not a lock or a pool limit: event-loop lag stayed under 60 ms and the
50-connection pool never queued more than 18 requests. Latency under saturation is
queueing, and it scales with hardware.

### Concurrency correctness — the part a single-user test cannot show

| Scenario | 10 | 25 | 50 |
|---|---|---|---|
| **Everyone presses "Take next" in the same instant** — distinct cases handed out | 10 / 10 | 25 / 25 | 50 / 50 |
| …p95 of that press | 65 ms | 120 ms | 133 ms |
| **Everyone opens the SAME hot case at once** (5 rounds) — p50 / p95 | 28 / 30 ms | 60 / 70 ms | 116 / 132 ms |
| `activity_count` / `evidence_count` vs the real rows after ~40,000 concurrent writes | exact | exact | exact |

`FOR UPDATE SKIP LOCKED` held at 50 simultaneous presses: no two analysts were handed
the same case, and every hand-out was reflected in `assigned_to`. Opening the same
case as 50 people — which rescores it and reconciles its SLA on every read — was
*faster* than opening 50 different ones under the same load (132 vs 320 ms p95): the
row-level serialisation is short and the row is hot in cache.

### The limit you would have hit first: the per-tenant API quota (changed because of this run)

Every request is counted against `TENANT_DEFAULT_QUOTA` — **1,000 requests/minute
per tenant when this was measured** (see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
For a single-organisation install that was the **whole SOC's** budget, and the UI
spends it on its own: the Cases page polls the queue and the summary every 30 s
(4/min per open tab), a Case page polls the case every 30 s and its SOAR runs
every 15 s (6/min). Measured with the quota at that default:

| Pace | Analysts | Demand | Admitted | Rejected with `429 tenant_quota_exceeded` |
|---|---:|---:|---:|---|
| fast clicker (0.45 s) | 10 | ~2,400 /min | 505 in 20 s | 288 (36%) |
| fast clicker | 25 | ~9,000 /min | 529 in 20 s | 2,460 (**82%**) |
| human (one action per ~4.5 s, ≈26 req/min each) | 25 | ~650 /min | ~600 in 60 s | 44 (7%, the run straddled a window boundary) |
| human | 50 | ~1,300 /min | 565 in 60 s | 837 (**60%**) |

Once the budget is spent, **every analyst in the tenant** is refused for the rest
of the minute ("Retry after 41s"); the query client retries 429s, so the console
shows spinners rather than errors. Rule of thumb from these numbers: budget
**≈25 requests/min per active analyst plus 4–6/min per idle open tab**, so a
1,000/min default supported roughly **35–40 active analysts** — while the hardware
above was nowhere near its ceiling when the quota tripped.

**What changed because of this measurement:** a single-organisation install
(deployment shape `single_org`, or a lone tenant with no shape chosen) now skips
the tenant quota entirely — with one tenant there is nobody to be fair to, and the
per-user, per-IP and per-API-key limits remain — and the default for servers that
tenants share is **10,000/min**. A shared (MSSP) server still caps a tenant whose
`api_quota_per_minute` is `NULL` at that default; set the column (superadmin,
`PATCH /api/tenants/:id`; `0` = unlimited) to override per tenant.

### What the wait-event sampler saw

`--diag` samples `pg_stat_activity` every 100 ms. Under load the busiest sessions
were the queue page's `SELECT … FROM cases` and its `COUNT(*)` for `X-Total-Count`
(both scale with the tenant's case count — 2,000 here), then WAL commits on
`case_activities` inserts and the counter/score updates. Two things worth knowing:

- **Gamification credit holds a connection idle-in-transaction.** During saturation
  ~30% of samples showed a `soc_scored_actions` / `soc_analyst_metrics` transaction
  sitting `idle in transaction` — the fire-and-forget resolve credit awaits JS work
  inside an open transaction. It never failed a request here, but it is pool
  pressure a burst of resolves does not need.
- **`POST /api/cases/:id/activities` reads the whole timeline to return one row.**
  It selects every activity on the case with no `LIMIT` and answers with the first.
  Invisible with the 0–6 rows seeded here; a case with thousands of timeline rows
  pays for all of them on every comment.

### Honesty notes

- **One box, one worker.** Node and Postgres shared 4 vCPUs, and the app ran a
  single worker; a production cluster runs up to 8 and a separate database host,
  so the ~300 req/s ceiling is a floor. The tenant quota is counted fleet-wide and
  does **not** grow with workers.
- **Loopback, stubbed session.** No TLS, no WAN, and the session middleware was
  replaced by a per-request header so each simulated analyst is a distinct DB
  user; `isAuthenticated`'s cached user lookup and tenant-policy read still ran.
- **Small estate.** 2,000 cases with short timelines. The queue query's cost
  grows with the tenant's case count; re-run with `--cases 100000` before quoting
  these numbers for a large backlog.
- **No SLA sweeper.** The once-a-minute breach sweep and stale-score rescore that
  production runs were not started; they add a bounded background write per minute.
- **Run on a quiet box.** The first attempt ran alongside a full `tsc` and
  reported 600–1,300 ms writes; on an idle box the same sequence measured 22–26 ms.
  The tool cannot tell the difference — you have to.

## Appendix: staging-mode ingest (measured 2026-08-26)

A separate measurement of the `SYSLOG_STAGING_TABLE=true` ingest mode, run
outside the main harness above (different host, smaller corpus — do not compare
its absolute numbers against the tables above; the paired comparison on the
same host is the result).

**Method:** `tools/bench-ingest-worker.ts` (the same deterministic 100k-event
mixed corpus and 5,000-row batching the main harness uses, PG-only, no
ClickHouse dual-write), run twice on one host — once against the default
indexed `security_logs` COPY path, once with `SYSLOG_STAGING_TABLE=true`
writing to the unlogged staging table. Row counts verified persisted =
accepted in the target table for both runs.

| Configuration | Sustained EPS | Verified rows |
|---|---:|---:|
| Default path (indexed `security_logs`, WAL) | 9,516 | 100,000 / 100,000 |
| `SYSLOG_STAGING_TABLE=true` (unlogged staging) | 72,109 | 100,000 / 100,000 |

**Honesty notes:**

- Host was a 4-vCPU / 15 GB container with stock PostgreSQL 16 — a *different,
  slower* environment than the VM in the tables above (its default-path number
  is 9.5k EPS vs 19k above). Only the 7.6× *ratio* between the two paired runs
  transfers; neither absolute number does.
- The staging run measures acceptance into the staging table. Rows become
  query-visible only after the background drain (≤ `STAGING_FLUSH_MS` + drain
  time), and rows still in staging at a PostgreSQL crash are lost — that
  durability trade is the mode's contract (see `docs/CONFIGURATION.md` →
  "High-Throughput Ingest"), not a hidden cost of the number.
- Sustained drain throughput on this host was not separately measured; the
  drain's own ceiling (lanes × per-lane rate) bounds what the mode sustains
  *end-to-end* over long runs.
