# ExSIEM Benchmarks

**Version benchmarked:** 2.1383.0 · **Date:** 2026-10-13 · **Harnesses:** every benchmark
script the repository ships, run back to back on one quiet box from a single shell script.

This document reports what the shipped code paths measured — not microbenchmarks of
isolated functions, not simulations. Each section names the harness that produced it so
the run can be repeated with one command; the figures are what those harnesses printed.
Earlier campaigns (2.583.0 on 2026-07-26, the staging appendix of 2026-08-26, the case
run of 2026-09-26) are kept at the end for the record, because their hardware differs
from this box and their numbers do not transfer to it.

Read the [honesty notes](#honesty-notes--read-before-quoting-these-numbers) before quoting
anything below, and [docs/WHAT-TO-PROMISE.md](docs/WHAT-TO-PROMISE.md) before turning any
of it into a spec sheet or an SLA for hardware this campaign did not run on. Four of the figures in this campaign were produced *wrong* on the first
pass — by harnesses measuring half of a path, or a topology the runbook says not to run —
and the fixes are part of the commit that published this file. They are described in
[what this campaign found](#what-this-campaign-found).

## Environment (one box, every harness)

| | |
|---|---|
| Hardware | 4 vCPU (Intel Xeon @ 2.80 GHz), 15 GB RAM — a cloud container, **not** a tuned server |
| PostgreSQL | 16.13, stock configuration (`shared_buffers` 128 MB, `max_connections` 100), on the **same** box as the application |
| Node | v22.22.2 |
| ClickHouse | real ClickHouse engine via chdb 4.4.0 behind `tools/ch-dev-server.py` (see honesty notes) |
| Object store | `tools/s3-shim.mjs` — local S3-compatible endpoint behind the real SigV4 + path-style client code (see honesty notes) |
| Schema | `node tools/db-push.cjs --force` on an empty database (150 tables), then each harness's own setup |
| `security_logs` | carries **25 indexes** on this tree; every COPY maintains all of them |
| Method | one script ran every harness in sequence with nothing else on the box; numbers are what each harness printed |

## At a glance

| What | Measured | Harness |
|---|---|---|
| Sustained single-node ingest, zero loss | **7,363 events/s** (100k events, 0 dropped, 100,000 persisted) | `tests/ingestion-load.bench.ts` |
| Ingest, PG-only / PG + ClickHouse / PG + CH over 500k | 6,824 / 5,080 / 3,477 events/s, 0 loss each | `tools/bench-cross-tier.ts` |
| Staging-table ingest mode, end to end | COPY accepts 100k rows in **2.4 s (~41,600/s)**; visible in `security_logs` at **3,864–6,688 events/s** — the drain into the indexed table is the ceiling, not the COPY | `tools/bench-ingest-worker.ts` |
| Cold-tier footprint | **41.5 bytes/event · 17.6× compression** (500k rows → 20.7 MB encrypted Parquet) | `tools/bench-cross-tier.ts` |
| Cost of retaining 1 billion events for a month | **$0.95** S3 Standard · **$0.17** Glacier IR (list prices) | `tools/bench-cross-tier.ts` |
| 95-day investigation across all three tiers | **458–661 ms p50** (download + decrypt + merge) | `tools/bench-cross-tier.ts` |
| Recent-window search | **15 ms p50** | `tools/bench-cross-tier.ts` |
| Parser median | **141.5 µs per line** (~7,066 lines/s per core), p95 704 µs | `tools/bench-parsers.mjs` |
| Correlation engine with the literal prefilter | always-evaluate floor **28 of 1,311 rules** (was 333), prefilter proven sound on 20,000 events and 3.87 M regex-vs-line checks; 89–120 k events/s on the attack-heavy bench corpus | `tools/bench-rules.ts` |
| Detection latency, event in → alert queryable | **13.7 ms p50 · 21.6 ms p95 · 28.8 ms max**, 150/150 detected | `tools/bench-detect-latency.ts` |
| Single-event false positives over a benign day | **0.00 %** over 100,300 clean events, 1,276 rules | `tools/bench-false-positives.ts` |
| Threshold rules over a benign day | **0 of 215 fire** on 62,580 benign events (32 rules exercised; positive control fired) — after fixing the one that did | `tools/bench-threshold-false-positives.ts` |
| Alerts per detected attack event | **1.39 mean**, 1,329 detected | `tools/bench-alert-multiplicity.ts` |
| Four-node cluster: exactly-once drain, one leader, unclean failover | 100,000 / 100,000 persisted, 0 duplicates, never > 1 leader, survivor promoted **1.34 s** after `SIGKILL`; 3,574 events/s aggregate on one shared box — on a server sized for four nodes (see section 7 for the stock-server failures) | `tools/bench-cluster.ts` |
| 50 analysts working the case queue, humanlike pace | 25 analysts open a case in **28 ms p50 / 81 ms p95**, 50 analysts in 201 / 481 ms; 0 errors; 50 simultaneous "Take next" → 50 distinct cases; counters exact | `tools/bench-case-analysts.ts` |
| Threshold rules under a many-key burst (streaming engine) | **5,000 distinct keys × 5 events: every key fires, 0 lost, flush lag ≤ 252 ms**; the previous per-key recount lost 1,822 of the 5,000 (DETECTION LOST) on the same shape | `tools/bench-threshold-burst.ts` |
| Grouping by a field that exists only after the row is read (`rex`, `eval`, `bin`, a computed filter), 400,000 events | **7 of 7 shapes exact against PostgreSQL in 3.3–6.5 s** on a 2-vCPU box; the 2 shapes that cannot be merged say they are a sample (section 11) | `tools/bench-exact-grouping.ts` |
| BLADE baseline builder | **69–72× faster** than the two-pass version at n ≥ 1,000 | `tests/blade-perf.bench.ts` |

## 1. Cross-tier end to end — ingest, tiering, three-tier queries, economics

```bash
pip install chdb                       # embedded ClickHouse for the dev CH server
createdb exsiem_bench && DATABASE_URL=postgresql://…/exsiem_bench node tools/db-push.cjs --force
DATABASE_URL=postgresql://…/exsiem_bench npx tsx tools/bench-cross-tier.ts 100000 500000
```

One run drives the production batch writer (`batchLogWriter` → batched PostgreSQL COPY,
plus the ClickHouse dual-write) with zero-loss verification; the real hot → warm → cold
tiering cycle (columnar Parquet, per-column BROTLI, **AES-256-GCM at rest**, SigV4 upload
to an S3-compatible store, rows then deleted from PostgreSQL); real ExQL investigations
that fan out across PostgreSQL + ClickHouse + the cold tier; and per-tier footprint
accounting at public list prices. Dataset: 600,000 events — 100k recent plus 500k
8–97 days old — in a realistic mixed corpus (sshd failures, ASA denies, web access, DNS,
UFW), average raw message ≈ 207 bytes.

### Ingest (sustained, zero loss verified)

| Configuration | Events | Sustained EPS | Silent loss |
|---|---:|---:|---:|
| PostgreSQL COPY only | 100,000 | **6,824 events/s** | 0 |
| PG + ClickHouse dual-write | 100,000 | 5,080 events/s ¹ | 0 |
| PG + CH dual-write, 500k sustained | 500,000 | 3,477 events/s ¹ | 0 |

¹ Dual-write numbers are a **floor**: the dev CH server serializes every insert behind a
single embedded session. A real `clickhouse-server` ingests asynchronously and in parallel.

Every configuration verified **persisted = accepted** — the writer's zero-drop SLO held
(the invariant `exsiem_ingest_dropped_total` monitors in production).

**This is 2.8× lower than the 19,025 events/s the 2.583.0 run measured**, and 1.4× lower
than the 9,516 events/s of the 2026-08-26 container. Three things are known to differ and
this campaign did not separate them: the hardware (that VM's PostgreSQL was not sharing
4 vCPUs with the ClickHouse shim and the object-store shim at the same time; this box's
single-node harness, with nothing else running, reached 7,363), the index count on
`security_logs` (25 on this tree, each maintained by every COPY), and the per-event work
the writer now does. A same-host A/B against the 2.583.0 tree was **not** run. Quote the
zero-loss property and the ratios between configurations; do not quote the absolute EPS
as a regression or as a capacity figure without a run on your own hardware.

### Storage tiering (the real hot → warm → cold cycle)

| | |
|---|---:|
| Rows tiered warm → cold | 500,000 |
| Parquet objects produced | 100 (encrypted AES-256-GCM, BROTLI columnar) |
| Bytes on object store | **20.7 MB** |
| Same rows as NDJSON (uncompressed) | 364.9 MB |
| **Compression ratio** | **17.6×** |
| **Cold bytes per event** | **41.5 B** |
| PostgreSQL footprint before → after | 619.5 MB → 167.1 MB (tiered rows physically deleted; no `VACUUM FULL`) |
| Tiering throughput | 920 rows/s end to end (Parquet encode + BROTLI + encrypt + HTTP upload + PG delete), 543 s for 500k rows |
| ClickHouse long-range tier | 562,327 rows, 86.7 MB on disk |

The compression ratio and bytes-per-event match the 2.583.0 run to the decimal (17.6×,
41.4 B then) — these are properties of the format, not the box, and they transfer.
Tiering throughput was 1,478 rows/s on that VM; it is CPU-bound (BROTLI + AES) and shares
this box with PostgreSQL.

### Query latency (real ExQL, p50 / p95 of 4 warm runs)

| Investigation | Tiers consulted | p50 | p95 |
|---|---|---:|---:|
| Recent window (`logs last 4h level:error \| head 100`) | hot_warm | **15 ms** | 16 ms |
| 95-day search (`logs last 95d level:error \| head 100`) | hot_warm + clickhouse | **94 ms** | 101 ms |
| 95-day needle (`"Failed password" action:denied`) | hot_warm + clickhouse | 295 ms | 306 ms |
| 95-day **tail** (oldest rows — the cold tier must serve) | hot_warm + clickhouse + **cold_parquet** | 661 ms | 711 ms |
| 95-day oldest-first head (`sort timestamp asc`) | hot_warm + clickhouse + **cold_parquet** | 458 ms | 622 ms |
| 95-day source-IP pivot (2 matching rows in 600k) | hot_warm + clickhouse | 532 ms | 572 ms |

The three-tier queries download the relevant encrypted Parquet objects from the object
store, decrypt, decode and merge into display order — still under a second for a
95-day investigation on a 4-vCPU box that is also hosting the database.

### Storage economics (measured bytes × public list prices)

Priced at published us-east-1 rates (S3 Standard $0.023/GB-mo, S3 Glacier Instant
Retrieval $0.004/GB-mo, EBS gp3 $0.08/GB-mo). No competitor benchmarks are claimed —
these are **our measured bytes** at **public prices**.

| Tier | Bytes/event | **USD per BILLION events retained, per month** |
|---|---:|---:|
| Cold: Parquet on S3 Standard | 41.5 B | **$0.95** |
| Cold: Parquet on S3 Glacier IR | 41.5 B | **$0.17** |
| Hot: PostgreSQL on EBS gp3 | 1,671 B ² | $133.69 |

² Hot bytes/event includes all 25 indexes and the dead tuples the tiering delete left
behind, measured **without** `VACUUM FULL`. The 2.583.0 run compacted first and reported
655 B/event ($52.41); the true steady-state figure sits between the two and depends on
autovacuum keeping up. The cold-tier figures do not have this caveat.

An install ingesting **1 billion events/month** (≈385 EPS average) that keeps 7 days hot
and **a full year cold** pays roughly **$11–12/month** in cold storage at S3 list price.
Storage is decoupled from compute: retention length stops being a licensing decision.

## 2. Single-node ingest capacity and the staging-table mode

```bash
DATABASE_URL=… npx tsx tests/ingestion-load.bench.ts 100000 5000
DATABASE_URL=… npx tsx tools/bench-ingest-worker.ts bench-staging 100000 5000 recent 1
SYSLOG_STAGING_TABLE=true DATABASE_URL=… npx tsx tools/bench-ingest-worker.ts bench-staging 100000 5000 recent 1
```

| Path | Sustained EPS | Verified rows | Notes |
|---|---:|---:|---|
| Default (indexed `security_logs`, WAL), `ingestion-load.bench.ts` | **7,363** | 100,000 / 100,000 | 13.58 s wall; chunk p50 / p95 679 / 928 ms per 5,000; 0 dropped, 0 spooled |
| Default (indexed `security_logs`, WAL), `bench-ingest-worker.ts`, two runs | 7,630 · 6,871 | 100,000 / 100,000 | 13.1 s · 14.6 s wall |
| `SYSLOG_STAGING_TABLE=true` — COPY into the unlogged staging table | **40,473 · 42,739** | — | 2.47 s · 2.34 s: what the writer *accepts* |
| `SYSLOG_STAGING_TABLE=true` — **end to end**, rows visible in `security_logs` | **6,688 · 3,864** | 100,000 / 100,000 | 14.95 s · 25.88 s wall; staging empty at the end; the flusher moved the rows in two cycles (≈21k, then ≈79k in one CTE) |

> **2026-11-16 — the staging table is now write-ahead logged.** The staging rows
> above were measured while it was UNLOGGED, which PostgreSQL empties on crash
> recovery; it no longer is, so a crash loses nothing accepted. Re-run on a
> different, 2-core host with the logged table (two runs each, alternating,
> `bench-ingest-worker.ts`, 100,000 rows): default path 11,761 · 10,948 EPS;
> staging COPY accepted 45,165 · 54,185 rows/s; staging end to end 8,070 · 7,618
> EPS; 100,000 / 100,000 persisted, 0 dropped, every time. Not comparable row
> for row with the table above (different host), but the shape is the same:
> staging takes a burst four to five times faster and is no faster end to end.
> Isolated cost of the write-ahead log on that host: 468 ms logged against
> 240 ms unlogged per 100,000 rows.

Two runs of each, in alternation, same corpus, staging table and flusher present. The
staging mode does what its contract says — the writer accepts a 100k burst in 2.4 s
instead of 13 s, because the COPY lands in a table with no indexes — but the rows are not
*in* until the flusher's `INSERT … SELECT` has carried them into the 25-index table, and
that move runs at the same rate the direct COPY did. **On a box where the index-maintained
table is the bottleneck, staging mode buys burst absorption and nothing else**: sustained
end-to-end throughput is the same ceiling, and the second staging run was *slower* end to
end (the drain's 500 ms interval and 4 s per-cycle budget interact with a single large
batch). The 2026-08-26 appendix's 72,109 EPS was the COPY-only figure — a real number
about a real half of the path, and not a throughput the mode sustains. Rows still in
staging at a PostgreSQL crash are lost; that durability trade is the mode's contract
(`docs/CONFIGURATION.md` → "High-Throughput Ingest").

## 3. Parsers

```bash
npx esbuild server/logParsers.ts --bundle --platform=node --format=esm --outfile=/tmp/parsers-standalone.mjs
node tools/bench-parsers.mjs            # 32 representative line shapes, 500 iterations each, in-process
node tools/bench-affinity.mjs           # parser-affinity cache: cold vs warm, 10,000 iterations
```

| | Per line | Lines/s per core |
|---|---:|---:|
| Median shape | **141.5 µs** | ~7,066 |
| Mean | 249.8 µs | ~4,003 |
| p95 shape | 704.4 µs (`kv-format`) | ~1,419 |
| Slowest | 1,091.8 µs (`json-deeply-nested`) | ~915 |
| Fastest | 58.7 µs (`gelf`) | ~17,043 |

The cheap shapes are the structured ones with an early structural gate (GELF, iptables,
LEEF, Fortinet KV, Snort, RFC 5424: 59–83 µs). The expensive ones are JSON that has to be
parsed before the vendor can be decided (`json-minimal` 520 µs, `json-deeply-nested`
1,092 µs) and the generic key=value fallback (704 µs), which walks the whole chain.

**Parser affinity** (the per-source cache that remembers which parser last matched):

| Case | Cold µs | Warm µs | Speed-up |
|---|---:|---:|---:|
| Early-chain vendor (Fortinet KV, gate #9) | 102.6 | 57.9 | 1.8× |
| Late-chain vendor (HiddenLayer, gate #1042 of ~1,169) | 184.2 | 78.1 | 2.4× |
| Keyword-less key=value (generic fallback, full-chain worst case) | 638.7 | 116.1 | **5.5×** |
| Ugly bare syslog app line (late web-access gate) | 99.4 | 86.3 | 1.2× |
| LEEF (structural early gate — expected no change) | 101.8 | 113.4 | 0.9× |

43,912 hits, 0 misses, 0 divergences over the run. The cache pays most where the chain
is longest, and costs a few microseconds where a structural gate already short-circuits.

## 4. Correlation engine and the literal prefilter

```bash
DATABASE_URL=… npx tsx tools/bench-rules.ts 20000
```

Measured 2026-11-03 after the prefilter learned to read literals inside groups
(`server/lib/literalPrefilter.ts`, recursive `extractRegexRequiredSets`); the
2026-11-01 column is the same bench on the same box the day before.

| | 2026-11-03 | 2026-11-01 |
|---|---:|---:|
| Rules loaded (tenant `default`) | 1,311 | 1,311 |
| Rules with no sound literal — the always-evaluate **floor** | **28** | 333 |
| Rules evaluated per event (candidates) | 41.7 (13.7 literal-matched + 28 floor) | 27.2 + the floor's tenant share |
| Prefilter path, five runs | 89,504 – 119,601 events/s | 127,420 events/s (one run) |
| Full scan (every rule, every event), five runs | 46,912 – 80,771 events/s | 75,298 events/s |
| Soundness | ✅ prefilter match set == full-scan match set on all 20,000 events, every run | ✅ |

**What moved and what did not.** The floor fell twelve-fold: 1,404 of the
library's 1,452 regex conditions now yield a sound literal set, and
`tests/prefilter-reads-literals-inside-groups.test.ts` checks every one of them
against the benign corpus, the attack scenarios and each set member — 3,870,398
regex-versus-line checks, none unsound — on every CI run, while ratcheting the
floor against `tests/fixtures/prefilter-floor-baseline.json` so it only shrinks.
Throughput on THIS bench did not move outside the box's run-to-run noise (the
full-scan column alone spans 47k–81k across five back-to-back runs): the bench
corpus is attack-heavy by design, so its lines carry the literals of the rules
they are built to trigger and those rules are candidates either way. The gain is
on routine traffic, where an event now meets the 28 floor rules plus its own few
literal matches instead of 333. The benign-corpus bench (§6, 105,100 clean events)
still reports 0.00 % false positives after the change; its wall time did not
move either, because that bench is bound by writing its corpus to the database,
not by rule evaluation.

The 28 that remain are literal-less by construction — character-class patterns
(DGA labels, card numbers), two-letter alternatives (`OR|AND`), a `$` or `{`
that is too short on its own — and are the content-side work left.

## 5. Detection latency — event arrival to alert queryable

```bash
DATABASE_URL=… npx tsx tools/bench-detect-latency.ts
```

| | |
|---|---:|
| Samples / detected | 150 / **150** |
| Rules loaded | 2,510 (single-event shapes proven: 4 of 6 probe shapes, 4 rules) |
| min / mean | 7.6 ms / 14.3 ms |
| **p50 / p95 / p99** | **13.7 ms / 21.6 ms / 24.2 ms** |
| max | 28.8 ms |

Measured enqueue → alert `SELECT`-able, including the alert's database commit and a 1 ms
poll. This is **unloaded** latency: probes are issued serially, so it is the floor. The
immediate path is budgeted (`IMMEDIATE_EVAL_BUDGET`, ~1,000 EPS); past that, evaluation
defers to the batch lanes and latency rises to the lane flush interval (10 ms critical …
100 ms low). Single-event rules only — threshold, sequence and aggregation rules are
bounded by their own window and are not represented here.

## 6. Detection noise

### Single-event false positives over a benign day

```bash
DATABASE_URL=… npx tsx tools/bench-false-positives.ts
```

1,043 benign templates (web, DNS, firewall, auth, endpoint, cloud, mail, database,
monitoring — real vendor line shapes, curated) × 100 variants each, against 1,276 rules.

| | |
|---|---:|
| Clean events | 100,300 |
| **False-positive rate** | **0.00 %** |
| Baseline (`tests/fixtures/false-positive-baseline.json`) | 0 % over 89,200 — ✅ noise did not increase |

Rules do fire on the **policy** bucket — traffic a given SOC may or may not want alerted:
a DLP override, a `net use` to an admin share, `sudo` with the wrong password, a migration
that drops a table, a Lambda deploy, a USB stick, a security group opened to the world.
Those are tuning choices, listed by the harness, and are not counted as false positives.

### Threshold rules over a benign day

```bash
DATABASE_URL=… npx tsx tools/bench-threshold-false-positives.ts
```

The single-event rate says nothing about rules that count. This harness replays the same
benign templates at 60 events per hour per template for an hour (62,580 events, timestamps
spread evenly — the rate is an assumption about a small estate; `BENIGN_EVENTS_PER_HOUR`
models a different one), with a positive control (60 failed logins from one IP) to prove
the instrument can fire.

| | First pass (tree as found) | After the fix |
|---|---:|---:|
| Threshold rules | 209 | 215 |
| Rules that saw matching traffic | 32 (15.3 %) | 32 (14.9 %) |
| **Fired on attack-free traffic** | **1** — "Ransomware Pre-Deployment Reconnaissance" (critical), on the Veeam agent's `vssadmin list shadows` | **0** |
| Fired on policy traffic (tuning choices) | 3 | 3 — a nightly `pg_dump` by the backup account, an admin-share attribute read, a service-account offboarding |
| Positive control | fired ✅ | fired ✅ |
| Baseline (`tests/fixtures/threshold-fp-baseline.json`) | 0 → **red** | 0 → ✅ green |

The result is a claim about the 32 rules that saw traffic; 183 were never exercised by this
corpus and this harness says nothing about them. The one that fired is item 1 of
[what this campaign found](#what-this-campaign-found): the rule's second condition now
excludes a backup product or the task engine as the parent process, and the same run
proves the exclusion does not blind the rule — the positive control and the policy fires
are unchanged.

### Alerts per attack event

```bash
DATABASE_URL=… npx tsx tools/bench-alert-multiplicity.ts
```

Replays the detection-efficacy scenario set and counts how many rules fire on each
detected event — one attack, how many things to triage.

| | |
|---|---:|
| Detected events | 1,329 |
| **Alerts per detected event** | **1.39 mean** (baseline 1.48 — ✅ did not increase, coverage did not drop) |
| Worst single events | 5 alerts: an EDR sensor uninstall; Responder answering mDNS/LLMNR for WPAD |
| Rule pairs that co-fire on ≥ 80 % of their joint events | 3 — two PowerShell download-cradle rules (2/2), two "new service installed" rules (4/5), two Fortinet SSL-VPN rules (4/5) |

Two rules on one event is not automatically wrong — an EDR's own verdict and a
behavioural rule are different evidence. The co-firing pairs are the ones to judge.

## 7. Multi-node cluster drill — exactly-once drain, one leader, unclean failover

```bash
DATABASE_URL=… BENCH_SKIP_FAILOVER=1 npx tsx tools/bench-cluster.ts 1 20000
DATABASE_URL=… BENCH_SKIP_FAILOVER=1 npx tsx tools/bench-cluster.ts 4 20000
DATABASE_URL=… npx tsx tools/bench-cluster.ts 4 25000       # + SIGKILL the leader mid-drain
```

Each node is a real OS process in its own process group running the shipped primitives
(`leaderElection`, `ingestQueue`, `ingestQueueDrain`, `batchLogWriter`) against one
shared PostgreSQL, configured exactly as `docs/HA_AND_RECOVERY.md` §9 prescribes —
including, from this campaign on, `DB_CLUSTER_NODE_COUNT` (see
[what this campaign found](#what-this-campaign-found)).

| Run | Server | Nodes × events | Durable enqueue | Persisted / distinct | Aggregate end to end | Leaders | Failover |
|---|---|---|---:|---:|---:|---:|---|
| capacity | `max_connections` 300 | 1 × 20,000 | 20,000 in 0.65 s (30,581 EPS) | 20,000 / 20,000 | **2,558 events/s** | 1 | — |
| capacity | `max_connections` 300 | 4 × 20,000 | 80,000 in 0.98 s (81,384 EPS) | 80,000 / 80,000 | **3,125 events/s** | 1, never more | — |
| **unclean failover** | `max_connections` 300 | 4 × 25,000 | 100,000 in 1.35 s (73,910 EPS) | 100,000 / 100,000 | **3,574 events/s** | 1 at boot, 1 after | leader `SIGKILL`ed mid-drain, **node0 promoted in 1,342 ms** (1,000 ms poll); 0 duplicates, 0 lost |
| capacity, first pass | stock 100, nodes **undeclared** | 4 × 20,000 | 80,000 | — | ❌ `sorry, too many clients already`; drain timed out at 300 s | 1 | — |
| capacity, declared | stock 100 (20 slots/node) | 4 × 20,000 | 80,000 | — | ❌ per-node pools starved: `timeout exceeded when trying to connect`, threshold-waiter queues full, **`DETECTION LOST` logged**; drain timed out | 1 | — |
| failover, declared | stock 100 (20 slots/node) | 4 × 25,000 | 100,000 | — | ❌ same starvation | 1 | not reached |

**The correctness properties held every time the run completed**: every enqueued event was
persisted exactly once across four concurrently draining nodes, there was never more than
one leader at any instant (every transition replayed), and an unclean `SIGKILL` of the
leader — not a graceful unlock — was followed by a survivor taking the session advisory
lock within about one poll interval. Those are properties of the code and the harness
asserts them; the throughput is recorded, never asserted.

**The stock server could not run this topology, and the product said so.** On a
100-connection PostgreSQL, four undeclared nodes oversubscribed the server (first pass);
four *declared* nodes fit — 20 slots each — but 14 main connections per node is not
enough for the drain → correlation → threshold-check path under an 80,000-event burst:
`pg` connect timeouts, the per-tenant threshold-waiter queue filling (1,000 waiting keys,
2,000 dirty recounts), and the pipeline's own `DETECTION LOST — … detection-completeness
SLO breach` error, which is the loud failure the budget is designed to produce instead of
silent loss. Raising `max_connections` to 300 (the `docs/CONFIGURATION.md` tuned block
says 200+; §9's multi-node block says to size it for all nodes combined) gave each node
63 slots and every run completed. Size the database for the fleet before adding nodes,
or put PgBouncer in front; `DB_CLUSTER_NODE_COUNT` makes a topology that cannot fit
refuse to start in production rather than fail like this under load.

**Scale-out is not what this measures.** One node did 2,558 events/s end to end; four
nodes on the same 4 vCPUs did 3,125 — every node shares one host's CPU and one
PostgreSQL, so the drain → COPY path saturates the shared database exactly as expected,
and the harness prints that caveat itself. A true horizontal figure needs one member per
host against a database with headroom. The 2.1008.0-era run on a different box reported
~7,000 events/s for the same shapes; the difference is the box.

During the 4-node capacity run on the sized server, 17 `saveAIInsights batch insert
error` lines were logged (the pipeline's AI-insight annotations for brute-force
detections, not ingested events — persisted = enqueued held). The log line carries the
query but not PostgreSQL's cause, and the same insert succeeds when run by hand; this is
recorded here as observed and unexplained.

## 8. Case management under concurrent analysts

```bash
DATABASE_URL=… npx tsx tools/bench-case-analysts.ts --quota 0 --profiles 10,25,50 --cases 2000 --seconds 20 --think-ms 300 --diag
DATABASE_URL=… npx tsx tools/bench-case-analysts.ts --quota 0 --profiles 10,25,50 --cases 2000 --seconds 20 --think-ms 0 --diag
```

The question this answers: *what happens when a whole SOC works the case queue at once?*
The harness boots the real Express app in-process, seeds one tenant with N analysts
(distinct users) and 2,000 cases (30 % offense-linked, 0–6 timeline rows and 0–3 evidence
rows each), and drives the requests the Cases and Case Detail pages issue: queue + summary
tiles + assignee list on mount, open a case, comment, take next, change status/priority,
search, assign, page, resolve. Every write goes through the real routes, so every open
rescores the case, every comment bumps the counters, every take-next contends on
`FOR UPDATE SKIP LOCKED`, and every resolve credits the analyst's metrics. One server
worker (production runs up to 8), PostgreSQL on the same box, loopback HTTP, nearest-rank
percentiles in ms, 20 s per timed scenario, analysts staggered over 2 s.

### Humanlike pace — one action every ~0.45 s per analyst (a fast clicker)

| Analysts | req/s | Open case p50 / p95 | Comment | Queue page | Take next | Status / priority | Search |
|---:|---:|---|---|---|---|---|---|
| 10 | 34 | **23 / 124** ³ | 21 / 119 | 27 / 273 | 30 / 65 | 25 / 134 | 47 / 86 |
| 25 | 86 | **28 / 81** | 28 / 85 | 29 / 64 | 33 / 98 | 28 / 79 | 91 / 657 |
| 50 | 114 | **201 / 481** | 173 / 457 | 120 / 324 | 207 / 457 | 223 / 487 | 334 / 533 |

³ The 10-analyst profile runs first and carries the warm-up (JIT, plan cache, cold
buffers): its p50s are the lowest of the run and its p95s are not representative — the
25-analyst row is the one to quote for a small SOC.

Zero server errors, zero transport errors at every size. At 50 analysts the box is already
saturating (event-loop lag p95 129 ms, up to 5 queries waiting for a connection), which is
why the 50-row is 7× the 25-row rather than 2×.

### Saturation — no think time at all (the ceiling of this box)

| Analysts | req/s | Open case p50 / p95 | Comment | Queue page | Take next | Status / priority | Search |
|---:|---:|---|---|---|---|---|---|
| 10 | 110 | 102 / 161 | 88 / 137 | 64 / 110 | 101 / 148 | 105 / 156 | 129 / 304 |
| 25 | 106 | 308 / 461 | 231 / 401 | 141 / 236 | 236 / 356 | 255 / 443 | 322 / 504 |
| 50 | 118 | 586 / 768 | 450 / 639 | 278 / 831 | 458 / 657 | 458 / 686 | 469 / 639 |

Throughput plateaus at **~110–120 requests/s** whatever the analyst count — this 4-vCPU
box saturating on the queue page's `SELECT … FROM cases` and its `COUNT(*)` for
`X-Total-Count`, plus WAL commits on the activity inserts and counter updates — not a lock
or a pool limit: the 50-connection pool queued at most 17 requests and event-loop lag
stayed under 62 ms at p95 (one 615 ms spike). The 2026-09-26 box reached ~300 req/s on
the same harness; latency under saturation is queueing, and it scales with hardware.

### Concurrency correctness — the part a single-user test cannot show

| Scenario | 10 | 25 | 50 |
|---|---|---|---|
| **Everyone presses "Take next" in the same instant** — distinct cases handed out, all reflected in `assigned_to` | 10 / 10 | 25 / 25 | 50 / 50 |
| …p95 of that press | 392 ms | 220 ms | 282 ms |
| **Everyone opens the SAME hot case at once** (5 rounds) — p50 / p95 | 73 / 90 ms | 165 / 178 ms | 251 / 299 ms |
| …vs opening different cases under saturation — p50 / p95 | 108 / 160 ms | 340 / 475 ms | 571 / 813 ms |
| `activity_count` / `evidence_count` vs the real rows after the run's concurrent writes | exact | exact | exact |
| 50 idle analysts polling the queue page (200 req/min, forever) — queue p95 | | | 497 ms, 194 queries waiting for a connection at the poll instant |

`FOR UPDATE SKIP LOCKED` held at 50 simultaneous presses: no two analysts were handed
the same case. Opening the same case as 50 people — which rescores it and reconciles its
SLA on every read — was again *faster* than opening 50 different ones (299 vs 813 ms
p95): the row-level serialisation is short and the row is hot in cache. The idle-polling
row is the one to read before sizing: 50 open tabs are 200 requests a minute with nobody
clicking, and they arrive together.

### What the wait-event sampler saw

With the gamification table present (it was missing in the first pass — item 4 of
[what this campaign found](#what-this-campaign-found)), the 2026-09-26 observation
reproduces: after the queue page's `SELECT` and `COUNT(*)`, the next most common thing
in `pg_stat_activity` under saturation was the resolve credit's transaction sitting
`idle in transaction` across `begin` → `select soc_analyst_metrics` → `update` →
`insert soc_scored_actions` (roughly 90 of 150 samples carried one). It never failed a
request here; it is pool pressure a burst of resolves does not need, and the
`POST /api/cases/:id/activities` full-timeline read noted then is unchanged.

### The limit you would have hit first: the per-tenant API quota (changed by the 2026-09-26 run)

Every request is counted against `TENANT_DEFAULT_QUOTA`. When the case benchmark first
ran, the default was **1,000 requests/minute per tenant** — the whole SOC's budget on a
single-organisation install, and the UI spends it on its own (the Cases page polls the
queue and summary every 30 s, a Case page polls the case every 30 s and its SOAR runs
every 15 s). At that default, 25 fast clickers saw **82 %** of their requests refused with
`429 tenant_quota_exceeded`, and 50 analysts at a human pace saw 60 % — while the hardware
was nowhere near its ceiling. Rule of thumb from that run: **≈25 requests/min per active
analyst plus 4–6/min per idle open tab**, so 1,000/min supported roughly 35–40 analysts.

**What changed:** a single-organisation install (deployment shape `single_org`, or a lone
tenant with no shape chosen) skips the tenant quota entirely — the per-user, per-IP and
per-API-key limits remain — and the default for servers that tenants share is
**10,000/min**. A shared (MSSP) server still caps a tenant whose `api_quota_per_minute` is
`NULL` at that default; set the column (superadmin, `PATCH /api/tenants/:id`; `0` =
unlimited) to override per tenant. This campaign ran with `--quota 0` so the hardware,
not the quota, is what the tables above measure.

## 9. BLADE microbench

```bash
npx tsx tests/blade-perf.bench.ts
```

| `buildBaseline` (single-pass mean / stddev / min / max) | Two-pass | Single-pass | Speed-up |
|---|---:|---:|---:|
| n = 10 | 1.023 µs | 0.266 µs | 3.8× |
| n = 100 | 15.1 µs | 0.437 µs | 34.6× |
| n = 1,000 | 245.7 µs | 3.41 µs | **72.1×** |
| n = 10,000 | 3,302.6 µs | 47.8 µs | 69.1× |

Detector inner loop: `port_scan` over 10,000 synthetic logs, 3,251 µs per call.

### Parse and normalise across releases (2026-11-16)

The table above is this campaign's record and is left as measured. On
2026-11-16 the parser chain and the normaliser were reworked (no exception per
clock time when scanning for addresses; the text chain cut into parts the
engine can compile; key-lookup patterns compiled once; the record's keys
indexed once per normalise), and the same code was timed against three older
commits **on one box** — a 2-core cloud VM, not the 4-vCPU host of §Environment,
so compare the columns with each other and not with the table above.

Per line, single thread, the server's esbuild bundle, 6,000 warm-up calls then
the median of five runs of 3,000; `parseLogLine` with a source key, then
`normalizeParsedLine` on its result. µs, parse + normalise:

| Line | 2.1214.0 (Sep 1) | 2.1392.0 (Oct 16) | Nov 15, before | Nov 16, after |
|---|---:|---:|---:|---:|
| sshd syslog | 10 + 13 | 13 + 44 | 17 + 45 | 12 + 16 |
| RFC 5424 | 17 + 12 | 25 + 45 | 21 + 44 | 12–13 + 15–21 |
| CEF | 22 + 16 | 33 + 35 | 28 + 44 | 17 + 15–16 |
| Apache access | 26 + 15 | 34 + 46 | 31 + 42 | 17–23 + 17 |
| key=value firewall | 15 + 17 | 23 + 35 | 20 + 46 | 13 + 16 |
| JSON application log | 314 + 14 | 333 + 46 | 179 + 45 | 39–41 + 15 |
| Text no parser claims | 844 + 15 | 893 + 42 | 835 + 42 | 106–107 + 14–18 |

Read it honestly:

- Normalising **got slower between September and October** (12–17 µs to 35–46)
  as field spellings were added, and is back to 14–21. Against September the
  common text formats are roughly level; the gain there is that regression undone.
- The step change is JSON that no vendor parser claims early, and text nothing
  claims: six to eight times faster than any older commit measured.
- The same day's `node tools/bench-parsers.mjs` (32 shapes, **500** iterations
  each, so largely cold code) on that box: median 30.1 µs, mean 74.4, p95 414.0,
  slowest 436.7 (`json-deeply-nested`); the Oct 16 commit on the same box:
  median 49.4, mean 112.9, p95 345.6, slowest 846.6. Cold, the gain is about
  1.5×, not the 2–7× of warm code, and `json-minimal` (320 µs) and `kv-format`
  (299 µs) are still the expensive shapes there.
- These are application CPU for two steps. Writing the row costs more than both
  (83–108 µs through the COPY path on that box) and did not change; see
  [docs/POSTGRES_PERFORMANCE.md](docs/POSTGRES_PERFORMANCE.md).

## 10. Plain-English log search (2026-11-16)

Measured on the 2-core VM of §3's cross-release table, not the campaign host:
500,000 synthetic events for one tenant spread over seven days (sshd, web
access, firewall, Windows logon, application lines), stock PostgreSQL 16, every
shipped index present. The question goes through the built-in translator
(`translateNaturalLanguageToExQL`) and the result through `executeExQL`. Three
runs each; the first includes warm-up.

| Question | Becomes | Run (ms) |
|---|---|---:|
| failed logins from 10.0.20.140 in the last 24 hours | `auth ip:10.0.20.140 message:fail last 24h` | 175 · 8 · 4 |
| top source IPs in the last hour | `last 1h \| top 10 sourceIp` | 14 · 8 · 14 |
| show me errors from the firewall today | `firewall level=error today` | 94 · 27 · 33 |
| how many failed logins per user this week | `auth message:fail this week \| count by user` | 132 · 101 · 91 |
| what did user37 do yesterday | `user37 yesterday` | 530 · 508 · 478 |
| anything mentioning dropper.exe | `"dropper.exe" last 7d` | **3,687 · 3,623 · 3,554** |

Translating the question costs 20–80 µs. Not measured: the model's own latency
on the AI path (no model was configured on that box). Its database half
(`executeNlIntentSearch`, after a model has produced the intent) ran in 3–92 ms
for field-based intents and 380–830 ms for free-text ones.

**The slow case is by design, and it scales with the window.** A bare word is
matched anywhere in the event — message, every column, the raw and the
normalised record — so PostgreSQL reads every event of the tenant in the time
range: about 7 µs per event here. The trigram index on `message` is not used by
that search; a search of `message` alone for the same word uses it and returns
in milliseconds. A busy tenant searching a week by bare word will wait longer
than this table shows.

**The fast case is the default (2026-11-18).** Unless `ENABLE_KEYWORD_SEARCH_INDEX=false`,
ExSIEM builds one trigram index over the whole event's text, and a bare word then asks it first.
`tools/bench-keyword-search.ts`, 500,000 events built by the real parser and normaliser,
same 2-core machine, three runs each:

| Question | What it is | Without the index (ms) | With it (ms) | Events found |
|---|---|---:|---:|---:|
| `"dropper.exe" last 7d` | a rare word, in the message | 8454 · 7762 · 7736 | 31 · 24 · 17 | 40 |
| `needle-rawonly-7731 last 7d` | a rare word, only in the raw record | 8380 · 8651 · 8656 | 15 · 9 · 8 | 10 |
| `needle-nponly-5599 last 7d` | a rare word, only in the normalized document | 9038 · 8807 · 8971 | 14 · 9 · 11 | 10 |
| `user35 last 7d` | a word on about 1 event in 200 | 4599 · 4550 · 4519 | 86 · 75 · 75 | 2500 |
| `dropper.exe user77 last 7d` | two words, never together | 5834 · 6528 · 6080 | 22 · 25 · 23 | 0 |
| `zzznotthere last 7d` | a word that is not there | 7804 · 7664 · 7615 | 14 · 6 · 8 | 0 |
| `sshd last 7d` | a common word (1 event in 5) | 3011 · 2811 · 2977 | 1506 · 1539 · 1367 | 100000 |

Every question found the same number of events both ways; the tool asserts that and exits
non-zero otherwise. What it costs: inserting 50,000 rows took 10.7 s without the index
(214 µs a row) and 22.1 s with it (441 µs a row; 408 on another run) — about twice. The
index was 216 MB against a 558 MB table and took 83 s to build. The unindexed times here
are longer than the 3.6 s in the table above because these events carry larger normalized
documents; both were measured, on different datasets.

## What this campaign found

Running every harness on one tree found one detection defect and three harnesses that
were measuring something other than the shipped path. All four are fixed in the commit
that published this file, each with a gate.

1. **A critical threshold rule fired on a backup product doing its job.** "Ransomware
   Pre-Deployment Reconnaissance" (critical, 3 matches in 30 minutes, counted tenant-wide)
   matched three routine lines the benign corpus added in 2.1366.0 — a Veeam agent listing
   shadow copies before it takes one, a scheduled job mapping the backup share, a monitor
   reading the backup product's registry key — so a normal night fired a P1. The threshold
   benchmark had been red on `main` since that corpus change. The rule now excludes a
   parent that is a backup product under `Program Files` or the task engine under
   `System32`, on both surfaces the engine reads (the parsed `parent=` and the raw
   `ParentImage:`); a copy dropped in a user or temp directory is not excluded, and the
   destructive verbs are still caught by the shadow-copy-deletion rules. The first
   attempt at the exclusion used `\S*` for the path and could not cross the space in
   `Program Files` — the benchmark caught that too.
2. **The cluster drill ran a topology the runbook forbids.** Four nodes that never declared
   `DB_CLUSTER_NODE_COUNT` each claimed the whole 85 % of a stock 100-connection server
   (4 × 70 = 280 slots) and the capacity run died of `sorry, too many clients already`
   mid-drain; a second attempt got through with the same error in its log. The harness
   now declares the fleet size to every node — 20 slots each, 80 of 97 — and
   `docs/HA_AND_RECOVERY.md` §9 lists the setting it had omitted.
3. **Staging-mode ingest reported 43,100 EPS with every row lost.** `bench-ingest-worker.ts`
   never started the staging flusher (only the real server did), so all 100,000 rows sat
   in `security_logs_staging` and none reached `security_logs`. The worker now runs the
   flusher alongside ingest, as production does, and reports the end-to-end rate beside
   the COPY-only one (section 2).
4. **Every case resolve logged a failed analyst credit** because `soc_analyst_metrics` is
   created at server boot by a registration the case harness never called. Off the request
   path, so the latencies were real; the side effect was not. The harness creates it now.

`tests/bench-harnesses-run-the-shipped-path.test.ts` pins 2–4.

## Honesty notes — read before quoting these numbers

- **One box for everything.** PostgreSQL, the application, the ClickHouse shim and the
  object-store shim shared 4 vCPUs. Every throughput figure is a single-host saturation
  point, not a capacity claim; the ratios between configurations and the correctness
  properties (zero loss, exactly-once, one leader, 0.00 % noise) are what transfer.
- **ClickHouse runs behind a dev shim.** `tools/ch-dev-server.py` embeds the real engine
  (chdb) — storage format and query semantics are genuine — but its HTTP front door
  serializes inserts. Dual-write EPS is a floor; CH query latency through the shim is not
  representative of a production `clickhouse-server`.
- **The object store is local.** `tools/s3-shim.mjs` exercises the full client path (SigV4
  signing, path-style URLs, HTTP round trips, SSRF-guarded fetch) but sits on local disk —
  cold-query latency excludes WAN round trips to real S3 (typically +50–200 ms per object
  fetch, amortized by the per-query object cap).
- **Hot bytes/event were measured without `VACUUM FULL`**, unlike the 2.583.0 run. Both
  figures are stated above.
- **Synthetic (but realistic) corpora.** Five real log shapes for ingest; curated vendor
  lines for the detection harnesses. Real compression ratios vary with log mix; real
  estates see techniques and bespoke applications the corpora omit, so the noise figures
  are lower bounds on noise, not guarantees.
- **The detection-latency figure is unloaded**, the threshold-noise rate is an assumed
  60 events/hour/template, and threshold rules are excluded from the single-event noise
  and multiplicity figures by construction. Each harness prints these caveats itself.
- **Not run in this campaign:** `tools/bench-hec-ingest.mjs` and `tools/page-perf-scan.mjs`
  need a running server with a browser session; the database-failover drill and a true
  one-member-per-host scale-out run need more than one box. The first 4-node capacity run
  and the first staging pair are reported above as failures, not folded into the tables.

---

## Earlier campaigns, for the record

Kept because their hardware differs from the box above; compare ratios, not absolutes.

### 2.583.0 — the first end-to-end cross-tier run (2026-07-26)

4 vCPU (Intel Xeon @ 2.10 GHz) / 16 GB VM, PostgreSQL 16 stock, same harness and dataset
as section 1.

| | Measured |
|---|---|
| Ingest PG-only / PG + CH / PG + CH over 500k | 19,025 / 9,651 / 6,348 events/s, 0 loss |
| Tiering | 500,000 rows → 100 objects, 20.7 MB, **17.6×**, 41.4 B/event, 1,478 rows/s; PG 457.8 → 65.5 MB |
| Queries p50 | recent 4 ms · 95d search 81 ms · needle 196 ms · tail 745 ms · oldest-first 719 ms · source-IP pivot 802 ms |
| Economics | $0.95 / $0.17 per billion events-month cold; hot 655 B/event after `VACUUM FULL`, $52.41 |

That first execution caught a critical product defect 1,214 source-level invariants had
never seen: the batch writer's COPY path wrote `storage_tier` as NULL, so every
batch-ingested log was permanently exempt from the retention lifecycle. Fixed in 2.583.0.
That is why this benchmark runs the real pipeline instead of mocks.

### Staging-mode ingest (2026-08-26)

4 vCPU / 15 GB container, stock PostgreSQL 16, `tools/bench-ingest-worker.ts`, 100k events:
default path 9,516 events/s; `SYSLOG_STAGING_TABLE=true` 72,109 events/s **into the
staging table**. That harness did not run the flusher, so the second figure was COPY
acceptance only — the same half-measurement this campaign corrected (section 2). The
7.6× ratio between them is the cost of maintaining the indexes, and still holds as a
statement about COPY alone.

### Case management under concurrent analysts (2026-09-26)

4 vCPU / 16 GB container, Node 22, one worker, PostgreSQL 16 stock on the same box,
`pg_test_fsync` ≈ 0.2 ms per commit.

| Pace | Analysts | req/s | Open case p50 / p95 |
|---|---:|---:|---|
| humanlike (0.45 s) | 10 / 25 / 50 | 38 / 93 / 183 | 10 / 20 · 9 / 21 · 15 / 47 ms |
| saturation (no think time) | 10 / 25 / 50 | 241 / 279 / 306 | 49 / 75 · 120 / 160 · 250 / 320 ms |

That run is the one that measured the 1,000/min tenant quota refusing 60–82 % of a SOC's
requests and changed the default (section 8). Its wait-event sampler also recorded that the
gamification credit held a connection idle-in-transaction during ~30 % of saturation
samples, and that posting a case activity read the whole timeline to return one row.

## 10. Threshold rules under a many-key burst — the streaming engine against the recount

```bash
DATABASE_URL=… npx tsx tools/bench-threshold-burst.ts 5000 5      # 5,000 source IPs × 5 events
DATABASE_URL=… npx tsx tools/bench-threshold-burst.ts 1000 50     # 1,000 source IPs × 50 events
THRESHOLD_ENGINE=waiters DATABASE_URL=… npx tsx tools/bench-threshold-burst.ts 5000 5
```

One threshold rule — "5 matching events from one source IP in 5 minutes" — and
`keys` distinct IPs that each send exactly that many events, written to
`security_logs` and correlated as drained rows, unpaced. Every key must fire
exactly once. Measured 2026-11-03 on the environment above (PostgreSQL on the
same box, `max_connections` 300).

| Shape | Engine | Every key fired | Keys lost | Alert latency p50 / p95 (alert row − key's last event) | Engine's own view |
|---|---|---|---:|---|---|
| 1,000 × 5 | streaming | yes | 0 | 3.1 s / 5.0 s | 6 flushes, max flush lag 240 ms |
| 1,000 × 5 | recount (`THRESHOLD_ENGINE=waiters`) | yes, 5.6 s after the feed | 0 | 3.4 s / 5.4 s | 0 dropped, 0 deferred |
| **5,000 × 5** | **streaming** | **yes** | **0** | 18.5 s / 33.8 s | 26 flushes, **max flush lag 252 ms** |
| **5,000 × 5** | recount | **no — 3,178 of 5,000 in 300 s** | **1,822** | 33.5 s / 65.6 s | **1,821 DETECTION LOST**, 2,000 deferred |
| 1,000 × 50 | streaming | yes | 0 | 3.1 s / 4.3 s | 52 flushes, max flush lag 249 ms |
| 1,000 × 50 | recount | yes, 4.8 s after the feed | 0 | 5.3 s / 6.0 s | 0 dropped |

**What changed.** The recount evaluated each (rule, group) key by re-reading
the window from `security_logs` (up to 20,000 rows) and re-running the rule,
twelve at a time, with 1,000 keys allowed to wait per tenant; past that a key
was deferred and, when the deferral budget filled too, declared lost. At 5,000
keys that budget is what the table shows. The streaming engine
(`server/thresholdCounters.ts`) counts each match into an event-time bucket in
PostgreSQL, flushes every pending key in one statement and reads every touched
key's window in one more, so its work is proportional to distinct keys per
flush and `security_logs` is never read; nothing waits and nothing is lost.

**Read the latency column correctly.** The engine decided every crossing
within one flush interval of the feed (the "max flush lag" column, ~250 ms).
The seconds in the latency column are **alert creation**: each crossing becomes
an alert row plus its offense, about 15 ms each, through a bounded queue of 8
(`THRESHOLD_FIRE_CONCURRENCY`), so 5,000 simultaneous crossings take ~35 s to
all have a row. That is throughput of the alert path, not of detection, and a
5,000-alert burst from one rule is the case offense stitching exists for.

**The recount is still there** behind `THRESHOLD_ENGINE=waiters` for one
release; its scheduler, bounds and dirty-recount obligations are unchanged.

## 11. Exact grouping by computed fields — and ExQL against the database (2026-12-26)

```bash
DATABASE_URL=… npx tsx tools/bench-exact-grouping.ts 400000
DATABASE_URL=… npx tsx tests/exql-agrees-with-the-database.test.ts
```

**A different box from the campaign above:** 2 vCPU, 7 GB RAM, PostgreSQL 16 on
the same host with a 3.5 GB database already in it. The seconds below do not
compare with any other section; the verdict column is what transfers.

Some groupings have no SQL form, because the field exists only after the row has
been read — a `rex` capture, an `eval`, a `bin`, a filter on a computed field.
The engine works them out in memory over a pool of 50,000 rows. Until
2026-12-23 a query that matched more than the pool answered from the newest
50,000 rows and said nothing; over a week of 436,430 simulated events
`rex "Failed password for (?P<who>…)" | top 5 who` found no account at all.
Counts, sums, minimums, maximums and averages add up, so those are now read a
pool at a time and merged (`server/exqlSlicedAggregate.ts`).

400,000 events in one tenant, written in clusters of 100 that share a timestamp
(so every place a pool stops is inside a cluster), each shape compared with the
SQL that means the same thing:

| Shape | Seconds | Groups | Against PostgreSQL |
|---|---:|---:|---|
| `rex` capture \| `top 5` | 4.8 | 5 | exact |
| `eval` \| `count by` \| `sort` | 5.5 | 24 | exact |
| `eval` \| `stats avg(port) by` | 6.5 | 23 | exact |
| `eval` \| `stats max(port) by` \| `where` | 4.7 | 23 | exact |
| computed filter \| `stats count as …, max(port) as … by` | 4.5 | 3 | exact |
| computed filter \| `stats count` | 4.6 | 1 | exact |
| `bin` \| `count by` | 3.3 | 7 | exact |
| `eval` \| `stats distinct(port) by` | 0.5 | 23 | **a sample** — the result says 50,000 of 400,000 |
| `eval` \| `stats p95(port) by` | 0.5 | 23 | **a sample** — the result says 50,000 of 400,000 |

The first run of this harness returned one group where there were 23 for the
average: the grouping field was named `host`, which is also a spelling of a
column, and the multi-statistic path grouped by the column. Fixed in the commit
that added the harness.

**The standing check.** `tests/exql-agrees-with-the-database.test.ts` runs on
every commit: 60,000 events, 108 query shapes — every filter shortcut, operator,
boolean form, grouping, statistic, computed field, page and absolute time range
— each asked of ExQL and of PostgreSQL, all 108 required to agree. It takes
about 25 seconds.

**Bounds.** A sliced aggregate stops at 2,000,000 matching rows or 60 seconds
and then returns the sample with its warning. It covers the hot and warm tiers,
as every in-memory aggregate does. A join's right-hand side is read up to 10,000
rows.
