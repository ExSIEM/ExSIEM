# Petabyte-Scale Roadmap

Goal: make ExSIEM the best-proven high-volume SIEM — not by claiming numbers,
but by shipping an architecture whose every stage is live-verified and whose
benchmarks are reproducible by anyone.

## The math (honest)

| Quantity | Value |
|---|---|
| 1 PB/day at ~500 B/event | ~23,000,000 EPS sustained |
| Proven single-node pipeline (PG COPY path, CI-enforced) | 12,800 EPS, 4 cores, 0 drops |
| FAST_LANE header-only config ceiling | 500,000 EPS (config exists; full-parse path is the real target) |

Nobody serves 23M EPS from one box. PB/day is an *architecture* property:
column-store ingest, horizontal parse lanes, object-storage economics, and a
query planner that federates tiers. Incumbents get there with exactly those
pieces — and hide their per-node numbers behind sales calls. ExSIEM's edge is
publishing reproducible ones.

## Phase S1 — ClickHouse as the primary at-scale event store  ✅ (v2.424.0)

PostgreSQL stays the control plane (tenants, alerts, cases, detection state)
and the hot buffer; ClickHouse is the complete raw event store.

Shipped and live-verified in v2.424.0:

- **The CH tier actually works against a real engine now.** First-ever live
  bring-up (embedded ClickHouse 25.8 via `tools/ch-dev-server.py`) surfaced
  three latent wire-format defects that unit tests could never catch and that
  would have broken any stock clickhouse-server deployment:
  1. inserts sent ISO-8601 `Z` timestamps that `date_time_input_format=basic`
     rejects → every batch insert threw → dual-write permanently degraded to
     PG-only (fixed: client sends `date_time_input_format=best_effort`);
  2. `{x:DateTime64(3)}` typed query params rejected ISO-`Z` strings
     (Code 457) → every time-bounded CH query failed → ExQL fan-out silently
     served zero CH rows (fixed: `parseDateTime64BestEffort({x:String})`);
  3. read-back returned naive local-zone strings → CH-tier rows skewed by the
     server/client TZ offset (fixed: epoch-ms over the wire, ISO-UTC out).
- **Dual-write parity proven under load**: syslog → Piscina workers →
  batchLogWriter writes CH (raw store) + PG (metadata, `raw_payload` nulled);
  under a 67k-EPS burst and a 4k-EPS flood-limited run the PG and CH row
  counts matched exactly (zero tier divergence), and a paced run inside the
  per-source thresholds delivered **4,000/4,000 (100.0%)** to both stores.
- **CH-primary read mode** (`EXQL_CH_PRIMARY=on`): ExQL consults ClickHouse
  for every time-bounded query, not just past the warm boundary — the PB-scale
  posture where PG holds only a small hot buffer. Merge semantics unchanged
  (PG wins id overlaps; residual filters re-apply), so the flag can only ADD
  rows PG no longer retains. CH-served rows are labeled
  `storageTier:"clickhouse"`.
- **Schema v2 codecs**: `timestamp CODEC(DoubleDelta, ZSTD(1))`,
  `message CODEC(ZSTD(3))` — with idempotent `MODIFY COLUMN` reconciliation
  for existing tables. Log text compression is a large slice of $/PB.
- **`tools/ch-dev-server.py`**: ClickHouse-HTTP-compatible dev server backed
  by chdb (the full ClickHouse engine as a library). `pip install chdb` is the
  only dependency — the entire CH tier runs and is testable in any dev/CI
  environment with no clickhouse-server binary and no Docker
  (`npm run ch:dev`).
- **`tests/clickhouse-live.test.ts`** (17 checks, self-skips without
  `CLICKHOUSE_URL`): ISO-Z inserts, exact-ms UTC round-trip, search push-down,
  tenant isolation, tenant-scoped enrichment mutations, retention-delete
  cutoff semantics. Gate invariants #521–#524 lock the durability
  (`wait_for_async_insert=1`), wire-format, fan-out gating, and
  mutation-tenant-scoping contracts.

Caveat, stated plainly: throughput through the Python dev shim is a
correctness harness, not a ClickHouse-server benchmark. The proven pipeline
number remains 12.8k EPS (PG COPY, 4 cores); CH-server EPS/node claims wait
for the S3 harness against a real clickhouse-server.

## Phase S2 — Go firehose parse lane  ◐ (contract + punt shipped in v2.425.0)

`go-processor/` (Kafka consumer → parser → ClickHouse writer) is the
high-volume lane. Shipped so far:

- **Fidelity contract, enforced**: `tools/parity-go-node.mjs` +
  `go-processor/cmd/parity` run every CI-corpus line through BOTH parsers —
  the Go lane may PUNT (`ParserUsed=="raw"`), but any identity field it does
  extract must agree with the Node vendor chain. Current corpus result:
  293 claims / 293 agree / 385 punts / **0 mis-claims**.
- **Punt topic**: `PUNT_TOPIC` (Go side) forwards unparseable lines to Kafka
  instead of freezing them as raw; produce failure falls back to store-raw
  (defer fidelity, never lose data). `PUNT_CONSUMER=on` (Node side) runs
  punted lines through `processIngestedLogs` — the same gate/UUID/dual-write
  path as every other ingest surface, so custom parsers + AI promotion apply.
- **Measured**: ~7.5µs/line mixed workload single-goroutine on a 4-core
  dev box ≈ 133k EPS/core (JSON 4.0µs, CEF 8.1µs) — vs Node's ~50k EPS/core
  warm-affinity. Consumer groups scale linearly per partition.

- **Top-vendor formats ported (v2.426.0)**: Cisco ASA/FTD/IOS, Linux auth
  (sshd/sudo/systemd/CRON/pam), Palo Alto CSV, FortiGate, SonicWall, Juniper,
  Meraki — plus contains-gates for syslog-headered CEF/LEEF. Corpus punt rate
  56.8% → 46.0% at 0 mis-claims (366/366 identity-field agreement); real
  traffic, dominated by exactly these families, punts far less than the
  long-tail-heavy corpus.

## Phase S3 — Reproducible benchmark harness  ✅ (v2.427.0)

`bench/pb-harness/` — `docker compose up` topology (loadgen → Redpanda →
go-processor → ClickHouse), designed so the numbers can't quietly lie:

- seed-deterministic corpus-shaped traffic mix; only Kafka-ACKed events
  count as produced;
- `measure.sh` verifies stored == produced (a stalled drain exits 1 as a
  DETECTED DROP) and prints the $/PB/day arithmetic with the formula;
- the ClickHouse schema mirrors the production DDL byte-for-byte.

Executed here (4-core Xeon @2.10GHz, 30s sustained, parse-lane mode):
**189,478 EPS, 5.68M lines, 0 errors** (~47k EPS/core, realistic mix).
The full Kafka→ClickHouse end-to-end run needs a host that can pull
container images — one `docker compose up` away anywhere else.

Remaining: publish end-to-end numbers from real multi-node hardware
(EPS/node × node count, ingest-to-searchable p95, $/PB) using this harness
as the receipt printer.

## Phase S1b — HA + query acceleration  ✅ (v2.434.0)

- **`CH_REPLICATED=on`**: `ReplicatedMergeTree` + ClickHouse Keeper — parts
  on ≥2 replicas, exactly-once retried inserts via block dedup. Engine-only
  change; `docker-compose.ha.yml` ships the working Keeper + 2-replica
  topology with a kill-a-replica chaos step verified by `measure.sh`.
- **Pivot projections** (`CH_PIVOT_PROJECTIONS`, default on): alternate
  `(tenant_id, source_ip|user, timestamp)` sort orders inside the same
  table. Live-proved at 300k rows: user pivot = primary-key binary search
  via `proj_by_user`, 5/36 granules; row-set equivalence vs projections
  disabled; `raw_line` excluded to bound storage.

## Phase S3 — Scale-out proof + published benchmark harness

- In-repo, `docker compose up`-reproducible harness: synthetic corpus replay
  at target EPS; measures EPS/node, ingest-to-searchable p95, query p95 on
  100 TB+, and $/PB/day.
- Multi-node topology: N ingest nodes → Kafka → M parse nodes → ClickHouse
  cluster → Parquet/object-storage cold tier (the existing
  `coldTierQuery`/`federatedSearch` path).
- "Better than anyone" means receipts: no SIEM vendor publishes reproducible
  PB benchmarks. This harness is the competitive weapon.

## Operating modes recap

| Mode | Env | Posture |
|---|---|---|
| PG-only (default) | — | Single node, up to ~12.8k EPS proven |
| Dual-write | `CLICKHOUSE_URL` | CH = raw store + long-range tier, PG = hot/warm + control plane |
| CH-primary read | + `EXQL_CH_PRIMARY=on` | CH consulted on every time-bounded query; PG shrinks to hot buffer |
| Firehose (S2) | + `KAFKA_BROKERS` | Kafka → go-processor fleet → CH; Node parses the long tail |
