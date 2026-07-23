# ExSIEM Petabyte-Scale Benchmark Harness

Reproducible-by-anyone throughput receipts for the firehose lane:
**loadgen → Redpanda (Kafka API) → go-processor → ClickHouse**, with
zero-drop verified by counting, not assumed.

No SIEM vendor publishes reproducible PB-class benchmarks. This harness is
the receipt printer: every number it emits can be re-run by a skeptic with
`docker compose up`.

## Quick start

```bash
cd bench/pb-harness
docker compose up -d redpanda clickhouse processor

# 60s at a 200k EPS target across 8 producer goroutines (deterministic seed):
docker compose run --rm loadgen \
  -mode=kafka -brokers redpanda:9092 -eps 200000 -duration 60s -workers 8 \
  | tee /tmp/loadgen.json

./measure.sh "$(jq -r .produced /tmp/loadgen.json)" 0.34   # $/node-hour
```

`measure.sh` polls ClickHouse until the stored count reaches the produced
count (or stalls → **exit 1, drop detected**), then reports sustained
end-to-end EPS, drain time, avg bytes/event, and the $/PB/day arithmetic.

## Parse-lane mode (no dependencies, runs anywhere)

```bash
cd go-processor
go run ./cmd/loadgen -mode=parse -workers=$(nproc) -duration 10s
```

Measured on the dev container (4-core Xeon @2.10GHz, realistic traffic mix —
30% FortiGate kv, 20% Cisco ASA, 15% Linux auth, 10% PAN-OS CSV, 10% JSON,
5% syslog-headered CEF, 10% punt-exercising raw):

```
{"produced":1520536,"eps":190064,"errors":0,"workers":4,"elapsedSec":8.0}
```

**≈190k EPS parse-lane on 4 cores (≈47.5k EPS/core)** — the parse stage is
not the bottleneck; Kafka partitioning and ClickHouse insert batching set the
end-to-end ceiling, which is exactly what the compose harness measures.

## S3 cold-tiering mode (the $/PB storage lever)

`docker-compose.s3.yml` runs the same firehose into a ClickHouse configured
with a `hot_cold` storage policy (`ch-s3-config/storage.xml`) backed by a local
MinIO (S3-API). Parts age off hot NVMe onto the S3 volume via a two-expression
TTL — `TO VOLUME 's3'` at 30 days, `DELETE` at 90 — while staying fully
queryable through the same engine (no query-federation seam). This mirrors
`server/clickhouseClient.ts` with `CH_S3_TIER=on`.

```bash
cd bench/pb-harness
docker compose -f docker-compose.s3.yml up -d minio minio-init clickhouse
docker compose -f docker-compose.s3.yml up -d redpanda processor
docker compose -f docker-compose.s3.yml run --rm loadgen -mode=kafka -eps 200000 -duration 60s -workers 8

# see bytes per physical disk (hot NVMe vs S3 cold):
docker compose -f docker-compose.s3.yml exec clickhouse clickhouse-client --query \
  "SELECT disk_name, formatReadableSize(sum(bytes_on_disk)), count() FROM system.parts \
   WHERE table='security_logs' AND active GROUP BY disk_name"

# force-move an old partition now instead of waiting for the TTL merge:
docker compose -f docker-compose.s3.yml exec clickhouse clickhouse-client --query \
  "ALTER TABLE exsiem.security_logs MOVE PARTITION '202401' TO VOLUME 's3'"
```

The app itself never talks to S3 — it references the policy by name, so the
disk is an operator-provisioned server concern. In production point
`<endpoint>` at your bucket and inject the keys as secrets, never inline. The
same `system.parts`-per-disk breakdown is exposed at
`GET /api/clickhouse/storage-tiers`, and `POST /api/clickhouse/move-cold`
triggers the force-move.

## What the numbers mean (honesty notes)

- **Zero-drop is checked**: loadgen counts every event Kafka ACKed;
  measure.sh fails loudly if ClickHouse holds fewer rows. Produce errors are
  counted separately and NOT claimed as delivered.
- **Deterministic**: `-seed` fixes the line sequence; publish the exact
  command with every number.
- **AI classification is disabled** (`AI_SAMPLE_RATE=0`) — the harness
  measures the pipeline. Enable it to measure your classifier budget.
- **The punt lane is off by default** here; set `PUNT_TOPIC` on the
  processor to measure the split (Go claims ~54% of the long-tail-heavy CI
  corpus and far more of realistic traffic; punted lines cost a Node-side
  full parse instead).
- **$/PB is ingest-compute only** — storage (ClickHouse disks / object
  store) and query compute are separate line items. The report's arithmetic
  is printed so nobody has to trust it.
- Scale-out: Redpanda partitions × processor instances scale linearly until
  ClickHouse inserts saturate; then shard ClickHouse. Publish per-node EPS ×
  node count, never a single aggregate without the topology.
