# Open archive format

ExSIEM's cold tier is built for storage, not for other tools. Each cold object is
encrypted whole with AES-256-GCM, with its IV and tag in PostgreSQL. Its folders are not
partitions a query engine understands. The only index is the `log_object_references`
table. That is the right shape for data at rest, and the wrong one when a data team
wants last year in their lakehouse or when you move off ExSIEM and want your logs.

The **open archive export** turns a tenant's cold tier into plain Parquet that DuckDB,
Trino, Spark, Athena and pandas read **without ExSIEM**. It does not change how the cold
tier is stored or encrypted.

> **The export is plaintext.** It is decrypted on the server by an operator who chose
> where it goes. Write it only where the people it is for can read it, and delete it
> when they are done. The tool refuses to write it inside the cold storage directory.

## Running it

On the ExSIEM server, with the server's own environment. The export needs
`DATABASE_URL`, and also `EXSIEM_COLD_MASTER_KEY` or `EXSIEM_COLD_MASTER_KEY_FILE`
(plus `EXSIEM_COLD_MASTER_KEY_RING` for retired keys) when the archive is encrypted:

```bash
cd /opt/exsiem
sudo -u exsiem env $(sudo cat /etc/exsiem/exsiem.env | xargs) \
  npx tsx tools/exsiem-archive-export.ts --tenant <tenant-id> --out /srv/exsiem-export \
  [--from 2026-01-01] [--to 2026-07-01]
```

- `--from` and `--to` are a window on **event time**, `[from, to)`, in UTC. A date alone means midnight UTC.
- Exit codes:
  - `0`: every cold object was exported.
  - `2`: the export was written, but some objects could not be read. They are listed in the manifest, which says `complete: false`.
  - `1`: nothing was written, because of bad arguments, no database, or a refused destination.
- Re-running into the same directory **replaces** files rather than doubling them, because file names are derived from the source object. Exporting a window into a directory that holds an earlier, wider export leaves the earlier files in place. Use an empty directory, or read the manifest, which lists exactly the files of the latest run.
- Copy the result to object storage with your usual tool, for example `aws s3 sync /srv/exsiem-export s3://lake/exsiem/`.

It reads from every backend the cold tier uses (local, S3, MinIO, GCS), through the same
bucket rows and checks as cold-tier search.

## Layout

```
<out>/exsiem_logs/
  tenant_id=<tenant>/dt=<YYYY-MM-DD>/part-<sha12>.parquet
  _manifest-<tenant>.json
```

- **Hive-style partitions** `tenant_id` and `dt`. `dt` is the **UTC day of each event**,
  not the folder its cold object happens to be filed under: a cold object's folder is
  named after its first row, and one object can cross midnight. Such an object becomes
  one file per day.
- `part-<sha12>` is the first 12 hex digits of the SHA-256 of the source object's key.
- Files whose names start with `_` are ignored by Hive, Spark and Trino. The manifest
  sits beside the data for that reason.

## Files

- Parquet, **SNAPPY** on every column. SNAPPY is read by every engine above; the cold
  tier itself uses BROTLI, which some engines (Athena among them) do not read.
- Rows inside a file are sorted by `timestamp`.
- The footer's key–value metadata carries:

| Key | Value |
|---|---|
| `exsiem.format` | `exsiem-open-archive` |
| `exsiem.schema_version` | `1` |
| `exsiem.tenant_id` | the tenant |
| `exsiem.source_object` | the cold object the rows came from |

## Schema, version 1

All columns are optional. A column the source never recorded is null, not empty.

| Column | Parquet type | Meaning |
|---|---|---|
| `id` | UTF8 | Event id, unique within the tenant |
| `timestamp` | TIMESTAMP_MILLIS | Event time, UTC |
| `tenant_id` | UTF8 | The tenant; also the partition key |
| `source` | UTF8 | Log source |
| `level` | UTF8 | Severity level as parsed |
| `category` | UTF8 | Event category |
| `source_ip` | UTF8 | |
| `destination_ip` | UTF8 | |
| `user` | UTF8 | |
| `action` | UTF8 | |
| `protocol` | UTF8 | |
| `port` | INT64 | |
| `threat_score` | INT64 | |
| `message` | UTF8 | The parser's summary of the event |
| `hostname` | UTF8 | Present for objects archived as NDJSON |
| `application` | UTF8 | Present for objects archived as NDJSON |
| `iocs` | UTF8 | Comma-separated indicators |
| `raw_payload` | UTF8 | JSON text: the original line (`{"raw": …, "parserUsed": …}`) |
| `normalized_payload` | UTF8 | JSON text: the parser's ECS tree |

The schema is **append-only**. A new column is a new `schema_version`, and existing
columns keep their names and types.

## Manifest

`_manifest-<tenant>.json` describes the latest run:

```json
{
  "format": "exsiem-open-archive", "formatVersion": 1, "schemaVersion": 1,
  "tenantId": "…", "from": null, "to": null, "generatedAt": "…",
  "complete": true, "partitionBy": ["tenant_id", "dt"], "compression": "SNAPPY",
  "columns": [ … the table above … ],
  "objectsScanned": 42, "rows": 197330, "rowsWithoutTimestamp": 0,
  "files":  [ { "path": "tenant_id=…/dt=…/part-….parquet", "dt": "…", "rows": 5000,
                "minTimestamp": "…", "maxTimestamp": "…", "bytes": 912345,
                "sha256": "…", "sourceObject": "cold/…/….parquet" } ],
  "failed": [ { "sourceObject": "…", "reason": "…" } ]
}
```

`complete: false` means at least one cold object could not be read: it was missing,
undecryptable, or held a malformed record. Those objects are named in `failed`, and
their events are **not** in the export. The rest of the export is still exact. Check
each file against its `sha256` after copying it.

## Reading it

**DuckDB**

```sql
SELECT dt, count(*) AS events
FROM read_parquet('/srv/exsiem-export/exsiem_logs/*/*/*.parquet', hive_partitioning = true)
WHERE tenant_id = 'acme' AND dt BETWEEN '2026-03-01' AND '2026-03-31'
GROUP BY dt ORDER BY dt;

-- the original log line of a matching event
SELECT timestamp, json_extract_string(raw_payload, '$.raw') AS raw_line
FROM read_parquet('/srv/exsiem-export/exsiem_logs/*/*/*.parquet', hive_partitioning = true)
WHERE source_ip = '198.51.100.7';
```

**Trino / Athena** (after copying to `s3://lake/exsiem/`)

```sql
CREATE TABLE exsiem_logs (
  id varchar, "timestamp" timestamp(3), source varchar, level varchar, category varchar,
  source_ip varchar, destination_ip varchar, "user" varchar, action varchar, protocol varchar,
  port bigint, threat_score bigint, message varchar, hostname varchar, application varchar,
  iocs varchar, raw_payload varchar, normalized_payload varchar,
  tenant_id varchar, dt varchar
) WITH (external_location = 's3://lake/exsiem/exsiem_logs/', format = 'PARQUET',
        partitioned_by = ARRAY['tenant_id', 'dt']);
CALL system.sync_partition_metadata('default', 'exsiem_logs', 'ADD');   -- Trino
-- Athena: MSCK REPAIR TABLE exsiem_logs;
```

The file also carries `tenant_id` as a column. Engines that refuse a column with the same
name as a partition key read the partition value instead; both hold the same tenant.

**Spark**

```python
df = spark.read.parquet("s3://lake/exsiem/exsiem_logs/")   # tenant_id and dt discovered from the paths
```

**pandas**

```python
import pandas as pd
df = pd.read_parquet("/srv/exsiem-export/exsiem_logs", engine="pyarrow")
```

## What is verified

`tests/open-archive-export.test.ts` runs the real tiering engine. It archives events
into an encrypted cold bucket, as Parquet and as NDJSON, either side of a UTC midnight,
and then checks the following:

- The stored objects are ciphertext.
- The export splits the midnight batch into two `dt` partitions.
- Every event comes back exactly once, with its raw line.
- No other tenant's events come with it.
- The footer, the SNAPPY codec and the manifest's sha256 all match.
- `--from` cuts by event time.
- A re-run does not double the files.
- An unreadable object makes the export exit 2, named in the manifest.

In CI, DuckDB then reads the export with `hive_partitioning = true` and counts the same
rows and days. Trino, Athena and Spark are not exercised by the gate. The DDL above is
the standard shape for a Hive-partitioned Parquet table and has not been run against
those engines here.
