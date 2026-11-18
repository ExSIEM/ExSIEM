-- ExSIEM — measurement, not a migration. Run it against a SCRATCH database:
--
--   createdb exsiem_partbench
--   psql -v ON_ERROR_STOP=1 -v rows=1000000 -d exsiem_partbench -f tools/bench-partition-retention.sql
--   dropdb exsiem_partbench
--
-- What it answers (docs/POSTGRES_PERFORMANCE.md, roadmap item 5): what does
-- expiring one day of events cost on a plain table (DELETE, then the VACUUM
-- that has to follow) against a table partitioned by day (DROP of that day's
-- partition) — and what does partitioning cost on the way in (insert) and on
-- the way out (a tenant + time-range search)?
--
-- The rows are generated, the same in both tables: 10 days, 20 tenants, a
-- ~300-byte message and a small JSON document. It measures the storage engine,
-- not the parsers.
\timing on
\set ON_ERROR_STOP 1
SET client_min_messages = warning;
SET max_parallel_workers_per_gather = 0;

DROP TABLE IF EXISTS logs_plain, logs_part CASCADE;
CREATE TABLE logs_plain (
  id uuid NOT NULL DEFAULT gen_random_uuid(), tenant_id varchar NOT NULL, "timestamp" timestamptz NOT NULL,
  source text, level text, message text, raw_payload jsonb
);
CREATE INDEX ON logs_plain (tenant_id, "timestamp" DESC);
CREATE INDEX ON logs_plain USING brin ("timestamp");

CREATE TABLE logs_part (LIKE logs_plain INCLUDING DEFAULTS) PARTITION BY RANGE ("timestamp");
SELECT format('CREATE TABLE logs_part_d%s PARTITION OF logs_part FOR VALUES FROM (%L) TO (%L)',
              d, date_trunc('day', now()) - make_interval(days => 9 - d), date_trunc('day', now()) - make_interval(days => 8 - d))
FROM generate_series(0, 9) d \gexec
CREATE INDEX ON logs_part (tenant_id, "timestamp" DESC);
CREATE INDEX ON logs_part USING brin ("timestamp");

\echo '=== insert: plain'
INSERT INTO logs_plain (tenant_id, "timestamp", source, level, message, raw_payload)
SELECT 'tenant-' || (g % 20), date_trunc('day', now()) - interval '9 days' + ((g - 1)::float8 / :rows) * interval '10 days',
       'fw-' || (g % 50), 'info', repeat(md5(g::text), 9), jsonb_build_object('n', g, 'h', md5(g::text))
FROM generate_series(1, :rows) g;
\echo '=== insert: partitioned by day'
INSERT INTO logs_part (tenant_id, "timestamp", source, level, message, raw_payload)
SELECT 'tenant-' || (g % 20), date_trunc('day', now()) - interval '9 days' + ((g - 1)::float8 / :rows) * interval '10 days',
       'fw-' || (g % 50), 'info', repeat(md5(g::text), 9), jsonb_build_object('n', g, 'h', md5(g::text))
FROM generate_series(1, :rows) g;
VACUUM (ANALYZE) logs_plain; VACUUM (ANALYZE) logs_part;
SELECT pg_size_pretty(pg_total_relation_size('logs_plain')) AS plain_size,
       pg_size_pretty((SELECT sum(pg_total_relation_size(inhrelid)) FROM pg_inherits WHERE inhparent = 'logs_part'::regclass)) AS part_size;

\echo '=== search: one tenant, the newest day, newest 100 (3 runs each)'
SELECT count(*) FROM (SELECT 1 FROM logs_plain WHERE tenant_id = 'tenant-3' AND "timestamp" >= date_trunc('day', now()) ORDER BY "timestamp" DESC LIMIT 100) s;
SELECT count(*) FROM (SELECT 1 FROM logs_plain WHERE tenant_id = 'tenant-3' AND "timestamp" >= date_trunc('day', now()) ORDER BY "timestamp" DESC LIMIT 100) s;
SELECT count(*) FROM (SELECT 1 FROM logs_plain WHERE tenant_id = 'tenant-3' AND "timestamp" >= date_trunc('day', now()) ORDER BY "timestamp" DESC LIMIT 100) s;
SELECT count(*) FROM (SELECT 1 FROM logs_part  WHERE tenant_id = 'tenant-3' AND "timestamp" >= date_trunc('day', now()) ORDER BY "timestamp" DESC LIMIT 100) s;
SELECT count(*) FROM (SELECT 1 FROM logs_part  WHERE tenant_id = 'tenant-3' AND "timestamp" >= date_trunc('day', now()) ORDER BY "timestamp" DESC LIMIT 100) s;
SELECT count(*) FROM (SELECT 1 FROM logs_part  WHERE tenant_id = 'tenant-3' AND "timestamp" >= date_trunc('day', now()) ORDER BY "timestamp" DESC LIMIT 100) s;
\echo '=== search: one tenant, all 10 days, count'
SELECT count(*) FROM logs_plain WHERE tenant_id = 'tenant-3';
SELECT count(*) FROM logs_part  WHERE tenant_id = 'tenant-3';

\echo '=== retention: expire the oldest day — plain: DELETE'
DELETE FROM logs_plain WHERE "timestamp" < date_trunc('day', now()) - interval '8 days';
\echo '=== …and the VACUUM that has to follow before the space is reusable'
VACUUM logs_plain;
\echo '=== retention: expire the oldest day — partitioned: DROP that day'
DROP TABLE logs_part_d0;
SELECT (SELECT count(*) FROM logs_plain) AS plain_rows_left, (SELECT count(*) FROM logs_part) AS part_rows_left,
       pg_size_pretty(pg_total_relation_size('logs_plain')) AS plain_size_after,
       pg_size_pretty((SELECT sum(pg_total_relation_size(inhrelid)) FROM pg_inherits WHERE inhparent = 'logs_part'::regclass)) AS part_size_after;
