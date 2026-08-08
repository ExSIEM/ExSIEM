#!/usr/bin/env node
/**
 * PostgreSQL index-redundancy audit — a RATCHET, not a one-off cleanup.
 *
 * Why this exists: ExSIEM declares indexes in TWO places — `shared/schema.ts`
 * (Drizzle, applied by db:push) and `server/dbOptimize.ts` (raw CREATE INDEX
 * CONCURRENTLY at every boot). Neither knows what the other declares, so they
 * drift: a live database was carrying an exact `(tenant_id, timestamp)` /
 * `(tenant_id, timestamp DESC)` pair plus a `(source_ip)` index that is a strict
 * prefix of `(source_ip, category, timestamp)` — on `security_logs`, the
 * 500k-EPS ingest table, where every redundant index is write amplification on
 * the hottest write in the product.
 *
 * Two detectors, both derived from pg_index (never a hand-maintained list):
 *
 *   1. EXACT duplicates — same table, same key columns, same access method, same
 *      predicate/expressions. Sort DIRECTION is deliberately ignored: a btree is
 *      scanned backwards at no cost, so with the leading column pinned by
 *      equality `(a, b)` and `(a, b DESC)` are interchangeable.
 *   2. PREFIX redundancy — `(a)` is redundant when `(a, b)` exists on the same
 *      table with the same access method and predicate.
 *
 * The access method is part of BOTH keys on purpose. `ioc_entries` has a btree
 * and a GIN/trgm index on the same column; they look identical to a naive
 * column-only comparison but serve completely different queries (exact IOC
 * match vs substring search). Reporting that pair would be a false positive that
 * costs real detection capability if acted on.
 *
 * Usage:
 *   node tools/pg-index-audit.mjs            # report; exit 1 if anything is redundant
 *   node tools/pg-index-audit.mjs --ignore-known   # exit 0 for the documented set
 */
import pg from "pg";

// Indexes we KNOW are redundant and already drop at boot (dbOptimize's
// DROP_HEAVY_INDEXES). A database that has not rebooted since the fix still
// reports them, so --ignore-known keeps CI green while the rollout completes.
const KNOWN_DROPPED = new Set([
  "idx_security_logs_tenant_timestamp",
  "idx_security_logs_source_ip",
  "idx_soar_executions_status",
  "idx_soar_playbooks_tenant_enabled",
  "idx_alerts_dashboard",
  "idx_log_offense_map_offense",
  "idx_log_offense_map_log",
  "idx_security_logs_destination_ip",
  "idx_security_logs_ingest_batch",
  "idx_security_logs_tenant_category_ts",
  "idx_security_logs_cover_list",
]);

// Prefix-redundant indexes that are deliberately KEPT: a much smaller index that
// serves a hot, narrow query can beat scanning the wide one it prefixes. Each
// entry is a judgement, so each carries its reason.
const KEPT_BY_DESIGN = new Map([
  ["idx_log_rollup_hourly_tenant_bucket", "smaller than the 5-column PK it prefixes; dashboards scan tenant+bucket ranges"],
  ["idx_log_rollup_distinct_hourly_tenant_bucket", "same as log_rollup_hourly"],
]);

const DUPLICATES_SQL = `
WITH ix AS (
  SELECT i.indrelid::regclass::text AS tbl,
         i.indexrelid::regclass::text AS idx,
         am.amname,
         i.indisunique, i.indisprimary,
         COALESCE(i.indpred::text, '')   AS pred,
         COALESCE(i.indexprs::text, '')  AS exprs,
         (string_to_array(i.indkey::text, ' '))[1:i.indnkeyatts] AS cols,
         pg_relation_size(i.indexrelid)  AS bytes
  FROM pg_index i
  JOIN pg_class c ON c.oid = i.indexrelid
  JOIN pg_am   am ON am.oid = c.relam
  WHERE i.indrelid IN (SELECT relid FROM pg_stat_user_tables)
)
SELECT tbl, array_agg(idx ORDER BY idx) AS idxs, sum(bytes) AS bytes
FROM ix
-- amname in the GROUP BY: a btree and a GIN on the same column are NOT duplicates.
GROUP BY tbl, cols, amname, pred, exprs, indisunique
HAVING count(*) > 1
ORDER BY sum(bytes) DESC`;

const PREFIX_SQL = `
WITH ix AS (
  SELECT i.indrelid::regclass::text AS tbl,
         i.indexrelid::regclass::text AS idx,
         am.amname,
         i.indisunique, i.indisprimary,
         COALESCE(i.indpred::text, '')  AS pred,
         COALESCE(i.indexprs::text, '') AS exprs,
         (string_to_array(i.indkey::text, ' '))[1:i.indnkeyatts] AS cols,
         pg_relation_size(i.indexrelid) AS bytes
  FROM pg_index i
  JOIN pg_class c ON c.oid = i.indexrelid
  JOIN pg_am   am ON am.oid = c.relam
  WHERE i.indrelid IN (SELECT relid FROM pg_stat_user_tables)
)
SELECT a.tbl, a.idx AS redundant, b.idx AS covered_by, a.bytes
FROM ix a
JOIN ix b ON a.tbl = b.tbl AND a.idx <> b.idx AND a.amname = b.amname
        AND a.pred = b.pred AND a.exprs = b.exprs
        AND a.cols = b.cols[1:array_length(a.cols, 1)]
        AND array_length(a.cols, 1) < array_length(b.cols, 1)
WHERE NOT a.indisunique AND NOT a.indisprimary
ORDER BY a.bytes DESC`;

const mb = (b) => `${(Number(b) / 1048576).toFixed(1)} MB`;
const ignoreKnown = process.argv.includes("--ignore-known");

if (!process.env.DATABASE_URL) {
  console.error("✗ DATABASE_URL is not set. This audit reads pg_index from a real database — refusing to run without one.");
  process.exit(2);
}

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
await client.connect();
let findings = 0;
try {
  const dups = (await client.query(DUPLICATES_SQL)).rows
    .filter((r) => !(ignoreKnown && r.idxs.some((i) => KNOWN_DROPPED.has(i))));
  console.log(`\n── Exact duplicate indexes (same cols + access method + predicate) ──`);
  if (!dups.length) console.log("  none");
  for (const r of dups) {
    findings++;
    console.log(`  ❌ ${r.tbl}: ${r.idxs.join("  ==  ")}   (${mb(r.bytes)} total)`);
  }

  const pre = (await client.query(PREFIX_SQL)).rows.filter((r) => {
    if (ignoreKnown && KNOWN_DROPPED.has(r.redundant)) return false;
    return !KEPT_BY_DESIGN.has(r.redundant);
  });
  // Only flag prefixes worth acting on — a 16 kB index is noise, not a finding.
  const MATERIAL = 1024 * 1024;
  const material = pre.filter((r) => Number(r.bytes) >= MATERIAL);
  console.log(`\n── Prefix-redundant indexes >= 1 MB ──`);
  if (!material.length) console.log("  none");
  for (const r of material) {
    findings++;
    console.log(`  ❌ ${r.tbl}: ${r.redundant} is a prefix of ${r.covered_by}   (${mb(r.bytes)})`);
  }
  const trivial = pre.length - material.length;
  if (trivial) console.log(`  (${trivial} sub-1 MB prefix overlaps not flagged)`);

  // Index-to-heap ratio on the hot ingest table: the number that actually
  // predicts ingest cost. Reported, never asserted — it is a trend, not a bound.
  const hot = (await client.query(`
    SELECT pg_size_pretty(pg_indexes_size('security_logs'))  AS idx,
           pg_size_pretty(pg_table_size('security_logs'))    AS heap,
           (SELECT count(*) FROM pg_index WHERE indrelid='security_logs'::regclass) AS n
  `)).rows[0];
  if (hot) console.log(`\n  security_logs: ${hot.n} indexes, ${hot.idx} of indexes vs ${hot.heap} of heap`);

  console.log(`\n${findings ? `❌ ${findings} redundant index group(s)` : "✅ No redundant indexes"}`);
} finally {
  await client.end();
}
process.exit(findings ? 1 : 0);
