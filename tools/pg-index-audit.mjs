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
import { readFileSync } from "node:fs";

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

// A foreign key with no index on the CHILD side: every DELETE (or key UPDATE) of
// a parent row must scan the whole child table to prove nothing references it.
// PostgreSQL does not create this index for you. Only single-column FKs are
// checked — a multi-column FK needs the index to lead with the same columns in
// the same order, which is a judgement call rather than a mechanical finding.
const UNINDEXED_FK_SQL = `
SELECT c.conrelid::regclass::text  AS child,
       a.attname                   AS col,
       c.confrelid::regclass::text AS parent,
       CASE c.confdeltype WHEN 'c' THEN 'CASCADE' WHEN 'n' THEN 'SET NULL'
                          WHEN 'a' THEN 'NO ACTION' ELSE c.confdeltype::text END AS on_delete,
       pg_relation_size(c.conrelid) AS bytes
FROM pg_constraint c
JOIN unnest(c.conkey) WITH ORDINALITY k(attnum, ord) ON true
JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
WHERE c.contype = 'f'
  AND array_length(c.conkey, 1) = 1
  AND NOT EXISTS (
    SELECT 1 FROM pg_index i
    WHERE i.indrelid = c.conrelid
      AND (string_to_array(i.indkey::text, ' '))[1] = c.conkey[1]::text)
ORDER BY pg_relation_size(c.conrelid) DESC`;

// FKs we have deliberately chosen NOT to index, each with the reason. An index is
// a permanent write cost; on a hot table it can be worse than the scan it avoids.
const FK_ACCEPTED = new Map([
  ["alerts.assigned_to",     "alerts is written on every detection; user deletion is rare"],
  ["alerts.escalated_to",    "same as alerts.assigned_to"],
  ["alerts.source_rule_id",  "same; rule deletion is rare and bounded by alert retention"],
  ["soar_playbooks.created_by",       "1 MB table — the scan is cheaper than the index"],
  ["soar_playbooks.last_modified_by", "same as soar_playbooks.created_by"],
]);

// Declared-vs-live predicate divergence. `CREATE INDEX ... IF NOT EXISTS` matches
// on the index NAME and nothing else: if a name already exists, the statement is
// skipped with a notice, however different its definition. With two declaration
// sites that is not hypothetical — it silently cost a live database 19.8 MB of
// all-NULL entries on `idx_security_logs_tenant_user_ts`, maintained on every
// insert into the 500k-EPS ingest table.
//
// Intent is read from the source files, not a hand-maintained list. Only the
// unambiguous direction is reported: DECLARED partial but LIVE full. A live index
// whose predicate merely DIFFERS is a judgement call and stays out of the ratchet.
const DECLARATION_SITES = ["server/dbOptimize.ts", "shared/schema.ts"];

function declaredPartialIndexes() {
  const names = new Set();
  for (const file of DECLARATION_SITES) {
    let src;
    try { src = readFileSync(file, "utf8"); } catch { continue; }
    // Raw SQL (dbOptimize): the WHERE lives in the same statement string.
    for (const m of src.matchAll(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+([A-Za-z0-9_]+)([^`]*)/gi)) {
      if (/\sWHERE\s/i.test(m[2])) names.add(m[1].toLowerCase());
    }
    // Drizzle (schema.ts): `index("name")...on(...).where(sql\`...\`)`. The chain
    // may wrap over several lines, so scan forward to the next declaration.
    for (const m of src.matchAll(/\b(?:unique)?[iI]ndex\("([A-Za-z0-9_]+)"\)([\s\S]{0,400}?)(?=\n\s*(?:unique)?[iI]ndex\(|\n\]\)|$)/g)) {
      if (/\.where\(/.test(m[2])) names.add(m[1].toLowerCase());
    }
  }
  return names;
}

const LIVE_FULL_SQL = `
SELECT i.relname AS name, x.indrelid::regclass::text AS tbl,
       pg_relation_size(x.indexrelid) AS bytes
FROM pg_index x
JOIN pg_class i ON i.oid = x.indexrelid
JOIN pg_namespace n ON n.oid = i.relnamespace
WHERE n.nspname = ANY (current_schemas(false)) AND x.indpred IS NULL
ORDER BY pg_relation_size(x.indexrelid) DESC`;

// Declared-vs-live KEY COLUMNS. The same name-only matching that loses a
// predicate loses trailing key columns just as quietly, and that one is worse:
// three declaration sites all asked for `(tenant_id, detected_at DESC)` on
// `ueba_anomalies` and a bare `(tenant_id)` in shared/schema.ts won the race, so
// the composite could not be built by any of them. Measured on 400k rows across
// 20 tenants, `WHERE tenant_id = ? ORDER BY detected_at DESC LIMIT 50`:
// 20.19 ms / 8,546 buffers with the short index (the planner declines it and
// parallel-seq-scans) against 0.79 ms / 53 buffers with the declared composite.
//
// Parsed with the same conservative reader dbOptimize uses: plain identifier
// lists only. Expression indexes and operator classes are counted, not guessed,
// so the blind spot is visible instead of silent.
function declaredKeyColumns(stmt) {
  const m = stmt.match(/\sON\s+[A-Za-z0-9_."]+\s*\(([^)]*)\)/i);
  if (!m) return null;
  if (/\sINCLUDE\s*\(/i.test(stmt) || /\sUSING\s+(?!btree\b)/i.test(stmt)) return null;
  const cols = [];
  for (const raw of m[1].split(",")) {
    const t = raw.trim().replace(/\s+(ASC|DESC)\b/gi, "").replace(/\s+NULLS\s+(FIRST|LAST)\b/gi, "").trim();
    const id = t.match(/^"?([A-Za-z_][A-Za-z0-9_]*)"?$/);
    if (!id) return null;
    cols.push(id[1].toLowerCase());
  }
  return cols.length ? cols : null;
}

// Every site that can create an index, including the SQL migrations db:push
// applies after the Drizzle diff — leaving one out is how the disagreement went
// unnoticed in the first place.
const KEY_DECLARATION_FILES = ["server/dbOptimize.ts", "migrations/0001_performance.sql"];

function declaredKeysByName() {
  const out = new Map();
  let unparseable = 0;
  for (const file of KEY_DECLARATION_FILES) {
    let src;
    try { src = readFileSync(file, "utf8"); } catch { continue; }
    for (const m of src.matchAll(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+([A-Za-z0-9_]+)\s+ON\s+[\s\S]*?(?=;|`|\n\n)/gi)) {
      const keys = declaredKeyColumns(m[0].replace(/\\"/g, '"'));
      if (keys) out.set(m[1].toLowerCase(), keys);
      else unparseable++;
    }
  }
  return { out, unparseable };
}

const LIVE_KEYS_SQL = `
SELECT i.relname AS name, x.indrelid::regclass::text AS tbl,
       pg_relation_size(x.indexrelid) AS bytes,
       (SELECT array_agg(a.attname::text ORDER BY k.ord)
          FROM unnest(x.indkey[0:x.indnkeyatts-1]) WITH ORDINALITY k(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = k.attnum) AS keys
FROM pg_index x
JOIN pg_class i ON i.oid = x.indexrelid
JOIN pg_am   am ON am.oid = i.relam
JOIN pg_namespace n ON n.oid = i.relnamespace
WHERE n.nspname = ANY (current_schemas(false)) AND am.amname = 'btree'`;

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

  // Unindexed foreign keys. Only material child tables are flagged — scanning a
  // 100 kB table to validate an FK is cheaper than maintaining an index on it.
  const FK_MATERIAL = 1024 * 1024;
  const fks = (await client.query(UNINDEXED_FK_SQL)).rows
    .filter((r) => Number(r.bytes) >= FK_MATERIAL)
    .filter((r) => !FK_ACCEPTED.has(`${r.child}.${r.col}`));
  console.log(`\n── Unindexed foreign keys on child tables >= 1 MB ──`);
  if (!fks.length) console.log("  none");
  for (const r of fks) {
    findings++;
    console.log(`  ❌ ${r.child}.${r.col} → ${r.parent}  ON DELETE ${r.on_delete}  (child ${mb(r.bytes)}: a parent delete scans all of it)`);
  }
  const accepted = (await client.query(UNINDEXED_FK_SQL)).rows
    .filter((r) => FK_ACCEPTED.has(`${r.child}.${r.col}`));
  for (const r of accepted) {
    console.log(`  ·  ${r.child}.${r.col} — accepted: ${FK_ACCEPTED.get(`${r.child}.${r.col}`)}`);
  }

  // Declared partial, live full — see DECLARATION_SITES above.
  const declared = declaredPartialIndexes();
  const diverged = (await client.query(LIVE_FULL_SQL)).rows.filter((r) => declared.has(r.name.toLowerCase()));
  console.log(`\n── Indexes declared partial but live as full (${declared.size} partial declarations checked) ──`);
  if (!declared.size) {
    findings++;
    console.log("  ❌ parsed zero partial declarations — the source scan is broken, not the database");
  } else if (!diverged.length) {
    console.log("  none");
  }
  for (const r of diverged) {
    findings++;
    console.log(`  ❌ ${r.tbl}.${r.name} is declared WHERE …, live without it   (${mb(r.bytes)}; CREATE INDEX IF NOT EXISTS matched the name and skipped the definition)`);
  }

  // Declared key columns vs live key columns — see declaredKeysByName above.
  const { out: wantKeys, unparseable } = declaredKeysByName();
  const liveKeys = (await client.query(LIVE_KEYS_SQL)).rows;
  console.log(`\n── Indexes whose live key columns differ from their declaration (${wantKeys.size} parsed, ${unparseable} skipped as expressions) ──`);
  let keyFindings = 0;
  if (!wantKeys.size) {
    findings++;
    console.log("  ❌ parsed zero key-column declarations — the source scan is broken, not the database");
  }
  for (const r of liveKeys) {
    const want = wantKeys.get(r.name.toLowerCase());
    if (!want) continue;
    const live = (r.keys ?? []).map((k) => String(k).toLowerCase());
    if (live.length === want.length && live.every((k, i) => k === want[i])) continue;
    findings++; keyFindings++;
    console.log(`  ❌ ${r.tbl}.${r.name}: live (${live.join(", ")}) vs declared (${want.join(", ")})   (${mb(r.bytes)})`);
  }
  if (wantKeys.size && !keyFindings) console.log("  none");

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
