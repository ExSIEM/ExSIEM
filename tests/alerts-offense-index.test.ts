/**
 * alerts.offense_id must be indexed.
 *
 * `alerts.offense_id` is declared as a FOREIGN KEY (`shared/schema.ts`) and
 * Postgres does NOT auto-index FK columns. Every other `offense_id` FK in the
 * schema carries an index; `alerts` — by far the highest-churn of them — was the
 * lone exception.
 *
 * The two migrations that DID define it are inert:
 *   migrations/0001_performance.sql          → idx_alerts_offense
 *   migrations/0004_alert_stitching_indexes.sql → idx_alerts_offense_tenant
 * because `db:push` AND `db:migrate` both run `node tools/db-push.cjs`, which ends
 * in `drizzle-kit push` — a diff against `shared/schema.ts`, never
 * `drizzle-kit migrate` — and `migrations/meta/_journal.json` registers only
 * `0000`. Sibling indexes from 0008/0010 were back-ported into `schema.ts`
 * (`idx_alerts_tenant_created`, `idx_alerts_description_trgm`, with a comment
 * saying exactly why); this pair was missed. `dbOptimize.ts` did not have it
 * either — though it *does* `DROP INDEX … idx_alerts_dashboard`, i.e. it actively
 * reconciles other leftovers from that same 0001 file.
 *
 * Measured consequence (real planner, 60k alerts / 200 offenses):
 *   - `WHERE tenant_id = ? AND offense_id = ?` — the per-request lookup in
 *     socOperations, incidentNarrativeEngine and forensicExporter — could not use
 *     any index on offense_id; it now takes a bitmap index scan.
 *   - `WHERE offense_id IN (<50 ids>)` — the alert-stitching engine's batched
 *     update, capped at LIMIT 25000 — was a full seq scan of `alerts`; likewise.
 *
 * Deliberately NOT claimed: that this fixes the stitching JOIN. It does not, and
 * the test pins that. Those queries are driven by `a.source_log_ids && …` and
 * `a.correlation_rule_id = …`, neither of which this index covers, and with
 * `LIMIT 1` the planner's mis-estimated `&&` selectivity makes it prefer a seq
 * scan anyway. Forcing the choice does show a merge join driven by this index
 * (measured 139ms seq scan vs 13ms indexed at 600k alerts), so the index is the
 * join path the planner reaches for — but the seq-scan preference for that shape
 * is a separate, unfixed issue, and an added GIN index on `source_log_ids` was
 * measured and NOT chosen by the planner, so none was shipped.
 *
 * Behavioural (real Postgres: EXPLAIN before and after) + source invariants
 * (declared in BOTH the schema and the runtime DDL, under the same name, per the
 * idx_alerts_fingerprint_uniq precedent).
 *
 * Requires DATABASE_URL. Run:
 *   DATABASE_URL=... npx tsx tests/alerts-offense-index.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireDisposableDatabase } from "./_destructive-guard";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "b".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const INDEX = "idx_alerts_offense_tenant";

console.log("\n=== source: declared in the schema AND the runtime DDL, same name ===");
const schema = readFileSync(join(root, "shared", "schema.ts"), "utf8");

// Locate the alerts table by its pgTable declaration and bracket-match its index
// array, so the block is the real one whatever it contains. The previous anchor
// was a specific index name — `index("idx_alerts_tenant_status")` — which release
// 2.1107.0 deliberately deleted (it is a strict prefix of
// idx_alerts_tenant_status_sev). indexOf then returned -1, slice(-1, …) returned
// "", and all three source assertions below failed against a schema that was
// entirely correct. An anchor that a legitimate edit can delete is not an anchor.
function alertsIndexBlock(src: string): string {
  const decl = src.indexOf('export const alerts = pgTable("alerts"');
  if (decl < 0) return "";
  // The index array is the `(table) => [ … ]` callback that closes the pgTable call.
  const arrow = src.indexOf("(table) => [", decl);
  if (arrow < 0) return "";
  let depth = 0;
  for (let i = src.indexOf("[", arrow); i < src.length; i++) {
    const c = src[i];
    if (c === "[") depth++;
    else if (c === "]") { depth--; if (depth === 0) return src.slice(arrow, i + 1); }
  }
  return "";
}
const alertsBlock = alertsIndexBlock(schema);
ok(alertsBlock.length > 200, "located the alerts index block");
ok(new RegExp(`index\\("${INDEX}"\\)`).test(alertsBlock),
  `shared/schema.ts declares ${INDEX} on alerts (so drizzle-kit push creates it — the migrations never run)`);
ok(/\.on\(table\.offenseId, table\.tenantId\)/.test(alertsBlock),
  "the index leads with offense_id (the join column) and carries tenant_id");

const dbo = readFileSync(join(root, "server", "dbOptimize.ts"), "utf8");
ok(new RegExp(`CREATE INDEX CONCURRENTLY IF NOT EXISTS ${INDEX} ON alerts \\(offense_id, tenant_id\\)`).test(dbo),
  `server/dbOptimize.ts creates ${INDEX} at boot for databases that never ran db:push`);
ok(dbo.includes(INDEX) && schema.includes(INDEX),
  "both sites use the SAME index name, so neither creates a redundant duplicate");

// The dead-migration trap that caused this: db:push and db:migrate must be
// understood as a SCHEMA DIFF, so anything only in migrations/*.sql is inert.
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
ok(/db-push\.cjs/.test(pkg.scripts["db:push"]) && /db-push\.cjs/.test(pkg.scripts["db:migrate"]),
  "db:push and db:migrate both route through tools/db-push.cjs (a schema diff, not a migration runner)");

// Gated through requireLiveDb rather than a bare DATABASE_URL check: CI has a
// database, so a missing one there is a broken job, not a reason to report a
// pass for a live exercise that never ran. The previous form ended the run
// with `process.exit(failed > 0 ? 1 : 0)`, which tests/db-gates-fail-closed
// could not see — it looked only for a literal exit(0).
if (!requireLiveDb("the alerts/offense index exercise")) {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");

console.log("\n=== live DB: the index changes the plan for the offense_id query shapes ===");

requireDisposableDatabase("alerts-offense-index", "alerts, offenses");
await db.execute(sql`DROP TABLE IF EXISTS alerts, offenses CASCADE`);
await db.execute(sql`CREATE TABLE offenses (
  id varchar PRIMARY KEY, tenant_id varchar, status text, last_updated timestamptz DEFAULT now())`);
await db.execute(sql`CREATE TABLE alerts (
  id varchar PRIMARY KEY, tenant_id varchar, offense_id varchar REFERENCES offenses(id),
  correlation_rule_id varchar, source_log_ids text[], created_at timestamptz DEFAULT now())`);
// The indexes alerts already had, so the comparison isolates the ONE index under
// test rather than "indexes vs no indexes".
await db.execute(sql`CREATE INDEX idx_alerts_tenant_created ON alerts (tenant_id, created_at)`);

await db.execute(sql`
  INSERT INTO offenses (id, tenant_id, status)
  SELECT 'off-' || g, 't' || (g % 4), 'open' FROM generate_series(1, 200) g`);
await db.execute(sql`
  INSERT INTO alerts (id, tenant_id, offense_id, correlation_rule_id, source_log_ids)
  SELECT 'al-' || g, 't' || (g % 4), 'off-' || ((g % 200) + 1), 'rule-' || (g % 50), ARRAY['log-' || g]
  FROM generate_series(1, 60000) g`);
await db.execute(sql`ANALYZE alerts`);
await db.execute(sql`ANALYZE offenses`);

const planFor = async (q: any): Promise<string> => {
  const r: any = await db.execute(sql`EXPLAIN (FORMAT TEXT) ${q}`);
  return ((r.rows ?? r) as Array<Record<string, string>>).map((x) => Object.values(x)[0]).join("\n");
};

// The two shapes the index is FOR: the per-request point lookup used by
// socOperations / incidentNarrativeEngine / forensicExporter, and the stitching
// engine's batched `WHERE offense_id IN (<50 ids>)`.
const POINT = sql`SELECT id FROM alerts WHERE tenant_id = 't1' AND offense_id = 'off-7'`;
const BULK  = sql`SELECT id FROM alerts WHERE offense_id IN ('off-1','off-2','off-3','off-4','off-5') LIMIT 25000`;

const pointBefore = await planFor(POINT);
const bulkBefore = await planFor(BULK);
ok(!new RegExp(INDEX).test(pointBefore), "WITHOUT the index the tenant+offense point lookup cannot use it");
ok(/Seq Scan on alerts/.test(bulkBefore),
  "WITHOUT the index the batched `offense_id IN (...)` seq-scans alerts (the defect, against a real planner)");

await db.execute(sql`CREATE INDEX idx_alerts_offense_tenant ON alerts (offense_id, tenant_id) WHERE offense_id IS NOT NULL`);
await db.execute(sql`ANALYZE alerts`);

const pointAfter = await planFor(POINT);
const bulkAfter = await planFor(BULK);
ok(new RegExp(INDEX).test(pointAfter) && !/Seq Scan on alerts/.test(pointAfter),
  `WITH the index the point lookup uses ${INDEX} and stops seq-scanning`);
ok(new RegExp(INDEX).test(bulkAfter) && !/Seq Scan on alerts/.test(bulkAfter),
  `WITH the index the batched IN(...) uses ${INDEX} and stops seq-scanning`);

console.log("\n=== live DB: the index is also the join path for the stitching query ===");
{
  // HONEST SCOPE. The stitching join's DRIVING filters are `a.source_log_ids && …`
  // and `a.correlation_rule_id = …`, neither of which this index covers, and with
  // `LIMIT 1` the planner's (badly mis-estimated) `&&` selectivity makes it prefer
  // a seq scan on alerts at these sizes. So this index does NOT by itself stop the
  // stitching seq scan — measured, not assumed. What it DOES do is give the
  // planner a viable indexed join path at all: forcing the choice shows a merge
  // join driven by this index rather than a full scan. Pinned so the claim in the
  // changelog stays exactly this size.
  const STITCH = sql`
    SELECT o.id FROM offenses o JOIN alerts a ON a.offense_id = o.id
    WHERE o.tenant_id = 't1' AND a.source_log_ids && ARRAY['log-59000']::text[]
      AND o.status IN ('open','investigating')
      AND o.last_updated >= NOW() - INTERVAL '15 minutes' LIMIT 1`;
  const chosen = await planFor(STITCH);
  ok(/Seq Scan on alerts/.test(chosen),
    "the planner still seq-scans alerts for the stitching join — this index is NOT a fix for that shape");
  await db.execute(sql`SET enable_seqscan = off`);
  const forced = await planFor(STITCH);
  await db.execute(sql`SET enable_seqscan = on`);
  ok(new RegExp(INDEX).test(forced),
    `…but it IS the join path the planner reaches for when a scan is off the table (${INDEX})`);
}

console.log("\n=== live DB: the partial predicate does not exclude real rows ===");
{
  const r: any = await db.execute(sql`SELECT count(*)::int AS n FROM alerts WHERE offense_id IS NOT NULL`);
  ok(Number((r.rows ?? r)[0].n) === 60000, "all 60,000 seeded alerts carry an offense_id and are covered");
  await db.execute(sql`INSERT INTO alerts (id, tenant_id, offense_id) VALUES ('al-unstitched', 't1', NULL)`);
  const r2: any = await db.execute(sql`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = 't1' AND offense_id IS NULL`);
  ok(Number((r2.rows ?? r2)[0].n) === 1,
    "an unstitched (offense_id NULL) alert is still queryable — it is never a join driver, and excluding it keeps the index small on a hot table");
}

console.log("\n=== live DB: the created index matches the declared shape ===");
{
  const r: any = await db.execute(sql`SELECT indexdef FROM pg_indexes WHERE indexname = ${INDEX}`);
  const def = String((r.rows ?? r)[0].indexdef);
  ok(/\(offense_id, tenant_id\)/.test(def), "pg_indexes reports the column order (offense_id, tenant_id)");
  ok(/WHERE \(offense_id IS NOT NULL\)/.test(def), "…and the partial predicate");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
