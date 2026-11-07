/** ExSIEM — release regression test. */
/**
 * EXSIEM-110-R08 — the prefix-redundant community_shares index is gone and
 * stays gone; the cases one is kept on purpose.
 *
 * idx_community_shares_tenant (tenant_id) is a prefix of
 * idx_community_shares_received (tenant_id, is_received). EXPLAIN on a
 * populated PostgreSQL 16 fixture showed the planner choosing the wider index
 * for every tenant-scoped statement the product runs on community_shares, with
 * the narrow one present, and identical plans and costs with it dropped — so
 * it served no plan and was written on every insert. It is removed by a
 * ledgered migration (migrations/0044), and its runtime CREATE in
 * server/communityThreatNetwork.ts is gone (with it there, dbOptimize's boot
 * drop and that CREATE fought on every start).
 *
 * idx_cases_tenant ⊂ idx_cases_tenant_triage is NOT dropped: the same pass
 * showed the planner choosing the narrow index for the case stats, total and
 * queue statements. This gate pins that decision too, so a later "cleanup"
 * has to argue with the evidence in migrations/0044's header.
 *
 * Optional live leg: with EXSIEM_R08_EXPLAIN_DATABASE_URL pointing at a
 * scratch database, the gate builds the fixture itself and re-runs the
 * EXPLAINs (it creates and drops its own two tables only).
 *
 * RED-PROOF: restore the `CREATE INDEX IF NOT EXISTS idx_community_shares_tenant`
 * block in server/communityThreatNetwork.ts, or delete migrations/0044 → red.
 *
 * Usage: npx tsx tests/exsiem-110-r08-community-shares-prefix-index.test.ts
 */
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const code = (s: string) => s.replace(/^\s*\/\/.*$/gm, "").replace(/^\s*--.*$/gm, "");

console.log("\n── the narrow community_shares index is removed everywhere it was built ──");
{
  const files = readdirSync(join(ROOT, "migrations")).filter((f) => f.endsWith(".sql"));
  const dropper = files.filter((f) => /DROP\s+INDEX\s+CONCURRENTLY\s+IF\s+EXISTS\s+idx_community_shares_tenant\s*;/i.test(read(`migrations/${f}`)));
  ok(dropper.length === 1, `exactly one canonical migration drops it, CONCURRENTLY and IF EXISTS (${dropper.join(", ") || "none"})`);
  ok(!/CREATE\s+(?:UNIQUE\s+)?INDEX[^;]*\bidx_community_shares_tenant\b/i.test(code(read("server/communityThreatNetwork.ts"))),
    "server/communityThreatNetwork.ts no longer creates it at runtime");
  ok(/CREATE INDEX IF NOT EXISTS idx_community_shares_received\s+ON community_shares \(tenant_id, is_received\)/.test(read("server/communityThreatNetwork.ts")),
    "…and the index that serves its lookups is still created");
  const creators = files.filter((f) => !dropper.includes(f) && f > (dropper[0] ?? "") && /CREATE\s+INDEX[^;]*\bidx_community_shares_tenant\b/i.test(code(read(`migrations/${f}`))));
  ok(creators.length === 0, "no later migration re-creates it");
}

console.log("\n── the cases index is kept on the evidence ──");
{
  ok(/CREATE INDEX IF NOT EXISTS idx_cases_tenant ON cases\(tenant_id\)/.test(read("server/caseRoutes.ts")), "idx_cases_tenant is still built (planner-chosen; see migrations/0044 header)");
  const files = readdirSync(join(ROOT, "migrations")).filter((f) => f.endsWith(".sql"));
  ok(!files.some((f) => /DROP\s+INDEX[^;]*\bidx_cases_tenant\s*;/i.test(code(read(`migrations/${f}`)))), "no migration drops it");
}

const url = process.env.EXSIEM_R08_EXPLAIN_DATABASE_URL;
if (url) {
  console.log("\n── live EXPLAIN (EXSIEM_R08_EXPLAIN_DATABASE_URL) ──");
  const pg = (await import("pg")).default;
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  try {
    await c.query(`DROP TABLE IF EXISTS r08_community_shares`);
    await c.query(`CREATE TABLE r08_community_shares (id serial PRIMARY KEY, tenant_id text NOT NULL, ioc_type text NOT NULL,
      ioc_value_hash text NOT NULL, is_received boolean DEFAULT false, is_contributed boolean DEFAULT false,
      community_latest_seen timestamptz, shared_at timestamptz)`);
    await c.query(`INSERT INTO r08_community_shares (tenant_id, ioc_type, ioc_value_hash, is_received, is_contributed, community_latest_seen, shared_at)
      SELECT 't' || (g % 50), (ARRAY['ip','domain','url'])[1 + g % 3], md5(g::text), g % 2 = 1, g % 2 = 0,
             now() - (g % 7000) * interval '1 minute', now() - (g % 5000) * interval '1 minute' FROM generate_series(1, 100000) g`);
    await c.query(`CREATE INDEX r08_cs_tenant ON r08_community_shares (tenant_id)`);
    await c.query(`CREATE INDEX r08_cs_received ON r08_community_shares (tenant_id, is_received)`);
    await c.query(`ANALYZE r08_community_shares`);
    const stmts = [
      `SELECT id FROM r08_community_shares WHERE tenant_id = 't7' ORDER BY community_latest_seen DESC NULLS LAST LIMIT 50`,
      `SELECT COUNT(*) FROM r08_community_shares WHERE tenant_id = 't7'`,
      `SELECT ioc_type, COUNT(*) FROM r08_community_shares WHERE tenant_id = 't7' AND is_received = TRUE GROUP BY ioc_type`,
      `SELECT id FROM r08_community_shares WHERE tenant_id = 't7' AND is_contributed = TRUE ORDER BY shared_at DESC LIMIT 50`,
    ];
    for (const s of stmts) {
      const plan = (await c.query(`EXPLAIN ${s}`)).rows.map((r: any) => r["QUERY PLAN"]).join("\n");
      ok(!/\br08_cs_tenant\b/.test(plan), `the planner does not use the narrow index: ${s.slice(0, 70)}…`);
    }
  } finally {
    await c.query(`DROP TABLE IF EXISTS r08_community_shares`).catch(() => {});
    await c.end();
  }
}

console.log(`\n${failed ? "❌" : "✅"} exsiem-110-r08-community-shares-prefix-index: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
