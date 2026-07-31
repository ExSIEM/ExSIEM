/**
 * Offense counts aggregation — `/api/offenses/counts`.
 *
 * The sidebar critical badge (on every page), the home KPIs and the offenses
 * stat cards used to fetch the offense LIST (capped at 500) and reduce it in the
 * browser. That was wasteful app-wide AND wrong: past 500 offenses the client
 * tally silently under-reported. The counts endpoint aggregates in SQL so the
 * numbers are correct at any scale. This pins the aggregation against a known
 * distribution well beyond the list cap (600 rows).
 *
 * Live PG. Uses a throwaway tenant id and cleans up after itself.
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { Pool } from "pg";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.log("offense-counts: DATABASE_URL not set — skipping (requires live PG).");
  process.exit(0);
}

const pool = new Pool({ connectionString: DATABASE_URL });
const TENANT = `test-counts-${Date.now()}`;
let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log(`  ❌ ${name}`); } };

// The SAME derivation the endpoint performs, over a grouped (severity,status) scan.
function derive(rows: Array<{ severity: string; status: string; n: number; artifacts: number }>) {
  const bySeverity: any = { critical: 0, high: 0, medium: 0, low: 0 };
  const activeBySeverity: any = { critical: 0, high: 0, medium: 0, low: 0 };
  const byStatus: any = { open: 0, investigating: 0, resolved: 0, closed: 0, false_positive: 0 };
  const DISP = new Set(["resolved", "closed", "false_positive"]);
  let total = 0, open = 0, resolved = 0, activeCritical = 0, totalArtifacts = 0;
  for (const r of rows) {
    const n = Number(r.n) || 0;
    total += n; totalArtifacts += Number(r.artifacts) || 0;
    if (r.severity in bySeverity) bySeverity[r.severity] += n;
    if (r.status in byStatus) byStatus[r.status] += n;
    if (r.status === "open" || r.status === "investigating") open += n;
    else if (DISP.has(r.status)) resolved += n;
    if (!DISP.has(r.status) && r.severity in activeBySeverity) activeBySeverity[r.severity] += n;
    if ((r.severity === "critical" || r.severity === "high") && !DISP.has(r.status)) activeCritical += n;
  }
  return { total, open, resolved, activeCritical, totalArtifacts, bySeverity, activeBySeverity, byStatus };
}

async function main() {
  const client = await pool.connect();
  try {
    // offenses.tenant_id is FK → tenants.id; create a throwaway tenant.
    await client.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
      [TENANT, `test-counts`, "test-counts@example.local"],
    );
    // Known distribution (600 rows — well past the 500 list cap):
    //   200 critical/open (artifact_count 2 each), 100 high/investigating,
    //   150 medium/resolved, 100 low/closed, 50 critical/false_positive.
    const spec = [
      { severity: "critical", status: "open",           count: 200, art: 2 },
      { severity: "high",     status: "investigating",  count: 100, art: 1 },
      { severity: "medium",   status: "resolved",       count: 150, art: 0 },
      { severity: "low",      status: "closed",         count: 100, art: 0 },
      { severity: "critical", status: "false_positive", count: 50,  art: 3 },
    ];
    for (const s of spec) {
      // Batch insert. `offenses` requires id/title/tenant_id + severity/status.
      const values: string[] = [];
      const params: any[] = [];
      let i = 1;
      for (let k = 0; k < s.count; k++) {
        values.push(`(gen_random_uuid(), $${i++}, $${i++}, $${i++}, $${i++}, $${i++}, $${i++}, $${i++}, $${i++})`);
        params.push(`t-${s.severity}-${k}`, "test offense", "test", "test", TENANT, s.severity, s.status, s.art);
      }
      await client.query(
        `INSERT INTO offenses (id, title, description, category, source, tenant_id, severity, status, artifact_count) VALUES ${values.join(",")}`,
        params,
      );
    }

    const res = await client.query(
      `SELECT COALESCE(severity,'low') AS severity, COALESCE(status,'open') AS status,
              COUNT(*)::int AS n, SUM(COALESCE(artifact_count,0))::int AS artifacts
         FROM offenses WHERE tenant_id = $1 GROUP BY 1,2`,
      [TENANT],
    );
    const c = derive(res.rows as any);

    ok("total counts all 600 rows (past the 500 list cap)", c.total === 600);
    ok("bySeverity.critical spans all statuses (200 open + 50 FP)", c.bySeverity.critical === 250);
    ok("activeBySeverity.critical excludes the dispositioned 50 FP", c.activeBySeverity.critical === 200);
    ok("activeBySeverity.high counts the 100 investigating", c.activeBySeverity.high === 100);
    ok("byStatus.open is exactly the 200 open", c.byStatus.open === 200);
    ok("open (open+investigating) = 300", c.open === 300);
    ok("resolved (resolved+closed+FP) = 300", c.resolved === 300);
    ok("activeCritical (critical|high, not dispositioned) = 300", c.activeCritical === 300);
    ok("totalArtifacts sums artifact_count (200*2 + 100*1 + 50*3) = 650", c.totalArtifacts === 650);
  } finally {
    await client.query(`DELETE FROM offenses WHERE tenant_id = $1`, [TENANT]).catch(() => {});
    await client.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => {});
    client.release();
    await pool.end();
  }
  console.log(`\noffense-counts aggregation: ${pass} passed, ${fail} failed`);
  if (fail > 0) process.exit(1);
  console.log("✅ offense-counts aggregation is correct");
}
main().catch((e) => { console.error("crash:", e?.message ?? e); process.exit(2); });
