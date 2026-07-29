/**
 * Regression: MITRE ATT&CK coverage must count EVERY in-window alert per
 * technique, not an arbitrary truncated 5000-row subset.
 *
 * server/mitreCoverageRoutes.computeCoverage() feeds the compliance coverage
 * heatmap (GET /api/mitre-coverage), the gap list (/gaps) and the CSV export
 * (/export). The alert-coverage step used to pull up to 5000 alert rows into
 * JS (`.limit(5000)`, no ORDER BY) and count them, so a tenant with >5000
 * alerts/30d had its detection coverage computed from a truncated, arbitrary
 * subset — under-counting alertCount and, for a technique detected ONLY by
 * alerts in the dropped tail (carried by no enabled rule), mis-reporting it as
 * an uncovered GAP in a compliance export. This is the same "count rows in JS
 * → silent truncation for busy tenants" defect the exec-risk dashboard was
 * already fixed for. The fix aggregates per-technique in SQL (unnest + GROUP
 * BY) over all in-window alerts — exact at any scale.
 *
 * This test inserts 5005 alerts mapping to T1078 (> the old 5000 cap) and
 * asserts alertCount === 5005. On the pre-fix code the fetch caps at 5000 rows
 * so alertCount can be at most 5000 < 5005 → the assertion fails. The 4
 * lowercase "t1078" rows in the mix also pin the SQL normalization (upper/trim
 * + technique-id collapse) so a normalization regression would under-count too.
 *
 * Requires DATABASE_URL. Run:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *   SESSION_SECRET=0123456789abcdef npx tsx tests/mitre-coverage-alert-truncation.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@localhost:5432/exsiem";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "0123456789abcdef0123456789abcdef";

import { sql } from "drizzle-orm";
import { db } from "../server/db";
import { computeCoverage } from "../server/mitreCoverageRoutes";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = "mitre-cov-trunc-tenant";
const BASE = 5001;   // > the old 5000-row cap
const LOWER = 4;     // lowercase "t1078" — exercises SQL normalization
const EXPECTED = BASE + LOWER; // 5005

async function main() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);

  // Bulk-insert BASE alerts mapping to T1078 (all within the 30-day window).
  await db.execute(sql`
    INSERT INTO alerts (tenant_id, title, severity, category, mitre_technique_ids, created_at)
    SELECT ${T}, 'cov-trunc-test', 'high', 'malware', ARRAY['T1078']::text[], NOW()
    FROM generate_series(1, ${BASE})
  `);
  // A few lowercase ids — must normalize to the same T1078 key.
  await db.execute(sql`
    INSERT INTO alerts (tenant_id, title, severity, category, mitre_technique_ids, created_at)
    SELECT ${T}, 'cov-trunc-test', 'high', 'malware', ARRAY['t1078']::text[], NOW()
    FROM generate_series(1, ${LOWER})
  `);

  const stats = await computeCoverage(T);
  const t1078 = stats.get("T1078");

  ok(!!t1078, "T1078 is present in the coverage stats map");
  ok(!!t1078 && t1078.alertCount === EXPECTED,
    `alertCount for T1078 counts EVERY in-window alert (${EXPECTED}); got ${t1078?.alertCount} ` +
    `(pre-fix cap of 5000 rows would yield <= 5000)`);
  ok(!!t1078 && typeof t1078.lastDetected === "string" && !Number.isNaN(Date.parse(t1078.lastDetected!)),
    "lastDetected is a valid ISO timestamp");

  // Cleanup.
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });
