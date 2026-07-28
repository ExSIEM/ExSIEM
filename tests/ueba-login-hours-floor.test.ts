/**
 * UEBA LOW fix — the login-hours stddev floor is raised 0.5h → 1.0h so tight
 * baselines stop paging on ordinary schedule jitter.
 *
 * detectUnusualLoginHours (server/uebaEngine.ts) z-scores the circular distance
 * between a login's hour and the user's loginHour baseline, flooring the
 * denominator so a near-zero-variance baseline can't explode z. But login hours
 * are QUANTIZED to whole hours (getHours(), baseline built from the same integer
 * samples), so for a perfectly-regular user (circular stddev ≈ 0 → floored) the
 * old 0.5h floor meant:
 *   1.25h off mean → z 2.5  → anomaly (medium)
 *   2h    off mean → z 4    → HIGH
 *   3h    off mean → z 6    → CRITICAL + BLADE offense
 * i.e. a lunch-return login read as CRITICAL for exactly the most regular users —
 * recurring false anomalies. With the 1.0h floor and unchanged thresholds
 * (2.5/4/6): ±2h of human jitter is quiet, 2.5h+ is medium, 4h high, and only
 * ≥6h (opposite-shift territory) reads critical. Wide baselines (stddev > 1h)
 * never touch the floor — unchanged.
 *
 * Proven against the REAL detector fn with a profileCache primed by the real
 * runUebaAnalysis cycle over live Postgres. Reverting the floor to 0.5 makes the
 * "2h off is quiet" and severity-tier assertions fail.
 *
 * Usage: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem npx tsx tests/ueba-login-hours-floor.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { randomUUID } from "crypto";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "aaaa5555-ueba-login-floor-tst";
const HOUR = 3600_000;

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { runUebaAnalysis, DETECTORS } = await import("../server/uebaEngine");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'ueba login floor', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    for (const t of ["ueba_anomalies", "ueba_user_profiles", "alerts", "offenses", "security_logs"])
      await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});
  };
  await cleanup();

  // Seed a perfectly-regular user: 24 auth logins all at (local) hour 09:00,
  // 12h apart so they span ~12 days of the 14-day baseline window (count ≥ 20).
  // Circular stddev ≈ 0 → the detector's floor is what governs.
  const buf: string[] = [];
  const now = Date.now();
  for (let i = 0; i < 24; i++) {
    const t = new Date(now - (i + 1) * 12 * HOUR); t.setHours(9, 0, 0, 0);
    buf.push(`('${randomUUID()}','${TENANT}',to_timestamp(${Math.floor(t.getTime() / 1000)}),'src','info','login ok','5.5.5.5',NULL,NULL,'authentication','clockwork',NULL)`);
  }
  await db.execute(sql.raw(`INSERT INTO security_logs (id,tenant_id,timestamp,source,level,message,source_ip,destination_ip,port,category,"user",protocol) VALUES ${buf.join(",")}`));
  await runUebaAnalysis(TENANT); // builds + caches the loginHour baseline

  const fn = DETECTORS.find(d => d.name === "unusual_login_hours")!.fn;
  const loginAt = (hour: number) => {
    const t = new Date(); t.setHours(hour, 0, 0, 0);
    return [{ id: "l1", user: "clockwork", category: "authentication", message: "login ok", sourceIp: "5.5.5.5", timestamp: t }];
  };
  const fire = (hour: number) => fn(TENANT, loginAt(hour)).find(a => a.detectorName === "unusual_login_hours");

  console.log("\n=== tight baseline (stddev ≈ 0, floored at 1.0h): jitter is quiet, real deviation still lands ===");
  {
    ok(fire(9) === undefined, "on-baseline login (09:00) does not fire");
    ok(fire(10) === undefined, "1h off does not fire (z 1.0)");
    // THE fix: with the old 0.5h floor this was z 4 → a HIGH anomaly for a 2h-late login.
    ok(fire(11) === undefined, "2h off does NOT fire (z 2.0 < 2.5) — fired HIGH under the old 0.5h floor");
    const at3h = fire(12);
    ok(at3h !== undefined, "3h off fires (z 3.0 ≥ 2.5)");
    ok(at3h?.severity === "medium", `3h off is MEDIUM (z 3), not critical (got '${at3h?.severity}') — read CRITICAL (z 6) under the old floor`);
    const at5h = fire(14);
    ok(at5h !== undefined && at5h.severity === "high", `5h off is HIGH (z 5) (got '${at5h?.severity}')`);
    const at6h = fire(3); // 03:00 vs 09:00 → 6h circular distance
    ok(at6h !== undefined && at6h.severity === "critical", `6h off (opposite shift) is CRITICAL (z 6) (got '${at6h?.severity}')`);
  }

  console.log("\n=== source invariants ===");
  {
    const ue = read("server/uebaEngine.ts");
    ok(/const stddevHours = Math\.max\(baseline\.stddev, 1\.0\);/.test(ue),
      "detectUnusualLoginHours floors the circular stddev at 1.0h");
    ok(!/Math\.max\(baseline\.stddev, 0\.5\)/.test(ue), "the old 0.5h floor is gone");
  }

  await cleanup();
  console.log(`\n=== ueba-login-hours-floor: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ tight login-hour baselines tolerate ±2h jitter; 3h+ deviations still fire at sane severities.");
  process.exit(0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
