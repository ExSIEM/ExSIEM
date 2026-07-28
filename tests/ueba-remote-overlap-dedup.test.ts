/**
 * UEBA LOW fix — abnormal_remote_access and lateral_hopping no longer
 * double-count ONE behavior.
 *
 * Both detectors (server/uebaEngine.ts) measure the identical signal: one user
 * reaching many distinct hosts over remote services (ssh/rdp/smb/winrm/wmi/
 * psexec) in the analysis window — both emit entityType:"user" + MITRE T1021.
 * detectAbnormalRemoteAccess z-scores against the remoteDestsPerHour baseline;
 * detectLateralHopping fires on an absolute ≥5-distinct-host threshold. A real
 * lateral-movement burst by a baselined user tripped BOTH → two anomaly rows,
 * two risk-score deltas, two alert/offense candidates for one action.
 *
 * Fix (precedent: the detectUnusualOutboundVolume/detectConnectionSpike overlap
 * was resolved by differentiating signals — impossible here, the signal is
 * identical): suppressOverlappingAnomalies() gates the absolute-threshold
 * lateral_hopping anomaly for any entity where the baseline-aware
 * abnormal_remote_access fired in the same cycle. lateral_hopping still fires
 * ALONE for entities with no usable baseline (cold start), so coverage is
 * unchanged.
 *
 * Proven LIVE against real Postgres via the real runUebaAnalysis cycle: a
 * baselined user's burst persists abnormal_remote_access but NOT lateral_hopping;
 * a no-baseline user's burst persists lateral_hopping. Plus pure-function checks
 * on the exported gate. Reverting the gate (or its call-site wiring) fails the
 * live assertions.
 *
 * Usage: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem npx tsx tests/ueba-remote-overlap-dedup.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";

import { randomUUID } from "crypto";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "aaaa4444-ueba-remote-overlap-tst";
const HOUR = 3600_000;

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { runUebaAnalysis, suppressOverlappingAnomalies, DETECTORS } = await import("../server/uebaEngine");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'ueba overlap', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    for (const t of ["ueba_anomalies", "ueba_user_profiles", "alerts", "offenses", "security_logs"])
      await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});
  };
  await cleanup();

  console.log("\n=== pure gate: exported suppressOverlappingAnomalies ===");
  {
    const A = (detectorName: string, entityId: string) => ({ detectorName, entityId, entityType: "user", severity: "high" } as any);
    const both = suppressOverlappingAnomalies([A("abnormal_remote_access", "eve"), A("lateral_hopping", "eve"), A("lateral_hopping", "cold"), A("brute_force", "eve")]);
    ok(both.some(a => a.detectorName === "abnormal_remote_access" && a.entityId === "eve"), "baseline-aware anomaly kept");
    ok(!both.some(a => a.detectorName === "lateral_hopping" && a.entityId === "eve"), "same-entity lateral_hopping suppressed");
    ok(both.some(a => a.detectorName === "lateral_hopping" && a.entityId === "cold"), "other-entity lateral_hopping untouched");
    ok(both.some(a => a.detectorName === "brute_force"), "unrelated detectors untouched");
    ok(suppressOverlappingAnomalies([A("lateral_hopping", "solo")]).length === 1, "lateral_hopping alone (no baseline twin) passes through");
  }

  // ── Seed: user "hopper" has a remote-access baseline (12 hourly buckets of one
  // ssh dest each); then a burst of 8 distinct ssh dests inside the 10-min
  // analysis window trips BOTH detectors pre-gate. User "coldstart" has no
  // baseline history — only the burst — so only lateral_hopping can fire.
  const buf: string[] = [];
  const row = (ts: number, o: { src?: string; dst?: string; user?: string; cat?: string; msg?: string; proto?: string }) => {
    const v = (x: any) => x == null ? "NULL" : `'${String(x).replace(/'/g, "''")}'`;
    buf.push(`('${randomUUID()}','${TENANT}',to_timestamp(${Math.floor(ts / 1000)}),'src','info',${v(o.msg ?? "evt")},${v(o.src)},${v(o.dst)},NULL,${v(o.cat ?? "network")},${v(o.user)},${v(o.proto)})`);
  };
  const now = Date.now();
  for (let h = 2; h < 14; h++)
    row(now - h * HOUR, { src: "10.7.7.7", dst: "10.9.9." + (h % 3), user: "hopper", cat: "authentication", msg: "remote ssh session", proto: "ssh" });
  for (let i = 0; i < 8; i++)
    row(now - 2 * 60_000, { src: "10.7.7.7", dst: "10.50.0." + i, user: "hopper", cat: "authentication", msg: "ssh remote login", proto: "ssh" });
  for (let i = 0; i < 6; i++)
    row(now - 2 * 60_000, { src: "10.8.8.8", dst: "10.60.0." + i, user: "coldstart", cat: "authentication", msg: "ssh remote login", proto: "ssh" });
  await db.execute(sql.raw(`INSERT INTO security_logs (id,tenant_id,timestamp,source,level,message,source_ip,destination_ip,port,category,"user",protocol) VALUES ${buf.join(",")}`));

  console.log("\n=== live cycle: one behavior → one anomaly (real runUebaAnalysis, real Postgres) ===");
  {
    await runUebaAnalysis(TENANT);
    const r = await db.execute(sql`SELECT anomaly_type, description FROM ueba_anomalies WHERE tenant_id = ${TENANT}`);
    const rows = (r as any).rows as Array<{ anomaly_type: string; description: string }>;
    const forUser = (u: string) => rows.filter(x => (x.description || "").includes(u)).map(x => x.anomaly_type);
    ok(rows.some(x => x.anomaly_type === "abnormal_remote_access" && x.description.includes("hopper")),
      "baselined user's burst persisted abnormal_remote_access");
    ok(!rows.some(x => x.anomaly_type === "lateral_hopping" && x.description.includes("hopper")),
      `baselined user did NOT also persist lateral_hopping (got [${forUser("hopper")}]) — was the double-count`);
    ok(rows.some(x => x.anomaly_type === "lateral_hopping" && x.description.includes("coldstart")),
      "no-baseline user's burst still persisted lateral_hopping (cold-start coverage unchanged)");
    ok(!rows.some(x => x.anomaly_type === "abnormal_remote_access" && x.description.includes("coldstart")),
      "no-baseline user did not fire abnormal_remote_access (needs ≥10 baseline buckets)");
  }

  console.log("\n=== both detectors DO fire pre-gate (proves the live assertion discriminates) ===");
  {
    // Direct fn calls (profileCache primed by the cycle above): the same burst
    // trips both detectors before the gate — so the live 'no lateral_hopping for
    // hopper' assertion above can only pass because the cycle applies the gate.
    const burst = Array.from({ length: 8 }, (_, i) => ({
      id: `b${i}`, user: "hopper", destinationIp: "10.50.0." + i, sourceIp: "10.7.7.7",
      protocol: "ssh", category: "authentication", message: "ssh remote login", timestamp: new Date(),
    }));
    const ara = DETECTORS.find(d => d.name === "abnormal_remote_access")!.fn(TENANT, burst);
    const lh = DETECTORS.find(d => d.name === "lateral_hopping")!.fn(TENANT, burst);
    ok(ara.some(a => a.detectorName === "abnormal_remote_access"), "detectAbnormalRemoteAccess fires on the burst");
    ok(lh.some(a => a.detectorName === "lateral_hopping"), "detectLateralHopping fires on the same burst (identical signal)");
    const gated = suppressOverlappingAnomalies([...ara, ...lh]);
    ok(gated.length === ara.length && gated.every(a => a.detectorName !== "lateral_hopping"),
      "the gate reduces the pair to the single baseline-aware anomaly");
  }

  await cleanup();
  console.log(`\n=== ueba-remote-overlap-dedup: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ one lateral-movement behavior contributes one anomaly: baseline-aware detector wins, cold-start coverage intact.");
  process.exit(0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
