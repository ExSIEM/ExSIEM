/**
 * BLADE (Behavioral Learning & Anomaly Detection Engine) end-to-end validation.
 *
 * Drives the REAL detection cycle (runUebaAnalysis) against seeded data:
 *   1. establishes a low port-fan-out baseline for an endpoint over many hours,
 *   2. injects a recent port-scan burst (>20 distinct ports),
 *   3. runs the engine and asserts a port_scan anomaly is generated with the
 *      right MITRE mapping (T1046 / Discovery) and a σ-deviation ≥ threshold,
 *   4. confirms a well-behaved endpoint produces NO anomaly (no false positive),
 *   5. retrieves the anomalies + profiles end-to-end through the blade: ExQL
 *      sources the UEBA page uses.
 *
 * Usage: DATABASE_URL=... npx tsx tests/blade-engine.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { runUebaAnalysis, DETECTORS, BLADE_CONFIG } from "../server/uebaEngine";
import { executeExQL } from "../server/exqlEngine";

const TENANT = "bbbbbbbb-1111-2222-3333-444444444444";
const ATTACKER = "10.0.0.5";   // will port-scan
const NORMAL = "10.0.0.9";     // well-behaved control
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

const HOUR = 3600_000;
let _logBuf: string[] = [];
function qIp(s: string) { return s.replace(/'/g, "''"); }
function addLog(ts: number, srcIp: string, dstIp: string, port: number) {
  _logBuf.push(`('${randomUUID()}','${TENANT}', to_timestamp(${Math.floor(ts / 1000)}), 'firewall','info','conn', '${qIp(srcIp)}', '${qIp(dstIp)}', ${port}, 'network', 'allow')`);
}
async function flushLogs() {
  // insert in chunks to keep statements small
  for (let i = 0; i < _logBuf.length; i += 200) {
    const chunk = _logBuf.slice(i, i + 200).join(",");
    await db.execute(sql.raw(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, destination_ip, port, category, action) VALUES ${chunk}`));
  }
  _logBuf = [];
}

async function seed() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'BLADE E2E', 'blade@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ueba_anomalies WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM ueba_user_profiles WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);

  const now = Date.now();
  // Baseline: 24 distinct hourly buckets (2h..25h ago), each with 2–3 ports for
  // the attacker and exactly 2 ports for the normal host → a low, tight baseline.
  for (let h = 2; h < 26; h++) {
    const ts = now - h * HOUR;
    const attPorts = h % 2 === 0 ? [80, 443] : [80, 443, 22];
    for (const p of attPorts) addLog(ts + 60_000, ATTACKER, "10.0.0.100", p);
    for (const p of [80, 443]) addLog(ts + 120_000, NORMAL, "10.0.0.100", p);
  }
  // Recent burst (2 min ago, inside the 10-min analysis window): attacker hits
  // 25 distinct ports to ONE host (so only port_scan fires, not network_sweep).
  for (let p = 1001; p <= 1025; p++) addLog(now - 120_000, ATTACKER, "10.0.0.200", p);
  // Normal host stays normal in the recent window: 2 ports.
  for (const p of [80, 443]) addLog(now - 130_000, NORMAL, "10.0.0.100", p);
  await flushLogs();
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  await seed();

  // ── Detector catalogue sanity (MITRE coverage) ──
  check(DETECTORS.length >= 14, "BLADE has 14+ detectors", `n=${DETECTORS.length}`);
  check(BLADE_CONFIG.ANOMALY_ZSCORE_THRESHOLD === 2.5, "z-score threshold = 2.5");

  // ── Run the real detection cycle for this tenant ──
  const res = await runUebaAnalysis(TENANT);
  check(res.detectorsRun > 0, "cycle ran detectors", `ran=${res.detectorsRun}`);
  check(res.anomaliesFound >= 1, "cycle found at least one anomaly", `found=${res.anomaliesFound}`);

  // ── The port_scan anomaly was generated with correct MITRE + σ-deviation ──
  const anom: any = await db.execute(sql`
    SELECT a.anomaly_type, a.anomaly_category, a.severity, a.baseline_deviation, a.source_ip,
           a.evidence_data, a.status
    FROM ueba_anomalies a WHERE a.tenant_id = ${TENANT} AND a.anomaly_type = 'port_scan'`);
  const row = anom.rows?.[0];
  check(!!row, "port_scan anomaly persisted");
  if (row) {
    check(row.anomaly_category === "Discovery", "anomaly mapped to MITRE tactic Discovery", `got ${row.anomaly_category}`);
    check(row.evidence_data?.mitreTechniqueId === "T1046", "MITRE technique T1046 recorded", JSON.stringify(row.evidence_data?.mitreTechniqueId));
    check(Number(row.baseline_deviation) >= BLADE_CONFIG.ANOMALY_ZSCORE_THRESHOLD, "σ-deviation ≥ 2.5", `z=${row.baseline_deviation}`);
    check(row.source_ip === ATTACKER, "anomaly attributed to the attacker IP", `got ${row.source_ip}`);
    check(["medium", "high", "critical"].includes(row.severity), "severity derived from z-score", `got ${row.severity}`);
  }

  // ── Detector discrimination: a host with NORMAL port behavior is not
  //    flagged for port_scan (validates port_scan doesn't false-fire). ──
  const fp: any = await db.execute(sql`
    SELECT count(*)::int AS n FROM ueba_anomalies a
    WHERE a.tenant_id = ${TENANT} AND a.source_ip = ${NORMAL} AND a.anomaly_type = 'port_scan'`);
  check((fp.rows?.[0]?.n ?? -1) === 0, "port_scan does NOT fire on a host with normal port behavior", `n=${fp.rows?.[0]?.n}`);

  // ── End-to-end retrieval via the blade: ExQL sources the UEBA page uses ──
  const all = await executeExQL("blade:anomalies last 24h", TENANT);
  check(all.success && all.totalCount >= 1, "blade:anomalies ExQL returns the anomaly", `count=${all.totalCount}`);

  const byType = await executeExQL("blade:anomalies last 24h | count by anomalyType", TENANT);
  const types = JSON.stringify(byType.rows);
  check(byType.success && /port_scan/.test(types), "blade:anomalies | count by anomalyType includes port_scan", types.slice(0, 120));

  const filtered = await executeExQL("blade:anomalies last 24h | where type contains port", TENANT);
  check(filtered.success && filtered.totalCount >= 1, "blade:anomalies | where type contains port filters correctly", `count=${filtered.totalCount}`);

  const profiles = await executeExQL("blade:profiles | where riskScore >= 0 | sort riskScore desc", TENANT);
  check(profiles.success && profiles.totalCount >= 1, "blade:profiles ExQL returns risk profiles", `count=${profiles.totalCount}`);

  // cleanup
  await db.execute(sql`DELETE FROM ueba_anomalies WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM ueba_user_profiles WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => {});

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  BLADE engine: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
