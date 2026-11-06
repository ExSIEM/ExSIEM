/**
 * BLADE — exhaustive per-detector validation. Confirms EVERY detector in the
 * DETECTORS registry actually fires on its trigger condition and emits the
 * correct MITRE technique.
 *
 * Approach: DETECTORS exports each detector's `fn(tenantId, logs)`. Signature /
 * count / time detectors carry no baseline state, so we call their fn directly
 * with crafted logs (full timestamp control → deterministic, no wall-clock
 * flakiness). Baseline detectors read profileCache, which we prime by seeding
 * baseline logs and running one real analysis cycle; we then call their fn with
 * a crafted burst.
 *
 * Usage: DATABASE_URL=... npx tsx tests/blade-detectors.test.ts
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { runUebaAnalysis, DETECTORS } from "../server/uebaEngine";

const TENANT = "ccccdddd-1111-2222-3333-555555555555";
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

const det = (name: string) => DETECTORS.find(d => d.name === name);
function fire(name: string, logs: any[]): any[] {
  const d = det(name);
  if (!d) { check(false, `detector '${name}' exists in registry`); return []; }
  try { return d.fn(TENANT, logs); } catch (e: any) { check(false, `detector '${name}' fn throws`, e?.message); return []; }
}
// assert a detector fires and emits the expected detectorName + MITRE technique
function expectFires(name: string, logs: any[], wantTech: string, alt?: string) {
  const out = fire(name, logs);
  const hit = out.find((a: any) => a.detectorName === name || a.detectorName === alt);
  check(!!hit, `${name}: fires on trigger input`, `got ${JSON.stringify(out.map((a: any) => a.detectorName))}`);
  if (hit) check(hit.mitreTechniqueId === wantTech, `${name}: MITRE technique ${wantTech}`, `got ${hit.mitreTechniqueId}`);
}

let _id = 0;
function L(o: Partial<any>): any {
  return { id: `l${_id++}`, timestamp: new Date(), sourceIp: null, destinationIp: null, port: null, user: null, level: "info", message: "", category: null, protocol: null, hostname: null, ...o };
}
const HOUR = 3600_000;

// ── DB seed for baseline-dependent detectors (primes profileCache via a cycle) ──
const buf: string[] = [];
function row(ts: number, o: { src?: string; dst?: string; port?: number | null; user?: string; cat?: string; lvl?: string; msg?: string; proto?: string }) {
  const v = (x: any) => x == null ? "NULL" : `'${String(x).replace(/'/g, "''")}'`;
  buf.push(`('${randomUUID()}','${TENANT}',to_timestamp(${Math.floor(ts / 1000)}),'src',${v(o.lvl ?? "info")},${v(o.msg ?? "evt")},${v(o.src)},${v(o.dst)},${o.port ?? "NULL"},${v(o.cat ?? "network")},${v(o.user)},${v(o.proto)})`);
}
async function flush() {
  for (let i = 0; i < buf.length; i += 200)
    await db.execute(sql.raw(`INSERT INTO security_logs (id,tenant_id,timestamp,source,level,message,source_ip,destination_ip,port,category,"user",protocol) VALUES ${buf.slice(i, i + 200).join(",")}`));
  buf.length = 0;
}

async function seedBaselines() {
  const now = Date.now();
  // Endpoint baselines (low/tight) over 12 hourly buckets, 2h..14h ago.
  for (let h = 2; h < 14; h++) {
    const ts = now - h * HOUR;
    for (const p of [80, 443]) row(ts + 1000, { src: "10.0.0.5", dst: "10.9.9.1", port: p });           // distinctPortsPerHour ~2
    for (const d of ["10.9.9.1", "10.9.9.2"]) row(ts + 2000, { src: "10.0.0.6", dst: d, port: 443 });    // distinctDestsPerHour ~2
    for (let k = 0; k < 2; k++) row(ts + 3000, { src: "10.0.0.7", dst: "10.9.9.5", port: 443 });          // outboundConnsPerHour ~2
    for (let k = 0; k < 2; k++) row(ts + 4000, { src: "10.0.0.8", dst: "8.8.8.8", port: 53, cat: "dns", proto: "dns", msg: "dns query example.com" }); // dnsQueriesPerHour ~2
    row(ts + 5000, { src: "10.7.7.7", dst: "10.9.9." + (h % 3), user: "alice", cat: "authentication", msg: "remote ssh session", proto: "ssh" }); // user distinctDestsPerHour
  }
  // User distinctIpsPerDay: 12 distinct days, 1 IP/day (auth).
  for (let d = 1; d < 13; d++) row(now - d * 24 * HOUR, { src: "1.2.3.4", user: "bob", cat: "authentication", msg: "login ok" });
  // User loginHour: 24 auth logs clustered at hour 10, all within the 14-day
  // baseline window (12h apart → ~12 days span) so the baseline count stays ≥20.
  for (let i = 0; i < 24; i++) { const t = new Date(now - (i + 1) * 12 * HOUR); t.setHours(10, 0, 0, 0); row(t.getTime(), { user: "carol", cat: "authentication", msg: "login", src: "5.5.5.5" }); }
  // User fileAccessPerHour: 12 hourly buckets, 2 file-access/hour (≥10 so zScore
  // engages — the detector's count<7 gate is looser than zScore's count<10 floor).
  for (let h = 2; h < 14; h++) for (let k = 0; k < 2; k++) row(now - h * HOUR + 6000, { user: "dave", cat: "file", msg: "file.read /home/dave/doc" + k });
  await flush();
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'BLADE detectors', 'd@test') ON CONFLICT (id) DO NOTHING`);
  for (const t of ["ueba_anomalies", "ueba_user_profiles", "security_logs"]) await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});

  // Registry sanity
  check(DETECTORS.length >= 20, "registry has 20+ detectors", `n=${DETECTORS.length}`);
  const tactics = new Set(DETECTORS.map(d => d.tactic));
  check(tactics.size >= 8, "detectors span 8+ MITRE tactics", `n=${tactics.size}`);

  // ════ Signature / count / time detectors — direct fn, fully deterministic ════
  expectFires("credential_dumping", [L({ message: "mimikatz sekurlsa::logonpasswords", user: "x", hostname: "h1" })], "T1003");
  expectFires("log_clearing", [L({ message: "wevtutil cl Security", user: "x", hostname: "h1" })], "T1070.001");
  expectFires("security_tool_disabled", [L({ message: "Windows Defender real-time protection turned off", hostname: "h1" })], "T1562.001");
  expectFires("suspicious_execution", [L({ message: "powershell.exe -enc SQBFAFgA", user: "x", hostname: "h1" })], "T1059");
  expectFires("persistence_mechanism", [L({ message: "schtasks /create /tn evil /tr c:\\x.exe", user: "x", hostname: "h1" })], "T1053");
  expectFires("privilege_escalation", [
    L({ message: "sudo su - root", user: "mallory" }), L({ message: "added to admin group 4732", user: "mallory" }),
  ], "T1548");
  expectFires("data_staging", [
    L({ message: "created /tmp/stage/a.zip", user: "z" }), L({ message: "write /tmp/stage/b.zip", user: "z" }),
    L({ message: "copy archive.tar /var/tmp/", user: "z" }), L({ message: "mov data.7z /dev/shm/", user: "z" }),
    L({ message: "creat /tmp/out.gz", user: "z" }),
  ], "T1074.001");
  // The "host" a user reached is the destination of the remote-service log —
  // security_logs has no hostname column (the old detector keyed on a nonexistent
  // field and never fired). Distinct destinationIps drive the lateral-hop count.
  expectFires("lateral_hopping", ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"].map(h => L({ message: "ssh remote login", user: "w", destinationIp: h })), "T1021");
  expectFires("off_hours_privileged_access", [0, 1, 2].map(i => {
    const t = new Date(); t.setHours(2, i, 0, 0); // 02:0x — off-hours
    return L({ timestamp: t, message: "admin login session", user: "q" });
  }), "T1078.003");
  expectFires("impossible_travel", [
    L({ message: "user login", user: "trav", sourceIp: "1.1.1.1", timestamp: new Date(Date.now() - 5 * 60000) }),
    L({ message: "user login", user: "trav", sourceIp: "9.9.9.9", timestamp: new Date() }),
  ], "T1078");
  // beaconing: 6 regular-interval connections to one dest, avg interval < 10min, low CoV
  expectFires("beaconing", Array.from({ length: 6 }, (_, i) =>
    L({ sourceIp: "10.1.1.1", destinationIp: "203.0.113.9", timestamp: new Date(Date.now() - (6 - i) * 90_000) })), "T1071");
  // brute_force: 5+ failed auths for a user (baseline only bumps severity)
  expectFires("brute_force", Array.from({ length: 8 }, () =>
    L({ category: "authentication", user: "victim", sourceIp: "2.2.2.2", message: "failed password invalid" })), "T1110.001");
  // abnormal_dns failed-rate sub-detector: >50% NXDOMAIN, >10 failures (no baseline)
  expectFires("abnormal_dns", Array.from({ length: 15 }, () =>
    L({ sourceIp: "10.3.3.3", category: "dns", protocol: "dns", message: "dns query NXDOMAIN rnd.evil.com" })), "T1568");

  // ════ Baseline detectors — prime profileCache via a real cycle, then fn ════
  await seedBaselines();
  await runUebaAnalysis(TENANT); // builds + caches user/endpoint baselines

  expectFires("port_scan", Array.from({ length: 25 }, (_, i) =>
    L({ sourceIp: "10.0.0.5", destinationIp: "10.0.0.200", port: 1001 + i })), "T1046");
  expectFires("network_sweep", Array.from({ length: 20 }, (_, i) =>
    L({ sourceIp: "10.0.0.6", destinationIp: "172.16.0." + i, port: 445 })), "T1018");
  expectFires("connection_spike", Array.from({ length: 60 }, () =>
    L({ sourceIp: "10.0.0.7", destinationIp: "10.9.9.5", port: 443 })), "T1135");
  // unusual_outbound_volume now z-scores DATA VOLUME (message-length bytes) against the
  // outboundBytesPerHour baseline — not the connection count. A few large transfers
  // (5 × 2000B = 10KB, vs the ~6B/hr baseline) is the canonical low-connection/high-volume
  // exfil case and must fire on volume alone.
  expectFires("unusual_outbound_volume", Array.from({ length: 5 }, () =>
    L({ sourceIp: "10.0.0.7", destinationIp: "10.9.9.5", message: "x".repeat(2000) })), "T1048");
  expectFires("abnormal_remote_access", Array.from({ length: 8 }, (_, i) =>
    L({ user: "alice", destinationIp: "10.50.0." + i, protocol: "ssh", message: "ssh remote", category: "authentication" })), "T1021");
  expectFires("unusual_credential_use", Array.from({ length: 6 }, (_, i) =>
    L({ user: "bob", sourceIp: "8.8.4." + i, category: "authentication", message: "login" })), "T1078");
  expectFires("unusual_login_hours", [
    L({ user: "carol", category: "authentication", message: "login", timestamp: (() => { const t = new Date(); t.setHours(3, 0, 0, 0); return t; })() }),
  ], "T1078"); // off-baseline login timing by a valid account → Valid Accounts, not T1036 Masquerading
  expectFires("mass_file_access", Array.from({ length: 80 }, (_, i) =>
    L({ user: "dave", category: "file", message: "file.read /srv/share/f" + i })), "T1005");

  // cleanup
  for (const t of ["ueba_anomalies", "ueba_user_profiles", "security_logs"]) await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  BLADE detectors: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
