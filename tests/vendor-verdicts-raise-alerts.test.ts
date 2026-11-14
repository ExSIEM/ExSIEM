/** ExSIEM — release regression test. */
/**
 * A vendor's own verdict, stored and raising nothing.
 *
 * Found by sending real vendor records through ingest and asking which rules
 * fire: a Prisma Cloud high-severity alert, a Mimecast URL Protect block of a
 * clicked link, a Mimecast Impersonation Protect hold, and a burst of firewall
 * denies from one inside host (Juniper SRX) were each parsed, stored and
 * matched by no rule. The Mimecast hold was not even stored — the log gate
 * scored its terse record 0 and discarded it.
 *
 * Driven end to end: the real POST /api/logs/ingest with a write:logs key, the
 * real batch writer and pipeline, a live Postgres, and the shipped rules as
 * seeded. For each rule: the real record raises the alert, and the nearest
 * record that should NOT (resolved, clean, delivered, under the threshold,
 * outside address) raises none.
 *
 *   npx tsx --env-file=.env tests/vendor-verdicts-raise-alerts.test.ts
 */
import "../server/bootTimezone";
import express from "express";
import { randomUUID, createHash, randomBytes } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.INGEST_QUEUE_MODE = "off";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
if (!requireLiveDb("vendor verdicts → alerts")) process.exit(0);

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantId = `vv-${S}`;
const userId = randomUUID();
const apiKey = `exs_${randomBytes(24).toString("hex")}`;
const apiKeyHash = createHash("sha256").update(apiKey).digest("hex");

const PRISMA = "Prisma Cloud Open Alert of High or Critical Severity";
const MC_URL = "Mimecast URL Protect Blocked a Malicious Link Click";
const MC_IMP = "Mimecast Impersonation Protect Held a Message";
const FW = "Internal Host Repeatedly Blocked by the Firewall";

// Records as the vendors send them (the same lines the parser corpus holds).
const prisma = (alertId: string, severity: string, status: string) => JSON.stringify({
  alertId, accountId: "123456789012", accountName: "prod", policyName: "AWS S3 bucket publicly readable",
  policyId: "630d3779-d932-4fbf-9cce-6e8d793c6916", policyType: "config", severity, resourceName: `corp-finance-exports-${S}`,
  resourceId: "arn:aws:s3:::corp-finance-exports", resourceRegion: "AWS Virginia", resourceRegionId: "us-east-1", resourceType: "S3 Bucket",
  resourceCloudService: "Amazon S3", cloudType: "aws", alertStatus: status, alertTs: 1715853600000, firstSeen: 1715853600000, lastSeen: 1715853600000,
  callbackUrl: `https://app.prismacloud.io/alerts/overview?viewId=default#alert.id=${alertId}`, hasFinding: false,
});
const mimecastTtp = (user: string, scanResult: string, action: string) => JSON.stringify({
  userEmailAddress: user, fromUserEmailAddress: "billing@vendor-invoices.example", url: `http://invoice-payments-secure.example/login?${S}`,
  ttpDefinition: "Default URL Protect", action, adminOverride: "N/A", userOverride: "None", scanResult, category: scanResult === "malicious" ? "Phishing" : "Business",
  date: "2026-08-10T14:22:31+0000", emailPartsDescription: "Body", sendingIp: "203.0.113.99",
});
const mimecastSiem = (rcpt: string, action: string, definition?: string) => JSON.stringify({
  datetime: "2026-07-02T15:08:50+0000", aCode: `Zz${S}`, acc: "C1A2B3", Sender: "ceo@example.co", Rcpt: rcpt, SenderDomain: "example.co",
  Action: action, ...(definition ? { Definition: definition, TaggedExternal: "true", NewDomain: "true", SimilarInternalDomain: "true" } : {}), IP: "91.219.236.10",
});
const srxDeny = (src: string, dport: number, i: number) =>
  `<14>1 2024-05-16T10:00:${String(i % 60).padStart(2, "0")}.123Z srx-edge01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.40 source-address="${src}" source-port="${51000 + i}" destination-address="198.51.100.77" destination-port="${dport}" connection-tag="0" service-name="None" protocol-id="6" icmp-type="0" policy-name="deny-all" source-zone-name="trust" destination-zone-name="untrust" application="UNKNOWN" nested-application="UNKNOWN" username="N/A" roles="N/A" packet-incoming-interface="ge-0/0/1.0" encrypted="No" reason="Denied by policy" session-id-32="${i}"]`;

async function cleanup() {
  const q = async (t: string) => { try { await pool.query(t, [tenantId]); } catch { /* best effort */ } };
  await q(`UPDATE alerts SET offense_id = NULL WHERE tenant_id = $1`);
  await q(`DELETE FROM offense_activities WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`);
  await q(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`);
  await q(`DELETE FROM offense_artifacts WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`);
  await q(`DELETE FROM offenses WHERE tenant_id = $1`);
  await q(`DELETE FROM alerts WHERE tenant_id = $1`);
  await q(`DELETE FROM security_logs WHERE tenant_id = $1`);
  await q(`DELETE FROM api_keys WHERE tenant_id = $1`);
  await q(`DELETE FROM correlation_rules WHERE tenant_id = $1`);
  await q(`DELETE FROM gate_rules WHERE tenant_id = $1`);
  await q(`DELETE FROM tenant_content_seed WHERE tenant_id = $1`);
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [userId]); } catch { /* best effort */ }
  await q(`DELETE FROM tenants WHERE id = $1`);
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function waitFor<T>(fn: () => Promise<T | null | undefined>, timeoutMs = 25_000): Promise<T | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) { const r = await fn(); if (r) return r; await sleep(250); }
  return null;
}

async function main() {
  const rp = await import("../server/realtimePipeline");
  const oob = await import("../server/outOfBoxRules");
  const cloud = await import("../server/cloudDetectionRules");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  batchLogWriter.start();
  rp.startRealtimePipeline();

  const app = express();
  app.use(express.json({ limit: "2mb" }));
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const ingest = async (line: string) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/logs/ingest`, {
      method: "POST", headers: { "content-type": "application/json", "x-api-key": apiKey, connection: "close" }, body: JSON.stringify({ message: line }),
    });
    const j: any = await res.json().catch(() => ({}));
    return Number(j?.accepted ?? 0);
  };
  const alertsFor = async (ruleName: string) => (await pool.query(
    `SELECT a.id FROM alerts a JOIN correlation_rules r ON r.id = a.correlation_rule_id WHERE a.tenant_id = $1 AND r.name = $2`, [tenantId, ruleName])).rows.length;
  const storedLike = async (needle: string) => Number((await pool.query(
    `SELECT count(*)::int n FROM security_logs WHERE tenant_id = $1 AND raw_payload::text LIKE $2`, [tenantId, `%${needle}%`])).rows[0].n);

  try {
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, is_active) VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false) ON CONFLICT (id) DO NOTHING`);
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, tenantId, `${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'V','V',$3,'admin')`, [userId, `vv-${S}@example.test`, tenantId]);
    await pool.query(`INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,'vv',$3,$4,ARRAY['write:logs'],true)`, [tenantId, userId, apiKeyHash, apiKey.slice(0, 12)]);
    await oob.seedOutOfBoxRules();
    await cloud.seedCloudDetectionRules(tenantId);
    await rp.refreshCorrelationRulesNow();
    ok(await rp.ensureRulesLoaded(60_000), "rules loaded");
    const cached = new Set(rp._compiledRulesSnapshot().filter((r: any) => r.tenantId === tenantId).map((r: any) => r.name));
    ok([PRISMA, MC_URL, MC_IMP, FW].every((n) => cached.has(n)), "the four rules ship enabled for a new tenant");

    console.log("\n=== Prisma Cloud ===");
    await ingest(prisma(`P-${S}-res`, "high", "resolved"));
    await ingest(prisma(`P-${S}-low`, "low", "open"));
    await ingest(prisma(`P-${S}-open`, "high", "open"));
    ok(await waitFor(async () => (await alertsFor(PRISMA)) >= 1 ? true : null), "an open high-severity Prisma Cloud alert raises an alert");
    await waitFor(async () => (await storedLike(`P-${S}-low`)) >= 1 ? true : null);
    await sleep(2500);
    ok((await alertsFor(PRISMA)) === 1, `…and a resolved one and a low-severity one do not  [${await alertsFor(PRISMA)} alert]`);

    console.log("\n=== Mimecast URL Protect ===");
    await ingest(mimecastTtp(`clean-${S}@acme.example`, "clean", "allow"));
    await ingest(mimecastTtp(`victim-${S}@acme.example`, "malicious", "block"));
    ok(await waitFor(async () => (await alertsFor(MC_URL)) >= 1 ? true : null), "a clicked link judged malicious and blocked raises an alert");
    await sleep(2500);
    ok((await alertsFor(MC_URL)) === 1, `…and a clean, allowed click does not  [${await alertsFor(MC_URL)} alert]`);

    console.log("\n=== Mimecast Impersonation Protect ===");
    await ingest(mimecastSiem(`delivered-${S}@example.com`, "Acc"));
    await ingest(mimecastSiem(`finance-${S}@example.com`, "Hold", "Impersonation Protect"));
    ok(await waitFor(async () => (await storedLike(`finance-${S}@example.com`)) === 1 ? true : null), "the hold record is stored (the gate used to discard it as routine mail flow)");
    ok(await waitFor(async () => (await alertsFor(MC_IMP)) >= 1 ? true : null), "…and raises an alert");
    await sleep(2500);
    ok((await alertsFor(MC_IMP)) === 1, `an ordinary accepted message does not  [${await alertsFor(MC_IMP)} alert]`);

    console.log("\n=== firewall denies from one inside host ===");
    for (let i = 0; i < 49; i++) await ingest(srxDeny("10.20.4.15", 1000 + i, i));       // one short of the threshold
    for (let i = 0; i < 60; i++) await ingest(srxDeny("203.0.113.61", 2000 + i, i));     // over it, but an outside address
    const n49 = await waitFor(async () => (await storedLike('source-address=\\\\"10.20.4.15')) >= 49 ? true : null);
    ok(!!n49, "control: 49 denies from one inside host and 60 from an outside one are stored");
    await sleep(4000);
    ok((await alertsFor(FW)) === 0, `…and raise nothing  [${await alertsFor(FW)} alert]`);
    for (let i = 0; i < 50; i++) await ingest(srxDeny("10.20.4.14", 3000 + i, i));
    ok(await waitFor(async () => (await storedLike('source-address=\\\\"10.20.4.14')) >= 50 ? true : null), "50 denies from 10.20.4.14 are all stored — none folded as duplicates");
    ok(await waitFor(async () => (await alertsFor(FW)) >= 1 ? true : null, 40_000), "the fiftieth raises the alert");
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} vendor-verdicts-raise-alerts: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}
void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
