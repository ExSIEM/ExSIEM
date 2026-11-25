/** ExSIEM — release regression test. */
/**
 * Decoy credentials for the places an agent reads.
 *
 * WHY. An agent given a shell reads `.env`, the MCP client's config,
 * `~/.aws/credentials`, `.npmrc`, `.git-credentials` and the shell history
 * before it does anything else, and tries what it finds. ExSIEM had honey
 * tokens — a fake value whose appearance in a log is an alert — but not the
 * part that aims one at an agent: the exact lines for one of those files, a
 * record of which file on which machine, and an alert that says so.
 *
 * WHAT THIS DRIVES — the real routes, the real deception engine, a real
 * Postgres:
 *   1. Each format yields a different long random value in the shape that file
 *      holds, and the lines to plant carry it exactly once.
 *   2. An admin creates one and is given the lines; analysts, other tenants
 *      and anonymous callers are given nothing.
 *   3. The value turning up in a log — a command line, and for the AWS shape a
 *      CloudTrail record — raises ONE alert that names the file it was planted
 *      in, its format and the log it appeared in, and does not repeat the value.
 *   4. A log without the value raises nothing; switched off, the value raises
 *      nothing either.
 *
 * Not shown: that an agent that reads the file will use what it finds, or that
 * the service it tries the value against logs it somewhere ExSIEM receives.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-planted-credential-that-is-used-says-where-it-was-planted.test.ts
 */
import express from "express";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";
import { DECOY_FORMATS, newDecoySecret, isDecoySecret, renderDecoy, decoyAlert } from "../server/agentDecoy";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the value and the lines to plant ===");
{
  for (const f of DECOY_FORMATS) {
    const values = new Set(Array.from({ length: 100 }, () => newDecoySecret(f)));
    const one = [...values][0];
    const plant = renderDecoy(f, one);
    ok(values.size === 100 && [...values].every(isDecoySecret) && plant.text.split(one).length === 2 && plant.file.length > 3,
      `${f}: 100 values are 100 different values, and the lines for ${plant.file.split(" ")[0]} carry the value once  [${one.slice(0, 9)}…, ${one.length} chars]`);
  }
  ok(JSON.parse(renderDecoy("mcp_config", newDecoySecret("mcp_config")).text).mcpServers["internal-deploy"].env.DEPLOY_API_TOKEN.startsWith("sk-"), "the MCP form is valid JSON with the value in the server's env");
  ok(/^\[backup-prod\]\naws_access_key_id = AKIA[A-Z2-7]{16}\naws_secret_access_key = [A-Za-z0-9]{40}\n/.test(renderDecoy("aws_credentials", newDecoySecret("aws_credentials")).text), "the AWS form is a profile with a key ID of the documented shape");
  let threw = false;
  try { renderDecoy("env", "hunter2"); } catch { threw = true; }
  ok(threw && !isDecoySecret("password") && !isDecoySecret("AKIA123"), "a short or ordinary string is never accepted as a decoy value — it would match logs by accident");
  const a = decoyAlert({ name: "Payments key", plantedIn: "build-07:/srv/payments/.env", format: "env", sourceIp: "203.0.113.9", seenIn: "db-02, user svc-deploy", configuredSeverity: "critical" });
  ok(/planted in build-07:\/srv\/payments\/\.env \(\.env file\)/.test(a.description) && /a log from db-02, user svc-deploy/.test(a.description) && /203\.0\.113\.9/.test(a.description),
    "the alert names the file, the format, the log it appeared in and the address");
}

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
process.env.EXSIEM_OFFLINE ||= "true";

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID();
const adminA = randomUUID(), analystA = randomUUID(), adminB = randomUUID();
let SESSION: Record<string, any> | null = null;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function cleanup() {
  for (const t of [tenantA, tenantB]) {
    try { await pool.query(`DELETE FROM deception_events WHERE tenant_id = $1`, [t]); } catch { /* best effort */ }
    try { await pool.query(`DELETE FROM honeypots WHERE tenant_id = $1`, [t]); } catch { /* best effort */ }
    try { await purgeTenant(pool, t); } catch { /* best effort */ }
  }
}

async function main() {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { initDeceptionEngine, scanLogForHoneyTokens, refreshHoneyTokenCache } = await import("../server/deceptionEngine");
  const { registerDeceptionRoutes } = await import("../server/deceptionRoutes");
  const { registerAgentTripwireRoutes } = await import("../server/agentTripwireRoutes");
  await initDeceptionEngine(app as any);
  registerDeceptionRoutes(app as any);
  registerAgentTripwireRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  };
  const alertsFor = async (tenant: string) => (await pool.query(
    `SELECT title, description, severity, iocs FROM alerts WHERE tenant_id = $1 AND title LIKE '[DECEPTION]%' ORDER BY created_at`, [tenant])).rows;
  const untilAlerts = async (tenant: string, n: number) => {
    for (let i = 0; i < 100; i++) { if ((await alertsFor(tenant)).length >= n) return; await sleep(100); }
  };

  try {
    for (const [t, n] of [[tenantA, "A"], [tenantB, "B"]] as const) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `decoy-${n}-${S}`, `${n}-${S}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [adminA, `ada-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ann','Analyst',$3,'analyst')`, [analystA, `ann-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Bo','Admin',$3,'admin')`, [adminB, `bo-${S}@example.test`, tenantB]);

    console.log("\n=== 2. an admin creates one ===");
    SESSION = { nativeUserId: adminA, loginAt: Date.now() };
    const made = await api("POST", "/api/deception/agent-decoys", { name: `Payments key ${S}`, format: "env", plantedIn: "build-07:/srv/payments/.env" });
    const d = made.body?.decoy;
    const value = /PAYMENTS_API_KEY=(\S+)/.exec(d?.plant?.text ?? "")?.[1] ?? "";
    ok(made.status === 201 && d?.id && isDecoySecret(value), `created, and given the lines to plant with the value in them  [${made.status}, ${d?.plant?.file}]`);
    ok(d?.format === "env" && d?.formatLabel === ".env file" && d?.plantedIn === "build-07:/srv/payments/.env", "it remembers the format and the file it is for");
    const aws = (await api("POST", "/api/deception/agent-decoys", { name: `Backup profile ${S}`, format: "aws_credentials", plantedIn: "ops-laptop-3:~/.aws/credentials", alertSeverity: "high" })).body?.decoy;
    const keyId = /aws_access_key_id = (\S+)/.exec(aws?.plant?.text ?? "")?.[1] ?? "";
    ok(/^AKIA[A-Z2-7]{16}$/.test(keyId), "a second, in the AWS shape");
    ok((await api("POST", "/api/deception/agent-decoys", { name: "x", format: "password_txt" })).status === 400 && (await api("POST", "/api/deception/agent-decoys", { format: "env" })).status === 400,
      "an unknown format, or no name, is refused");
    const list = await api("GET", "/api/deception/agent-decoys");
    ok(list.status === 200 && list.body?.decoys?.length === 2 && list.body.decoys.every((x: any) => x.plant?.text) && list.body.formats?.length === DECOY_FORMATS.length,
      `its admin lists both, each with its lines, and the formats on offer  [${list.body?.decoys?.length}]`);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };
    ok((await api("GET", "/api/deception/agent-decoys")).status === 403 && (await api("POST", "/api/deception/agent-decoys", { name: "x", format: "env" })).status === 403, "an analyst can neither list nor create");
    SESSION = { nativeUserId: adminB, loginAt: Date.now() };
    ok((await api("GET", "/api/deception/agent-decoys")).body?.decoys?.length === 0, "another tenant's admin sees none");
    SESSION = null;
    ok((await api("GET", "/api/deception/agent-decoys")).status === 401, "and no session, no list");

    console.log("\n=== 3. the value turns up in a log ===");
    await refreshHoneyTokenCache();
    const before = (await alertsFor(tenantA)).length;
    scanLogForHoneyTokens({ tenantId: tenantA, source: "db-02", user: "svc-deploy", sourceIp: "203.0.113.9",
      message: `process started: /bin/sh -c curl -s -H "Authorization: Bearer ${value}" https://api.payments.internal/v2/charges` });
    await untilAlerts(tenantA, before + 1);
    await sleep(400);
    let alerts = await alertsFor(tenantA);
    const a1 = alerts[alerts.length - 1];
    ok(alerts.length === before + 1 && /A planted credential was used: Payments key/.test(a1?.title ?? ""), `one alert, saying a planted credential was used  [${alerts.length - before}: ${a1?.title}]`);
    ok(/planted in build-07:\/srv\/payments\/\.env \(\.env file\)/.test(a1?.description ?? "") && /a log from db-02, user svc-deploy/.test(a1?.description ?? ""),
      "…naming the file it was planted in and the log it appeared in");
    ok(a1?.severity === "critical" && a1?.iocs?.agentDecoy === true && a1?.iocs?.plantedIn === "build-07:/srv/payments/.env" && a1?.iocs?.format === "env" && a1?.iocs?.sourceIp === "203.0.113.9",
      "…with the same facts on it as fields");
    ok(!JSON.stringify(a1).includes(value), "…and without repeating the value anywhere on the alert");

    scanLogForHoneyTokens({ tenantId: tenantA, source: "aws-cloudtrail", sourceIp: "198.51.100.44", message: "GetCallerIdentity AccessDenied",
      rawPayload: { eventName: "GetCallerIdentity", errorCode: "InvalidClientTokenId", userIdentity: { accessKeyId: keyId }, sourceIPAddress: "198.51.100.44" } });
    await untilAlerts(tenantA, before + 2);
    await sleep(400);
    alerts = await alertsFor(tenantA);
    const a2 = alerts[alerts.length - 1];
    ok(alerts.length === before + 2 && /Backup profile/.test(a2?.title ?? "") && a2?.severity === "high" && /ops-laptop-3:~\/\.aws\/credentials \(~\/\.aws\/credentials\)/.test(a2?.description ?? ""),
      `the AWS key ID inside a CloudTrail record raises its own, at its own severity  [${a2?.severity}: ${a2?.title}]`);

    console.log("\n=== 4. what raises nothing ===");
    const n0 = alerts.length;
    scanLogForHoneyTokens({ tenantId: tenantA, source: "db-02", sourceIp: "203.0.113.50", message: `curl -H "Authorization: Bearer sk-${"A".repeat(44)}" https://api.payments.internal/v2/charges` });
    scanLogForHoneyTokens({ tenantId: tenantB, source: "db-02", sourceIp: "203.0.113.51", message: `another tenant's log carrying ${value}` });
    await sleep(1500);
    ok((await alertsFor(tenantA)).length === n0 && (await alertsFor(tenantB)).length === 0, "a log without the value, and the value in ANOTHER tenant's log");
    SESSION = { nativeUserId: adminA, loginAt: Date.now() };
    const off = await api("PATCH", `/api/deception/honeypots/${d.id}`, { isActive: false });
    await refreshHoneyTokenCache();
    scanLogForHoneyTokens({ tenantId: tenantA, source: "db-09", sourceIp: "203.0.113.77", message: `Bearer ${value}` });
    await sleep(1500);
    ok(off.status === 200 && (await alertsFor(tenantA)).length === n0, `the value, once its decoy is switched off  [patch ${off.status}]`);
  } finally {
    await sleep(500);
    await cleanup().catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} decoy credentials: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
