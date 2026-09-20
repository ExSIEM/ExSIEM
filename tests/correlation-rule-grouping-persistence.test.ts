/**
 * A rule's grouping semantics must SURVIVE the authoring API (V90-001).
 *
 * The engine compiles `ruleLogic.groupBy` (per-entity threshold buckets) and
 * `ruleLogic.uniqueField` (COUNT DISTINCT) — realtimePipeline.ts reads exactly
 * those keys. But the authoring routes parse the request with a zod object,
 * and a zod object STRIPS keys it does not declare: neither spelling of either
 * property was declared, so an authenticated POST /api/siem/correlation-rules
 * answered 201 while silently discarding both. A rule written as "5 failures
 * per source IP" persisted as "5 failures anywhere in the tenant" — broad
 * false positives, and an authoring form that misleads the author. Confirmed
 * through the production route by the v90 external validation.
 *
 * This gate drives the REAL HTTP surface end to end: create with top-level
 * grouping, create with nested grouping, PATCH one property without erasing
 * the other, refuse a conflicting pair, and hydrate the list the editor loads
 * from — each verified against the persisted database row, not the response
 * alone.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 *
 * Run: DATABASE_URL=... npx tsx tests/correlation-rule-grouping-persistence.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { freePort } from "./_free-port";
import { requireLiveDbConnection } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem";
// From the kernel, not a literal: two copies of the suite must be able to run
// side by side (tests/tests-bind-ephemeral-ports.test.ts).
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT = `grp-gate-${MARK}`;
const ADMIN = { email: `grouping-${MARK}@example.test`, password: "Adm1n!Pass23" };

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("correlation-rule-grouping-persistence", e);
}

let child: ChildProcess | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanupProc);

let cookie = "";
async function api(path: string, opts: { method?: string; body?: any } = {}) {
  const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
  if (cookie) headers.cookie = cookie;
  const r = await fetch(`${BASE}${path}`, {
    method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const sc = (r.headers as any).getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
  let json: any = null;
  try { json = JSON.parse(await r.text()); } catch { /* not json */ }
  return { status: r.status, json };
}

async function persistedLogic(id: string): Promise<any> {
  const r = await client.query("SELECT rule_logic FROM correlation_rules WHERE id = $1", [id]);
  return r.rows[0]?.rule_logic ?? null;
}

console.log("\n── Boot the real server ──");
child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
  cwd: root,
  env: {
    ...process.env,
    DATABASE_URL,
    PORT: String(PORT),
    NODE_ENV: "development",
    FIELD_ENCRYPTION_KEY: "0".repeat(64),
    SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
    SYSLOG_ENABLED: "false",
  },
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});

let healthy = false;
for (let i = 0; i < 180; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 1000));
}
ok(healthy, "the server boots and serves /api/health");
if (!healthy) { cleanupProc(); process.exit(1); }

// ── An admin in a disposable tenant ─────────────────────────────────────────
const bcrypt = (await import("bcrypt")).default;
const hash = await bcrypt.hash(ADMIN.password, 10);
await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`,
  [TENANT, `grouping gate ${MARK}`, "grouping-gate@example.test"]);
await client.query(
  `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
   VALUES ($1,'Grouping',$2,'admin',$3,true,0,NULL,now(),'2.0')`,
  [ADMIN.email, hash, TENANT]);
const login = await api("/api/auth/login", { body: { email: ADMIN.email, password: ADMIN.password } });
ok(login.status === 200 && !!cookie, `the admin can log in (got ${login.status})`);

const createdIds: string[] = [];

// ── 1. Top-level grouping survives create → response → database ─────────────
console.log("\n── 1. groupBy/uniqueField survive POST, in the response AND the row ──");
{
  const r = await api("/api/siem/correlation-rules", {
    body: {
      name: `grp top-level ${MARK}`,
      conditions: [{ field: "message", operator: "contains", value: `probe-${MARK}` }],
      threshold: 3, timeWindow: 10,
      groupBy: "source.ip",
      uniqueField: "user.name",
    },
  });
  ok(r.status === 201, `create answers 201 (got ${r.status}: ${JSON.stringify(r.json)})`);
  if (r.json?.id) createdIds.push(r.json.id);
  ok(r.json?.groupBy === "source.ip" && r.json?.uniqueField === "user.name",
    `the response carries both properties (groupBy=${r.json?.groupBy}, uniqueField=${r.json?.uniqueField})`);
  ok(r.json?.ruleLogic?.groupBy === "source.ip" && r.json?.ruleLogic?.uniqueField === "user.name",
    "…in the canonical location the engine compiles from (ruleLogic)");
  const logic = r.json?.id ? await persistedLogic(r.json.id) : null;
  ok(logic?.groupBy === "source.ip" && logic?.uniqueField === "user.name",
    `…and the DATABASE row agrees after reload (rule_logic=${JSON.stringify(logic)})`);
  ok(Number(logic?.threshold) === 3,
    `a synthesized ruleLogic carries the author's threshold, not a default (got ${logic?.threshold})`);
}

// ── 2. Nested grouping survives too ─────────────────────────────────────────
console.log("\n── 2. The nested spelling (ruleLogic.groupBy) is not stripped either ──");
{
  const r = await api("/api/siem/correlation-rules", {
    body: {
      name: `grp nested ${MARK}`,
      conditions: [{ field: "message", operator: "contains", value: `probe-${MARK}` }],
      ruleLogic: { conditions: [], threshold: 2, timeWindow: 5, groupBy: "host.name" },
    },
  });
  ok(r.status === 201, `create answers 201 (got ${r.status})`);
  if (r.json?.id) createdIds.push(r.json.id);
  const logic = r.json?.id ? await persistedLogic(r.json.id) : null;
  ok(logic?.groupBy === "host.name",
    `nested groupBy persists (rule_logic=${JSON.stringify(logic)})`);
}

// ── 3. PATCH one property without erasing the other ─────────────────────────
console.log("\n── 3. PATCH merges into the stored ruleLogic ──");
{
  const id = createdIds[0];
  const r = await api(`/api/siem/correlation-rules/${id}`, { method: "PATCH", body: { uniqueField: "host.name" } });
  ok(r.status === 200, `patch answers 200 (got ${r.status}: ${JSON.stringify(r.json)})`);
  const logic = await persistedLogic(id);
  ok(logic?.uniqueField === "host.name",
    `the patched property lands in the row (uniqueField=${logic?.uniqueField})`);
  ok(logic?.groupBy === "source.ip",
    `…without erasing the other one (groupBy=${logic?.groupBy})`);
  ok(Number(logic?.threshold) === 3,
    `…or the thresholds beside it (threshold=${logic?.threshold})`);
  // Clearing is explicit, not accidental: null removes the property.
  const clear = await api(`/api/siem/correlation-rules/${id}`, { method: "PATCH", body: { uniqueField: null } });
  const cleared = await persistedLogic(id);
  ok(clear.status === 200 && cleared?.uniqueField === undefined && cleared?.groupBy === "source.ip",
    `an explicit null clears exactly that property (uniqueField=${cleared?.uniqueField}, groupBy=${cleared?.groupBy})`);
}

// ── 4. A conflicting pair is refused, never silently chosen ────────────────
console.log("\n── 4. Conflicting top-level and nested values are a 400 ──");
{
  const r = await api("/api/siem/correlation-rules", {
    body: {
      name: `grp conflict ${MARK}`,
      conditions: [{ field: "message", operator: "contains", value: `probe-${MARK}` }],
      groupBy: "source.ip",
      ruleLogic: { conditions: [], groupBy: "host.name" },
    },
  });
  ok(r.status === 400, `create refuses the conflict (got ${r.status})`);
  if (r.json?.id) createdIds.push(r.json.id); // defensive: clean up even a wrongly-created rule
}

// ── 5. The list the editor hydrates from exposes the same values ────────────
console.log("\n── 5. Editor hydration reads the same canonical location ──");
{
  const r = await api(`/api/siem/correlation-rules?search=${encodeURIComponent(`grp top-level ${MARK}`)}`);
  const rule = (r.json?.rules ?? []).find((x: any) => x.id === createdIds[0]);
  ok(!!rule && rule.groupBy === "source.ip",
    `the list surfaces groupBy for the editor round trip (got ${rule?.groupBy})`);
}

// ── Cleanup ─────────────────────────────────────────────────────────────────
for (const id of createdIds) {
  await client.query("DELETE FROM correlation_rules WHERE id = $1", [id]);
}
await client.query("DELETE FROM correlation_rules WHERE tenant_id = $1", [TENANT]);
await client.query("DELETE FROM session_audit WHERE tenant_id = $1", [TENANT]);
await client.query("DELETE FROM security_audit_events WHERE tenant_id = $1", [TENANT]);
await client.query("DELETE FROM login_events WHERE email = $1", [ADMIN.email]);
await client.query("DELETE FROM users WHERE email = $1", [ADMIN.email]);
await client.query("DELETE FROM tenants WHERE id = $1", [TENANT]);
await client.end();
cleanupProc();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Correlation-rule grouping persistence gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ The authoring API still loses grouping semantics (V90-001).");
  process.exit(1);
}
console.log("✅ Grouping semantics survive create, patch, reload, and editor hydration!");
process.exit(0);
