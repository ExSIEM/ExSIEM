/**
 * Session revocation must be authorized as the role the request actually HAS
 * (V90-002).
 *
 * POST /api/security/sessions/:sessionId/revoke re-fetched the caller's user
 * row and authorized `roleAtLeast(currentUser?.role, 'admin')` — the stored
 * HOME role. In a switched MSSP view, enforceTenantIsolation has already
 * clamped the request to at most analyst (a grant is view/triage only), but
 * the storage re-fetch reached past that clamp: a home admin deliberately
 * narrowed to a customer tenant could still terminate that customer's live
 * sessions with a 200. Its sibling route (GET /sessions/tenant) had this exact
 * bug as V88-001 and was fixed to `effectiveRoleFor(req)`; the revoke was not.
 * Confirmed through the full authenticated middleware chain by the v90
 * external validation.
 *
 * This gate drives the REAL server: a home admin with a customer grant, a real
 * customer login, and the actual revoke route — switched (must be refused, and
 * the customer session must stay alive) and unswitched (home-tenant admin
 * revocation must keep working).
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 *
 * Run: DATABASE_URL=... npx tsx tests/session-revoke-effective-role.test.ts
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
const HOME = `revoke-home-${MARK}`;
const CUSTOMER = `revoke-cust-${MARK}`;
const PASS = "Adm1n!Pass23";
const MSSP_ADMIN = `revoke-mssp-${MARK}@example.test`;
const CUST_USER = `revoke-user-${MARK}@example.test`;
const HOME_USER = `revoke-peer-${MARK}@example.test`;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("session-revoke-effective-role", e);
}

let child: ChildProcess | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanupProc);

/** One cookie jar per actor — an MSSP admin and a customer user hold separate sessions. */
function makeApi() {
  let cookie = "";
  return async function api(path: string, opts: { method?: string; body?: any; headers?: Record<string, string> } = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", ...(opts.headers ?? {}) };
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
  };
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

// ── Two tenants, three users, one grant ─────────────────────────────────────
const bcrypt = (await import("bcrypt")).default;
const hash = await bcrypt.hash(PASS, 10);
for (const [id, name] of [[HOME, "MSSP home"], [CUSTOMER, "Customer"]] as const) {
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`,
    [id, `${name} ${MARK}`, "revoke-gate@example.test"]);
}
async function mkUser(email: string, role: string, tenant: string): Promise<string> {
  const r = await client.query(
    `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,'Revoke',$2,$3,$4,true,0,NULL,now(),'2.0') RETURNING id`,
    [email, hash, role, tenant]);
  return r.rows[0].id;
}
const msspAdminId = await mkUser(MSSP_ADMIN, "admin", HOME);
await mkUser(CUST_USER, "analyst", CUSTOMER);
await mkUser(HOME_USER, "analyst", HOME);
// The deliberate least-privilege grant: the home admin may VIEW the customer.
await client.query(`INSERT INTO user_tenant_grants (user_id, tenant_id, granted_by) VALUES ($1, $2, $1)`,
  [msspAdminId, CUSTOMER]);

const mssp = makeApi();
const cust = makeApi();
const peer = makeApi();
ok((await mssp("/api/auth/login", { body: { email: MSSP_ADMIN, password: PASS } })).status === 200, "the MSSP home admin can log in");
ok((await cust("/api/auth/login", { body: { email: CUST_USER, password: PASS } })).status === 200, "the customer user can log in");
ok((await peer("/api/auth/login", { body: { email: HOME_USER, password: PASS } })).status === 200, "a second home-tenant user can log in");

async function liveSessionId(email: string): Promise<string | null> {
  const r = await client.query(
    `SELECT sa.session_id FROM session_audit sa JOIN users u ON u.id = sa.user_id
     WHERE u.email = $1 AND sa.revoked_at IS NULL ORDER BY sa.created_at DESC LIMIT 1`, [email]);
  return r.rows[0]?.session_id ?? null;
}
const custSession = await liveSessionId(CUST_USER);
const peerSession = await liveSessionId(HOME_USER);
ok(!!custSession && !!peerSession, "both logins recorded live session-audit rows");

// ── 1. A switched home admin cannot revoke a customer session ───────────────
console.log("\n── 1. The switched view is analyst, and analyst cannot revoke ──");
{
  const r = await mssp(`/api/security/sessions/${custSession}/revoke`,
    { method: "POST", body: { reason: "gate probe" }, headers: { "x-selected-tenant": CUSTOMER } });
  ok(r.status === 403 || r.status === 404,
    `the revoke is refused without existence disclosure (got ${r.status}: ${JSON.stringify(r.json)})`);
  const row = await client.query("SELECT revoked_at FROM session_audit WHERE session_id = $1", [custSession]);
  ok(row.rows[0]?.revoked_at == null, "the customer session-audit row is NOT revoked");
  // The one proof that matters to the customer: their session still works.
  const still = await cust("/api/auth/user");
  ok(still.status === 200, `the customer's live session survived (got ${still.status})`);
}

// ── 2. Home-tenant administration still works ───────────────────────────────
console.log("\n── 2. What must still work: an unswitched home admin can revoke ──");
{
  const r = await mssp(`/api/security/sessions/${peerSession}/revoke`,
    { method: "POST", body: { reason: "gate control" } });
  ok(r.status === 200, `the home-tenant revoke answers 200 (got ${r.status}: ${JSON.stringify(r.json)})`);
  const row = await client.query("SELECT revoked_at FROM session_audit WHERE session_id = $1", [peerSession]);
  ok(row.rows[0]?.revoked_at != null, "…and the home peer's session-audit row is revoked");
}

// ── Cleanup ─────────────────────────────────────────────────────────────────
for (const t of [HOME, CUSTOMER]) {
  await client.query("DELETE FROM session_audit WHERE tenant_id = $1", [t]);
  await client.query("DELETE FROM security_audit_events WHERE tenant_id = $1", [t]);
}
for (const e of [MSSP_ADMIN, CUST_USER, HOME_USER]) {
  await client.query("DELETE FROM login_events WHERE email = $1", [e]);
  await client.query("DELETE FROM users WHERE email = $1", [e]);
}
for (const t of [HOME, CUSTOMER]) await client.query("DELETE FROM tenants WHERE id = $1", [t]);
await client.end();
cleanupProc();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Session-revoke effective-role gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ A narrowed tenant grant can still administer customer sessions (V90-002).");
  process.exit(1);
}
console.log("✅ Revocation is authorized as the effective role, and home administration still works!");
process.exit(0);
