/**
 * The audit sealer must actually RUN in a real server, and the admin controls
 * must actually WORK — not merely exist in the source.
 *
 * Everything about tamper-evidence was proven by calling sealAuditLog() and
 * verifyAuditLog() directly. The wiring around them — the leader-gated singleton
 * start, the two admin routes, the 409-on-tampering status — was asserted with
 * regexes over routes.ts and index.ts. That is exactly the kind of assurance
 * that failed earlier in this work: the acceptance harness "asserted" its
 * fixtures were fine and then died on a fresh database, because source shape is
 * not behaviour.
 *
 * So this boots the REAL server and drives the REAL HTTP surface:
 *   1. POST /api/admin/audit/seal actually seals, as an authenticated admin
 *   2. GET  /api/admin/audit/verify returns 200 on a clean trail
 *   3. …and 409 (not a cheerful 200) once a row is tampered with in the database
 *   4. both routes REFUSE an unauthenticated caller
 *   5. the periodic sealer starts on its own, with no HTTP prompting
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 *
 * Run: DATABASE_URL=... npx tsx tests/audit-seal-live-wiring.test.ts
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
// The server is spawned as a child and told which port to bind; the kernel
// picks it. A hard-coded number cannot run beside another copy of this test.
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = { email: `audit-wiring-${crypto.randomBytes(3).toString("hex")}@example.test`, password: "Adm1n!Pass23" };

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("audit-seal-live-wiring", e);
}

let child: ChildProcess | null = null;
function cleanup(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanup);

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
  const text = await r.text();
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: r.status, json, text };
}

// ── Boot a real server ──────────────────────────────────────────────────────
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
      // Floor values so the periodic sealer fires inside the test's lifetime, and
    // so freshly-written rows settle quickly enough to be sealed.
    AUDIT_SEAL_INTERVAL_MS: "60000",
    AUDIT_SEAL_SETTLE_MS: "1000",
  },
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
if (process.env.AUDIT_VERBOSE) {
  child.stdout?.on("data", (b) => process.stdout.write(`[srv] ${b}`));
  child.stderr?.on("data", (b) => process.stdout.write(`[srv] ${b}`));
}

let healthy = false;
for (let i = 0; i < 180; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 1000));
}
ok(healthy, "the server boots and serves /api/health");
if (!healthy) { cleanup(); process.exit(1); }

// ── 1. Both routes refuse an anonymous caller ───────────────────────────────
console.log("\n── 1. The controls are gated, not merely present ──");
{
  const v = await api("/api/admin/audit/verify");
  ok(v.status === 401 || v.status === 403,
    `GET /api/admin/audit/verify refuses an unauthenticated caller (got ${v.status})`);
  const s = await api("/api/admin/audit/seal", { method: "POST", body: {} });
  ok(s.status === 401 || s.status === 403,
    `POST /api/admin/audit/seal refuses an unauthenticated caller (got ${s.status})`);
}

// ── Authenticate as an admin ────────────────────────────────────────────────
const bcrypt = (await import("bcrypt")).default;
const hash = await bcrypt.hash(ADMIN.password, 10);
const t = await client.query("SELECT id FROM tenants ORDER BY created_at NULLS LAST LIMIT 1");
await client.query(
  `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
   VALUES ($1,'Audit',$2,'superadmin',$3,true,0,NULL,now(),'2.0')
   ON CONFLICT ON CONSTRAINT users_email_unique DO UPDATE
     SET password_hash = EXCLUDED.password_hash, role='superadmin', is_active=true`,
  [ADMIN.email, hash, t.rows[0]?.id ?? null]);
const login = await api("/api/auth/login", { body: { email: ADMIN.email, password: ADMIN.password } });
ok(login.status === 200 && !!cookie, `admin can log in (got ${login.status})`);

// ── 2. The seal route actually seals ────────────────────────────────────────
console.log("\n── 2. POST /api/admin/audit/seal really writes a checkpoint ──");
await client.query("DELETE FROM audit_checkpoints");
// Settled rows, so the sealer's settle lag does not exclude them.
for (let i = 0; i < 12; i++) {
  await client.query(
    `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome, created_at)
     VALUES ('user_deleted','high','api',$1,'audit-wiring','success', LOCALTIMESTAMP - INTERVAL '5 minutes' + ($2 * INTERVAL '1 second'))`,
    [`live wiring ${i}`, i]);
}
const before = (await client.query("SELECT COUNT(*)::int c FROM audit_checkpoints")).rows[0].c;
const seal = await api("/api/admin/audit/seal", { method: "POST", body: {} });
const after = (await client.query("SELECT COUNT(*)::int c FROM audit_checkpoints")).rows[0].c;
ok(seal.status === 200, `the seal route answers 200 to an admin (got ${seal.status})`);
ok(after === before + 1,
  `a checkpoint was really written to the database, not just reported (${before} → ${after})`);
ok(Number(seal.json?.rowCount) > 0,
  `and it reports the rows it sealed (${JSON.stringify(seal.json)})`);

// ── 3. Verify returns 200 clean, 409 tampered ───────────────────────────────
console.log("\n── 3. GET /api/admin/audit/verify reflects reality ──");
const cleanV = await api("/api/admin/audit/verify");
ok(cleanV.status === 200 && cleanV.json?.ok === true,
  `a clean trail verifies 200/ok (got ${cleanV.status}, ok=${cleanV.json?.ok})`);

// Tamper directly in the database — the whole threat model.
await client.query(
  `UPDATE security_audit_events SET outcome='failure', description='nothing happened here'
   WHERE id = (SELECT id FROM security_audit_events WHERE tenant_id='audit-wiring' ORDER BY created_at LIMIT 1)`);
const tampered = await api("/api/admin/audit/verify");
ok(tampered.status === 409,
  `a tampered trail answers 409, so a status-code monitor alarms rather than seeing a cheerful 200 (got ${tampered.status})`);
ok(tampered.json?.ok === false && Array.isArray(tampered.json?.failures) && tampered.json.failures.length > 0,
  `…and the body names the divergence: ${tampered.json?.failures?.[0]?.reason ?? "(none)"}`);

// ── 4. The periodic sealer runs unprompted ──────────────────────────────────
console.log("\n── 4. The background sealer starts on its own ──");
// Undo the tamper so a clean seal can proceed, then add fresh settled rows and
// wait WITHOUT touching the API — only the leader-gated singleton can seal them.
await client.query("DELETE FROM audit_checkpoints");
await client.query("DELETE FROM security_audit_events WHERE tenant_id='audit-wiring'");
for (let i = 0; i < 8; i++) {
  await client.query(
    `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome, created_at)
     VALUES ('mfa_disabled','high','api',$1,'audit-wiring','success', LOCALTIMESTAMP - INTERVAL '5 minutes' + ($2 * INTERVAL '1 second'))`,
    [`unprompted ${i}`, i]);
}
let autoSealed = 0;
// The singleton block staggers each engine 4s apart and the sealer is last, so
// allow generously for the stagger plus one 60s interval.
for (let i = 0; i < 200; i++) {
  autoSealed = (await client.query("SELECT COUNT(*)::int c FROM audit_checkpoints")).rows[0].c;
  if (autoSealed > 0) break;
  await new Promise((r) => setTimeout(r, 2000));
}
ok(autoSealed > 0,
  `the periodic sealer wrote a checkpoint with no HTTP prompting (${autoSealed}) — the singleton is really wired, not just referenced in source`);
const finalV = await api("/api/admin/audit/verify");
// checkpoints > 0 matters: with none, verify returns a vacuous ok:true and this
// assertion would pass even with the sealer disabled entirely.
ok(finalV.status === 200 && finalV.json?.ok === true && Number(finalV.json?.checkpoints) > 0,
  `and what it sealed verifies clean over a NON-empty chain (got ${finalV.status}, ${finalV.json?.checkpoints} checkpoints)`);

// Leave nothing behind. Each run mints a uniquely-named admin, so without this
// they accumulate one per run — measured: 10 stray users before this existed.
// Small next to a leaked TENANT (which seedOutOfBoxRules then tops up on every
// boot), but the same class, and a cleanup nobody asserts is how a leak starts.
console.log("\n── 5. The gate leaves no residue ──");
await client.query("DELETE FROM audit_checkpoints");
await client.query("DELETE FROM security_audit_events WHERE tenant_id='audit-wiring'");
await client.query("DELETE FROM users WHERE email = $1", [ADMIN.email]);
const left = await client.query(
  `SELECT (SELECT count(*) FROM users WHERE email = $1) AS admins,
          (SELECT count(*) FROM security_audit_events WHERE tenant_id='audit-wiring') AS events`,
  [ADMIN.email]);
ok(Number(left.rows[0].admins) === 0 && Number(left.rows[0].events) === 0,
  `the admin and audit rows this gate created are gone: ${JSON.stringify(left.rows[0])}`);

await client.end();
cleanup();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Audit seal live-wiring gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ Tamper-evidence exists in source but does not work in a running server.");
  process.exit(1);
}
console.log("✅ The sealer runs and the admin controls work in a real server!");
process.exit(0);
