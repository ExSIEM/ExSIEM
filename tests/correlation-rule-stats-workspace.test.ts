/**
 * GET /api/siem/correlation-rules/stats follows the caller's WORKSPACE, not
 * their role (D3-07, the part left open through round fifteen).
 *
 * The route did `isSuperAdmin ? [] : [eq(correlationRules.tenantId, tenantId)]`
 * — so a superadmin who had selected a customer workspace in the tenant
 * switcher (X-Selected-Tenant) got PLATFORM-WIDE counts on the rules page
 * while the list beside them showed only that tenant's rules. The by-id sibling
 * (GET /correlation-rules/:id) had been moved to workspacePredicate() rounds
 * earlier; the stats card had not.
 *
 * What this gate drives, against the REAL server and database:
 *   1. superadmin + X-Selected-Tenant: B → B's counts only (total/active/mitre);
 *   2. superadmin + X-Selected-Tenant: A → A's counts only;
 *   3. superadmin + X-Selected-Tenant: all → at least A + B (the aggregate view
 *      is the one place cross-tenant counts are intended);
 *   4. a tenant admin (no header) → their own tenant's counts;
 *   5. tenant A's admin cannot select tenant B (403 from the isolation
 *      middleware, so no counts at all);
 *   6. the three numbers agree with what the tenant-scoped LIST route returns
 *      for the same workspace, which is what the page shows beside the card.
 *
 * RED-PROOF: restore `isSuperAdmin ? [] : [eq(correlationRules.tenantId,
 * tenantId)]` in the stats handler — sections 1, 2 and 6 fail (the superadmin's
 * selected-workspace counts include every other tenant's rules).
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * Creates disposable tenants named "rule-stats gate <mark>" and removes them.
 *
 * Run: DATABASE_URL=... npx tsx tests/correlation-rule-stats-workspace.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";
import { freePort } from "./_free-port";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL || "";
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT_A = `rs-gate-a-${MARK}`;
const TENANT_B = `rs-gate-b-${MARK}`;
const SUPER = { email: `rs-super-${MARK}@example.test`, password: `Rs!${MARK}Ss1` };
const ADMIN_A = { email: `rs-admin-a-${MARK}@example.test`, password: `Rs!${MARK}Aa1` };

let pass = 0, fail = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { pass++; console.log(`  ✓ ${msg}`); }
  else { fail++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("correlation-rule-stats-workspace", e);
}

let child: ChildProcess | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanupProc);

/** One cookie jar per principal. `tenant` sets X-Selected-Tenant on that call. */
function session() {
  let cookie = "";
  return async function api(path: string, opts: { method?: string; body?: any; tenant?: string } = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
    if (cookie) headers.cookie = cookie;
    if (opts.tenant) headers["x-selected-tenant"] = opts.tenant;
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

async function seedPrincipal(tenant: string, tenantName: string, user: { email: string; password: string }, role: string, first: string) {
  const bcrypt = (await import("bcrypt")).default;
  const hash = await bcrypt.hash(user.password, 10);
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
    [tenant, tenantName, `${tenant}@example.test`]);
  await client.query(
    `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,$2,$3,$4,$5,true,0,NULL,now(),'2.0')`,
    [user.email, first, hash, role, tenant]);
}

const cond = (v: string) => [{ field: "message", operator: "contains", value: v }];
async function seedRule(tenant: string, name: string, enabled: boolean, mitre: string[]) {
  await client.query(
    `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, rule_logic, time_window_minutes, output_severity, output_category, is_enabled, mitre_technique_ids)
     VALUES ($1, $2, $3, 'pattern_match', $4::jsonb, $5::jsonb, 5, 'low', 'threat_detection', $6, $7)`,
    [crypto.randomUUID(), tenant, name, JSON.stringify(cond(name)), JSON.stringify({ conditions: cond(name), threshold: 1, timeWindow: 5 }), enabled, mitre]);
}

async function cleanup() {
  try {
    await client.query(`DELETE FROM correlation_rules WHERE tenant_id IN ($1, $2)`, [TENANT_A, TENANT_B]);
    await client.query(`DELETE FROM users WHERE tenant_id IN ($1, $2)`, [TENANT_A, TENANT_B]);
    await client.query(`DELETE FROM tenants WHERE id IN ($1, $2)`, [TENANT_A, TENANT_B]);
  } catch (e: any) { console.log(`  (cleanup: ${e?.message ?? e})`); }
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

// Tenant A: 3 rules, 2 enabled, techniques {T1059, T1059.001, T1003} → 3 distinct.
// Tenant B: 2 rules, 1 enabled, techniques {T1566} → 1 distinct.
const A = { total: 3, active: 2, mitre: 3 };
const B = { total: 2, active: 1, mitre: 1 };
await seedPrincipal(TENANT_A, `rule-stats gate A ${MARK}`, SUPER, "superadmin", "RsSuper");
await seedPrincipal(TENANT_A, `rule-stats gate A ${MARK}`, ADMIN_A, "admin", "RsAdminA");
await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
  [TENANT_B, `rule-stats gate B ${MARK}`, `${TENANT_B}@example.test`]);
await seedRule(TENANT_A, `rs-a1-${MARK}`, true, ["T1059", "T1059.001"]);
await seedRule(TENANT_A, `rs-a2-${MARK}`, true, ["T1003"]);
await seedRule(TENANT_A, `rs-a3-${MARK}`, false, ["T1059"]);
await seedRule(TENANT_B, `rs-b1-${MARK}`, true, ["T1566"]);
await seedRule(TENANT_B, `rs-b2-${MARK}`, false, []);

const su = session(), a = session();
const ls = await su("/api/auth/login", { body: SUPER });
const la = await a("/api/auth/login", { body: ADMIN_A });
ok(ls.status === 200 && la.status === 200, `the superadmin and tenant A's admin log in (${ls.status}/${la.status})`);

const STATS = "/api/siem/correlation-rules/stats";
const same = (got: any, want: { total: number; active: number; mitre: number }) =>
  got && got.total === want.total && got.active === want.active && got.mitreTechniques === want.mitre;
const show = (got: any) => JSON.stringify({ total: got?.total, active: got?.active, mitreTechniques: got?.mitreTechniques });

try {
  console.log("\n── 1. superadmin with tenant B selected sees B's counts only ──");
  const sb = await su(STATS, { tenant: TENANT_B });
  ok(sb.status === 200, `answers 200 (got ${sb.status})`);
  ok(same(sb.json, B), `total/active/mitre are B's ${JSON.stringify(B)} — got ${show(sb.json)}`);

  console.log("\n── 2. superadmin with tenant A selected sees A's counts only ──");
  const sa = await su(STATS, { tenant: TENANT_A });
  ok(same(sa.json, A), `total/active/mitre are A's ${JSON.stringify(A)} — got ${show(sa.json)}`);

  console.log("\n── 3. the explicit All-tenants view is the aggregate ──");
  const sall = await su(STATS, { tenant: "all" });
  ok(sall.status === 200 && sall.json?.total >= A.total + B.total && sall.json?.active >= A.active + B.active,
    `aggregate counts cover at least A + B (total ${sall.json?.total} ≥ ${A.total + B.total}, active ${sall.json?.active} ≥ ${A.active + B.active})`);
  ok(sall.json?.mitreTechniques >= 4, `aggregate distinct techniques ≥ 4 (got ${sall.json?.mitreTechniques})`);

  console.log("\n── 4. a tenant admin sees their own tenant ──");
  const aa = await a(STATS);
  ok(same(aa.json, A), `A's admin gets A's counts — got ${show(aa.json)}`);

  console.log("\n── 5. a tenant admin cannot select another tenant ──");
  const ab = await a(STATS, { tenant: TENANT_B });
  ok(ab.status === 403, `X-Selected-Tenant: B from A's admin is refused (got ${ab.status})`);

  console.log("\n── 6. the card agrees with the list beside it ──");
  const listB = await su(`/api/siem/correlation-rules?limit=200`, { tenant: TENANT_B });
  const rowsB: any[] = Array.isArray(listB.json) ? listB.json : (listB.json?.rules ?? listB.json?.data ?? listB.json?.items ?? []);
  const listedB = rowsB.filter((r) => r.tenantId === TENANT_B || r.tenant_id === TENANT_B);
  ok(listB.status === 200 && listedB.length === B.total, `the list for workspace B has ${B.total} rules (got ${listedB.length} of ${rowsB.length})`);
  ok(rowsB.every((r) => (r.tenantId ?? r.tenant_id) === TENANT_B), "…and nothing from any other tenant");
  ok(sb.json?.total === listedB.length, `stats.total (${sb.json?.total}) equals the listed count (${listedB.length})`);
} finally {
  cleanupProc();
  await cleanup();
  await client.end();
}

console.log(`\n═══════════════════════════════════════════════════\n  Correlation-rule stats workspace gate: ${pass} passed, ${fail} failed\n═══════════════════════════════════════════════════`);
if (fail > 0) { console.log("❌ The rules-page stats card does not follow the selected workspace."); process.exit(1); }
console.log("✅ Stats follow the caller's workspace; only the explicit All-tenants view aggregates.");
