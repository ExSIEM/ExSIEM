/** ExSIEM — release regression test. */
/**
 * A superadmin-OWNED API key stays in its own tenant — in the handlers, not
 * only in the middleware.
 *
 * enforceTenantIsolation pins an API key to the key's tenant and sets
 * req.isSuperAdmin = false for it, whatever its owner's role
 * (tests/tenant-isolation-guard-invariants.test.ts holds that). Handlers that
 * then re-read the caller from the database and asked
 * `currentUser.role === 'superadmin'` undid the pin: the stored role IS
 * superadmin, so the key listed every tenant's users (/api/users,
 * /api/users/stats, /api/users/assignable), every tenant (/api/tenants,
 * /api/tenants/health, /api/tenants/health/summary), dumped the global
 * users/tenants tables (/api/exports/users), reset a password in another
 * tenant, edited another tenant, minted its forwarder secret, rotated its agent
 * ids, opened its legacy ingest window, and read the dead-letter queue across
 * tenants (enterpriseRoutes scopeTenant).
 *
 * Two halves:
 *   1. Source: no handler decides tenant scope from a re-read stored role. The
 *      patterns below are refused anywhere under server/, except the listed
 *      sites, which compare ROLE LEVEL (who may grant which role), not reach.
 *   2. Live: a superadmin in tenant A holds an unrestricted key; tenant B has a
 *      user. The key sees only tenant A and is refused tenant B's rows; the same
 *      superadmin's interactive session still sees tenant B (so the probe can
 *      tell the two apart).
 *
 * RED-PROOF: in server/routes.ts GET /api/users, set
 * `const isSuper = true;` in place of the req.isSuperAdmin read — the live half
 * reports tenant B's user in the key's listing. Restoring the old
 * `currentUser?.role === 'superadmin'` line fails both halves.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { LiveServer } from "./_live-api-key-server";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n── 1. no handler re-derives superadmin reach from the stored role ──");
function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (n.endsWith(".ts")) out.push(p);
  }
  return out;
}
// A caller object re-read from storage, or the request user's stored role fed
// to roleAtLeast, compared against superadmin.
const PATTERNS = [
  /\b(currentUser|callerUser|dbUser|caller|me)\??\.role\s*[!=]==?\s*['"]superadmin['"]/,
  // The request user's role read into a local and compared in the handler —
  // the same re-derivation one step removed (GET /api/system/parser-health).
  /\bcallerRole\s*[!=]==?\s*['"]superadmin['"]/,
  /roleAtLeast\(\s*(req\.user|user)\??\.role\s*,\s*['"]superadmin['"]\s*\)/,
];
// Role-LEVEL comparisons — who may do a superadmin-only act — not tenant reach.
// Each is a product question about what a superadmin key may do in its OWN
// tenant, not a way out of it, and is listed so a new site is a decision.
const ALLOWED: Array<[string, RegExp, string]> = [
  ["server/routes.ts", /updateData\.role === 'superadmin' && currentUser\?\.role !== 'superadmin'/, "only a superadmin may grant the superadmin role"],
  ["server/routes.ts", /!\(req as any\)\.isSuperAdmin && callerUser\?\.role !== 'superadmin'/, "creating a tenant is superadmin-only"],
  ["server/routes/systemSecurity.ts", /const bypass = currentUser\?\.role === 'superadmin'/, "superadmin may unlock its OWN tenant's lockdown without the code"],
  ["server/routes/socOperations.ts", /if \(!roleAtLeast\(user\?\.role, "superadmin"\)\)/, "restoring a backup into the request's tenant is superadmin-only"],
];
const hits: string[] = [];
for (const f of walk(join(ROOT, "server"))) {
  const rel = relative(ROOT, f);
  const lines = readFileSync(f, "utf8").split("\n");
  lines.forEach((line, i) => {
    if (/^\s*(\/\/|\*)/.test(line)) return;
    if (!PATTERNS.some((re) => re.test(line))) return;
    if (ALLOWED.some(([file, re]) => file === rel && re.test(line))) return;
    hits.push(`${rel}:${i + 1}: ${line.trim()}`);
  });
}
ok(hits.length === 0, `no stored-role superadmin check outside the role-level allow-list${hits.length ? ":\n      " + hits.join("\n      ") : ""}`);
for (const [file, re, why] of ALLOWED) {
  ok(re.test(readFileSync(join(ROOT, file), "utf8")), `allow-list entry still matches a line (${file}: ${why})`);
}

if (requireLiveDb("superadmin-key-stays-in-its-tenant (live half)")) {
  console.log("\n── 2. live: a superadmin-owned key against tenant B ──");
  const srv = new LiveServer();
  try {
    ok(await srv.start(), "server boots");
    const A = await srv.tenant("ska");
    const B = await srv.tenant("skb");
    const sa = await srv.user("sk-super", "superadmin", A);
    const victim = await srv.user("sk-victim", "analyst", B);
    const key = await srv.key(sa.id, A, [], "superadmin");
    const k = { key };
    const has = (r: { json: any }, needle: string) => JSON.stringify(r.json ?? "").includes(needle);

    const users = await srv.request("GET", "/api/users", k);
    ok(users.status === 200 && has(users, sa.email) && !has(users, victim.email), `GET /api/users lists tenant A only (status ${users.status}, B visible: ${has(users, victim.email)})`);
    const usersQ = await srv.request("GET", `/api/users?tenantId=${B}`, k);
    ok(!has(usersQ, victim.email), `GET /api/users?tenantId=B does not reach tenant B (status ${usersQ.status})`);
    const assignable = await srv.request("GET", "/api/users/assignable", k);
    ok(assignable.status === 200 && !has(assignable, victim.email), `GET /api/users/assignable lists tenant A only (status ${assignable.status})`);
    const stats = await srv.request("GET", "/api/users/stats", k);
    ok(stats.status === 200 && stats.json?.total === 1, `GET /api/users/stats counts tenant A only (total ${stats.json?.total})`);
    const tenants = await srv.request("GET", "/api/tenants", k);
    ok(tenants.status === 200 && Array.isArray(tenants.json) && tenants.json.length === 1 && tenants.json[0].id === A, `GET /api/tenants returns tenant A only (got ${Array.isArray(tenants.json) ? tenants.json.map((t: any) => t.id).join(",") : tenants.status})`);
    const health = await srv.request("GET", "/api/tenants/health", k);
    ok(health.status === 200 && !has(health, B), `GET /api/tenants/health does not include tenant B (status ${health.status})`);
    const exp = await srv.request("GET", "/api/exports/users", k);
    ok(exp.status === 403 && !has(exp, victim.email), `GET /api/exports/users (every tenant's users) is refused (status ${exp.status})`);
    const reset = await srv.request("POST", `/api/users/${victim.id}/reset-password`, k, {});
    ok(reset.status === 403, `POST /api/users/<tenant B user>/reset-password is refused (status ${reset.status})`);
    const patch = await srv.request("PATCH", `/api/tenants/${B}`, k, { name: `renamed ${srv.mark}` });
    ok(patch.status === 403, `PATCH /api/tenants/B is refused (status ${patch.status})`);
    const fwd = await srv.request("POST", `/api/tenants/${B}/forwarder-secret`, k, {});
    ok(fwd.status === 403, `POST /api/tenants/B/forwarder-secret is refused (status ${fwd.status})`);
    const rot = await srv.request("POST", `/api/tenants/${B}/rotate-agent-id`, k, { agent: "windows" });
    ok(rot.status === 403, `POST /api/tenants/B/rotate-agent-id is refused (status ${rot.status})`);
    const lw = await srv.request("POST", `/api/tenants/${B}/forwarder-legacy-window`, k, { days: 1 });
    ok(lw.status === 403, `POST /api/tenants/B/forwarder-legacy-window is refused (status ${lw.status})`);
    const bRow = (await srv.client.query(`SELECT name, forwarder_secret_hash, forwarder_legacy_until FROM tenants WHERE id = $1`, [B])).rows[0];
    ok(bRow && !String(bRow.name).startsWith("renamed") && !bRow.forwarder_secret_hash && !bRow.forwarder_legacy_until, "tenant B's row is untouched");

    // Control: the same superadmin, interactively, does see tenant B — so the
    // probes above can tell "pinned" from "nothing there".
    const cookie = await srv.login(sa.email);
    const sess = await srv.request("GET", `/api/users?tenantId=${B}`, { cookie });
    ok(sess.status === 200 && has(sess, victim.email), `control: the superadmin's own session lists tenant B's user (status ${sess.status})`);
  } finally {
    await srv.teardown();
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
