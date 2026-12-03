/** ExSIEM — release regression test. */
/**
 * Platform-level actions need an interactive sign-in; a superadmin's API key
 * cannot perform them.
 *
 * THE DEFECT. A key issued by a superadmin authenticates AS a superadmin
 * (rbac.apiKeyEffectiveRole). enforceTenantIsolation already pins such a key
 * to its own tenant and sets req.isSuperAdmin = false
 * (tests/superadmin-key-stays-in-its-tenant.test.ts), but every guard that
 * reads the ROLE — requireSuperAdmin, `effectiveRoleFor(req) === "superadmin"`,
 * `req.user.role === "superadmin"` — still admitted it. A leaked key could
 * therefore grant (or revoke) superadmin, create tenants, restore a backup
 * over live data and mint a cluster-node enrollment token for ANY tenant:
 * a bearer string was full control of the deployment.
 *
 * THE DECISION (product owner). Platform-level actions take an interactive
 * session (native / OIDC / SAML login), never an API key: 403
 * `interactive_session_required` (server/middleware/interactiveSession.ts).
 * Superadmin READS — status, metrics, listings — stay key-reachable so
 * monitoring automation keeps working.
 *
 * WHERE IT LIVES.
 *   - requireSuperAdmin (server/rbac.ts) refuses a key on every method but
 *     GET/HEAD/OPTIONS. One place: every superadmin-only write inherits it.
 *   - Routes whose superadmin check is INLINE carry requirePlatformSession in
 *     their chain, or — where the platform reach is conditional (PATCH
 *     /api/users/:id is an ordinary admin write until it touches the
 *     superadmin role) — call refusedForApiKey() in the handler.
 *
 * THREE HALVES.
 *   1. Source, derived: every non-GET route registration under server/ whose
 *      handler checks the superadmin ROLE carries requireSuperAdmin /
 *      requirePlatformSession, or calls refusedForApiKey, or is on the
 *      reasoned allow-list below. `requireRole("superadmin")` — the spelling
 *      that would skip the refusal — appears nowhere but its definition.
 *   2. The live route stack (tools/route-inventory.ts, the same walk Express
 *      matches against): the named platform routes carry a refusing guard,
 *      and the guard itself refuses a key on each write method and admits a
 *      key on GET and a session on POST.
 *   3. Live HTTP against a real server: a superadmin's key gets 403
 *      interactive_session_required on grant/revoke superadmin, tenant
 *      create, backup restore and a cross-tenant enrollment token, with no
 *      database effect; the key still reads superadmin GETs; and the same
 *      superadmin's signed-in session gets past the guard.
 *
 * RED-ON-REVERT: make requireSuperAdmin `export const requireSuperAdmin =
 * requireRole("superadmin")` again and drop requirePlatformSession from POST
 * /api/tenants and POST /api/cluster/enrollment-tokens and the
 * refusedForApiKey call from PATCH /api/users/:id — halves 1–3 go red.
 *
 * Run: DATABASE_URL=… npx tsx tests/platform-actions-need-an-interactive-session.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { LiveServer } from "./_live-api-key-server";

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives a real server with real API keys against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= "ci-only-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ||= "ci-only-fedcba9876543210fedcba9876543210fedcba9876543210";
process.env.EXSIEM_OFFLINE ||= "true";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ─────────────────────────────────────────────────────────────────────────────
console.log("\n── 1. source: every non-GET route that checks the superadmin role refuses a key ──");
function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (n.endsWith(".ts") && !n.endsWith(".test.ts")) out.push(p);
  }
  return out;
}
const REG = /\b(app|router)\.(get|post|put|patch|delete|all)\(\s*(['"`])([^'"`]+)\3/g;
// A handler that decides on the superadmin ROLE (not req.isSuperAdmin, which
// enforceTenantIsolation already sets false for every key).
const SUPER_ROLE_CHECK = /role[^\n]{0,40}['"]superadmin['"]|requireSuperAdmin|requireRole\(\s*['"]superadmin/i;
const GUARDED_CHAIN = /\b(requireSuperAdmin|requirePlatformSession)\b/;
const GUARDED_BODY = /\brefusedForApiKey\(/;

/**
 * Non-GET handlers that read the superadmin role and stay key-reachable, each
 * with the reason. Keyed `file METHOD path`. A new site is a decision, not a
 * default: add it here only with a reason a reviewer would accept.
 */
const ALLOW: Record<string, string> = {
  "server/localAuth.ts POST /api/auth/register":
    "unauthenticated first-account bootstrap; no API key exists yet",
  "server/routes/missingRoutes.ts POST /roles":
    "refuses a role NAMED superadmin/admin — grants nothing",
  "server/routes/productionSiem.ts POST /compliance-reports":
    "admin-or-superadmin may set email recipients on a report in the key's own tenant",
  "server/routes/productionSiem.ts PATCH /compliance-reports/:id":
    "admin-or-superadmin may set email recipients on a report in the key's own tenant",
  "server/routes/ldap.ts POST /api/ldap/test":
    "a connection TEST; the saved bind password is only ever sent back to the host it was saved for",
  "server/routes/aiAgent.ts POST /api/ai-agent/revocations":
    "containment only (an emergency stop removes capability, grants none); automation must be able to pull it",
  "server/routes/systemSecurity.ts POST /api/system-security/unlock":
    "tenant-local; a key is held to the break-glass code — the no-code bypass reads authMethod (pinned below)",
};

const unguarded: string[] = [];
const seenAllow = new Set<string>();
for (const f of walk(join(ROOT, "server"))) {
  const rel = relative(ROOT, f).split("\\").join("/");
  // Comment lines are blanked (line count kept): a usage example in a doc
  // comment is not a route, and a comment authorizes nothing.
  const src = readFileSync(f, "utf8").split("\n").map((l) => (/^\s*(\/\/|\*|\/\*)/.test(l) ? "" : l)).join("\n");
  const regs = [...src.matchAll(REG)];
  regs.forEach((m, i) => {
    if (m[2] === "get") return;
    const end = i + 1 < regs.length ? regs[i + 1].index! : src.length;
    const code = src.slice(m.index!, end);
    if (!SUPER_ROLE_CHECK.test(code)) return;
    const head = code.slice(0, Math.max(code.search(/\basync\s*\(|\(\s*req\b|asyncHandler\(/), 0) || 400);
    const id = `${rel} ${m[2].toUpperCase()} ${m[4]}`;
    if (GUARDED_CHAIN.test(head) || GUARDED_BODY.test(code)) return;
    if (ALLOW[id]) { seenAllow.add(id); return; }
    const line = src.slice(0, m.index).split("\n").length;
    unguarded.push(`${rel}:${line} ${m[2].toUpperCase()} ${m[4]}`);
  });
}
ok(unguarded.length === 0, `every non-GET route that checks the superadmin role refuses an API key, or is allow-listed with a reason${unguarded.length ? ":\n      " + unguarded.join("\n      ") : ""}`);
for (const id of Object.keys(ALLOW)) {
  ok(seenAllow.has(id), `allow-list entry still names a route that checks the superadmin role (${id})`);
}
ok(/const bypass = currentUser\?\.role === 'superadmin' && req\.authMethod !== 'api_key'/.test(readFileSync(join(ROOT, "server/routes/systemSecurity.ts"), "utf8")),
  "the lockdown no-code bypass is not available to an API key");
{
  const spelled: string[] = [];
  for (const f of walk(join(ROOT, "server"))) {
    const rel = relative(ROOT, f).split("\\").join("/");
    readFileSync(f, "utf8").split("\n").forEach((l, i) => {
      if (/^\s*(\/\/|\*)/.test(l)) return;
      if (/requireRole\(\s*['"]superadmin['"]\s*\)/.test(l) && !(rel === "server/rbac.ts" && /const superAdminRole = /.test(l))) spelled.push(`${rel}:${i + 1}`);
    });
  }
  ok(spelled.length === 0, `no route spells requireRole("superadmin") (it would skip the key refusal)${spelled.length ? ": " + spelled.join(", ") : ""}`);
}

// ─────────────────────────────────────────────────────────────────────────────
async function routeStack() {
  console.log("\n── 2. live route stack: the platform routes carry a guard that refuses a key ──");
  const { collectRouteInventory } = await import("../tools/route-inventory");
  const inv = await collectRouteInventory();
  const routes = inv.filter((r) => r.kind === "route");
  const chainOf = (method: string, path: string) => routes.find((r) => r.methods?.includes(method) && r.path === path)?.chain ?? null;
  const REFUSES = (c: string[] | null) => !!c && c.some((n) => n === "requireSuperAdmin" || n === "requireInteractiveSession");
  const MUST: Array<[string, string]> = [
    ["PUT", "/api/users/:id/tenant-grants"],
    ["POST", "/api/tenants"],
    ["POST", "/api/backups/secure/:id/restore"],
    ["POST", "/api/v1/backups/secure/:id/restore"],
    ["POST", "/api/soc/backups/secure/:id/restore"],
    ["POST", "/api/cluster/enrollment-tokens"],
    ["DELETE", "/api/cluster/nodes/:id"],
    ["POST", "/api/system/cluster-update"],
    ["POST", "/api/license/activate"],
    ["DELETE", "/api/license/activate"],
    ["POST", "/api/logs/archive"],
    ["PUT", "/api/ai-agent/policy"],
    ["PUT", "/api/scim/status"],
    ["PUT", "/api/ldap/config"],
    ["POST", "/api/system/tls-certificate/install"],
  ];
  for (const [m, p] of MUST) {
    const c = chainOf(m, p);
    ok(REFUSES(c), `${m} ${p} carries a key-refusing guard  [${c ? c.join(" → ") : "route not found"}]`);
  }
  const superWrites = routes.filter((r) => (r.chain ?? []).includes("requireSuperAdmin") && (r.methods ?? []).some((m) => m !== "GET" && m !== "HEAD"));
  ok(superWrites.length >= 25, `the stack has the superadmin-only writes it should (${superWrites.length} non-GET routes carry requireSuperAdmin)`);

  // The guard itself, on every write method the stack uses it with.
  const { requireSuperAdmin } = await import("../server/rbac");
  const call = (method: string, authMethod: string) => {
    let status = 0, body: any = null, passedOn = false;
    const req: any = { method, authMethod, user: { role: "superadmin", tenantId: "t" }, headers: {}, query: {}, body: {} };
    const res: any = { status(s: number) { status = s; return this; }, json(b: any) { body = b; return this; } };
    requireSuperAdmin(req, res, () => { passedOn = true; });
    return { status, body, passedOn };
  };
  const methods = new Set(superWrites.flatMap((r) => (r.methods ?? []).filter((m) => m !== "GET" && m !== "HEAD")));
  for (const m of methods) {
    const r = call(m, "api_key");
    ok(!r.passedOn && r.status === 403 && r.body?.error === "interactive_session_required", `requireSuperAdmin refuses a superadmin's API key on ${m}  [${r.status} ${r.body?.error ?? (r.passedOn ? "passed" : "")}]`);
  }
  ok(call("GET", "api_key").passedOn, "requireSuperAdmin admits a superadmin's API key on GET (monitoring reads stay key-reachable)");
  ok(call("POST", "session").passedOn, "requireSuperAdmin admits a superadmin's interactive session on POST");
}

// ─────────────────────────────────────────────────────────────────────────────
async function live() {
  console.log("\n── 3. live HTTP: a superadmin's key vs. the same superadmin signed in ──");
  const srv = new LiveServer();
  try {
    ok(await srv.start(), "server boots");
    const A = await srv.tenant("pia");
    const B = await srv.tenant("pib");
    const sa = await srv.user("pi-super", "superadmin", A);
    const sa2 = await srv.user("pi-super2", "superadmin", A);
    const analyst = await srv.user("pi-analyst", "analyst", A);
    const key = await srv.key(sa.id, A, [], "superadmin");
    const k = { key };
    const refused = (r: { status: number; json: any }) => r.status === 403 && r.json?.error === "interactive_session_required";
    const roleOf = async (id: string) => (await srv.client.query(`SELECT role FROM users WHERE id = $1`, [id])).rows[0]?.role;
    const tenantName = `pi-created-${srv.mark}`;

    // Positive control: the key IS a working superadmin credential (a 403 below
    // is the new guard, not a dead key).
    const grantsRead = await srv.request("GET", `/api/users/${analyst.id}/tenant-grants`, k);
    ok(grantsRead.status === 200, `the key still reads a superadmin GET (/api/users/:id/tenant-grants)  [${grantsRead.status}]`);
    const nodesRead = await srv.request("GET", "/api/cluster/nodes", k);
    ok(nodesRead.status === 200, `the key still reads GET /api/cluster/nodes  [${nodesRead.status}]`);

    const grant = await srv.request("PATCH", `/api/users/${analyst.id}`, k, { role: "superadmin" });
    ok(refused(grant), `PATCH /api/users/:id {role: superadmin} with the key → 403 interactive_session_required  [${grant.status} ${grant.json?.error ?? grant.text.slice(0, 80)}]`);
    ok((await roleOf(analyst.id)) === "analyst", "…and the analyst is still an analyst");
    const revoke = await srv.request("PATCH", `/api/users/${sa2.id}`, k, { role: "admin" });
    ok(refused(revoke), `PATCH /api/users/:id revoking another superadmin with the key → 403 interactive_session_required  [${revoke.status} ${revoke.json?.error ?? ""}]`);
    ok((await roleOf(sa2.id)) === "superadmin", "…and the other superadmin is still a superadmin");
    const mint = await srv.request("POST", "/api/users", k, { email: `pi-minted-${srv.mark}@example.test`, role: "superadmin", password: "Mint3d-Sup3r-Passw0rd!" });
    ok(refused(mint), `POST /api/users {role: superadmin} with the key → 403 interactive_session_required  [${mint.status} ${mint.json?.error ?? ""}]`);
    const tg = await srv.request("PUT", `/api/users/${analyst.id}/tenant-grants`, k, { tenantIds: [B] });
    ok(refused(tg), `PUT /api/users/:id/tenant-grants with the key → 403 interactive_session_required  [${tg.status} ${tg.json?.error ?? ""}]`);

    const tc = await srv.request("POST", "/api/tenants", k, { name: tenantName, contactEmail: "pi@example.test" });
    ok(refused(tc), `POST /api/tenants with the key → 403 interactive_session_required  [${tc.status} ${tc.json?.error ?? ""}]`);
    const made = (await srv.client.query(`SELECT id FROM tenants WHERE name = $1`, [tenantName])).rows;
    ok(made.length === 0, "…and no tenant was created");
    for (const r of made) { try { const { purgeTenant } = await import("./_tenant-cleanup"); await purgeTenant(srv.client as any, r.id); } catch { /* reported above */ } }

    const restore = await srv.request("POST", "/api/backups/secure/no-such-backup/restore", k, { passphrase: "x" });
    ok(refused(restore), `POST /api/backups/secure/:id/restore with the key → 403 interactive_session_required  [${restore.status} ${restore.json?.error ?? ""}]`);

    const tok = await srv.request("POST", "/api/cluster/enrollment-tokens", k, { tenantId: B, ttlMinutes: 1 });
    ok(refused(tok), `POST /api/cluster/enrollment-tokens for another tenant with the key → 403 interactive_session_required  [${tok.status} ${tok.json?.error ?? ""}]`);
    const tokRows = (await srv.client.query(`SELECT count(*)::int AS n FROM cluster_enrollment_tokens WHERE tenant_id = $1`, [B])).rows[0].n;
    ok(tokRows === 0, `…and no enrollment token exists for tenant B  [${tokRows}]`);

    // The same superadmin, signed in: each request gets past the guard.
    const cookie = await srv.login(sa.email);
    const s = { cookie };
    // A signed-in superadmin's view defaults to the shared default tenant; select A.
    const sGrant = await srv.request("PATCH", `/api/users/${analyst.id}?tenantId=${A}`, s, { role: "superadmin" });
    ok(sGrant.status === 200 && (await roleOf(analyst.id)) === "superadmin", `the session grants superadmin  [${sGrant.status} ${sGrant.json?.message ?? sGrant.json?.error ?? ""}]`);
    const sTenant = await srv.request("POST", "/api/tenants", s, {});
    ok(!refused(sTenant) && sTenant.status === 400, `the session reaches the tenant-create handler (an empty body is refused BY it)  [${sTenant.status} ${sTenant.json?.message ?? ""}]`);
    const sRestore = await srv.request("POST", "/api/backups/secure/no-such-backup/restore", s, { passphrase: "x" });
    ok(sRestore.status === 404, `the session reaches the restore handler (an unknown backup is 404 from it)  [${sRestore.status} ${sRestore.json?.error ?? ""}]`);
    const sTok = await srv.request("POST", "/api/cluster/enrollment-tokens", s, { tenantId: B, ttlMinutes: 1 });
    ok(sTok.status === 200 && sTok.json?.tenantId === B, `the session mints an enrollment token for tenant B  [${sTok.status}]`);
    await srv.client.query(`DELETE FROM cluster_enrollment_tokens WHERE tenant_id = ANY($1)`, [[A, B]]);
  } finally {
    await srv.teardown();
  }
}

void (async () => {
  try {
    await routeStack();
    await live();
  } catch (e: any) {
    failed++; fails.push(String(e?.stack ?? e)); console.error(e);
  }
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
})();
