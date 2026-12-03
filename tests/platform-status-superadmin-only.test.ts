/**
 * Platform status is a superadmin read, and the chain has to say so.
 *
 * Three routes answer questions about the WHOLE deployment, not about the
 * caller's tenant: GET /api/cluster/status (deployment mode, node totals, fleet
 * EPS and MANAGER_IP — the cluster_nodes rollup is not tenant-filtered), GET
 * /api/system/update/stream (the live installer output of a self-update) and
 * GET /api/system/update/history (the raw update log: paths, remotes, build
 * output). Every one of them was gated at admin. In an MSSP deployment that is
 * a CUSTOMER's administrator reading the shared SIEM's manager address and
 * watching it rebuild itself — and the two update reads were held one rung
 * below the POST that triggers the update, which is superadmin on the
 * EFFECTIVE role, so a switched MSSP admin who could not start an update could
 * still read everything it printed.
 *
 * Two things this gate pins, and the second is the one that keeps the first
 * honest:
 *
 *   1. The three routes carry `requireSuperAdmin` — the middleware object
 *      itself, checked by identity, not a name grepped out of source. The two
 *      update reads used an inline `roleAtLeast(req.user?.role, "admin")`,
 *      which is correct code that no audit of middleware chains can see
 *      (rbac.ts says why requireSuperAdmin exists).
 *   2. The chain, driven with requests shaped as Express hands them to a
 *      guard, refuses an admin, refuses a switched MSSP admin, refuses an API
 *      key issued at any ceiling below superadmin — a tenant admin's key, or a
 *      key minted from a switched view (server/auth.ts clamps it) — and admits
 *      a superadmin session. A key that authenticates AS superadmin is admitted
 *      too: that is a platform operator's automation, not a tenant's, and
 *      refusing every key would only move the read to a scraped session.
 *
 * /api/system/version and /api/system/update-status stay at admin on purpose
 * and are pinned that way: a version string and "is an update available" are
 * what an admin needs to file a support ticket, and neither carries an address
 * or a log line. Changing that is a decision, and this file is where it is
 * made.
 *
 * The routes are registered on a fake app that records each chain — no
 * database, no listener. The handlers are never run.
 *
 * Usage: npx tsx tests/platform-status-superadmin-only.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

// Both modules import server/auth.ts (for isAuthenticated), which pulls in the
// db module and refuses a low-entropy SESSION_SECRET. Placeholders, assigned
// before the dynamic imports below — a static import would be hoisted above
// them and evaluate the db module first.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "9f2c7a1e4b8d3f6a0c5e2b7d9a4f1c8e6b3d0a7f5c2e9b4d1a8f6c3e0b7d5a2f";
process.env.FIELD_ENCRYPTION_KEY ||= "3e8b1d6f9a2c5e0b7d4f1a8c6e3b0d9f2a7c5e1b8d4f6a0c3e9b2d7f5a1c8e4b";
process.env.EXSIEM_OFFLINE ||= "true";

const { registerNodeRegistryRoutes } = await import("../server/nodeRegistry");
const { registerUpdateRoutes } = await import("../server/updateService");
const { requireSuperAdmin, requireAdmin } = await import("../server/rbac");
const { isAuthenticated } = await import("../server/auth");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

// ── A fake app that records every registration ─────────────────────────────
type Handler = (req: any, res: any, next: () => void) => any;
interface Reg { method: string; paths: string[]; chain: Handler[] }
const regs: Reg[] = [];
const record = (method: string) => (path: string | string[], ...handlers: any[]) => {
  regs.push({ method, paths: Array.isArray(path) ? path : [path], chain: handlers.filter((h) => typeof h === "function") });
};
const app: any = {
  get: record("GET"), post: record("POST"), put: record("PUT"), patch: record("PATCH"), delete: record("DELETE"),
  use: () => app,
};
registerNodeRegistryRoutes(app);
registerUpdateRoutes(app);

const route = (method: string, path: string): Reg | undefined =>
  regs.find((r) => r.method === method && r.paths.includes(path));

/** A request shaped exactly as Express hands it to a role guard. */
function req(opts: { role: string; selected?: string; authMethod?: string; tenantId?: string }): any {
  return {
    // These are all GET routes; requireSuperAdmin refuses an API key on any
    // other method (tests/platform-actions-need-an-interactive-session.test.ts).
    method: "GET",
    headers: opts.selected ? { "x-selected-tenant": opts.selected } : {},
    user: { id: "u1", role: opts.role, tenantId: opts.tenantId ?? "home-tenant" },
    authMethod: opts.authMethod,
    ...(opts.authMethod === "api_key" ? { apiKey: { keyPrefix: "exs_test", scopes: ["read:agents", "manage:config"] } } : {}),
  };
}

/**
 * Drive the guards that sit between isAuthenticated and the handler. Returns
 * the status the chain produced, or 0 when every guard called next().
 * isAuthenticated itself is skipped (it needs a session store); the handler is
 * never run.
 */
function drive(r: Reg, request: any): number {
  const from = r.chain.indexOf(isAuthenticated as any);
  const guards = r.chain.slice(from + 1, r.chain.length - 1);
  let status = 0;
  const res = { status(c: number) { status = c; return this; }, json() { return this; } };
  for (const g of guards) {
    let advanced = false;
    g(request, res as any, () => { advanced = true; });
    if (!advanced) return status || 500;
  }
  return 0;
}

const PLATFORM_READS: Array<[string, string]> = [
  ["GET", "/api/cluster/status"],
  ["GET", "/api/system/cluster-status"],
  ["GET", "/api/system/update/stream"],
  ["GET", "/api/system/update/history"],
];

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. The chain names the policy ──");
for (const [method, path] of PLATFORM_READS) {
  const r = route(method, path);
  ok(!!r, `${method} ${path} is registered`);
  if (!r) continue;
  const iAuth = r.chain.indexOf(isAuthenticated as any);
  const iSuper = r.chain.indexOf(requireSuperAdmin as any);
  ok(iSuper >= 0, `${path} carries requireSuperAdmin — the middleware itself, not an inline comparison`);
  ok(iAuth >= 0 && iAuth < iSuper, `…after isAuthenticated (a role guard before authentication reads an empty user as viewer)`);
  ok(!r.chain.includes(requireAdmin as any), `…and not requireAdmin — the two are not layered, one policy per route`);
}

// The inline form is what let the update reads escape every chain audit. It
// must not come back beside the middleware, where it would be dead code that
// reads as a second, weaker policy.
{
  const upd = stripComments(read("server/updateService.ts"));
  for (const path of ["update/stream", "update/history"]) {
    const at = upd.indexOf(`/api/system/${path}"`);
    const body = upd.slice(at, at + 400);
    ok(!/roleAtLeast\(/.test(body), `${path}: no inline roleAtLeast() beside the middleware`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. Driven: who gets through ──");
for (const [method, path] of PLATFORM_READS) {
  const r = route(method, path);
  if (!r) continue;
  const s = (o: Parameters<typeof req>[0]) => drive(r, req(o));
  ok(s({ role: "admin" }) === 403, `${path}: a tenant admin session is refused (got ${s({ role: "admin" })})`);
  ok(s({ role: "content_developer" }) === 403, `${path}: a content developer is refused`);
  ok(s({ role: "viewer" }) === 403, `${path}: a viewer is refused`);
  ok(s({ role: "admin", selected: "customer-a" }) === 403,
    `${path}: an MSSP admin switched into a customer tenant is refused (effective role, not stored role)`);
  ok(s({ role: "superadmin" }) === 0, `${path}: a superadmin session is admitted`);
  ok(s({ role: "superadmin", selected: "customer-a" }) === 0, `${path}: …also while viewing a customer tenant — superadmin is cross-tenant by definition`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. API keys: the ceiling the key was issued under ──");
// server/auth.ts stamps req.user.role with the key's EFFECTIVE role — the lower
// of the owner's role and the key's issued ceiling, and analyst for any key
// minted outside the owner's home tenant. Whatever that role is, it is what
// the guard sees; there is no session-only fast path for a key.
for (const [method, path] of PLATFORM_READS) {
  const r = route(method, path);
  if (!r) continue;
  const s = (o: Parameters<typeof req>[0]) => drive(r, req(o));
  ok(s({ role: "admin", authMethod: "api_key" }) === 403,
    `${path}: a tenant admin's API key is refused (got ${s({ role: "admin", authMethod: "api_key" })})`);
  ok(s({ role: "analyst", authMethod: "api_key", tenantId: "customer-a" }) === 403,
    `${path}: a key minted from a switched MSSP view (clamped to analyst) is refused`);
  ok(s({ role: "admin", authMethod: "api_key", selected: "home-tenant" }) === 403,
    `${path}: …and naming its own tenant in the switch header changes nothing`);
  ok(s({ role: "superadmin", authMethod: "api_key" }) === 0,
    `${path}: a key that authenticates AS superadmin is admitted — a platform operator's automation, not a tenant's`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. What deliberately stays at admin ──");
for (const path of ["/api/system/version", "/api/system/update-status"]) {
  const r = route("GET", path);
  ok(!!r && r.chain.includes(requireAdmin as any) && !r.chain.includes(requireSuperAdmin as any),
    `${path} stays requireAdmin: a version string and "is an update available" carry no address and no log line`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. The front door says the same thing ──");
{
  const readme = (read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"));
  ok(/\| `GET` \| `\/api\/system\/update\/history` \| Superadmin \|/.test(readme), "README lists update/history as Superadmin");
  ok(/\| `GET` \| `\/api\/system\/update\/stream` \| Superadmin \|/.test(readme), "README lists update/stream as Superadmin");
  ok(/`\/api\/cluster\/status`[^\n]*superadmin/.test(readme), "README says /api/cluster/status is superadmin");
  const api = read("docs/API.md");
  ok(/\/api\/cluster\/status[^\n]*\(superadmin/.test(api), "docs/API.md says /api/cluster/status is superadmin");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} platform-status-superadmin-only: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }
