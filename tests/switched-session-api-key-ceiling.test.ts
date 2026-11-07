/**
 * A credential minted inside a tenant grant cannot outlive the grant's clamp.
 *
 * An MSSP grant is view and triage only: `enforceTenantIsolation` lowers a
 * switched request's effective role to at most analyst, and since v88 every role
 * guard derives its verdict from the REQUEST rather than from what has already
 * run. That clamp is PER REQUEST, and API keys are not.
 *
 * Inside a switched customer view, `POST /api/api-keys` was an ordinary
 * authenticated request. It stored `tenantId = req.tenantId` — the CUSTOMER's —
 * against `userId = callerId(req)` — the OWNER's. Authentication then rebuilt an
 * identity by composing the two:
 *
 *     tenantId: apiKey.tenantId          // the customer
 *     role:     dbUser.role              // the owner's HOME admin
 *
 * which is an identity no single authorization decision ever granted: a
 * persistent administrator inside a tenant the caller may only read. Measured
 * through the real route and the real middleware — issuance succeeded,
 * authentication succeeded, tenant was the customer's, role was administrator
 * (V89-002).
 *
 * THE FIX this gate pins, at both ends:
 *   • Issuance REFUSES inside a switched grant, with an audit event and a 403
 *     that says why.
 *   • Authentication takes the LOWER of the owner's current role and the
 *     ceiling stored on the key — and treats a legacy NULL ceiling on a
 *     foreign-tenant key as analyst rather than as unlimited, because such a key
 *     could only have come from a switched session.
 *
 * The safety property that must NOT regress: a home-tenant key keeps the
 * capabilities its owner has, a demoted owner drags their key down with them,
 * and a key still cannot switch tenants through a header.
 *
 * No database required — the refusal returns before any query, and the role
 * composition is exercised as the function authentication calls.
 *
 * Run: npx tsx tests/switched-session-api-key-ceiling.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

// rbac/apiKeyRoutes pull in the shared db module transitively; a placeholder DSN
// keeps this gate database-free. Assigned BEFORE the dynamic imports below — a
// static import would be hoisted above it and evaluate db first.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "api-key-ceiling-gate-secret-at-least-32-chars";
process.env.NODE_ENV ||= "test";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => readFileSync(join(root, rel), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const { apiKeyEffectiveRole, effectiveRoleFor } = await import("../server/rbac");
const { registerApiKeyRoutes } = await import("../server/apiKeyRoutes");

const HOME = "mssp-home-tenant", CUSTOMER = "customer-a-tenant";

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. Issuance is refused inside a switched grant ──");
{
  // Capture the REAL POST /api/api-keys handler out of the real registration.
  const routes = new Map<string, Function>();
  const app: any = {
    get: (p: string, ...h: Function[]) => routes.set("GET " + p, h[h.length - 1]),
    post: (p: string, ...h: Function[]) => routes.set("POST " + p, h[h.length - 1]),
    patch: (p: string, ...h: Function[]) => routes.set("PATCH " + p, h[h.length - 1]),
    put: (p: string, ...h: Function[]) => routes.set("PUT " + p, h[h.length - 1]),
    delete: (p: string, ...h: Function[]) => routes.set("DELETE " + p, h[h.length - 1]),
    use: () => {},
  };
  const noop = (_req: any, _res: any, next: any) => next();
  registerApiKeyRoutes(app, noop, noop);

  const create = routes.get("POST /api/api-keys");
  ok(typeof create === "function", "the real POST /api/api-keys handler is registered and reachable");

  const call = async (req: any) => {
    let status = 200, body: any = null;
    const res: any = { status(c: number) { status = c; return this; }, json(b: any) { body = b; return this; } };
    await create!(req, res);
    return { status, body };
  };

  // The exact request the probe used: a home admin acting inside a granted
  // customer view, already clamped to analyst by enforceTenantIsolation.
  const switched = {
    headers: { "x-selected-tenant": CUSTOMER },
    user: { id: "u-owner", email: "owner@mssp.test", role: "analyst", tenantId: CUSTOMER },
    tenantId: CUSTOMER, homeTenantId: HOME, grantSwitched: true,
    body: { name: "customer key", scopes: ["read"] },
    ip: "127.0.0.1", get: () => "", originalUrl: "/api/api-keys", method: "POST",
  };
  const r = await call(switched);
  ok(r.status === 403, `a switched request cannot mint a key (got HTTP ${r.status})`);
  ok(typeof r.body?.error === "string" && /own tenant|view and triage/i.test(r.body.error),
    `…and the refusal says why (${String(r.body?.error).slice(0, 60)}…)`);

  // The clamp is what makes it switched — an ordinary home request is untouched
  // by this check. It fails later, on the DB write, which is proof enough that
  // it got past the refusal.
  const home = {
    headers: {},
    user: { id: "u-owner", email: "owner@mssp.test", role: "admin", tenantId: HOME },
    tenantId: HOME, homeTenantId: HOME,
    body: { name: "home key", scopes: ["read"] },
    ip: "127.0.0.1", get: () => "", originalUrl: "/api/api-keys", method: "POST",
  };
  const rh = await call(home).catch(() => ({ status: 500, body: null }));
  ok(rh.status !== 403, `a home-tenant admin is NOT refused by this check (got HTTP ${rh.status})`);

  // The route records the effective role as the key's ceiling.
  const src = read("server/apiKeyRoutes.ts");
  ok(/issuedRole:\s*effectiveRoleFor\(req\)/.test(src),
    "the insert records the request's EFFECTIVE role as the key's ceiling, not the owner's stored role");
  ok(effectiveRoleFor(switched as any) === "analyst",
    "…and that effective role is analyst for a switched admin, so the ceiling is analyst");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. Authentication takes the LOWER of owner role and issued ceiling ──");
{
  const role = (o: any) => apiKeyEffectiveRole(o);

  // The defect, stated directly: a customer-tenant key owned by a home admin.
  ok(role({ ownerRole: "admin", ownerHomeTenantId: HOME, keyTenantId: CUSTOMER, issuedRole: "analyst" }) === "analyst",
    "a customer key issued at analyst authenticates as analyst, not as its owner's home admin");
  // …and with no ceiling recorded at all (a key that predates the column).
  ok(role({ ownerRole: "admin", ownerHomeTenantId: HOME, keyTenantId: CUSTOMER, issuedRole: null }) === "analyst",
    "a LEGACY customer key with no ceiling is inferred to analyst — NULL is not unlimited");
  ok(role({ ownerRole: "superadmin", ownerHomeTenantId: HOME, keyTenantId: CUSTOMER, issuedRole: null }) === "analyst",
    "…including one owned by a superadmin");

  // The property that must not regress: a home-tenant key still carries its
  // owner's capabilities.
  ok(role({ ownerRole: "admin", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "admin" }) === "admin",
    "a home-tenant admin key still authenticates as admin");
  ok(role({ ownerRole: "admin", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: null }) === "admin",
    "…and a legacy home-tenant key keeps the owner's role, which is what it always meant");
  ok(role({ ownerRole: "analyst", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "analyst" }) === "analyst",
    "an analyst's own key is an analyst key");

  // A ceiling is a ceiling, not a grant: it can only lower.
  ok(role({ ownerRole: "analyst", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "admin" }) === "analyst",
    "a stored ceiling cannot RAISE a key above its owner's current role");
  ok(role({ ownerRole: "viewer", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "superadmin" }) === "viewer",
    "…even a superadmin ceiling on a viewer's key");
  // Demotion of the owner takes the key with it.
  ok(role({ ownerRole: "viewer", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "admin" }) === "viewer",
    "demoting the owner demotes their existing keys");

  // Fail closed on an unrecognized role, exactly as the session paths do.
  ok(role({ ownerRole: null, ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "admin" }) === "viewer",
    "a missing owner role fails closed to viewer");
  ok(role({ ownerRole: "wizard", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "admin" }) === "viewer",
    "an unrecognized owner role fails closed to viewer");
  ok(role({ ownerRole: "admin", ownerHomeTenantId: HOME, keyTenantId: HOME, issuedRole: "wizard" }) === "admin",
    "an unrecognized ceiling falls back to the inference, not to the literal string");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. Authentication actually calls it ──");
{
  // A correct helper nothing calls is the shape of a fix that does not ship.
  const auth = read("server/auth.ts");
  // The API-key branch itself — from the key presentation to where it marks the
  // request api_key-authenticated. A ±4000-char window around the first
  // `apiKey.keyPrefix` used to stand in for it; when AC-04/05 shortened the
  // native-session branch above, that window reached back into the native
  // branch's own (correct) `role: dbUser.role || 'viewer'` and went red.
  const i = auth.indexOf("if (rawApiKey) {");
  const j = i >= 0 ? auth.indexOf("(req as any).authMethod = 'api_key'", i) : -1;
  const apiKeyBlock = i >= 0 && j > i ? auth.slice(i, j) : "";
  ok(apiKeyBlock.includes("apiKey.keyPrefix") && apiKeyBlock.includes("(req as any).user = {"),
    "the API-key branch of isAuthenticated was located (key lookup through the request's user)");
  ok(/apiKeyEffectiveRole\(\{/.test(apiKeyBlock),
    "the API-key branch of isAuthenticated derives the role through apiKeyEffectiveRole");
  ok(!/role:\s*\(dbUser as any\)\.role\s*\|\|\s*'viewer'/.test(apiKeyBlock),
    "…and no longer assigns the owner's stored role straight onto the request");
  ok(/issuedRole:\s*\(apiKey as any\)\.issuedRole/.test(apiKeyBlock),
    "…passing the key's stored ceiling in");
  // Both header forms reach the same branch, so both are covered by it.
  ok(/x-api-key/i.test(auth) && /Bearer/i.test(auth),
    "both x-api-key and bearer presentations reach that same branch");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. A key still cannot switch tenants through a header ──");
{
  // The v88 property: api_key auth is exempt from the switch entirely, so a key
  // presenting x-selected-tenant is not treated as a granted session.
  const keyReq: any = {
    headers: { "x-selected-tenant": CUSTOMER },
    user: { role: "admin", tenantId: HOME },
    authMethod: "api_key",
  };
  ok(effectiveRoleFor(keyReq) === "admin",
    "an API key's role is not clamped by a header it should never have sent");
  const isolation = read("server/security.ts");
  ok(/api_key/.test(isolation),
    "…because enforceTenantIsolation excludes api_key auth from tenant switching outright");
  ok(/issued_role/.test(read("shared/schema.ts")) || /issuedRole/.test(read("shared/schema.ts")),
    "the ceiling is a persisted column, not request state");
}

console.log(`\nswitched-session-api-key-ceiling: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log("  - " + f);
  process.exit(1);
}
console.log("A key minted under a clamp stays under it.");
process.exit(0);
