/**
 * Alert actions must work in the aggregate "All tenants" view.
 *
 * Field report, on a fresh install: acknowledging an alert failed with
 * "Tenant context required".
 *
 * enforceTenantIsolation deliberately resolves the superadmin's "All tenants"
 * selection (X-Selected-Tenant: all) to req.tenantId = null — reads in that view
 * must match every tenant. Every alert action in productionSiem.ts then did:
 *
 *     const tenantId = (req as any).tenantId;
 *     if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
 *
 * so the moment an operator used the tenant switcher's "All tenants" entry —
 * the only way to see every alert at once — acknowledge, resolve, escalate,
 * annotate and edit all failed. Out of the box that reads as a broken product.
 *
 * The fix scopes such a write by the ALERT's own tenant (resolveAlertTenant),
 * which grants nothing new: enforceTenantIsolation only nulls the tenant for a
 * superadmin, whose isSuperAdmin flag already authorizes any tenant. Every
 * other caller keeps a concrete req.tenantId and takes the unchanged path.
 *
 * Source-invariant: the behavioral proof needs a live DB + session, so this
 * pins the shape that regressed instead.
 *
 * Usage: npx tsx tests/alert-actions-all-tenants-view.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC = readFileSync(join(__dirname, "../server/routes/productionSiem.ts"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nAlert actions in the All-tenants view\n");

// ── 1. The helper exists ─────────────────────────────────────────────────────
ok(/async function resolveAlertTenant\s*\(/.test(SRC),
   "resolveAlertTenant() helper is defined");

// ── 2. It only falls back to the row for a superadmin ────────────────────────
const helper = SRC.slice(
  SRC.indexOf("async function resolveAlertTenant"),
  SRC.indexOf("async function resolveAlertTenant") + 900,
);
ok(/if \(reqTenant\) return \{ tenantId: reqTenant/.test(helper),
   "a concrete req.tenantId short-circuits — non-superadmin path unchanged");
ok(/if \(!\(req as any\)\.isSuperAdmin\) return/.test(helper),
   "row lookup is gated on isSuperAdmin (no new cross-tenant reach)");
ok(/notFound: true/.test(helper),
   "a missing alert is reported as notFound (404), not as a tenant error");

// ── 3. Every alert write uses it ─────────────────────────────────────────────
// Each of these regressed together; a fix that covers only acknowledge leaves an
// operator stuck one click later on resolve or escalate.
const ROUTES = [
  ['router.patch("/alerts/:id"',            "PATCH  /alerts/:id"],
  ['router.post("/alerts/:id/notes"',       "POST   /alerts/:id/notes"],
  ['router.post("/alerts/:id/escalate"',    "POST   /alerts/:id/escalate"],
  ['router.post("/alerts/:id/acknowledge"', "POST   /alerts/:id/acknowledge"],
  ['router.post("/alerts/:id/resolve"',     "POST   /alerts/:id/resolve"],
] as const;

for (const [needle, label] of ROUTES) {
  const at = SRC.indexOf(needle);
  if (at === -1) { ok(false, `${label} — route not found (renamed?)`); continue; }
  const body = SRC.slice(at, at + 700);
  const usesHelper = /resolveAlertTenant\(req, req\.params\.id\)/.test(body);
  const bareRead = /const tenantId = \(req as any\)\.tenantId;/.test(body);
  ok(usesHelper && !bareRead,
     `${label} resolves tenant from the alert, not the view selector`);
}

// ── 4. The guard itself is kept ──────────────────────────────────────────────
// The fix must not become "drop the check": a genuinely absent tenant (no
// superadmin, no row) still has to be refused rather than writing unscoped.
ok(SRC.includes('return res.status(400).json({ error: "Tenant context required" })'),
   "an unresolvable tenant is still refused (guard not simply deleted)");

// ── 5. No handler anywhere reads the raw tenant and then refuses it ──────────
// The alert actions were one instance of a class: 52 handlers across 8 files
// did `const tenantId = (req as any).tenantId;` and 400'd on the aggregate
// view's deliberate null. They now go through requestTenantId() (own-tenant
// fallback) or derive the tenant from the addressed row. Anything reverting to
// the raw read while keeping the guard reintroduces the outage on that route.
const BARE = /^\s*const tenantId(\s*:\s*[\w\s|]+)?\s*=\s*(\(req as any\)|req)\.tenantId\s*(as [\w\s|]+)?;\s*$/;
const offenders: string[] = [];
for (const rel of readdirSync(join(__dirname, "../server"), { recursive: true, encoding: "utf8" })) {
  if (!rel.endsWith(".ts")) continue;
  const path = join(__dirname, "../server", rel);
  let lines: string[];
  try { lines = readFileSync(path, "utf8").split("\n"); } catch { continue; }
  lines.forEach((l, i) => {
    if (!BARE.test(l)) return;
    if (lines.slice(i, i + 14).join("\n").includes("Tenant context required")) {
      offenders.push(`server/${rel}:${i + 1}`);
    }
  });
}
ok(offenders.length === 0,
   `no handler reads req.tenantId raw and then refuses it${offenders.length ? ` — ${offenders.join(", ")}` : ""}`);

// ── 6. The shared fallback keeps its security property ──────────────────────
const SEC = readFileSync(join(__dirname, "../server/security.ts"), "utf8");
const fn = SEC.slice(SEC.indexOf("export function requestTenantId"),
                     SEC.indexOf("export function requestTenantId") + 220);
ok(/req\?\.tenantId\s*\|\|\s*req\?\.user\?\.tenantId/.test(fn),
   "requestTenantId prefers the request tenant, then the caller's own — never a client-supplied value");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);
