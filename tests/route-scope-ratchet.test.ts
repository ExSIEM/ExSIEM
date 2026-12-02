/**
 * Route scope ratchet + duplicate-registration gate.
 *
 * Three review rounds found the same defect class each time: a route registered
 * without `enforceTenantIsolation` (so `req.tenantId` is undefined and a tenant
 * predicate quietly becomes `1=1`), or with no auth at all. The routes live in
 * 40+ files and each registration hand-assembles its middleware, so nothing
 * structural stopped the next one. This gate does:
 *
 *   1. Every registration that is UNAUTHENTICATED, or authenticated but NOT
 *      tenant-isolated (per-route, router-level `.use`, or at the mount), must
 *      appear in tests/fixtures/route-scope-allowlist.json with a reason.
 *      A new route that lacks isolation fails here until someone writes down why.
 *   2. Allowlist entries whose route no longer exists — or is now isolated — fail
 *      too, so the list only ever shrinks by fixing routes, never rots.
 *   3. The same METHOD + full path registered twice fails: Express serves the
 *      first and the second is dead code that drifts (three copies of the AI
 *      model list masked three different things).
 *
 * Regenerate the allowlist deliberately (never to make red go green):
 *   npx tsx tests/route-scope-ratchet.test.ts --write-allowlist
 *
 * Usage: npx tsx tests/route-scope-ratchet.test.ts
 */
import { readFileSync, readdirSync, statSync, writeFileSync } from "fs";
import { join, relative } from "path";
import { fileURLToPath } from "url";

const root = join(fileURLToPath(import.meta.url), "..", "..");
const ALLOWLIST = join(root, "tests", "fixtures", "route-scope-allowlist.json");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) { if (cond) passed++; else { failed++; console.log(`  ❌ ${msg}`); } }

/** Router files and the prefix they are mounted at (server/routes.ts / index.ts). */
const MOUNTS: Record<string, string> = {
  "server/routes/productionSiem.ts": "/api/siem",
  "server/routes/agentIdentity.ts": "/api/ais",
  "server/ssoConfig.ts": "/api/sso-configs",
  "server/mobileRoutes.ts": "/api/mobile",
  "server/integrationRoutes.ts": "/api/integrations",
  "server/enterpriseRoutes.ts": "/api/enterprise",
  "server/securityRoutes.ts": "/api/security",
  "server/entityProfilingRoutes.ts": "/api",
  "server/routes/featureRoutes.ts": "/api",
  "server/routes/missingRoutes.ts": "/api",
  "server/routes/socOperations.ts": "/api",
  "server/aiHarnessRoutes.ts": "/api/ai/harness",
  "server/cloudTrailPoller.ts": "/api/cloudtrail-collectors",
  "server/netflowRoutes.ts": "/api/netflow",
  "server/federatedSearch.ts": "/api/federated",
  "server/ingestAdminRoutes.ts": "/api",
  "server/detectionCoverage.ts": "/api",
  // registerTuningRoutes(router) is called from server/routes/productionSiem.ts,
  // so its routes land under that router's own mount.
  "server/tuningRoutes.ts": "/api/siem",
  // Likewise registered on productionSiem's router (register*Routes(router)).
  "server/routes/correlationRuleListRoutes.ts": "/api/siem",
  "server/routes/alertListRoutes.ts": "/api/siem",
  "server/routes/inheritedRuleRoutes.ts": "/api/siem",
  "server/routes/ruleEvaluationRoutes.ts": "/api/siem",
  "server/routes/detectionSyncRoutes.ts": "/api/siem",
  "server/routes/suppressionRuleRoutes.ts": "/api/siem",
};
/** Mounts whose `app.use(prefix, …)` line itself carries auth + isolation
 *  (integrationRoutes: routes.ts; netflowRoutes: its own registerNetflowRoutes). */
const MOUNT_CARRIES_SCOPE = new Set(["server/integrationRoutes.ts", "server/netflowRoutes.ts"]);
/** Duplicate registrations that are deliberate shims: the first handler calls
 *  next() for the case the second one serves. Anything else is a real duplicate. */
const DUPLICATE_ALLOW: Record<string, string> = {
  "POST /api/federated/search": "app-level API-key handler for remote SIEMs calls next() for session users, who fall through to the router handler",
};

const AUTH_NAMES = /\b(isAuthenticated|requireAdmin|requireAnalyst|requireSuperAdmin|requireContentDev|requireRole|requirePermission|requireScope)\b/;
const ISO_NAMES = /\b(enforceTenantIsolation|tenantIsolation)\b/;

function walk(d: string, out: string[] = []): string[] {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) { if (!/^(parsers|rules|playbooks|node_modules)$/.test(f)) walk(p, out); }
    else if (p.endsWith(".ts") && !p.endsWith(".d.ts")) out.push(p);
  }
  return out;
}
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");

interface Reg { file: string; line: number; method: string; path: string; auth: boolean; iso: boolean }
const regs: Reg[] = [];
const unknownRouterFiles: string[] = [];

for (const abs of walk(join(root, "server"))) {
  const file = relative(root, abs).split("\\").join("/");
  const src = strip(readFileSync(abs, "utf8"));
  // Middleware bundles: `const mw = [isAuthenticated, enforceTenantIsolation, …]`.
  const authAliases: string[] = [], isoAliases: string[] = [];
  // (typed — `const guard: RequestHandler[] = […]` — and conditional — `const
  // adminMw = requireAdmin ? […] : mw` — initializers included)
  for (const m of src.matchAll(/const\s+(\w+)(?::[^=;]+?)?\s*=\s*([^;]*\[[^;]*);/g)) {
    if (AUTH_NAMES.test(m[2])) authAliases.push(m[1]);
    if (ISO_NAMES.test(m[2])) isoAliases.push(m[1]);
  }
  // Router-level `.use(...)` lines (any receiver name) that install scope for every route after them.
  const uses = [...src.matchAll(/\b\w+\.use\(([^)]*)\)/g)].map((m) => m[1]);
  const fileAuth = uses.some((u) => AUTH_NAMES.test(u) || authAliases.some((a) => new RegExp(`\\b${a}\\b`).test(u)));
  const fileIso = uses.some((u) => ISO_NAMES.test(u) || isoAliases.some((a) => new RegExp(`\\b${a}\\b`).test(u)));
  const mounted = MOUNT_CARRIES_SCOPE.has(file);

  const re = /\b(app|router|r|api)\.(get|post|put|patch|delete|all)\(\s*(["'`])([^"'`\n]+)\3\s*,([\s\S]*?)(?:async\s*(?:\(|\w+\s*=>)|\(\s*(?:req|_req|_)\b|function\s*\(|\w+\s*\)\s*;)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    const receiver = m[1], mw = m[5];
    let prefix = "";
    if (receiver !== "app") {
      if (!(file in MOUNTS)) { unknownRouterFiles.push(file); continue; }
      prefix = MOUNTS[file];
    }
    const path = (prefix + (m[4] === "/" && prefix ? "" : m[4])).replace(/\/+$/, "") || "/";
    const auth = mounted || fileAuth || AUTH_NAMES.test(mw) || authAliases.some((a) => new RegExp(`\\b${a}\\b`).test(mw));
    const iso = mounted || fileIso || ISO_NAMES.test(mw) || isoAliases.some((a) => new RegExp(`\\b${a}\\b`).test(mw));
    regs.push({ file, line: src.slice(0, m.index).split("\n").length, method: m[2].toUpperCase(), path, auth, iso });
  }
}

const keyOf = (r: Reg) => `${r.method} ${r.path}`;
const unscoped = regs.filter((r) => !r.auth || !r.iso);
const needed = new Map(unscoped.map((r) => [keyOf(r), r]));

// ── 1 + 2: the ratchet ───────────────────────────────────────────────────────
type Entry = { route: string; file: string; scope: "unauthenticated" | "no-tenant-isolation"; reason: string };
if (process.argv.includes("--write-allowlist")) {
  const prior: Entry[] = (() => { try { return JSON.parse(readFileSync(ALLOWLIST, "utf8")); } catch { return []; } })();
  const priorByRoute = new Map(prior.map((e) => [e.route, e]));
  const out: Entry[] = [...needed.values()].sort((a, b) => keyOf(a).localeCompare(keyOf(b))).map((r) => ({
    route: keyOf(r), file: r.file,
    scope: !r.auth ? "unauthenticated" : "no-tenant-isolation",
    reason: priorByRoute.get(keyOf(r))?.reason ?? defaultReason(r),
  }));
  writeFileSync(ALLOWLIST, JSON.stringify(out, null, 2) + "\n");
  console.log(`wrote ${out.length} entries to ${relative(root, ALLOWLIST)}`);
  process.exit(0);
}

function defaultReason(r: Reg): string {
  const p = r.path;
  if (/^\/(api\/)?(health|ready|alive|readiness|liveness|metrics)(\/|$)/.test(p)) return "probe endpoint: unauthenticated by design (liveness/readiness/metrics scraping)";
  if (/^\/api\/(login|logout|callback)$/.test(p)) return "session bootstrap (OIDC login / callback / logout): unauthenticated by definition";
  if (/^\/api\/(hec|ais|cluster|nodes|agents\/|bindplane|logs\/ingest|fluentbit|otlp|v1\/|federated\/search$|siem\/log-sources\/:id\/(ingest|webhook))/.test(p) || /hecReceiver|nodeRegistry|agentIdentity/.test(r.file))
    return "machine-authenticated inline (agent token / ingest token / cluster key / node secret / signed attestation): no session, tenant bound to the credential";
  if (/^\/api\/(system|fleet|license|support|cluster|update)/.test(p) || /updateService|fleetRoutes|licenseRoutes|supportRoutes/.test(r.file))
    return "platform-wide operator surface: reads process/fleet state, not tenant rows (role checked on the home tenant)";
  if (/^\/api\/(push|api-keys\/scopes|auth\/)/.test(p)) return "user- or session-scoped: acts on the caller's own record, no tenant query";
  if (/mitre|compliance-frameworks|integration-providers|exql\/syntax|\/parsers$|blade\/detectors|data-fields$/.test(p)) return "static reference data (no tenant rows)";
  return "pre-existing at ratchet creation (rounds 1–3 audited this file); remove this entry when the route gains enforceTenantIsolation";
}

console.log("── route scope ratchet ──");
ok(unknownRouterFiles.length === 0, `router files with an unknown mount (add to MOUNTS): ${[...new Set(unknownRouterFiles)].join(", ")}`);
ok(regs.length > 400, `route inventory parsed (${regs.length} registrations)`);
let allow: Entry[] = [];
try { allow = JSON.parse(readFileSync(ALLOWLIST, "utf8")); } catch { ok(false, "allowlist fixture missing — run with --write-allowlist once"); }
const allowByRoute = new Map(allow.map((e) => [e.route, e]));
const missing = [...needed.values()].filter((r) => !allowByRoute.has(keyOf(r)));
ok(missing.length === 0,
  `${missing.length} route(s) lack tenant isolation (or auth) and are not allowlisted — add enforceTenantIsolation, or add an entry with a reason:\n` +
  missing.map((r) => `      ${keyOf(r)}  (${r.file}:${r.line}; ${r.auth ? "no isolation" : "NO AUTH"})`).join("\n"));
const stale = allow.filter((e) => !needed.has(e.route));
ok(stale.length === 0,
  `${stale.length} allowlist entr(y/ies) are stale (route removed or now isolated) — delete them:\n` + stale.map((e) => `      ${e.route}`).join("\n"));
ok(allow.every((e) => typeof e.reason === "string" && e.reason.trim().length >= 12), "every allowlist entry carries a reason");
const badScope = allow.filter((e) => { const r = needed.get(e.route); return r && ((e.scope === "unauthenticated") !== !r.auth); });
ok(badScope.length === 0, `allowlist scope label matches the route: ${badScope.map((e) => e.route).join(", ")}`);

// ── 3: duplicate registrations ───────────────────────────────────────────────
console.log("── duplicate registrations ──");
const byKey = new Map<string, Reg[]>();
for (const r of regs) (byKey.get(keyOf(r)) ?? byKey.set(keyOf(r), []).get(keyOf(r))!).push(r);
const dups = [...byKey.entries()].filter(([k, v]) => v.length > 1 && !DUPLICATE_ALLOW[k]);
ok(Object.keys(DUPLICATE_ALLOW).every((k) => (byKey.get(k)?.length ?? 0) > 1), "every DUPLICATE_ALLOW entry still names a real duplicate (delete stale ones)");
ok(dups.length === 0,
  `duplicate METHOD+path registrations (Express serves the first; the rest are dead code that drifts):\n` +
  dups.map(([k, v]) => `      ${k} -> ${v.map((r) => `${r.file}:${r.line}`).join(", ")}`).join("\n"));

// Informational: parallel surfaces (/api/X next to /api/siem/X). Not a failure —
// a target list for consolidation.
const tails = new Map<string, Set<string>>();
for (const r of regs) {
  const tail = r.path.replace(/^\/api\/siem\//, "/api/");
  (tails.get(`${r.method} ${tail}`) ?? tails.set(`${r.method} ${tail}`, new Set()).get(`${r.method} ${tail}`)!).add(r.path);
}
const parallel = [...tails.entries()].filter(([, v]) => v.size > 1);
console.log(`  ℹ ${parallel.length} parallel surface(s) (/api/X and /api/siem/X): ${parallel.slice(0, 12).map(([k]) => k).join("; ")}${parallel.length > 12 ? " …" : ""}`);

console.log(`\nRoute scope ratchet: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
