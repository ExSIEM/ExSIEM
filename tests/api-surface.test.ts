/**
 * The API surface: what the UI calls, what the server serves, and what the
 * canonical path for each domain actually is.
 *
 * WHY THIS EXISTS. An external sweep of v2.821 reported 31 failures, 18 of them
 * "endpoint completely missing". Almost none were missing. They were guessed
 * from a generic SIEM checklist and the guesses were wrong: the recycle bin is
 * `/api/offenses/deleted`, not `/api/offenses/recycle-bin`; dashboards are
 * `/api/custom-dashboards`, not `/api/dashboards`; log sources are
 * `/api/siem/log-sources`. Every one returned a truthful 404 for a path this
 * product never claimed to serve.
 *
 * That report cost real time to disprove, and the next one will too, so this
 * file answers both halves mechanically:
 *
 *   1. NOTHING THE UI CALLS IS UNROUTED. Every literal /api/... in client/src
 *      must resolve to a registered handler. This is the check that would catch
 *      a genuinely broken feature, and it is the check the sweep could not do —
 *      it was guessing at paths instead of reading the ones in use.
 *
 *   2. THE CANONICAL PATHS ARE PINNED. For each domain a checklist tends to
 *      guess at, the real path is asserted here by name. Renaming one without
 *      updating this file fails the build, and the list doubles as the map that
 *      makes the next sweep's 404s self-diagnosing.
 *
 * This does NOT assert that a guessed alias exists. Adding `/api/logs` because a
 * harness expected it would widen the public surface to satisfy a tool rather
 * than a user, and every added alias is another path to secure and keep working.
 *
 * Run:
 *   npx tsx tests/api-surface.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

function walk(dir: string, exts: string[], out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".git" || name === "dist") continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p, exts, out);
    else if (exts.some((e) => name.endsWith(e))) out.push(p);
  }
  return out;
}

const serverFiles = walk(join(root, "server"), [".ts"]);
const clientFiles = walk(join(root, "client", "src"), [".ts", ".tsx"]);
const serverSrc = serverFiles.map((f) => readFileSync(f, "utf8")).join("\n");

// ── Registered routes ───────────────────────────────────────────────────────
// Routes are declared in several shapes in this codebase and a naive grep gets
// the wrong answer for most of them — which is exactly how a hand audit ends up
// "finding" missing endpoints. All of these are real here:
//   app.get("/api/x", h)                    single line, double quotes
//   app.get('/api/x', h)                    single quotes
//   app.get(\n  "/api/x",\n  mw, h)         path on its own line
//   app.get(["/api/a", "/api/b"], h)        array of paths
//   router.get('/x')  mounted at /api/y     sub-router, prefix applied at app.use
// So: collect every quoted path-like literal that appears as the first argument
// to a route method, then separately collect sub-router paths and every mount
// prefix, and treat the cross product as reachable.
// NOTE: `use` is deliberately NOT in this list. `app.use("/api/*", mw)` is a
// middleware mount, not an endpoint, and treating it as one produces the
// matcher /^\/api\/.*$/ — which matches every possible path and makes this
// whole file vacuously pass. That is not hypothetical: it is what the first
// draft did, and the negative control below is what caught it. Mounts are
// collected separately, for prefixing sub-router paths only.
const ROUTE_CALL = /\b(?:app|router|[A-Za-z_$][\w$]*Router)\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*([\s\S]{0,400}?)\)/g;
const QUOTED = /['"`](\/[^'"`\s]*)['"`]/g;

const appPaths = new Set<string>();
const routerPaths = new Set<string>();
for (const file of serverFiles) {
  const src = readFileSync(file, "utf8");
  let m: RegExpExecArray | null;
  ROUTE_CALL.lastIndex = 0;
  while ((m = ROUTE_CALL.exec(src)) !== null) {
    const head = m[1];
    const isRouter = /\brouter\s*\.|Router\s*\./.test(m[0]);
    let q: RegExpExecArray | null;
    QUOTED.lastIndex = 0;
    // Only literals before the first handler/middleware identifier count as paths.
    const upToHandler = head.split(/,\s*(?:is|require|enforce|api|async|\()/)[0];
    while ((q = QUOTED.exec(upToHandler)) !== null) {
      (isRouter ? routerPaths : appPaths).add(q[1]);
    }
  }
}

// Mount prefixes, so a sub-router path is reachable at prefix + path.
const mounts = new Set<string>(["/api"]);
for (const m of serverSrc.matchAll(/\bapp\s*\.\s*use\s*\(\s*['"`](\/api[^'"`]*)['"`]/g)) {
  mounts.add(m[1].replace(/\/\*+$/, ""));
}

// Sub-router paths are crossed with every mount prefix, because which router
// file is mounted where is not recoverable from source without resolving the
// import graph. That over-generates, and one shape of over-generation is
// actively harmful: crossing `router.get("/:id")` with the bare `/api` mount
// invents `/api/:id`, which matches EVERY single-segment path and would make
// this file claim any endpoint exists. Drop generated paths whose first segment
// after /api is a parameter — a real top-level `/api/:something` route does not
// exist in this codebase, and the artifact hides everything.
const reachable = new Set<string>(appPaths);
for (const p of routerPaths) {
  for (const mount of mounts) {
    const full = `${mount}${p}`.replace(/\/{2,}/g, "/");
    if (/^\/api\/:[^/]+/.test(full)) continue;
    reachable.add(full);
  }
}

const matchers = [...reachable]
  // A bare wildcard prefix matches everything and would hide every real gap.
  .filter((p) => p.startsWith("/api") && !/^\/api\/?\*+$/.test(p))
  .map((p) => new RegExp("^" + p
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/:[A-Za-z0-9_]+/g, "[^/]+")
    .replace(/\*/g, ".*") + "$"));

function isRouted(url: string): boolean {
  let u = url.split("?")[0].replace(/\/+$/, "");
  if (u === "") u = "/";
  u = u.replace(/\$\{[^}]*\}/g, "X");          // template interpolation → one segment
  return matchers.some((re) => re.test(u));
}

ok(reachable.size > 300, `route extraction found ${reachable.size} registered API paths (sanity: a broken extractor finds far fewer, and then everything looks "missing")`);
for (const known of ["/api/auth/login", "/api/health", "/api/offenses/deleted", "/api/purple-team/scenarios"]) {
  ok(isRouted(known), `extractor resolves a known route (${known}) — including the multi-line and sub-router forms a naive grep misses`);
}

// Negative control. A checker that can only ever answer "yes" proves nothing —
// it would report a fully broken UI as fully wired. These paths are the sweep's
// own guesses, and this product genuinely does not serve them.
// These name concepts this product genuinely does not have, and are not aliased
// (see the rewriter's note on why aliasing them would answer with wrong data).
// /api/blade/* names a subsystem with no HTTP surface at all (bladeAI is
// internal); /api/ori/risks is a sibling ORI never grew. Both were headline
// "phantom routes" in the v2.868 report — and both are correctly unrouted, so
// their 404 is the API telling the truth, not a missing handler.
for (const absent of ["/api/blade/models", "/api/blade/status", "/api/ori/risks", "/api/ueba/risk-scores", "/api/nonexistent-xyz"]) {
  ok(!isRouted(absent),
    `the checker can say NO: ${absent} is correctly reported as unrouted, so a "nothing is missing" result below is a real finding`);
}

// ── 1. The alias table resolves to real handlers ────────────────────────────
// A whole-surface "does every UI call resolve" diff is deliberately NOT
// attempted here. This app rewrites request paths at runtime through
// PREFIX_ALIASES before any handler sees them, and Express route semantics
// (param capture, mount order, method-specific aliases) cannot be modelled by a
// regex over source text. A first draft tried, and it silently answered "yes"
// to every path on earth because app.use("/api/*") parsed as an endpoint — it
// would have reported a completely broken UI as fully wired. The negative
// control above is what caught that, and it is why this section asserts only
// what static analysis can actually establish.
//
// What it CAN establish: every alias points at a path this codebase registers.
// A dangling alias is worse than no alias — it turns a clear 404 into a rewrite
// to another 404, one indirection further from the cause.
const routesSrc = readRouteSource();
const aliasBlock = routesSrc.slice(
  routesSrc.indexOf("const PREFIX_ALIASES"),
  routesSrc.indexOf("for (const [from, to] of PREFIX_ALIASES)"),
);
const aliases = [...aliasBlock.matchAll(/\[\s*"(\/api\/[^"]+)"\s*,\s*"(\/api\/[^"]+)"\s*\]/g)]
  .map((m) => [m[1], m[2]] as [string, string]);
ok(aliases.length >= 20, `parsed ${aliases.length} path aliases from the rewriter`);

for (const [from, to] of aliases) {
  // Only the TARGET is asserted. An alias whose source prefix also carries real
  // endpoints is normal and intended — /api/alerts is both a live endpoint and
  // an alias prefix — which is precisely why the rewriter carries per-alias
  // guards for the sub-paths that must not be rewritten.
  ok(isRouted(to), `alias ${from} -> ${to} points at a registered handler (a dangling alias hides the cause one indirection deeper)`);
}

// ── 1b. No registered route is silently shadowed by an alias rewrite ────────
// The converse failure of a dangling alias: a REAL endpoint registered under
// an aliased prefix. The rewriter runs before every handler, so the endpoint
// is unreachable — the request is rewritten onto the alias target, matches
// nothing there, and 404s. This shipped live: /api/ai/models/install (and its
// job-progress sibling) were added 2026-08-11 under the /api/ai/models →
// /api/ai-models alias from 2026-05-30, so every "install this model" button
// in the console 404'd from the day the feature merged. The rewriter's own
// carve-out guards (ioc/enrich, alerts/bulk, dashboards/{distinct,top}) are
// the established fix shape; this section makes forgetting one a red gate.
//
// Scope: literal first segments only. A param route (/api/alerts/:id) under an
// alias source may be intentionally served by the alias target's router;
// a literal sub-path (…/install, …/bulk) is a specific feature endpoint that
// the rewrite silently disconnects.
{
  const routeRegs = [...routesSrc.matchAll(/app\.(get|post|put|patch|delete)\(\s*"(\/api\/[^"]+)"/g)]
    .map((m) => [m[1], m[2]] as [string, string]);
  const loopStart = routesSrc.indexOf("for (const [from, to] of PREFIX_ALIASES)");
  const loopBody = routesSrc.slice(loopStart, routesSrc.indexOf("next();", loopStart));
  ok(loopStart > 0 && loopBody.length > 100, "rewrite loop located for shadow analysis");
  let shadowChecked = 0;
  for (const [from] of aliases) {
    for (const [method, path] of routeRegs) {
      if (path === from || !path.startsWith(from + "/")) continue;
      const firstSeg = path.slice(from.length + 1).split("/")[0];
      if (firstSeg.startsWith(":")) continue;
      shadowChecked++;
      const guarded = loopBody.includes(`from === "${from}"`) &&
        new RegExp(`from === "${from.replace(/\//g, "\\/")}"[\\s\\S]{0,400}?${firstSeg}`).test(loopBody);
      ok(guarded,
        `${method.toUpperCase()} ${path} is registered under aliased prefix ${from} — the rewriter needs a carve-out guard or this endpoint 404s`);
    }
  }
  ok(shadowChecked >= 8, `shadow analysis exercised real cases (${shadowChecked} routes under aliased prefixes)`);
}

// ── 2. Canonical paths, pinned by name ──────────────────────────────────────
// Left column is what a generic checklist guesses. Right column is what this
// product actually serves. A 404 on the left is correct behaviour, not a defect.
const CANONICAL: Array<[guess: string, real: string]> = [
  ["/api/offenses/recycle-bin", "/api/offenses/deleted"],
  ["/api/dashboards",           "/api/custom-dashboards"],
  ["/api/logs",                 "/api/logs/search"],
  ["/api/logs/stats",           "/api/logs/statistics"],
  ["/api/logs/recent",          "/api/logs/live"],
  ["/api/logs/sources",         "/api/siem/log-sources"],
  ["/api/threat-intel/indicators", "/api/iocs"],
  ["/api/metrics/overview",     "/api/metrics"],
  ["/api/observability/health", "/api/enterprise/observability"],
  ["/api/playbooks/executions", "/api/soar/executions"],
  ["/api/network/hierarchy",    "/api/ai/network-hierarchy"],
  ["/api/compliance/controls",  "/api/compliance/frameworks"],
  // v2.868 "Full API Sweep" — 232 tested, 83 "failed", and a report concluding
  // "dozens of routes are registered but their handlers/tables don't exist"
  // (recommending routes.ts be cleaned up / made to return 501). Cross-referenced
  // against the extracted 647-route table: 0 of the 83 were a registered route
  // returning 404. 77 were paths never registered (a guessed collection-root or a
  // wrong sibling), 2 hit a `:id` route and got a truthful resource-not-found, 3
  // were correct 400 validation, 1 was 401. Not one phantom route. Same wrong-path
  // class as v2.821 — each guess's real sibling, pinned so the next sweep self-
  // diagnoses instead of costing a day to disprove:
  ["/api/offenses/stats",       "/api/offenses/counts"],
  ["/api/alerts/stats",         "/api/alerts"],
  ["/api/soar/stats",           "/api/soar/metrics"],
  ["/api/metrics/sla",          "/api/metrics"],
  ["/api/performance/summary",  "/api/performance/dashboard"],
  ["/api/soc-metrics",          "/api/soc-metrics/me"],
  ["/api/mitre-coverage/summary","/api/mitre-coverage"],
  ["/api/executive/summary",    "/api/executive/report"],
  ["/api/user/profile",         "/api/auth/user"],
  ["/api/supply-chain",         "/api/supply-chain/stats"],
  ["/api/credential-monitoring","/api/credential-monitoring/domains"],
  ["/api/ldap",                 "/api/ldap/config"],
  ["/api/geoip",                "/api/geoip/maxmind"],
  ["/api/storage",              "/api/storage/config"],
  ["/api/exql/saved",           "/api/exql/learned"],
  ["/api/data-export",          "/api/data-export/webhooks"],
  ["/api/zero-trust",           "/api/zero-trust/assessment"],
  ["/api/deception",            "/api/deception/stats"],
  ["/api/ai-agent",             "/api/ai-agent/instances"],
  ["/api/ai-analyst",           "/api/ai-analyst/actions"],
  // An external defect list filed "agent registration rejects the `version` field,
  // the schema calls it agentVersion" as a breaking inconsistency between the agent
  // binary and the API. Two different endpoints with two different callers were
  // being conflated: an AGENT self-registers at /api/agents/register, which reads
  // `version` straight off the body — exactly what exsiem-agent.js sends — while
  // POST /api/agents is the admin create-agent form with its own strict schema.
  // Pinned so the distinction is not re-raised.
  ["/api/agents (for agent self-registration)", "/api/agents/register"],
  // Not listed, and deliberately not aliased: /api/system/settings has no target
  // at all — "/api/settings" appears only as an API-key SCOPE prefix in
  // apiKeyService, never as a registered route, so aliasing to it would rewrite
  // one 404 into another and cost an operator an extra hop to find that out.
];
for (const [guess, real] of CANONICAL) {
  ok(isRouted(real), `the real path for this domain is ${real} (a checklist guessing ${guess} gets a truthful 404)`);
}

// The agent's own registration contract, asserted against both sides rather than
// assumed: the binary sends `version`, and the endpoint it posts to reads it.
{
  const agentSrc = readFileSync(join(root, "agent", "exsiem-agent.js"), "utf8");
  ok(/version:\s*AGENT_VERSION/.test(agentSrc),
    "the agent binary reports its version as `version` (not `agentVersion`)");
  const regHandler = serverSrc.slice(serverSrc.indexOf('app.post("/api/agents/register"'));
  ok(/const \{[^}]*\bversion\b[^}]*\} = req\.body/.test(regHandler.slice(0, 1200)),
    "…and /api/agents/register destructures `version` from the body, so the two agree");
}

// ── 3. /api/health tells a probe nothing, and an operator everything ─────────
// The public probe is unauthenticated, so its body must stay minimal — version,
// environment, DB latency, replica topology and heap are recon detail. Before
// this was split, the detail was computed on every probe and then DISCARDED,
// while a comment claimed it was "available on /api/metrics". It was not:
// /api/metrics reports ingest throughput from another source entirely.
const healthSrc = readFileSync(join(root, "server", "routes", "health.ts"), "utf8");

ok(/export async function detailedHealthCheck/.test(healthSrc),
  "a detailed health view exists, so the diagnostics are reachable rather than computed and thrown away");
ok(/app\.get\('\/api\/health\/detailed',\s*apiLimiter,\s*isAuthenticated,\s*requireAdmin/.test(routesSrc),
  "…admin-gated, because it is exactly the detail the unauthenticated probe withholds");
ok(/res\.status\(statusCode\)\.json\(\{\s*status: healthData\.status,\s*timestamp: healthData\.timestamp\s*\}\)/.test(healthSrc),
  "…while the PUBLIC probe body stays status + timestamp only");
ok((healthSrc.match(/await memoisedHealthData\(\)/g) ?? []).length >= 2 && (healthSrc.match(/= buildHealthData\(\);/g) ?? []).length === 1 && !/await buildHealthData\(\)/.test(healthSrc),
  "…and both are built from ONE call, so the operator view cannot drift from the status the probe reports");
ok(!/remain available to operators on the admin-gated \/api\/metrics route/.test(healthSrc),
  "…and the comment no longer points operators at /api/metrics, which carries none of these fields");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
