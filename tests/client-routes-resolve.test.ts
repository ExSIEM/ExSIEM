/**
 * Every API path the frontend (and the endpoint agent) calls actually exists.
 *
 * The fleet dashboard shipped broken because its data plane referenced
 * endpoints that never existed or could never answer the caller's credential
 * (see tests/fleet-node-stats-poll.test.ts). A follow-up sweep for the same
 * class found a second case: POST /api/custom-dashboards/:id/ai-regenerate was
 * wired to the legacy rule-based aiDashboardService, which persisted nothing
 * while the response and audit log claimed a regeneration — and whose widget
 * specs carried dataSource values (alerts, security_logs, offenses, network,
 * ueba, compliance, security_audit_events) that no /api/dashboard-data/<source>
 * route serves, with widget types (stat/chart/table/pie) the client renderer
 * does not handle.
 *
 * This gate makes the sweep permanent:
 *
 * 1. GENERIC RESOLUTION. Every /api/... literal that client/src or agent/ code
 *    references resolves to a route registered in the server source
 *    (scripts/routeSourceScan.ts — the same ground truth the docs generator and
 *    the read-scope gate use), directly or through the URL-rewriter alias map
 *    in routes.ts. Template ${...} segments match any one path segment.
 *
 * 2. DASHBOARD DATA SOURCES. /api/dashboard-data/:source is fetched with
 *    widget.dataSource interpolated, which the generic pass cannot check. So:
 *    every dataSource literal the widget library assigns, and every value
 *    dataSourceForWidget() can return, must be a registered
 *    /api/dashboard-data/<source> route.
 *
 * 3. INVESTIGATE SEGMENTS. /api/investigate/${triggerType}/${id} interpolates a
 *    typed union — the union's members must equal the literal segments the
 *    server registers.
 *
 * 4. AI-REGENERATE IS REAL. The regenerate route uses the same generator as
 *    create/preview (generateDashboardFromPrompt) and actually persists:
 *    replaces the dashboard's widgets and updates the row. routes.ts no longer
 *    calls the legacy service, and the refinement branch does not fabricate a
 *    token count for inference that never ran.
 *
 * Run: npx tsx tests/client-routes-resolve.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { scanSource } from "../scripts/routeSourceScan";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

// ── Route inventory + alias map ───────────────────────────────────────────────
const routes = scanSource();
const routePaths = new Set(routes.map((r) => r.path));
const patterns = [...routePaths].map((p) => ({
  p,
  re: new RegExp("^" + p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/:[A-Za-z0-9_]+/g, "[^/]+") + "/?$"),
}));
const routesSrc = readRouteSource();
const aliases: Array<[string, string]> = [];
for (const m of routesSrc.matchAll(/\["(\/api\/[^"]*)",\s*"(\/api\/[^"]*)"\]/g)) aliases.push([m[1], m[2]]);

function candidates(path: string): string[] {
  const out = [path];
  for (const [from, to] of aliases) {
    if (path === from || path.startsWith(from + "/")) out.push(to + path.substring(from.length));
  }
  return out;
}
function resolves(path: string): boolean {
  return candidates(path).some((c) => patterns.some((x) => x.re.test(c)));
}

// Interpolated paths this gate checks PRECISELY in sections 2–3 instead of
// waving through with a wildcard. Add here only with a matching precise check.
const PRECISELY_CHECKED = new Set([
  "/api/dashboard-data/:p", // section 2
  "/api/investigate/:p/:p", // section 3
]);

// ── 1. Generic resolution ─────────────────────────────────────────────────────
console.log("\n=== every client/agent /api reference resolves to a registered route ===");
ok(routePaths.size > 500, `route inventory scanned (${routePaths.size} /api routes)`);
ok(aliases.length > 20, `alias map extracted from routes.ts (${aliases.length} aliases)`);

function walk(dir: string, exts: string[], out: string[] = []): string[] {
  for (const e of readdirSync(join(ROOT, dir))) {
    const p = join(dir, e);
    const s = statSync(join(ROOT, p));
    if (s.isDirectory()) { if (e !== "node_modules") walk(p, exts, out); }
    else if (exts.some((x) => e.endsWith(x))) out.push(p);
  }
  return out;
}
function normalize(raw: string): string {
  const p = raw.replace(/\$\{[^}]*\}/g, ":p").split("?")[0].split("#")[0];
  return p.replace(/\/+$/, "") || p;
}

const unresolved = new Map<string, string[]>();
let refCount = 0;
// The agent console (agent/exsiem-console.js) is a server of its own, on the
// endpoint's loopback address: its page and its CLI call ITS routes, not
// ExSIEM's. Exempt exactly the routes its router serves (p === "/api/..."),
// in that file only, so a path it calls but does not serve still fails here.
const CONSOLE_FILE = join("agent", "exsiem-console.js");
const consoleSrc = read(CONSOLE_FILE);
const consoleRoutes = new Set([...consoleSrc.matchAll(/\bp === "(\/api\/[a-z-]+)"/g)].map((m) => m[1]));
const consoleActionPrefix = /p\.startsWith\("\/api\/action\/"\)|\/\^\\\/api\\\/action\\\//.test(consoleSrc);
ok(consoleRoutes.size >= 4 && consoleActionPrefix, `the agent console's own routes are read from its router (${[...consoleRoutes].join(", ")}${consoleActionPrefix ? ", /api/action/:id" : ""})`);
for (const f of [...walk("client/src", [".ts", ".tsx"]), ...walk("agent", [".js", ".ts"])]) {
  const lines = read(f).split("\n");
  lines.forEach((line, i) => {
    const trimmed = line.trim();
    if (/^(\/\/|\/?\*)/.test(trimmed)) return; // comments
    // prefix predicates and display strings, not fetches
    if (/pathPrefix|startsWith|\.includes\(/.test(line)) return;
    const found: string[] = [];
    for (const m of line.matchAll(/(["'`])(\/api\/[^"'`\s]*)\1/g)) found.push(m[2]);
    for (const raw of found) {
      if (raw === "/api/" || raw === "/api") continue;
      refCount++;
      const norm = normalize(raw);
      if (PRECISELY_CHECKED.has(norm)) continue;
      if (f === CONSOLE_FILE && (consoleRoutes.has(norm) || (consoleActionPrefix && (norm === "/api/action" || norm === "/api/action/:p")))) continue;
      if (resolves(norm)) continue;
      // default queryFn joins extra queryKey elements into path segments
      if (/queryKey:\s*\[/.test(trimmed) && (resolves(norm + "/:p") || resolves(norm + "/:p/:p"))) continue;
      if (!unresolved.has(norm)) unresolved.set(norm, []);
      unresolved.get(norm)!.push(`${f}:${i + 1}`);
    }
  });
}
ok(refCount > 1000, `client/agent /api references extracted (${refCount})`);
ok(unresolved.size === 0,
  `no client/agent reference targets an unregistered route${unresolved.size ? " — PHANTOM: " + [...unresolved.entries()].map(([p, w]) => `${p} (${w[0]})`).join("; ") : ""}`);

// ── 2. dashboard-data sources ─────────────────────────────────────────────────
console.log("\n=== every widget dataSource has a /api/dashboard-data route ===");
const registeredSources = new Set(
  [...routePaths]
    .map((p) => /^\/api\/dashboard-data\/([a-z0-9-]+)$/.exec(p)?.[1])
    .filter(Boolean) as string[],
);
ok(registeredSources.size >= 3,
  `registered dashboard-data sources: ${[...registeredSources].sort().join(", ")}`);

// (a) literals the widget library assigns
const clientSources = new Set<string>();
for (const f of walk("client/src", [".ts", ".tsx"])) {
  for (const m of read(f).matchAll(/dataSource:\s*['"]([a-z0-9_-]+)['"]/g)) clientSources.add(m[1]);
}
for (const s of [...clientSources].sort()) {
  // roi-dashboard uses dataSource as a citation string on cost models, not a
  // widget fetch — only values that look like widget sources are in scope.
  if (!/^[a-z0-9-]+$/.test(s)) continue;
  ok(registeredSources.has(s), `client widget dataSource "${s}" is served by /api/dashboard-data/${s}`);
}
// (b) everything dataSourceForWidget can return
const dsfw = routesSrc.slice(routesSrc.indexOf("function dataSourceForWidget"), routesSrc.indexOf("app.post(\"/api/custom-dashboards\""));
const dsfwReturns = new Set([...dsfw.matchAll(/return "([a-z0-9-]+)"/g)].map((m) => m[1]));
ok(dsfwReturns.size >= 2, `dataSourceForWidget returns: ${[...dsfwReturns].sort().join(", ")}`);
for (const s of [...dsfwReturns].sort()) {
  ok(registeredSources.has(s), `dataSourceForWidget's "${s}" is served by /api/dashboard-data/${s}`);
}

// ── 3. investigate trigger segments ───────────────────────────────────────────
console.log("\n=== the investigate panel's typed segments match registered routes ===");
const panel = read("client/src/components/InvestigationPanel.tsx");
const union = /triggerType:\s*((?:"[a-z]+"\s*\|\s*)*"[a-z]+")/.exec(panel)?.[1] ?? "";
const triggerTypes = [...union.matchAll(/"([a-z]+)"/g)].map((m) => m[1]);
ok(triggerTypes.length >= 2, `triggerType union extracted: ${triggerTypes.join(", ")}`);
for (const t of triggerTypes) {
  ok([...routePaths].some((p) => p.startsWith(`/api/investigate/${t}/`)),
    `POST /api/investigate/${t}/:id is registered`);
}

// ── 4. ai-regenerate actually regenerates ─────────────────────────────────────
console.log("\n=== ai-regenerate uses the real generator and persists ===");
const regenAt = routesSrc.indexOf('"/api/custom-dashboards/:id/ai-regenerate"');
ok(regenAt >= 0, "the ai-regenerate route is registered");
const regenBody = routesSrc.slice(regenAt, routesSrc.indexOf("app.post", regenAt + 100));
ok(/generateDashboardFromPrompt\(/.test(regenBody),
  "ai-regenerate uses generateDashboardFromPrompt — the same generator as create/preview (renderable types, valid dataSources)");
ok(/deleteDashboardWidgets\(id\)/.test(regenBody) && /createDashboardWidget\(/.test(regenBody),
  "ai-regenerate replaces the dashboard's widget rows (it used to persist nothing while claiming success)");
ok(/updateCustomDashboard\(id/.test(regenBody),
  "ai-regenerate updates the dashboard row");
ok(/aiAnalysis\.widgets\.length === 0|!Array\.isArray\(aiAnalysis\.widgets\)/.test(regenBody),
  "an empty generation refuses with 400 instead of wiping the dashboard's widgets");
ok(!/aiDashboardService/.test(regenBody.replace(/\/\/[^\n]*/g, "")),
  "the legacy non-persisting aiDashboardService is out of the route (comments aside)");
ok(!/import \{ aiDashboardService \}/.test(routesSrc),
  "routes.ts no longer imports the legacy service");
ok(!/tokensUsed = Math\.floor\(/.test(routesSrc),
  "no branch fabricates a token count for inference that never ran");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  client-routes-resolve gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ Every referenced endpoint exists — no phantom routes in the client, the agent, or the regenerate path.");
