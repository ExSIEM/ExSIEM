/**
 * The machine-ingest fast lane must skip ONLY what is provably inert.
 *
 * server/index.ts routes token-authenticated ingest paths (HEC, agents,
 * /api/logs/ingest, OTLP) and the health probes around express-session,
 * passport, and compression — a health-only CPU profile put all three among
 * the top per-request middleware costs, and none has any effect on a request
 * that authenticates by token and answers ~60 bytes of JSON. Measured live:
 * health floor 1,062 → 1,774 req/s; single-event PAN-OS ingest 404 → ~583
 * req/s on the same worker.
 *
 * The risk to pin is the skip-list widening onto a path that DOES read the
 * session: /api/siem/logs/ingest is an isAuthenticated (browser-session)
 * route, and the general /api surface carries the whole authenticated app.
 *
 * Run: npx tsx tests/ingest-fast-lane.test.ts
 *
 * Stump Industries, LLC
 */
import { readFileSync } from "fs";
import { join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

const idx = read("server/index.ts");
const listMatch = idx.match(/const FAST_LANE_PREFIXES = \[([\s\S]*?)\];/);
ok(!!listMatch, "FAST_LANE_PREFIXES exists in server/index.ts");
const list = (listMatch?.[1].match(/"([^"]+)"/g) ?? []).map((s) => s.replace(/"/g, ""));

console.log("\n=== the lane covers the token-only ingest surfaces ===");
for (const p of ["/services/collector", "/api/hec", "/api/agents/logs", "/api/logs/ingest", "/api/otlp", "/v1/logs"]) {
  ok(list.includes(p), `${p} rides the fast lane`);
}

console.log("\n=== and ONLY provably token-only paths ===");
{
  ok(!list.includes("/api/siem/logs") && !list.some((p) => p.startsWith("/api/siem")),
    "/api/siem/logs stays OFF the lane — its ingest route is isAuthenticated (browser session)");
  ok(!list.includes("/api") && !list.includes("/"),
    "no catch-all prefix — the authenticated app keeps the full session stack");
  // Every listed prefix must be either a health probe or a path whose handler
  // authenticates by token; nothing under the lane may read the session.
  const allowed = new Set([
    "/services/collector", "/api/hec", "/api/agents/logs", "/api/logs/ingest",
    "/api/otlp", "/api/v1/logs", "/api/v1/metrics", "/api/v1/traces",
    "/v1/logs", "/v1/metrics", "/v1/traces",
    "/health", "/api/health", "/ready", "/api/readiness", "/alive", "/api/liveness",
    // Reviewed 2026-09-17: every /scim/v2 handler authenticates by SCIM bearer
    // token (scimRoutes.ts) and reads neither req.session nor req.user — the
    // only session-backed routes in that file are the /api/scim/tokens admin
    // endpoints, which do NOT share this prefix and keep the full session stack.
    "/scim/",
  ]);
  const strays = list.filter((p) => !allowed.has(p));
  ok(strays.length === 0,
    `no unreviewed prefix has been added to the lane${strays.length ? ` — review: ${strays.join(", ")}` : ""} (widening the lane means proving the new path never reads req.session/req.user)`);
}

console.log("\n=== the three skipped middlewares are exactly session, passport, compression ===");
{
  ok(/skipOnFastLane\(getSession\(\)\)/.test(idx) &&
     /skipOnFastLane\(passport\.initialize\(\)\)/.test(idx) &&
     /skipOnFastLane\(passport\.session\(\)\)/.test(idx),
    "session + passport.initialize + passport.session are lane-skipped");
  ok(/skipOnFastLane\(compression\(/.test(idx), "compression is lane-skipped");
  // The security middlewares must NOT be lane-skipped — the lane is a
  // performance carve-out, not a security one.
  for (const mw of ["securityHeaders", "requestId", "sanitizeBody", "preventPathTraversal", "detectSQLInjection", "licenseGate"]) {
    // asyncMiddleware(licenseGate) is the same global mount — the wrapper only
    // routes a rejected promise to next(err) instead of leaving it floating.
    ok(new RegExp(`app\\.use\\((?:asyncMiddleware\\()?${mw}\\)?\\)`).test(idx) && !new RegExp(`skipOnFastLane\\((?:asyncMiddleware\\()?${mw}`).test(idx),
      `${mw} still runs globally, on the lane too`);
  }
}

console.log("\n=== the session-authenticated ingest route really is session-authenticated ===");
{
  const rt = readRouteSource();
  ok(/app\.post\(\["\/api\/logs\/normalize-auto", "\/api\/siem\/logs\/ingest"\], apiLimiter, isAuthenticated/.test(rt),
    "/api/siem/logs/ingest keeps isAuthenticated — the route the lane must never swallow");
  ok(/app\.post\("\/api\/logs\/ingest", apiLimiter, async/.test(rt),
    "/api/logs/ingest carries no session middleware (token auth via resolveIngestAuth inside)");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
