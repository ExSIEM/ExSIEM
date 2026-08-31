/**
 * DEF-81-001 — platform-scope telemetry must not reach a tenant user.
 *
 * v81 reported five routes returning process-, host- and cluster-wide counters
 * to an ordinary analyst. Gating those five would have repeated the v80 mistake:
 * there, the report named `/stats/pipeline` and `/stats/engines` had the
 * identical hole one route over. So the check here is not a list of five paths.
 *
 * Section C enumerates, FROM SOURCE, every route handler that reads a
 * platform-scope value — `getPipelineStats()`, `batchLogWriter.getStats()`,
 * `getClusterStats()`, `getFileTailerStats()`, `os.cpus/freemem/totalmem/loadavg`,
 * `process.memoryUsage/uptime` — and requires each one to do exactly one of:
 *
 *   (a) carry `requireAdmin`/`requireSuperAdmin` in its middleware chain, or
 *   (b) route its response through `redactPlatformTelemetry(...)`, or gate the
 *       platform fields on `canViewPlatformTelemetry(...)`.
 *
 * A route doing neither fails the gate. That is the property that survives a
 * ninth endpoint being added by someone who never read this file — which is the
 * only kind of protection worth having here, since the v80 and v81 reports found
 * the same defect twice on routes nobody had thought to look at.
 *
 * Sections A and B are behavioural: they execute the real helper.
 *
 * Run: npx tsx tests/platform-telemetry-scope.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { execSync } from "child_process";
import {
  canViewPlatformTelemetry,
  telemetryScopeFor,
  redactPlatformTelemetry,
  PLATFORM_TELEMETRY_SOURCES,
} from "../server/platformTelemetryScope";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0;
const failures: string[] = [];
const ok = (cond: boolean, msg: string) => {
  if (cond) pass++;
  else failures.push(msg);
};

const reqAs = (role: string | undefined) => ({ user: role ? { role } : undefined }) as any;

// ───────────────────────────── A. the predicate ─────────────────────────────
// Fail-safe: anything that is not explicitly admin/superadmin is not a platform
// viewer. An absent role must never read as privileged.
for (const role of ["admin", "superadmin"]) {
  ok(canViewPlatformTelemetry(reqAs(role)) === true, `A: ${role} should see platform telemetry`);
  ok(telemetryScopeFor(reqAs(role)) === "platform", `A: ${role} scope should be "platform"`);
}
for (const role of ["viewer", "analyst", "content_developer", "", "ADMIN", "Superadmin", undefined]) {
  ok(
    canViewPlatformTelemetry(reqAs(role as any)) === false,
    `A: role ${JSON.stringify(role)} must NOT see platform telemetry`,
  );
  ok(
    telemetryScopeFor(reqAs(role as any)) === "tenant",
    `A: role ${JSON.stringify(role)} scope should be "tenant"`,
  );
}
// A request with no user at all (defence in depth behind isAuthenticated).
ok(canViewPlatformTelemetry({} as any) === false, "A: request with no user is not a platform viewer");

// ─────────────────────────── B. the redaction ───────────────────────────────
const payload = {
  openAlerts: 7,                       // tenant-derived — always survives
  eps: 1234,                           // platform
  cpuCount: 64,                        // platform
  pipeline: { logsProcessed: 999 },    // platform
};

const asAdmin = redactPlatformTelemetry(reqAs("admin"), payload, ["eps", "cpuCount", "pipeline"]);
ok(asAdmin.eps === 1234, "B: admin keeps eps");
ok(asAdmin.cpuCount === 64, "B: admin keeps cpuCount");
ok((asAdmin as any).pipeline?.logsProcessed === 999, "B: admin keeps pipeline");
ok(asAdmin.openAlerts === 7, "B: admin keeps tenant field");
ok(asAdmin.telemetryScope === "platform", "B: admin response is stamped platform");

const asAnalyst = redactPlatformTelemetry(reqAs("analyst"), payload, ["eps", "cpuCount", "pipeline"]);
ok(asAnalyst.openAlerts === 7, "B: analyst KEEPS the tenant-derived field");
ok(asAnalyst.telemetryScope === "tenant", "B: analyst response is stamped tenant");

// The heart of it: absent, not zero. A 0 would be a measurement the server never
// made, and every consumer in this repo coerces undefined→0 on render, which is
// why the marker exists at all.
for (const k of ["eps", "cpuCount", "pipeline"]) {
  ok(!(k in asAnalyst), `B: "${k}" must be ABSENT for an analyst, not zeroed`);
  ok((asAnalyst as any)[k] === undefined, `B: "${k}" must not be present with any value`);
}
ok(
  JSON.parse(JSON.stringify(asAnalyst)).eps === undefined,
  "B: eps must not survive JSON serialisation to the client",
);

// The caller's object is not mutated — the same payload is reused per request in
// several handlers, and a redaction that mutated it would leak across callers in
// the opposite direction (an admin served after an analyst losing their fields).
ok(payload.eps === 1234, "B: redaction must not mutate the caller's payload");

// ──────────────────── C. every platform-telemetry route ─────────────────────
// Built from the POLICY MODULE's list, not from a copy kept here. v82 found six
// open /api/performance/* routes precisely because this test carried its own
// hand-written getter list and PerformanceMonitor was not on it — the gate was
// green while the routes were open. One list, owned where the policy lives.
const esc = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const PLATFORM_READ = new RegExp(PLATFORM_TELEMETRY_SOURCES.map(esc).join("|"));
ok(
  PLATFORM_TELEMETRY_SOURCES.includes("PerformanceMonitor."),
  "C: PerformanceMonitor must be a listed platform source (v82-auth-001)",
);
ok(
  PLATFORM_TELEMETRY_SOURCES.length >= 12,
  `C: platform-source list looks truncated (${PLATFORM_TELEMETRY_SOURCES.length})`,
);
// A route path is a string starting "/" or an array of them. `app.get("env")`
// is Express's SETTINGS getter, not a route, and must not be enumerated.
const ROUTE_DECL = /(?:app|router|r)\.(?:get|post)\(\s*(\[\s*["'`]\/[^\]]*\]|["'`]\/[^"'`]*["'`])/;

// Candidate files also come from the same list, so a source added to the policy
// module widens BOTH the file sweep and the per-route match.
const files = execSync(
  `grep -rlF ${PLATFORM_TELEMETRY_SOURCES.map((x) => `-e ${JSON.stringify(x)}`).join(" ")} server --include=*.ts`,
  { cwd: ROOT, encoding: "utf8" },
)
  .trim()
  .split("\n")
  .filter(Boolean);

ok(files.length > 0, "C: found at least one server file reading platform telemetry");

/**
 * Strip comments before matching. The scan looks for platform-source CALLS, and
 * a comment that merely NAMES one is prose, not a read: annotating
 * `/api/ai/stats` with "`live` is aiLoadBalancer.getStats()" made the unrelated
 * route above it — `/api/ai-cache-stats`, which is tenant-filtered on
 * aiQueryCache.tenantId — fail the gate. A gate that fires on documentation
 * teaches people to delete the documentation.
 */
const stripComments = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/\/\/[^\n]*/g, " ");

type Found = { file: string; line: number; path: string; guarded: boolean; how: string };
const found: Found[] = [];

for (const rel of files) {
  const lines = readFileSync(join(ROOT, rel), "utf8").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const decl = lines[i].match(ROUTE_DECL);
    if (!decl) continue;

    // Handler body = from the declaration to the next route declaration.
    let body = lines[i];
    for (let j = i + 1; j < lines.length; j++) {
      if (ROUTE_DECL.test(lines[j])) break;
      body += "\n" + lines[j];
    }
    const code = stripComments(body);
    if (!PLATFORM_READ.test(code)) continue;

    // The middleware chain is everything before the handler body begins. Slice at
    // the FIRST "=>": every middleware name sits ahead of it, and nothing in the
    // handler can then be mistaken for a guard. (Matching an arrow-function
    // pattern instead lands on `router.get(` and truncates the chain to nothing,
    // which reported every correctly-gated route as ungated.)
    const arrow = code.indexOf("=>");
    const chain = arrow > 0 ? code.slice(0, arrow) : code.slice(0, 400);

    // A comment saying "this is admin-gated" must never satisfy the gate either.
    const adminGated = /requireAdmin|requireSuperAdmin|adminMw/.test(chain);
    const redacts =
      /redactPlatformTelemetry\s*\(/.test(code) || /canViewPlatformTelemetry\s*\(/.test(code);

    found.push({
      file: rel,
      line: i + 1,
      path: decl[1].slice(0, 60),
      guarded: adminGated || redacts,
      how: adminGated ? "requireAdmin" : redacts ? "redacted" : "NONE",
    });
  }
}

ok(found.length >= 12, `C: expected to enumerate >=12 platform-telemetry routes, saw ${found.length}`);

// EVERY enumerated route must be guarded — this is the class check, and the one
// that catches a route added by someone who never read this file.
for (const f of found) {
  ok(
    f.guarded,
    `C: ${f.file}:${f.line} ${f.path} reads platform telemetry with NO admin gate and NO redaction`,
  );
}

// Every exit that can carry telemetry must apply the policy — either by going
// through a scope helper or by stamping `telemetryScope` on the payload. Two
// spellings are accepted because two handlers redact NESTED fields by
// conditional spread rather than a top-level key list.
//
// Exempt: exits whose payload is a bare literal (`res.json([])`, `{message}`,
// `{error}`) — the failure paths, which carry no counters. Everything else must
// be scoped. This is what `/api/siem/metrics/realtime` failed: its cache-HIT
// path returned early with live platform EPS while only the cache-miss path was
// scoped, so the structural check passed and a live probe caught it.
const LITERAL_ERROR_EXIT = /^res\.json\(\s*(?:\[\s*\]|\{\s*(?:message|error)\s*:)/;
for (const f of found.filter((x) => x.how === "redacted")) {
  const lines = readFileSync(join(ROOT, f.file), "utf8").split("\n");
  let body = lines[f.line - 1];
  for (let j = f.line; j < lines.length; j++) {
    if (ROUTE_DECL.test(lines[j])) break;
    body += "\n" + lines[j];
  }

  let exits = 0;
  let scoped = 0;
  for (const m of body.matchAll(/\bres\.json\(/g)) {
    const tail = body.slice(m.index!);
    if (LITERAL_ERROR_EXIT.test(tail)) continue;   // failure path, no telemetry
    exits++;
    // Window generous enough to span a large payload literal (the summary
    // handler's `cards` array alone runs past a thousand characters).
    const window = tail.slice(0, 4000);
    if (
      /^res\.json\(\s*(?:redactPlatformTelemetry|realtimeForViewer)\s*\(/.test(window) ||
      /telemetryScope/.test(window)
    ) {
      scoped++;
    }
  }
  ok(
    exits > 0 && scoped === exits,
    `C: ${f.file}:${f.line} ${f.path} has ${exits} telemetry-bearing res.json() exit(s) but ` +
      `${scoped} apply the telemetry scope — an unscoped exit leaks platform fields`,
  );
}

// The eight routes DEF-81-001 actually covers must each still be present in the
// enumeration and guarded — so deleting the scan's inputs cannot vacuously pass.
const MUST_BE_GUARDED = [
  "/dashboard/live-stats",
  "/api/system-status",
  "/metrics/sources",
  "/system/performance",
  "/file-watch-stats",
  "/storage/stats",
  "/metrics/performance",
  "/dashboard/summary",
];
for (const p of MUST_BE_GUARDED) {
  const hit = found.find((f) => f.path.includes(p));
  ok(!!hit, `C: route ${p} must appear in the platform-telemetry enumeration`);
  if (hit) ok(hit.guarded, `C: route ${p} must be admin-gated or redacted (is: ${hit.how})`);
}

// ── v83: the host profile, and the widget that hammered an admin-only stream ──
// getHardwareProfile() is deliberately not a blanket source (see the policy
// module): /api/ai/harness/metrics reads it for a health verdict and never
// returns it. The two routes that DO return it are asserted by name.
const harness = stripComments(readFileSync(join(ROOT, "server/aiHarnessRoutes.ts"), "utf8"));
for (const route of ["/hardware", "/config"]) {
  const m = harness.match(new RegExp(`router\\.get\\(\\s*["'\`]${route}["'\`]([^)]*)\\)`));
  ok(!!m, `C: aiHarnessRoutes ${route} route found`);
  ok(
    !!m && /adminMw|requireAdmin/.test(m[1]),
    `C: ${route} returns the host profile (hostname, OS, CPU, GPU) and must be admin-gated (v83)`,
  );
}
ok(
  /const mw = \[apiLimiter, isAuthenticated, enforceTenantIsolation\]/.test(harness),
  "C: aiHarnessRoutes still distinguishes mw from adminMw",
);

// exsiem-v83-002: the sidebar widget opened an EventSource to an admin-only
// stream for EVERY role and retried forever on the 403. The gate is on the
// component, not its three call sites, so a fourth mount inherits it.
const eps = readFileSync(join(ROOT, "client/src/components/LiveEpsWidget.tsx"), "utf8");
ok(/useAuth/.test(eps), "C: LiveEpsWidget reads the authenticated user's role");
ok(/mayStream/.test(eps), "C: LiveEpsWidget computes whether it may open the stream");
ok(
  /if \(!mayStream\) return;/.test(eps),
  "C: LiveEpsWidget must not open the EventSource without the role (v83-002)",
);
ok(
  eps.indexOf("if (!mayStream) return;") < eps.indexOf("new EventSource"),
  "C: the role check must run BEFORE the EventSource is constructed",
);
ok(
  /\[compact, mayStream\]/.test(eps),
  "C: the effect must re-run when the role resolves, or a real admin never connects",
);

// The policy module must not have been reduced to a pass-through.
const helperSrc = readFileSync(join(ROOT, "server/platformTelemetryScope.ts"), "utf8");
ok(
  /delete out\[k\]/.test(helperSrc),
  "C: redactPlatformTelemetry must DELETE platform keys (not null/zero them)",
);
ok(
  !/=\s*0\s*;/.test(helperSrc.split("redactPlatformTelemetry")[1] ?? ""),
  "C: redaction must never assign 0 to a withheld field",
);

// The client must render withheld counters as an explicit state, not as zeros —
// `num()` in ProcessingPipeline coerces undefined→0, which is precisely the
// false-health-signal this whole change exists to avoid.
const pipelineTsx = join(ROOT, "client/src/components/ProcessingPipeline.tsx");
ok(existsSync(pipelineTsx), "C: ProcessingPipeline.tsx exists");
const tsx = readFileSync(pipelineTsx, "utf8");
ok(/telemetryScope/.test(tsx), "C: ProcessingPipeline reads telemetryScope");
ok(
  /pipeline-platform-scope-required/.test(tsx),
  "C: ProcessingPipeline renders an explicit admin-required state",
);
const dash = readFileSync(join(ROOT, "client/src/pages/dashboard.tsx"), "utf8");
ok(
  /ingestionWithheld/.test(dash),
  "C: dashboard.tsx must not render a green 'Ingest Queue: Empty' from a withheld field",
);

// ───────────────────────────────── report ───────────────────────────────────
console.log(`\nplatform-telemetry-scope: ${pass} passed, ${failures.length} failed`);
if (found.length) {
  console.log("\nenumerated platform-telemetry routes:");
  for (const f of found.sort((a, b) => a.file.localeCompare(b.file))) {
    console.log(`  ${f.guarded ? "✓" : "✗"} ${f.how.padEnd(13)} ${f.file}:${f.line} ${f.path}`);
  }
}
if (failures.length) {
  console.log("\nFAILURES:");
  failures.forEach((f) => console.log("  ✗ " + f));
  process.exit(1);
}
