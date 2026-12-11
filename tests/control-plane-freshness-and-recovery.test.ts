/**
 * Four Build 56 findings that all have the same shape: a screen telling an
 * operator something that was true a moment ago, or never.
 *
 *   • B56-CONFIG-001 / B56-AGENT-001 — deleting an AI model, and enrolling the
 *     first endpoint, both left the page showing the pre-mutation state. Not a
 *     database problem: the row was gone, the agent was there, and a no-store
 *     request proved it. The server marked these reads browser-cacheable
 *     (`private, max-age=300, stale-while-revalidate=900` on /api/ai-models,
 *     `private, max-age=10` on /api/agents/summary), and no amount of React
 *     Query invalidation can evict an HTTP response from the browser's own
 *     cache — the refetch is answered from it. So the page showed a deleted
 *     model under a "Model deleted" toast, and "0 Agents" above the card of the
 *     agent just enrolled.
 *
 *   • B56-OPS-001 — a backup whose worker was killed stayed `status:"running"`
 *     forever. The row is written BEFORE the export starts and the catch that
 *     would mark it failed cannot run when the process dies. The only handling
 *     anywhere was a concurrency gate that ignored rows older than an hour: it
 *     let a NEW backup start while the old one still claimed to be in flight,
 *     spinning on the dashboard, in the one screen that must not lie about
 *     whether recovery is happening.
 *
 *   • B56-AGENT-002 — the fleet page offered "View Activity" for every agent
 *     and reported "the agent will answer on its next poll", while the endpoint
 *     only arms its query worker when `enableLiveQuery` is set — off by
 *     default. The query sat PENDING until it expired.
 *
 * The cache finding is checked as a CLASS, not as two instances: any read the
 * client invalidates after a mutation must not be browser-cacheable. That
 * cross-reference is the gate — it found six more endpoints beyond the two
 * reported.
 *
 * Usage: npx tsx tests/control-plane-freshness-and-recovery.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { readRouteSource } from "./_route-source";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

function walk(dir: string, exts: string[]): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) out.push(...walk(p, exts));
    else if (exts.some((x) => p.endsWith(x))) out.push(p);
  }
  return out;
}

// ── B56-CONFIG-001 / B56-AGENT-001: the cache class ─────────────────────────
console.log("\n=== no read the client invalidates may be answered from the browser cache ===");
{
  // 1. Every /api key the client explicitly invalidates after a mutation.
  //
  // BOTH quote styles. The first version of this matcher required a double
  // quote and therefore read 103 of the 122 keys in the client, reporting clean
  // about the other 19 — among them `/api/siem/log-sources`, which is the exact
  // key the B57 log-source finding (ING-007) turned on. A gate that grades a
  // subset reads identically to one that grades everything; the count assertion
  // below is what makes that visible.
  const invalidated = new Set<string>();
  for (const f of walk(join(ROOT, "client", "src"), [".ts", ".tsx"])) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/invalidateQueries\(\s*\{[^}]{0,200}?queryKey:\s*\[\s*(["'])(\/api\/[^"']+)\1/gs)) {
      invalidated.add(m[2]);
    }
    // The agents page invalidates a whole prefix via a predicate.
    for (const m of src.matchAll(/startsWith\((["'])(\/api\/[^"']+)\1\)/g)) invalidated.add(m[2]);
  }
  ok(invalidated.size > 10, `found ${invalidated.size} query keys the client invalidates after mutations`);
  ok(invalidated.size >= 120,
    `…and the matcher sees single-quoted keys too (${invalidated.size} found; it read 103 of 122 while it required a double quote)`);

  // 2. Every GET route that sets a browser-cacheable directive.
  //
  // `router.get` as well as `app.get`. Routes declared on an Express Router in
  // server/routes/*.ts carry a path RELATIVE to wherever routes.ts mounts them,
  // so `/api/siem/log-sources` is written `router.get("/log-sources", …)` in
  // productionSiem.ts — invisible to a matcher looking for `app.get("/api/…")`.
  // That was the second reason ING-007 shipped: neither half of the
  // cross-reference could see the endpoint it was about.
  //
  // Mounts are resolved from routes.ts rather than hardcoded: an import binds a
  // module path to an identifier, and `app.use('<prefix>', …, <identifier>)`
  // binds that identifier to one or more prefixes.
  const routesSrc = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
  const identToModule = new Map<string, string>();
  for (const m of routesSrc.matchAll(/^import\s+(\w+)\s+from\s+["']\.\/(routes\/[\w-]+)["']/gm)) {
    identToModule.set(m[1], m[2]);
  }
  const modulePrefixes = new Map<string, string[]>();
  for (const m of routesSrc.matchAll(/app\.use\(\s*(["'])(\/api[^"']*)\1\s*,\s*([^)]*)\)/g)) {
    const prefix = m[2];
    for (const [ident, mod] of identToModule) {
      if (new RegExp(`\\b${ident}\\b`).test(m[3])) {
        modulePrefixes.set(mod, [...(modulePrefixes.get(mod) ?? []), prefix]);
      }
    }
  }
  ok(modulePrefixes.size > 0,
    `resolved mount prefixes for ${modulePrefixes.size} router module(s) — a router whose prefix cannot be resolved is a blind spot, not a pass`);

  const offenders: string[] = [];
  const cacheable: string[] = [];
  let routerRoutesSeen = 0;
  for (const f of walk(join(ROOT, "server"), [".ts"])) {
    const rel = f.slice(ROOT.length + 1).replace(/\\/g, "/").replace(/^server\//, "").replace(/\.ts$/, "");
    const prefixes = modulePrefixes.get(rel) ?? [];
    const lines = readFileSync(f, "utf8").split("\n");
    let current: { paths: string[]; line: number } | null = null;
    for (let i = 0; i < lines.length; i++) {
      const appRoute = lines[i].match(/app\.get\(\s*(\[[^\]]*\]|["'][^"']+["'])/);
      const routerRoute = lines[i].match(/router\.get\(\s*(\[[^\]]*\]|["'][^"']+["'])/);
      if (appRoute) {
        current = { paths: [...appRoute[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1]), line: i + 1 };
      } else if (routerRoute && prefixes.length) {
        const rels = [...routerRoute[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1]);
        current = {
          paths: prefixes.flatMap((p) => rels.map((r) => `${p}${r === "/" ? "" : r}`)),
          line: i + 1,
        };
        routerRoutesSeen++;
      }
      if (current && lines[i].includes("Cache-Control") && lines[i].includes("max-age")) {
        const relFile = f.slice(ROOT.length + 1);
        cacheable.push(`${current.paths.join("|")} (${relFile}:${current.line})`);
        const hit = [...invalidated].filter((k) => current!.paths.some((p) => k === p || k.startsWith(p) || p.startsWith(k)));
        if (hit.length) offenders.push(`${current.paths.join("|")} at ${relFile}:${current.line} — invalidated by ${hit.join(", ")}`);
      }
    }
  }
  ok(routerRoutesSeen > 20,
    `…and router-declared GET routes are in scope with their mount prefix applied (${routerRoutesSeen} seen)`);
  ok(cacheable.length > 0, `…and ${cacheable.length} GET responses that are still browser-cacheable (derived analytics nobody invalidates)`);
  ok(offenders.length === 0,
    offenders.length === 0
      ? "no route is both invalidated-after-mutation and browser-cacheable — the refetch cannot be answered from a stale HTTP response"
      : `these reads are invalidated by the client AND browser-cacheable, so the refetch can return pre-mutation state:\n      ${offenders.join("\n      ")}`);

  // The two the audit reported by name, checked directly. The route corpus,
  // not routes.ts alone: GET /api/ai-models moved to server/routes/aiModels.ts
  // in the split, and a slice of routes.ts between two registrations that are
  // no longer there is the empty string.
  const routes = readRouteSource();
  const models = routes.slice(routes.indexOf('app.get("/api/ai-models"'), routes.indexOf('app.post("/api/ai-models"'));
  ok(/no-store/.test(models) && !/max-age/.test(models),
    "GET /api/ai-models is no-store — a deleted model cannot survive in the browser cache under a 'Model deleted' toast");
  ok(/CacheService|cache\.get/.test(models),
    "…while the SERVER-side cache stays, so removing the browser directive does not cost a query per request");
  const summary = routes.slice(routes.indexOf('app.get("/api/agents/summary"'), routes.indexOf('app.get("/api/agents/summary"') + 1200);
  ok(/no-store/.test(summary) && !/max-age/.test(summary),
    "GET /api/agents/summary is no-store — '0 Agents' cannot outlive the enrollment that just happened");
}

// ── B56-OPS-001: interrupted backups ────────────────────────────────────────
console.log("\n=== an interrupted backup stops claiming to be running ===");
{
  const svc = readFileSync(join(ROOT, "server", "backupService.ts"), "utf8");
  ok(/export const BACKUP_LEASE_SECONDS/.test(svc),
    "a running backup holds a lease with an explicit expiry, rather than an implicit 'probably dead by now'");
  ok(/export async function reconcileStaleBackups/.test(svc),
    "…and an expired lease is reconciled to a terminal state, not merely ignored");

  const reconcile = svc.slice(svc.indexOf("export async function reconcileStaleBackups"));
  ok(/SET status = 'failed'/.test(reconcile) && /status = 'running'/.test(reconcile),
    "…which moves the row from running to failed");
  ok(/updated_at < now\(\) - make_interval/.test(reconcile),
    "…keyed on the LEASE (last progress), not on start time — a slow backup is not an abandoned one");
  ok(/interrupted before completion/i.test(svc),
    "…and the row says what happened, so the history is readable a week later");

  const history = svc.slice(svc.indexOf("export async function getBackupHistory"), svc.indexOf("export async function createDatabaseBackup"));
  ok(/reconcileStaleBackups/.test(history),
    "history reconciles BEFORE reading — an abandoned run must never be served as an active operation");

  const create = svc.slice(svc.indexOf("export async function createDatabaseBackup"), svc.indexOf("export async function downloadBackup"));
  ok(/reconcileStaleBackups/.test(create), "starting a backup reconciles first…");
  ok(!/created_at > now\(\) - interval '1 hour'/.test(create),
    "…so the concurrency gate no longer needs a time window that let a new run start while the old row still claimed to be in flight");
  ok(/touchBackupLease/.test(create), "the export renews its lease as it goes, so a large tenant cannot trip its own expiry");

  const boot = readFileSync(join(ROOT, "server", "index.ts"), "utf8");
  ok(/reconcileStaleBackups/.test(boot),
    "boot reconciles too — the moment after the crash that stranded the row is exactly when nobody is looking at it");
}

// ── B56-AGENT-002: live query on a disabled agent ───────────────────────────
console.log("\n=== a live query is only offered where an endpoint will collect it ===");
{
  const cfg = readFileSync(join(ROOT, "server", "agentConfig.ts"), "utf8");
  ok(/export function isLiveQueryEnabled/.test(cfg), "the capability is resolved by one function…");
  ok(/resolveAgentConfig\(groupConfig, agentConfig\)/.test(cfg),
    "…from the GROUP template merged with the agent's overrides — the same merge the endpoint pulls, so a group that enables it counts");

  const routes = readRouteSource();
  const create = routes.slice(routes.indexOf('app.post("/api/agents/:id/queries"'), routes.indexOf('app.get("/api/agents/:id/queries"'));
  ok(/isLiveQueryEnabled/.test(create) && /status\(409\)/.test(create),
    "queueing a query for an agent whose worker is disabled is refused with 409, not accepted as PENDING forever");
  ok(/live_query_disabled/.test(create), "…with a machine-readable reason");
  ok(create.indexOf("isLiveQueryEnabled") < create.indexOf("createAgentQuery"),
    "…and the refusal happens BEFORE the row is written");

  const list = routes.slice(routes.indexOf('app.get("/api/agents"'), routes.indexOf('app.get("/api/agents/summary"'));
  ok(/liveQueryEnabled/.test(list), "GET /api/agents reports the resolved capability so the page can tell before it offers");
  ok(/resolveLiveQueryFlags/.test(list) && /new Set\(agents\.map/.test(routes),
    "…resolved with one lookup per distinct group, not one per agent");

  const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
  ok(/disabled=\{agent\.liveQueryEnabled === false\}/.test(page),
    "the View Activity action is disabled when the endpoint will not collect the query");
  ok(/Live query is not enabled on this agent/.test(page), "…and says why, naming the switch that turns it on");
  ok(/liveQueryEnabled\?: boolean/.test(page),
    "…while an older server that does not send the flag leaves the action available rather than wrongly blocking it");
}

// ── B56-INST-001 / -002: the version that reads the policy ──────────────────
console.log("\n=== the repository states which pnpm may install it ===");
{
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  ok(typeof pkg.engines?.pnpm === "string",
    `package.json declares engines.pnpm — pnpm enforces it, so an older one is told to upgrade instead of failing in ways that read as repository defects  [${pkg.engines?.pnpm}]`);
  // The floor of the range, not the whole remainder: engines.pnpm carries an
  // upper bound now (">=10.33.0 <13"), and the concrete-floor claim below is
  // about the version an older pnpm is told to upgrade to.
  const required = String(pkg.engines?.pnpm ?? "").match(/\d+\.\d+\.\d+/)?.[0] ?? "";
  ok(/^\d+\.\d+\.\d+$/.test(required), `…as a concrete floor  [${required}]`);

  const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  const job = ci.slice(ci.indexOf("pnpm-clean-install:"));
  ok(/engines\.pnpm/.test(job),
    "CI installs the version the repo requires, rather than whatever 'latest 10' happens to be — the reported failures were version-dependent");
  ok(/pnpm install --frozen-lockfile/.test(job),
    "…and runs the locked install an operator runs");
  ok(/pnpm check/.test(job) && /pnpm build/.test(job),
    "…then typechecks and builds, which is where the esbuild shim failure surfaced");

  for (const file of ["GETTING_STARTED.md", "DEPLOYMENT.md"]) {
    ok(/engines\.pnpm/.test(readFileSync(join(ROOT, file), "utf8")),
      `${file} tells the operator the version requirement exists`);
  }
  ok(/ERR_PNPM_IGNORED_BUILDS/.test(readFileSync(join(ROOT, "GETTING_STARTED.md"), "utf8")),
    "…and names both symptoms, because neither error message points at its own cause");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
