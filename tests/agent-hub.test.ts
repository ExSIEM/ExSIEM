/**
 * Agent Hub — one AGENT HUB sidebar section, one live per-agent posture screen.
 *
 * The agent pages were spread over three persona sections (Vulnerabilities
 * under intel & exposure, Agents/Groups/Identity/Fleet Query/Fleet Health
 * under data & fleet, Agent Detection Rules under content development), and
 * no screen answered "which of my agents are talking, reporting inventory,
 * and vulnerable" — the questions Wazuh's agents overview puts on one page.
 *
 * This proves, with no network and no database:
 *   1. assembleAgentVulnerabilityStatus (server/agentHubStatus.ts) joins
 *      agents to inventory snapshots and finding rollups by hostname, derives
 *      connection state from the shared heartbeat rule, says WHY a host was
 *      not assessed rather than calling it clean, counts the fleet, lists
 *      findings that match no agent instead of dropping them, and folds the
 *      fleet totals over EVERY agent it is handed — never just the rows a
 *      display cap leaves in the response. (The route used to hand it
 *      storage.getAgents(tenantId, { limit: 1000 }) — a display-page size,
 *      not a fleet size — so every tile but the total silently undercounted
 *      past 1000 agents; it now calls getAllAgentsForTenant and this module
 *      caps only the OUTPUT rows, after the fold.)
 *   2. The sidebar: an AGENT HUB section exists, sits after the analyst
 *      sections and before CONTENT DEVELOPMENT, leads with /agent-hub, holds
 *      every `agentHub: true` entry and nothing else — the one list of them.
 *   3. Wiring: App routes /agent-hub; the page is analyst-gated, live
 *      (refetchInterval), does NOT repeat the agent pages as a gallery (beta
 *      report: every agent-page button appeared twice — changed deliberately
 *      with that fix; tests/hub-buttons-appear-once.test.ts counts the
 *      rendered page), downloads through
 *      apiDownload; the endpoint is analyst-gated and tenant-scoped, is
 *      registered before GET /api/agents/:id, is classified for API keys,
 *      and both storage methods are on the interface; README and CI carry it.
 *
 * Run:  npx tsx tests/agent-hub.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assembleAgentVulnerabilityStatus, type HostFindingSummary, type HostInventorySummary } from "../server/agentHubStatus";
import { NAV_SECTIONS, CATALOG } from "../client/src/lib/navigation";
import { readRouteSource } from "./_route-source";
// Dynamic, after the placeholder env above: the service pulls server/db.ts, which
// refuses to load without a DATABASE_URL, and static imports are hoisted past
// the assignment (tests/api-key-agent-fleet-scope.test.ts does the same).
const { keyAllowsReadToPath } = await import("../server/apiKeyService");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

const NOW = new Date("2026-09-18T12:00:00Z");
const ago = (secs: number) => new Date(NOW.getTime() - secs * 1000);

section("assembly: connection, inventory coverage, findings joined by hostname, honest assessment");
{
  const agents = [
    { id: "a1", name: "web-01", hostname: "web-01", operatingSystem: "Ubuntu 22.04.3 LTS", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: ago(30), lastSeen: ago(30), groupId: "g1" },
    { id: "a2", name: "db-01", hostname: "db-01", operatingSystem: "Debian 12", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: ago(400), lastSeen: ago(400), groupId: null },
    { id: "a3", name: "win-01", hostname: "WIN-01", operatingSystem: "Windows_NT 10.0.20348", agentVersion: "2.0", status: "active", healthStatus: "stale", lastHeartbeatAt: ago(5000), lastSeen: ago(5000), groupId: null },
    { id: "a4", name: "new-box", hostname: null, operatingSystem: null, agentVersion: null, status: "active", healthStatus: "unknown", lastHeartbeatAt: null, lastSeen: null, groupId: null },
    { id: "a5", name: "quiet-01", hostname: "quiet-01", operatingSystem: "Ubuntu 24.04", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: ago(10), lastSeen: ago(10), groupId: null },
  ];
  const inventoryByHost: HostInventorySummary[] = [
    { hostname: "web-01", assetId: "as-web", collectedAt: ago(600), packages: 812, dependencies: 40, pendingUpdates: 0, pendingAvailable: null },
    { hostname: "win-01", assetId: "as-win", collectedAt: ago(7200), packages: 120, dependencies: 0, pendingUpdates: 3, pendingAvailable: true },
    { hostname: "db-01", assetId: "as-db", collectedAt: ago(900), packages: 400, dependencies: 0, pendingUpdates: 0, pendingAvailable: null },
  ];
  const findingsByHost: HostFindingSummary[] = [
    { hostname: "web-01", total: 12, critical: 2, high: 4, medium: 5, low: 1, unknown: 0, withCve: 12, withFix: 9, maxCvss: 9.8, lastScanAt: ago(600), newLast7d: 3, osv: 10, osvDep: 2, windowsUpdate: 0 },
    { hostname: "win-01", total: 3, critical: 0, high: 3, medium: 0, low: 0, unknown: 0, withCve: 2, withFix: 3, maxCvss: 7.8, lastScanAt: ago(7200), newLast7d: 0, osv: 0, osvDep: 0, windowsUpdate: 3 },
    { hostname: "ghost-09", total: 5, critical: 1, high: 1, medium: 3, low: 0, unknown: 0, withCve: 5, withFix: 1, maxCvss: 9.1, lastScanAt: ago(86_400), newLast7d: 0, osv: 5, osvDep: 0, windowsUpdate: 0 },
  ];
  const inventoryEnabled = new Map([["a1", true], ["a2", true], ["a3", false], ["a4", false], ["a5", true]]);
  const out = assembleAgentVulnerabilityStatus({ agents, inventoryEnabled, inventoryByHost, findingsByHost, now: NOW, staleAfterSecs: 300, totalAgents: 5 });

  eq(out.agents.length, 5, "one row per agent");
  const row = (id: string) => out.agents.find((r) => r.id === id)!;
  eq(row("a1").connection, "online", "heartbeat inside the window → online");
  eq(row("a2").connection, "stale", "heartbeat inside twice the window → stale");
  eq(row("a3").connection, "offline", "older than that → offline");
  eq(row("a4").connection, "never", "no heartbeat ever → never");
  eq(row("a1").findings.critical, 2, "findings joined to the agent by hostname");
  eq(row("a1").findings.bySource["osv-dep"], 2, "…with the per-source split");
  eq(row("a1").findings.maxCvss, 9.8, "…and the top CVSS");
  eq(row("a1").inventory?.packages, 812, "inventory snapshot joined by hostname");
  eq(row("a1").assessment, "assessed", "enabled + reported → assessed");
  eq(row("a3").findings.high, 3, "hostname case differs between agent (WIN-01) and findings (win-01) → still joined");
  eq(row("a3").inventory?.pendingUpdates, 3, "…inventory too");
  eq(row("a3").assessment, "assessed", "a host with findings is assessed even if the capability was since turned off");
  ok(row("a3").inventoryEnabled === false, "…and the row still says the capability is off now");
  eq(row("a2").assessment, "assessed", "inventory reported, zero findings → assessed (a real clean bill)");
  eq(row("a2").findings.total, 0, "…with zero findings");
  eq(row("a5").assessment, "not-reported", "enabled but no snapshot and no findings → not reported, NOT clean");
  eq(row("a4").assessment, "never-connected", "never checked in → never connected");
  eq(row("a4").inventory, null, "…no inventory");
  eq(row("a4").name, "new-box", "name falls back sensibly");

  eq(out.agents[0].id, "a1", "worst posture first: the host with critical findings leads");
  eq(out.agents[1].id, "a3", "…then the host with high findings");
  ok(out.agents.slice(2).every((r) => r.findings.total === 0), "…then the rest");

  const f = out.fleet;
  eq(f.total, 5, "fleet total"); eq(f.online, 2, "fleet online"); eq(f.stale, 1, "fleet stale"); eq(f.offline, 1, "fleet offline"); eq(f.never, 1, "fleet never");
  eq(f.inventoryEnabled, 3, "fleet: agents with inventory enabled");
  eq(f.inventoryReported, 3, "fleet: agents that reported inventory");
  eq(f.assessed, 3, "fleet: assessed agents");
  eq(f.withFindings, 2, "fleet: agents with findings");
  eq(f.hostsCritical, 1, "fleet: hosts with a critical finding");
  eq(f.findings.total, 15, "fleet findings count only findings that belong to an enrolled agent");
  eq(f.findings.critical, 2, "…critical");
  eq(f.findings.withCve, 14, "…with CVE ids");
  eq(f.lastScanAt, ago(600).toISOString(), "fleet last scan is the newest per-agent scan");
  eq(out.unmatchedHosts.length, 1, "findings whose hostname matches no agent are listed, not dropped");
  eq(out.unmatchedHosts[0].hostname, "ghost-09", "…by name");
  eq(out.unmatchedFindings, 5, "…with their count");
  eq(out.truncated, false, "not truncated when every agent was joined");
  eq(out.staleAfterSecs, 300, "the window in force is echoed");
  eq(out.generatedAt, NOW.toISOString(), "generated-at is the server's clock");

  // The caller under-fetching (fewer agents handed in than the tenant has) is
  // still flagged, and the fleet total still comes from the full count.
  const capped = assembleAgentVulnerabilityStatus({ agents: agents.slice(0, 2), inventoryEnabled, inventoryByHost, findingsByHost, now: NOW, staleAfterSecs: 300, totalAgents: 5 });
  eq(capped.truncated, true, "a capped INPUT list says so");
  eq(capped.fleet.total, 5, "…and the fleet total still comes from the full count");

  // The real defect this pins: every agent must be handed in (routes.ts now
  // calls getAllAgentsForTenant, not getAgents({ limit: 1000 })) — the fleet
  // fold must cover ALL of them even when the display list is capped
  // afterward, not just the total.
  const displayCapped = assembleAgentVulnerabilityStatus({ agents, inventoryEnabled, inventoryByHost, findingsByHost, now: NOW, staleAfterSecs: 300, totalAgents: 5, displayLimit: 2 });
  eq(displayCapped.truncated, true, "a display-capped row list says so");
  eq(displayCapped.agents.length, 2, "…only 2 rows are returned for display");
  eq(displayCapped.fleet.total, 5, "…but the fleet total covers every agent handed in, not just the displayed rows");
  eq(displayCapped.fleet.online, 2, "…fleet online is the fold over all 5, not the 2 displayed");
  eq(displayCapped.fleet.offline, 1, "…fleet offline too");
  eq(displayCapped.fleet.never, 1, "…fleet never too");
  eq(displayCapped.fleet.findings.total, 15, "…and fleet findings are the same full-fold total as the untruncated run above");

  const degenerate = assembleAgentVulnerabilityStatus({ agents: [], inventoryEnabled: new Map(), inventoryByHost: [], findingsByHost: [], now: NOW, staleAfterSecs: 0, totalAgents: 0 });
  eq(degenerate.agents.length, 0, "no agents → no rows, no throw");
  eq(degenerate.staleAfterSecs, 300, "a zero window falls back to the default");
  eq(degenerate.fleet.lastScanAt, null, "…and no scan time is invented");
}

section("sidebar: one AGENT HUB section, hub first, every agentHub page beneath it and nowhere else");
{
  const labels = NAV_SECTIONS.map((s) => s.label);
  const hub = NAV_SECTIONS.find((s) => s.label === "AGENT HUB");
  ok(!!hub, 'a sidebar section labelled "AGENT HUB" exists');
  const at = labels.indexOf("AGENT HUB");
  const lastAnalyst = labels.reduce((acc, l, i) => (l.startsWith("ANALYST") ? i : acc), -1);
  ok(at > lastAnalyst && at < labels.indexOf("CONTENT DEVELOPMENT"), `it sits after the analyst sections and before CONTENT DEVELOPMENT (position ${at})`);
  const visible = (hub?.items ?? []).filter((i) => !i.hidden);
  eq(visible[0]?.href, "/agent-hub", "the hub page is the section's first item");
  eq(visible[0]?.requires, "analyst", "…and the hub page is analyst-gated");
  const flagged = NAV_SECTIONS.flatMap((s) => s.items.filter((i) => i.agentHub).map((i) => ({ href: i.href, section: s.label })));
  const strays = flagged.filter((f) => f.section !== "AGENT HUB");
  ok(strays.length === 0, `no agentHub-flagged entry sits outside AGENT HUB${strays.length ? ` — ${strays.map((s) => `${s.href} (${s.section})`).join(", ")}` : ""}`);
  const intruders = visible.filter((i) => !i.agentHub && i.href !== "/agent-hub");
  ok(intruders.length === 0, `the section holds only the hub and flagged agent pages${intruders.length ? ` — ${intruders.map((i) => i.href).join(", ")}` : ""}`);
  const inSection = new Set(visible.filter((i) => i.agentHub).map((i) => i.href));
  const inCatalog = new Set(CATALOG.filter((e) => e.agentHub).map((e) => e.href));
  ok(inSection.size === inCatalog.size && [...inCatalog].every((h) => inSection.has(h)), `the section and the agentHub flag agree (${inCatalog.size} pages)`);
  // /vulnerabilities is deliberately NOT here: the findings table is a page about the
  // estate, not about ExSIEM's agents, and now leads the VULNERABILITIES section.
  // tests/vulnerability-section.test.ts pins it there and out of this section.
  for (const href of ["/agents", "/agent-groups", "/agent-identity", "/fleet-query", "/fleet-health", "/agent-detection-rules"]) {
    ok(inSection.has(href), `${href} lives under AGENT HUB`);
    const elsewhere = NAV_SECTIONS.filter((s) => s.label !== "AGENT HUB" && s.items.some((i) => i.href === href)).map((s) => s.label);
    ok(elsewhere.length === 0, `…and nowhere else${elsewhere.length ? ` (also in ${elsewhere.join(", ")})` : ""}`);
  }
  ok(!labels.includes("ENGINEERING · DATA & FLEET"), "the old DATA & FLEET label no longer advertises a fleet it does not hold");
  ok(NAV_SECTIONS.some((s) => s.label === "ENGINEERING · DATA" && s.items.some((i) => i.href === "/log-sources")), "Log Sources stays under ENGINEERING · DATA");
  ok(CATALOG.some((e) => e.href === "/agent-hub" && (e.keywords ?? []).some((k) => /vulnerability status|per agent/.test(k))), "global search finds the hub by what it answers");
}

section("wiring: route, page, endpoint guards and order, API-key scope, storage, docs, CI");
{
  const app = readFileSync(join(ROOT, "client/src/App.tsx"), "utf8");
  ok(/<Route path="\/agent-hub" component=\{AgentHub\} \/>/.test(app), "App.tsx routes /agent-hub");
  const page = readFileSync(join(ROOT, "client/src/pages/agent-hub.tsx"), "utf8");
  ok(/<RoleGuard minimum="analyst"/.test(page), "the page is analyst-gated (matching the endpoint and the catalog entry)");
  const pageCode = page.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
  ok(!/from "@\/lib\/navigation"/.test(pageCode) && !/agent-hub-gallery|card-agent-page/.test(pageCode),
    "the page repeats no list of agent pages — the AGENT HUB sidebar section is the one list (it showed every one twice)");
  ok(/queryKey: \["\/api\/agents\/vulnerability-status"\]/.test(page) && /refetchInterval: 30_000/.test(page), "the page polls the status endpoint every 30 s (live)");
  ok(/apiDownload\(`\/api\/vulnerabilities\/report\?\$\{params\.toString\(\)\}`/.test(page) && !/window\.location/.test(page), "downloads go through apiDownload, never a navigation");
  ok(/\/vulnerabilities\?hostname=\$\{encodeURIComponent\(/.test(page), "a row links to its host's findings");
  ok(/\/api\/assets\/\$\{row\.inventory\.assetId\}\/vuln-scan/.test(page), "a row can rescan its stored inventory");
  ok(/"inventory-off"/.test(page) && /"not-reported"/.test(page) && /"never-connected"/.test(page), "the page shows why a host was not assessed instead of a green zero");

  const routes = readRouteSource();
  const guard = /app\.get\("\/api\/agents\/vulnerability-status", isAuthenticated, apiLimiter, requireAnalyst, enforceTenantIsolation,/;
  ok(guard.test(routes), "GET /api/agents/vulnerability-status is authenticated, rate-limited, analyst-gated and tenant-scoped");
  const at = routes.search(guard);
  const param = routes.indexOf('app.get("/api/agents/:id"');
  ok(at >= 0 && param >= 0 && at < param, "…and registered before GET /api/agents/:id, which would otherwise swallow the literal path");
  ok(/assembleAgentVulnerabilityStatus\(\{/.test(routes) && /resolveAgentConfig\(a\.groupId \? groupConfigs\.get\(a\.groupId\) : null, a\.config\)\.enableInventory === true/.test(routes), "the route assembles through the pure module and resolves the inventory flag from the merged group + agent config");
  ok(/import \{ getAllAgentsForTenant \} from "\.\/agentFleetQuery";/.test(routes) && /getAllAgentsForTenant\(tenantId\),/.test(routes) && !/storage\.getAgents\(tenantId, \{ limit: 1000 \}\)/.test(routes), "the route folds the fleet tiles over EVERY agent (getAllAgentsForTenant), not a 1000-row display page");
  ok(keyAllowsReadToPath(["read:agents"], "/api/agents/vulnerability-status") === true, "an API key with read:agents may read it");
  ok(keyAllowsReadToPath(["read:logs"], "/api/agents/vulnerability-status") === false, "…a key without an agents scope may not (the path is classified, not fall-through)");

  const storage = readFileSync(join(ROOT, "server/storage.ts"), "utf8");
  ok(/getVulnerabilityFindingsByHost\(tenantId: string\): Promise</.test(storage) && /getNetworkAssetInventoryByHostnames\(tenantId: string, hostnames: string\[\]\): Promise</.test(storage), "both rollups are on the storage interface");
  const agentFleetQuery = readFileSync(join(ROOT, "server/agentFleetQuery.ts"), "utf8");
  ok(/export async function getAllAgentsForTenant\(tenantId: string\): Promise<Agent\[\]>/.test(agentFleetQuery), "getAllAgentsForTenant is its own bounded module, not folded into storage.ts");
  ok(/eq\(vf\.status, "active"\)/.test(storage) && /\.groupBy\(vf\.hostname\)/.test(storage), "the finding rollup counts active findings per hostname");
  ok(/jsonb_array_length\(\$\{vf\.cveIds\}\) > 0/.test(storage), "…and counts findings that carry CVE ids");

  const readme = (readFileSync(join(ROOT, "README.md"), "utf8") + "\n" + readFileSync(join(ROOT, "docs", "API_QUICK_REFERENCE.md"), "utf8"));
  ok(/\*\*Agent Hub\*\*/.test(readme) && /`AGENT HUB`/.test(readme), "README describes the hub and the sidebar section");
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  ok(/npx tsx tests\/agent-hub\.test\.ts/.test(ci), "CI runs this gate");
  const inventory = readFileSync(join(ROOT, "tests/fixtures/route-inventory.json"), "utf8");
  ok(/GET \/api\/agents\/vulnerability-status \[/.test(inventory), "the route inventory fixture carries the endpoint");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Agent Hub: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ Agent Hub: one section, one live screen, honest rows");
