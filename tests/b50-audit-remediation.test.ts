/**
 * Build 50 audit remediation invariants (B50-UI-001 / B50-UI-002 / B50-UI-003).
 *
 * The Build 50 page-functionality audit confirmed three P1 defects:
 *
 *  - B50-UI-001: network_flows was defined inline in server/netflowCollector.ts
 *    (with only a best-effort boot-time CREATE TABLE), so a clean `db:push`
 *    created no relation and every /api/netflow endpoint returned HTTP 500.
 *  - B50-UI-002: accepted tenant events were invisible to ExQL, AI Log Search
 *    and AI Analyst — zero-result answers over data the platform had
 *    acknowledged, with no indexing-lag qualification; the agentic fallback
 *    planner derived an over-restrictive first-five-words literal keyword.
 *  - B50-UI-003: a private Tenant B dashboard rendered (with edit controls)
 *    under a Tenant C workspace because assertTenantAccess passed any
 *    superadmin unconditionally, ignoring the server-resolved selected tenant.
 *    (The runtime decision matrix for the fixed assertTenantAccess lives in
 *    tests/tenant-isolation-guard-invariants.test.ts.)
 *
 * These source invariants pin the remediations so they cannot silently regress.
 *
 * Run: npx tsx tests/b50-audit-remediation.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("B50-UI-001 — NetFlow schema is owned by the canonical schema/migration chain:");
{
  const schema = read("shared/schema.ts");
  ok(/pgTable\(\s*"network_flows"/.test(schema),
    "shared/schema.ts declares the network_flows table (db:push creates it on clean installs)");

  const collector = read("server/netflowCollector.ts");
  ok(!/pgTable\(\s*"network_flows"/.test(collector),
    "netflowCollector no longer defines network_flows inline");
  ok(!/CREATE TABLE IF NOT EXISTS network_flows/.test(collector),
    "netflowCollector no longer carries boot-time DDL (the migration chain owns the relation)");
  ok(/from "@shared\/schema"/.test(collector) && /networkFlows/.test(collector),
    "netflowCollector imports networkFlows from the shared schema");

  const drizzleCfg = read("drizzle.config.ts");
  ok(!/"network_flows"/.test(drizzleCfg),
    "network_flows is no longer excluded from drizzle-kit push diffing");

  const migration = read("migrations/0020_network_flows.sql");
  ok(/CREATE TABLE IF NOT EXISTS network_flows/.test(migration) &&
     /idx_network_flows_tenant/.test(migration) && /idx_network_flows_created/.test(migration),
    "a versioned migration creates network_flows plus its tenant/time indexes for upgrading deployments");

  const dbPush = read("tools/db-push.cjs");
  ok(/SENTINELS\s*=\s*\[[^\]]*"network_flows"/.test(dbPush),
    "db-push verifies network_flows exists after push (deployment fails loudly if the relation is absent)");

  const page = read("client/src/pages/network-flow.tsx");
  ok(/failedQueries/.test(page) && /server error, not an absence of network telemetry/.test(page),
    "the Network Flow page renders a prominent recoverable error state when a backing API fails");
}

console.log("\nB50-UI-002 — zero-result searches are honest about accepted-but-unsearchable events:");
{
  const sc = read("server/searchConsistency.ts");
  ok(/tenant_id = \$\{tenantId\}|tenant_id = \$/.test(sc.replace(/\s+/g, " ")) || /tenant_id = /.test(sc),
    "the hot-store probe is strictly tenant-scoped");
  ok(/FALLBACK_ROW_CAP/.test(sc) && /LIMIT/.test(sc),
    "the hot-store probe is bounded (row cap + window)");
  ok(/ingest_queue/.test(sc) && /security_logs_staging/.test(sc),
    "the probe counts accepted rows still queued for indexing (pending tiers)");

  const routes = read("server/routes.ts");
  ok(/zeroResultConsistencyCheck/.test(routes),
    "performAiLogSearch runs the consistency probe on zero-result row queries");
  ok(/hotStoreFallback/.test(routes),
    "AI Log Search marks hot-store fallback results so the UI cannot present them as search-tier output");

  const feature = read("server/routes/featureRoutes.ts");
  const wired = (feature.match(/attachZeroResultConsistency\(result/g) || []).length;
  ok(wired >= 2,
    `both structured ExQL endpoints (/api/exql/execute and /api/logs/exql) attach consistency warnings (found ${wired})`);

  const agentic = read("server/agenticAI.ts");
  ok(/extractHighValueTerms/.test(agentic),
    "the agentic fallback planner derives high-value terms instead of only a first-five-words literal");
  ok(/not as absence of activity/.test(agentic),
    "query_logs qualifies an unmatched keyword against the tenant's window activity (no unqualified 'zero evidence')");
  ok(/retriedTerms/.test(agentic),
    "query_logs retries extracted terms before concluding zero");
}

console.log("\nB50-UI-003 — a superadmin's by-id reach follows the server-resolved workspace:");
{
  const security = read("server/security.ts");
  ok(/if \(req\.isSuperAdmin\) \{\s*\n\s*if \(req\.viewAllTenants \|\| !req\.tenantId\) return true;/m.test(security),
    "assertTenantAccess no longer passes superadmins unconditionally — only the explicit 'All tenants' view spans tenants");
  ok(/resourceTenantId === req\.tenantId\) return true;\s*\n\s*res\.status\(404\)/m.test(security),
    "a foreign-tenant object under a concrete workspace is denied as 404 (no existence oracle, no editor)");
}

// Functional checks on the pure helpers (no DB needed).
const { extractHighValueTerms, probeWindowMs } = await import("../server/searchConsistency");
console.log("\nsearchConsistency helpers:");
{
  const t = extractHighValueTerms("AUDIT-B50 last 24h | sort timestamp desc | head 20");
  ok(t.includes("AUDIT-B50"), `marker token survives extraction (got: ${t.join(", ")})`);
  ok(!t.some(x => ["last", "sort", "head", "desc"].includes(x.toLowerCase())),
    "query syntax words are not treated as evidence terms");
  const prose = extractHighValueTerms("Investigate the AUDIT-B50 multi-source malware and credential attack activity");
  ok(prose[0] === "AUDIT-B50", `marker-like tokens rank first for free prose (got: ${prose.join(", ")})`);
  ok(probeWindowMs("AUDIT-B50 last 24h") === 24 * 3600_000, "probe window follows the query's `last Nh`");
  ok(probeWindowMs("no time here") === 24 * 3600_000, "probe window defaults to 24h");
  ok(probeWindowMs("last 900d") <= 30 * 24 * 3600_000, "probe window is capped");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
