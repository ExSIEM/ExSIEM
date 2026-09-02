/**
 * Two more unmapped read namespaces that default-allowed every scoped API key.
 *
 * `keyAllowsReadToPath` allows any GET outside `READ_SENSITIVE_PATH_RULES`. The
 * agent fleet and the executive security brief were both outside it.
 *
 * FLEET. `GET /api/agents`, `/api/agents/summary`, `/api/agents/:id` and the
 * `/api/fleet` family are authenticated and tenant-isolated, but a key
 * deliberately scoped to something else inherited its owner's fleet-discovery
 * capability: hostnames, IPs, OS and agent versions, log-source paths, cloud
 * metadata including IAM role names, heartbeat liveness, group configuration,
 * live-query eligibility, and `certificateFingerprint` / `authMethod` — i.e.
 * which hosts are unpatched, which are silent, and which are NOT mTLS-pinned.
 * That is target selection for the containment endpoints `AGENT_RESPOND_RE`
 * already gates. `maskAgent()` hides the enrollment key and its hash and nothing
 * else, which is exactly what it says it does — this was a missing read scope,
 * not a broken mask.
 *
 * BRIEF. `GET /api/security-brief` aggregates tenant alert/offense/log-volume
 * telemetry AND invokes a model. `/api/security` does not prefix-match it (the
 * boundary is `pre` or `pre + "/"`), which is why it slipped past the audit rule
 * — the same boundary that correctly keeps `/api/security-logs` out.
 *
 * The last section is the one that generalises: it reads the route mounts out of
 * `server/` and asks the real matcher about each, so a namespace added later
 * cannot quietly inherit the lenient default the way these two did.
 *
 * Run: npx tsx tests/api-key-agent-fleet-scope.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(64);

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
const { keyAllowsReadToPath, sanitizeScopes, API_KEY_SCOPES } = await import("../server/apiKeyService");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const UNRELATED = [["read:logs"], ["read:alerts"], ["read:analytics"], ["read:ai"], ["read:assets"]];
const FLEET_PATHS = [
  "/api/agents", "/api/agents/summary", "/api/agents/agent-123",
  "/api/agent-groups", "/api/agent-detection-rules", "/api/agent-version",
  "/api/fleet/health", "/api/fleet/overview",
];

console.log("\n=== the agent fleet is not readable by an unrelated scope ===");
for (const path of FLEET_PATHS) {
  for (const scopes of UNRELATED) {
    // read:analytics and read:assets are the two plausible "surely that covers
    // it" answers, and neither does — the fleet has its own grant.
    ok(!keyAllowsReadToPath(scopes, path), `${scopes[0]} is denied ${path}`);
  }
}

console.log("\n=== …and is readable by the scope that names it ===");
{
  ok(API_KEY_SCOPES.some((s) => s.id === "read:agents"),
    "read:agents is in the advertised catalogue");
  ok(sanitizeScopes(["read:agents"]).includes("read:agents"),
    "…so it survives sanitizeScopes — an unknown scope id is silently stripped from a key, which would have made the grant unusable");
  for (const path of FLEET_PATHS) {
    ok(keyAllowsReadToPath(["read:agents"], path), `read:agents grants ${path}`);
    ok(keyAllowsReadToPath(["manage:config"], path), `manage:config grants ${path}`);
  }
  ok(!API_KEY_SCOPES.some((s) => s.id === "manage:agents"),
    "no manage:agents scope is advertised — nothing would enforce it on writes, and an unenforced scope is the cosmetic-scope defect this file has been fixed for twice");
}

console.log("\n=== the credential-minting installer GET is NOT widened ===");
{
  // AGENT_INSTALLER_RE is tested BEFORE the prefix loop. That ordering is
  // load-bearing: GET /api/agents/:id/installer issues an enrollment credential,
  // so it must stay manage:config-only even though it now sits under a mapped
  // /api/agents prefix.
  ok(!keyAllowsReadToPath(["read:agents"], "/api/agents/a1/installer"),
    "read:agents does not reach the installer");
  ok(!keyAllowsReadToPath(["read:logs"], "/api/agents/a1/installer"), "…nor does any unrelated scope");
  ok(keyAllowsReadToPath(["manage:config"], "/api/agents/a1/installer"),
    "…and manage:config still does, so the stricter rule is reached first");
}

console.log("\n=== the executive security brief is not a free read ===");
{
  for (const scopes of [["read:logs"], ["read:alerts"], ["use:ai"], ["read:ai"], ["read:agents"]]) {
    ok(!keyAllowsReadToPath(scopes, "/api/security-brief"),
      `${scopes[0]} is denied /api/security-brief`);
  }
  ok(keyAllowsReadToPath(["read:analytics"], "/api/security-brief"),
    "read:analytics grants it — the scope that already covers dashboards, SOC metrics and reports");
  ok(keyAllowsReadToPath(["manage:reports"], "/api/security-brief"), "…as does manage:reports");
}

console.log("\n=== the surrounding contract is unchanged ===");
{
  ok(keyAllowsReadToPath([], "/api/agents"),
    "an unrestricted key (no scopes) is still governed by its owner's role, not by this floor");
  ok(keyAllowsReadToPath(["admin"], "/api/agents"), "an admin-scoped key still reads everything");
  ok(keyAllowsReadToPath(["read:logs"], "/api/health"),
    "a path outside every sensitive namespace still falls through to the lenient default");
  ok(!keyAllowsReadToPath(["read:agents"], "/api/users"),
    "…and read:agents is not a skeleton key for other sensitive namespaces");
}

console.log("\n=== no mounted fleet route escapes the floor ===");
{
  // Ground truth, not a hand-listed set: the same mounts-from-source scan used
  // for the AI read floor. A hand-listed set only ever proves the paths someone
  // remembered, which is how these namespaces were missed in the first place.
  const mounted = new Set<string>();
  const dirs = [join(ROOT, "server"), join(ROOT, "server", "routes")];
  for (const dir of dirs) {
    let names: string[] = [];
    try { names = readdirSync(dir).filter((n) => n.endsWith(".ts")); } catch { continue; }
    for (const f of names) {
      const src = readFileSync(join(dir, f), "utf8");
      for (const m of src.matchAll(/app\.get\(\s*["'](\/api\/(?:agents?|agent-[a-z0-9-]+|fleet)[a-z0-9-]*)/g)) {
        mounted.add(m[1]);
      }
    }
  }
  ok(mounted.size > 0, `the scan found agent/fleet GET mounts to check  [${mounted.size}]`);

  // Ask the real matcher rather than re-implementing its prefix boundary, so the
  // two cannot drift apart. /api/agents/logs is an INGEST path (write:logs) and
  // is not a fleet read; it is excluded by name with that reason.
  const uncovered = [...mounted]
    .filter((p) => p !== "/api/agents/logs")
    .filter((p) => keyAllowsReadToPath(["read:logs"], p))
    .sort();
  ok(uncovered.length === 0,
    `no mounted agent/fleet GET escapes the read floor${uncovered.length ? ` — uncovered: ${uncovered.join(", ")}` : ""}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
