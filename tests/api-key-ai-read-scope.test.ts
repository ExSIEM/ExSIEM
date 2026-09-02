/**
 * An API key must not inherit its owner's access to the AI configuration surface.
 *
 * `read:ai` is ADVERTISED in the key UI as "View AI harness status, models, task
 * assignments, and metrics", and the WRITE floor has always confined these same
 * paths to `manage:ai`. The READ floor never listed them, so they fell through
 * to `keyAllowsReadToPath`'s lenient default and a key scoped `["read:logs"]`
 * could read the entire AI configuration surface: model endpoints and metadata,
 * task routing and system prompts, token-budget usage, per-user AI grants, agent
 * policy. A confused-deputy read of exactly the shape the rest of that list
 * exists to stop.
 *
 * The rule was added in 2.1100.0. Nothing exercised it: `git grep "read:ai" --
 * tests/` returned zero hits, so the floor was one careless edit from silently
 * reverting. This file is that test.
 *
 * The interesting half is the LAST section. A hand-listed set of paths only ever
 * proves the paths someone remembered to list — and that is how "/api/ai-analyst"
 * was missed when the rule was first written (it does not prefix-match "/api/ai"
 * under the `pre` / `pre + "/"` boundary, so it inherited the lenient default
 * along with the rest of the family). So the coverage check reads the mounts out
 * of server/ and requires the rule to cover every one it finds, per CLAUDE.md's
 * preference for ground truth over a pinned copy.
 *
 * Run: npx tsx tests/api-key-ai-read-scope.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(64);

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
const { keyAllowsReadToPath } = await import("../server/apiKeyService");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Representative paths, including a sub-path of each family so the
// `pre + "/"` boundary is exercised and not just exact equality.
const AI_CONFIG_PATHS = [
  "/api/ai-models",
  "/api/ai-models/model-1",
  "/api/ai-task-assignments",
  "/api/ai-task-types",
  "/api/ai-token-budget",
  "/api/ai-model-status",
  "/api/ai-cache-stats",
  "/api/ai-agent/policy",
  "/api/ai-analyst/actions",
  "/api/ai/access-matrix",
  "/api/siem/ai-models",
  "/api/siem/ai-task-assignments",
  "/api/siem/ai-task-types",
  "/api/siem/ai-token-budget",
  "/api/siem/ai-security",
];

console.log("\n=== an unrelated read scope does not reach AI configuration ===");
for (const path of AI_CONFIG_PATHS) {
  ok(!keyAllowsReadToPath(["read:logs"], path), `read:logs is denied ${path}`);
}

console.log("\n=== invoking AI is not the same as reading how AI is configured ===");
for (const path of AI_CONFIG_PATHS) {
  ok(!keyAllowsReadToPath(["use:ai"], path),
    `use:ai is denied ${path} — it means "invoke AI", not "read the configuration"`);
}

console.log("\n=== the scopes that are supposed to work, do ===");
for (const path of AI_CONFIG_PATHS) {
  ok(keyAllowsReadToPath(["read:ai"], path), `read:ai is allowed ${path}`);
  ok(keyAllowsReadToPath(["manage:ai"], path), `manage:ai is allowed ${path}`);
}

console.log("\n=== the surrounding contract is unchanged ===");
{
  ok(keyAllowsReadToPath(["admin"], "/api/ai-models"), "an admin-scoped key still reads everything");
  ok(keyAllowsReadToPath([], "/api/ai-models"),
    "an unrestricted key (no scopes at all) is still governed by its owner's role, not by this floor");
  // /api/health, not /api/offenses — offenses IS a sensitive read namespace in
  // its own right, so using it here asserted the opposite of what it claimed.
  ok(keyAllowsReadToPath(["read:logs"], "/api/health"),
    "a path outside every sensitive namespace still falls through to the lenient default");
  ok(!keyAllowsReadToPath(["read:ai"], "/api/security-logs"),
    "…and read:ai does not become a skeleton key for other sensitive namespaces");
}

console.log("\n=== every AI route actually mounted is covered by the rule ===");
{
  // Ground truth: the AI paths this server really mounts, read out of server/.
  const mounted = new Set<string>();
  for (const f of readdirSync(join(ROOT, "server")).filter((n) => n.endsWith(".ts"))) {
    const src = readFileSync(join(ROOT, "server", f), "utf8");
    for (const m of src.matchAll(/app\.(?:get|post|put|patch|delete)\(\s*["'](\/api\/(?:siem\/)?ai[a-z0-9-]*)/g)) {
      mounted.add(m[1]);
    }
  }
  ok(mounted.size > 0, `the scan found AI route mounts to check  [${mounted.size}]`);

  // A family is covered when a key holding NEITHER read:ai nor manage:ai is
  // refused it. That asks the real matcher rather than re-implementing its
  // prefix boundary here, so the two cannot drift apart.
  const uncovered = [...mounted].filter((p) => keyAllowsReadToPath(["read:logs"], p)).sort();
  ok(uncovered.length === 0,
    `no mounted AI route escapes the read floor${uncovered.length ? ` — uncovered: ${uncovered.join(", ")}` : ""}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
