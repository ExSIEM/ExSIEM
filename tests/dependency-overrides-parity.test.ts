/**
 * Dependency-override parity: npm and pnpm must resolve the SAME patched
 * versions, and the configuration must be in the shape each package manager
 * actually reads.
 *
 * History (B34 P1 → B35 P3-04): the advisory pins lived only in package.json
 * "overrides", which pnpm ignores entirely — so `pnpm audit --prod` kept
 * reporting the d3-color ReDoS (GHSA-36jr-mh4h-2g58) and uuid bounds bug
 * (GHSA-w5hq-g745-h8pq) that npm installs had long since patched. The first
 * fix added a "pnpm" field to package.json, which pnpm >= 10 ALSO ignores
 * (with a warning on every invocation — itself flagged by the B35 audit).
 * The shape pnpm >= 10 reads is pnpm-workspace.yaml.
 *
 * This gate pins all three facts so the remediation cannot silently rot:
 *   1. package.json has NO "pnpm" field — it is dead config that pnpm warns
 *      about on every install/test/build invocation.
 *   2. pnpm-workspace.yaml exists and carries the advisory-critical pins.
 *   3. package.json "overrides" (the npm side) carries the same pins.
 *
 * Run: npx tsx tests/dependency-overrides-parity.test.ts
 */
import { readFileSync } from "fs";
import { load as loadYaml } from "js-yaml";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
let workspace: any = null;
try { workspace = loadYaml(readFileSync(new URL("../pnpm-workspace.yaml", import.meta.url), "utf8")); } catch { /* asserted below */ }

console.log("\n=== 1. no dead package-manager config ===");
ok(!("pnpm" in pkg),
  'package.json has no "pnpm" field — pnpm >= 10 ignores it and prints an ignored-config warning on every invocation (B35 P3-04)');

console.log("\n=== 2. pnpm reads its overrides from pnpm-workspace.yaml ===");
ok(!!workspace && typeof workspace === "object",
  "pnpm-workspace.yaml exists and parses");
const pnpmOverrides: Record<string, string> = workspace?.overrides ?? {};
ok(Object.keys(pnpmOverrides).length > 0, "…and declares an overrides block");

// The advisory-critical pins. Keys differ between the two managers where their
// selector syntax differs (npm nests subtree scopes; pnpm uses selectors), so
// each is asserted in its manager's own shape.
ok(pnpmOverrides["d3-color"] === "^3.1.0",
  "pnpm pins d3-color ^3.1.0 (GHSA-36jr-mh4h-2g58 ReDoS below 3.1.0)");
ok(pnpmOverrides["uuid@<11.1.1"] === "^11.1.1",
  "pnpm pins uuid <11.1.1 → ^11.1.1 via a range selector (GHSA-w5hq-g745-h8pq; the vulnerable copy sits two levels below @google-cloud/storage, out of reach of a parent>child selector)");
ok(pnpmOverrides["ip-address"] === "^10.4.0", "pnpm pins ip-address ^10.4.0");
ok(pnpmOverrides["postcss>nanoid"] === "^3.3.18", "pnpm pins postcss's nanoid ^3.3.18");
ok(pnpmOverrides["form-data"] === "^4.0.6", "pnpm pins form-data ^4.0.6");

console.log("\n=== 3. the npm side carries the same pins ===");
const npmOverrides: Record<string, any> = pkg.overrides ?? {};
ok(npmOverrides["d3-color"] === "^3.1.0", "npm pins d3-color ^3.1.0");
ok(npmOverrides["@google-cloud/storage"]?.uuid === "^11.1.1",
  "npm pins @google-cloud/storage's uuid subtree to ^11.1.1");
ok(npmOverrides["ip-address"] === "^10.4.0", "npm pins ip-address ^10.4.0");
ok(npmOverrides["postcss"]?.nanoid === "^3.3.18", "npm pins postcss's nanoid ^3.3.18");
ok(npmOverrides["form-data"] === "^4.0.6", "npm pins form-data ^4.0.6");

// Shared simple pins must not drift apart between the two blocks.
for (const key of ["d3-color", "form-data", "ip-address", "axios", "body-parser"]) {
  ok(npmOverrides[key] === pnpmOverrides[key],
    `"${key}" is pinned identically by npm and pnpm (${npmOverrides[key]} vs ${pnpmOverrides[key]})`);
}

console.log(`\n=== dependency-overrides-parity: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
