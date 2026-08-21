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
for (const key of ["d3-color", "form-data", "ip-address", "axios", "body-parser",
                   "read-cache", "is-unsafe", "electron-to-chromium"]) {
  ok(npmOverrides[key] === pnpmOverrides[key],
    `"${key}" is pinned identically by npm and pnpm (${npmOverrides[key]} vs ${pnpmOverrides[key]})`);
}

console.log("\n=== 4. the supply-chain release-age policy is declared in the repo ===");
// B52-INST-001: Build 52 could not be installed under a hardened pnpm policy
// because the lockfile had floated onto three packages published the day before
// the artifact was cut. The policy existed only in the auditor's environment;
// declaring it here is what stops a release being resolved that way again.
const minAge = Number(workspace?.minimumReleaseAge ?? 0);
ok(minAge >= 1440,
  `pnpm-workspace.yaml declares minimumReleaseAge of at least a day (got ${minAge || "none"} minutes)`);

// Exclusions are allowed but must stay few and deliberate — an exclusion list
// that grows is the policy being dismantled one package at a time.
const excluded: string[] = workspace?.minimumReleaseAgeExclude ?? [];
ok(Array.isArray(excluded) && excluded.length <= 3,
  `the release-age exclusion list is short and deliberate (${excluded.length}: ${excluded.join(", ") || "none"})`);
// Anything excluded from the age policy must be pinned instead, or it is simply
// unguarded: the exclusion says "do not check this", so something else has to
// decide which version ships.
for (const name of excluded) {
  ok(typeof pnpmOverrides[name] === "string" && /^\d+\.\d+\.\d+$/.test(pnpmOverrides[name]),
    `"${name}" is excluded from the age policy, so it carries an exact pin instead (got ${pnpmOverrides[name] ?? "no pin"})`);
}

// The three entries the audit found. Each is pinned to a version that predates
// the release-age window rather than left to float onto the newest publish.
ok(pnpmOverrides["read-cache"] === "1.0.0",
  "read-cache is pinned to 1.0.0 (2016) — 1.0.1/1.0.2 both appeared hours before the Build 52 artifact after a decade of dormancy");
ok(pnpmOverrides["is-unsafe"] === "2.0.0",
  "is-unsafe is pinned to 2.0.0 — it sits in the RUNTIME graph via @google-cloud/storage > fast-xml-parser, and 2.0.2 was a day old at release");

console.log("\n=== 5. the release-age gate can actually see the whole lockfile ===");
// B54-INST-001. Build 54 shipped 34 lockfile entries younger than the declared
// window while `pnpm audit:age` reported clean, for two compounding reasons:
// the gate defaulted to "only what changed against HEAD", and its lockfile
// parser silently skipped every scoped package (pnpm QUOTES keys beginning with
// `@`) and collapsed multi-version packages by keying on name alone. It read
// 569 of 1,065 entries and called the remainder clean.
//
// These assertions are the offline half — they cannot ask the registry how old
// anything is, but they can prove the gate is pointed at the whole artifact.
// Without them the network check remains free to grade a subset.
{
  const auditSrc = readFileSync(new URL("../tools/supply-chain-age-audit.mjs", import.meta.url), "utf8");
  const lock = readFileSync(new URL("../pnpm-lock.yaml", import.meta.url), "utf8");

  ok(/const checkChangedOnly = process\.argv\.includes\("--changed"\)/.test(auditSrc) &&
     /const checkAll = !checkChangedOnly/.test(auditSrc),
    "the age gate checks every locked entry by default (--changed is opt-in, not the default)");

  // The parser must not be able to under-count in silence.
  ok(/refusing to audit a subset and call it clean/.test(auditSrc),
    "the lockfile parser fails loudly when it finds fewer packages than the file declares");
  ok(/out\.set\(`\$\{m\[1\]\}@\$\{version\}`/.test(auditSrc),
    "the parser keys by name@version, so a package locked at several versions is fully checked");

  // Reproduce the parse here and hold it against the file's own count. This is
  // the assertion that would have caught the original defect on its own.
  const start = lock.indexOf("\npackages:");
  const snapAt = lock.indexOf("\nsnapshots:", start);
  const section = lock.slice(start, snapAt > 0 ? snapAt : undefined);
  const keys = new Set<string>();
  for (const m of section.matchAll(/^ {2}'?((?:@[^/\s']+\/)?[^@\s'/][^@\s']*)@([^:\s']+)'?:$/gm)) {
    keys.add(`${m[1]}@${m[2].replace(/\(.*$/, "")}`);
  }
  const declared = (section.match(/^ {4}resolution: \{/gm) ?? []).length;
  ok(declared > 500, `the lockfile has a plausible number of entries (${declared})`);
  ok(keys.size >= declared,
    `the audit's key matcher sees every locked entry (${keys.size} parsed vs ${declared} declared)`);
  // Scoped packages are the class that was invisible; assert one is reachable.
  ok([...keys].some(k => k.startsWith("@aws-sdk/")),
    "scoped packages (pnpm quotes their keys) are parsed, not skipped");

  // An exclusion is a hole in the policy. None is the goal; any that exists
  // must at least be pinned, which section 4 already asserts.
  ok(excluded.length === 0,
    `the release-age policy has no exclusions (${excluded.length ? excluded.join(", ") : "none"})`);
}

console.log(`\n=== dependency-overrides-parity: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
