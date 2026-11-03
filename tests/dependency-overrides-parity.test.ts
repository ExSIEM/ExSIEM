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
ok(pnpmOverrides["ip-address"] === "^10.7.4",
  "pnpm pins ip-address ^10.7.4 (SC-101-01: cross-family subnet comparison + parse-diagnostic DoS below 10.7.1; EXSIEM-109-004 / GHSA-rxp7-6hxx-x8q5: quadratic zone-identifier scan through 10.7.3)");
ok(pnpmOverrides["postcss>nanoid"] === "^3.3.18", "pnpm pins postcss's nanoid ^3.3.18");
ok(pnpmOverrides["form-data"] === "^4.0.6", "pnpm pins form-data ^4.0.6");
ok(pnpmOverrides["proxy-addr"] === "^2.0.8",
  "pnpm pins proxy-addr ^2.0.8 (GHSA-jqcg-44mw-7w3h: an IPv4-mapped IPv6 peer spoofs its way inside a `trust proxy` subnet below 2.0.8; express 4.22 asks for ~2.0.7)");
ok(pnpmOverrides["follow-redirects"] === "^1.16.2",
  "pnpm pins follow-redirects ^1.16.2 (EXSIEM-109-004 / GHSA-q3jh-wrc6-jgq8 + GHSA-8r9p-f939-6h3c on 1.16.0, then GHSA-mrwp-f3q8-3g9p on 1.16.0–1.16.1: credential headers survive a cross-origin redirect; reached via axios)");

console.log("\n=== 3. the npm side carries the same pins ===");
const npmOverrides: Record<string, any> = pkg.overrides ?? {};
ok(npmOverrides["d3-color"] === "^3.1.0", "npm pins d3-color ^3.1.0");
ok(npmOverrides["@google-cloud/storage"]?.uuid === "^11.1.1",
  "npm pins @google-cloud/storage's uuid subtree to ^11.1.1");
ok(npmOverrides["ip-address"] === "^10.7.4", "npm pins ip-address ^10.7.4");
ok(npmOverrides["follow-redirects"] === "^1.16.2", "npm pins follow-redirects ^1.16.2");
ok(npmOverrides["postcss"]?.nanoid === "^3.3.18", "npm pins postcss's nanoid ^3.3.18");
ok(npmOverrides["form-data"] === "^4.0.6", "npm pins form-data ^4.0.6");
ok(npmOverrides["proxy-addr"] === "^2.0.8", "npm pins proxy-addr ^2.0.8");

// Shared simple pins must not drift apart between the two blocks.
for (const key of ["d3-color", "form-data", "ip-address", "axios", "moment", "body-parser", "qs", "proxy-addr",
                   "follow-redirects", "read-cache", "is-unsafe", "electron-to-chromium"]) {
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

console.log("\n=== 6. no root override conflicts with a direct dependency (B57-INST-001) ===");
// THE BLOCKER THIS SECTION EXISTS FOR. npm refuses to build a tree when the
// project root overrides one of its OWN direct dependencies to something other
// than what that dependency already asks for. arborist's rule, verbatim
// (node.js assertRootOverrides): for every edge out of the project root,
//
//     if (edge.spec !== edge.rawSpec && !edge.spec.startsWith('$')) throw EOVERRIDE
//
// The Build 54 release-age pins were written as root overrides, and five of the
// packages they pinned — @aws-sdk/client-s3, uuid, openid-client, input-otp and
// @types/pg — are also direct dependencies. So `npm ci` threw before touching
// the network, and install.sh runs `npm ci` whenever a package-lock.json is
// present: no new customer could install the shipped artifact at all.
//
// What made it survive three releases is the error npm SHOWS. `npm ci` catches
// the EOVERRIDE from loadVirtual and reports "The `npm ci` command can only
// install with an existing package-lock.json" — a file sitting right there,
// valid, lockfileVersion 3. The real cause only appears under --verbose. So the
// rule is asserted here directly rather than trusted to be legible in CI logs.
//
// The fix is the `$name` form: the override says "whatever the root asks for,
// everywhere in the tree", the pinned version lives in dependencies and nowhere
// else, and the two can no longer disagree because there is only one of them.
{
  const directSpecs: Record<string, string> = {
    ...(pkg.peerDependencies ?? {}), ...(pkg.dependencies ?? {}),
    ...(pkg.optionalDependencies ?? {}), ...(pkg.devDependencies ?? {}),
  };
  const conflicts: string[] = [];
  const refs: Array<[string, string]> = [];

  for (const [name, value] of Object.entries(npmOverrides)) {
    // A nested override ({"postcss": {"nanoid": "..."}}) scopes a SUBTREE and
    // never applies to the root edge, so it cannot conflict.
    if (typeof value !== "string") continue;
    const direct = directSpecs[name];
    if (direct === undefined) continue;
    if (value.startsWith("$")) { refs.push([name, value.slice(1)]); continue; }
    if (value !== direct) conflicts.push(`${name}: direct "${direct}" vs override "${value}"`);
  }

  ok(conflicts.length === 0,
    `no root override conflicts with a direct dependency — npm throws EOVERRIDE and reports it as a missing lockfile${conflicts.length ? ":\n      " + conflicts.join("\n      ") : ""}`);

  // A `$name` reference is only legal if the name resolves, and only useful if
  // what it resolves to is an exact version — `$uuid` pointing at "^13.0.0"
  // would satisfy npm and quietly un-pin the release-age guard it replaced.
  for (const [name, ref] of refs) {
    const target = directSpecs[ref];
    ok(typeof target === "string",
      `override "${name}": "$${ref}" resolves to a declared dependency`);
    ok(typeof target === "string" && /^\d+\.\d+\.\d+(-[\w.]+)?$/.test(target),
      `"${ref}" is pinned to an exact version (${target ?? "unresolved"}) — a range here would leave the tree-wide pin naming a range`);
  }
  // Either legal form is accepted, because npm accepts either: an identical
  // literal spec on both sides, or a `$name` reference. What must not vary is
  // that the five packages which are BOTH release-age pinned and direct
  // dependencies stay pinned to an exact version — a range on either side
  // un-pins the guard while still satisfying npm.
  const pinnedAndDirect = ["@aws-sdk/client-s3", "uuid", "openid-client", "input-otp", "@types/pg"];
  for (const name of pinnedAndDirect) {
    const spec = directSpecs[name];
    ok(typeof spec === "string" && /^\d+\.\d+\.\d+$/.test(spec),
      `${name} is pinned to an exact version (${spec ?? "absent"}) — the release-age pin is only a pin if it names one`);
  }
}

console.log("\n=== 7. the npm lockfile carries the pins, and is age-gated like pnpm's ===");
// The second half of the same defect. package-lock.json had never been
// regenerated after the Build 54 pins landed, so it still resolved
// @aws-sdk/client-s3 3.1106.0, openid-client 6.8.3 and @types/pg 8.20.0 — the
// versions the pins exist to replace — while package.json and pnpm-lock.yaml
// both said otherwise. The npm lock is the one install.sh installs from.
{
  const npmLock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  const rootOf = (name: string) => npmLock.packages?.[`node_modules/${name}`]?.version;
  const directSpecs: Record<string, string> = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };

  for (const name of ["@aws-sdk/client-s3", "uuid", "openid-client", "input-otp", "@types/pg"]) {
    ok(rootOf(name) === directSpecs[name],
      `package-lock.json resolves ${name} to the pinned ${directSpecs[name]} (got ${rootOf(name) ?? "nothing"})`);
    ok(directSpecs[name] === pnpmOverrides[name],
      `${name} is pinned to the same version on both sides (npm ${directSpecs[name]} vs pnpm ${pnpmOverrides[name]})`);
  }

  // npm has no minimumReleaseAge, so regenerating this lock obeys the window
  // only if something makes it: the audit must READ the file, and the
  // regeneration command must apply the cutoff.
  const auditSrc = readFileSync(new URL("../tools/supply-chain-age-audit.mjs", import.meta.url), "utf8");
  ok(/function lockedVersionsNpm\s*\(/.test(auditSrc) &&
     /\{ file: "package-lock\.json", parse: lockedVersionsNpm \}/.test(auditSrc),
    "the release-age gate parses package-lock.json, not only pnpm-lock.yaml");
  ok(/refusing to audit a subset and call it clean/.test(auditSrc.slice(auditSrc.indexOf("function lockedVersionsNpm"))),
    "the npm lockfile parser also fails loudly rather than under-counting");

  const regenSrc = readFileSync(new URL("../tools/regenerate-npm-lock.mjs", import.meta.url), "utf8");
  ok(/minimumReleaseAge/.test(regenSrc) && /--before=/.test(regenSrc),
    "the npm lockfile is regenerated with --before set from the declared window, not by a bare npm install");
  ok(pkg.scripts?.["lock:npm"] === "node tools/regenerate-npm-lock.mjs",
    "…and that command is the documented one (npm run lock:npm)");
}

console.log(`\n=== dependency-overrides-parity: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
