/** ExSIEM — release regression test. */
/**
 * Every dependency advisory fixed in round 3 of Assessment 110 stays fixed — in
 * the WHOLE graph (development included), in BOTH lockfiles, with no network.
 *
 * Why this exists next to tests/production-advisories-are-fixed-or-excepted.test.ts:
 * that gate (and the live tools/production-advisory-gate.mjs) only ever looks at
 * the production closure. The 2.1404.0 assessment counted 8 high, 13 moderate and
 * 2 low advisories in the full graph — vite, the build's postcss/tailwind chain,
 * c8's glob/minimatch, puppeteer's extract-zip/basic-ftp/zod — and nothing in the
 * suite would have noticed any of them coming back: a `pnpm install` that dropped
 * an override, a `regenerate-npm-lock` run that re-nested an old copy (npm did
 * exactly that with a version-range override key while this was being fixed), or
 * a revert of the vite 6 / puppeteer 25 upgrades.
 *
 * Ground truth is the two lockfiles, read whole: every `packages` entry of
 * package-lock.json and every `packages` key of pnpm-lock.yaml. A version of a
 * listed package inside its advisory's vulnerable range, in either file, fails.
 *
 * It also holds the configuration that produces those lockfiles: each override
 * that carries a fix is declared for npm (package.json "overrides") AND for pnpm
 * (pnpm-workspace.yaml) with the same target, and each direct upgrade's
 * package.json range cannot admit a vulnerable version.
 *
 * And it keeps the one advisory that could NOT be fixed honest: deepmerge
 * (GHSA-gcqx-w48m-w2h4, low) has no patched release at all. It is listed as
 * deferred, and the gate fails when that stops being true in either direction —
 * a new copy outside the recorded version, or the package gone (then delete the
 * deferral).
 *
 * Run: npx tsx tests/fixed-advisories-stay-fixed.test.ts   (no database, no network)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";
import { compareVersions, satisfies } from "../tools/lib/advisory-policy.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");

type Fixed = {
  id: string; package: string; severity: string; vulnerable: string;
  via: string; fixedBy: string;
  /** How the fix is carried: an override (same key on both sides) or a direct upgrade. */
  override?: { npm: string[]; pnpm: string; target: string };
  direct?: { name: string };
};

// Ranges and severities are the ones `pnpm audit --json` / `npm audit --json`
// reported against 2.1404.0 (2026-11-05). A fixed advisory STAYS here — that is
// what catches a regeneration back onto the vulnerable version.
const FIXED: Fixed[] = [
  { id: "GHSA-67mh-4wv8-2f99", package: "esbuild", severity: "moderate", vulnerable: "<=0.24.2",
    via: "PRODUCTION: drizzle-kit > @esbuild-kit/esm-loader > @esbuild-kit/core-utils (0.18.20); dev: vite 5 (0.21.5)",
    fixedBy: "override @esbuild-kit/core-utils' esbuild to the build's 0.25.12; vite 6 asks for ^0.25.0",
    override: { npm: ["@esbuild-kit/core-utils", "esbuild"], pnpm: "@esbuild-kit/core-utils>esbuild", target: "^0.25.12" } },
  ...["GHSA-4w7w-66w2-5vf9", "GHSA-v6wh-96g9-6wx3", "GHSA-fx2h-pf6j-xcff"].map((id) => ({
    id, package: "vite", severity: "moderate", vulnerable: id === "GHSA-4w7w-66w2-5vf9" ? "<=6.4.1" : "<=6.4.2",
    via: "direct devDependency", fixedBy: "vite 5.4.21 → 6.4.5", direct: { name: "vite" } })),
  ...[["GHSA-587h-7wmj-h5pm", "high"], ["GHSA-698v-4r3x-3vcv", "moderate"], ["GHSA-r825-w8mm-5pxw", "moderate"],
      ["GHSA-rq7h-c2jc-7f22", "moderate"], ["GHSA-9jrq-w75r-8gcw", "low"]].map(([id, severity]) => ({
    id, package: "vite", severity, vulnerable: "<=6.4.3",
    via: "direct devDependency", fixedBy: "vite 5.4.21 → 6.4.5", direct: { name: "vite" } })),
  ...[["GHSA-6j4f-fj2g-mc7p", "high", "<5.0.10"], ["GHSA-qhr7-859c-m2p7", "high", "<5.0.11"], ["GHSA-q2hr-2g5m-vwhr", "moderate", "<5.0.12"]]
    .map(([id, severity, upper]) => ({
      id, package: "brace-expansion", severity, vulnerable: `>=4.0.0 ${upper}`,
      via: "c8 > test-exclude > minimatch; eslint; typescript-eslint", fixedBy: "override to ^5.0.12",
      override: { npm: ["brace-expansion"], pnpm: "brace-expansion", target: "^5.0.12" } })),
  { id: "GHSA-g3hv-75wg-m249", package: "minimatch", severity: "moderate", vulnerable: ">=7.0.0 <11.0.1",
    via: "eslint, @eslint/config-array, typescript-eslint, c8 > test-exclude, glob",
    fixedBy: "override to ^11.0.3 (the v11 matcher is the fix; upstream will not backport it); raised to ^11.0.8 on 2026-12-28",
    override: { npm: ["minimatch"], pnpm: "minimatch", target: "^11.0.8" } },
  // 2026-12-28 — found by `npm audit` in the release report on c209b38 (8 flagged
  // entries: 1 critical, 1 high, 6 moderate; all in the development tree, none
  // with --omit=dev). Each was raised inside its own major.
  ...[["GHSA-cf2h-pxjq-68xw", "high", ">=11.0.0 <=11.0.6"], ["GHSA-c859-jr93-m5j4", "moderate", ">=7.4.0 <=11.0.7"], ["GHSA-hqmv-qgp3-jx75", "moderate", ">=11.0.3 <=11.0.7"]]
    .map(([id, severity, vulnerable]) => ({
      id, package: "minimatch", severity, vulnerable,
      via: "eslint, typescript-eslint, c8 > test-exclude, glob", fixedBy: "override raised to ^11.0.8",
      override: { npm: ["minimatch"], pnpm: "minimatch", target: "^11.0.8" } })),
  ...[["GHSA-ghv9-86vm-4v8m", "critical", ">=7.0.0 <7.1.0"], ["GHSA-m6qr-m48x-3xhh", "high", ">=7.0.4 <7.1.0"], ["GHSA-w3gc-668g-rf8f", "high", ">=7.0.0 <7.1.1"]]
    .map(([id, severity, vulnerable]) => ({
      id, package: "cross-spawn", severity, vulnerable,
      via: "eslint; c8 > foreground-child (Windows batch-file injection — development tooling only)", fixedBy: "override to ^7.1.2",
      override: { npm: ["cross-spawn"], pnpm: "cross-spawn", target: "^7.1.2" } })),
  ...[["GHSA-qxr8-q827-836c", ">=13.0.5 <=14.0.5"], ["GHSA-c6wh-w8c3-cv3g", ">=14.0.0 <14.0.6"]].map(([id, vulnerable]) => ({
    id, package: "glob", severity: "moderate", vulnerable,
    via: "c8 > test-exclude", fixedBy: "override raised to ^14.0.6",
    override: { npm: ["glob"], pnpm: "glob", target: "^14.0.6" } })),
  { id: "GHSA-67xj-gfww-g738", package: "postcss-selector-parser", severity: "moderate", vulnerable: ">=4.0.0-rc.0 <6.1.6",
    via: "tailwindcss 3, postcss-nested, @tailwindcss/typography", fixedBy: "override raised to ^6.1.6",
    override: { npm: ["postcss-selector-parser"], pnpm: "postcss-selector-parser", target: "^6.1.6" } },
  { id: "GHSA-rfgr-cjwv-66j6", package: "semver", severity: "moderate", vulnerable: ">=6.0.0 <6.3.2",
    via: "@babel/core and friends (6.x)", fixedBy: "override semver 6 to ^6.3.2",
    override: { npm: ["semver@6"], pnpm: "semver@<6.3.2", target: "^6.3.2" } },
  { id: "GHSA-rfgr-cjwv-66j6", package: "semver", severity: "moderate", vulnerable: ">=7.0.0 <7.8.6",
    via: "make-dir, typescript-eslint (7.x)", fixedBy: "override semver 7 to ^7.8.6",
    override: { npm: ["semver@7"], pnpm: "semver@>=7.0.0 <7.8.6", target: "^7.8.6" } },
  { id: "GHSA-3g3m-2fjr-6pw4", package: "glob", severity: "moderate", vulnerable: ">=9.0.0 <=14.0.1",
    via: "c8 > test-exclude", fixedBy: "override to ^14.0.3; raised to ^14.0.6 on 2026-12-28",
    override: { npm: ["glob"], pnpm: "glob", target: "^14.0.6" } },
  { id: "GHSA-68fv-2mgg-jv7q", package: "source-map-js", severity: "high", vulnerable: ">=1.0.0 <1.2.2",
    via: "postcss, @tailwindcss/node", fixedBy: "override to ^1.2.2",
    override: { npm: ["source-map-js"], pnpm: "source-map-js", target: "^1.2.2" } },
  { id: "GHSA-rj75-hqrm-r3gf", package: "postcss-selector-parser", severity: "moderate", vulnerable: "<6.1.5",
    via: "tailwindcss 3, postcss-nested, @tailwindcss/typography (exact 6.0.10)", fixedBy: "override to ^6.1.5; raised to ^6.1.6 on 2026-12-28",
    override: { npm: ["postcss-selector-parser"], pnpm: "postcss-selector-parser", target: "^6.1.6" } },
  // puppeteer 25 dropped extract-zip (modern-tar) and made proxy-agent an
  // optional peer, so neither of these is installed any more; chromium-bidi 157
  // moved to zod 4. extract-zip has NO patched release — removal is the fix.
  ...["GHSA-jmr9-qjv8-65gv", "GHSA-7pqw-9j4j-h8q3"].map((id) => ({
    id, package: "extract-zip", severity: "high", vulnerable: "<=2.0.1",
    via: "puppeteer 24 > @puppeteer/browsers", fixedBy: "puppeteer 24 → 25.16.0 (no extract-zip)", direct: { name: "puppeteer" } })),
  { id: "GHSA-c475-qrg2-pj4r", package: "basic-ftp", severity: "high", vulnerable: "<=6.2.0",
    via: "puppeteer 24 > @puppeteer/browsers > proxy-agent > pac-proxy-agent > get-uri",
    fixedBy: "puppeteer 24 → 25.16.0 (proxy-agent is an optional peer, not installed)", direct: { name: "puppeteer" } },
  { id: "GHSA-mrhx-c7xc-m3w5", package: "zod", severity: "high", vulnerable: "<4.6.6",
    via: "puppeteer 24 > chromium-bidi (zod 3.25.76); the direct zod was already 4.6.7",
    fixedBy: "puppeteer 24 → 25.16.0 (chromium-bidi asks for zod ^4.6.5)", direct: { name: "puppeteer" } },
  // Reported by the live production gate on 2026-12-23, after round 3.
  { id: "GHSA-6746-99mh-37fc", package: "axios", severity: "high", vulnerable: ">=1.7.6 <1.21.0",
    via: "PRODUCTION: @sendgrid/client, @slack/web-api",
    fixedBy: "override to ^1.22.0 (1.22.0, 2026-12-02, is the newest fixed release outside the release-age window)",
    override: { npm: ["axios"], pnpm: "axios", target: "^1.22.0" } },
  // Reported by the live production gate on 2026-12-31.
  { id: "GHSA-2xrw-5p2q-h55j", package: "js-yaml", severity: "high", vulnerable: ">=4.0.0 <4.3.3",
    via: "PRODUCTION: direct dependency", fixedBy: "js-yaml ^4.3.2 → ^4.3.3 (2026-12-06)", direct: { name: "js-yaml" } },
  ...["GHSA-rx28-c24h-x234", "GHSA-w7p6-25gg-jppr"].map((id) => ({
    id, package: "ws", severity: "high", vulnerable: ">=8.0.0 <8.23.2",
    via: "PRODUCTION: direct dependency", fixedBy: "ws ^8.23.0 → ^8.23.4 (2026-12-18)", direct: { name: "ws" } })),
  ...["GHSA-rx28-c24h-x234", "GHSA-w7p6-25gg-jppr"].map((id) => ({
    id, package: "ws", severity: "high", vulnerable: "<5.2.9",
    via: "PRODUCTION: @dsnp/parquetjs > thrift 0.23.0 (ws ^5.2.3)",
    // Carried by the thrift entry's override; the lockfile check above is what holds it.
    fixedBy: "the thrift override below: thrift 0.24.0 asks for ws ^8.21.0, so no ws 5 is installed" })),
  { id: "GHSA-8cj2-994r-9fpq", package: "thrift", severity: "high", vulnerable: "<0.24.0",
    via: "PRODUCTION: @dsnp/parquetjs (exact 0.23.0)", fixedBy: "override to 0.24.0 (2026-07-11)",
    override: { npm: ["thrift"], pnpm: "thrift", target: "0.24.0" } },
];

// No patched version exists. Recorded, not hidden: the gate fails if this stops
// being exactly true, so the record cannot outlive the fact.
const DEFERRED = [
  { id: "GHSA-gcqx-w48m-w2h4", package: "deepmerge", severity: "low", vulnerable: ">=4.2.0 <=4.3.1", locked: ["4.3.1"],
    why: "no patched deepmerge has been published (the advisory's patched range is empty, 4.3.1 is the latest release); reached only via @sendgrid/mail > @sendgrid/helpers, whose current 8.x still depends on it. Low severity, below the production gate's moderate floor." },
];

/** Every version of every package in package-lock.json. */
function npmVersions(lock: any): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const [key, entry] of Object.entries<any>(lock?.packages ?? {})) {
    if (!key || entry?.link) continue;
    const at = key.lastIndexOf("node_modules/");
    if (at < 0) continue;
    const name = key.slice(at + "node_modules/".length);
    if (!entry?.version) continue;
    if (!out.has(name)) out.set(name, new Set());
    out.get(name)!.add(entry.version);
  }
  return out;
}

/** Every version of every package in pnpm-lock.yaml's `packages` map. */
function pnpmVersions(lock: any): { versions: Map<string, Set<string>>; unparsed: string[] } {
  const out = new Map<string, Set<string>>();
  const unparsed: string[] = [];
  for (const key of Object.keys(lock?.packages ?? {})) {
    const at = key.indexOf("@", 1);
    if (at < 0) { unparsed.push(key); continue; }
    const name = key.slice(0, at);
    const version = key.slice(at + 1).replace(/\(.*$/, "");
    if (!/^\d+\.\d+\.\d+/.test(version)) { unparsed.push(key); continue; }
    if (!out.has(name)) out.set(name, new Set());
    out.get(name)!.add(version);
  }
  return { versions: out, unparsed };
}

const inRange = (versions: Map<string, Set<string>>, pkg: string, range: string) =>
  [...(versions.get(pkg) ?? [])].filter((v) => satisfies(v, range)).sort(compareVersions);

/** Lowest version a caret/tilde/exact/>= spec admits — enough for the specs this repo uses. */
function floorOf(spec: string): string | null {
  const m = /^(?:\^|~|>=)?\s*(\d+\.\d+\.\d+)$/.exec(spec.trim());
  return m ? m[1] : null;
}

console.log("\n=== 1. the readers see what is there before they are trusted ===");
{
  const npmFixture = { packages: { "": { version: "1.0.0" }, "node_modules/a": { version: "1.0.0" },
    "node_modules/b/node_modules/a": { version: "0.9.0" }, "node_modules/@s/c": { version: "2.0.0" },
    "node_modules/l": { link: true, resolved: "x" } } };
  const n = npmVersions(npmFixture);
  ok(JSON.stringify([...(n.get("a") ?? [])].sort()) === '["0.9.0","1.0.0"]' && n.get("@s/c")?.has("2.0.0") && !n.has(""),
    "npm reader: a nested copy and a scoped name are both read; the root and links are not packages");
  const p = pnpmVersions({ packages: { "a@1.0.0": {}, "a@0.9.0": {}, "@s/c@2.0.0": {}, "ws@8.22.0(bufferutil@4.1.0)": {} } });
  ok(JSON.stringify([...(p.versions.get("a") ?? [])].sort()) === '["0.9.0","1.0.0"]' && p.versions.get("@s/c")?.has("2.0.0") && p.versions.get("ws")?.has("8.22.0"),
    "pnpm reader: every version of a name, scoped keys, and a peer suffix is not part of the version");
  ok(inRange(n, "a", "<1.0.0").join() === "0.9.0" && satisfies("13.0.6", ">=9.0.0 <=14.0.1") && !satisfies("14.0.3", ">=9.0.0 <=14.0.1"),
    "the range check finds the nested vulnerable copy and passes the fixed one");
  ok(floorOf("^6.4.5") === "6.4.5" && floorOf("^5.4.19") === "5.4.19" && floorOf("latest") === null, "spec floors parse; an unparseable spec is not guessed");
}

const pkg = JSON.parse(read("package.json"));
const npmLock = JSON.parse(read("package-lock.json"));
const pnpmLock: any = loadYaml(read("pnpm-lock.yaml"));
const workspace: any = loadYaml(read("pnpm-workspace.yaml"));
const npm = npmVersions(npmLock);
const pnpm = pnpmVersions(pnpmLock);

console.log("\n=== 2. both lockfiles were read whole — development graph included ===");
{
  const npmEntries = [...npm.values()].reduce((s, v) => s + v.size, 0);
  const pnpmEntries = [...pnpm.versions.values()].reduce((s, v) => s + v.size, 0);
  ok(npmEntries > 800 && pnpmEntries > 800, `both graphs are plausibly whole (npm ${npmEntries} name@versions, pnpm ${pnpmEntries})`);
  ok(pnpm.unparsed.length === 0, `every pnpm-lock.yaml packages key parsed${pnpm.unparsed.length ? `: ${pnpm.unparsed.slice(0, 5).join(", ")}` : ""}`);
  ok(["vite", "typescript", "eslint", "c8", "puppeteer"].every((d) => npm.has(d) && pnpm.versions.has(d)),
    "development-only packages (vite, typescript, eslint, c8, puppeteer) are in both — this is the full graph, not the production one");
}

console.log("\n=== 3. no fixed advisory is back, in either lockfile ===");
for (const a of FIXED) {
  const n = inRange(npm, a.package, a.vulnerable);
  const p = inRange(pnpm.versions, a.package, a.vulnerable);
  const present = [...new Set([...(npm.get(a.package) ?? []), ...(pnpm.versions.get(a.package) ?? [])])].sort(compareVersions).join(", ") || "not installed";
  ok(n.length === 0 && p.length === 0,
    `${a.package} ${a.id} (${a.severity}, ${a.vulnerable}): ${n.length + p.length === 0 ? `fixed — locked ${present}` : `BACK — npm ${n.join(", ") || "—"}, pnpm ${p.join(", ") || "—"} (via ${a.via}; was fixed by ${a.fixedBy})`}`);
}

console.log("\n=== 4. each fix is declared to BOTH package managers ===");
{
  const npmOverrides = pkg.overrides ?? {};
  const pnpmOverrides = workspace?.overrides ?? {};
  const seen = new Set<string>();
  for (const a of FIXED) {
    if (a.override && !seen.has(a.override.pnpm)) {
      seen.add(a.override.pnpm);
      const npmVal = a.override.npm.reduce((o: any, k) => (o == null ? undefined : o[k]), npmOverrides);
      ok(npmVal === a.override.target,
        `npm: package.json overrides ${a.override.npm.map((k) => `["${k}"]`).join("")} = ${a.override.target} (got ${JSON.stringify(npmVal)})`);
      ok(pnpmOverrides[a.override.pnpm] === a.override.target,
        `pnpm: pnpm-workspace.yaml overrides["${a.override.pnpm}"] = ${a.override.target} (got ${JSON.stringify(pnpmOverrides[a.override.pnpm])})`);
      ok(!satisfies(floorOf(a.override.target) ?? "0.0.0", a.vulnerable),
        `…and ${a.override.target} cannot resolve inside ${a.vulnerable}`);
    }
    if (a.direct && !seen.has(`direct:${a.direct.name}:${a.package}`)) {
      seen.add(`direct:${a.direct.name}:${a.package}`);
      const spec = pkg.devDependencies?.[a.direct.name] ?? pkg.dependencies?.[a.direct.name];
      const floor = spec ? floorOf(spec) : null;
      if (a.direct.name === a.package) {
        ok(!!floor && !satisfies(floor, a.vulnerable),
          `${a.direct.name} "${spec}" cannot resolve inside ${a.vulnerable} (${a.id})`);
      } else {
        // puppeteer: the vulnerable package is transitive; what matters is the major that dropped it.
        ok(!!floor && compareVersions(floor, "25.16.0") >= 0,
          `${a.direct.name} "${spec}" is at least 25.16.0, the release whose tree has no ${a.package} inside ${a.vulnerable} (${a.id})`);
      }
    }
  }
  // An override that crossed a major (minimatch 10 → 11, glob 13 → 14) is only
  // safe while it is the ONLY copy: a second copy of another major would be a
  // dependency asking for something the override silently replaces.
  for (const name of ["minimatch", "glob", "brace-expansion", "source-map-js", "postcss-selector-parser"]) {
    const majors = (m: Map<string, Set<string>>) => new Set([...(m.get(name) ?? [])].map((v) => v.split(".")[0]));
    ok(majors(npm).size <= 1 && majors(pnpm.versions).size <= 1,
      `${name}: one major in each lockfile (npm ${[...(npm.get(name) ?? [])].join(", ")}; pnpm ${[...(pnpm.versions.get(name) ?? [])].join(", ")})`);
  }
}

console.log("\n=== 5. the deferred advisory is exactly as recorded ===");
for (const d of DEFERRED) {
  const locked = [...new Set([...inRange(npm, d.package, d.vulnerable), ...inRange(pnpm.versions, d.package, d.vulnerable)])].sort(compareVersions);
  ok(locked.length > 0,
    `${d.package} ${d.id}: still locked inside ${d.vulnerable} (${locked.join(", ") || "nothing"}) — if not, the deferral is stale: delete it`);
  ok(JSON.stringify(locked) === JSON.stringify(d.locked),
    `…at exactly the recorded ${d.locked.join(", ")} (locked ${locked.join(", ") || "nothing"}) — a different version is a new decision`);
  ok(d.why.length > 40, `…with the reason written down: ${d.why.slice(0, 90)}…`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} fixed-advisories-stay-fixed: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
