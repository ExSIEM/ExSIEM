/** ExSIEM — release regression test. */
/**
 * EXSIEM-104-002 (ExSIEM 2.1359.0 Differential Retest, Low/supply-chain,
 * evidence grade supply-chain-audit) — the production dependency tree
 * included `braces@3.0.3` (flagged for CVE-2026-93687, a stack-exhaustion
 * DoS with no published patch at audit time) through
 * `tailwindcss-animate → tailwindcss → chokidar → braces`. The finding was
 * not that ExSIEM's server exposes attacker-controlled brace patterns —
 * `tailwindcss-animate` is a build-time Tailwind config plugin
 * (`tailwind.config.ts`'s `plugins: [require("tailwindcss-animate"), …]`),
 * never imported by server code or bundled into the client runtime, exactly
 * like its sibling `@tailwindcss/typography`, which was already correctly
 * classified. It had simply been declared under `dependencies` instead of
 * `devDependencies`, so it (and its `chokidar`/`braces` build chain) shipped
 * in the PRODUCTION dependency graph that `npm ci --omit=dev` /
 * `pnpm audit --prod` scan, unnecessarily widening the deployed surface.
 *
 * THE FIX: moved `tailwindcss-animate` from `dependencies` to
 * `devDependencies` in package.json (no version change — same `^1.0.7`),
 * and regenerated both lockfiles (`tools/regenerate-npm-lock.mjs` for
 * package-lock.json; `pnpm install --lockfile-only` for pnpm-lock.yaml) so
 * each marks the package `dev`-only.
 *
 * Verified separately (not re-run here — this gate is network-free, ground
 * truth from the committed manifests):
 *   - `npm ci --dry-run` and `pnpm install --frozen-lockfile` both succeed
 *     against the regenerated lockfiles.
 *   - `pnpm audit --prod` reports zero advisories (previously one High:
 *     braces/CVE-2026-93687) — `braces` no longer appears in the production
 *     dependency graph at all.
 *
 * This file pins the classification so a future edit cannot silently move
 * `tailwindcss-animate` (or widen its sibling Tailwind build plugins) back
 * into runtime dependencies without the gate noticing, and checks that both
 * lockfiles agree with package.json's declared section.
 *
 * Run: npx tsx tests/exsiem-104-002-tailwindcss-animate-not-runtime.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ✗ FAIL: ${label}`); }
}

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const npmLock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
const pnpmLockText = readFileSync(new URL("../pnpm-lock.yaml", import.meta.url), "utf8");
const tailwindConfig = readFileSync(new URL("../tailwind.config.ts", import.meta.url), "utf8");

// Every build-only Tailwind plugin this project uses in tailwind.config.ts's
// `plugins: [...]` array — declaring one in runtime `dependencies` repeats
// exactly the mistake this gate exists to catch.
const TAILWIND_BUILD_PLUGINS = ["tailwindcss-animate", "@tailwindcss/typography"];

console.log("=== EXSIEM-104-002: Tailwind build plugins stay out of the production dependency graph ===");
{
  for (const name of TAILWIND_BUILD_PLUGINS) {
    ok(tailwindConfig.includes(name), `${name} is actually used by tailwind.config.ts's plugins (sanity check on the list itself)`);
    ok(pkg.dependencies?.[name] === undefined,
      `${name} is absent from package.json "dependencies" (would ship in a production install)`);
    ok(typeof pkg.devDependencies?.[name] === "string",
      `${name} is declared under package.json "devDependencies" (got ${JSON.stringify(pkg.devDependencies?.[name])})`);
  }
}

console.log("\n=== both lockfiles agree: dev-only, not a production entry ===");
{
  // package-lock.json: the resolved node_modules/tailwindcss-animate entry
  // (keyed by its install path) carries "dev": true once npm knows no
  // top-level production dependency reaches it.
  const npmEntry = npmLock.packages?.["node_modules/tailwindcss-animate"];
  ok(!!npmEntry, "package-lock.json has a resolved entry for tailwindcss-animate");
  ok(npmEntry?.dev === true,
    `package-lock.json marks tailwindcss-animate "dev": true (got ${JSON.stringify(npmEntry?.dev)}) — ` +
    `this is what makes "npm ci --omit=dev" / a production install skip it`);

  // pnpm-lock.yaml: the top-level importer's "dependencies" block (runtime)
  // must NOT list the package; it must appear only in "devDependencies".
  const importersSection = pnpmLockText.split(/^importers:/m)[1] ?? pnpmLockText;
  const depsBlock = /^\s+dependencies:\n([\s\S]*?)(?=^\s+(?:devDependencies|optionalDependencies|peerDependencies):|^importers:|^packages:|\Z)/m.exec(importersSection)?.[1] ?? "";
  const devDepsBlock = /^\s+devDependencies:\n([\s\S]*?)(?=^\s+(?:dependencies|optionalDependencies|peerDependencies):|^importers:|^packages:|\Z)/m.exec(importersSection)?.[1] ?? "";
  ok(!/^\s+tailwindcss-animate:/m.test(depsBlock),
    "pnpm-lock.yaml's importer \"dependencies\" block does not list tailwindcss-animate");
  ok(/^\s+tailwindcss-animate:/m.test(devDepsBlock),
    "pnpm-lock.yaml's importer \"devDependencies\" block lists tailwindcss-animate");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} exsiem-104-002-tailwindcss-animate-not-runtime: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("FAILURES:");
  for (const f of fails) console.log(` - ${f}`);
  process.exit(1);
}
