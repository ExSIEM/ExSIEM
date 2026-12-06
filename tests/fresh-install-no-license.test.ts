/**
 * A fresh install must never require, present, or be gated by a licence key.
 *
 * ExSIEM is AGPLv3 with no feature gating (LICENSING.md). The only key it issues
 * is an optional, short-lived support-access grant that unlocks nothing. So the
 * whole first-run path — installer → login → first-admin setup → onboarding →
 * dashboard — must be reachable with no key at any point.
 *
 * `tests/no-license-wall.test.ts` already pins the App.tsx routing. It is too
 * narrow: it reads ONE file, so it would not have caught a licence gate added to
 * login.tsx or onboarding.tsx, a server-side 402, or — the case that actually
 * happened — an activation screen present in the SHIPPED BUNDLE while the source
 * was clean. An operator hit exactly that: a deployment kept rendering
 * "Activate ExSIEM — Enter your license key to unlock full UI access" with an
 * `EXSIEM-… or EXS1-…` placeholder, refusing every key, through repeated
 * uninstall/reinstall cycles, because the installer resynced a pre-2.639 source
 * tree every run.
 *
 * This widens the guard to the whole first-run surface, and — when a build is
 * present — to the bytes actually served.
 *
 * Set FRESH_INSTALL_REQUIRE_BUILD=1 to make the bundle scan mandatory (CI does
 * this after `npm run build`); otherwise it is skipped with a notice rather than
 * passing vacuously.
 *
 * Usage: npx tsx tests/fresh-install-no-license.test.ts
 */
import { readFileSync, existsSync, readdirSync, statSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

let passed = 0, failed = 0, skipped = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function skip(msg: string) { skipped++; console.log(`  ⊘ SKIP ${msg}`); }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

/**
 * Copy that only ever appears on a licence wall. Deliberately the exact strings
 * from the screen that shipped before 2.639.0 (commit e6f983b), plus the legacy
 * key prefixes, so this recognises the real artefact rather than a paraphrase.
 */
const WALL_COPY = [
  "Activate ExSIEM",
  "unlock full UI access",
  "Air-gapped deployments",
  "Activate License",
  "EXS1-",
  "ExSIEM registration page",
];

function walk(dir: string, pred: (f: string) => boolean, out: string[] = []): string[] {
  let entries: string[];
  try { entries = readdirSync(join(ROOT, dir)); } catch { return out; }
  for (const e of entries) {
    if (e === "node_modules" || e.startsWith(".")) continue;
    const rel = `${dir}/${e}`;
    if (statSync(join(ROOT, rel)).isDirectory()) walk(rel, pred, out);
    else if (pred(e)) out.push(rel);
  }
  return out;
}

console.log("\n=== no licence-wall copy anywhere in the client source ===");
{
  const files = walk("client/src", (f) => /\.(ts|tsx)$/.test(f));
  ok(files.length > 50, `client source scanned (${files.length} files)`);
  for (const needle of WALL_COPY) {
    const hits = files.filter((f) => read(f).includes(needle));
    ok(hits.length === 0, `no client file contains "${needle}"${hits.length ? ` (${hits.join(", ")})` : ""}`);
  }
}

console.log("\n=== the first-run path never mentions a licence ===");
{
  // Login and first-admin setup: the only gate before the app is "create your
  // admin account". A key must not appear anywhere in that flow.
  const login = read("client/src/pages/login.tsx");
  ok(!/licen[cs]e/i.test(login), "login.tsx has no licence field or copy");
  ok(/setup-status/.test(login) && /first-time setup/i.test(login),
    "…and first-run is a first-admin setup, which is the only thing that gates login");

  const onboarding = read("client/src/pages/onboarding.tsx");
  ok(!/licen[cs]e/i.test(onboarding), "onboarding.tsx has no licence step");

  // App.tsx must not block rendering on licence state.
  const app = read("client/src/App.tsx");
  ok(!/return\s*<LicensePage/.test(app), "App.tsx never early-returns a licence page");
  // The page is the Support access tab of the System screen now
  // (pages/system-hub.tsx), so App.tsx does not name it at all — which is the
  // strongest form of "never as a gate".
  ok((app.match(/LicensePage/g) ?? []).length === 0 && /<Route path="\/license" component=\{SystemHub\} \/>/.test(app),
    "LicensePage does not appear in App.tsx at all — /license opens the System screen's Support access tab, never a gate");
  ok(!/(setLocation|navigate|Redirect)[^\n]*["'`]\/license["'`]/.test(app),
    "…and nothing redirects to /license");
}

console.log("\n=== /license is an optional support page, not a wall ===");
{
  // The page still exists — support access is a real, optional feature — but it
  // must be reachable only on purpose, and must not claim to unlock anything.
  const page = read("client/src/pages/license.tsx");
  for (const needle of WALL_COPY) {
    ok(!page.includes(needle), `license.tsx does not carry wall copy "${needle}"`);
  }
  // The nav catalogue (sidebar + ⌘K global search) lives in lib/navigation.ts.
  const shell = read("client/src/lib/navigation.ts");
  ok(/href: "\/license"/.test(shell) && /Support Access/.test(shell),
    "it is reached from the nav as 'Support Access', behind a role gate");
}

console.log("\n=== the server gates nothing on licence state ===");
{
  const gate = read("server/middleware/licenseGate.ts");
  const body = gate.slice(gate.indexOf("export async function licenseGate"));
  ok(/next\(\);/.test(body) && !/\b402\b/.test(body) && !/res\.(status|json|send)/.test(body),
    "licenseGate is a pass-through — it never answers a request, and never 402s");

  // No route anywhere may reject on licence state.
  const server = walk("server", (f) => /\.ts$/.test(f));
  const offenders = server.filter((f) => /status\(402\)/.test(read(f)));
  ok(offenders.length === 0, `no server file returns 402 Payment Required${offenders.length ? ` (${offenders.join(", ")})` : ""}`);

  // The activation endpoint exists (support grants are real) but is superadmin-
  // only and additive — nothing depends on it having been called.
  const routes = read("server/licenseRoutes.ts");
  ok(/requireSuperAdmin/.test(routes),
    "activation is superadmin-only — an ordinary user is never asked for a key");
  ok(/valid: false/.test(read("server/licenseService.ts")) || /valid:\s*false/.test(routes),
    "…and 'no key' is a valid reported state, not an error condition");
}

console.log("\n=== the installer requires no key ===");
{
  const ish = read("install.sh");
  const prompts = [...ish.matchAll(/(?:read -rp|_ask(?:_secret)?)\s+"([^"]*)"/g)].map((m) => m[1]);
  ok(prompts.length > 0 && !prompts.some((p) => /licen[cs]e|activat|product key/i.test(p)),
    "no installer prompt asks for a licence or activation key");
  ok(/no license key required/.test(ish), "…and the completion banner says so outright");
}

console.log("\n=== the SHIPPED BUNDLE carries no licence wall ===");
{
  // The case that actually bit an operator: source clean, bundle stale. Only
  // scanning the built bytes catches that.
  const distDir = "dist/public";
  const required = process.env.FRESH_INSTALL_REQUIRE_BUILD === "1";
  if (!existsSync(join(ROOT, distDir))) {
    if (required) {
      ok(false, `${distDir} missing but FRESH_INSTALL_REQUIRE_BUILD=1 — run 'npm run build' first`);
    } else {
      skip(`${distDir} not built — run 'npm run build' (or set FRESH_INSTALL_REQUIRE_BUILD=1) to scan the shipped bytes`);
    }
  } else {
    const assets = walk(distDir, (f) => /\.(js|html|css)$/.test(f));
    ok(assets.length > 0, `built assets scanned (${assets.length} files)`);
    for (const needle of WALL_COPY) {
      const hits = assets.filter((f) => read(f).includes(needle));
      ok(hits.length === 0,
        `the built bundle contains no "${needle}"${hits.length ? ` (${hits.join(", ")})` : ""}`);
    }
    // Sanity: the scan must be looking at a real bundle, or absence proves nothing.
    const anyAsset = assets.map((f) => read(f)).join("");
    ok(anyAsset.includes("ExSIEM"), "…and the scan is reading a real ExSIEM bundle (not an empty dir)");
  }
}

console.log(`\n${passed} passed, ${failed} failed${skipped ? `, ${skipped} skipped` : ""}`);
if (failed > 0) {
  console.log("\nFailures:\n  - " + fails.join("\n  - "));
  console.log("\nExSIEM is AGPLv3 with no feature gating — see LICENSING.md.");
  process.exit(1);
}
process.exit(0);
