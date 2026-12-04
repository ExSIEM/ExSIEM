/**
 * Regression guard: ExSIEM is AGPLv3 free software (LICENSING.md) and core
 * features are NEVER gated behind a license key. An external audit (Ubuntu 24
 * LTS, 2026-06-26) observed a deployed bundle rendering an "Activate ExSIEM"
 * wall at `/` after login — a stale-bundle regression of exactly this invariant.
 *
 * This test pins the routing so a license wall can't creep back into App.tsx:
 *   - authenticated `/` routes to Home (not a license/activation page)
 *   - LicensePage is reachable ONLY at `/license`, never as a conditional gate
 *
 * Source-level (no DB / no browser) to match the repo's tsx test convention.
 * Usage: npx tsx tests/no-license-wall.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

const here = dirname(fileURLToPath(import.meta.url));
const appPath = resolve(here, "..", "client", "src", "App.tsx");
const src = readFileSync(appPath, "utf8");

let pass = 0, fail = 0;
const fails: string[] = [];
function check(cond: boolean, name: string, detail = "") {
  if (cond) pass++;
  else { fail++; fails.push(`${name}${detail ? " — " + detail : ""}`); }
}

// 1. Authenticated root must render Home.
check(/<Route\s+path="\/"\s+component=\{Home\}\s*\/>/.test(src),
  'authenticated `/` routes to Home');

// 2. LicensePage must be confined to the /license route.
check(/<Route\s+path="\/license"\s+component=\{SystemHub\}\s*\/>/.test(src)
  && /path: "\/license"[\s\S]{0,160}import\("@\/pages\/license"\)/.test(readFileSync(resolve(here, "..", "client", "src", "pages", "system-hub.tsx"), "utf8")),
  'the licence page is mounted at /license (the Support access tab of the System screen)');

// 3. LicensePage must appear ONLY as the import and the /license route — never
//    as a conditional wall (e.g. `if (!valid) return <LicensePage/>`).
const licenseRefs = (src.match(/LicensePage/g) ?? []).length;
check(licenseRefs === 0,
  'LicensePage is not referenced in App.tsx at all — it cannot be a gate',
  `found ${licenseRefs}`);

// 4. No early-return / redirect that gates the app on license validity.
check(!/return\s*<LicensePage/.test(src),
  'no early-return rendering LicensePage');
check(!/(setLocation|navigate|Redirect)[^\n]*["'`]\/license["'`]/.test(src),
  'no forced redirect to /license');
check(!/licenseStatus\??\.(valid|active)[^\n]*\?[^\n]*Licen/i.test(src),
  'no license-validity ternary choosing a license screen');

console.log(`\nno-license-wall: ${pass} passed, ${fail} failed`);
if (fail > 0) {
  console.log("FAILURES:\n  - " + fails.join("\n  - "));
  console.log("\nA license wall must never gate authenticated `/`. See LICENSING.md.");
  process.exit(1);
}
console.log("✅ No license wall — core features are not license-gated.");
