/**
 * The published API contract must name the build it describes (B54-DOC-005).
 *
 * Build 54 ran as v2.1062.0 — application banner, VERSION and package.json all
 * agreed — while the in-product API Documentation page served
 * `/docs/openapi-spec.yaml` with `info.version: 2.1011.0` and offered a
 * downloadable `docs/API_DOCUMENTATION.md` headed "Version 2.1011.0". Fifty
 * releases of drift in the two artifacts an integrator generates clients from
 * and diffs across upgrades, on a page whose generator states in its own header
 * that the docs "can never drift from reality".
 *
 * Nothing was wrong with the generator: it reads the canonical VERSION file.
 * The release workflow never ran it, because its route inventory comes from a
 * LIVE instance (GET /api/meta/routes) and a version cut has no server to ask.
 * So the version line is now stamped from VERSION by tools/stamp-docs-version.mjs,
 * tools/release-notes.mjs stamps it as part of every cut alongside the other
 * version surfaces, and this test is the gate that fails when they disagree.
 *
 * Checked here:
 *   • VERSION, package.json, openapi info.version and the Markdown reference
 *     header are one and the same version.
 *   • the artifacts are real, served-able documents, not empty placeholders.
 *   • `stamp-docs-version.mjs --check` — the CI gate itself — agrees.
 *   • the release tool stamps both artifacts, so the next cut cannot leave
 *     them behind the way every cut between 2.1011.0 and 2.1062.0 did.
 *
 * Usage: npx tsx tests/api-docs-version-matches-build.test.ts
 */
import { readFileSync, statSync } from "fs";
import { execFileSync } from "child_process";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const VERSION = readFileSync(join(ROOT, "VERSION"), "utf8").trim();
const pkgVersion = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).version;
const specRaw = readFileSync(join(ROOT, "docs", "openapi-spec.yaml"), "utf8");
const mdRaw = readFileSync(join(ROOT, "docs", "API_DOCUMENTATION.md"), "utf8");

console.log("\n=== every version-bearing artifact names the same build ===");
{
  const specVersion = specRaw.match(/^info:\n(?:[ \t]+.*\n)*?[ \t]{2}version:[ \t]+(\d+\.\d+\.\d+)$/m)?.[1];
  const mdVersion = mdRaw.match(/^> Version (\d+\.\d+\.\d+)(?= ·)/m)?.[1];

  ok(/^\d+\.\d+\.\d+$/.test(VERSION), `VERSION is a plain X.Y.Z string  [${VERSION}]`);
  ok(pkgVersion === VERSION, `package.json matches VERSION  [package.json ${pkgVersion}, VERSION ${VERSION}]`);
  ok(!!specVersion, "docs/openapi-spec.yaml declares info.version");
  ok(specVersion === VERSION,
    `openapi info.version matches the build being shipped — an integrator generates clients from this number  [spec ${specVersion}, VERSION ${VERSION}]`);
  ok(!!mdVersion, "docs/API_DOCUMENTATION.md declares a header version");
  ok(mdVersion === VERSION,
    `…and the downloadable Markdown reference agrees  [markdown ${mdVersion}, VERSION ${VERSION}]`);
}

console.log("\n=== the artifacts the page serves are real documents ===");
{
  // The defect was stale content, not a missing endpoint: the spec was served
  // 200 and 742KB. A guard that only compared version strings would pass just
  // as well against two empty files.
  ok(statSync(join(ROOT, "docs", "openapi-spec.yaml")).size > 10_000,
    `docs/openapi-spec.yaml is a substantial document  [${statSync(join(ROOT, "docs", "openapi-spec.yaml")).size} bytes]`);
  ok(/^openapi: 3\./m.test(specRaw), "…and declares an OpenAPI 3 document");
  ok(/^paths:/m.test(specRaw) && specRaw.includes("/api/"), "…with an API path surface in it");
  ok(/^# ExSIEM API Reference/m.test(mdRaw) && mdRaw.includes("| Method | Path |"),
    "docs/API_DOCUMENTATION.md is the generated endpoint reference, with its route tables");
}

console.log("\n=== the release gate itself agrees, and the next cut keeps them in step ===");
{
  let checkOk = true, out = "";
  try {
    out = execFileSync(process.execPath, [join(ROOT, "tools", "stamp-docs-version.mjs"), "--check"],
      { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (e: any) { checkOk = false; out = `${e?.stdout ?? ""}${e?.stderr ?? ""}`; }
  ok(checkOk, `tools/stamp-docs-version.mjs --check passes — the CI gate for this defect  [${out.trim().split("\n").pop()}]`);

  const release = readFileSync(join(ROOT, "tools", "release-notes.mjs"), "utf8");
  ok(release.includes("docs/openapi-spec.yaml") && release.includes("docs/API_DOCUMENTATION.md"),
    "tools/release-notes.mjs writes both API artifacts, so cutting a release cannot leave the published contract on an older number");
}

console.log("\n=== the running instance discloses which build its artifacts describe ===");
{
  // The audit's other half: even correct artifacts leave an integrator unable
  // to correlate a downloaded contract with the instance in front of them. The
  // page now states it, and says so loudly when they disagree — which is the
  // only signal that would have caught this defect from the product itself.
  const routes = readRouteSource();
  const at = routes.indexOf("'/api/meta/api-docs'");
  ok(at > 0, "GET /api/meta/api-docs exists — the version identity of the published artifacts");
  const handler = routes.slice(at, at + 4000);
  for (const field of ["appVersion", "specVersion", "referenceVersion", "inSync"]) {
    ok(handler.includes(field), `…and reports ${field}`);
  }
  ok(/inSync: Boolean\(appVersion && specVersion && referenceVersion/.test(handler),
    "…where an unreadable artifact reports NOT in sync, rather than defaulting to agreement");

  const page = readFileSync(join(ROOT, "client", "src", "pages", "api-documentation.tsx"), "utf8");
  ok(page.includes("/api/meta/api-docs"), "the API Documentation page reads that identity");
  ok(page.includes("do <strong>not</strong> match the running build"),
    "…and warns when the spec it links to describes a different build than the one serving it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
