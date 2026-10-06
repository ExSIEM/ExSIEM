/**
 * B48 EXSIEM-B48-UI-007 — Sigma "Load Example" must enable Preview.
 *
 * The importer's Preview and Import buttons gate on the controlled `yamlInput`
 * state (`disabled={!yamlInput.trim() || ...}`). The Build 48 audit reported
 * Load Example populating the editor while Preview stayed disabled — the classic
 * shape of that bug is a Load Example that writes to a DIFFERENT state (or the
 * uncontrolled textarea) than the one Preview reads. This pins that Load Example
 * writes the same `yamlInput` the gate reads, and that the example is non-empty.
 *
 * Run: npx tsx tests/b48-sigma-load-example-preview.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, "..", "client", "src", "pages", "sigma-rules.tsx"), "utf8");

// The example rule is real, non-empty YAML.
const m = /const EXAMPLE_SIGMA = `([\s\S]*?)`/.exec(page);
ok(!!m, "EXAMPLE_SIGMA is defined");
ok(!!m && m[1].trim().length > 0, "…and is non-empty YAML");
ok(!!m && /title:/.test(m[1]), "…that looks like a Sigma rule (has a title)");

// Load Example writes the SAME controlled state the Preview gate reads.
ok(/onClick=\{\(\) => \{\s*setYamlInput\(EXAMPLE_SIGMA\);/.test(page),
  "Load Example populates yamlInput with the example (not a separate/uncontrolled field)");

// Preview and Import gate on yamlInput.trim(), so a loaded example enables them.
ok(/onClick=\{\(\) => previewMutation\.mutate\(yamlInput\)\}\s*disabled=\{!yamlInput\.trim\(\)/.test(page),
  "Preview is enabled whenever yamlInput is non-empty — which Load Example guarantees");
// The import now carries the page's explicit "enable on import" choice beside
// the YAML (tests/sigma-import-warns-and-imports-disabled.test.ts); the gate on
// a non-empty yamlInput is unchanged.
ok(/onClick=\{\(\) => importMutation\.mutate\(\{ yaml: yamlInput, enableOnImport \}\)\}\s*disabled=\{!yamlInput\.trim\(\)/.test(page),
  "Import stays gated on the same non-empty yamlInput");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
