/** ExSIEM — release regression test. */
/**
 * The product calls itself ExSIEM everywhere it names itself.
 *
 * 2.1402.0 audit (assessment 110), RG-06 — the branding governance finding.
 * Scope, stated plainly: the repository's label RULE (CLAUDE.md, enforced by
 * tests/exsiem-label-policy.test.ts) is the first-line label on new TEST files,
 * and it passes: every new test carries it. Opening comments on non-test source
 * are not covered by that rule, and this round does not invent a wider one.
 *
 * What this round did find is a genuine identity gap: the optional AI service
 * still named itself "SecureWatch" — in its module docstring, in the FastAPI
 * `title` its generated /docs page shows, in the `service` field of its health
 * response, and in its requirements.txt header. A retired name in a surface an
 * operator reads is an ExSIEM-label defect, so it is fixed, and this gate keeps
 * it from coming back anywhere in the tracked tree.
 *
 * (Vendor names used as log-source or integration identifiers are a different
 * thing and are fine; this list holds only names the PRODUCT used to carry.)
 *
 * Run: npx tsx tests/no-retired-product-name.test.ts
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Names the product itself used to carry. */
const RETIRED = ["SecureWatch"];
/** History is allowed to say what was; gates are allowed to name what they forbid. */
const ALLOWED = new Set([
  "CHANGELOG.md",
  "tests/no-retired-product-name.test.ts",
  "tests/container-build-inputs-are-content-locked.test.ts",
]);

console.log("\n══ no tracked file names the product by a retired name ══");
for (const name of RETIRED) {
  let hits: string[] = [];
  try {
    hits = execFileSync("git", ["grep", "-n", "-i", "-I", "-F", name, "--", "."], { cwd: ROOT, encoding: "utf8" })
      .split("\n").filter(Boolean).filter((l) => !ALLOWED.has(l.split(":")[0]));
  } catch (e: any) {
    if (e.status !== 1) throw e;   // git grep exits 1 when nothing matches
  }
  ok(hits.length === 0, `"${name}" appears nowhere outside history and gates${hits.length ? ":\n       " + hits.slice(0, 10).join("\n       ") : ""}`);
}

console.log("\n══ the AI service names itself ExSIEM where an operator reads it ══");
{
  const py = readFileSync(join(ROOT, "deploy/ai-service/main.py"), "utf8");
  ok(/title="ExSIEM AI Service"/.test(py), "FastAPI title (the generated /docs page) is \"ExSIEM AI Service\"");
  ok(/"service": "ExSIEM AI Service"/.test(py), "…and so is the health response's `service` field");
}

console.log(`\n  Retired product names: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ ExSIEM is the only name the product uses for itself.");
