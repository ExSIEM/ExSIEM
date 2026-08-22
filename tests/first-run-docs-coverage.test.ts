/**
 * A setting an operator must choose before the product works must be findable
 * in the documents they are actually reading.
 *
 * This gate exists because the same drift happened three times in one week, in
 * both directions, and each time it was found by an external auditor installing
 * the product rather than by anything in this repo:
 *
 *   • `BACKUP_DIR` was added when a from-source install turned out to have no
 *     writable backup destination (B54-OPS-004). It reached `.env.example`,
 *     `docs/CONFIGURATION.md` and GETTING_STARTED — and not README, whose
 *     Development setup is the exact path that breaks without it.
 *   • `PUBLIC_BASE_URL` was added in the same release, for the mobile QR code
 *     that otherwise points a phone at itself (B54-UX-006). It reached
 *     `.env.example` and `docs/CONFIGURATION.md` only. No install document
 *     mentioned it at all.
 *   • `FIELD_ENCRYPTION_KEY` sits under `── Required ──` in `.env.example` and
 *     appeared in no install guide: GETTING_STARTED's from-source path said
 *     "fill in DATABASE_URL and SESSION_SECRET" and stopped.
 *
 * The release surfaces never drifted, because `tools/release-notes.mjs` writes
 * them. Everything a person had to remember did. So this is the same shape of
 * fix the repo already applied to the release-age window and the pnpm
 * build-script policy: state the rule where the tooling can enforce it, rather
 * than relying on whoever writes the next change to remember.
 *
 * The source of truth is `.env.example`. A section header tagged `[first-run]`
 * declares "an operator must decide this early"; every variable named in such a
 * section — commented example or not — must appear in all three install
 * documents. Adding a setting is one tag; the gate does the remembering.
 *
 * Modelled on tests/parser-count-consistency.test.ts, which does the same job
 * for the README's headline parser count.
 *
 * Run: npx tsx tests/first-run-docs-coverage.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** Install documents an operator follows. Each must name every first-run setting. */
const INSTALL_DOCS = ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md"];

const envExample = readFileSync(join(ROOT, ".env.example"), "utf8").split("\n");

/**
 * Variables declared under a `[first-run]`-tagged section header.
 *
 * A section runs from its header to the next one. Both `NAME=` and the
 * commented `# NAME=` form count: a setting is no less required for being
 * shipped commented out — `BACKUP_DIR` and `PUBLIC_BASE_URL` are both examples
 * an operator uncomments, and both are exactly what went undocumented.
 */
function firstRunSettings(): { name: string; section: string }[] {
  const out: { name: string; section: string }[] = [];
  let section: string | null = null;
  for (const line of envExample) {
    const header = line.match(/^#\s*──\s*(.+?)\s*─*\s*$/);
    if (header) {
      section = /\[first-run\]/.test(header[1]) ? header[1].replace(/\s*\[first-run\]\s*/, "").trim() : null;
      continue;
    }
    if (!section) continue;
    const decl = line.match(/^#?\s*([A-Z][A-Z0-9_]{2,})=/);
    if (decl && !out.some((s) => s.name === decl[1])) out.push({ name: decl[1], section });
  }
  return out;
}

const settings = firstRunSettings();

console.log("\n=== .env.example declares which settings are first-run ===");
{
  ok(settings.length > 0,
    `found ${settings.length} first-run setting(s): ${settings.map((s) => s.name).join(", ")}`);
  ok(settings.some((s) => s.name === "DATABASE_URL"),
    "…including DATABASE_URL, so the extraction is reading the Required section and not an empty set");
  // A gate that silently matches nothing is the failure mode this file exists to
  // prevent, so the parse itself is asserted before anything is judged by it.
  const tagged = envExample.filter((l) => /^#.*\[first-run\]/.test(l)).length;
  ok(tagged >= 2, `…from ${tagged} tagged section header(s)`);
}

console.log("\n=== every first-run setting appears in every install document ===");
{
  for (const doc of INSTALL_DOCS) {
    const text = readFileSync(join(ROOT, doc), "utf8");
    for (const { name, section } of settings) {
      ok(text.includes(name),
        text.includes(name)
          ? `${doc} names ${name}`
          : `${doc} never names ${name} (declared first-run under "${section}" in .env.example). ` +
            `An operator following ${doc} will not know to set it — add it there, ` +
            `or drop the [first-run] tag if it does not belong in the first hour.`);
    }
  }
}

console.log("\n=== …and the env-var reference documents it ===");
{
  // README/GETTING_STARTED/DEPLOYMENT may point rather than explain, but the
  // reference they point AT has to actually carry the setting.
  const reference = readFileSync(join(ROOT, "docs", "CONFIGURATION.md"), "utf8");
  for (const { name } of settings) {
    ok(reference.includes(name),
      reference.includes(name)
        ? `docs/CONFIGURATION.md documents ${name}`
        : `docs/CONFIGURATION.md has no entry for ${name} — it is the reference the install docs link to`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
