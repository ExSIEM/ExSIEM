/** ExSIEM — release regression test. */
/**
 * A README claim is read as written, not through a JavaScript comment stripper.
 *
 * Dozens of gates end with "README says so": a regex against README.md. 81 of
 * them read every file through tests/_strip-comments.ts, which lexes
 * JavaScript. On Markdown that is a hazard nobody can see: an apostrophe is a
 * quote, `tests/*.ts` opens a block comment, and the next `*\/` closes it. On
 * 2026-11-08 one added "destination's" in an unrelated README row flipped the
 * stripper's string state for the rest of the file, the next pair swallowed
 * 116,000 characters, and two gates (alert-row-links…, log-search-narrow…)
 * went red with their sentences still in README.
 *
 * Pinned here: the shared helper returns prose untouched and still strips
 * source; no test reads a .md through the bare stripper; and a README shaped
 * like the one that broke keeps its sentence.
 *
 * Run: npx tsx tests/readme-claims-are-read-as-written.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { stripComments, stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. the helper: prose as written, source stripped");
{
  // The shape that broke: a path glob opens a "block comment", a later "*" + "/"
  // closes it, and whether that happens depends on how many apostrophes came
  // before — one more apostrophe anywhere above flips the stripper's string state.
  const claim = "**An alert row links to its offense and its rule and names its owner**";
  const md = `Gates run from tests/* on every push.\n| **SIEM Alerts** | ${claim} |\nthen */ the next row.`;
  const mdWithApostrophe = `The proxy is asked for the destination's address.\n${md}`;
  const sentence = /\*\*An alert row links to its offense and its rule and names its owner\*\*/;
  ok(!sentence.test(stripComments(md)) && sentence.test(stripComments(mdWithApostrophe)),
    "the bare stripper swallows the claim — or keeps it, depending on an apostrophe earlier in the file (the hazard is real)");
  ok(stripCommentsUnlessProse("README.md", md) === md, "stripCommentsUnlessProse returns a .md byte-for-byte");
  ok(sentence.test(stripCommentsUnlessProse("README.md", md)), "…so the README claim is found");
  ok(stripCommentsUnlessProse("docs/CONFIGURATION.md", md) === md && stripCommentsUnlessProse("notes.txt", md) === md, "…for any prose path");
  const ts = 'const a = 1; // a comment naming .for("update")\nconst b = 2;';
  ok(!/for\("update"\)/.test(stripCommentsUnlessProse("server/x.ts", ts)) && /const b = 2/.test(stripCommentsUnlessProse("server/x.ts", ts)),
    "source still has its comments stripped (the reason the stripper exists)");
}

console.log("\n2. no test reads Markdown through the bare stripper");
{
  const dir = join(ROOT, "tests");
  const offenders: string[] = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
    if (f === "readme-claims-are-read-as-written.test.ts" || f === "_strip-comments.ts") continue;
    const src = readFileSync(join(dir, f), "utf8");
    // A path-generic reader that strips, in a file that reads a .md through it.
    const generic = /const (\w+) = \((\w+)(?::\s*string)?\) => stripComments\(readFileSync\(/.exec(src);
    if (generic && new RegExp(`\\b${generic[1]}\\(\\s*["'\`][^"'\`]*\\.md["'\`]`).test(src)) offenders.push(`${f} (${generic[1]}() strips, and reads a .md)`);
    // A direct strip of a Markdown file.
    if (/stripComments\(\s*readFileSync\([^)]*\.md["'`]/.test(src)) offenders.push(`${f} (strips a .md directly)`);
  }
  ok(offenders.length === 0, `every README/doc claim is read as written${offenders.length ? `: ${offenders.slice(0, 8).join("; ")}` : ""}`);
}

console.log("\n3. the two gates that went red read the real README and find their sentences");
{
  const readme = stripCommentsUnlessProse("README.md", readFileSync(join(ROOT, "README.md"), "utf8"));
  ok(/\*\*An alert row links to its offense and its rule and names its owner\*\*/.test(readme), "SIEM Alerts row");
  ok(/\*\*Narrowing a search keeps its window, filters and tenant scope, and builds on the query that ran:\*\*/.test(readme), "Log Search row");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} README claims are read as written: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
