/**
 * What the guides tell an operator to run or open exists.
 *
 * README.md, GETTING_STARTED.md, DEPLOYMENT.md and docs/*.md are the install
 * path. A `npm run` script that package.json no longer has, a `node tools/…`
 * file that moved, or a relative Markdown link to a document that lives
 * elsewhere is a dead end at the moment a new operator is following steps
 * (GETTING_STARTED linked API_DOCUMENTATION.md at the repo root; it is in
 * docs/). This resolves each of those against the tree.
 *
 * Usage: npx tsx tests/docs-references-exist.test.ts
 */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const scripts = new Set(Object.keys(JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).scripts ?? {}));
const docs = ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md", ...readdirSync(join(ROOT, "docs")).filter((f) => f.endsWith(".md")).sort().map((f) => `docs/${f}`)];
ok(docs.length >= 20 && scripts.size >= 10, `guides (${docs.length}) and package scripts (${scripts.size}) enumerated`);

const broken: string[] = [];
let checked = 0;
for (const rel of docs) {
  const text = readFileSync(join(ROOT, rel), "utf8");
  const lineOf = (i: number) => text.slice(0, i).split("\n").length;
  // Fenced code and prose alike: what is written is what gets typed.
  for (const m of text.matchAll(/\b(?:npm|pnpm) run (?:-s )?([A-Za-z0-9:_.-]+)/g)) {
    checked++;
    if (!scripts.has(m[1])) broken.push(`${rel}:${lineOf(m.index!)}  npm run ${m[1]} — package.json has no such script`);
  }
  for (const m of text.matchAll(/\b(?:node|npx tsx|bash|sh|sudo bash|sudo sh)\s+((?:tools|scripts|deploy|tests|migrations)\/[A-Za-z0-9_./-]+)/g)) {
    checked++;
    if (!existsSync(join(ROOT, m[1]))) broken.push(`${rel}:${lineOf(m.index!)}  ${m[1]} — no such file`);
  }
  for (const m of text.matchAll(/\]\(((?:\.\.?\/)?[A-Za-z0-9_./-]+\.md)(?:#[^)]*)?\)/g)) {
    checked++;
    const target = m[1];
    const fromDoc = normalize(join(dirname(rel), target));
    if (!existsSync(join(ROOT, fromDoc)) && !existsSync(join(ROOT, target))) broken.push(`${rel}:${lineOf(m.index!)}  link ${target} — resolves to nothing`);
  }
}
ok(checked >= 200, `a plausible number of commands and links were checked (${checked})`);
ok(broken.length === 0, `every script, tool path and Markdown link the guides name exists${broken.length ? ":\n    " + broken.join("\n    ") : ""}`);

console.log(`\n  Guide references exist: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.map((f) => f.split("\n")[0]).join("\n  - ")); process.exit(1); }
