/**
 * The files that can cut, sign or publish a release have a named owner.
 *
 * The 2.1313.0 audit's H-04 and H-05 hardened the release workflows: a manual
 * dispatch proves provenance, every action is pinned to a commit. What none of
 * that changes is that the workflow FILES are a push away — a commit to
 * .github/workflows/release.yml rewrites the rules the previous commit proved.
 * "A CODEOWNERS entry for .github/workflows" was listed as an owner action the
 * remediation could not make from code. Half of it can: the file itself.
 *
 * With it present, GitHub requests the owner's review on any pull request that
 * touches a matched path, and the `main` ruleset can make that review required
 * ("require review from Code Owners" on a pull-request rule). That second half
 * stays a repository setting — it also ends direct pushes to those paths, which
 * is the owner's call, and CONTRIBUTING.md says so.
 *
 * This gate keeps the file present and covering every release-authority
 * surface: the workflows that tag, sign and attach; the ruleset that protects
 * main; the Dependabot policy that moves the pins; the release tooling that
 * writes the version surfaces; and CODEOWNERS itself, so the ownership cannot
 * be edited away without its owner. It also refuses a pattern that matches
 * nothing in the tree, because a dead pattern reads as coverage and is not.
 *
 * Matching follows GitHub's CODEOWNERS rules for the shapes used here: a
 * leading `/` anchors to the repository root, a trailing `/` matches the
 * directory's contents, and the LAST matching line wins.
 *
 * Run: npx tsx tests/codeowners-release-authority.test.ts    (no database)
 */
import { existsSync, readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FILE = ".github/CODEOWNERS";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** Every release-authority path. A workflow added later is covered by the directory walk below. */
const MUST_BE_OWNED = [
  ".github/rulesets/main-ci-gate.json",
  ".github/dependabot.yml",
  ".github/CODEOWNERS",
  "tools/release-notes.mjs",
  "tools/stamp-docs-version.mjs",
  ...readdirSync(join(ROOT, ".github", "workflows")).filter((f) => /\.ya?ml$/.test(f)).map((f) => `.github/workflows/${f}`),
];

interface Rule { line: number; pattern: string; owners: string[] }

function parse(text: string): Rule[] {
  const rules: Rule[] = [];
  text.split("\n").forEach((raw, i) => {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    if (!line) return;
    const [pattern, ...owners] = line.split(/\s+/);
    rules.push({ line: i + 1, pattern, owners });
  });
  return rules;
}

/** GitHub's semantics for the pattern shapes this repository uses. */
function matches(pattern: string, path: string): boolean {
  const anchored = pattern.startsWith("/");
  const dir = pattern.endsWith("/");
  let p = pattern.replace(/^\//, "").replace(/\/$/, "");
  if (p.includes("*")) {
    const re = new RegExp("^" + p.split("**").map((seg) => seg.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*")).join(".*") + "(/.*)?$");
    return anchored ? re.test(path) : path.split("/").some((_, i, parts) => re.test(parts.slice(i).join("/")));
  }
  if (anchored) return dir ? path.startsWith(p + "/") : path === p || path.startsWith(p + "/");
  // Unanchored: matches at any depth, as a path suffix on a directory boundary.
  return path === p || path.endsWith("/" + p) || path.startsWith(p + "/") || path.includes("/" + p + "/");
}

function ownersOf(rules: Rule[], path: string): { rule: Rule | null; owners: string[] } {
  let hit: Rule | null = null;
  for (const r of rules) if (matches(r.pattern, path)) hit = r;   // last match wins
  return { rule: hit, owners: hit?.owners ?? [] };
}

/** Does this pattern match anything that exists? A dead pattern is not coverage. */
function patternIsLive(pattern: string): boolean {
  const p = pattern.replace(/^\//, "").replace(/\/$/, "");
  if (!pattern.includes("*")) {
    const abs = join(ROOT, p);
    if (!existsSync(abs)) return false;
    return pattern.endsWith("/") ? statSync(abs).isDirectory() : true;
  }
  const stack = [ROOT];
  while (stack.length) {
    const d = stack.pop()!;
    for (const e of readdirSync(d)) {
      if (e === "node_modules" || e === ".git" || e === "dist") continue;
      const abs = join(d, e);
      const rel = abs.slice(ROOT.length + 1);
      if (statSync(abs).isDirectory()) stack.push(abs);
      else if (matches(pattern, rel)) return true;
    }
  }
  return false;
}

console.log("\n=== the matcher matches (a walker that finds every path owned because it matches nothing is not a gate) ===");
{
  const probe = parse("/.github/workflows/  @owner\n/tools/release-notes.mjs @owner\n*.md @docs\n/tools/ @a @b\n");
  ok(ownersOf(probe, ".github/workflows/release.yml").owners.join() === "@owner", "self-check: a root-anchored directory pattern owns a file inside it");
  ok(ownersOf(probe, ".github/workflows/x/nested.yml").owners.join() === "@owner", "self-check: …and a file nested deeper");
  ok(ownersOf(probe, ".github/workflow.yml").owners.length === 0, "self-check: …but not a sibling that merely shares the prefix");
  ok(ownersOf(probe, "tools/release-notes.mjs").owners.join() === "@a,@b", "self-check: the LAST matching line wins, as on GitHub");
  ok(ownersOf(probe, "docs/x.md").owners.join() === "@docs", "self-check: an unanchored glob matches at any depth");
  ok(ownersOf(probe, "server/routes.ts").owners.length === 0, "self-check: an unmatched path has no owner");
}

console.log(`\n=== ${FILE} ===`);
const present = existsSync(join(ROOT, FILE));
ok(present, `${FILE} exists (GitHub reads it from .github/, the root, or docs/; this repository keeps it in .github/)`);
if (!present) {
  console.log(`\n❌ codeowners-release-authority: ${passed} passed, ${failed} failed`);
  process.exit(1);
}
const rules = parse(readFileSync(join(ROOT, FILE), "utf8"));
ok(rules.length > 0, `${rules.length} rule(s) parsed`);
for (const r of rules) {
  ok(r.owners.length > 0 && r.owners.every((o) => /^@[\w-]+(\/[\w-]+)?$/.test(o) || /^[^@\s]+@[^@\s]+$/.test(o)),
    `line ${r.line}: \`${r.pattern}\` names at least one owner as @user, @org/team or an email (${r.owners.join(" ") || "none"})`);
  ok(patternIsLive(r.pattern), `line ${r.line}: \`${r.pattern}\` matches something that exists — a dead pattern reads as coverage and is not`);
}

console.log("\n=== every release-authority surface is owned ===");
for (const path of MUST_BE_OWNED) {
  const { rule, owners } = ownersOf(rules, path);
  ok(owners.length > 0, `${path} → ${owners.join(" ") || "NO OWNER"}${rule ? `  (line ${rule.line}: ${rule.pattern})` : ""}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} codeowners-release-authority: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
