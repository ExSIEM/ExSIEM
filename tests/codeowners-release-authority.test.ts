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
 * touches a matched path. Requesting is not requiring: that is a rule on the
 * `main` ruleset, and the 2.1339.0 audit found the shipped ruleset carried
 * `deletion`, `non_fast_forward` and `required_status_checks` and nothing else
 * — no pull-request rule, no Code Owner review (M-10). So a contributor who
 * could update `main` could rewrite the release workflows, move an action pin,
 * edit the ruleset, or delete the ownership itself with no owner review at all,
 * and the regression that existed verified the declaration rather than the
 * enforcement. Required status checks do not close that: they execute the
 * proposed revision, so a workflow change can alter the very control being
 * evaluated.
 *
 * This gate now reads BOTH halves. It keeps the file present and covering every
 * release-authority surface — the workflows that tag, sign and attach; the
 * ruleset that protects main; the Dependabot policy that moves the pins; the
 * release tooling that writes the version surfaces; and CODEOWNERS itself, so
 * ownership cannot be edited away without its owner — and it parses
 * `.github/rulesets/main-ci-gate.json` and requires the pull-request rule that
 * turns "requested" into "required". It also refuses a pattern that matches
 * nothing in the tree, because a dead pattern reads as coverage and is not.
 *
 * WHAT IT CANNOT PROVE, said plainly rather than implied by a green tick: the
 * ruleset JSON in this repository is a DECLARATION. GitHub's live branch and
 * ruleset settings are not readable from a checkout, and nothing here applies
 * them. An owner has to import the file and confirm it — CONTRIBUTING.md,
 * "Owner-side settings this repository cannot apply for itself", gives the
 * exact `gh api` calls, and this gate checks that instruction exists, which is
 * the most a file in the tree can honestly do.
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
  // EXSIEM-109-004: an entry in the register lets a release ship a known
  // advisory, so its Code Owner review is the approval the policy requires.
  "security/advisory-exceptions.json",
  "tools/production-advisory-gate.mjs",
  "tools/lib/advisory-policy.mjs",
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

console.log("\n=== the ruleset REQUIRES that owner's review, not merely requests it ===");
{
  const RULESET = ".github/rulesets/main-ci-gate.json";
  const rsPath = join(ROOT, RULESET);
  const rsPresent = existsSync(rsPath);
  ok(rsPresent, `${RULESET} exists`);
  if (rsPresent) {
    const rs = JSON.parse(readFileSync(rsPath, "utf8"));
    ok(rs.enforcement === "active", `enforcement is "active" — got ${JSON.stringify(rs.enforcement)}`);
    ok(Array.isArray(rs.conditions?.ref_name?.include) && rs.conditions.ref_name.include.includes("~DEFAULT_BRANCH"),
      "it targets the default branch");

    const types: string[] = (rs.rules ?? []).map((r: any) => r.type);
    for (const t of ["deletion", "non_fast_forward", "required_status_checks", "pull_request"]) {
      ok(types.includes(t), `the ruleset carries a \`${t}\` rule (types: ${types.join(", ")})`);
    }

    const pr = (rs.rules ?? []).find((r: any) => r.type === "pull_request");
    const params = pr?.parameters ?? {};
    ok(params.require_code_owner_review === true,
      `the pull-request rule requires Code Owner review — got ${JSON.stringify(params.require_code_owner_review)}. Without it, CODEOWNERS only REQUESTS a review and the release authority can be rewritten without one.`);
    ok(Number(params.required_approving_review_count ?? 0) >= 1,
      `…and at least one approval — got ${JSON.stringify(params.required_approving_review_count)}`);
    ok(params.require_last_push_approval === true,
      "…and re-approval after the last push, so approval cannot be collected and then the diff changed");
    ok(params.dismiss_stale_reviews_on_push === true,
      "…and stale reviews are dismissed on a push");

    // A pull-request rule with a standing bypass is a pull-request rule for
    // everyone except the person most able to change release authority.
    ok(Array.isArray(rs.bypass_actors) && rs.bypass_actors.length === 0,
      `no standing bypass actors — got ${JSON.stringify(rs.bypass_actors)}. Break-glass is a temporary entry removed in the same sitting; CONTRIBUTING.md says so.`);

    // Every path CODEOWNERS claims is only protected if the RULE applies to the
    // branch those paths live on. The ruleset targets the default branch and
    // excludes nothing — an exclusion would be a hole shaped like a path.
    ok(Array.isArray(rs.conditions?.ref_name?.exclude) && rs.conditions.ref_name.exclude.length === 0,
      `…and excludes no ref from the default-branch condition — got ${JSON.stringify(rs.conditions?.ref_name?.exclude)}`);
  }
}

console.log("\n=== …and the half a file cannot enforce is written where an owner will find it ===");
{
  const contributing = readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8");
  const section = contributing.slice(contributing.indexOf("## Owner-side settings"));
  ok(section.length > 0, "CONTRIBUTING.md has an \"Owner-side settings\" section");
  ok(/main-ci-gate\.json/.test(section), "…which names the ruleset file to apply");
  ok(/gh api/.test(section), "…with the command that applies it");
  ok(/bypass_actors/.test(section) && /break-glass|Break-glass/i.test(section),
    "…and says what break-glass looks like and that it is removed again");
  ok(/Settings → Environments → release/.test(section) && /Deployment branches/.test(section),
    "…and the `release` environment's required reviewers and main-only deployment-branch rule");
  ok(/cannot apply|does not prove|cannot apply itself/i.test(contributing),
    "…and states that a file in this repository cannot apply any of it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} codeowners-release-authority: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
