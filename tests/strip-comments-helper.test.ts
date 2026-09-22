/**
 * The comment stripper the source-assertion gates depend on must delete
 * comments and NOTHING ELSE.
 *
 * WHAT THIS REPRODUCES. tests/_strip-comments.ts shipped with its own small
 * stripper, and it mis-lexed regex literals: in `/^https?:\/\//` the escaped
 * pair `\/` followed by `/` reads as the start of a line comment, so the rest
 * of that line was deleted. Two gates scan every file under server/ with it
 * (tests/gamification-credits-real-work.test.ts) or slice a function out of one
 * (tests/gamification-score-lost-update.test.ts). A swallowed line cannot
 * manufacture a green — the transformation only ever removes text — but it can
 * silently eat the very call a gate is looking for and turn CI red for a reason
 * nobody can find in the diff.
 *
 * tools/comment-only-assertions.mjs records its own first draft making exactly
 * this mistake, on exactly this token. So the helper now delegates to
 * tools/strip-comments.mjs, and this pins that it keeps doing so correctly.
 *
 * DB-free. Run: npx tsx tests/strip-comments-helper.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { stripComments } from "./_strip-comments";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. comments go ===");
ok(!stripComments("const a = 1; // a line comment\n").includes("a line comment"),
  "a line comment is removed");
ok(!stripComments("/* a block comment */ const a = 1;").includes("a block comment"),
  "a block comment is removed");
ok(!stripComments("/**\n * doc\n */\nconst a = 1;").includes("doc"),
  "a doc comment is removed");
ok(stripComments("const a = 1; // gone\nconst b = 2;\n").includes("const b = 2"),
  "…and the line AFTER a line comment survives");

console.log("\n=== 2. code stays — the regex-literal case that broke the first draft ===");
{
  // The exact token tools/comment-only-assertions.mjs names.
  // KEEP_ME sits on the SAME line as the regex on purpose. The broken stripper
  // ate to the end of the line, so putting it on the next line would leave this
  // assertion true under the defect — an assertion that cannot fail.
  const src = 'const isUrl = (s: string) => /^https?:\\/\\//.test(s); const KEEP_ME = "sentinel";\nconst NEXT_LINE = 1;';
  const out = stripComments(src);
  ok(out.includes("KEEP_ME"),
    `an escaped-slash regex does not eat the rest of its line  [${out.split("\n")[0].slice(-30)}]`);
  ok(out.includes("NEXT_LINE"), "…nor the lines after it");
}
{
  // The shape the credits gate actually looks for, guarded by such a regex.
  const src = 'if (/a\\/\\//.test(x)) creditAnalystAction(t, u, "case_resolved", id);';
  ok(stripComments(src).includes('creditAnalystAction(t, u, "case_resolved", id)'),
    "a call on the same line as an escaped-slash regex is still found");
}
ok(stripComments('const re = /[/]/; const after = 1;').includes("after"),
  "a slash inside a regex character class is not a comment either");

console.log("\n=== 3. strings are not code to lex ===");
ok(stripComments('const u = "https://example.test/x"; const after = 1;').includes("example.test/x"),
  "a // inside a string literal is not a comment");
ok(stripComments("const u = 'a /* b */ c'; const after = 1;").includes("/* b */"),
  "…and neither is a /* */ inside one");
ok(stripComments("const t = `url https://x ${y} end`; const after = 1;").includes("https://x"),
  "…nor inside a template literal");
ok(stripComments('const s = "he said \\"// not a comment\\""; const after = 1;').includes("// not a comment"),
  "…nor inside an escaped quote within a string");

console.log("\n=== 4. it is the repository's one stripper ===");
{
  // Two implementations of this drift apart, and the gates would then disagree
  // about what the source says. tools/strip-comments.mjs is the one whose
  // correctness tools/comment-only-assertions.mjs proves by transpiling each
  // file before and after and requiring byte-identical output.
  const { readFileSync } = await import("node:fs");
  const helper = readFileSync(new URL("./_strip-comments.ts", import.meta.url), "utf8");
  ok(/from "\.\.\/tools\/strip-comments\.mjs"/.test(helper),
    "tests/_strip-comments.ts delegates to tools/strip-comments.mjs rather than reimplementing it");
  const { strip } = await import("../tools/strip-comments.mjs") as any;
  const sample = 'const isUrl = (s) => /^https?:\\/\\//.test(s); // trailing\nconst after = 1;';
  ok(strip(sample) === stripComments(sample),
    "…and the two agree byte for byte on the token that broke the first draft");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} strip-comments-helper: ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`   - ${f}`);
process.exit(failed > 0 ? 1 : 0);
