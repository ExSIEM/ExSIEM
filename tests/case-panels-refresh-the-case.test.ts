/**
 * The case's info-request and containment panels refresh the query the case
 * page actually reads.
 *
 * WHAT THIS REPRODUCES. CaseInfoRequestPanel's ask and record mutations, and
 * CaseInvestigationPanel's containment mutation, invalidated
 * [`/api/cases/${caseId}/activities`] — a key no useQuery in the client uses.
 * The case page's timeline and triage score come from [`/api/cases/${caseId}`]
 * (case-detail.tsx). The server logs an activity and rescores the case on
 * ask and on answer, so the toast said "Answer recorded on the case" while
 * the timeline waited for its next poll.
 *
 * WHAT IT IS NOW. Both panels invalidate the case query itself; the dead key
 * is gone.
 *
 * Run: npx tsx tests/case-panels-refresh-the-case.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p); else if (/\.tsx?$/.test(name)) yield p;
  }
}

console.log("\n=== 1. CaseInfoRequestPanel — ask and record refresh the case query ===");
{
  const src = read("client/src/components/CaseInfoRequestPanel.tsx");
  ok((src.match(/queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases\/\$\{caseId\}`\] \}\);/g) ?? []).length === 2,
    "both mutations invalidate [`/api/cases/${caseId}`] — the key the timeline and triage score read");
  ok(!/\/activities`\]/.test(src), "…and the dead /activities key is gone");
  ok(/onSuccess: \(row\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: key \}\);\s*queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases\/\$\{caseId\}`\] \}\);/.test(src),
    "ask refreshes its own list and then the case");
  ok(/onSuccess: \(\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: key \}\);\s*queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases\/\$\{caseId\}`\] \}\);\s*setAnswering\(null\);/.test(src),
    "record refreshes its own list and then the case");
}

console.log("\n=== 2. CaseInvestigationPanel — containment refreshes the case query, not a dead key ===");
{
  const src = read("client/src/components/CaseInvestigationPanel.tsx");
  ok(/queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases\/\$\{caseId\}`\] \}\);/.test(src), "containment invalidates the case query");
  ok(!/\/activities`\]/.test(src), "…and the dead /activities key is gone");
}

console.log("\n=== 3. the key really is dead: no query in the client reads /api/cases/:id/activities, and the case page reads the case ===");
{
  let readers = 0;
  for (const f of walk(join(ROOT, "client", "src"))) {
    const s = readFileSync(f, "utf8");
    if (/queryKey: \[`\/api\/cases\/\$\{[a-zA-Z.?]+\}\/activities`\]/.test(s)) readers++;
  }
  ok(readers === 0, `no useQuery reads /api/cases/:id/activities  [${readers} found]`);
  const page = read("client/src/pages/case-detail.tsx");
  ok(/queryKey: \[`\/api\/cases\/\$\{caseId\}`\],/.test(page), "case-detail's case query key is [`/api/cases/${caseId}`]");
}

console.log(`\n${"═".repeat(60)}\n  case-panels-refresh-the-case: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
