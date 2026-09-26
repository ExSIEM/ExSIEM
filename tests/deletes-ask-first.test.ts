/**
 * A delete asks first, and names what it is about to delete.
 *
 * WHAT WAS WRONG. Eleven pages fired their delete mutation straight from the
 * row's trash button: no confirm(), no AlertDialog. A Sigma rule, a threat
 * feed, an IP access rule, a detection rule or a monitored domain was gone on
 * one mis-click, with no undo. (Supply Chain has no delete; Notifications is
 * a dismiss — neither is here.)
 *
 * WHAT THIS PINS. Every delete call site on these pages is inside a confirm()
 * whose message names the kind and the record — read from source, per site,
 * so a page that grows a new unconfirmed delete goes red.
 *
 * Run: npx tsx tests/deletes-ask-first.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripComments(readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const SITES: Array<[string, string, string]> = [
  ["sigma-rules", "deleteMutation.mutate(rule.id)", "Sigma rule"],
  ["threat-intel", "deleteFeedMutation.mutate(feed.id)", "feed"],
  ["deception", "deleteTrapMutation.mutate(hp.id)", "honeypot"],
  ["deception", "deleteTokenMutation.mutate(token.id)", "honeytoken"],
  ["ip-access-rules", "deleteMutation.mutate(rule.id)", "IP access rule"],
  ["threat-rules", "deleteMutation.mutate(r.id)", "threat rule"],
  ["log-pipeline-rules", "deleteMutation.mutate(r.id)", "pipeline rule"],
  ["agent-detection-rules", "deleteMutation.mutate(r.id)", "detection rule"],
  ["data-fields", "deleteMutation.mutate(field.id)", "data field"],
  ["dark-web-monitoring", "deleteDomainMutation.mutate(domain.id)", "monitored domain"],
  ["federated-search", "onDelete(instance.id)", "search instance"],
  ["federated-search", "deleteMutation.mutate(inst.id)", "search instance"],
  ["ai-task-assignments", "deleteMutation.mutate(assignment.id)", "task assignment"],
];
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

console.log("\n=== every delete site asks first, naming the kind and the record ===");
for (const [page, call, kind] of SITES) {
  const src = read(`client/src/pages/${page}.tsx`);
  const confirmed = new RegExp(`onClick=\\{\\(\\) => \\{ if \\(confirm\\(\`Delete ${esc(kind)} "\\$\\{[^}]+\\}"\\? This cannot be undone\\.\`\\)\\) ${esc(call)}; \\}\\}`);
  ok(confirmed.test(src), `${page}: ${call} is inside a confirm naming the ${kind}`);
  ok(!new RegExp(`onClick=\\{\\(\\) => ${esc(call)}\\}`).test(src), `${page}: …and the bare one-click form is gone`);
}

console.log("\n=== no page in the set has an unconfirmed delete mutate left ===");
for (const page of [...new Set(SITES.map(([p]) => p))]) {
  const src = read(`client/src/pages/${page}.tsx`);
  const bare = src.match(/onClick=\{\(\) => (?:delete\w*Mutation\.mutate|onDelete)\([^)]*\)\}/g) ?? [];
  ok(bare.length === 0, `${page}: no bare delete onClick  [${bare.join(" | ")}]`);
}

console.log("\n=== a bulk purge asks too ===");
{
  const src = read("client/src/pages/network-flow.tsx");
  ok(/onClick=\{\(\) => \{ if \(confirm\("Purge every flow record older than 30 days\? This cannot be undone\."\)\) deleteMutation\.mutate\(30\); \}\}/.test(src), "network-flow: Purge >30d asks before the bulk delete");
  ok(!/onClick=\{\(\) => deleteMutation\.mutate\(30\)\}/.test(src), "…and the one-click form is gone");
}

console.log("\n=== README ===");
ok(/Deleting a rule, feed, decoy, access rule, data field, monitored domain, search instance or task assignment asks first/.test(read("README.md")), "README says so");

console.log(`\n${"═".repeat(60)}\n  deletes-ask-first: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
