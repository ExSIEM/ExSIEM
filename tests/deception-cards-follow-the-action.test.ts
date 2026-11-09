/**
 * The deception cards follow the action.
 *
 * WHAT WAS WRONG. deception.tsx's Total Traps / Active Traps cards read
 * /api/deception/stats (60-second poll). Editing a trap (which can toggle it
 * active) refreshed only the honeypot list, and deleting a honeytoken (a
 * honeypot row too) refreshed only the token list, so the cards lagged up to
 * a minute behind the action. The earlier headline-card sweep caught the
 * attacker-intel summary on this page, not these two.
 *
 * WHAT THIS PINS: every mutation on this page that changes a honeypot row
 * invalidates the stats key.
 *
 * Run: npx tsx tests/deception-cards-follow-the-action.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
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

const src = read("client/src/pages/deception.tsx");
console.log("\n=== the cards read stats ===");
ok(/queryKey: \["\/api\/deception\/stats"\]/.test(src), "Total/Active Traps read /api/deception/stats");

console.log("\n=== every mutation that changes a honeypot row refreshes stats ===");
const mutations = [...src.matchAll(/const (\w+) = useMutation\(\{([\s\S]*?)\n  \}\);/g)];
ok(mutations.length >= 6, `found the page's mutations  [${mutations.length}]`);
let touched = 0;
for (const m of mutations) {
  const [, name, body] = m;
  // Traps and tokens are both honeypot rows; token generation posts to its own route.
  if (!/\/api\/deception\/(honeypots|honey-tokens)/.test(body)) continue;
  touched++;
  ok(/invalidateQueries\(\{ queryKey: \["\/api\/deception\/stats"\] \}\)/.test(body), `${name} refreshes the stats the cards read`);
}
ok(touched >= 6, `…covering create, quick-add, update, delete, token generate and token delete  [${touched} trap/token mutations]`);
ok(/Total Traps and Active Traps cards refresh on a trap edit and a token delete/.test(read("README.md")), "README says so");

console.log(`\n${"═".repeat(60)}\n  deception-cards-follow-the-action: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
