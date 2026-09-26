/**
 * Agent Hub's rescan button disabled every host's row while ANY one was
 * scanning.
 *
 * WHAT THIS REPRODUCES. client/src/pages/agent-hub.tsx's rescan button used
 * `disabled={!r.inventory?.assetId || rescan.isPending}` — a single shared
 * `useMutation()`'s `isPending` flag is `true` for the whole table while
 * ANY host's rescan is in flight, not just the one clicked. Clicking
 * "Rescan" on host A grayed out every OTHER host's rescan button too, with
 * no spinner and no explanation, even though `POST /api/assets/:assetId/
 * vuln-scan` is an independent per-asset call — an analyst working a fleet
 * of at-risk hosts could not start a second host's rescan until the first
 * one finished. The spinner right next to the same button already scoped
 * itself correctly (`rescan.isPending && rescan.variables?.id === r.id`),
 * proving this was an oversight in the disabled condition, not a design
 * choice: the row that WASN'T spinning was still disabled.
 *
 * WHAT IT IS NOW. `disabled` matches the same row-scoped condition the
 * spinner already used: `!r.inventory?.assetId || (rescan.isPending &&
 * rescan.variables?.id === r.id)`.
 *
 * HOW IT IS CHECKED. Source pins: the fixed disabled condition is present;
 * the un-scoped bare `rescan.isPending` disabled condition is gone; the
 * sibling spinner's row-scoping is unchanged (so this fix didn't merely move
 * the bug); and the identical `mutation.isPending && mutation.variables ===
 * id` idiom is confirmed live elsewhere in the codebase (dark-web-
 * monitoring.tsx's delete-domain button, on both `disabled` and its icon) —
 * this was never a hypothetical pattern, it is how this codebase already
 * scopes a shared mutation to one row.
 *
 * Run: npx tsx tests/agent-hub-rescan-per-row.test.ts   (no database)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. agent-hub.tsx: the rescan button's disabled state is scoped to its own row ===");
{
  const hub = stripComments(read("client/src/pages/agent-hub.tsx"));

  const btnStart = hub.indexOf("onClick={() => rescan.mutate(r)}");
  const btnEnd = hub.indexOf("</Button>", btnStart);
  const btnSrc = btnStart >= 0 && btnEnd > btnStart ? hub.slice(btnStart, btnEnd) : "";
  ok(btnStart >= 0, "the rescan button was found");

  ok(/disabled=\{!r\.inventory\?\.assetId \|\| \(rescan\.isPending && rescan\.variables\?\.id === r\.id\)\}/.test(btnSrc),
    "…disabled is scoped to THIS row: no snapshot to rescan, or THIS row's rescan is in flight");
  ok(!/disabled=\{!r\.inventory\?\.assetId \|\| rescan\.isPending\}/.test(btnSrc),
    "…the old fleet-wide condition (bare rescan.isPending, no row match) is gone");
  ok(/rescan\.isPending && rescan\.variables\?\.id === r\.id && "animate-spin"/.test(btnSrc),
    "…and the spinner (which was already correctly scoped) is unchanged — this fix didn't touch it");
}

console.log("\n=== 2. the row-scoping idiom this fix now follows is a real, existing codebase convention ===");
{
  const dwm = stripComments(read("client/src/pages/dark-web-monitoring.tsx"));
  ok(/disabled=\{deleteDomainMutation\.isPending && deleteDomainMutation\.variables === domain\.id\}/.test(dwm),
    "dark-web-monitoring.tsx's delete-domain button disables only for the domain actually being deleted");
  ok(/deleteDomainMutation\.isPending && deleteDomainMutation\.variables === domain\.id \? \(\s*\n\s*<Loader2/.test(dwm),
    "…and its own spinner uses the identical id-matching check");
}

console.log(`\n${"═".repeat(60)}\n  agent-hub-rescan-per-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
