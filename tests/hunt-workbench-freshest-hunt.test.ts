/**
 * Hunt Workbench: the editor shows the freshest copy of the selected hunt,
 * and a run's result is filed under the hunt that ran.
 *
 * WHAT THIS REPRODUCES. `selectedHunt` is set from a list click (or hunts[0]
 * on load) — a snapshot. HuntEditor rendered "Last Run" from that snapshot's
 * lastRunAt, and runMutation.onSuccess invalidated ["/api/hunts"] (so the
 * list refreshed) but never replaced the snapshot: Last Run stayed on the
 * value from when the hunt was clicked until the analyst reselected it. The
 * same onSuccess applied the result to the screen unconditionally and
 * invalidated the results of `selectedHunt?.id`: a run for hunt A that
 * returned after the analyst had selected hunt B showed A's rows and toast
 * under B, and refreshed B's history instead of A's. The Run button's
 * spinner read the shared isPending, so running A also spun on B.
 *
 * WHAT IT IS NOW. The editor renders `shownHunt` — the list's copy of the
 * selected hunt when present, else the snapshot. onSuccess(result, id)
 * refreshes the list and the results of `id`; if `id` is no longer the
 * selected hunt it announces which hunt finished and does not put the
 * result on screen. isRunning is scoped to the selected hunt.
 *
 * Run: npx tsx tests/hunt-workbench-freshest-hunt.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = stripComments(readFileSync(join(ROOT, "client/src/pages/hunt-workbench.tsx"), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the editor renders the freshest copy of the selected hunt ===");
ok(/const shownHunt = selectedHunt \? \(hunts\.find\(\(h\) => h\.id === selectedHunt\.id\) \?\? selectedHunt\) : null;/.test(src),
  "shownHunt is the list's copy of the selected hunt, falling back to the snapshot");
ok(/<HuntEditor\s*hunt=\{shownHunt\}/.test(src), "HuntEditor renders shownHunt");
ok(!/<HuntEditor\s*hunt=\{selectedHunt\}/.test(src), "…not the snapshot");
ok(/<div className="text-muted-foreground font-medium mb-0\.5">Last Run<\/div>\s*<div>\{timeAgo\(hunt\.lastRunAt\)\}<\/div>/.test(src),
  "Last Run still reads hunt.lastRunAt — which is why the copy handed in had to be fresh");

console.log("\n=== 2. a run's result is filed under the hunt that ran ===");
ok(/onSuccess: \(result, id\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/hunts"\] \}\);\s*queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/hunts", id, "results"\] \}\);/.test(src),
  "onSuccess refreshes the list and the results of the hunt that ran (by the id it was called with)");
ok(!/queryKey: \["\/api\/hunts", selectedHunt\?\.id, "results"\] \}\);\s*if \(result\.triggered\)/.test(src), "…not of whichever hunt is selected now");
ok(/if \(id !== selectedHunt\?\.id\) \{[\s\S]*?toast\(\{ title: `Hunt finished: \$\{ran\?\.name \?\? id\.slice\(0, 8\)\}`[\s\S]*?return;\s*\}\s*setRunResult\(result\);/.test(src),
  "a result for a hunt no longer selected is announced by name and NOT put on screen; only then is the result applied");
ok(/isRunning=\{runMutation\.isPending && runMutation\.variables === selectedHunt\?\.id\}/.test(src), "the Run spinner is scoped to the selected hunt");

console.log(`\n${"═".repeat(60)}\n  hunt-workbench-freshest-hunt: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
