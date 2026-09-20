/**
 * A commit on main must get a verdict.
 *
 * CI ran with `concurrency: cancel-in-progress: true` for every ref. On a
 * feature branch that is correct — the superseded run is testing code nobody
 * will merge. On main it is not: every commit there is ALREADY merged, and its
 * run is the only chance to learn whether it works.
 *
 * Several Claude sessions release this repository minutes apart. Each release
 * push cancelled the run still in flight, so after 2.1170.0 five consecutive
 * main runs completed as `cancelled` — 2.1172.0 through 2.1175.0 among them,
 * carrying two sessions' defect fixes and a rules change. Not one job failed.
 * The matrix simply stopped answering, and nothing in a red/green dashboard says
 * "you have no signal" as loudly as a failure would.
 *
 * AND THE FIRST FIX WAS NOT ENOUGH, WHICH THIS GATE DID NOT NOTICE. It asserted
 * `cancel-in-progress` excludes main, that passed on every run, and main runs
 * kept being cancelled: 13 of the 30 most recent completed ones (2903-2933, all
 * on 2026-09-17), three weeks after the setting landed. Run 2963 sat pending
 * with zero jobs assigned for fifteen minutes and died the second the next
 * release push arrived.
 *
 * cancel-in-progress protects a run that is RUNNING. GitHub cancels a
 * previously *pending* run whenever a newer run joins the same concurrency
 * group, regardless of it. The group was `CI-refs/heads/main` for every commit,
 * so each queued main run was the "previously pending" one — and this gate
 * REQUIRED that exact group shape, so it was pinning the cause. Main now gets a
 * group per commit; a group of one can be neither queued behind another main
 * run nor evicted by one.
 *
 * This gate is about the CONFIG and not about a run, which is precisely why it
 * missed the second half for three weeks. Config is checkable here and a run is
 * not, so the assertions below are written to be specific enough that the
 * configuration they accept is the one that was actually observed to work.
 *
 * Run: npx tsx tests/ci-main-runs-are-not-cancelled.test.ts
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const raw = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");

console.log("\n=== the workflow declares a concurrency policy at all ===");
const block = /^concurrency:\n((?:[ \t]+.*\n)+)/m.exec(raw);
ok(!!block, "ci.yml has a top-level concurrency block");
const body = block?.[1] ?? "";
const cancel = /cancel-in-progress:\s*(.+)$/m.exec(body)?.[1]?.trim() ?? "";
ok(cancel.length > 0, `…which sets cancel-in-progress (${cancel || "absent"})`);

console.log("\n=== main is never cancelled mid-run ===");
{
  // The expression must make the value FALSE for refs/heads/main. Accept either
  // spelling of the comparison, and reject the bare `true` that caused this.
  const guardsMain =
    /\$\{\{\s*github\.ref\s*!=\s*'refs\/heads\/main'\s*\}\}/.test(cancel) ||
    /\$\{\{\s*github\.ref\s*!=\s*"refs\/heads\/main"\s*\}\}/.test(cancel) ||
    /^false$/.test(cancel);
  ok(guardsMain, `cancel-in-progress excludes main (got: ${cancel})`);
  ok(cancel !== "true", "it is NOT the bare `true` that discarded five consecutive main runs");
}

console.log("\n=== a superseded run on any OTHER ref is still cancelled ===");
{
  // Queueing everything would make a busy PR branch burn minutes on commits the
  // author has already replaced. The fix is scoped to main on purpose.
  ok(cancel !== "false", "cancel-in-progress is not blanket-false — feature branches still cancel their superseded runs");
  ok(/github\.ref/.test(cancel), "the value is ref-dependent, so the two cases are actually distinguished");
}

console.log("\n=== main is a push trigger, so the invariant applies to it ===");
{
  ok(/^\s*push:\s*$/m.test(raw) && /branches:\s*\[\s*main\s*\]/.test(raw),
    "the workflow runs on pushes to main (otherwise this gate guards nothing)");
  ok(/group:\s*\$\{\{\s*github\.workflow\s*\}\}-\$\{\{\s*github\.ref\s*\}\}/.test(body),
    "the concurrency group is per-ref, so queueing on main cannot serialize unrelated branches");
}

console.log("\n=== …and per COMMIT on main, or a queued run is still evicted ===");
{
  // The half this gate missed. cancel-in-progress keeps a RUNNING main job
  // alive and does nothing for a QUEUED one — GitHub cancels the previously
  // pending run whenever a newer one joins the group. While the group was
  // `CI-refs/heads/main` for every commit, that was every queued main run.
  const groupLine = /group:\s*(.+)$/m.exec(body)?.[1]?.trim() ?? "";
  ok(/github\.sha/.test(groupLine),
    `main's concurrency group includes the commit SHA, so it is a group of one (got: ${groupLine})`);
  ok(/github\.ref\s*==\s*'refs\/heads\/main'|github\.ref\s*==\s*"refs\/heads\/main"/.test(groupLine),
    "…applied only on main, so other refs keep sharing a group and still coalesce");
  ok(!/^\$\{\{\s*github\.workflow\s*\}\}-\$\{\{\s*github\.ref\s*\}\}$/.test(groupLine),
    "…and it is no longer the bare per-ref group that made every queued main run the 'previously pending' one");
}

console.log("\n=== the reason is recorded where the next person will look ===");
{
  const before = raw.slice(0, raw.indexOf("concurrency:"));
  const comment = before.slice(-1400);
  ok(/cancelled|cancel/i.test(comment) && /main/.test(comment),
    "a comment above the block explains why main is treated differently");
  ok(/QUEUED|pending/i.test(comment),
    "…including that a QUEUED run is evicted regardless of cancel-in-progress, which is the part that took three weeks and 13 lost runs to find");
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
