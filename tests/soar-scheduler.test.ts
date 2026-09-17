/**
 * Scheduled response automation: it must run, it must not run away, and it must
 * obey the settings it has NOW.
 *
 * SOAR-001 was the finding: playbooks with triggerType "scheduled" stored a cron
 * expression, displayed as enabled, and had no dispatcher anywhere in the server.
 * Daily, weekly and monthly automation an operator had configured could never
 * fire. Verified live: an enabled schedule now produces `trigger_source:
 * scheduled` runs on the boundary, and did not before.
 *
 * Two things had to be corrected in the supplied scheduler, both because what is
 * on the other side of this cron is a RESPONSE ACTION — block an address, isolate
 * a host, notify — not a report.
 *
 *   CADENCE. It rejected only node-cron's six-field per-second form. Four
 *   five-field spellings of every-minute pass `cron.validate`, and cooldown is
 *   not a backstop: cooldownMinutes accepts 0 and playbookCooldownActive()
 *   returns false for 0, so an unthrottled sixty-runs-an-hour containment loop
 *   was reachable. server/reportScheduler.ts had already learned exactly this
 *   for scheduled reports.
 *
 *   STALENESS. Each cron task closed over the playbook row read at REGISTRATION,
 *   and reconciliation only re-registers when the expression or timezone changes.
 *   Switching a containment playbook to approval-required, lengthening its
 *   cooldown, or deleting it therefore had no effect for as long as the schedule
 *   text was untouched. Measured live: with the row re-read at fire time,
 *   flipping requiresApproval mid-schedule sent the next run to
 *   waiting_approval; with the captured object it would have executed.
 *
 * Usage: npx tsx tests/soar-scheduler.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const sched: any = await import("../server/soarScheduler");
  const scheduler = read("server/soarScheduler.ts");
  const index = read("server/index.ts");
  const engine = read("server/soarEngine.ts");
  const routes = readRouteSource();

  console.log("\n=== a scheduled playbook has a dispatcher at all ===");
  {
    ok(typeof sched.startSoarScheduler === "function" && typeof sched.stopSoarScheduler === "function",
      "the scheduler exposes a start and a stop");
    ok(/triggerType, "scheduled"/.test(scheduler) && /isEnabled, true/.test(scheduler),
      "…and registers exactly the enabled, scheduled playbooks");
    ok(/"scheduled",/.test(scheduler),
      "…dispatching with trigger_source 'scheduled', so a scheduled run is distinguishable from a manual one");
  }

  console.log("\n=== it runs on the leader only, and stops when leadership is lost ===");
  {
    // Two of these writing to shared tenant tables is the split-brain the leader
    // gate exists to prevent — and here it would mean duplicate containment.
    ok(/startSoarScheduler\(\)/.test(index), "the leader startup block starts it");
    ok(/\["soarScheduler",\s*\(\)\s*=>\s*stopSoarScheduler\(\)\]/.test(index),
      "…and the singleton stop list, fired on demotion, stops it");
    // Through stopTask(): node-cron 4's stop() is `void | Promise<void>`, and a
    // bare `registered.task.stop()` left that promise floating. The pin is the
    // loop over every task, not the spelling of the call.
    ok(/for \(const \[id, registered\] of tasks\) stopTask\(registered\.task, /.test(scheduler),
      "…stopping every registered cron task, not just the reconcile timer");
    ok(/function stopTask\([^)]*\)[\s\S]*Promise\.resolve\(task\.stop\(\)\)\.catch\(/.test(scheduler),
      "…and the stop settles the task's promise instead of letting a rejection float");
  }

  console.log("\n=== the cadence floor: a syntax check is not a rate limit ===");
  {
    const everyMinute = ["* * * * *", "*/1 * * * *", "0-59 * * * *",
      Array.from({ length: 60 }, (_, i) => i).join(",") + " * * * *",
      "* 3 * * *"];  // pinned to one hour, still sixty runs inside it
    for (const e of everyMinute) {
      const label = e.length > 26 ? e.slice(0, 23) + "…" : e;
      ok(sched.scheduleCadenceOk(e) === false,
        `rejects "${label}" (${sched.minuteFieldFires(e.split(/\s+/)[0])} fires/hour)`);
    }
    ok(sched.scheduleCadenceOk("* * * * * *") === false, "rejects the six-field per-second form");
    ok(sched.scheduleCadenceOk("nonsense") === false, "rejects an unparseable expression");

    // …while the cadences real automation uses still work.
    for (const e of ["*/5 * * * *", "*/15 * * * *", "0,30 * * * *", "0 3 * * *", "0 3 * * 1", "0 3 1 * *"]) {
      ok(sched.scheduleCadenceOk(e) === true,
        `accepts "${e}" (${sched.minuteFieldFires(e.split(/\s+/)[0])} fires/hour)`);
    }
    ok(sched.MAX_SCHEDULE_FIRES_PER_HOUR <= 12,
      `the floor is at least five minutes between runs (${sched.MAX_SCHEDULE_FIRES_PER_HOUR}/hour)`);

    // Cooldown cannot be relied on as the floor, which is why the floor exists.
    ok(/cooldownMinutes \|\| cooldownMinutes <= 0\) return false/.test(engine),
      "control: playbookCooldownActive returns false for a zero cooldown, so it is not a rate limit");
    ok(/cooldownMinutes: z\.number\(\)\.int\(\)\.min\(0\)/.test(routes),
      "control: …and the create schema accepts zero, so the unthrottled combination is reachable");
  }

  console.log("\n=== a fire reads the playbook as it is NOW ===");
  {
    const dispatch = scheduler.slice(
      scheduler.indexOf("async function dispatchScheduledPlaybook"),
      scheduler.indexOf("async function reconcileSchedules"));
    ok(/dispatchScheduledPlaybook\(playbookId: string/.test(dispatch),
      "the dispatcher takes an id, not a captured row");
    ok(/db\.select\(\)\.from\(soarPlaybooks\)[\s\S]{0,140}eq\(soarPlaybooks\.id, playbookId\)/.test(dispatch),
      "…and re-reads the playbook at fire time");
    ok(/if \(!playbook\)/.test(dispatch),
      "…skipping a playbook deleted since the last reconcile");
    ok(/isEnabled/.test(dispatch) && /triggerType/.test(dispatch),
      "…and one disabled or retyped since then");
    ok(/requiresApproval[\s\S]{0,100}hasPendingApproval/.test(dispatch),
      "approval gating uses the CURRENT setting, so enabling it takes effect on the next fire");
    ok(/playbookCooldownActive\(playbookId, \(playbook as any\)\.cooldownMinutes\)/.test(dispatch),
      "…as does the current cooldown");
    ok(!/dispatchScheduledPlaybook\(playbook,/.test(scheduler),
      "no registration passes the row itself, which is what made edits invisible");
  }

  console.log("\n=== an approval-gated schedule does not queue one approval per tick ===");
  {
    ok(/waiting_approval/.test(scheduler),
      "a pending approval blocks the next scheduled run, so approvals cannot accumulate unattended");
  }

  console.log("\n=== a failed run says why, in the field the UI reads ===");
  {
    // SOAR-003: the cause lived only inside executionLog JSONB, so the list and
    // detail views showed a failed containment with a blank error.
    ok(/const firstFailedStep = executionLog\.find/.test(engine),
      "the terminal record takes the first failed step's error…");
    ok(/errorMessage: \(finalStatus === "failed" \|\| finalStatus === "completed_with_errors"\)/.test(engine),
      "…on both failed and partially-failed runs…");
    ok(/`\$\{firstFailedStep\.stepName\}: \$\{firstFailedStep\.error\}`\.slice\(0, 2000\)/.test(engine),
      "…naming the step and bounded, so one verbose provider error cannot bloat the row");
    const terminal = engine.slice(engine.indexOf("const firstFailedStep"), engine.indexOf("const firstFailedStep") + 900);
    ok(/: null,/.test(terminal),
      "…and a successful run leaves it null rather than carrying a stale message");
  }

  console.log("\n=== create-time governance controls are persisted, not silently defaulted ===");
  {
    // SOAR-002: the create schema stripped these, so a playbook created with an
    // explicit approval timeout or concurrency cap silently got the DB default.
    const bounds: Array<[string, RegExp]> = [
      ["approvalTimeoutMinutes", /approvalTimeoutMinutes: z\.number\(\)\.int\(\)\.min\(0\)\.max\(10_?080\)/],
      ["maxConcurrentExecutions", /maxConcurrentExecutions: z\.number\(\)\.int\(\)\.min\(1\)\.max\(100\)/],
      ["estimatedDuration", /estimatedDuration: z\.number\(\)\.int\(\)\.min\(0\)\.max\(86_?400\)/],
    ];
    for (const [field, bound] of bounds) {
      ok(bound.test(routes), `the create schema accepts ${field}, bounded`);
    }
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} soar-scheduler: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
