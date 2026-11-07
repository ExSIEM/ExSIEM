/** ExSIEM — release regression test. */
/**
 * OPS-16 — the ingest-queue drain may clear a row's correlation debt only after
 * the detection writes that row caused have persisted.
 *
 * correlateDrainedRows awaited processFlushBatch, which only SCHEDULED its
 * threshold checks (and IOC alert writes) and returned; the drain then deleted
 * the correlation_outbox rows. A check still running, or one whose database
 * write failed (logged, never retried), was a detection lost while the debt
 * read as paid.
 *
 * Drives the real scheduler through its test seams inside the real
 * runWithDetectionObligations.
 *
 * Run: npx tsx tests/ops-correlation-obligations-awaited.test.ts
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "ops-gate-session-9f3a1c7e5b2d4086";
process.env.FIELD_ENCRYPTION_KEY ||= "ops-gate-field-key-7d2e9b4c1a6f3058e0";
const rp: any = await import("../server/realtimePipeline");

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const rule: any = { id: "r1", name: "r1", threshold: 3 };
const log: any = { tenantId: "t1", timestamp: new Date(), message: "m" };

console.log("\n── the run waits for a scheduled check to finish ──");
{
  rp._resetThresholdSchedulerForTests();
  let release!: () => void;
  let finished = false;
  rp._setThresholdRunnerForTests(() => new Promise<void>((r) => { release = () => { finished = true; r(); }; }));
  let settled = false;
  const run = rp.runWithDetectionObligations(async () => { rp._scheduleThresholdCheckForTests("t1|r1|a", rule, log); })
    .then(() => { settled = true; });
  await new Promise((r) => setTimeout(r, 20));
  ok(!settled, "while the threshold check is still running, the obligation run has not resolved (debt is not paid)");
  release();
  await run;
  ok(settled && finished, "…and it resolves once the check has run");
}

console.log("\n── a failed detection write fails the run ──");
{
  rp._resetThresholdSchedulerForTests();
  rp._setThresholdRunnerForTests(async () => { throw new Error("alerts insert failed"); });
  let err: any = null;
  await rp.runWithDetectionObligations(async () => { rp._scheduleThresholdCheckForTests("t1|r1|b", rule, log); }).catch((e: any) => { err = e; });
  ok(err && /alerts insert failed/.test(err.message), `the failure propagates, so the drain keeps the rows owed (got ${err?.message ?? "no error"})`);
}

console.log("\n── a coalesced check waits for the trailing re-check that covers it ──");
{
  rp._resetThresholdSchedulerForTests();
  const gates: Array<() => void> = [];
  let runs = 0;
  rp._setThresholdRunnerForTests(() => { runs++; return new Promise<void>((r) => gates.push(r)); });
  rp._scheduleThresholdCheckForTests("t1|r1|c", rule, log); // outside any run: fire-and-forget as before
  let settled = false;
  const run = rp.runWithDetectionObligations(async () => { rp._scheduleThresholdCheckForTests("t1|r1|c", rule, { ...log, timestamp: new Date(Date.now() + 1000) }); })
    .then(() => { settled = true; });
  for (let k = 0; k < 20 && !settled; k++) { while (gates.length) gates.shift()!(); await new Promise((r) => setTimeout(r, 5)); }
  await run;
  ok(settled && runs === 2, `the coalesced caller resolved only after the trailing re-check ran (${runs} runs)`);
}

console.log("\n── the drain path uses it ──");
{
  const src = readFileSync(join(process.cwd(), "server", "realtimePipeline.ts"), "utf8");
  ok(/export async function correlateDrainedRows[\s\S]{0,200}await runWithDetectionObligations\(/.test(src), "correlateDrainedRows runs inside runWithDetectionObligations");
  ok(/oweDetection\(iocWrite,/.test(src), "IOC alert writes are obligations too");
}

rp._setThresholdRunnerForTests(null);
console.log(`\nOPS correlation obligations awaited: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
