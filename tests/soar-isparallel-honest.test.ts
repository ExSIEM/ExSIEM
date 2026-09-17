/**
 * SOAR LOW fix — `isParallel` is now HONESTLY surfaced as stored-but-not-honored.
 *
 * soar_playbook_steps.isParallel is accepted by the step create/update routes,
 * persisted, and round-tripped by playbook export/import — but the execution
 * engine (server/soarEngine.ts) runs steps strictly sequentially and never reads
 * it. Nothing told the author: the schema comment claimed "Can run in parallel
 * with next step", so a playbook designed as a fan-out silently ran one-by-one.
 *
 * Wiring real parallelism is NOT a safe flag-flip: the step loop's cooperative
 * cancel re-reads, goto_step jumps, per-step retry, and the shared mutable
 * `context` all assume ordering. The smaller correct change is honesty:
 *  - the step create (POST) and update (PATCH) responses carry a `warnings`
 *    entry whenever the resulting step has isParallel=true;
 *  - the schema comment states the flag is not yet honored;
 *  - executePlaybook notes once per run (debug) when a playbook contains
 *    isParallel steps, so the sequential execution is explained where an
 *    operator would look.
 *
 * The routes are express closures, so this is pinned with source invariants plus
 * a behavioral check of the exact response-building expression. The invariant
 * that the ENGINE still never branches on isParallel keeps this test honest: if
 * someone later implements real parallelism, that assertion fails and this
 * warning surface must be removed with it.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const rt = readRouteSource();
const se = read("server/soarEngine.ts");
const schema = read("shared/schema.ts");

console.log("\n=== behavioral: the response-building expression warns exactly when isParallel is set ===");
{
  // Same spread expression the routes use.
  const WARNING = "isParallel is stored but not yet honored";
  const build = (step: any) => ({ ...step, ...(step.isParallel ? { warnings: [WARNING] } : {}) });
  const on = build({ id: "s1", isParallel: true });
  const off = build({ id: "s2", isParallel: false });
  ok(Array.isArray(on.warnings) && on.warnings[0].includes("not yet honored"), "isParallel:true response carries the warning");
  ok(!("warnings" in off), "isParallel:false response carries no warning (no noise)");
}

console.log("\n=== source invariants: routes surface the warning ===");
{
  ok(/const ISPARALLEL_NOT_HONORED =\s*\n?\s*"isParallel is stored but not yet honored: the execution engine runs steps strictly sequentially in stepOrder\.";/.test(rt),
    "routes.ts defines the shared ISPARALLEL_NOT_HONORED warning text");
  const postIdx = rt.indexOf('app.post("/api/soar/playbooks/:id/steps"');
  const patchIdx = rt.indexOf('app.patch("/api/soar/playbooks/:id/steps/:stepId"');
  const postBlock = rt.slice(postIdx, postIdx + 4000);
  const patchBlock = rt.slice(patchIdx, patchIdx + 4500);
  ok(postIdx > 0 && /\(step as any\)\.isParallel \? \{ warnings: \[ISPARALLEL_NOT_HONORED\] \}/.test(postBlock),
    "step CREATE response warns when the created step has isParallel");
  ok(patchIdx > 0 && /\(updated as any\)\.isParallel \? \{ warnings: \[ISPARALLEL_NOT_HONORED\] \}/.test(patchBlock),
    "step UPDATE response warns when the updated step has isParallel");
  ok(/if \(isParallel !== undefined\)\s+allowed\.isParallel = !!isParallel;/.test(rt),
    "the flag is still accepted + persisted (import/export round-trip unchanged)");
}

console.log("\n=== source invariants: schema + engine tell the truth ===");
{
  ok(/NOT YET honored by the execution engine/.test(schema),
    "schema.ts isParallel comment states the flag is not yet honored");
  ok(!/\/\/ Can run in parallel with next step/.test(schema),
    "the old misleading 'Can run in parallel' schema comment is gone");
  ok(/steps\.some\(\(s: any\) => s\.isParallel\)/.test(se) && /executing sequentially \(isParallel is not yet honored\)/.test(se),
    "executePlaybook logs once per run when a playbook contains isParallel steps");
  // The honesty surface is only correct while the engine truly ignores the flag:
  // apart from the notice above, no engine code branches on isParallel. If real
  // parallel execution is ever implemented, this must fail so the warning is removed.
  const seCode = se.replace(/^\s*\/\/.*$/gm, ""); // strip line comments; keep code + the log string
  const uses = (seCode.match(/isParallel/g) || []).length;
  ok(uses === 3, `engine CODE references isParallel only in the honesty notice — the some() probe and the log string (twice) — never in execution logic (got ${uses} refs)`);
  ok(!/Promise\.all\([^)]*step/i.test(se.slice(se.indexOf("for (let i = 0; i < steps.length; i++)"), se.indexOf("// Update execution record"))),
    "the step loop is still strictly sequential (no Promise.all over steps)");
}

console.log(`\n=== soar-isparallel-honest: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ isParallel is stored, round-tripped, and honestly reported as not yet honored — nothing pretends to run in parallel.");
process.exit(0);
