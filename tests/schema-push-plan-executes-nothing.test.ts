/** ExSIEM — release regression test. */
/**
 * tools/schema-push-plan.ts prints what `drizzle-kit push` would run — and runs
 * none of it.
 *
 * The tool exists because a schema push on a large estate is followed by an
 * hour of index rebuilding, and the 2.1405.0 upgrade reached the end of that
 * hour twice to find a statement drizzle-kit should never have issued. Reading
 * the plan first turns the hour into seconds. It has to be trusted on one point
 * above all: that asking for the plan never applies it.
 *
 * drizzle-kit has no dry run. The tool gets its list from `push --strict
 * --verbose` with stdout PIPED: --verbose prints the statements, --strict asks
 * "No, abort / Yes, execute" before running any of them, and with no terminal
 * the prompt throws and drizzle-kit exits having executed nothing. Remove
 * --strict, or inherit stdout, and the same command executes the push. So:
 *
 *   1. source: --strict is passed, stdout is piped, and a plan is reported only
 *      when the abort (or "No changes detected") is in drizzle-kit's output;
 *   2. live: an index the schema does not declare is created; the tool lists
 *      `DROP INDEX` for it, flagged, and the index is still there afterwards.
 *
 * Remove `--strict` from the tool and the live half goes red: the probe index is
 * gone, because the push ran.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL = join(ROOT, "tools", "schema-push-plan.ts");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function finish(): never {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  if (failed > 0) console.log("FAILURES:\n - " + failures.join("\n - "));
  process.exit(failed > 0 ? 1 : 0);
}

console.log("\n=== 1. the tool can only ever plan ===");
{
  const src = readFileSync(TOOL, "utf8");
  ok(/\["drizzle-kit", "push", "--strict", "--verbose"\]/.test(src), "it runs push with --strict (the confirmation prompt) and --verbose (the statement list)");
  ok(/stdio: \["ignore", "pipe", "pipe"\]/.test(src) && !/"inherit"/.test(src), "stdout is piped, never inherited — no terminal, so the prompt cannot be answered");
  ok(/Interactive prompts require a TTY\|All changes were aborted/.test(src), "a plan is reported only when drizzle-kit stopped at that prompt…");
  ok(/No changes detected/.test(src), "…or found nothing to do");
  ok(/process\.exit\(2\)/.test(src), "anything else is a refusal to report, not a plan");
}

if (!requireLiveDb("the plan tool against a live database")) finish();

const { Client } = await import("pg");
const url = process.env.DATABASE_URL!;
const PROBE = "plan_probe_idx_exsiem_gate";
async function withClient<T>(fn: (c: any) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try { return await fn(c); } finally { await c.end().catch(() => {}); }
}
const probeExists = () => withClient(async (c) =>
  (await c.query("SELECT 1 FROM pg_indexes WHERE schemaname='public' AND indexname=$1", [PROBE])).rowCount === 1);

console.log("\n=== 2. live: the plan names a doomed index, and the index survives the planning ===");
await withClient((c) => c.query(`CREATE INDEX IF NOT EXISTS ${PROBE} ON tenants (id)`));
try {
  ok(await probeExists(), "an index shared/schema.ts does not declare is in place (the push would DROP it)");
  const res = spawnSync("npx", ["tsx", TOOL], { cwd: ROOT, encoding: "utf8", timeout: 600_000, env: { ...process.env, DATABASE_URL: url } });
  const out = `${res.stdout ?? ""}${res.stderr ?? ""}`;
  ok(res.status === 0, `the tool exits 0 with a plan (exit ${res.status})${res.status === 0 ? "" : `\n${out.slice(-1200)}`}`);
  ok(/would run \d+ statement/.test(out), "…and says how many statements the push would run");
  // drizzle-kit still LISTS the drop; db:migrate no longer runs it, and the plan marks it so.
  ok(new RegExp(`^\\s*-- DROP INDEX "${PROBE}";`, "m").test(out), `…listing DROP INDEX "${PROBE}" among them, marked as one db:migrate will not run`);
  ok(/no existing index is rebuilt by this plan/.test(out), "…and saying that no existing index is rebuilt");
  ok(/Nothing was executed\./.test(out), "…and ends by saying nothing was executed");
  ok(await probeExists(), "the index is still there: the plan was read, not run");
} finally {
  await withClient((c) => c.query(`DROP INDEX IF EXISTS ${PROBE}`)).catch(() => {});
}
finish();
