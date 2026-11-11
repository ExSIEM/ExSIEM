/** ExSIEM — release regression test. */
/**
 * A rule the engine switched off is DEAD in the verification ledger, not absent.
 *
 * WHAT WAS WRONG. The ledger iterates the engine's compiled rules. A rule whose
 * regex the safety gate refuses is not merely skipped by the engine: its row is
 * set is_enabled = false, a `correlation_rule_disabled` audit event is written,
 * and it is left out of the compiled set. So the ledger never saw it. While a
 * shipped rule was being rewritten, one alternative too many put its pattern
 * over the execution budget on a slow load; the rule count went 1,307 → 1,306,
 * UNTESTED fell by one, and "DEAD 0" was printed — a detection the engine had
 * removed, reported as a small improvement.
 *
 * WHAT THIS PINS. With an enabled rule in the ledger's tenant whose regex the
 * shape gate refuses, the ledger lists that rule, by name, as DEAD, with the
 * reason, and counts it. Without the fix the rule is missing from the report.
 *
 * Run: npx tsx --env-file=.env tests/a-rule-the-engine-switched-off-is-dead-in-the-ledger.test.ts
 */
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const REPORT = join(tmpdir(), `rule-ledger-dead-${process.pid}.json`);
const PROBE_ID = "zz-engine-refused-probe";
const PROBE_NAME = "zz engine refused probe";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log("  ✓ " + msg); } else { failed++; console.log("  ✗ " + msg); } }

async function main() {
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const cleanup = async () => {
    await pool.query(`DELETE FROM security_audit_events WHERE resource_id = $1`, [PROBE_ID]).catch(() => {});
    await pool.query(`DELETE FROM correlation_rule_versions WHERE rule_id = $1`, [PROBE_ID]).catch(() => {});
    await pool.query(`DELETE FROM correlation_rules WHERE id = $1`, [PROBE_ID]).catch(() => {});
  };
  try {
    await cleanup();
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ('default','default','bench@default.invalid') ON CONFLICT (id) DO NOTHING`);
    // (a+)+$ — nested quantifier: the shape gate refuses it outright, so this
    // does not depend on how fast the machine measures a pattern.
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity)
       VALUES ($1,'default',$2,'pattern_match',true,$3::jsonb,'{}'::jsonb,5,'high')`,
      [PROBE_ID, PROBE_NAME, JSON.stringify([{ field: "message", operator: "regex", value: "(a+)+$" }])]);

    execFileSync("npx", ["tsx", "--env-file-if-exists=.env", join(ROOT, "tools", "rule-verification-ledger.mjs"), `--json-out=${REPORT}`],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], env: process.env, timeout: 280_000, maxBuffer: 64 * 1024 * 1024 });
    const { summary, rows } = JSON.parse(readFileSync(REPORT, "utf8"));

    const state = await pool.query(`SELECT is_enabled FROM correlation_rules WHERE id = $1`, [PROBE_ID]);
    ok(state.rows[0]?.is_enabled === false, "the engine switched the refused rule off in the database (the behaviour the ledger has to account for)");
    const row = rows.find((r: any) => r.name === PROBE_NAME);
    ok(!!row, "the ledger lists the rule the engine switched off — it is not simply missing from the report");
    ok(row?.status === "DEAD", `…as DEAD  [${row?.status ?? "absent"}]`);
    ok(/engine refused this rule at load/.test(String(row?.deadReason)), "…and says the engine refused it at load");
    ok(summary.dead >= 1 && summary.rules === rows.length, `…and the summary counts it  [dead=${summary.dead}]`);
  } finally {
    await cleanup();
    rmSync(REPORT, { force: true });
    await pool.end();
  }
}

main()
  .catch((e) => { failed++; console.log("  ✗ threw: " + (e?.stderr?.toString?.().slice(-600) ?? e?.stack ?? e)); })
  .finally(() => {
    console.log(`\n  a-rule-the-engine-switched-off-is-dead-in-the-ledger: ${passed} passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
  });
