/** ExSIEM — release regression test. */
/**
 * The TimescaleDB setup converts the log table to a hypertable and can install
 * a policy that DROPS old events inside the database. It was written to do both
 * on every start wherever TimescaleDB is preloaded — every Ubuntu install — with
 * a default of "drop everything older than 365 days", whatever the tenants'
 * retention settings say. It never ran, only because it misread the driver's
 * result. One corrected line would have switched it on everywhere.
 *
 * This holds the two things that must stay true whatever else changes: nothing
 * happens unless ENABLE_TIMESCALEDB_HYPERTABLE=true, and no retention policy is
 * installed unless TIMESCALEDB_RETENTION_DAYS is set.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
const { timescaleDecision } = await import("../server/timescaledbSetup");

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const root = join(import.meta.dirname, "..");
const src = readFileSync(join(root, "server/timescaledbSetup.ts"), "utf8");
const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

console.log("=== what the environment asks for ===");
ok(timescaleDecision({}).enabled === false, "nothing set: not enabled");
ok(timescaleDecision({}).retentionDays === null, "nothing set: no retention policy — there is no default");
for (const v of ["1", "yes", "on", "TRUE ", "false", ""]) {
  const want = v.trim().toLowerCase() === "true";
  ok(timescaleDecision({ ENABLE_TIMESCALEDB_HYPERTABLE: v }).enabled === want, `ENABLE_TIMESCALEDB_HYPERTABLE=${JSON.stringify(v)} → ${want ? "enabled" : "not enabled"}`);
}
ok(timescaleDecision({ ENABLE_TIMESCALEDB_HYPERTABLE: "true" }).retentionDays === null, "enabled, no days given: compression, and NO policy that drops data");
ok(timescaleDecision({ ENABLE_TIMESCALEDB_HYPERTABLE: "true", TIMESCALEDB_RETENTION_DAYS: "400" }).retentionDays === 400, "enabled with 400 days: a 400-day policy");
for (const v of ["0", "-5", "365d", "1.5", "abc"]) {
  ok(timescaleDecision({ ENABLE_TIMESCALEDB_HYPERTABLE: "true", TIMESCALEDB_RETENTION_DAYS: v }).retentionDays === null, `TIMESCALEDB_RETENTION_DAYS=${JSON.stringify(v)} is not a number of days — no policy, rather than a guessed one`);
}

console.log("\n=== the setup asks that decision before it touches the database ===");
const fn = code.slice(code.indexOf("export async function setupTimescaleDB"));
const iGate = fn.indexOf("if (!want.enabled)"), iFirstWrite = fn.search(/CREATE EXTENSION|create_hypertable|ALTER TABLE security_logs|add_\w+_policy/);
ok(iGate > 0 && iGate < iFirstWrite, "setupTimescaleDB returns when not enabled, ahead of every statement that changes anything");
ok(/if \(!want\.enabled\) \{[^}]*return;/.test(fn), "…and that branch returns");
const report = code.slice(code.indexOf("async function reportExistingHypertable"), code.indexOf("export async function setupTimescaleDB"));
ok(!/CREATE |ALTER |DROP |add_\w+_policy|remove_\w+_policy\(|create_hypertable|INSERT |UPDATE |DELETE /.test(report.replace(/"[^"\n]*"/g, '""').replace(/`[^`]*timescaledb_information[^`]*`/g, "``")), "what runs when it is not enabled only reads");
ok(/add_retention_policy[\s\S]{0,400}/.test(fn) && /if \(retentionDays !== null\)/.test(fn), "the retention policy is installed only inside `retentionDays !== null`");
ok(!/TIMESCALEDB_RETENTION_DAYS\s*\?\?\s*["'`]\d/.test(code), "TIMESCALEDB_RETENTION_DAYS has no numeric default anywhere in the module");
ok(!/as unknown as \{[^}]*\}\[\]/.test(code), "no query result is read as a bare array — the misreading that hid all this");

console.log("\n=== the documents say so ===");
const cfg = readFileSync(join(root, "docs/CONFIGURATION.md"), "utf8");
ok(/\| `ENABLE_TIMESCALEDB_HYPERTABLE` \| `false` \|/.test(cfg), "docs/CONFIGURATION.md: ENABLE_TIMESCALEDB_HYPERTABLE, off by default");
ok(/\| `TIMESCALEDB_RETENTION_DAYS` \| unset \|/.test(cfg) && /drops/i.test(cfg.slice(cfg.indexOf("`TIMESCALEDB_RETENTION_DAYS`"), cfg.indexOf("`TIMESCALEDB_RETENTION_DAYS`") + 700)), "…and TIMESCALEDB_RETENTION_DAYS, unset by default, described as something that drops events");
ok(readFileSync(join(root, "README.md"), "utf8").includes("ENABLE_TIMESCALEDB_HYPERTABLE"), "README names the switch");

console.log(`\n=== timescaledb-is-opt-in: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
