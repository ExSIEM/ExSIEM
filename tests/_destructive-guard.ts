/**
 * Opt-in guard for tests that REPLACE core tables.
 *
 * A handful of tests drop real tables (`alerts`, `offenses`, `tenants`,
 * `honeypots`, `threat_intel_feeds`, …) and recreate minimal stubs. They have to
 * use the real table names, because the production code they exercise queries
 * those names unqualified — so the stubs cannot be namespaced into a private
 * schema, and these tests can only run against a DISPOSABLE database.
 *
 * Unguarded they permanently destroy whatever DATABASE_URL points at. Observed:
 * a single `DROP TABLE ... tenants CASCADE` left that table with 2 of its 12
 * columns, and 48 of 459 test files then failed in the same serial run with
 * `column "..." does not exist` — failures that look like product defects but
 * are pure collateral damage. It also silently wrecks a developer's local
 * database.
 *
 * Usage — call at the very top of the destructive section, before any DDL:
 *
 *   import { requireDisposableDatabase } from "./_destructive-guard";
 *   requireDisposableDatabase("alerts-offense-index", "alerts, offenses");
 *
 * Skips with exit code 0 (so a suite run stays green) unless
 * ALLOW_DESTRUCTIVE_DB_TESTS=1 is set.
 */
export function requireDisposableDatabase(testName: string, tables: string): void {
  if (process.env.ALLOW_DESTRUCTIVE_DB_TESTS === "1") return;
  console.log(`SKIP: ${testName} is DESTRUCTIVE — it drops and replaces: ${tables}.`);
  console.log(`      Point DATABASE_URL at a disposable database and set ALLOW_DESTRUCTIVE_DB_TESTS=1 to run it.`);
  process.exit(0);
}
