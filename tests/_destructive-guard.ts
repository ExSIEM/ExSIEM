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
 * Skips with exit code 0 (so a developer's suite run stays green, and their
 * database survives) unless ALLOW_DESTRUCTIVE_DB_TESTS=1 is set.
 *
 * NOT under CI. A skip there is not a courtesy, it is an unverified claim: five
 * of these were named as ordinary steps in ci.yml and printed SKIP on every run
 * for months, each one a green tick over a gate that had executed nothing. One
 * of them (threat-intel-feed-fetch) had been failing the whole time — its live
 * assertion still demanded a Bearer token three weeks after abuse.ch feeds
 * moved to their own Auth-Key header. So under CI this exits NON-ZERO and names
 * the lane that exists to run it, exactly as tests/_require-live-db.ts refuses
 * to report a pass for a live exercise with no database.
 */
export function requireDisposableDatabase(testName: string, tables: string): void {
  if (process.env.ALLOW_DESTRUCTIVE_DB_TESTS === "1") return;
  if (process.env.CI === "true") {
    console.error(`NOT VERIFIED: ${testName} is DESTRUCTIVE — it drops and replaces: ${tables}.`);
    console.error(`      ALLOW_DESTRUCTIVE_DB_TESTS is not set, so this gate verified NOTHING, and under CI that is a failure rather than a skip.`);
    console.error(`      Destructive gates belong to the destructive-gates lane, which runs them via`);
    console.error(`      \`node tools/run-tests.cjs --destructive --isolate\` — one private database clone per file.`);
    process.exit(1);
  }
  console.log(`SKIP: ${testName} is DESTRUCTIVE — it drops and replaces: ${tables}.`);
  console.log(`      Point DATABASE_URL at a disposable database and set ALLOW_DESTRUCTIVE_DB_TESTS=1 to run it.`);
  process.exit(0);
}
