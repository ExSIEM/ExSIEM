/**
 * A DB-backed gate must not report success for a run it never performed.
 *
 * The V67 external verification made the problem concrete: with no
 * DATABASE_URL, tests/offense-delete-detaches-case.test.ts exited 0 having
 * run only its source pins, and the reviewer correctly refused to treat that
 * green as end-to-end proof — "it prevents treating the local result as a
 * complete end-to-end proof". Exit code 0 meant two different things
 * (fully verified / half skipped) and nothing downstream could tell them apart.
 *
 * This keeps the developer convenience (a laptop without Postgres still runs
 * the source half) while removing the ambiguity where it matters:
 *
 *   • CI has a database. If DATABASE_URL is missing there, that is a broken
 *     job, not a reason to pass — so it FAILS loudly instead of skipping.
 *   • Locally it returns false and prints NOT VERIFIED, so the operator reads
 *     "the live half did not run" rather than an unqualified pass.
 */
export function requireLiveDb(what: string): boolean {
  if (process.env.DATABASE_URL) return true;

  const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
  if (inCi) {
    console.log(
      `\n  ✗ FAIL: ${what} needs a live database and CI provided none.\n` +
      `    Exiting non-zero rather than reporting a pass for a verification that never ran.\n`,
    );
    process.exit(1);
  }

  console.log(
    `\n⚠️  DATABASE_URL not set — ${what} NOT VERIFIED here (source pins only).\n` +
    `    This is a partial run, not a pass. CI fails on a missing database;\n` +
    `    set DATABASE_URL to exercise the live half locally.\n`,
  );
  return false;
}
