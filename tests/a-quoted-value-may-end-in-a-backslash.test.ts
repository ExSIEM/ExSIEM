/** ExSIEM — release regression test. */
/**
 * A quoted value that ends in a backslash no longer swallows the rest of the
 * query.
 *
 * WHAT WAS WRONG. Every quote-aware scanner in the ExQL front end closed a
 * quoted literal with `s[i - 1] !== "\\"` — a look-back that reads the SECOND
 * backslash of a `\\` pair as an escape, so a value ending in one never closed.
 * Six scanners, five files, one look-back; Windows paths end in a backslash
 * constantly. Measured:
 *
 *   splitPipesSafe / the parser's own copy
 *     where message = 'C:\\' | count
 *       → ONE pipe: where, value `'C:\\' | count`
 *       → every pipe after the literal silently dropped, and the filter looking
 *         for text that contains " | count", so `| count` answered rows
 *     where message = "C:\\" | head 2 | count   → pipes ["where"] (both lost)
 *
 *   maskQuotedLiterals (exqlTimeWindow)
 *     mask(`where message = 'C:\\' last 24h`) = `where message = '              `
 *       → the mask runs to the end of the query, so parseTimeRange cannot see
 *         the `last 24h` that follows and the window silently defaults. The
 *         same class of defect M-102-01 recorded in the other direction.
 *
 *   splitTopLevel / balanced (exqlWhereLeaves)
 *     leaves(`message = 'C:\\' AND user = jdoe`) = ONE leaf, the whole clause
 *       → the validator reads the first field only, so an unknown field in a
 *         later leaf is never reported.
 *
 * THE FIX is one shared primitive — isEscapedAt(), parity of the backslash run
 * — used by all six, because the thing that went wrong is that each scanner
 * carried its own copy of the same wrong test.
 *
 * WHAT THIS PINS: a quoted value may contain, and end with, a backslash; the
 * pipes after it still run; a time token after it is still seen; a boolean leaf
 * after it is still split; and `\'` still escapes a quote while `\\'` closes it.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-quoted-value-may-end-in-a-backslash.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the trailing-backslash parsing exercise")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-bslash-${randomUUID().slice(0, 8)}`;

/** Two real registry paths and one line without a backslash at all. */
const MESSAGES = [
  String.raw`Registry value set: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\Key = evil.exe`,
  String.raw`Registry value set: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater = ok.exe`,
  `A benign line with no registry path at all`,
];

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "trailing-backslash probe", `${TENANT}@example.test`]);
  for (let i = 0; i < MESSAGES.length; i++) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,now() - ($3 * interval '1 minute'),'windows','info','registry',$4)`,
      [`${TENANT}-${i}`, TENANT, i, MESSAGES[i]],
    );
  }
}

async function main(): Promise<void> {
  const { executeExQL, parseExQLQuery } = await import("../server/exqlEngine");
  const { splitPipesSafe, isEscapedAt } = await import("../server/exqlTextHelpers");
  const { maskQuotedLiterals, parseTimeRange } = await import("../server/exqlTimeWindow");
  const { whereLeaves } = await import("../server/exqlWhereLeaves");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;
  const pipeTypes = (q: string) => (parseExQLQuery(q).pipes ?? []).map((p: any) => p.type);

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 1. the parity rule itself ===");
    {
      ok(isEscapedAt(String.raw`'a\'`, 3) === true, `\\' is an escaped quote  [${isEscapedAt(String.raw`'a\'`, 3)}]`);
      ok(isEscapedAt(String.raw`'a\\'`, 4) === false, `\\\\' closes the value  [${isEscapedAt(String.raw`'a\\'`, 4)}]`);
      ok(isEscapedAt(String.raw`'a\\\'`, 5) === true, `\\\\\\' escapes again — parity, not a look-back  [${isEscapedAt(String.raw`'a\\\'`, 5)}]`);
    }

    console.log("\n=== 2. the pipes after the value still run ===");
    {
      const q1 = String.raw`last 24h | where message = 'C:\\' | count`;
      ok(splitPipesSafe(q1).length === 3, `splitPipesSafe keeps the count segment  [${JSON.stringify(splitPipesSafe(q1))}]`);
      ok(JSON.stringify(pipeTypes(q1)) === JSON.stringify(["where", "count"]),
        `…and the parser's own copy agrees  [${JSON.stringify(pipeTypes(q1))}]`);
      const q2 = String.raw`last 24h | where message = "C:\\" | head 2 | count`;
      ok(JSON.stringify(pipeTypes(q2)) === JSON.stringify(["where", "head", "count"]),
        `two pipes after a double-quoted value survive too  [${JSON.stringify(pipeTypes(q2))}]`);
      // The value itself is the path, with ONE backslash — not the query tail.
      const whereArgs = (parseExQLQuery(q1).pipes ?? []).find((p: any) => p.type === "where")?.args as any;
      ok(whereArgs?.value === "C:\\", `the value is the path, not the swallowed tail  [${JSON.stringify(whereArgs?.value)}]`);
      // An escaped quote inside a value is still an escaped quote.
      const q3 = String.raw`last 24h | where message = 'it\'s here' | count`;
      ok(JSON.stringify(pipeTypes(q3)) === JSON.stringify(["where", "count"]),
        `an escaped quote does not end the value  [${JSON.stringify(pipeTypes(q3))}]`);
    }

    console.log("\n=== 3. a time token after such a value is still seen ===");
    {
      const s = String.raw`where message = 'C:\\' last 24h`;
      const masked = maskQuotedLiterals(s);
      ok(masked.endsWith("last 24h"), `the mask closes at the quote  [${JSON.stringify(masked)}]`);
      const tr = parseTimeRange(s) as any;
      const hours = tr?.start && tr?.end ? Math.round((+tr.end - +tr.start) / 3_600_000) : null;
      ok(hours === 24, `…so the explicit 24-hour window is parsed, not defaulted  [${hours}]`);
    }

    console.log("\n=== 4. a boolean leaf after such a value is still split ===");
    {
      const leaves = whereLeaves(String.raw`message = 'C:\\' AND user = jdoe`);
      ok(leaves.length === 2, `both leaves are seen  [${JSON.stringify(leaves)}]`);
      ok(leaves.some((l: string) => /user/.test(l)), `…including the one after the value  [${JSON.stringify(leaves)}]`);
    }

    console.log("\n=== 5. end to end: a Windows path is searchable ===");
    {
      const all = await run("windows last 24h | count");
      ok(Number(all.rows?.[0]?.count) === MESSAGES.length, `${MESSAGES.length} rows seeded  [${all.rows?.[0]?.count}]`);

      const anyRun = await run(String.raw`windows last 24h | where message contains 'CurrentVersion\\' | count`);
      ok(Number(anyRun.rows?.[0]?.count) === 2, `contains 'CurrentVersion\\' finds both registry rows  [${anyRun.rows?.[0]?.count}]`);

      const runOnce = await run(String.raw`windows last 24h | where message contains 'CurrentVersion\\RunOnce\\' | count`);
      ok(Number(runOnce.rows?.[0]?.count) === 1, `…and the RunOnce one alone  [${runOnce.rows?.[0]?.count}]`);

      // The shipped Explorer template's shape: a regex matching a literal
      // backslash needs FOUR in the query text, because the quoted literal's
      // own \\ → \ unescaping runs first.
      const rx = await run(String.raw`windows last 24h | where message regex 'run(once)?\\\\key' | count`);
      ok(Number(rx.rows?.[0]?.count) === 1, `a regex over a literal backslash matches  [${rx.rows?.[0]?.count}]`);

      const piped = await run(String.raw`windows last 24h | where message contains 'HKLM\\' | head 2 | table message`);
      ok((piped.rows ?? []).length === 2 && Object.keys(piped.rows[0]).length === 1,
        `the head and table pipes after the value both applied  [${(piped.rows ?? []).length} rows, keys ${JSON.stringify(Object.keys(piped.rows?.[0] ?? {}))}]`);
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, TENANT);
    const residue = await tenantResidue(pool as any, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n=== a-quoted-value-may-end-in-a-backslash: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
