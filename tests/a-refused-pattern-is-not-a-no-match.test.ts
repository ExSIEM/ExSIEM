/** ExSIEM — release regression test. */
/**
 * A regex the engine REFUSED is reported, instead of answering zero.
 *
 * WHAT WAS WRONG. `safeRegex()` returns null for a pattern that cannot be
 * compiled (a trailing backslash, an unbalanced group) or whose shape the ReDoS
 * guard rejects, and every consumer then fails CLOSED — the SQL builders emit
 * `1=0` and their comments say so deliberately, because failing open would void
 * an analyst's exclusion filter. What none of them did was TELL the analyst.
 * Measured against a 3-row corpus:
 *
 *     where message regex '(a+)+b' | count        →  count: 0, no warning
 *     where message regex 'C:\'    | count        →  count: 0, no warning
 *     where message not_regex '(a+)+b' | count    →  count: 0, no warning
 *     rex field=message '(a+)+b' | …              →  no extraction, no warning
 *
 * "0 results" and "your predicate was refused" are opposite instructions to a
 * threat hunter — the first says the indicator is not there, the second says fix
 * it and look again. This repository already rejected that conflation for
 * executor refusals (V76-SEARCH-001) and for a field that resolves to nothing
 * ("Unknown field … so a positive filter matches nothing (fails closed)"). A
 * refused PATTERN was the third case and said nothing at all.
 *
 * WHAT THIS PINS: every pattern-bearing surface reports a refusal, the
 * consequence named matches the pipe (a `where` predicate matches nothing; a
 * `rex` extracts no field), a usable pattern produces NO warning so the
 * message cannot become noise, and the refusal rides the same warnings channel
 * the search panes already render.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-refused-pattern-is-not-a-no-match.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the refused-pattern reporting exercise")) process.exit(0);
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
const TENANT = `exql-refused-${randomUUID().slice(0, 8)}`;
const ROWS = 3;

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "refused-pattern probe", `${TENANT}@example.test`]);
  for (let i = 0; i < ROWS; i++) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,now() - ($3 * interval '1 minute'),'sshd','info','authentication',$4)`,
      [`${TENANT}-${i}`, TENANT, i, `Accepted password for u${i} from 10.0.0.${i} port 4242 ssh2`],
    );
  }
}

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  const { patternSites, refusedPatternWarnings } = await import("../server/exqlPatternRefusals");
  const { unquoteLiteral } = await import("../server/exqlTextHelpers");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;
  const refusal = (r: any): string | undefined => (r.warnings ?? []).find((w: string) => w.startsWith("The pattern "));

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 0. the corpus ===");
    {
      const all = await run("last 24h | count");
      ok(Number(all.rows?.[0]?.count) === ROWS, `${ROWS} rows seeded  [${all.rows?.[0]?.count}]`);
    }

    console.log("\n=== 1. a refused `where` pattern says it is a refusal ===");
    for (const [q, pat] of [
      [String.raw`last 24h | where message regex '(a+)+b' | count`, "(a+)+b"],
      [String.raw`last 24h | where message regex '\\runonce\\' | count`, "\\runonce\\"],
      [String.raw`last 24h | where message not_regex '(a+)+b' | count`, "(a+)+b"],
      [String.raw`last 24h | where level = info AND message regex '(a+)+b' | count`, "(a+)+b"],
    ] as const) {
      const r = await run(q);
      const w = refusal(r);
      ok(Number(r.rows?.[0]?.count) === 0, `${q.replace("last 24h | ", "")} still answers 0  [${r.rows?.[0]?.count}]`);
      ok(w?.includes(pat) && w?.includes("REFUSAL and not a no-match"),
        `…and says why, naming the pattern  [${w?.slice(0, 110)}]`);
    }

    console.log("\n=== 2. an extraction pipe names ITS consequence, not a predicate's ===");
    {
      const r = await run(String.raw`last 24h | rex field=message '(a+)+b' | count`);
      const w = refusal(r);
      ok(w?.includes("in rex") && w?.includes("no field is extracted"),
        `rex says no field is extracted  [${w?.slice(0, 130)}]`);
      ok(!w?.includes("matches nothing"), `…and does not claim a predicate matched nothing  [${w?.slice(-80)}]`);
      const e = await run(String.raw`last 24h | extract '(a+)+b' from message | count`);
      ok(refusal(e)?.includes("in extract"), `extract is covered too  [${refusal(e)?.slice(0, 80)}]`);
    }

    console.log("\n=== 3. a usable pattern says NOTHING (the warning cannot become noise) ===");
    for (const q of [
      String.raw`last 24h | where message regex 'accepted' | count`,
      String.raw`last 24h | where message regex '[0-9]{1,3}\.[0-9]{1,3}' | count`,
      String.raw`last 24h | rex field=message 'for (?<who>u[0-9])' | count by who`,
      String.raw`last 24h | where message contains 'C:\\' | count`,
    ]) {
      const r = await run(q);
      ok(!refusal(r), `${q.replace("last 24h | ", "")} carries no refusal  [${JSON.stringify(r.warnings ?? [])?.slice(0, 70)}]`);
    }
    {
      // …and the usable one still WORKS, so the check cannot have been satisfied
      // by refusing everything.
      const r = await run(String.raw`last 24h | where message regex 'accepted' | count`);
      ok(Number(r.rows?.[0]?.count) === ROWS, `the usable pattern matches all ${ROWS} rows  [${r.rows?.[0]?.count}]`);
    }

    console.log("\n=== 3b. the consumer's OWN conversion is mirrored ===");
    {
      // `rex`/`extract` convert `(?P<name>…)` — the Splunk/Sigma spelling — to
      // the JS form before compiling. Checking the TYPED text instead flagged
      // twelve shipped templates as refused; the execution sweep caught it.
      const r = await run(String.raw`last 24h | rex "(?P<who>u[0-9])" from message | count by who`);
      ok(!refusal(r), `a (?P<…>) pattern in rex is not called refused  [${JSON.stringify(r.warnings ?? [])?.slice(0, 70)}]`);
      ok((r.rows ?? []).length === ROWS, `…and it really extracts  [${JSON.stringify(r.rows)}]`);
      // `where … regex` runs as Postgres `~*`, which does NOT accept that
      // spelling, so there the conversion must NOT be applied.
      const w = await run(String.raw`last 24h | where message regex '(?P<who>u[0-9])' | count`);
      ok(w.success === false || !!refusal(w),
        `…while the same spelling in a where-regex is still reported  [success=${w.success} warn=${JSON.stringify((w.warnings ?? []).slice(0, 1))?.slice(0, 60)}]`);
    }

    console.log("\n=== 4. the pure contract ===");
    {
      const sites = patternSites(
        [String.raw`message regex '(a+)+b'`, "user = jdoe"],
        [{ type: "rex", args: { pattern: "(a+)+b" } }, { type: "head", args: { n: 10 } }],
        unquoteLiteral,
      );
      ok(sites.length === 2 && sites[0].pipe === "where … regex" && sites[1].pipe === "rex",
        `patternSites reads the where leaves and the pipes that carry a pattern  [${JSON.stringify(sites)}]`);
      const converted = patternSites([], [{ type: "rex", args: { pattern: "(?P<x>a)" } },
        { type: "replace", args: { pattern: "(?P<x>a)" } }], unquoteLiteral);
      ok(converted[0].compiled === "(?<x>a)" && converted[1].compiled === "(?P<x>a)",
        `only the pipes that convert are converted  [${JSON.stringify(converted.map((c) => c.compiled))}]`);
      const ws = refusedPatternWarnings(sites, () => false);
      ok(ws.length === 1, `one warning per distinct pattern, not per site  [${ws.length}]`);
      ok(refusedPatternWarnings(sites, () => true).length === 0, "a usable pattern produces none");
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

  console.log(`\n=== a-refused-pattern-is-not-a-no-match: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
