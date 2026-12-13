/** ExSIEM — release regression test. */
/**
 * "ssh or rdp logins" — two log families listed as alternatives — found on
 * 2026-12-13:
 *
 *   1. The engine had no way to say it. `(ssh OR rdp)` in the base was read
 *      as a keyword search for the text "ssh|rdp", and the plain-English
 *      translator kept the first family alone: "ssh or rdp logins" searched
 *      SSH and said nothing about RDP. "errors or warnings" was errors only;
 *      "failed or blocked connections" was blocked only.
 *   2. `NOT (ssh OR rdp)` returned SSH and RDP events — the opposite of the
 *      question — because the keyword pass dropped the NOT. It is refused now.
 *   3. A family beside an OR of families (`auth (ssh OR rdp)`) cannot be
 *      expressed — every family in a query is one alternative — and is refused
 *      rather than widened.
 *
 * Rows are seeded in a real tenant; every query (ExQL and plain English) is
 * run through executeExQL and the returned ids compared with the set the
 * question means.
 *
 * Needs DATABASE_URL. Run: npx tsx tests/exql-family-or-returns-either-family.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the log-family OR exercise")) process.exit(0);
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-famor-${randomUUID().slice(0, 8)}`;

/** [id suffix, source, message, level] */
const LOGS: Array<[string, string, string, string]> = [
  ["s1", "sshd", "Failed password for root from 10.7.7.7 port 51022", "warn"],
  ["s2", "sshd", "Accepted publickey for deploy from 10.7.7.8", "info"],
  ["r1", "termservice", "RDP logon failed for jdoe", "warn"],
  ["r2", "termservice", "RDP session started for jdoe", "info"],
  ["a1", "app", "nightly report crashed", "error"],
  ["n1", "app", "backup finished", "info"],
];

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "log family OR probe", `${TENANT}@example.test`]);
  const now = Date.now();
  for (const [i, [id, source, message, level]] of LOGS.entries()) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,$3,$4,$5,'probe',$6)`,
      [`${TENANT}-${id}`, TENANT, new Date(now - (i + 1) * 60_000).toISOString(), source, level, message]);
  }
}

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  const { translateNaturalLanguageToExQL } = await import("../server/nlHeuristicTranslator");
  const run = async (q: string): Promise<{ ids: string[] } | { error: string }> => {
    try {
      const r = await executeExQL(q, TENANT) as any;
      if (r.error) return { error: String(r.error) };
      return { ids: ((r.results ?? r.rows ?? []) as any[]).map((x) => String(x.id).replace(`${TENANT}-`, "")).sort() };
    } catch (e: any) {
      return { error: String(e?.message ?? e) };
    }
  };
  const expect = async (q: string, want: string[], why: string): Promise<void> => {
    const r = await run(q);
    const got = "ids" in r ? r.ids : [`ERROR: ${r.error}`];
    const same = JSON.stringify(got) === JSON.stringify([...want].sort());
    ok(same, `${why}: \`${q}\` → [${got.join(", ")}]${same ? "" : ` (want [${[...want].sort().join(", ")}])`}`);
  };
  const refused = async (q: string, why: string): Promise<void> => {
    const r = await run(q);
    ok("error" in r, `${why}: \`${q}\` is refused (${"ids" in r ? `returned [${r.ids.join(", ")}]` : r.error.slice(0, 110)})`);
  };
  const nl = async (q: string, want: string[]): Promise<void> => {
    const exql = translateNaturalLanguageToExQL(q, { timeRange: "1d" } as any);
    await expect(exql, want, `"${q}"`);
  };

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 1. an OR of log families is either family ===");
    await expect(`ssh last 1d`, ["s1", "s2"], "one family (the baseline)");
    await expect(`(ssh OR rdp) last 1d`, ["s1", "s2", "r1", "r2"], "two families");
    await expect(`(ssh OR rdp) message:fail last 1d`, ["s1", "r1"], "two families beside a message filter");
    await expect(`(level=error OR level=warn) last 1d`, ["s1", "r1", "a1"], "two levels");

    console.log("\n=== 2. what cannot be expressed is refused, never widened or inverted ===");
    await refused(`NOT (ssh OR rdp) last 1d`, "a negated OR of families");
    await refused(`auth (ssh OR rdp) last 1d`, "a family beside an OR of families");

    console.log("\n=== 3. plain English ===");
    await nl(`ssh or rdp events`, ["s1", "s2", "r1", "r2"]);
    await nl(`failed ssh or rdp logins`, ["s1", "r1"]);
    await nl(`errors or warnings`, ["s1", "r1", "a1"]);
    await nl(`ssh or rdp events mentioning jdoe`, ["r1", "r2"]);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
