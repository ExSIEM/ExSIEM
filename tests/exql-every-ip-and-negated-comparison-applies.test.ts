/** ExSIEM — release regression test. */
/**
 * Two ways an ExQL query silently answered a different question than the one
 * typed, found on 2026-12-11 while measuring plain-English search:
 *
 *   1. Only the FIRST `ip:` of a query was read (a non-global match). So
 *      `ip:10.0.0.5 ip:10.0.0.9` — "traffic between these two", and what the
 *      plain-English translator writes for it — returned everything touching
 *      10.0.0.5, and `NOT ip:A NOT ip:B` excluded A only. Every executor also
 *      OR-joined the first ip pair and then skipped the remaining ip filters,
 *      and the alerts and offenses executors OR-joined a NEGATED pair
 *      (src!=X OR dst!=X), which every row satisfies.
 *   2. A leading NOT was read by the colon shortcuts only. `NOT level=error`,
 *      `NOT action=block` and `alerts NOT status=resolved` ran as their
 *      POSITIVE form — the opposite of the query.
 *
 * Each is checked where it matters: rows seeded in a real tenant, queries run
 * through executeExQL, row ids compared with the set the question means.
 *
 * Needs DATABASE_URL. Run: npx tsx tests/exql-every-ip-and-negated-comparison-applies.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the every-ip / negated-comparison exercise")) process.exit(0);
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
const TENANT = `exql-ipnot-${randomUUID().slice(0, 8)}`;

const A = "10.66.0.5", B = "10.66.0.9", C = "10.66.0.77";
/** [id suffix, source ip, destination ip, level, action] */
const LOGS: Array<[string, string, string, string, string]> = [
  ["ab", A, B, "info", "allow"],
  ["ba", B, A, "error", "block"],
  ["ac", A, C, "error", "allow"],
  ["cb", C, B, "warn", "block"],
  ["cc", C, C, "info", "allow"],
];
/** [id suffix, source ip, status, severity] */
const ALERTS: Array<[string, string, string, string]> = [
  ["a-new", A, "new", "high"],
  ["a-res", A, "resolved", "low"],
  ["c-new", C, "new", "critical"],
  ["c-closed", C, "closed", "medium"],
];

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "every-ip / negated-comparison probe", `${TENANT}@example.test`]);
  const now = Date.now();
  for (const [i, [id, src, dst, level, action]] of LOGS.entries()) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, action)
       VALUES ($1,$2,$3,'probe','${level}','network',$4,$5,$6,$7)`,
      [`${TENANT}-${id}`, TENANT, new Date(now - (i + 1) * 60_000).toISOString(), `probe ${id}`, src, dst, action]);
  }
  for (const [id, src, status, severity] of ALERTS) {
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, severity, category, status, metadata) VALUES ($1,$2,$3,$4,'probe',$5,$6)`,
      [`${TENANT}-${id}`, TENANT, `probe alert ${id}`, severity, status, JSON.stringify({ sourceIp: src, destinationIp: "10.66.1.1" })]);
  }
}

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  const ids = async (q: string): Promise<string[]> => {
    const r = await executeExQL(q, TENANT) as any;
    if (r.error) return [`ERROR: ${r.error}`];
    return ((r.results ?? r.rows ?? []) as any[]).map((x) => String(x.id).replace(`${TENANT}-`, "")).sort();
  };
  const expect = async (q: string, want: string[], why: string): Promise<void> => {
    const got = await ids(q);
    ok(JSON.stringify(got) === JSON.stringify([...want].sort()), `${why}: \`${q}\` → [${got.join(", ")}]${JSON.stringify(got) === JSON.stringify([...want].sort()) ? "" : ` (want [${[...want].sort().join(", ")}])`}`);
  };

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 1. every ip: in a query is a condition ===");
    await expect(`ip:${A} last 1d`, ["ab", "ba", "ac"], "one address is either end (unchanged)");
    await expect(`ip:${A} ip:${B} last 1d`, ["ab", "ba"], "two addresses are both present — traffic between them");
    await expect(`NOT ip:${A} last 1d`, ["cb", "cc"], "one exclusion (unchanged)");
    await expect(`NOT ip:${A} NOT ip:${B} last 1d`, ["cc"], "two exclusions both apply");
    await expect(`ip:${B} NOT ip:${A} last 1d`, ["cb"], "an address and an exclusion");
    await expect(`NOT ip:${A} ip:${B} last 1d`, ["cb"], "…in either order");
    await expect(`(ip:${A} OR ip:${B}) last 1d`, ["ab", "ba", "ac", "cb"], "alternatives (unchanged)");

    console.log("\n=== 2. alerts: a negated ip pair is not OR-joined ===");
    await expect(`alerts ip:${A} last 1d`, ["a-new", "a-res"], "alerts by address (unchanged)");
    await expect(`alerts NOT ip:${A} last 1d`, ["c-new", "c-closed"], "alerts NOT by address");

    console.log("\n=== 3. NOT before field=value inverts it ===");
    await expect(`level=error last 1d`, ["ba", "ac"], "positive (unchanged)");
    await expect(`NOT level=error last 1d`, ["ab", "cb", "cc"], "NOT level=error");
    await expect(`NOT action=block last 1d`, ["ab", "ac", "cc"], "NOT action=block");
    await expect(`alerts NOT status=resolved last 1d`, ["a-new", "c-new", "c-closed"], "alerts NOT status=resolved");
    await expect(`alerts NOT status=resolved NOT status=closed last 1d`, ["a-new", "c-new"], "two negated statuses");
    await expect(`alerts severity>=high last 1d`, ["a-new", "c-new"], "alert severity range (what the translator emits for 'critical and high')");

    console.log("\n=== 4. what the plain-English translator writes for these, run ===");
    const { translateNaturalLanguageToExQL } = await import("../server/nlHeuristicTranslator");
    const nl = async (q: string, want: string[]): Promise<void> => {
      const exql = translateNaturalLanguageToExQL(q, { timeRange: "1d" });
      await expect(exql, want, `"${q}"`);
    };
    await nl(`traffic between ${A} and ${B}`, ["ab", "ba"]);
    await nl(`events from ${A} or ${B}`, ["ab", "ba", "ac", "cb"]);
    await nl(`everything except ${A}`, ["cb", "cc"]);
    await nl(`open alerts`, ["a-new", "c-new"]);
    await nl(`unacknowledged alerts`, ["a-new", "c-new"]);
    await nl(`critical and high alerts`, ["a-new", "c-new"]);
    await nl(`medium alerts`, ["c-closed"]);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
