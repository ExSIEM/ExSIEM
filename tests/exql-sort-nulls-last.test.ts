/**
 * ExQL row-sort NULLS LAST correctness.
 *
 * `sort <nullableField> desc` on the security_logs row path was emitted as a plain
 * Postgres `ORDER BY "col" DESC`, whose default is NULLS FIRST. So a triage query
 * like `sort threatScore desc | head N` returned rows with NO threat score at the
 * top and pushed the genuinely-highest-threat events off the first page — a silent
 * wrong result / data-hiding defect. Because SQL only fetches `head N`, an in-memory
 * re-sort cannot recover the high-threat rows it never returned; the fix must live in
 * the SQL ORDER BY (NULLS LAST), which is exactly what the engine's other sort paths
 * (sortMergedTierRows, the computed-field sort, and the aggregation re-sort) already
 * do in memory. This pins both the mainline (head) and the inverted `tail` fetch.
 *
 * Run: DATABASE_URL=... npx tsx tests/exql-sort-nulls-last.test.ts   (needs Postgres)
 */
import { requireLiveDb } from "./_require-live-db";
// Wholly live: there is no source-pin half to run without a database. A
// placeholder URL here only turned "no database" into ECONNREFUSED; the
// contract is requireLiveDb — CI without one FAILS, a laptop is told it is a
// partial run, and this file exits before importing anything that connects.
if (!requireLiveDb("ExQL NULLS LAST ordering")) process.exit(0);
// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { db } = await import("../server/db");
const { executeExQL } = await import("../server/exqlEngine");

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";


import { sql } from "drizzle-orm";

import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";

const TENANT = "a5b0c1d2-e3f4-4a5b-8c6d-7e8f9a0b1c2d";
let passed = 0, failed = 0; const failures: string[] = [];
function ok(cond: boolean, msg: string, detail = "") {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg + (detail ? ` — ${detail}` : "")); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

async function seed() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'NullSort', 'ns@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  const now = Date.now();
  const rows: Array<{ id: string; ts: Date; port: number | null; tss: number | null }> = [];
  // Non-null scores 10..50, plus ONE null-threat / null-port row.
  [10, 20, 30, 40, 50].forEach((p, i) => rows.push({ id: randomUUID(), ts: new Date(now - i * 1000), port: p, tss: p }));
  rows.push({ id: randomUUID(), ts: new Date(now - 9000), port: null, tss: null });
  for (const r of rows) {
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, port, threat_score, category)
      VALUES (${r.id}, ${TENANT}, ${r.ts}, 'A', 'info', 'm', ${r.port}, ${r.tss}, 'c')`);
  }
}

async function main() {
  await seed();
  const q = (s: string, off = 0) => executeExQL(s, TENANT, off);

  console.log("\n=== sort <nullable> desc puts NULLs LAST, not first ===");
  {
    const r = await q("last 24h | sort threatScore desc");
    const vals = r.rows.map((x: any) => x.threatScore);
    ok(Number(vals[0]) === 50, "desc: highest (50) is first, not the null row", JSON.stringify(vals));
    ok(vals[vals.length - 1] === null || vals[vals.length - 1] === undefined, "desc: null row is last", JSON.stringify(vals));
  }
  {
    // The head-N triage case: the fetched page must contain the real top-N, not nulls.
    const r = await q("last 24h | sort threatScore desc | head 3");
    const vals = r.rows.map((x: any) => Number(x.threatScore));
    ok(JSON.stringify(vals) === JSON.stringify([50, 40, 30]), "head 3 of desc = the 3 highest scores", JSON.stringify(vals));
    ok(!r.rows.some((x: any) => x.threatScore === null), "head 3 contains no null-threat row", JSON.stringify(vals));
  }
  {
    // port is nullable too — same guarantee.
    const r = await q("last 24h | sort port desc | head 1");
    ok(Number(r.rows[0]?.port) === 50, "sort port desc | head 1 = the max port (50), not null", JSON.stringify(r.rows[0]?.port));
  }

  console.log("\n=== tail selects the OTHER end, still NULLS-LAST in display order ===");
  {
    // display order (desc, nulls last) = [50,40,30,20,10,null]; tail 2 = [10, null].
    const r = await q("last 24h | sort threatScore desc | tail 2");
    const vals = r.rows.map((x: any) => x.threatScore);
    ok(JSON.stringify(vals) === JSON.stringify([10, null]), "tail 2 = the two display-order-last rows (10, null)", JSON.stringify(vals));
  }

  console.log("\n=== asc is unchanged (Postgres already defaults NULLS LAST) ===");
  {
    const r = await q("last 24h | sort threatScore asc");
    const vals = r.rows.map((x: any) => x.threatScore);
    ok(Number(vals[0]) === 10, "asc: smallest (10) first", JSON.stringify(vals));
    ok(vals[vals.length - 1] === null || vals[vals.length - 1] === undefined, "asc: null row still last", JSON.stringify(vals));
  }

  // Deleting the logs left the TENANT behind, and a leaked tenant carries a full
  // out-of-box rule library and skews later tests on this database (B52-TEST-001).
  await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);

  console.log(`\n=== exql-sort-nulls-last: ${passed} passed, ${failed} failed ===`);
  if (failures.length) console.log("FAILURES:\n" + failures.map(f => "  - " + f).join("\n"));
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(2); });
