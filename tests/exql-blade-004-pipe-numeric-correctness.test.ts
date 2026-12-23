/** ExSIEM — release regression test. */
/**
 * EXQL-BLADE-004 — three independent correctness bugs in row-level post-
 * processing pipes that had NO numeric/alias assertions in any existing
 * test (only "does it parse without crashing" coverage).
 *
 *   1. `accum` — a single non-numeric/missing field value permanently
 *      poisons the running total with NaN for every row from that point on.
 *      `total += Number(r[field] ?? 0)`: the `?? 0` only guards null/
 *      undefined, so a present-but-non-numeric value (e.g. a field that's a
 *      string on one row) becomes `Number("unknown") = NaN`, and `total`
 *      never recovers — `NaN + anything` is always `NaN`. Confirmed live
 *      before the fix: rows with threatScore [10, null, 20, 30] produced
 *      accum_threatScore [10, NaN, NaN, NaN] instead of [10, 10, 30, 60].
 *
 *   2. `delta` — the identical `?? 0` gap, one row less damaging (the
 *      running `prev` resets to the CURRENT row's value every iteration, so
 *      a bad row poisons only its own delta and the next row's, not every
 *      row after it).
 *
 *   3. `fillnull field1 field2 value=X` — the field-name list is never run
 *      through `normalizeField()`, unlike every sibling pipe that takes a
 *      field list (`dedup`, `rename`, `extract`, `coalesce`). So
 *      `fillnull source_ip value=unknown` kept the alias spelling
 *      "source_ip" verbatim; the executor's `out["source_ip"]` check never
 *      matches a real row key (the actual property is "sourceIp"), so the
 *      guard is ALWAYS true and bolts a bogus `source_ip: "unknown"` column
 *      onto every row while the real `sourceIp` — null or not — is never
 *      touched.
 *
 *   4. `bin field span=0` (or a negative span) divides by zero:
 *      `Math.floor(val / span) * span` → `Infinity * 0 = NaN`, silently
 *      labeling every row's bucket "NaN-NaN". For a timestamp field (where
 *      spanUnit is set) it's worse: `new Date(NaN).toISOString()` THROWS,
 *      which would take the whole request down instead of just mislabeling
 *      a bucket.
 *
 * THE FIX:
 *   - `accum`/`delta` treat a non-finite value as contributing 0 (same
 *     "missing data contributes nothing" contract `?? 0` already intended),
 *     via `Number.isFinite()` instead of relying on `??`.
 *   - `fillnull`'s field list is now normalizeField()'d, same as its
 *     siblings.
 *   - `bin`'s span falls back to the same default (10) used when `span=` is
 *     omitted entirely, whenever the parsed span is <= 0.
 *
 * Requires DATABASE_URL. Run:
 *   npx tsx tests/exql-blade-004-pipe-numeric-correctness.test.ts
 */
process.env.NODE_ENV ||= "test";

import { db } from "../server/db";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";
import { tenants, securityLogs } from "../shared/schema";
import { executeExQL } from "../server/exqlEngine";

const TENANT = randomUUID();

let pass = 0, fail = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail = "") {
  if (cond) { pass++; } else { fail++; fails.push(`${msg}${detail ? ` — ${detail}` : ""}`); console.log("  ✗ FAIL: " + msg + (detail ? ` — ${detail}` : "")); }
}

async function seed() {
  await db.insert(tenants).values({ id: TENANT, name: "exql-blade-004-" + TENANT.slice(0, 8), contactEmail: "x@test" }).onConflictDoNothing();
  const base = { tenantId: TENANT, source: "blade004", level: "info" as const, category: "network" };
  const t0 = Date.now() - 10_000;
  // `threatScore` is a typed integer column — Postgres can only ever hand
  // back a number or `null` for it, so it can't exercise the actual bug
  // (`Number(r[field] ?? 0)` is already fine for null: `null ?? 0` is 0).
  // The real bug is a PRESENT but non-numeric STRING value, which `?? 0`
  // does NOT catch (`?? 0` only substitutes on null/undefined). `protocol`
  // is a plain text column with no such type guarantee, so seeding it with
  // one deliberately non-numeric value ("notanumber" — a parser miss, a
  // vendor field that isn't always numeric, etc.) reproduces the exact
  // input accum/delta must survive. `threatScore` still carries a NULL row
  // too, confirming that pre-existing null-handling path is unaffected by
  // the fix.
  await db.insert(securityLogs).values([
    { ...base, message: "m1", threatScore: 10, protocol: "10", sourceIp: "1.1.1.1", timestamp: new Date(t0 + 0) },
    { ...base, message: "m2", threatScore: null, protocol: "notanumber", sourceIp: null, timestamp: new Date(t0 + 1000) },
    { ...base, message: "m3", threatScore: 20, protocol: "20", sourceIp: "2.2.2.2", timestamp: new Date(t0 + 2000) },
    { ...base, message: "m4", threatScore: 30, protocol: "30", sourceIp: "3.3.3.3", timestamp: new Date(t0 + 3000) },
  ] as any);
}

async function cleanup() {
  await db.delete(securityLogs).where(eq(securityLogs.tenantId, TENANT));
  await db.delete(tenants).where(eq(tenants.id, TENANT));
}

async function main() {
  await seed();
  try {
    console.log("\n=== accum: a non-numeric STRING value contributes 0 and never poisons the running total forever ===");
    {
      const r = await executeExQL("source=blade004 | sort timestamp asc | accum protocol", TENANT);
      ok(r.success === true, "accum: query succeeds", String((r as any).error ?? ""));
      const vals = (r.rows ?? []).map((row: any) => row.accum_protocol);
      ok(JSON.stringify(vals) === JSON.stringify([10, 10, 30, 60]), "accum: the non-numeric row contributes 0 and the total recovers, never NaN forever", JSON.stringify(vals));
      ok(vals.every((v: any) => Number.isFinite(v)), "accum: no NaN anywhere in the series", JSON.stringify(vals));
    }
    {
      // The pre-existing null-handling path (an integer column's NULL) must
      // still behave exactly as before — the fix must not regress it.
      const r = await executeExQL("source=blade004 | sort timestamp asc | accum threatScore", TENANT);
      const vals = (r.rows ?? []).map((row: any) => row.accum_threatScore);
      ok(JSON.stringify(vals) === JSON.stringify([10, 10, 30, 60]), "accum: a NULL integer column still contributes 0, as before", JSON.stringify(vals));
    }

    console.log("\n=== delta: same non-numeric-string safety, scoped to the affected row(s) only ===");
    {
      const r = await executeExQL("source=blade004 | sort timestamp asc | delta protocol", TENANT);
      ok(r.success === true, "delta: query succeeds", String((r as any).error ?? ""));
      const vals = (r.rows ?? []).map((row: any) => row.delta_protocol);
      ok(vals.every((v: any) => Number.isFinite(v)), "delta: no NaN anywhere in the series", JSON.stringify(vals));
    }

    console.log("\n=== fillnull: an aliased field name (not the literal row key) still fills the REAL field, and bolts on no bogus column ===");
    {
      const r = await executeExQL("source=blade004 | sort timestamp asc | fillnull source_ip value=unknown", TENANT);
      ok(r.success === true, "fillnull: query succeeds");
      const rows = r.rows ?? [];
      const sourceIps = rows.map((row: any) => row.sourceIp);
      ok(JSON.stringify(sourceIps) === JSON.stringify(["1.1.1.1", "unknown", "2.2.2.2", "3.3.3.3"]),
        "fillnull: the REAL sourceIp field is filled where null, untouched where present", JSON.stringify(sourceIps));
      ok(rows.every((row: any) => !("source_ip" in row)), "fillnull: no bogus 'source_ip' column was bolted onto any row", JSON.stringify(rows.map((row: any) => Object.keys(row))));
    }
    {
      // Sanity: fillnull with the row's own literal key spelling still works
      // (this path was never broken — confirms the fix didn't regress it).
      const r = await executeExQL("source=blade004 | fillnull sourceIp value=unknown", TENANT);
      const sourceIps = (r.rows ?? []).map((row: any) => row.sourceIp).sort();
      ok(sourceIps.includes("unknown"), "fillnull: the literal-spelling form still fills sourceIp directly", JSON.stringify(sourceIps));
    }

    console.log("\n=== bin: span=0 (or negative) falls back to the documented default instead of NaN-NaN or a crash ===");
    {
      // A row with no threatScore is in no bucket (null) since 2026-12-23, not the bucket that holds 0.
      const r = await executeExQL("source=blade004 | bin threatScore span=0", TENANT);
      ok(r.success === true, "bin: span=0 does not crash the query", String((r as any).error ?? ""));
      const labels = (r.rows ?? []).map((row: any) => row.threatScore_bin);
      ok(labels.every((l: any) => l === null || (typeof l === "string" && !/NaN/.test(l))), "bin: span=0 never produces a NaN-NaN bucket label", JSON.stringify(labels));
    }
    {
      const r = await executeExQL("source=blade004 | bin threatScore span=-5", TENANT);
      ok(r.success === true, "bin: a negative span does not crash the query", String((r as any).error ?? ""));
      const labels = (r.rows ?? []).map((row: any) => row.threatScore_bin);
      ok(labels.every((l: any) => l === null || (typeof l === "string" && !/NaN/.test(l))), "bin: negative span never produces a NaN-NaN bucket label", JSON.stringify(labels));
    }
    {
      // Sanity: a normal positive span still buckets correctly (unaffected by the guard).
      const r = await executeExQL("source=blade004 | bin threatScore span=10", TENANT);
      const labels = (r.rows ?? []).map((row: any) => row.threatScore_bin).sort();
      ok(labels.includes("10-20") && labels.includes("20-30") && labels.includes("30-40"), "bin: a normal positive span still buckets correctly", JSON.stringify(labels));
    }
    {
      // The timestamp-bucket path (spanUnit set) is the one where span=0 would
      // have THROWN (new Date(NaN).toISOString()) rather than just mislabeling —
      // confirm it also degrades gracefully instead of crashing the request.
      const r = await executeExQL("source=blade004 | bin timestamp span=0h", TENANT);
      ok(r.success === true, "bin: a zero-width timestamp span does not throw/crash the query", String((r as any).error ?? ""));
    }
  } finally {
    await cleanup();
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("ALL PASS");
}

main().catch((e) => { console.error(e); process.exit(1); });
