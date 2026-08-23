/**
 * A failed tier must not be reported as a tier that answered.
 *
 * THE FAILURE THIS PINS. Postgres physically retains about seven days of raw
 * events; ClickHouse is the ninety-day store. When a long-range search fans out
 * and the ClickHouse leg THROWS, the engine used to log a warning and carry on —
 * returning Postgres's handful of recent rows while the query plan still listed
 * `clickhouse` among the tiers that served the query.
 *
 * The result of that is a three-month search answered from one week and
 * presented as complete. An analyst reading "no other activity" off that screen
 * has been given a wrong answer with no indication anything went missing, which
 * is the worst outcome a SIEM search can produce — worse than an error, because
 * an error would have sent them to look again.
 *
 * Found by tools/bench-cross-tier.ts, where eight ClickHouse fan-out failures
 * still produced query plans reading `tiers=[hot_warm,clickhouse,cold_parquet]`.
 *
 * Runs against a real engine when CLICKHOUSE_URL is set (tools/ch-dev-server.py
 * gives one cheaply); the degradation path itself is forced by pointing the
 * client at a port that refuses connections, so the assertion does not depend on
 * reproducing any particular engine-side error.
 */

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  ExQL cross-tier: a failed tier is never reported as served");
  console.log("═══════════════════════════════════════════════════════════");

  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping.");
    return;
  }
  if (!process.env.SESSION_SECRET) {
    const { randomBytes } = await import("crypto");
    process.env.SESSION_SECRET = randomBytes(48).toString("hex");
  }

  // Point ClickHouse at a closed port BEFORE the modules load: the client reads
  // CLICKHOUSE_URL at import time, and a refused connection is the cleanest way
  // to exercise the rejected-fan-out branch deterministically.
  process.env.CLICKHOUSE_URL = "http://127.0.0.1:59999";

  const { randomUUID } = await import("crypto");
  const { db } = await import("../server/db");
  const { securityLogs, tenants } = await import("@shared/schema");
  const { executeExQL } = await import("../server/exqlEngine");
  const { eq } = await import("drizzle-orm");
  const clickhouse = (await import("../server/clickhouseClient")).clickhouse as any;

  const TENANT = "exql-degraded-test";
  await db.insert(tenants).values({
    id: TENANT, name: "exql degraded", slug: TENANT, contactEmail: "t@example.com",
  } as any).onConflictDoNothing();
  await db.delete(securityLogs).where(eq(securityLogs.tenantId, TENANT));

  // A couple of RECENT rows — what Postgres would still hold. The query below
  // spans 95 days, so the vast majority of the range is ClickHouse's to answer.
  await db.insert(securityLogs).values([0, 1].map((i) => ({
    id: randomUUID(), tenantId: TENANT, timestamp: new Date(Date.now() - i * 3600_000),
    source: "degraded-probe", level: "error", category: "general",
    message: `recent probe row ${i}`, rawPayload: {}, parserUsed: "test",
  })) as any);

  ok(clickhouse.isEnabled === true,
    "the ClickHouse tier is ENABLED for this run (otherwise the branch is never reached)");

  const res: any = await executeExQL("logs last 95d level:error | head 100", TENANT);

  // The engine must still ANSWER — degrading to Postgres is correct behaviour.
  ok(Array.isArray(res.rows) && res.rows.length >= 1,
    `the query still returns the rows Postgres can serve (${res.rows?.length ?? 0})`);

  // …but it must not claim the tier that threw.
  ok(!(res.plan?.tiers ?? []).includes("clickhouse"),
    `a tier that ERRORED is not listed as serving the query (tiers=${JSON.stringify(res.plan?.tiers)})`);
  ok((res.plan?.perTier ?? []).every((t: any) => t.tier !== "clickhouse"),
    "…and it contributes no per-tier row count either");

  // The caller has to be able to TELL. A silent partial answer is the defect.
  ok(res.plan?.incomplete === true,
    "the plan is explicitly marked incomplete, so a caller cannot present it as exhaustive");
  ok(Array.isArray(res.plan?.degraded) && res.plan.degraded[0]?.tier === "clickhouse",
    "…naming which tier failed");
  ok(typeof res.plan?.degraded?.[0]?.error === "string" && res.plan.degraded[0].error.length > 0,
    "…and carrying the error, so the cause is diagnosable rather than merely reported");
  ok(/FAILED|only what Postgres still retains/i.test(String(res.plan?.reason ?? "")),
    "…and the human-readable reason says the coverage is reduced, not merely which tiers ran");

  // Deleting the logs left the TENANT behind, and a leaked tenant carries a full
  // out-of-box rule library and skews later tests on this database (B52-TEST-001).
  const { purgeTenantVia } = await import("./_tenant-cleanup");
  const { sql } = await import("drizzle-orm");
  await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ExQL degraded-tier: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ a search that lost a tier says so, instead of looking complete.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
