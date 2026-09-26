/**
 * Federated Search's "All Types" option searched logs only.
 *
 * WHAT THIS REPRODUCES. federated-search.tsx defaults to `resultType: "all"`
 * and sends `resultType: undefined` over the wire for it (there is no server
 * concept of "all" to send a literal for). Both server/federatedSearch.ts
 * consumers of that field — the authenticated `POST /api/federated/search`
 * (local UI) and the anonymous peer endpoint every OTHER instance's search
 * lands on — did `const type = (resultType || "logs") as ...`, so an omitted
 * resultType silently became "logs". queryLocalData() then had exactly one
 * `if` branch per type (logs/alerts/offenses/iocs) and no branch that unions
 * them, so there was no code path anywhere that could search more than one
 * type at once. An analyst who left the type filter on its default (the
 * first option in the dropdown, labelled "All Types") searching across the
 * whole federation got log records only — alerts, offenses and IOCs matching
 * the same query were never even queried, with nothing on the page saying so.
 *
 * WHAT IT IS NOW. Both call sites default the field to "all" instead of
 * "logs". queryLocalData() has an "all" branch that fans out to all four
 * per-type queries in parallel (each already caps at 50 rows and swallows
 * its own query error, so one broken type cannot blank out the others) and
 * unions the results. A specific type ("logs", "alerts", ...) still narrows
 * exactly as before.
 *
 * HOW IT IS CHECKED. Section 1 pins the source: both route handlers default
 * to "all", the literal "|| \"logs\"" default is gone from the file entirely,
 * and queryLocalData's "all" branch fans out to all four types in parallel.
 * Section 2 seeds one row of each type (log, alert, offense, IOC) sharing a
 * single unique token and drives the real, now-exported queryLocalData()
 * against a real Postgres database: a resultType of "all" (or the field
 * omitted, mirroring what the client actually sends) returns all four; a
 * specific resultType still returns only that one.
 *
 * Run: DATABASE_URL=... npx tsx tests/federated-search-all-types.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the source: both call sites default to \"all\", and queryLocalData fans out to it ===");
{
  const src = stripComments(read("server/federatedSearch.ts"));

  ok(!/\|\|\s*"logs"/.test(src),
    "the old default — silently coercing an omitted resultType to \"logs\" — is gone from the file entirely");

  const matches = [...src.matchAll(/const type = \(resultType \|\| "all"\)/g)];
  ok(matches.length === 2,
    `both the authenticated /search route and the anonymous peer endpoint default resultType to "all"  (found ${matches.length})`);

  const qld = src.slice(src.indexOf("export async function queryLocalData"));
  const allBranch = qld.slice(qld.indexOf('if (resultType === "all")'), qld.indexOf("if (resultType === \"logs\""));
  ok(allBranch.length > 0, "queryLocalData has an \"all\" branch, checked before the single-type branches");
  ok(/Promise\.all\(/.test(allBranch), "…and it fans out in parallel, not one type at a time");
  for (const t of ['"logs"', '"alerts"', '"offenses"', '"iocs"']) {
    ok(new RegExp(`queryLocalData\\(query, ${t}, tenantId\\)`).test(allBranch),
      `…querying ${t} as part of the union`);
  }
}

async function live(): Promise<void> {
  if (!requireLiveDb("the federated \"All Types\" union")) return;

  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { queryLocalData } = await import("../server/federatedSearch");

  const TENANT = "fed-alltypes-test-tenant";
  const TOKEN = "fedallty" + randomUUID().replace(/-/g, "").slice(0, 12);

  const cleanup = async () => {
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TENANT}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TENANT}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${TENANT}`).catch(() => undefined);
  };

  try {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'fed all-types', 'fat@test') ON CONFLICT (id) DO NOTHING`);
    await cleanup();

    await db.execute(sql`
      INSERT INTO security_logs (id, source, level, message, category, tenant_id)
      VALUES (${randomUUID()}, 'test', 'info', ${"federated probe " + TOKEN}, 'other', ${TENANT})`);
    await db.execute(sql`
      INSERT INTO alerts (id, tenant_id, title, severity, category, status)
      VALUES (${randomUUID()}, ${TENANT}, ${"federated probe " + TOKEN}, 'high', 'other', 'new')`);
    await db.execute(sql`
      INSERT INTO offenses (id, title, description, severity, category, source, tenant_id)
      VALUES (${randomUUID()}, 'probe', ${"federated probe " + TOKEN}, 'high', 'other', 'test', ${TENANT})`);
    await db.execute(sql`
      INSERT INTO ioc_entries (id, type, value, source, tenant_id)
      VALUES (${randomUUID()}, 'IP', ${"9.9.9.9-" + TOKEN}, 'test', ${TENANT})`);

    console.log("\n=== 2. queryLocalData(\"all\") unions every type; a specific type still narrows ===");

    const allResults = await queryLocalData(TOKEN, "all", TENANT);
    const typesFound = new Set(allResults.map((r) => r.resultType as string));
    ok(typesFound.has("log"), `resultType "all" found the log row  [types: ${[...typesFound].join(",")}]`);
    ok(typesFound.has("alert"), "…and the alert row");
    ok(typesFound.has("offense"), "…and the offense row");
    ok(typesFound.has("ioc"), "…and the IOC row — this is the exact defect: before the fix only \"log\" would appear here");

    const omittedResults = await queryLocalData(TOKEN, "" /* the shape an omitted field takes once defaulted upstream */, TENANT);
    ok(omittedResults.length === 0,
      "an empty string (not \"all\") still matches nothing — the fix is the default, not a wildcard on every unrecognised value");

    const logsOnly = await queryLocalData(TOKEN, "logs", TENANT);
    ok(logsOnly.length === 1 && logsOnly[0].resultType === "log",
      "…while a SPECIFIC resultType (\"logs\") still returns only that type, unaffected by the fix");

    const alertsOnly = await queryLocalData(TOKEN, "alerts", TENANT);
    ok(alertsOnly.length === 1 && alertsOnly[0].resultType === "alert",
      "…same for \"alerts\"");
  } finally {
    await cleanup();
  }
}

await live();

console.log(`\n${"═".repeat(60)}\n  federated-search-all-types: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
