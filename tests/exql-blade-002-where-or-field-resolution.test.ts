/** ExSIEM — release regression test. */
/**
 * EXQL-BLADE-002 — `where … OR …` on a BLADE/iocs/asset/rule/user/playbook/
 * agent source crashed the whole query (or, for an unmapped field, silently
 * dropped the OR leg) instead of behaving like the equivalent AND `where`.
 *
 * Every one of these sources builds its AND-filter conditions from a narrow,
 * hand-written field compiler (fixed for silent-drop in EXQL-BLADE-001), but
 * OR-group legs (`where_or` pipes) were routed through the fully generic
 * `buildCondition()` instead — which only resolves a field that is a LITERAL
 * Drizzle property name on the table. Two distinct defects fell out of that:
 *
 *   1. CRASH. A field genuinely unmapped on the source (e.g. `destinationIp`
 *      on `assets`, a `logs`-only field) compiled to a bare, unvalidated SQL
 *      column reference — `sql.raw(`"${field}"`)` — embedded straight into
 *      the query. Postgres then rejected the WHOLE query with a raw "column
 *      does not exist" error. Confirmed live before the fix:
 *        assets | where macAddress contains AA OR destinationIp = 1.2.3.4
 *        → success:false, error: 'Query failed: column "destinationIp" does
 *          not exist' — a crash, not a refusal.
 *
 *   2. SILENT ALIAS DROP. A field that IS supported by the source, but only
 *      as an ALIAS for a differently-named column (`severity` → iocEntries
 *      .threatLevel, `type` → networkAssets.assetType, …), has no literal
 *      property under that name either — so it hit the same code path and,
 *      after fix #1 made it fail closed instead of crash, silently matched
 *      NOTHING for that leg instead of the alias actually resolving. Before
 *      any fix: `iocs | where type = ip OR severity = critical` against 2
 *      seeded rows (one matching each leg) returned totalCount 1, not 2 — the
 *      `severity` alternative vanished from the OR.
 *
 * THE FIX:
 *   - `buildCondition()` fails closed (`1=0`) instead of emitting a raw,
 *     unvalidated column reference, for ANY caller — so a genuinely
 *     unmapped field can never crash the query.
 *   - Each of the 8 sources' per-field compiler (an anonymous closure
 *     holding exactly the same if/else chain its AND where-loop already
 *     used) is now ALSO used for its OR-group legs (`applyWhereOrWith`),
 *     giving an OR leg identical field/alias resolution to a plain `where`
 *     filter on the same source — `severity` now resolves inside an OR
 *     exactly like it does in `iocs | where severity = critical` alone.
 *   - The pre-existing EXQL-BLADE-001 "unmapped field → structured refusal"
 *     check (`collectQueryFilters`) already covers `where_or` legs, so a
 *     field truly foreign to the source is refused with
 *     ExQLUnsupportedFieldError before any SQL is built — never a crash,
 *     never a silent drop.
 *
 * Requires DATABASE_URL. Run:
 *   npx tsx tests/exql-blade-002-where-or-field-resolution.test.ts
 */
process.env.NODE_ENV ||= "test";

import { db } from "../server/db";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";
import {
  iocEntries, networkAssets, correlationRules, soarPlaybooks, agents, tenants,
} from "../shared/schema";
import { executeExQL, ExQLUnsupportedFieldError } from "../server/exqlEngine";

const TENANT = randomUUID();

let pass = 0, fail = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail = "") {
  if (cond) { pass++; } else { fail++; fails.push(`${msg}${detail ? ` — ${detail}` : ""}`); console.log("  ✗ FAIL: " + msg + (detail ? ` — ${detail}` : "")); }
}

async function refusedNotCrashed(query: string, source: string, label: string) {
  const r = await executeExQL(query, TENANT);
  ok(r.success === false, `${label}: an unmapped OR-leg field is refused, not a silent full scan or a crash (success=${r.success})`);
  ok((r as any).errorCode === "EXQL_UNSUPPORTED_FIELD", `${label}: typed refusal, not a raw DB error`, String((r as any).error ?? ""));
  ok((r as any).errorSource === source, `${label}: names the refusing source`);
  ok(!/column .* does not exist/i.test(String((r as any).error ?? "")), `${label}: the error is NOT a raw Postgres "column does not exist" leak`);
}

async function seed() {
  await db.insert(tenants).values({ id: TENANT, name: "exql-blade-002-" + TENANT.slice(0, 8), contactEmail: "x@test" }).onConflictDoNothing();

  // iocs: one row matches only the literal column `type`, the other only the
  // ALIAS `severity` (real column threatLevel).
  await db.insert(iocEntries).values([
    { tenantId: TENANT, value: "9.9.9.9", type: "ip", threatLevel: "low", source: "blade002" },
    { tenantId: TENANT, value: "evil.biz", type: "domain", threatLevel: "critical", source: "blade002" },
  ]);

  // assets: one row matches only `criticality` (literal column), the other
  // only the ALIAS `type` (real column assetType).
  await db.insert(networkAssets).values([
    { tenantId: TENANT, name: "blade002-asset-a", assetType: "server", criticality: "high" },
    { tenantId: TENANT, name: "blade002-asset-b", assetType: "workstation", criticality: "low" },
  ]);

  await db.insert(correlationRules).values([
    { tenantId: TENANT, name: "blade002-rule", ruleType: "threshold", conditions: {} },
  ]);
  await db.insert(soarPlaybooks).values([
    { tenantId: TENANT, name: "blade002-playbook", category: "investigation", triggerType: "manual", failureCount: 3 },
  ]);
  await db.insert(agents).values([
    { tenantId: TENANT, name: "blade002-agent", type: "fluentbit", apiKeyHash: "x", status: "active" },
  ]);
}

async function cleanup() {
  await db.delete(iocEntries).where(eq(iocEntries.tenantId, TENANT));
  await db.delete(networkAssets).where(eq(networkAssets.tenantId, TENANT));
  await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
  await db.delete(soarPlaybooks).where(eq(soarPlaybooks.tenantId, TENANT));
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await db.delete(tenants).where(eq(tenants.id, TENANT));
}

async function main() {
  await seed();
  try {
    console.log("\n=== an OR-group field genuinely foreign to the source is refused, never a raw DB crash ===");
    await refusedNotCrashed("assets | where criticality = high OR destinationIp = 1.2.3.4", "assets", "assets (destinationIp, a logs-only field)");
    await refusedNotCrashed("rules | where triggerCount > 0 OR email contains x", "rules", "rules (email, a users-only field)");
    await refusedNotCrashed("agents | where status = active OR port = 80", "agents", "agents (port, a logs-only field)");
    await refusedNotCrashed("playbooks | where priority > 0 OR totallyBogusField123 = x", "playbooks", "playbooks (made-up field)");
    await refusedNotCrashed("iocs | where type = ip OR anomalyType = login", "iocs", "iocs (anomalyType, an anomalies-only field)");

    console.log("\n=== an OR-group field that IS supported, but only as an alias, resolves exactly like a plain where ===");
    {
      const base = await executeExQL("iocs", TENANT);
      ok(base.success && base.totalCount === 2, "iocs: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      // `severity` is not a literal column (iocEntries has no "severity" property —
      // only "threatLevel"); it is an alias iocs' own where-loop resolves.
      const r = await executeExQL("iocs | where type = ip OR severity = critical", TENANT);
      ok(r.success === true, "iocs: OR with an alias leg succeeds (was a silent-drop risk, now fixed)");
      ok(r.totalCount === 2, "iocs: BOTH legs match — the alias resolved inside the OR, not just the literal-column leg", `totalCount=${r.totalCount}`);
      // Sanity: the alias also still works as a plain AND filter (unchanged).
      const and1 = await executeExQL("iocs | where severity = critical", TENANT);
      ok(and1.success && and1.totalCount === 1, "iocs: severity alias still works standalone (AND path unaffected)", `totalCount=${and1.totalCount}`);
    }
    {
      const base = await executeExQL("assets", TENANT);
      ok(base.success && base.totalCount === 2, "assets: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      // `type` is not a literal column on networkAssets (only "assetType" is);
      // the assets where-loop treats it as an alias.
      const r = await executeExQL("assets | where criticality = high OR type = workstation", TENANT);
      ok(r.success === true, "assets: OR with an alias leg succeeds");
      ok(r.totalCount === 2, "assets: BOTH legs match via the alias", `totalCount=${r.totalCount}`);
    }

    console.log("\n=== a leg that fails to compile for a reason OTHER than an unmapped field (bad numeric literal) fails that leg closed, not the whole query ===");
    {
      // `failureCount` IS a supported playbooks field; a non-numeric literal
      // is the one case its own AND where-loop already silently skips. Inside
      // an OR it must fail that leg closed (not vanish, not crash).
      const r = await executeExQL('playbooks | where failureCount = notanumber OR name contains "blade002-playbook"', TENANT);
      ok(r.success === true, "playbooks: a bad-literal OR leg does not crash the query");
      ok(r.totalCount === 1, "playbooks: the OTHER leg (name) still matches — the bad leg contributed nothing, not everything", `totalCount=${r.totalCount}`);
    }

    console.log("\n=== the typed error class is unchanged ===");
    {
      const e = new ExQLUnsupportedFieldError("nope", "assets", ["name"]);
      ok(e.code === "EXQL_UNSUPPORTED_FIELD" && e.exqlSource === "assets", "ExQLUnsupportedFieldError still carries code + source");
    }

    console.log("\n=== unrelated query shapes are unchanged ===");
    {
      const logsOr = await executeExQL("logs last 24h | where level = error OR level = critical | head 5", TENANT);
      ok(logsOr.success === true, "logs: an ordinary OR query still succeeds");
      const iocsPlainRefusal = await executeExQL("iocs tag:NO-SUCH-TAG | head 50", TENANT);
      ok(iocsPlainRefusal.success === false && (iocsPlainRefusal as any).errorSource === "iocs",
        "the plain (non-OR) iocs refusal from FOCUSED-SEARCH-007/EXQL-BLADE-001 is untouched");
    }

    console.log("\n=== buildCondition()'s fail-closed fallback: the actually-reachable crash site ===");
    {
      // `offenses`/`alerts` don't have the per-source allowlist-and-throw
      // check the 8 BLADE/iocs/asset/… sources got (EXQL-BLADE-001) — their
      // OR-group legs call buildCondition() directly (server/exqlEngine.ts,
      // the `offenses` case). `macAddress` is a real, globally-declared ExQL
      // field (an asset column) that passes safeField()'s ALLOWED_EXQL_FIELDS
      // check but is not a literal property on the `offenses` table — this is
      // the live, still-reachable path the buildCondition fix protects.
      // Before the fix: `error: 'Query failed: column "macAddress" does not
      // exist'`. After: the leg just fails closed; the query still runs.
      const r = await executeExQL("offenses | where macAddress = AA:BB OR title contains x", TENANT);
      ok(r.success === true, "offenses: an OR leg naming a foreign-source field (macAddress) does not crash the query", String((r as any).error ?? ""));
      ok(!/column .* does not exist/i.test(String((r as any).error ?? "")), "offenses: no raw Postgres column error leaks through");
    }
  } finally {
    await cleanup();
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("ALL PASS");
}

main().catch((e) => { console.error(e); process.exit(1); });
