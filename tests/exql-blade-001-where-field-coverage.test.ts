/** ExSIEM — release regression test. */
/**
 * EXQL-BLADE-001 — silent where-filter drops across the BLADE/UEBA and asset/
 * rule/user/playbook/agent ExQL sources.
 *
 * `executeExQL`'s `logs` source compiles `where` filters through the generic,
 * ExNorm-aware `buildCondition()`. Every OTHER first-class source (anomalies,
 * profiles, assets, rules, users, playbooks, agents) instead builds its SQL
 * conditions from a narrow, hand-written `if (f.field === "X") …` chain. A
 * field the parser produced that this chain didn't recognize was previously
 * just never added to `conditions` — the query executed as if the `where`
 * clause were never there, and returned the FULL unfiltered table. A filter
 * that silently does not filter is worse than an error: an analyst narrowing
 * a hunt reads the full result set as "all of these match."
 *
 * This was already fixed once for `iocs` (FOCUSED-SEARCH-007 / the
 * V76-SEARCH-001 refusal contract in tests/v76-exql-refusal-contract.test.ts):
 * an unmapped field throws a typed `ExQLUnsupportedFieldError`, which
 * `executeExQL` turns into `{ success: false, errorCode, errorSource,
 * supportedFields }` instead of a quiet full scan. This gate proves the same
 * fix now also covers the other six sources, and that each source's specific
 * previously-dropped field actually narrows results:
 *
 *   anomalies | where anomalyType contains "…"  (parser emits "anomalyType",
 *     the where-loop used to check only "type" — this is also the engine's
 *     own documented example query, blade:anomalies | where anomalyType
 *     contains login last 7d | count by sourceIp)
 *   assets    | where macAddress = "…"           (declared field, never checked)
 *   rules     | where lastTriggered is_not_null  (used in table/sort, never
 *     checked as a where field)
 *   users     | where email contains "…"         (declared field, only the
 *     generic user/username/message alias touched it)
 *   playbooks | where failureCount >= N          (the engine's own documented
 *     example: playbooks | where failureCount >= 5 | table
 *     name,executionCount,successCount,failureCount)
 *   agents    | where lastSeen is_not_null        (the engine's own documented
 *     example: agents | where lastSeen is_null | table name,hostname,status)
 *   agents    | where agentVersion contains "…"   (declared field, selected by
 *     another documented example, never checked)
 *
 * It also proves validateExQL now has per-source field awareness: a field
 * valid only for `logs` (e.g. `mitreTactic`, an ExNorm short-name alias of
 * threat.tactic.id) is correctly flagged as unmapped on a BLADE source, where
 * previously the global ALLOWED_EXQL_FIELDS check wrongly accepted it.
 *
 * Requires DATABASE_URL. Run:
 *   npx tsx tests/exql-blade-001-where-field-coverage.test.ts
 */
process.env.NODE_ENV ||= "test";

import { db } from "../server/db";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";
import {
  uebaAnomalies, uebaUserProfiles, networkAssets, correlationRules, users,
  soarPlaybooks, agents, tenants,
} from "../shared/schema";
import { executeExQL, validateExQL, ExQLUnsupportedFieldError } from "../server/exqlEngine";

const TENANT = randomUUID();

let pass = 0, fail = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail = "") {
  if (cond) { pass++; } else { fail++; fails.push(`${msg}${detail ? ` — ${detail}` : ""}`); console.log("  ✗ FAIL: " + msg + (detail ? ` — ${detail}` : "")); }
}

async function refused(query: string, source: string, label: string) {
  const r = await executeExQL(query, TENANT);
  ok(r.success === false, `${label}: refused, not a silent full scan (success=${r.success})`);
  ok((r as any).errorCode === "EXQL_UNSUPPORTED_FIELD", `${label}: typed error code`, String((r as any).errorCode));
  ok((r as any).errorSource === source, `${label}: names the refusing source`, String((r as any).errorSource));
}

async function seed() {
  await db.insert(tenants).values({ id: TENANT, name: "exql-blade-001-" + TENANT.slice(0, 8), contactEmail: "x@test" }).onConflictDoNothing();

  await db.insert(uebaAnomalies).values([
    { tenantId: TENANT, anomalyType: "login_from_new_country", anomalyCategory: "location", severity: "high", description: "target" },
    { tenantId: TENANT, anomalyType: "data_hoarding", anomalyCategory: "data", severity: "low", description: "decoy" },
  ]);

  await db.insert(uebaUserProfiles).values([
    { tenantId: TENANT, username: "blade001-profile-a" },
  ]);

  await db.insert(networkAssets).values([
    { tenantId: TENANT, name: "blade001-asset-target", assetType: "server", macAddress: "AA:BB:CC:00:00:01" },
    { tenantId: TENANT, name: "blade001-asset-decoy", assetType: "server", macAddress: "FF:EE:DD:00:00:02" },
  ]);

  await db.insert(correlationRules).values([
    { tenantId: TENANT, name: "blade001-rule-target", ruleType: "threshold", conditions: {}, lastTriggered: new Date() },
    { tenantId: TENANT, name: "blade001-rule-decoy", ruleType: "threshold", conditions: {}, lastTriggered: null },
  ]);

  await db.insert(users).values([
    { tenantId: TENANT, email: `blade001-target-${TENANT.slice(0, 8)}@specialmarker.test` },
    { tenantId: TENANT, email: `blade001-decoy-${TENANT.slice(0, 8)}@other.test` },
  ]);

  await db.insert(soarPlaybooks).values([
    { tenantId: TENANT, name: "blade001-playbook-target", category: "investigation", triggerType: "manual", failureCount: 10 },
    { tenantId: TENANT, name: "blade001-playbook-decoy", category: "investigation", triggerType: "manual", failureCount: 0 },
  ]);

  await db.insert(agents).values([
    { tenantId: TENANT, name: "blade001-agent-target", type: "fluentbit", apiKeyHash: "x", lastSeen: new Date(), agentVersion: "9.9.9-blade001" },
    { tenantId: TENANT, name: "blade001-agent-decoy", type: "fluentbit", apiKeyHash: "x", lastSeen: null, agentVersion: "1.0.0" },
  ]);
}

async function cleanup() {
  await db.delete(uebaAnomalies).where(eq(uebaAnomalies.tenantId, TENANT));
  await db.delete(uebaUserProfiles).where(eq(uebaUserProfiles.tenantId, TENANT));
  await db.delete(networkAssets).where(eq(networkAssets.tenantId, TENANT));
  await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
  await db.delete(users).where(eq(users.tenantId, TENANT));
  await db.delete(soarPlaybooks).where(eq(soarPlaybooks.tenantId, TENANT));
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await db.delete(tenants).where(eq(tenants.id, TENANT));
}

async function main() {
  await seed();
  try {
    console.log("\n=== a previously-dropped field now actually narrows results ===");
    {
      const base = await executeExQL("blade:anomalies", TENANT);
      ok(base.success && base.totalCount === 2, "anomalies: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      const r = await executeExQL("blade:anomalies | where anomalyType contains login", TENANT);
      ok(r.success === true, "anomalies: anomalyType filter succeeds");
      ok(r.totalCount === 1, "anomalies: anomalyType contains \"login\" narrows 2→1 (was silently dropped, returned 2)", `totalCount=${r.totalCount}`);
    }
    {
      const base = await executeExQL("assets", TENANT);
      ok(base.success && base.totalCount === 2, "assets: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      const r = await executeExQL('assets | where macAddress contains "AA:BB:CC"', TENANT);
      ok(r.success === true, "assets: macAddress filter succeeds");
      ok(r.totalCount === 1, "assets: macAddress contains narrows 2→1 (was silently dropped, returned 2)", `totalCount=${r.totalCount}`);
    }
    {
      const base = await executeExQL("rules", TENANT);
      ok(base.success && base.totalCount === 2, "rules: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      const r = await executeExQL("rules | where lastTriggered is_not_null", TENANT);
      ok(r.success === true, "rules: lastTriggered filter succeeds");
      ok(r.totalCount === 1, "rules: lastTriggered is_not_null narrows 2→1 (was silently dropped, returned 2)", `totalCount=${r.totalCount}`);
      const r2 = await executeExQL("rules | where lastTriggered is_null", TENANT);
      ok(r2.success === true && r2.totalCount === 1, "rules: lastTriggered is_null also narrows correctly (the complementary row)", `totalCount=${r2.totalCount}`);
    }
    {
      const base = await executeExQL("users", TENANT);
      ok(base.success && base.totalCount === 2, "users: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      const r = await executeExQL("users | where email contains specialmarker", TENANT);
      ok(r.success === true, "users: email filter succeeds");
      ok(r.totalCount === 1, "users: email contains narrows 2→1 (was silently dropped, returned 2)", `totalCount=${r.totalCount}`);
    }
    {
      const base = await executeExQL("playbooks", TENANT);
      ok(base.success && base.totalCount === 2, "playbooks: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      const r = await executeExQL("playbooks | where failureCount >= 5", TENANT);
      ok(r.success === true, "playbooks: failureCount filter succeeds");
      ok(r.totalCount === 1, "playbooks: failureCount >= 5 narrows 2→1 (the engine's OWN documented example — was silently dropped, returned 2)", `totalCount=${r.totalCount}`);
    }
    {
      const base = await executeExQL("agents", TENANT);
      ok(base.success && base.totalCount === 2, "agents: baseline sees both seeded rows", `totalCount=${base.totalCount}`);
      const r = await executeExQL("agents | where lastSeen is_not_null", TENANT);
      ok(r.success === true, "agents: lastSeen filter succeeds");
      ok(r.totalCount === 1, "agents: lastSeen is_not_null narrows 2→1 (the engine's OWN documented example — was silently dropped, returned 2)", `totalCount=${r.totalCount}`);
      const r2 = await executeExQL('agents | where agentVersion contains "9.9.9-blade001"', TENANT);
      ok(r2.success === true && r2.totalCount === 1, "agents: agentVersion filter narrows 2→1 (was silently dropped, returned 2)", `totalCount=${r2.totalCount}`);
    }

    console.log("\n=== an unmapped field on these sources is now a typed refusal, not a full scan ===");
    await refused("blade:anomalies | where totallyBogusField123 = x", "anomalies", "anomalies");
    await refused("blade:profiles | where totallyBogusField123 = x", "profiles", "profiles");
    await refused("assets | where totallyBogusField123 = x", "assets", "assets");
    await refused("rules | where totallyBogusField123 = x", "rules", "rules");
    await refused("users | where totallyBogusField123 = x", "users", "users");
    await refused("playbooks | where totallyBogusField123 = x", "playbooks", "playbooks");
    await refused("agents | where totallyBogusField123 = x", "agents", "agents");

    console.log("\n=== the typed error class carries source + supported fields as data ===");
    {
      const e = new ExQLUnsupportedFieldError("nope", "agents", ["name", "status"]);
      ok(e instanceof Error, "ExQLUnsupportedFieldError is a real Error");
      ok(e.code === "EXQL_UNSUPPORTED_FIELD", "…with a stable code");
      ok(e.exqlSource === "agents" && e.supportedFields.includes("name"), "…and the source/fields as data, not prose");
    }

    console.log("\n=== validateExQL has per-source field awareness, not just the global allowlist ===");
    // A `logs`-only ExNorm field is NOT valid on a BLADE source, even though
    // the global ALLOWED_EXQL_FIELDS check used to accept it.
    ok(!validateExQL("blade:anomalies | where mitreTactic = Discovery").valid,
      "anomalies: a logs-only field (mitreTactic) is flagged unmapped on this source");
    ok(validateExQL("blade:anomalies | where mitreTactic = Discovery").unknownFields.includes("mitreTactic"),
      "…and named in unknownFields");
    // A field valid for `logs` is also wrong for `assets`/`rules`/`users` specifically.
    ok(!validateExQL("assets | where destinationIp = 1.2.3.4").valid,
      "assets: a logs-only field (destinationIp) is flagged unmapped on this source");
    ok(!validateExQL("users | where threatScore > 50").valid,
      "users: a logs-only field (threatScore) is flagged unmapped on this source");

    // The newly-recognized fields themselves validate clean.
    for (const q of [
      "blade:anomalies | where anomalyType contains login",
      'assets | where macAddress = "AA:BB:CC:00:00:01"',
      "rules | where lastTriggered is_null",
      "users | where email contains specialmarker",
      "playbooks | where failureCount >= 5",
      "agents | where lastSeen is_null",
      'agents | where agentVersion = "9.9.9"',
    ]) {
      ok(validateExQL(q).valid, `validates clean: ${q}`, JSON.stringify(validateExQL(q).unknownFields));
    }

    console.log("\n=== unrelated query shapes are unchanged ===");
    {
      const logs = await executeExQL("logs last 24h | head 5", TENANT);
      ok(logs.success === true, "an ordinary log query still succeeds");
      const iocsStillRefuses = await executeExQL("iocs tag:NO-SUCH-TAG | head 50", TENANT);
      ok(iocsStillRefuses.success === false && (iocsStillRefuses as any).errorSource === "iocs",
        "the pre-existing iocs refusal (FOCUSED-SEARCH-007) is untouched");
    }
  } finally {
    await cleanup();
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("ALL PASS");
}

main().catch((e) => { console.error(e); process.exit(1); });
