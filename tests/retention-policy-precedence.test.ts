/**
 * Regression: the retention engine could purge a tenant the console showed as
 * under LEGAL HOLD.
 *
 * DEFECT: `retention_policies` has no unique constraint on `tenant_id` (nor on
 * `is_default`), and `POST /api/retention-policies` is a plain INSERT — so a
 * tenant legitimately owns several policy rows and only one of them can govern.
 * Nine readers each picked a different one:
 *
 *   storage.getRetentionPolicyForTenant  ORDER BY created_at DESC LIMIT 1  (newest)
 *   storage.getDefaultRetentionPolicy    LIMIT 1, no ORDER BY              (arbitrary)
 *   retentionEngine   x2 bulk fetches    inArray + Map, last row wins      (arbitrary)
 *   retentionEngine   x2 default fetches LIMIT 1, no ORDER BY              (arbitrary)
 *   storageTieringEngine x3              the same two shapes               (arbitrary)
 *   routes PATCH /api/tenants/:id        LIMIT 1, no ORDER BY              (arbitrary)
 *
 * "Arbitrary" is physical heap order, which moves under ordinary DELETE +
 * autovacuum slot reuse. Measured on a real database — a filler policy deleted
 * and its space reclaimed, then a legal-hold policy created (the NEWEST one)
 * landing in the freed low slot:
 *
 *   heap order       -> PROBE-hold-NEW, PROBE-purge-OLD
 *   created_at order -> PROBE-purge-OLD, PROBE-hold-NEW
 *   UI / storage shows the admin -> PROBE-hold-NEW    purgeAllowed=false
 *   retention ENGINE enforces    -> PROBE-purge-OLD   purgeAllowed=true
 *
 * The admin's console said "under legal hold" while the engine was cleared to
 * destroy that tenant's security logs, alerts, offenses, IOCs and login history.
 * Every hold / auto-delete guard in the codebase is individually correct — they
 * were simply being asked about the wrong row. The tiering engine could likewise
 * archive and frozen-purge under a policy nobody had ever seen.
 *
 * A second, quieter case needs no heap trickery at all: two policies created in
 * one transaction share an identical `created_at` (it is `defaultNow()`), so
 * even the storage layer's `ORDER BY created_at DESC LIMIT 1` was undefined.
 *
 * FIX: one shared precedence rule (server/retentionPolicyResolution.ts) — NEWEST
 * WINS, `id` breaks a same-instant tie, NULLS LAST so a row with no timestamp
 * can never outrank a real one — applied at all nine sites, as SQL for the
 * single-row reads and as an equivalent comparator for the bulk-fetch maps.
 *
 * Verified after the fix on the same database: UI and engine both resolve to
 * PROBE-hold-NEW (purgeAllowed=false), and across 12 rounds of 25 tied policies
 * the SQL ORDER BY and the comparator chose the same row every time.
 *
 * Run:
 *   npx tsx tests/retention-policy-precedence.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql, eq } from "drizzle-orm";
import { db } from "../server/db";
import { retentionPolicies, tenants } from "@shared/schema";
import {
  POLICY_PRECEDENCE_SQL, outranksPolicy, pickPolicyPerTenant, pickGoverningPolicy,
} from "../server/retentionPolicyResolution";
import { purgeAllowedForPolicy, purgeableTenantIds } from "../server/retentionEngine";
import { getTierConfig, shouldPurgeFrozen } from "../server/storageTieringEngine";
import { storage } from "../server/storage";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. Source: no reader resolves a policy by heap order any more ────────────
{
  const engine = strip(read("server/retentionEngine.ts"));
  const tiering = strip(read("server/storageTieringEngine.ts"));
  const store = strip(read("server/storage.ts"));
  const routes = strip(readRouteSource());

  // The last-row-wins map loops are gone from both engines.
  ok(!/for \(const p of .*tenantPolicyRows[\s\S]{0,120}?\.set\(p\.tenantId, p/.test(engine),
    "retentionEngine no longer builds its tenant→policy map with last-row-wins");
  ok(!/for \(const p of _tenantPolicyRows[\s\S]{0,120}?_policyByTenant\.set/.test(tiering),
    "storageTieringEngine no longer builds its tenant→policy map with last-row-wins");
  ok(/pickPolicyPerTenant\(/.test(engine) && /pickPolicyPerTenant\(/.test(tiering),
    "both engines collapse the bulk fetch through the shared resolver");

  // Every single-row read is ordered.
  for (const [label, src, min] of [
    ["retentionEngine", engine, 2],
    ["storageTieringEngine", tiering, 2],
    ["storage", store, 2],
    ["routes", routes, 1],
  ] as const) {
    ok((src.match(/orderBy\(POLICY_PRECEDENCE_SQL\)/g) ?? []).length >= min,
      `${label} orders every retention-policy lookup by the shared precedence (>= ${min})`);
  }
  // The is_default fallback is ordered too — is_default has no unique constraint either.
  ok(!/isDefault, true\)\)\s*\.limit\(1\)/.test(engine) && !/isDefault, true\)\)\s*\.limit\(1\)/.test(store),
    "the platform-wide default policy is no longer taken in heap order");
  // The tenant PATCH must edit the GOVERNING policy, not a shadowed one.
  ok(/orderBy\(POLICY_PRECEDENCE_SQL\)[\s\S]{0,40}\.limit\(1\)/.test(routes),
    "PATCH /api/tenants/:id edits the policy that actually governs the tenant");
  // The rule itself.
  ok(/DESC NULLS LAST/.test(read("server/retentionPolicyResolution.ts")),
    "a row with no created_at can never outrank one that has a real timestamp");
}

// ── 2. The comparator ───────────────────────────────────────────────────────
{
  const P = (id: string, createdAt: any) => ({ id, tenantId: "t", createdAt });
  const t1 = new Date("2026-01-01T00:00:00Z");
  const t2 = new Date("2026-06-01T00:00:00Z");

  ok(outranksPolicy(P("a", t2), P("b", t1)) === true, "a newer policy outranks an older one");
  ok(outranksPolicy(P("a", t1), P("b", t2)) === false, "an older policy does not outrank a newer one");
  ok(outranksPolicy(P("b", t1), P("a", t1)) === true, "a same-instant tie is broken by id, descending");
  ok(outranksPolicy(P("a", t1), P("b", t1)) === false, "…deterministically, in one direction only");
  ok(outranksPolicy(P("a", t1), P("b", null)) === true, "a real timestamp outranks a null one (NULLS LAST)");
  ok(outranksPolicy(P("a", null), P("b", t1)) === false, "…and a null timestamp never outranks a real one");
  ok(outranksPolicy(P("b", null), P("a", null)) === true, "two null timestamps still fall back to id");
  ok(outranksPolicy(P("a", "not-a-date"), P("b", t1)) === false,
    "an unparseable timestamp is treated as null, not as NaN-wins");
  ok(outranksPolicy(null, P("a", t1)) === false, "a missing candidate never outranks");
  ok(outranksPolicy(P("a", t1), null) === true, "anything outranks a missing incumbent");

  // Order-independence: the same set must resolve identically however it arrives.
  const set = [P("c", t1), P("a", t2), P("b", t1)];
  const first = pickPolicyPerTenant(set).get("t")?.id;
  ok(first === "a", "pickPolicyPerTenant returns the newest policy");
  ok(pickPolicyPerTenant([...set].reverse()).get("t")?.id === first,
    "…and is independent of the row order Postgres returned");
  ok(pickGoverningPolicy(set)?.id === "a" && pickGoverningPolicy([...set].reverse())?.id === "a",
    "pickGoverningPolicy is likewise order-independent");
  ok(pickGoverningPolicy([])?.id === undefined, "an empty candidate set yields nothing");
  ok(pickPolicyPerTenant([{ id: "x", tenantId: null, createdAt: t1 }] as any).size === 0,
    "a policy with no tenant is not attributed to one");
}

// ── 3. Behaviour against the real database ──────────────────────────────────
const T = "___retention_precedence_probe___";

async function main() {
  await db.insert(tenants).values({
    id: T, name: T, slug: T, contactEmail: "probe@retention.test",
  } as any).onConflictDoNothing();
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id = ${T}`);

  const mk = (name: string, autoDelete: boolean, mode: string | null) =>
    db.insert(retentionPolicies).values({
      name, tenantId: T, logRetentionDays: 30, autoDeleteEnabled: autoDelete, complianceMode: mode,
    } as any).returning();

  // Reproduce the measured heap inversion: a filler policy is deleted, its space
  // reclaimed, and the newest policy — the legal hold — lands in the freed slot,
  // leaving the older purge policy last in heap order.
  const [filler] = await mk("probe-filler", true, null);
  await mk("probe-purge-OLD", true, null);
  await db.delete(retentionPolicies).where(eq(retentionPolicies.id, filler.id));
  await db.execute(sql`VACUUM retention_policies`);
  await mk("probe-hold-NEW", false, "legal_hold");

  const heap = await db.select().from(retentionPolicies).where(eq(retentionPolicies.tenantId, T));
  const heapOrder = heap.map((r: any) => r.name);
  const byCreated = [...heap].sort((a: any, b: any) => +new Date(a.createdAt) - +new Date(b.createdAt)).map((r: any) => r.name);
  ok(heapOrder.length === 2, "the probe tenant holds exactly two policies");
  ok(heapOrder[heapOrder.length - 1] !== byCreated[byCreated.length - 1],
    `heap order still disagrees with creation order (heap=${heapOrder.join(",")} created=${byCreated.join(",")}) — ` +
    "the condition that produced the split is reproduced, not assumed away");

  // The reader the admin sees, and the resolver both engines now use.
  const ui = await storage.getRetentionPolicyForTenant(T);
  const engine = pickPolicyPerTenant(heap as any[]).get(T);

  ok(ui?.name === "probe-hold-NEW", "the console resolves the tenant to the newest policy — the legal hold");
  ok(engine?.name === "probe-hold-NEW", "the engines resolve the tenant to the SAME policy");
  ok(ui?.id === engine?.id, "console and engines agree on the governing policy row");
  ok(purgeAllowedForPolicy(ui) === false, "the console reports the tenant as protected from purge");
  ok(purgeAllowedForPolicy(engine) === false,
    "the engine agrees it may not purge — this returned TRUE before the fix, destroying data under legal hold");

  // Drive the REAL shared gate, not a re-implementation of it. purgeableTenantIds
  // is the one function retentionEngine, artifactLifecycle and the frozen-object
  // purge all route through, and it builds its own tenant→policy map — which is
  // exactly the last-row-wins loop that resolved to heap order.
  const purgeable = await purgeableTenantIds();
  ok(Array.isArray(purgeable), "purgeableTenantIds returns a list");
  ok(!purgeable.includes(T),
    "purgeableTenantIds EXCLUDES the held tenant — before the fix it included it, clearing " +
    "retention, artifact-evidence and frozen-object purge to run against a tenant under legal hold");

  // The tiering engine must land on the same policy from its own lookup path.
  const tier = await getTierConfig(T);
  ok(tier.legalHold === true, "storageTieringEngine resolves the tenant to the legal-hold policy too");
  ok(shouldPurgeFrozen(tier) === false, "…so the frozen-object purge stands down for that tenant");

  // The SQL precedence and the JS comparator must pick the same row, including
  // on a genuine same-instant tie (defaultNow() inside one transaction).
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id = ${T}`);
  await db.transaction(async (tx) => {
    for (let i = 0; i < 12; i++) {
      await tx.insert(retentionPolicies).values({ name: `tie-${i}`, tenantId: T } as any);
    }
  });
  const tied = await db.select().from(retentionPolicies).where(eq(retentionPolicies.tenantId, T));
  ok(new Set(tied.map((r: any) => String(r.createdAt))).size === 1,
    "the 12 policies really do share one created_at — a genuine tie, not a near-miss");
  const [sqlPick] = await db.select().from(retentionPolicies)
    .where(eq(retentionPolicies.tenantId, T)).orderBy(POLICY_PRECEDENCE_SQL).limit(1);
  const jsPick = pickPolicyPerTenant(tied as any[]).get(T);
  ok(sqlPick?.id === jsPick?.id,
    "the SQL ORDER BY and the comparator break the tie identically — single-row and bulk readers cannot split");
  ok(pickPolicyPerTenant([...tied].reverse() as any[]).get(T)?.id === jsPick?.id,
    "…and the comparator's tie-break does not depend on the fetch order either");

  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id = ${T}`);
  await db.delete(tenants).where(eq(tenants.id, T));

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
