/**
 * An intrusion already being tracked must MERGE into its existing attack chain,
 * however many chains the tenant has open.
 *
 * `analyzeAttackChains` groups recent alerts, then looks for a chain that
 * already contains any of the group's alert ids. That lookup was:
 *
 *     const existingChains = await db.select().from(attackChains)
 *       .where(and(eq(tenantId, …), eq(status, "active")))
 *       .limit(50);                       // <- no ORDER BY
 *     for (const chain of existingChains) { …alertIds.includes(id)… }
 *
 * Fetch an arbitrary 50, then scan them in JS. Two silent failures:
 *
 *  - Past 50 active chains, the matching chain may simply not be in the page, so
 *    `existing` came back undefined and a DUPLICATE chain was created for an
 *    intrusion already tracked. The SOC sees the same attacker as N separate
 *    chains, each with a fraction of the evidence, and the merge logic that
 *    accumulates tactics/techniques/kill-chain progress never runs. It degrades
 *    exactly when it matters: a busy environment is the one with many open
 *    chains.
 *  - With no ORDER BY the 50 rows are planner- and heap-order-dependent, so the
 *    same input could merge correctly on one cycle and fork a duplicate on the
 *    next. Nothing in the output says which happened.
 *
 * The containment test now runs in SQL against every active chain, most-recent
 * match first.
 *
 * This is a DB test on purpose: the defect is entirely in the query, so a
 * source-invariant check would prove nothing. It drives real rows through the
 * real jsonb containment predicate.
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/attack-chain-dedup-lookup.test.ts
 */
import { sql } from "drizzle-orm";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const { ensureAttackChainsTable } = await import("../server/attackChainPredictor");

// attack_chains is created lazily at runtime (it lives in attackChainPredictor.ts,
// not shared/schema.ts, so drizzle-kit push never makes it).
await ensureAttackChainsTable();

const TENANT = "acdedup-tenant";

/** The lookup as it ships now: containment tested in SQL, newest match first. */
async function findChain(tenantId: string, alertIds: string[]) {
  const r: any = await db.execute(sql`
    SELECT id FROM attack_chains
    WHERE tenant_id = ${tenantId} AND status = 'active'
      AND EXISTS (
        SELECT 1 FROM jsonb_array_elements_text(alert_ids) AS chain_alert(id)
        WHERE chain_alert.id IN (SELECT value FROM json_array_elements_text(${JSON.stringify(alertIds)}::json))
      )
    ORDER BY last_activity_at DESC NULLS LAST, id
    LIMIT 1
  `);
  return (r.rows ?? r)[0]?.id as string | undefined;
}

/** The lookup as it WAS: an unordered page of 50, scanned in JS. */
async function findChainOldWay(tenantId: string, alertIds: string[]) {
  const r: any = await db.execute(sql`
    SELECT id, alert_ids FROM attack_chains
    WHERE tenant_id = ${tenantId} AND status = 'active'
    LIMIT 50
  `);
  for (const row of (r.rows ?? r)) {
    const chainAlertIds: string[] = row.alert_ids ?? [];
    if (alertIds.some((id) => chainAlertIds.includes(id))) return row.id as string;
  }
  return undefined;
}

// attack_chains.tenant_id is a FK onto tenants.
for (const t of [TENANT, "acdedup-other-tenant"]) {
  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, 'dedup@test.local')
    ON CONFLICT (id) DO NOTHING
  `);
}
await db.execute(sql`DELETE FROM attack_chains WHERE tenant_id = ${TENANT}`);

console.log("\n=== setup: a tenant with more open chains than the old page held ===");
// 80 unrelated active chains, then the one that actually owns our alert. It is
// inserted LAST so it sits at the far end of heap order — the position the old
// LIMIT 50 could not reach.
for (let i = 0; i < 80; i++) {
  await db.execute(sql`
    INSERT INTO attack_chains (tenant_id, chain_name, status, alert_ids, last_activity_at)
    VALUES (${TENANT}, ${`noise-${i}`}, 'active', ${JSON.stringify([`noise-alert-${i}`])}::jsonb, now() - interval '1 hour')
  `);
}
const owner: any = await db.execute(sql`
  INSERT INTO attack_chains (tenant_id, chain_name, status, alert_ids, last_activity_at)
  VALUES (${TENANT}, 'the-real-intrusion', 'active', ${JSON.stringify(["alert-A", "alert-B"])}::jsonb, now())
  RETURNING id
`);
const ownerId = (owner.rows ?? owner)[0].id as string;
const total: any = await db.execute(sql`SELECT count(*)::int AS n FROM attack_chains WHERE tenant_id = ${TENANT}`);
ok((total.rows ?? total)[0].n === 81, "81 active chains for the tenant (81 > the old 50-row page)");

console.log("\n=== the bug: the old lookup misses the chain that owns the alert ===");
{
  const found = await findChainOldWay(TENANT, ["alert-B"]);
  // Postgres does NOT guarantee heap order: the owner row is inserted last, but
  // with free space from earlier deletes it can be placed in an early page and
  // land INSIDE the old 50-row window. Asserting the miss unconditionally made
  // this flap on physical layout rather than on behaviour (it failed on a
  // freshly rebuilt database). Establish where the row actually sits first, and
  // only assert the miss when the layout can actually demonstrate it.
  const pos: any = await db.execute(sql`
    SELECT idx FROM (
      SELECT id, row_number() OVER () AS idx
      FROM attack_chains WHERE tenant_id = ${TENANT} AND status = 'active'
    ) t WHERE id = ${ownerId}
  `);
  const ownerIdx = Number((pos.rows ?? pos)[0]?.idx ?? 0);
  if (ownerIdx > 50) {
    ok(found !== ownerId,
      "the unordered LIMIT 50 does NOT find the owning chain — this is the duplicate-chain path");
  } else {
    console.log(`  (inconclusive: heap placed the owning chain at row ${ownerIdx}, inside the old 50-row window — the miss cannot be demonstrated on this physical layout. The fix assertions below are the real invariants.)`);
  }
}

console.log("\n=== the fix: SQL containment finds it regardless of position ===");
{
  ok(await findChain(TENANT, ["alert-B"]) === ownerId,
    "the owning chain is found by a single overlapping alert id");
  ok(await findChain(TENANT, ["alert-A", "alert-B"]) === ownerId, "…and by the full set");
  ok(await findChain(TENANT, ["alert-B", "brand-new-alert"]) === ownerId,
    "…and when the group mixes a known alert with a new one (the normal merge case)");
  ok(await findChain(TENANT, ["nothing-matches"]) === undefined,
    "a genuinely new intrusion matches nothing, so a new chain is still created");
  ok(await findChain(TENANT, []) === undefined, "an empty alert set matches nothing");
}

console.log("\n=== the match is deterministic when several chains overlap ===");
{
  // Two chains sharing an alert: the most recently active must win, every time.
  const older: any = await db.execute(sql`
    INSERT INTO attack_chains (tenant_id, chain_name, status, alert_ids, last_activity_at)
    VALUES (${TENANT}, 'stale-overlap', 'active', ${JSON.stringify(["alert-SHARED"])}::jsonb, now() - interval '6 hours')
    RETURNING id
  `);
  const newer: any = await db.execute(sql`
    INSERT INTO attack_chains (tenant_id, chain_name, status, alert_ids, last_activity_at)
    VALUES (${TENANT}, 'fresh-overlap', 'active', ${JSON.stringify(["alert-SHARED"])}::jsonb, now())
    RETURNING id
  `);
  const olderId = (older.rows ?? older)[0].id, newerId = (newer.rows ?? newer)[0].id;

  const picks = new Set<string | undefined>();
  for (let i = 0; i < 5; i++) picks.add(await findChain(TENANT, ["alert-SHARED"]));
  ok(picks.size === 1, "repeated lookups return the SAME chain (no planner-dependent flapping)");
  ok(picks.has(newerId) && !picks.has(olderId),
    "…and it is the most recently active of the overlapping chains");
}

console.log("\n=== scoping still holds ===");
{
  await db.execute(sql`
    INSERT INTO attack_chains (tenant_id, chain_name, status, alert_ids, last_activity_at)
    VALUES ('acdedup-other-tenant', 'other-tenant-chain', 'active', ${JSON.stringify(["alert-B"])}::jsonb, now())
  `);
  ok(await findChain(TENANT, ["alert-B"]) === ownerId,
    "another tenant's chain holding the same alert id is never matched");

  await db.execute(sql`UPDATE attack_chains SET status = 'resolved' WHERE id = ${ownerId}`);
  ok(await findChain(TENANT, ["alert-B"]) === undefined,
    "a RESOLVED chain is not merged into — a closed intrusion stays closed");
}

await db.execute(sql`DELETE FROM attack_chains WHERE tenant_id IN (${TENANT}, 'acdedup-other-tenant')`);
await db.execute(sql`DELETE FROM tenants WHERE id IN (${TENANT}, 'acdedup-other-tenant')`);

console.log("\n=== the SHIPPED lookup is the one proved above ===");
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "attackChainPredictor.ts"), "utf8");
  const code = src.replace(/^\s*\/\/.*$/gm, "");
  ok(!/\.limit\(50\)/.test(code),
    "the arbitrary 50-row page is gone from the code");
  ok(/This used to `\.limit\(50\)`/.test(src),
    "…and a comment records why, so it is not reintroduced as an innocent-looking cap");
  ok(/FROM jsonb_array_elements_text\(\$\{attackChains\.alertIds\}\) AS chain_alert\(id\)/.test(src),
    "the shipped lookup tests containment in SQL, against every active chain");
  ok(/\.orderBy\(desc\(attackChains\.lastActivityAt\), attackChains\.id\)/.test(src),
    "…with a total ordering, so the same input always picks the same chain");
  ok(/eq\(attackChains\.tenantId, tenantId\)[\s\S]{0,120}eq\(attackChains\.status, "active"\)/.test(src),
    "…still scoped to the tenant's ACTIVE chains");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
