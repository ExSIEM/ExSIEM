/**
 * SOAR add_to_watchlist — Domain wildcard / trailing-dot normalization blind spot.
 *
 * DEFECT (same class as R400 IOC-ingest + R403 bulk-import): the `add_to_watchlist`
 * SOAR executor (server/soarEngine.ts) persisted the playbook-supplied Domain IOC
 * VERBATIM into ioc_entries. Threat-intel playbooks routinely watchlist a whole zone
 * as "*.evil.com" (or FQDN-root "evil.com."). Stored verbatim, those never string-equal
 * a log host: the live matcher (realtimePipeline.buildIocCache / matchDomainIocs) only
 * lowercases the cache key, it does NOT strip a leading "*." or a trailing ".". So a
 * containment/enrichment playbook that watchlists a bad zone produces an enabled IOC
 * that silently NEVER fires — a detection blind spot on the automated-response path.
 *
 * This drives the REAL executePlaybook end-to-end against live Postgres: it creates a
 * one-step add_to_watchlist playbook whose config watchlists "*.evil-<run>.com", runs
 * it, then asserts (a) ioc_entries stored the NORMALIZED "evil-<run>.com", and (b) the
 * REAL live cache + matcher fire that stored value against a subdomain beacon log.
 * Reverting the normalization in soarEngine (persist `ioc` instead of `iocValue`)
 * stores "*.evil-<run>.com" again → matchDomainIocs returns null → the match asserts
 * below fail.
 *
 * Run:  DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem SESSION_SECRET=test \
 *       npx tsx tests/soar-watchlist-domain-normalize.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { sql } from "drizzle-orm";
import { db } from "../server/db";
import { executePlaybook } from "../server/soarEngine";
import { __setIocCacheForTests, matchDomainIocs } from "../server/realtimePipeline";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// A per-run zone label so repeated runs don't collide on the (tenant,type,value) upsert.
const RUN = "r403x" + String(process.pid % 100000);
const ZONE = `evil-${RUN}.com`;
const WILDCARD = `*.${ZONE}`;
const T = `soar-wl-tenant-${RUN}`;
const PB = `pb-wl-${RUN}`;
const STEP = `step-wl-${RUN}`;

async function main() {
  // --- Fixture: tenant + one-step add_to_watchlist playbook ------------------
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${"SOAR WL Test"}, ${T + "@test.local"})
    ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM soar_playbook_executions WHERE playbook_id = ${PB}`).catch(() => {});
  await db.execute(sql`DELETE FROM soar_playbook_steps WHERE playbook_id = ${PB}`);
  await db.execute(sql`DELETE FROM soar_playbooks WHERE id = ${PB}`);
  await db.execute(sql`
    INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, tenant_id)
    VALUES (${PB}, ${"WL Normalize"}, ${"enrichment"}, ${"manual"}, true, ${T})`);
  await db.execute(sql`
    INSERT INTO soar_playbook_steps (id, playbook_id, step_order, name, action_type, action_config)
    VALUES (${STEP}, ${PB}, ${1}, ${"Watchlist zone"}, ${"add_to_watchlist"},
      ${JSON.stringify({ ioc: WILDCARD, iocType: "Domain", confidence: 90 })}::jsonb)`);

  // --- Drive the REAL executor ----------------------------------------------
  const exec = await executePlaybook(PB, null, "manual", undefined, undefined, {});
  ok(exec && (exec.status === "completed" || exec.status === "completed_with_errors"),
    `playbook ran to a terminal status (got ${exec?.status})`);

  // --- (a) What actually landed in ioc_entries ------------------------------
  const rows: any = await db.execute(sql`
    SELECT value, type FROM ioc_entries WHERE tenant_id = ${T} AND type = ${"Domain"}`);
  const stored = (rows.rows ?? rows) as any[];
  ok(stored.length === 1, `exactly one Domain IOC persisted (got ${stored.length})`);
  ok(stored[0]?.value === ZONE, `stored value is the NORMALIZED zone '${ZONE}' (was '${WILDCARD}'); got '${stored[0]?.value}'`);
  ok(!stored.some((r) => String(r.value).startsWith("*.")), "no wildcard-prefixed value persisted");

  // --- (b) End-to-end: the stored value fires against a subdomain beacon -----
  __setIocCacheForTests(stored.map((r) => ({
    value: r.value, type: r.type, threatLevel: "high", description: null, tenantId: T,
  })));
  const beaconLog = { tenantId: T, message: `outbound beacon to c2.${ZONE}:443 detected`, application: "" };
  const hit = matchDomainIocs(T, beaconLog);
  ok(hit !== null, `subdomain 'c2.${ZONE}' matches the watchlisted '${WILDCARD}' zone (blind spot closed)`);
  ok(hit?.ioc?.value === ZONE, `matched IOC resolves to the normalized zone '${ZONE}'`);

  // Control: an unrelated look-alike must NOT match (guards against over-broad fix).
  const benignLog = { tenantId: T, message: `visit not${ZONE} homepage`, application: "" };
  ok(matchDomainIocs(T, benignLog) === null, `look-alike 'not${ZONE}' does NOT match (no over-match)`);

  // --- Cleanup (executions reference the playbook via FK; delete them first) --
  await db.execute(sql`DELETE FROM soar_playbook_executions WHERE playbook_id = ${PB}`).catch(() => {});
  await db.execute(sql`DELETE FROM soar_playbook_steps WHERE playbook_id = ${PB}`);
  await db.execute(sql`DELETE FROM soar_playbooks WHERE id = ${PB}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
  // The tenant row itself: tools/run-tests.cjs named this file as the one that
  // left one behind on the first --unwired run.
  await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`);
}

main()
  .then(() => {
    console.log(`\n${passed} passed, ${failed} failed`);
    if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
    console.log("ALL PASSED");
    process.exit(0);
  })
  .catch((err) => { console.error("test harness error:", err); process.exit(1); });
