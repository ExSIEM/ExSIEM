/**
 * Live-Postgres regression for F-001 — the fresh-install detection blind window.
 *
 * The correlation-rule cache starts EMPTY and both evaluation paths early-return
 * when empty, so telemetry accepted before the built-in rules are seeded + loaded
 * is persisted but never correlated. The fix gates readiness + listener bind on
 * `areRulesReady()`, which latches true only once `ensureRulesLoaded()` has loaded
 * ≥1 rule into the cache. This test proves the latch: not-ready at process start
 * (empty cache) → ready after ensureRulesLoaded — the exact signal the readiness
 * probe (server/routes/health.ts) uses, so an event sent "after ready" is actually
 * evaluated.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/fresh-boot-detection.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { areRulesReady, ensureRulesLoaded } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "freshboot-tenant";

async function main() {
  if (!requireLiveDb("the fresh-boot detection exercise")) return;

  // 1. At process start, before any rule load, the node must NOT report ready —
  //    this is what keeps a fresh install out of rotation during the blind window.
  ok(areRulesReady() === false, "F-001: areRulesReady() must be false before the initial rule load (empty cache)");

  // Guarantee the DB has ≥1 enabled rule that ACTUALLY COMPILES (a real install
  // seeds ~1,800 built-ins).
  //
  // The probe rule used to be inserted with `conditions: '[]'`, and the pipeline
  // refuses that — "conditions must be a non-empty array (got an empty array)"
  // (server/realtimePipeline.ts). So the fixture this test relies on could never
  // enter the cache, and the whole exercise depended on OTHER rules happening to
  // be in the database. On a developer box seeded with the built-ins that is
  // invisible; in db-simulation, where the tests that run earlier clean up their
  // tenants, the probe rule was the only one left and the cache loaded ZERO:
  //   [startup] ensureRulesLoaded timed out after 2000ms with 0 rules
  //   ❌ F-001: ensureRulesLoaded() must return true once rules are present
  // Reproduced here by disabling every other rule: 1 passed, 3 failed, the same
  // three lines. The condition below is real, compiles, and matches a sentinel
  // no log line carries.
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  const ruleId = randomUUID();
  await db.execute(sql`
    INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
    VALUES (${ruleId}, ${T}, ${"freshboot-probe-rule"}, ${"pattern_match"},
            ${sql`'[{"field":"message","operator":"contains","value":"freshboot-probe-sentinel-b41d7f"}]'::jsonb`}, true)
    ON CONFLICT (id) DO NOTHING`);

  // 2. After ensureRulesLoaded, the cache is populated and the node latches ready.
  const ready = await ensureRulesLoaded(15_000);
  ok(ready === true, "F-001: ensureRulesLoaded() must return true once rules are present");
  // The fixture must be the thing that satisfies "rules are present" — otherwise
  // this test passes on somebody else's rules and says nothing when its own can
  // no longer compile, which is exactly how the empty-conditions probe survived.
  const { _compiledRulesSnapshot } = await import("../server/realtimePipeline");
  ok(_compiledRulesSnapshot().some((r: any) => r.id === ruleId),
    "F-001: the probe rule itself compiled into the cache (the fixture is loadable, not just some other rule)");
  ok(areRulesReady() === true, "F-001: areRulesReady() must latch true after the rule cache is loaded");

  // 3. Latch stays true (a later transient empty reload must not un-ready a live node).
  await ensureRulesLoaded(2_000);
  ok(areRulesReady() === true, "F-001: readiness latch must remain true on subsequent loads");

  // cleanup
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} fresh-boot-detection: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
