/**
 * SOAR create-with-steps must not 500 on a legacy `params`-only step (audit 2.5).
 *
 * soar_playbook_steps.action_config is NOT NULL. The create-playbook schema used
 * `actionConfig: z.any()` which accepts `undefined`, so a step sent with the older
 * `params` field (and no actionConfig) inserted NULL → NOT NULL violation → 500.
 * The route now (a) accepts `params` as a legacy alias and (b) coerces
 * `actionConfig := step.actionConfig ?? params ?? {}` before insert, so a params-only
 * step is stored cleanly. This test proves both halves against a live DB:
 *   1. inserting a step with actionConfig=undefined THROWS (the NOT NULL the bug hit)
 *   2. the coerced step (params→actionConfig, default {}) inserts successfully
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/soar-step-params-alias.test.ts
 */
// This file has top-level await, so it is an ES module — mixing in require()
// makes newer Node abort with ERR_AMBIGUOUS_MODULE_SYNTAX before any test runs.
// Use the ESM import instead.
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { storage } from "../server/storage";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  PASS " + m); } else { failed++; console.log("  FAIL " + m); } };

// Mirror of the route's step mapping (the fix).
function coerceStep(step: any, i: number, playbookId: string) {
  const { params, ...rest } = step;
  return { ...rest, actionConfig: step.actionConfig ?? params ?? {}, stepOrder: step.stepOrder ?? i + 1, playbookId };
}

async function main() {
  if (!requireLiveDb("the SOAR step-params alias exercise")) return;
  const T = "soar-alias-tenant";
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},'t@l') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO users (id,email,first_name,last_name,is_active) VALUES ('system','system@exsiem.local','E','S',false) ON CONFLICT (id) DO NOTHING`);

  const pb = await storage.createSoarPlaybook({ tenantId: T, name: "alias-pb-" + Date.now(), category: "investigation", triggerType: "manual", createdBy: "system" } as any);
  ok(!!pb?.id, "playbook created");

  // 1. The bug: a raw step with actionConfig=undefined must violate NOT NULL.
  let threw = false;
  try {
    await storage.createSoarPlaybookSteps([{ playbookId: pb.id, name: "bad", actionType: "wait", actionConfig: undefined, stepOrder: 1 } as any]);
  } catch { threw = true; }
  ok(threw, "raw step with actionConfig=undefined THROWS (NOT NULL) — this is what caused the 500");

  // 2. The fix: a legacy params-only step, coerced, inserts cleanly.
  const legacy = { name: "legacy", actionType: "send_notification", params: { channel: "slack", text: "hi" } };
  const coerced = coerceStep(legacy, 0, pb.id);
  ok(coerced.actionConfig && (coerced.actionConfig as any).channel === "slack", "coercion maps legacy `params` into actionConfig");
  ok(!("params" in coerced), "the `params` alias is stripped (not inserted as an unknown column)");
  let ok2 = false;
  try { await storage.createSoarPlaybookSteps([coerced as any]); ok2 = true; } catch (e: any) { console.log("   insert error:", e?.message); }
  ok(ok2, "the coerced params-only step INSERTS successfully (no 500)");

  // 3. A step that omits config entirely → defaults to {} → also inserts.
  const empty = coerceStep({ name: "noconf", actionType: "wait" }, 1, pb.id);
  let ok3 = false;
  try { await storage.createSoarPlaybookSteps([empty as any]); ok3 = true; } catch (e: any) { console.log("   insert error:", e?.message); }
  ok(ok3 && JSON.stringify(empty.actionConfig) === "{}", "a config-less step defaults actionConfig to {} and inserts");

  // cleanup
  await db.execute(sql`DELETE FROM soar_playbook_steps WHERE playbook_id = ${pb.id}`);
  await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${T}`);

  console.log(`\nsoar-step-params-alias: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
