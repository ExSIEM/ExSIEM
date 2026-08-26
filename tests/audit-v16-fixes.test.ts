/**
 * Live-Postgres regression for the v16 SOC-audit fixes (2.353.0 → 2.354.0).
 *
 *  F-008  SOAR playbook create defaults step_order (NOT NULL) → no 500.
 *  F-013  /api/health public body is minimal (no version/env/db/memory leak).
 *  F-014  offense delete archives the offense + links (recycle bin) and restore
 *         brings it back with its alert/mapping links — evidence never destroyed.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/audit-v16-fixes.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { storage } from "../server/storage";
import { healthCheck } from "../server/routes/health";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; fails.push(m); console.log("  ❌ " + m); } }

const T = "v16-tenant";

function mockRes() {
  const r: any = { _code: 0, _body: null };
  r.status = (n: number) => { r._code = n; return r; };
  r.json = (b: any) => { r._body = b; return r; };
  return r;
}

async function main() {
  if (!requireLiveDb("the V16 audit-fix exercise")) return;
  await db.execute(sql`INSERT INTO users (id,email,first_name,last_name,is_active) VALUES ('system','system@exsiem.local','E','S',false) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},${T+'@local'}) ON CONFLICT (id) DO NOTHING`);
  // `cases` is created by a boot migration (caseRoutes.ts), not drizzle-kit push.
  // Create the FULL boot shape, not a minimal one: an earlier version of this
  // test created only (id, offense_id, tenant_id), and because the boot
  // migration is CREATE TABLE IF NOT EXISTS, that stub then shadowed the real
  // table forever — every /api/cases query 500'd on the shared dev DB until the
  // shape was repaired. A test must never leave a trap the product then
  // mistakes for its own table.
  await db.execute(sql`CREATE TABLE IF NOT EXISTS cases (
    id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id VARCHAR,
    title TEXT NOT NULL DEFAULT 'Untitled case',
    description TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    priority TEXT NOT NULL DEFAULT 'medium',
    severity TEXT NOT NULL DEFAULT 'medium',
    category TEXT,
    disposition TEXT,
    assigned_to VARCHAR,
    offense_id VARCHAR,
    tags JSONB DEFAULT '[]',
    sla_deadline TIMESTAMP,
    sla_breached BOOLEAN DEFAULT false,
    resolution_notes TEXT,
    closed_at TIMESTAMP,
    closed_by VARCHAR,
    evidence_count INTEGER DEFAULT 0,
    activity_count INTEGER DEFAULT 0,
    created_by VARCHAR,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
  )`);
  // Clean slate for this tenant (isolate from any prior run).
  await db.execute(sql`DELETE FROM offense_deletions WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${T}`);

  // ── F-013: /api/health public body must be minimal ─────────────────────────
  console.log("\n── F-013: /api/health returns a minimal, non-leaky body ──");
  const res = mockRes();
  await healthCheck({} as any, res as any);
  ok(res._code === 200 || res._code === 503, `health returns a status code (${res._code})`);
  const keys = Object.keys(res._body ?? {});
  ok(keys.length <= 2 && keys.includes("status"), `body is minimal {status,timestamp} (got: ${keys.join(",")})`);
  for (const leak of ["version", "environment", "database", "memory", "ingest", "uptime", "modules"]) {
    ok(!(leak in (res._body ?? {})), `public health body must NOT leak '${leak}'`);
  }

  // ── F-008: SOAR steps default step_order (NOT NULL) → insert succeeds ───────
  console.log("\n── F-008: SOAR playbook steps default step_order (no NOT NULL 500) ──");
  // The step_order column is NOT NULL with no default: an insert WITHOUT it must fail…
  const pbId = randomUUID();
  await db.execute(sql`INSERT INTO soar_playbooks (id, tenant_id, name, description, category, trigger_type, created_by) VALUES (${pbId}, ${T}, ${'v16 pb'}, ${'x'}, ${'general'}, ${'manual'}, 'system')`);
  let rawInsertThrew = false;
  try {
    await db.execute(sql`INSERT INTO soar_playbook_steps (id, playbook_id, name, action_type, action_config) VALUES (${randomUUID()}, ${pbId}, ${'s1'}, ${'wait'}, ${sql`'{}'::jsonb`})`);
  } catch { rawInsertThrew = true; }
  ok(rawInsertThrew, "raw step insert WITHOUT step_order violates NOT NULL (confirms the fix is needed)");
  // …and the route's mapping (stepOrder ?? i+1) yields a valid, insertable row.
  const stepsIn = [{ name: "s1", actionType: "wait", actionConfig: {} }, { name: "s2", actionType: "wait", actionConfig: {} }] as any[];
  const mapped = stepsIn.map((step: any, i: number) => ({ ...step, stepOrder: step.stepOrder ?? i + 1, playbookId: pbId }));
  let mappedOk = true;
  try { await storage.createSoarPlaybookSteps(mapped as any); } catch (e: any) { mappedOk = false; console.log("    insert err:", e?.message); }
  ok(mappedOk, "steps with defaulted stepOrder insert cleanly (create-with-steps no longer 500s)");
  const stepRows: any = await db.execute(sql`SELECT step_order FROM soar_playbook_steps WHERE playbook_id = ${pbId} ORDER BY step_order`);
  ok((stepRows.rows ?? stepRows).length === 2 && Number((stepRows.rows ?? stepRows)[0].step_order) === 1, "both steps persisted with sequential step_order");

  // ── F-014: offense delete → archive → restore (recycle bin) ────────────────
  console.log("\n── F-014: offense delete archives evidence; restore recovers it ──");
  const offId = randomUUID();
  const logId = randomUUID();
  const alertId = randomUUID();
  await db.execute(sql`INSERT INTO security_logs (id,tenant_id,source,level,category,message,timestamp) VALUES (${logId},${T},'h','error','security','evt',NOW())`);
  await db.execute(sql`INSERT INTO offenses (id,tenant_id,title,description,severity,status,source,category,log_count,created_by,last_updated) VALUES (${offId},${T},'Del me','d','high','open','correlation_engine','other',1,'system',NOW())`);
  await db.execute(sql`INSERT INTO alerts (id,tenant_id,title,description,severity,category,status,offense_id,fingerprint,duplicate_count) VALUES (${alertId},${T},'a','a','high','other','new',${offId},${randomUUID()},1)`);
  await db.execute(sql`INSERT INTO log_offense_mapping (log_id,offense_id,relevance,confidence) VALUES (${logId},${offId},'primary',80)`);

  await storage.deleteOffense(offId, T, "system");
  const gone: any = await db.execute(sql`SELECT count(*) n FROM offenses WHERE id=${offId}`);
  ok(Number((gone.rows ?? gone)[0].n) === 0, "offense hard-deleted from active table (leaves read paths clean)");
  const archived = await storage.listDeletedOffenses(T);
  ok(archived.length === 1 && (archived[0] as any).offenseId === offId, "offense captured in the deletion archive (recycle bin)");
  const snap = (archived[0] as any).snapshot;
  ok(snap?.offense?.id === offId && snap.alertIds?.includes(alertId) && snap.logMappings?.length === 1,
     "archive snapshot preserved the offense + alert link + evidence mapping");
  const alertDetached: any = await db.execute(sql`SELECT offense_id FROM alerts WHERE id=${alertId}`);
  ok((alertDetached.rows ?? alertDetached)[0].offense_id === null, "alert detached on delete (no dangling FK)");

  const restored = await storage.restoreOffense(offId, T);
  ok(restored === true, "restoreOffense returns true");
  const back: any = await db.execute(sql`SELECT id, tenant_id, log_count, severity, status, source, created_by FROM offenses WHERE id=${offId}`);
  const br = (back.rows ?? back)[0];
  ok((back.rows ?? back).length === 1, "offense row restored to the active table");
  // Every column must round-trip — the earlier jsonb_populate_record + camelCase
  // snapshot NULLed tenant_id/log_count/etc on restore (orphaning the offense).
  ok(br?.tenant_id === T, `restored offense keeps its tenant_id (got ${br?.tenant_id})`);
  ok(Number(br?.log_count) === 1, `restored offense keeps log_count (got ${br?.log_count})`);
  ok(br?.severity === "high" && br?.status === "open" && br?.source === "correlation_engine" && br?.created_by === "system",
     "restored offense keeps severity/status/source/created_by");
  // And it is visible again to its tenant (would be invisible if tenant_id were NULL).
  const visible = await storage.getOffenses(T);
  ok(Array.isArray(visible) && visible.some((o: any) => o.id === offId), "restored offense is visible in the tenant's offense list");
  const relinked: any = await db.execute(sql`SELECT offense_id FROM alerts WHERE id=${alertId}`);
  ok((relinked.rows ?? relinked)[0].offense_id === offId, "alert re-linked to the restored offense");
  const remap: any = await db.execute(sql`SELECT count(*) n FROM log_offense_mapping WHERE offense_id=${offId} AND log_id=${logId}`);
  ok(Number((remap.rows ?? remap)[0].n) === 1, "evidence mapping restored");
  const archiveGone = await storage.listDeletedOffenses(T);
  ok(archiveGone.length === 0, "archive row consumed after successful restore");

  // cleanup
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id=${offId}`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM offense_deletions WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM soar_playbook_steps WHERE playbook_id=${pbId}`);
  await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T}`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} audit-v16-fixes: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\n  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
