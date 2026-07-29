/**
 * Behavioral regression for the RETENTION ENGINE's actual row deletion
 * (server/retentionEngine.ts → runRetentionEnforcement / enforceRetentionForTenant),
 * against a live Postgres. Every existing retention test is source-invariant
 * (regex over the file); this drives the real engine and asserts WHICH rows it
 * deletes and WHICH it spares — the behavior no other test covers.
 *
 * Invariants locked in (one runRetentionEnforcement() pass over four tenants):
 *
 *   T1 (well-ordered, auto-delete ON):
 *     - security_logs older than logRetentionDays are purged; younger survive.
 *     - alerts:   only CLOSED/resolved past alertRetentionDays are purged; an
 *                 OPEN alert past the window survives (active investigation).
 *     - offenses: only CLOSED past offenseRetentionDays are purged; an OPEN
 *                 offense past the window survives.
 *     - ioc_entries: only is_active=false past iocRetentionDays are purged; an
 *                 ACTIVE indicator past the window survives (live threat intel).
 *     - archived cold/frozen objects are purged at logRetentionDays, keyed on
 *                 the NEWEST row (max_timestamp): an object whose newest row is
 *                 still inside the window is spared (no unexpired-data loss).
 *
 *   T2 (MISORDERED logRetentionDays < warmRetentionDays, auto-delete ON):
 *     - the security_logs delete is CLAMPED to warmRetentionDays so an
 *       un-archived warm row inside [logDays, warmDays] is NEVER hard-deleted
 *       (the exact "ordering violation" guard). Rows past warmDays still go.
 *
 *   T3 (auto-delete OFF):  nothing is purged (opt-in gate).
 *   T4 (compliance_mode legal_hold, auto-delete ON):  nothing is purged (hold).
 *
 * Run: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *      SESSION_SECRET=test npx tsx tests/retention-engine-purge-behavior.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
if (!process.env.COLD_STORAGE_PATH && !process.env.COLD_EXPORT_DIR) {
  process.env.COLD_STORAGE_PATH = "/tmp/exsiem-retention-behavior-cold";
}

import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { runRetentionEnforcement } from "../server/retentionEngine";

const DAY = 24 * 60 * 60 * 1000;
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ok - " + msg); }
  else { failed++; fails.push(msg); console.log("  FAIL - " + msg); }
}

const ago = (ms: number) => new Date(Date.now() - ms);

const T1 = "ret-behav-ordered";
const T2 = "ret-behav-clamp";
const T3 = "ret-behav-autodel-off";
const T4 = "ret-behav-legalhold";
const ALL = [T1, T2, T3, T4];

async function exists(table: string, id: string): Promise<boolean> {
  const r: any = await db.execute(sql`SELECT 1 FROM ${sql.raw(table)} WHERE id=${id} LIMIT 1`);
  return ((r.rows ?? r) as any[]).length > 0;
}
async function refExists(key: string): Promise<boolean> {
  const r: any = await db.execute(sql`SELECT 1 FROM log_object_references WHERE object_key=${key} LIMIT 1`);
  return ((r.rows ?? r) as any[]).length > 0;
}

async function seedLog(t: string, id: string, ageMs: number, tier: string) {
  await db.execute(sql`
    INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,raw_payload,created_at)
    VALUES (${id},${ago(ageMs)},'unit','info',${"m-" + id},'test',${t},${tier},'{"k":1}'::jsonb,${ago(ageMs)})`);
}
async function seedAlert(t: string, id: string, ageMs: number, status: string) {
  await db.execute(sql`
    INSERT INTO alerts (id,tenant_id,title,severity,category,status,created_at,updated_at)
    VALUES (${id},${t},'t','high','test',${status},${ago(ageMs)},${ago(ageMs)})`);
}
async function seedOffense(t: string, id: string, ageMs: number, status: string) {
  await db.execute(sql`
    INSERT INTO offenses (id,title,description,severity,category,source,status,tenant_id,created_at)
    VALUES (${id},'t','d','high','test','unit',${status},${t},${ago(ageMs)})`);
}
async function seedIoc(t: string, id: string, ageMs: number, active: boolean) {
  await db.execute(sql`
    INSERT INTO ioc_entries (id,type,value,source,last_seen,is_active,tenant_id,created_at)
    VALUES (${id},'ip',${"v-" + id},'unit',${ago(ageMs)},${active},${t},${ago(ageMs)})`);
}
async function seedRef(t: string, key: string, tier: string, maxAgeMs: number) {
  await db.execute(sql`
    INSERT INTO log_object_references
      (tenant_id,object_key,storage_tier,storage_backend,bucket_name,row_count,min_timestamp,max_timestamp,partition_date,file_format,compression_format,file_size_bytes)
    VALUES (${t},${key},${tier},'local','local',1,${ago(maxAgeMs + 5 * DAY)},${ago(maxAgeMs)},${ago(maxAgeMs + 5 * DAY)},'ndjson','gzip',10)`);
}

async function setPolicy(t: string, p: { log: number; warm: number; alert: number; offense: number; ioc: number; auto: boolean; cm?: string | null }) {
  await db.execute(sql`
    INSERT INTO retention_policies (tenant_id,name,log_retention_days,warm_retention_days,alert_retention_days,offense_retention_days,ioc_retention_days,auto_delete_enabled,compliance_mode)
    VALUES (${t},'p',${p.log},${p.warm},${p.alert},${p.offense},${p.ioc},${p.auto},${p.cm ?? null})`);
}

async function cleanup() {
  for (const t of ALL) {
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${t}`);
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id=${t}`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${t}`);
    await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id=${t}`);
    await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${t}`);
    await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${t}`);
    await db.execute(sql`DELETE FROM tenants WHERE id=${t}`);
  }
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("WARN  DATABASE_URL not set — skipping (needs a live schema'd DB)."); return; }

  await cleanup();
  for (const t of ALL) {
    await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${t},${t},'x@local') ON CONFLICT (id) DO NOTHING`);
  }

  // ── T1: well-ordered policy, auto-delete ON ────────────────────────────────
  await setPolicy(T1, { log: 90, warm: 7, alert: 30, offense: 90, ioc: 30, auto: true });
  await seedLog(T1, "T1-log-old", 200 * DAY, "warm");   // > 90d → purged
  await seedLog(T1, "T1-log-mid", 50 * DAY, "warm");    // < 90d → survives
  await seedLog(T1, "T1-log-new", 2 * DAY, "hot");      // fresh → survives
  await seedAlert(T1, "T1-alert-closed-old", 60 * DAY, "resolved"); // > 30d, closed → purged
  await seedAlert(T1, "T1-alert-open-old", 60 * DAY, "new");        // > 30d, OPEN  → survives
  await seedAlert(T1, "T1-alert-closed-new", 5 * DAY, "resolved");  // < 30d, closed → survives
  await seedOffense(T1, "T1-off-closed-old", 200 * DAY, "closed");  // > 90d, closed → purged
  await seedOffense(T1, "T1-off-open-old", 200 * DAY, "open");      // > 90d, OPEN  → survives
  await seedIoc(T1, "T1-ioc-inactive-old", 60 * DAY, false);        // > 30d, inactive → purged
  await seedIoc(T1, "T1-ioc-active-old", 60 * DAY, true);           // > 30d, ACTIVE  → survives
  await seedRef(T1, "cold/T1/expired.ndjson.gz", "cold", 200 * DAY);   // newest row 200d → purged
  await seedRef(T1, "cold/T1/frozen-expired.ndjson.gz", "frozen", 200 * DAY); // 200d → purged
  await seedRef(T1, "cold/T1/inside.ndjson.gz", "cold", 40 * DAY);     // newest row 40d < 90d → spared

  // ── T2: MISORDERED log(3) < warm(30), auto-delete ON — clamp must protect ──
  await setPolicy(T2, { log: 3, warm: 30, alert: 30, offense: 90, ioc: 30, auto: true });
  await seedLog(T2, "T2-log-inwindow", 10 * DAY, "warm"); // 10d: past logDays(3) but < warmDays(30) → CLAMP spares
  await seedLog(T2, "T2-log-archived", 50 * DAY, "warm"); // 50d: past warmDays(30) → purged

  // ── T3: auto-delete OFF — nothing purged ───────────────────────────────────
  await setPolicy(T3, { log: 90, warm: 7, alert: 30, offense: 90, ioc: 30, auto: false });
  await seedLog(T3, "T3-log-old", 400 * DAY, "warm");
  await seedAlert(T3, "T3-alert-closed-old", 400 * DAY, "resolved");
  await seedRef(T3, "cold/T3/old.ndjson.gz", "frozen", 400 * DAY);

  // ── T4: legal hold + auto-delete ON — hold overrides, nothing purged ───────
  await setPolicy(T4, { log: 90, warm: 7, alert: 30, offense: 90, ioc: 30, auto: true, cm: "legal_hold" });
  await seedLog(T4, "T4-log-old", 400 * DAY, "warm");
  await seedAlert(T4, "T4-alert-closed-old", 400 * DAY, "resolved");
  await seedRef(T4, "cold/T4/old.ndjson.gz", "frozen", 400 * DAY);

  // ── Drive the real engine (one pass over every tenant) ─────────────────────
  await runRetentionEnforcement();

  // ── T1 assertions ──────────────────────────────────────────────────────────
  ok(!(await exists("security_logs", "T1-log-old")), "T1: security_logs past logRetentionDays purged");
  ok(await exists("security_logs", "T1-log-mid"), "T1: security_logs inside window survives");
  ok(await exists("security_logs", "T1-log-new"), "T1: fresh security_logs survives");
  ok(!(await exists("alerts", "T1-alert-closed-old")), "T1: closed alert past window purged");
  ok(await exists("alerts", "T1-alert-open-old"), "T1: OPEN alert past window SPARED (active investigation)");
  ok(await exists("alerts", "T1-alert-closed-new"), "T1: closed alert inside window survives");
  ok(!(await exists("offenses", "T1-off-closed-old")), "T1: closed offense past window purged");
  ok(await exists("offenses", "T1-off-open-old"), "T1: OPEN offense past window SPARED");
  ok(!(await exists("ioc_entries", "T1-ioc-inactive-old")), "T1: inactive IOC past window purged");
  ok(await exists("ioc_entries", "T1-ioc-active-old"), "T1: ACTIVE IOC past window SPARED (live threat intel)");
  ok(!(await refExists("cold/T1/expired.ndjson.gz")), "T1: expired COLD archived object purged at logRetentionDays");
  ok(!(await refExists("cold/T1/frozen-expired.ndjson.gz")), "T1: expired FROZEN archived object purged at logRetentionDays");
  ok(await refExists("cold/T1/inside.ndjson.gz"), "T1: archived object with newest row inside window SPARED (no unexpired-data loss)");

  // ── T2 clamp assertions ─────────────────────────────────────────────────────
  ok(await exists("security_logs", "T2-log-inwindow"),
    "T2: un-archived warm row in [logDays,warmDays] NOT hard-deleted (log<warm clamp)");
  ok(!(await exists("security_logs", "T2-log-archived")),
    "T2: warm row past warmRetentionDays still purged");

  // ── T3 auto-delete-off assertions ───────────────────────────────────────────
  ok(await exists("security_logs", "T3-log-old"), "T3: auto-delete OFF → security_logs NOT purged");
  ok(await exists("alerts", "T3-alert-closed-old"), "T3: auto-delete OFF → alert NOT purged");
  ok(await refExists("cold/T3/old.ndjson.gz"), "T3: auto-delete OFF → archived object NOT purged");

  // ── T4 legal-hold assertions ────────────────────────────────────────────────
  ok(await exists("security_logs", "T4-log-old"), "T4: legal_hold → security_logs NOT purged");
  ok(await exists("alerts", "T4-alert-closed-old"), "T4: legal_hold → alert NOT purged");
  ok(await refExists("cold/T4/old.ndjson.gz"), "T4: legal_hold → archived object NOT purged");

  await cleanup();

  console.log(`\n${passed} passed, ${failed} failed`);
  if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
