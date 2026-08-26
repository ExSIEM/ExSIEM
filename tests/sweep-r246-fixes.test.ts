/**
 * Live-Postgres regression for the Round 246 adversarial-sweep fixes.
 *
 *  1. HIGH — EXQL mvexpand row-explosion OOM. `split`→`mvexpand` cartesian-expands
 *     request-controlled rows×array without a cap. Both are now bounded to
 *     EXQL_MAX_MV_ROWS (100k), so a crafted query returns a bounded result instead of
 *     OOM-crashing the worker.
 *  2. MEDIUM — cross-tenant log exfiltration via offense log-linking. A caller could
 *     link another tenant's security_logs id to their own offense and read it back.
 *     linkLogsToOffense now only maps same-tenant logs (write guard) and
 *     getLogsByOffense only returns logs whose tenant matches the offense (read guard).
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/sweep-r246-fixes.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { storage } from "../server/storage";
import { executeExQL } from "../server/exqlEngine";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; fails.push(m); console.log("  ❌ " + m); } }

const A = "sweep-tenant-A";
const B = "sweep-tenant-B";

async function main() {
  if (!requireLiveDb("the R246 sweep-fix exercise")) return;
  for (const t of [A, B]) await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${t},${t},${t+'@l'}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO users (id,email,first_name,last_name,is_active) VALUES ('system','system@exsiem.local','E','S',false) ON CONFLICT (id) DO NOTHING`);

  // ── 1. mvexpand row-explosion is bounded ───────────────────────────────────
  console.log("\n── mvexpand/split cartesian-expansion is capped (no OOM) ──");
  // 1000 synthetic rows × a 5000-element split → 5,000,000 uncapped; must cap at 100k.
  const res: any = await executeExQL(
    `makeresults count=1000 | eval x=repeat("a,", 5000) | split x delim="," as y | mvexpand y`, A);
  const rows = res?.rows ?? res?.results ?? res?.data ?? [];
  ok(Array.isArray(rows), "mvexpand query returned a result array (did not crash)");
  ok(rows.length <= 100_000, `mvexpand output is bounded to <= 100k rows (got ${rows.length})`);
  ok(rows.length > 0, "mvexpand still produced rows (cap doesn't zero it out)");

  // ── 2. cross-tenant offense-log linking is blocked ─────────────────────────
  console.log("\n── offense log-linking is tenant-scoped (no cross-tenant read) ──");
  const offA = randomUUID();
  const logA = randomUUID();   // tenant A's own log
  const logB = randomUUID();   // tenant B's log (the exfil target)
  await db.execute(sql`INSERT INTO offenses (id,tenant_id,title,description,severity,status,source,category,log_count,created_by,last_updated) VALUES (${offA},${A},'o','d','high','open','manual','other',0,'system',NOW())`);
  await db.execute(sql`INSERT INTO security_logs (id,tenant_id,source,level,category,message,timestamp) VALUES (${logA},${A},'ha','info','sec','tenant A log',NOW())`);
  await db.execute(sql`INSERT INTO security_logs (id,tenant_id,source,level,category,message,timestamp) VALUES (${logB},${B},'hb','info','sec','SECRET tenant B log',NOW())`);

  // Attacker (tenant A) tries to link tenant B's log id to their own offense.
  await (storage as any).linkLogsToOffense([logA, logB], offA);

  // Write guard: only tenant A's log should be mapped.
  const maps: any = await db.execute(sql`SELECT log_id FROM log_offense_mapping WHERE offense_id = ${offA}`);
  const mapped = (maps.rows ?? maps).map((r: any) => r.log_id);
  ok(mapped.includes(logA), "same-tenant log was linked (positive path works)");
  ok(!mapped.includes(logB), "cross-tenant log was NOT linked (write-side guard)");

  // Read guard (authoritative): even a directly-inserted bad mapping must not surface B's log.
  await db.execute(sql`INSERT INTO log_offense_mapping (log_id, offense_id, relevance, confidence) VALUES (${logB}, ${offA}, 'related', 75) ON CONFLICT DO NOTHING`);
  const got = await storage.getLogsByOffense(offA);
  const ids = got.map((l: any) => l.id);
  ok(ids.includes(logA), "getLogsByOffense returns the same-tenant log");
  ok(!ids.includes(logB), "getLogsByOffense does NOT return the cross-tenant log even with a planted mapping (read-side guard)");

  // cleanup
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id = ${offA}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${A}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id IN (${A}, ${B})`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} sweep-r246-fixes: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\n  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
