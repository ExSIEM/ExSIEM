/**
 * IOC-match alert dedup must key on the canonical stored indicator, not the log
 * spelling (server/realtimePipeline.ts fireIocAlert).
 *
 * The IOC matcher indexes an IPv6 indicator under EVERY canonical variant
 * (compressed + expanded, via canonicalIpVariants), so two logs spelling the same
 * indicator differently both match. The dedup fingerprint used to hash `hitValue`
 * (the LOG's spelling), so those two logs produced DIFFERENT fingerprints in the
 * same 5-minute window, defeated the ON CONFLICT dedup, and double-fired one
 * indicator hit as two separate alerts. The fix keys the fingerprint on
 * matchedIoc.value (the row's single lowercased spelling) — the same canonical
 * value the adjacent detection_count UPDATE already uses — so all variants collapse
 * to one fingerprint. This drives the REAL fireIocAlert against the REAL alerts
 * table and asserts ONE alert with duplicate_count = 2, not two rows.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/ioc-dedup-ipv6-variant.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { fireIocAlert } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => { if (cond) { passed++; console.log("  ✅", msg); } else { failed++; fails.push(msg); console.log("  ❌", msg); } };
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

const T = "ioc-dedup-ipv6-tenant";
const STORED = "2001:db8::1";                 // canonical stored indicator (compressed)
const VARIANT = "2001:db8:0:0:0:0:0:1";        // same address, expanded spelling in a log
// Two timestamps inside the SAME 5-minute dedup bucket (floor(ts / 300000) equal).
const TS_A = new Date("2026-03-01T12:00:10Z");
const TS_B = new Date("2026-03-01T12:02:30Z");

async function alertRows(): Promise<{ n: number; dup: number }> {
  const r: any = await db.execute(sql`SELECT COUNT(*)::int c, COALESCE(MAX(duplicate_count),0)::int d FROM alerts WHERE tenant_id = ${T} AND category = 'intrusion'`);
  const row = (r.rows ?? r)[0] ?? {};
  return { n: Number(row.c ?? 0), dup: Number(row.d ?? 0) };
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping (runs in the db-simulation CI job)."); process.exit(0); }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);

  const bucketA = Math.floor(TS_A.getTime() / 300000);
  const bucketB = Math.floor(TS_B.getTime() / 300000);
  ok(bucketA === bucketB, `both logs fall in the same 5-min dedup bucket (${bucketA})`);

  // The SAME indicator row, matched by two different log spellings of the address.
  const matchedIoc: any = { value: STORED, severity: "high", description: "IPv6 C2 indicator", tenantId: T };
  const logA: any = { tenantId: T, sourceIp: STORED, source: "firewall", message: "flow to c2", timestamp: TS_A };
  const logB: any = { tenantId: T, sourceIp: VARIANT, source: "app", message: "flow to c2", timestamp: TS_B };

  // Log A spells it compressed; log B spells it expanded. Both match the one IOC.
  fireIocAlert(logA, T, STORED, "IP", matchedIoc);
  fireIocAlert(logB, T, VARIANT, "IP", matchedIoc);

  // fire-and-forget inserts — poll briefly for both to land.
  let rows = { n: 0, dup: 0 };
  for (let i = 0; i < 30; i++) { await sleep(100); rows = await alertRows(); if (rows.n >= 1 && rows.dup >= 2) break; }

  ok(rows.n === 1, `two variant spellings of one indicator produce exactly ONE alert (got ${rows.n})`);
  ok(rows.dup === 2, `the single alert's duplicate_count is 2 (got ${rows.dup}) — the second hit deduped, not double-fired`);

  // Cleanup.
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  IOC IPv6-variant dedup: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ All canonical spellings of one IPv6 indicator dedup to a single alert in the window.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
