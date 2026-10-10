/**
 * ExQL IOC enrichment must normalize case like the LIVE matcher (audit F-007 —
 * server/exqlEngine.ts applyIOCLookup).
 *
 * The real-time pipeline compares IOC values LOWERCASED (realtimePipeline
 * refreshIocCache lowercases every cache entry; processFlushBatch lowercases the
 * log's sourceIp/destinationIp and extracted domains) and indexes IP indicators
 * under every canonical textual spelling (canonicalIpVariants — IPv6 has many
 * equal-value forms). The ExQL `ioclookup` pipe was byte-exact on BOTH sides
 * (exact inArray SQL + exact Map keys), so an IOC stored as `EvilDomain.COM` (or
 * a row value differing only in case / IPv6 spelling) fired in real-time
 * detection but silently MISSED in ExQL hunting/enrichment — false negatives
 * during investigations. This seeds mixed-case IOCs into the REAL ioc_entries
 * table and drives the REAL applyIOCLookup, asserting enrichment now matches
 * case-insensitively (and across IPv6 spellings) while still honoring the
 * is_active and tenant scopes.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/exql-ioclookup-case.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => { if (cond) { passed++; console.log("  ✅", msg); } else { failed++; fails.push(msg); console.log("  ❌", msg); } };

const T = "exql-ioclookup-case-tenant";
const T_OTHER = "exql-ioclookup-case-other-tenant";

async function main() {
  // The skip used to say "runs in the db-simulation CI job", and no step in
  // ci.yml names this file — it runs only through the unwired-gates catch-all.
  // requireLiveDb says what is true at run time instead, and fails CI rather
  // than reporting a pass for an exercise that did not happen.
  if (!requireLiveDb("the ExQL ioclookup case-folding exercise")) process.exit(0);

  // Dynamic imports AFTER the env fallbacks/skip above — a static import hoists
  // and server/db throws on a missing DATABASE_URL before the skip runs.
  const { db } = await import("../server/db");
  const { applyIOCLookup } = await import("../server/exqlEngine");

  async function seedIoc(tenantId: string, type: string, value: string, active = true, threatLevel = "high") {
    await db.execute(sql`
      INSERT INTO ioc_entries (type, value, source, threat_level, is_active, tenant_id, confidence)
      VALUES (${type}, ${value}, 'test-feed', ${threatLevel}, ${active}, ${tenantId}, 90)
    `);
  }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T_OTHER}, ${T_OTHER}, ${T_OTHER + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id IN (${T}, ${T_OTHER})`);

  // Mixed-case stored indicators — exactly the live-matcher-visible spellings the
  // old byte-exact lookup missed.
  await seedIoc(T, "Domain", "EvilDomain.COM");                                  // mixed-case domain
  await seedIoc(T, "Hash", "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF"); // upper-hex sha256
  await seedIoc(T, "IP", "2001:0DB8:0000:0000:0000:0000:0000:0001");             // expanded, uppercase IPv6
  await seedIoc(T, "Domain", "inactive.example.com", /* active */ false);        // must NOT match
  await seedIoc(T_OTHER, "Domain", "othertenant.example.com");                   // other tenant — must NOT match

  const rows = [
    { host: "evildomain.com" },      // lowercase row vs mixed-case IOC
    { host: "EVILDOMAIN.COM" },      // uppercase row vs mixed-case IOC
    { host: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" }, // lower-hex hash
    { host: "2001:db8::1" },         // compressed lowercase IPv6 vs expanded uppercase IOC
    { host: "inactive.example.com" },// inactive IOC — no match
    { host: "othertenant.example.com" }, // other tenant's IOC — no match
    { host: "benign.example.org" },  // no IOC at all
  ];

  const out = await applyIOCLookup(rows, "host", T);

  ok(out.length === rows.length, `enrichment preserves row count (${out.length})`);
  ok(out[0].ioc_match === true, `lowercase row value matches mixed-case stored IOC (EvilDomain.COM ← evildomain.com)`);
  ok(out[0].ioc_threat_level === "high" && out[0].ioc_type === "Domain", `matched row carries the IOC's threat_level/type (${out[0].ioc_threat_level}/${out[0].ioc_type})`);
  ok(out[1].ioc_match === true, `uppercase row value matches mixed-case stored IOC (EvilDomain.COM ← EVILDOMAIN.COM)`);
  ok(out[2].ioc_match === true, `lower-hex row hash matches upper-hex stored IOC`);
  ok(out[3].ioc_match === true, `compressed lowercase IPv6 row matches expanded uppercase stored IOC (canonicalIpVariants parity)`);
  ok(out[4].ioc_match === false, `inactive IOC still never matches (is_active scope preserved)`);
  ok(out[5].ioc_match === false, `another tenant's IOC never matches (tenant scope preserved)`);
  ok(out[6].ioc_match === false && out[6].ioc_threat_level === null, `non-IOC value stays unmatched with null enrichment fields`);

  // Regression: the original exact-match path must still work.
  const exact = await applyIOCLookup([{ host: "EvilDomain.COM" }], "host", T);
  ok(exact[0].ioc_match === true, `byte-exact row value still matches (no regression on the old exact path)`);

  // Cleanup. Deleting the ioc_entries left the TENANTS behind, and a leaked
  // tenant is not inert — it carries a full out-of-box rule library and skews
  // every later test sharing this database (B52-TEST-001). Purge both.
  const { purgeTenantVia } = await import("./_tenant-cleanup");
  for (const t of [T, T_OTHER]) await purgeTenantVia((text) => db.execute(sql.raw(text)), t);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ExQL ioclookup case parity: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ ExQL IOC enrichment now applies the live matcher's normalization on both sides.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
