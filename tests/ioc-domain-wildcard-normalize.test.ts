/**
 * Live-Postgres regression: a manually-added Domain IOC carrying a leading "*."
 * wildcard or a trailing "." (FQDN root) — copy-pasted from a threat report —
 * was stored verbatim by storage.createIocEntry (only .trim()), so the live IOC
 * matcher (realtimePipeline.matchDomainIocs) — which lowercases the cache key but
 * does NOT strip "*." / trailing "." — could never string-equal a log host. The
 * imported known-bad zone silently detected nothing. The MISP ingest path already
 * strips these (mispService.mispAttributeToIoc); createIocEntry (the manual /
 * POST /api/iocs path) did not. createIocEntry now normalizes Domain values.
 *
 * Drives the REAL storage write + the REAL live matcher against the REAL table.
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/ioc-domain-wildcard-normalize.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { storage } from "../server/storage";
import { matchDomainIocs, __setIocCacheForTests } from "../server/realtimePipeline";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "ioc-wild-normalize-tenant";

async function loadCacheFromDb() {
  const r: any = await db.execute(sql`SELECT value, type, threat_level, description, tenant_id FROM ioc_entries WHERE tenant_id = ${T}`);
  const rows = (r.rows ?? r).map((x: any) => ({ value: x.value, type: x.type, threatLevel: x.threat_level, description: x.description, tenantId: x.tenant_id }));
  __setIocCacheForTests(rows);
  return rows;
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);

  // Create the IOCs the way the manual / API path does — through storage.createIocEntry.
  const wild = await storage.createIocEntry({ tenantId: T, source: "manual", type: "Domain", value: "*.evil.com", threatLevel: "high", isActive: true } as any);
  const dotted = await storage.createIocEntry({ tenantId: T, source: "manual", type: "Domain", value: "badzone.com.", threatLevel: "high", isActive: true } as any);
  // A URL value must NOT be stripped (full URL matched differently).
  const url = await storage.createIocEntry({ tenantId: T, source: "manual", type: "URL", value: "http://host.example/*.evil.com", threatLevel: "high", isActive: true } as any);

  // The STORED value is normalized for Domain, untouched for URL.
  ok(wild.value === "evil.com", `"*.evil.com" stored normalized as "evil.com" (got "${wild.value}")`);
  ok(dotted.value === "badzone.com", `"badzone.com." stored normalized as "badzone.com" (got "${dotted.value}")`);
  ok(url.value === "http://host.example/*.evil.com", `URL value left verbatim (got "${url.value}")`);

  // Load the live matcher's cache from the real rows and assert matching.
  await loadCacheFromDb();
  ok(!!matchDomainIocs(T, { message: "conn to evil.com now" }),        "wildcard-zone apex host matches");
  ok(!!matchDomainIocs(T, { message: "beacon to c2.evil.com:443" }),   "wildcard-zone subdomain matches");
  ok(!!matchDomainIocs(T, { message: "dns query badzone.com resolved" }), "trailing-dot IOC matches bare host");
  ok(!!matchDomainIocs(T, { message: "dns query x.badzone.com resolved" }), "trailing-dot IOC matches subdomain");
  // Non-aligned host must still NOT match (no over-broad matching introduced).
  ok(!matchDomainIocs(T, { message: "visit notevil.com today" }),      "unrelated host does NOT match");

  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  IOC domain wildcard/trailing-dot normalize: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ Manually-added wildcard / trailing-dot Domain IOCs now match live!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
