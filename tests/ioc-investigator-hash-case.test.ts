/**
 * Autonomous-investigator IOC enrichment must match indicators CASE-INSENSITIVELY.
 *
 * server/autonomousInvestigator.ts extracts hashes from free-text log content with a
 * /gi regex (extractHashList), so a file hash logged in UPPERCASE — Sysmon Event ID 1
 * emits its `Hashes` field uppercase, as do many EDRs — is captured verbatim in that
 * case. Feed/MISP-imported hash IOCs are commonly stored LOWERCASE (abuse.ch
 * MalwareBazaar serves lowercase sha256). The old lookup did a byte-exact
 * `inArray(iocEntries.value, batch)`, so a genuine known-bad hash appearing in a log
 * silently produced NO IOC match, no confidence bump, and no analyst enrichment.
 *
 * This drives the REAL lookupIocMatches against the REAL ioc_entries table with a
 * lowercase-stored hash IOC and an UPPERCASE log-extracted indicator, asserting the
 * match now fires (and honors the tenant scope). Revert the fix (byte-exact inArray)
 * and the uppercase-vs-lowercase assertion fails.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/ioc-investigator-hash-case.test.ts
 */
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => { if (cond) { passed++; console.log("  ✅", msg); } else { failed++; fails.push(msg); console.log("  ❌", msg); } };

const T = "ioc-inv-hashcase-tenant";
const T_OTHER = "ioc-inv-hashcase-other";

// A real sha256 (all lowercase hex) as a feed would store it.
const HASH_LC = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const HASH_UC = HASH_LC.toUpperCase();                 // as Sysmon logs it
const DOMAIN_STORED = "EvilDomain.COM";                // mixed-case stored domain IOC
const DOMAIN_LOG = "evildomain.com";                   // as extracted from a log

async function main() {
  // "runs in the db-simulation CI job" was not true: no step names this file,
  // it runs through the unwired-gates catch-all. requireLiveDb fails CI rather
  // than reporting a pass for an exercise that did not happen.
  if (!requireLiveDb("the IOC investigator hash case-folding exercise")) process.exit(0);

  const { db } = await import("../server/db");
  const { lookupIocMatches } = await import("../server/autonomousInvestigator");

  async function seedIoc(tenantId: string, type: string, value: string) {
    await db.execute(sql`
      INSERT INTO ioc_entries (type, value, source, threat_level, is_active, tenant_id, confidence)
      VALUES (${type}, ${value}, 'test-feed', 'high', true, ${tenantId}, 90)
    `);
  }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T_OTHER}, ${T_OTHER}, ${T_OTHER + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id IN (${T}, ${T_OTHER})`);

  await seedIoc(T, "Hash", HASH_LC);              // lowercase-stored hash IOC
  await seedIoc(T, "Domain", DOMAIN_STORED);      // mixed-case-stored domain IOC
  await seedIoc(T_OTHER, "Hash", HASH_LC);        // other tenant — must NOT leak

  // ── 1. UPPERCASE log hash must match the lowercase-stored IOC (the defect) ──
  const hashMatches = await lookupIocMatches(T, [HASH_UC]);
  ok(hashMatches.some(m => m.value.toLowerCase() === HASH_LC),
     "uppercase log hash matches lowercase-stored Hash IOC (case-insensitive)");

  // ── 2. Lowercase log domain must match the mixed-case-stored Domain IOC ──
  const domMatches = await lookupIocMatches(T, [DOMAIN_LOG]);
  ok(domMatches.some(m => m.value.toLowerCase() === DOMAIN_STORED.toLowerCase()),
     "lowercase log domain matches mixed-case-stored Domain IOC (case-insensitive)");

  // ── 3. Exact-case still matches (no regression) ──
  const exact = await lookupIocMatches(T, [HASH_LC]);
  ok(exact.some(m => m.value.toLowerCase() === HASH_LC),
     "exact-case hash still matches (no regression)");

  // ── 4. Tenant scope preserved — no cross-tenant leak ──
  const scoped = await lookupIocMatches(T, [HASH_UC]);
  ok(scoped.length >= 1 && scoped.every(m => m.value.toLowerCase() === HASH_LC),
     "match is tenant-scoped (only T's IOC returned)");

  // ── 5. A genuinely unknown hash returns nothing ──
  const none = await lookupIocMatches(T, ["a".repeat(64)]);
  ok(none.length === 0, "unknown hash returns no match");

  // Cleanup
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id IN (${T}, ${T_OTHER})`);

  console.log(`\n${passed} passed, ${failed} failed`);
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T_OTHER);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map(f => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch(e => { console.error(e); process.exit(1); });
