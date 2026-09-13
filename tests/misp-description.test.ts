/**
 * Live-Postgres regression for the MISP config `description` drop (v11 FIND-12).
 * The create handler destructured `description: _desc` and discarded it, and the
 * table had no `description` column — so the field the UI both wrote and rendered
 * always round-tripped empty. The column now exists and the create/patch paths
 * persist it. This drives the real storage layer end to end.
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/misp-description.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { storage } from "../server/storage";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "misp-desc-tenant";
const DESC = "Primary threat-intel MISP — infra team owns rotation";

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM misp_configurations WHERE tenant_id = ${T}`);

  // Create with a description (what the POST handler now forwards instead of dropping).
  const created: any = await storage.createMispConfiguration({
    name: "primary", url: "https://misp.example.com", apiKey: "k", description: DESC, tenantId: T,
  } as any);
  ok(created.description === DESC, "createMispConfiguration persists description (not dropped)");

  // Read back through the list path the UI uses.
  const list: any[] = await storage.getMispConfigurations(T);
  const row = list.find((c: any) => c.id === created.id);
  ok(!!row && row.description === DESC, "description round-trips on read-back (UI card renders a real value)");

  // Update it (the PATCH whitelist now includes description).
  const updated: any = await storage.updateMispConfiguration(created.id, { description: "edited note" } as any);
  ok(updated.description === "edited note", "updateMispConfiguration persists an edited description");

  await db.execute(sql`DELETE FROM misp_configurations WHERE tenant_id = ${T}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  MISP description: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ MISP description round-trip holds!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
