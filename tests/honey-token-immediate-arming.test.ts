/**
 * A freshly-planted honey token must be armed for scanning IMMEDIATELY.
 *
 * The honey-token scan cache is refreshed only every 120s (startHoneyTokenScanner)
 * and per node. createHoneypot broadcast a ROUTE invalidation, but honey tokens have
 * no route, so nothing refreshed the token cache — a token planted and then used
 * within the next ~2 minutes tripped a SILENT canary (no alert), and in cluster mode
 * other workers stayed blind even longer. createHoneypot now awaits a local token-
 * cache refresh (and fans a DECEPTION_TOKENS_INVALIDATE out to every other worker),
 * so the token is confirmable the instant create returns.
 *
 * Behavioral test against live Postgres. Usage:
 *   npx tsx tests/honey-token-immediate-arming.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

import { sql } from "drizzle-orm";
import { randomBytes } from "crypto";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { db } = await import("../server/db.ts");
  const {
    createHoneypot,
    deactivateHoneypot,
    __setHoneyTokenCacheForTests,
    __getHoneyTokenCacheForTests,
  } = await import("../server/deceptionEngine.ts");

  // Ensure the honeypots table exists (idempotent) so the test is self-contained.
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS honeypots (
      id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id VARCHAR NOT NULL,
      name TEXT NOT NULL,
      description TEXT,
      honeypot_type TEXT NOT NULL DEFAULT 'http_endpoint',
      path TEXT,
      token_value TEXT,
      is_active BOOLEAN DEFAULT TRUE,
      trigger_count INTEGER DEFAULT 0,
      last_triggered_at TIMESTAMP,
      alert_severity TEXT NOT NULL DEFAULT 'critical',
      response_template TEXT,
      metadata JSONB,
      created_by VARCHAR,
      created_at TIMESTAMP DEFAULT NOW(),
      updated_at TIMESTAMP DEFAULT NOW()
    )
  `);

  const tenantId = `zt-honey-arming-${randomBytes(4).toString("hex")}`;
  const token = `EXSIEM_CANARY_ARMING_${randomBytes(12).toString("hex")}`;
  let honeypotId: string | null = null;

  try {
    // Start from an empty cache — the 120s refresher is NOT running in this test,
    // so ONLY createHoneypot's own refresh can populate it. Pre-fix this stayed
    // empty for the new token; post-fix create arms it before returning.
    __setHoneyTokenCacheForTests(new Map());

    const hp = await createHoneypot({
      tenantId,
      name: "arming-test-token",
      honeypotType: "honey_token",
      tokenValue: token,
      alertSeverity: "critical",
      createdBy: "test",
    });
    honeypotId = hp.id;

    console.log("\n=== the token cache is armed the instant create returns ===");
    const cache = __getHoneyTokenCacheForTests();
    const entries = cache.get(tenantId) ?? [];
    ok(entries.some((e) => e.original === token),
      "the just-created honey token is present in this node's scan cache (no 120s wait)");
    ok(entries.some((e) => e.lower === token.toLowerCase()),
      "the cached entry carries the normalized lower-case form used by the substring scan");

    // Sanity: a DIFFERENT tenant/token is not confused in.
    ok(!(cache.get("some-other-tenant") ?? []).some((e) => e.original === token),
      "the token is scoped to its own tenant");
  } finally {
    // Cleanup
    if (honeypotId) {
      try { await deactivateHoneypot(honeypotId, tenantId); } catch { /* ignore */ }
      try { await db.execute(sql`DELETE FROM honeypots WHERE id = ${honeypotId}`); } catch { /* ignore */ }
    }
    __setHoneyTokenCacheForTests(new Map());
  }

  console.log(`\n=== honey-token-immediate-arming: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("A planted honey token is armed for detection immediately on create.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
