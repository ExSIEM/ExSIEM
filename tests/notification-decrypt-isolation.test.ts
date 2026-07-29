/**
 * Per-connector isolation in the notification fan-out (integrationService
 * sendNotificationToAllIntegrations).
 *
 * A connector's `config` secret sub-keys (webhookUrl, apiToken, …) are encrypted
 * at rest and decrypted at the dispatch boundary via decryptField, which THROWS on
 * an undecryptable value (FIELD_ENCRYPTION_KEY rotation mismatch or corrupt
 * ciphertext). That decode ran OUTSIDE the per-send try/catch, so ONE connector
 * with a bad secret made the throw escape to the loop-wide catch and abort the
 * whole fan-out — silently dropping the alert for every OTHER (healthy) connector
 * that hadn't been processed yet. The data-export drain refresh already isolates
 * this per-row; this test pins the same guarantee for notification delivery.
 *
 * Scenario: two enabled+active connectors for one tenant —
 *   • a 'slack' connector whose config.webhookUrl is corrupt ciphertext
 *     (matches isEncrypted() but fails GCM auth → decryptField throws), and
 *   • a 'discord' connector with a plaintext (SSRF-blocked) URL that returns
 *     {success:false} fast, with no network.
 * The fixed code must PROCESS BOTH (results has one slack + one discord entry).
 * On the buggy code the decrypt throw aborts the loop, so the discord connector
 * is never delivered to and its result is missing.
 *
 * Live-PG:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *   SESSION_SECRET=test npx tsx tests/notification-decrypt-isolation.test.ts
 */

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-of-sufficient-length-1234567890";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db.ts");
const { tenants, integrationConnectors } = await import("../shared/schema.ts");
const { sendNotificationToAllIntegrations } = await import("../server/integrationService.ts") as any;
const { isEncrypted } = await import("../server/security.ts") as any;
const { eq } = await import("drizzle-orm");

const TENANT_ID = "notify-decrypt-isolation-tenant";

// Ciphertext that PASSES isEncrypted()'s salt:iv:authTag:ct shape but fails GCM
// auth on decrypt (fabricated auth tag) → decryptField throws "Field decryption failed".
const CORRUPT_CIPHERTEXT = `${"a".repeat(32)}:${"b".repeat(24)}:${"c".repeat(32)}:dead`;

async function cleanup() {
  await db.delete(integrationConnectors).where(eq(integrationConnectors.tenantId, TENANT_ID));
  await db.delete(tenants).where(eq(tenants.id, TENANT_ID));
}

async function main() {
  ok(isEncrypted(CORRUPT_CIPHERTEXT), "sanity: fabricated value is shaped like ciphertext (isEncrypted true)");

  await cleanup();
  await db.insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, contactEmail: "iso@test.local" } as any);

  // Connector A — slack, corrupt webhookUrl ciphertext → decrypt THROWS at dispatch.
  await db.insert(integrationConnectors).values({
    tenantId: TENANT_ID, name: "corrupt-slack", connectorType: "notification", provider: "slack",
    isEnabled: true, status: "active", config: { webhookUrl: CORRUPT_CIPHERTEXT },
  } as any);
  // Connector B — discord, plaintext SSRF-blocked URL → returns {success:false}, no network.
  await db.insert(integrationConnectors).values({
    tenantId: TENANT_ID, name: "healthy-discord", connectorType: "notification", provider: "discord",
    isEnabled: true, status: "active", config: { webhookUrl: "http://127.0.0.1:9/blocked" },
  } as any);

  const payload = {
    title: "Isolation probe", message: "verify fan-out continues past a bad secret",
    severity: "high", source: "regression-test", timestamp: new Date().toISOString(),
  };

  const results = await sendNotificationToAllIntegrations(TENANT_ID, payload);

  ok(Array.isArray(results), "returns an array of per-connector results");
  const slackResult = (results || []).find((r: any) => r?.provider === "slack");
  const discordResult = (results || []).find((r: any) => r?.provider === "discord");

  // The core guarantee: BOTH connectors were processed. On the buggy code the
  // decrypt throw aborts the loop, so the discord (healthy) connector is never
  // reached and discordResult is undefined.
  ok(!!slackResult, "the corrupt-secret connector is recorded (not swallowed)");
  ok(!!discordResult, "the OTHER healthy connector is STILL delivered to after the bad one");
  ok((results || []).length === 2, "every connector yields exactly one result (fan-out not aborted)");
  ok(!!slackResult && slackResult.success === false && /decrypt/i.test(String(slackResult.error || "")),
    "the corrupt connector surfaces a decryption failure");

  await cleanup();
}

try {
  await main();
} catch (e: any) {
  failed++;
  console.log(`  ✗ FAIL: unexpected throw — ${e?.message ?? String(e)}`);
  try { await cleanup(); } catch { /* ignore */ }
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
