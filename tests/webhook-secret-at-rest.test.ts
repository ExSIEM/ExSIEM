/**
 * Chat/webhook incoming-webhook URLs (Slack/Discord/Teams/Mattermost/custom_webhook) are
 * BEARER SECRETS — the URL embeds an unguessable token, so possession = ability to post.
 * They were stored PLAINTEXT at rest (both the apiEndpoint column and config.webhookUrl)
 * while masked on read — inconsistent with every other integration secret (AES-GCM
 * encrypted) and a real at-rest exposure (DB dump / replica / backup / low-priv role).
 *
 * This encrypts them at rest across BOTH integration surfaces (integrationRoutes +
 * productionSiem), with the isEncrypted() dual-read so existing plaintext rows keep
 * dispatching and new writes are encrypted.
 *
 * Behavioral round-trip on the helpers + source-invariants at every write/read point.
 *
 * Usage: npx tsx tests/webhook-secret-at-rest.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { encryptWebhookEndpoint, decryptWebhookEndpoint, isEncrypted } = await import("../server/security");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("encryptWebhookEndpoint / decryptWebhookEndpoint round-trip:");
const url = "https://hooks.slack.com/services/T000/B000/XXXXsecrettoken";
const enc = encryptWebhookEndpoint("slack", url);
ok(enc !== url && isEncrypted(enc), "a webhook provider's endpoint is encrypted at rest");
ok(decryptWebhookEndpoint(enc) === url, "…and decrypts back to the original URL");
ok(encryptWebhookEndpoint("slack", enc) === enc, "encryption is idempotent (already-ciphertext passes through)");
ok(encryptWebhookEndpoint("splunk", url) === url, "a non-webhook provider's endpoint is NOT encrypted (not a bearer secret)");
ok(encryptWebhookEndpoint("slack", "") === "" && encryptWebhookEndpoint("slack", undefined) === undefined,
  "empty / undefined endpoints pass through");
ok(decryptWebhookEndpoint(url) === url, "dual-read: a legacy plaintext value passes through unchanged");

console.log("\nconfig.webhookUrl round-trips through the config secret set:");
const { encryptConfigSecrets } = await import("../server/integrationRoutes");
const { decryptConfigSecrets, INTEGRATION_SECRET_KEYS } = await import("../server/integrationService");
ok(INTEGRATION_SECRET_KEYS.includes("webhookUrl"), "webhookUrl is in INTEGRATION_SECRET_KEYS");
const encCfg: any = encryptConfigSecrets({ webhookUrl: url });
ok(typeof encCfg.webhookUrl === "string" && isEncrypted(encCfg.webhookUrl), "config.webhookUrl is encrypted on write");
ok(decryptConfigSecrets(encCfg).webhookUrl === url, "…and decrypted at the dispatch boundary");

console.log("\nWrite/read points are wired (source-invariant):");
const secSrc = readFileSync(join(ROOT, "server", "security.ts"), "utf8");
ok(/export function encryptWebhookEndpoint/.test(secSrc) && /export function decryptWebhookEndpoint/.test(secSrc),
  "security.ts exports the shared helpers");

const routes = readFileSync(join(ROOT, "server", "integrationRoutes.ts"), "utf8");
ok(/apiEndpoint: encryptWebhookEndpoint\(data\.provider, data\.apiEndpoint\)/.test(routes),
  "integrationRoutes CREATE encrypts the apiEndpoint column");
ok(/validation\.data\.apiEndpoint = encryptWebhookEndpoint\(prov, validation\.data\.apiEndpoint\)/.test(routes),
  "integrationRoutes PATCH encrypts a changed apiEndpoint");
ok(/!isEncrypted\(String\(validation\.data\.apiEndpoint\)\) && !isAllowedWebhookUrl/.test(routes),
  "PATCH skips the SSRF re-check on an unchanged (encrypted) apiEndpoint");

const svc = readFileSync(join(ROOT, "server", "integrationService.ts"), "utf8");
ok(/const apiEndpoint = decryptWebhookEndpoint\(connector\.apiEndpoint\)/.test(svc),
  "integrationService dispatch decrypts the apiEndpoint before sending");
ok(/apiEndpoint: decryptWebhookEndpoint\(connector\.apiEndpoint\)/.test(svc),
  "integrationService test decrypts the apiEndpoint");
ok(!/connector\.apiEndpoint \|\| config\.webhookUrl/.test(svc),
  "no dispatch sender still reads the raw (encrypted) connector.apiEndpoint");

const psiem = readFileSync(join(ROOT, "server", "routes", "productionSiem.ts"), "utf8");
ok(/decryptWebhookEndpoint\(connector\.apiEndpoint\)/.test(psiem) && /decryptWebhookEndpoint\(config\.webhookUrl\)/.test(psiem),
  "productionSiem test-reachability decrypts apiEndpoint + config.webhookUrl");
ok(/apiEndpoint: encryptWebhookEndpoint\(\(validation\.data as any\)\.provider, \(validation\.data as any\)\.apiEndpoint\)/.test(psiem),
  "productionSiem CREATE encrypts the apiEndpoint column");
ok(/patchData\.apiEndpoint = encryptWebhookEndpoint\(provForEnc, patchData\.apiEndpoint\)/.test(psiem),
  "productionSiem PATCH encrypts a changed apiEndpoint (with mask-restore)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
