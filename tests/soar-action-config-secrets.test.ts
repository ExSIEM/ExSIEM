/**
 * SOAR playbook-step action_config secrets: encrypt at rest, redact on read,
 * decrypt at execution, preserve on edit (SOAR audit F1, MEDIUM).
 *
 * A step's action_config (jsonb) routinely carries live secrets — a ticketing/IdP
 * apiToken (disable_user → Authorization: Bearer), a Slack/Discord webhookUrl
 * (embeds a token), custom auth headers. They were stored plaintext and returned
 * in cleartext by GET /api/soar/playbooks/:id and .../:id/steps to ANY
 * authenticated tenant user (incl. viewer) — a credential harvest.
 *
 * Now the secret sub-keys are encrypted at rest on every write (create-with-steps,
 * standalone step create, step update, import), redacted on every read (playbook
 * detail, steps list, step create/update responses, export), decrypted at the
 * single execution read-point in soarEngine, and blank/masked values are restored
 * from the stored secret on edit (so a config edit can't wipe the credential).
 *
 * Behavioral round-trip (helpers) + source-invariant (wiring).
 *
 * Usage: npx tsx tests/soar-action-config-secrets.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-of-sufficient-length-1234567890";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const eng = await import("../server/soarEngine.ts") as any;
const { encryptActionConfigSecrets, decryptActionConfigSecrets, redactActionConfigSecrets, mergeActionConfigSecrets } = eng;
const MASK = "••••••••";

console.log("Encrypt → decrypt round-trip (soarEngine helpers):");
const cfg = { apiToken: "sk-live-SECRET", webhookUrl: "https://hooks.slack.com/T/B/zzz", title: "Incident", headers: { Authorization: "Bearer abc", "Content-Type": "application/json" } };
const enc = encryptActionConfigSecrets(cfg);
ok(enc.apiToken !== "sk-live-SECRET", "apiToken is not stored in cleartext");
ok(enc.webhookUrl !== cfg.webhookUrl, "webhookUrl (token-bearing) is not stored in cleartext");
ok(enc.headers.Authorization !== "Bearer abc", "a sensitive auth header is not stored in cleartext");
ok(enc.title === "Incident", "a non-secret field is untouched");
ok(enc.headers["Content-Type"] === "application/json", "a non-secret header is untouched");

const dec = decryptActionConfigSecrets(enc);
ok(dec.apiToken === "sk-live-SECRET" && dec.webhookUrl === cfg.webhookUrl && dec.headers.Authorization === "Bearer abc", "execution decrypt recovers every secret");

console.log("\nRedact on read:");
const red = redactActionConfigSecrets(enc);
ok(red.apiToken === MASK && red.webhookUrl === MASK && red.headers.Authorization === MASK, "secrets are masked on read");
ok(red.title === "Incident" && red.headers["Content-Type"] === "application/json", "non-secrets survive redaction");

console.log("\nEdit round-trip preserves stored secrets:");
// A resubmit that changed the title but sent the token/webhook back masked/blank.
const merged = mergeActionConfigSecrets({ apiToken: MASK, webhookUrl: "", title: "Updated", headers: { Authorization: MASK } }, dec);
ok(merged.apiToken === "sk-live-SECRET", "a masked apiToken is restored from the stored secret");
ok(merged.webhookUrl === cfg.webhookUrl, "a blank webhookUrl is restored");
ok(merged.headers.Authorization === "Bearer abc", "a masked auth header is restored");
ok(merged.title === "Updated", "a changed non-secret field is kept from the edit");
// A genuinely re-typed secret replaces the stored one.
ok(mergeActionConfigSecrets({ apiToken: "sk-NEW" }, dec).apiToken === "sk-NEW", "a re-typed secret replaces the stored one");

console.log("\nWiring into routes + execution (source-invariant):");
const routes = readRouteSource();
const engineSrc = readFileSync(join(__dirname, "..", "server", "soarEngine.ts"), "utf8");
ok(
  // Decryption now feeds the legacy-placeholder upgrade, whose result is what is interpolated.
  /const authored = upgradeLegacyPlaceholders\(step\.actionType, decryptActionConfigSecrets\(\(step\.actionConfig/.test(engineSrc)
    && /const resolved = resolveConfig\(authored, context\)/.test(engineSrc),
  "execution decrypts action_config before interpolation",
);
ok(
  (routes.match(/encryptActionConfigSecrets\(/g) || []).length >= 4,
  "every write site encrypts secrets (create-with-steps, step create, update, import)",
);
ok(
  /_redactSteps\(steps\)/.test(routes) && (routes.match(/redactActionConfigSecrets\(/g) || []).length >= 3,
  "read/response/export sites redact secrets",
);
ok(
  /encryptActionConfigSecrets\(mergeActionConfigSecrets\(actionConfig,\s*decryptActionConfigSecrets/.test(routes),
  "step update merges from the stored decrypted config before re-encrypting (no wipe)",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
