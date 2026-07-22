/**
 * Cloud log-source PATCH must not wipe stored pollCredentials secrets
 * (cloud-connector audit F2, MEDIUM).
 *
 * The read paths OMIT the secret sub-fields (token/apiKeyValue/password) from
 * pollCredentials. So an edit form that resubmits pollCredentials to change a
 * non-secret field (apiEndpoint, pollIntervalMinutes, eventsPath) sends those
 * secrets back blank. The PATCH did a full-object replace
 * (encryptPollCredentials(body.pollCredentials)), encrypting the blank secret —
 * overwriting the stored credential with nothing, so buildAuthHeaders then sends no
 * auth and cloud ingestion silently fails (source flips to error next poll).
 *
 * mergePollCredentialSecrets now restores any blank/absent secret sub-field from
 * the stored (decrypted) creds before re-encryption, and the PATCH calls it.
 *
 * Behavioral (merge helper) + source-invariant (PATCH wiring).
 *
 * Usage: npx tsx tests/poll-credentials-merge.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-of-sufficient-length-1234567890";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { mergePollCredentialSecrets } = await import("../server/cloudApiPoller.ts") as any;

console.log("mergePollCredentialSecrets restores blank secrets (behavioral):");
const stored = { authType: "bearer", token: "REAL-SECRET-TOKEN", apiEndpoint: "https://old", customHeaders: { "X-Api-Key": "REAL-HDR" } };

// A resubmit that changed the endpoint but sent the token back blank must keep the secret.
let merged = mergePollCredentialSecrets({ authType: "bearer", token: "", apiEndpoint: "https://new", customHeaders: { "X-Api-Key": "" } }, stored);
ok(merged.token === "REAL-SECRET-TOKEN", "a blank token is restored from the stored value");
ok(merged.apiEndpoint === "https://new", "a changed non-secret field is kept from the incoming body");
ok(merged.customHeaders["X-Api-Key"] === "REAL-HDR", "a blank custom-header secret is restored");

// The mask sentinel is treated as blank too.
merged = mergePollCredentialSecrets({ token: "••••••••" }, stored);
ok(merged.token === "REAL-SECRET-TOKEN", "the mask sentinel is treated as 'unchanged'");

// A genuinely NEW secret is honored (not overwritten by the old one).
merged = mergePollCredentialSecrets({ token: "NEW-TOKEN" }, stored);
ok(merged.token === "NEW-TOKEN", "a newly-typed secret replaces the stored one");

// No stored creds → incoming passes through unchanged.
merged = mergePollCredentialSecrets({ token: "" }, null);
ok(merged.token === "", "with no stored creds the incoming body is returned as-is");

console.log("\nPATCH wires the merge before encryption (productionSiem.ts):");
const src = readFileSync(join(__dirname, "..", "server", "routes", "productionSiem.ts"), "utf8");
ok(
  /decryptPollCredentials\(existingSrc\.pc[\s\S]{0,200}?mergePollCredentialSecrets\(validation\.data\.pollCredentials,\s*existingDecrypted\)/.test(src),
  "PATCH decrypts the stored creds and merges before re-encrypting",
);
ok(
  /const merged = mergePollCredentialSecrets[\s\S]{0,120}?encryptPollCredentials\(merged\)/.test(src),
  "the merged creds (not the raw body) are what gets encrypted and stored",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
