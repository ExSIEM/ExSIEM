/** ExSIEM — release regression test. */
/**
 * A stored secret can be bound to where it lives, and a client cannot plant
 * ciphertext.
 *
 * Two halves of D-10 from the September 2026 review:
 *
 *   1. encryptField had no additional authenticated data, so any ciphertext
 *      this server produced decrypted in any column of any tenant's row.
 *      encryptField / decryptField now take a context (table.column:tenant);
 *      a bound value decrypts under exactly that context and no other, and a
 *      column that asks for a context refuses an unbound value — otherwise
 *      whoever can write the column would plant one.
 *   2. The integration create/update routes stored a ciphertext-shaped string
 *      from the CLIENT as-is and skipped the webhook-URL check on it.
 *
 * What this does NOT claim: only the Git configuration backup's token column
 * is bound so far. Every other encrypted column still uses the original
 * format; binding one needs its existing rows re-encrypted first.
 *
 * No database for part 1. Run: npx tsx tests/field-encryption-context.test.ts
 */
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
process.env.FIELD_ENCRYPTION_KEY ||= "gate-key-0123456789abcdefghijklmnopqrstuvwxyz";
process.env.SESSION_SECRET ||= "gate-session-0123456789abcdefghijklmnopqrstuv";
// security.ts opens no connection on import, but db.ts wants the variable to exist.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { encryptField, decryptField, isEncrypted, fieldContext } = await import("../server/security");

let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}
const throws = (fn: () => unknown) => { try { fn(); return false; } catch { return true; } };

console.log("\n── a bound secret decrypts only where it was put ──");
{
  const ctxA = fieldContext("config_git_backups", "auth_token", "tenant-a");
  const ctxB = fieldContext("config_git_backups", "auth_token", "tenant-b");
  const ctxOtherColumn = fieldContext("notification_channels", "config", "tenant-a");
  const bound = encryptField("s3cret-token", ctxA);
  check("the context names the table, the column and the tenant", ctxA === "config_git_backups.auth_token:tenant-a");
  check("a bound value round-trips under its own context", decryptField(bound, ctxA) === "s3cret-token");
  check("…and is still recognised as ciphertext", isEncrypted(bound) && !bound.includes("s3cret"));
  check("another tenant's context does not decrypt it", throws(() => decryptField(bound, ctxB)));
  check("another column's context does not decrypt it", throws(() => decryptField(bound, ctxOtherColumn)));
  check("no context does not decrypt it", throws(() => decryptField(bound)));
  check("cutting the marker off does not turn it into an unbound value", throws(() => decryptField(bound.replace(/:a1$/, ""))));
  check("two encryptions of one value differ (fresh salt and nonce)", encryptField("s3cret-token", ctxA) !== bound);
  check("an empty context is refused rather than binding nothing", throws(() => encryptField("x", "")));

  const unbound = encryptField("legacy-value");
  check("the original format still round-trips for columns not yet bound", decryptField(unbound) === "legacy-value" && isEncrypted(unbound) && !unbound.endsWith(":a1"));
  check("a column that asks for a context refuses an unbound value", throws(() => decryptField(unbound, ctxA)));
  check("adding the marker to an unbound value does not make it bound", throws(() => decryptField(unbound + ":a1", ctxA)));
  check("a bound value with one byte of ciphertext changed fails", throws(() => decryptField(bound.replace(/([0-9a-f])(:a1)$/, (_m, c, s) => (c === "0" ? "1" : "0") + s), ctxA)));
}

console.log("\n── the one bound column uses it both ways ──");
{
  const src = fs.readFileSync(path.join(ROOT, "server", "configGitBackup.ts"), "utf8");
  check("the token is encrypted under its context", /encryptField\(input\.authToken, tokenContext\(tenantId\)\)/.test(src));
  check("…and decrypted under it", /decryptField\(stored, tokenContext\(tenantId\)\)/.test(src));
  check("no path in that module decrypts the token without one", !/decryptField\(\s*[A-Za-z_.]+\s*\)/.test(src));
}

console.log("\n── a client cannot plant ciphertext in an integration ──");
{
  const src = fs.readFileSync(path.join(ROOT, "server", "integrationRoutes.ts"), "utf8");
  const post = src.slice(src.indexOf("router.post('/', isAuthenticated, requireAdmin"), src.indexOf("router.patch('/:id'"));
  const patch = src.slice(src.indexOf("router.patch('/:id'"), src.indexOf("router.delete('/:id'"));
  check("create refuses it before the body is validated or stored",
    post.indexOf("clientSuppliedCiphertext(") > 0 && post.indexOf("clientSuppliedCiphertext(") < post.indexOf("createIntegrationSchema.safeParse("));
  check("update refuses it on the raw body, before any stored value is restored into it",
    patch.indexOf("clientSuppliedCiphertext(req.body)") > 0 && patch.indexOf("clientSuppliedCiphertext(req.body)") < patch.indexOf("existingCfg.webhookUrl"));
  check("both answer 400", (src.match(/res\.status\(400\)\.json\(CIPHERTEXT_REFUSED\(planted\)\)/g) ?? []).length === 2);

  // The function itself, on the shapes a request can take. Imported from the
  // real module; it needs only DATABASE_URL to exist, not to connect.
  const { clientSuppliedCiphertext } = await import("../server/integrationRoutes");
  const ct = encryptField("https://169.254.169.254/latest/meta-data/");
  check("ciphertext as apiEndpoint is named", clientSuppliedCiphertext({ apiEndpoint: ct }) === "apiEndpoint");
  check("ciphertext as config.webhookUrl is named", clientSuppliedCiphertext({ config: { webhookUrl: ct } }) === "config.webhookUrl");
  check("ciphertext as a secret sub-key is named", clientSuppliedCiphertext({ config: { botToken: ct } }) === "config.botToken");
  check("ciphertext as a header value is named", clientSuppliedCiphertext({ config: { headers: { Authorization: ct } } }) === "config.headers.Authorization");
  check("bound ciphertext is caught too", clientSuppliedCiphertext({ apiEndpoint: encryptField("x", "t.c:1") }) === "apiEndpoint");
  check("the mask, a real URL and a real token pass", clientSuppliedCiphertext({ apiEndpoint: "••••••••", config: { webhookUrl: "https://hooks.example.com/x", botToken: "xoxb-1", headers: { Authorization: "Bearer abc" } } }) === null);
  check("an empty or odd body passes", clientSuppliedCiphertext(null) === null && clientSuppliedCiphertext({}) === null && clientSuppliedCiphertext({ config: [] }) === null);
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ field encryption context: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
