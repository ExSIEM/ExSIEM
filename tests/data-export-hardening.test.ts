/**
 * Data-export destination hardening (data-export audit: LOW-2 + LOW-3).
 *
 * Export destinations forward SIEM events / IOCs / audit records outbound.
 *  - LOW-2: http:// destinations were permitted, exposing the feed on the wire and
 *    to MITM redirect. TLS is now required by default (opt-out
 *    EXSIEM_EXPORT_ALLOW_HTTP=true for an internal plaintext collector).
 *  - LOW-3: no per-tenant webhook cap → unbounded rows / fan-out. Capped at 50/tenant.
 *
 * Source-invariant (DB-bound routes; guard uses the shared SSRF helper).
 * Usage: npx tsx tests/data-export-hardening.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "dataExportRoutes.ts"), "utf8");

console.log("\n=== export destinations require TLS by default ===");
const guard = src.slice(src.indexOf("function isAllowedExportUrl"), src.indexOf("/* ─── DB bootstrap"));
ok(/EXSIEM_EXPORT_ALLOW_HTTP/.test(guard), "an EXSIEM_EXPORT_ALLOW_HTTP opt-out exists");
ok(/url\.protocol !== "https:" && !\(url\.protocol === "http:" && allowHttp\)[\s\S]{0,20}?return false/.test(guard),
  "http:// is rejected unless the opt-out is set; https always allowed");
// The opt-out must be explicit ('true'), not any truthy value.
ok(/EXSIEM_EXPORT_ALLOW_HTTP[\s\S]{0,80}?=== "true"/.test(guard),
  "the opt-out requires the literal 'true' (fails safe)");

console.log("\n=== per-tenant webhook cap ===");
const post = src.slice(src.indexOf('app.post("/api/data-export/webhooks"'), src.indexOf('PUT /api/data-export/webhooks/:id'));
ok(/MAX_WEBHOOKS_PER_TENANT = \d+/.test(post), "a per-tenant webhook cap is defined");
ok(/SELECT COUNT\(\*\)[\s\S]{0,80}?WHERE tenant_id = \$\{tenantId\}/.test(post),
  "the count is scoped to the caller's tenant");
ok(/>= MAX_WEBHOOKS_PER_TENANT[\s\S]{0,120}?res\.status\(409\)/.test(post),
  "over the cap returns 409");
ok(post.indexOf("SELECT COUNT(*)") < post.indexOf("INSERT INTO data_export_webhooks"),
  "the cap check runs before the INSERT");

console.log("\n=== error message reflects the HTTPS requirement ===");
ok(/public HTTPS endpoint/.test(post), "the rejection message tells the operator HTTPS is required");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
