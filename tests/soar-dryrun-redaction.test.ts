/**
 * The SOAR dry-run/test preview must redact step secrets like every other read route
 * (server/routes.ts POST /api/soar/playbooks/:id/test + soarEngine.redactActionConfigSecrets).
 *
 * SOAR action configs hold secret-keyed fields (webhookUrl, apiKey, authToken, …).
 * Every route that emits a step's actionConfig redacts them via redactActionConfigSecrets
 * (create/update/list). The dry-run preview was the one read path that returned the
 * resolved config WITHOUT redaction — a defense-in-depth inconsistency (values are
 * ciphertext at rest, but a template-resolved or unencrypted secret would pass through).
 * This proves redactActionConfigSecrets masks the secret keys, and that the dry-run route
 * now applies it to its returned resolvedConfig.
 *
 * (1) behavioral on the pure redactor; (2) source-invariant on the route wiring.
 * Run: npx tsx tests/soar-dryrun-redaction.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

import { readFileSync } from "fs";
import { join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

async function main() {
  const { redactActionConfigSecrets } = await import("../server/soarEngine");

  // ── (1) The redactor masks secret-keyed fields, keeps non-secret ones ────────
  const cfg = {
    url: "https://api.example.com/hook",       // non-secret — kept
    webhookUrl: "https://hooks.slack.com/services/T/B/zzz", // secret — masked
    apiKey: "sk-live-abcdef",                   // secret — masked
    authToken: "bearer-xyz",                    // secret — masked
    method: "POST",                             // non-secret — kept
    headers: { Authorization: "Bearer super-secret", "X-Trace": "keep-me" },
  };
  const red = redactActionConfigSecrets(cfg);
  ok(red.webhookUrl && red.webhookUrl !== cfg.webhookUrl, "webhookUrl is masked");
  ok(red.apiKey && red.apiKey !== cfg.apiKey, "apiKey is masked");
  ok(red.authToken && red.authToken !== cfg.authToken, "authToken is masked");
  ok(red.url === cfg.url && red.method === "POST", "non-secret fields (url, method) are preserved");
  ok(red.headers.Authorization !== "Bearer super-secret", "a sensitive header is masked");
  ok(red.headers["X-Trace"] === "keep-me", "a non-sensitive header is preserved");
  const blob = JSON.stringify(red);
  ok(!blob.includes("sk-live-abcdef") && !blob.includes("super-secret") && !blob.includes("/T/B/zzz"),
    "no raw secret value survives anywhere in the redacted config");

  // ── (2) The dry-run route applies the redactor to its returned resolvedConfig ─
  const rt = readRouteSource();
  ok(/resolvedConfig:\s*redactActionConfigSecrets\(resolvedConfig\)/.test(rt),
    "the dry-run/test route returns redactActionConfigSecrets(resolvedConfig), not the raw resolved config");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  SOAR dry-run redaction: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ The dry-run preview redacts step secrets like every other route that emits actionConfig.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
