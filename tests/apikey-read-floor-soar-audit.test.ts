/**
 * API-key read-scope floor must confine the SOAR-playbook and security/audit read
 * surfaces (server/apiKeyService.ts keyAllowsReadToPath).
 *
 * A scoped API key authenticates AS its owner, so without a read floor it inherits
 * the owner role's full read surface — the granular read scopes shown in the key UI
 * would be cosmetic. The floor gates mapped sensitive namespaces (a matching scope is
 * required) and stays lenient for unmapped long-tail routes. But /api/soar (playbook
 * definitions embed api_call/webhook endpoints + auth tokens + script bodies) and the
 * /api/security audit surface (audit-events/login-events/sessions/lockouts) were
 * UNMAPPED, so a key scoped e.g. read:logs could read them — a confused-deputy the
 * key's advertised scope never granted. This locks both behind their real scopes,
 * and guards that the prefix match does not over-restrict /api/security-logs (raw log
 * data, which must stay under read:logs) or unrelated long-tail routes.
 *
 * keyAllowsReadToPath is pure/exported — deterministic, no DB. Also asserts the rule
 * uses only real scope ids from the catalog.
 * Run: npx tsx tests/apikey-read-floor-soar-audit.test.ts
 */
// Env must be set BEFORE importing apiKeyService (it pulls in db.ts, which reads
// DATABASE_URL at module load). No connection is made — the tested function is pure.
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

async function main() {
  const { keyAllowsReadToPath, VALID_SCOPE_IDS } = await import("../server/apiKeyService");
  const logsKey = ["read:logs"];        // the "log shipper" key an operator believes is confined
  const soarKey = ["read:soar"];
  const auditKey = ["read:audit"];

  // ── SOAR playbooks: read:logs must NOT reach them; read:soar / manage:soar must ──
  ok(keyAllowsReadToPath(logsKey, "/api/soar/playbooks") === false, "read:logs key is DENIED /api/soar/playbooks (was allowed — the bug)");
  ok(keyAllowsReadToPath(logsKey, "/api/soar/playbooks/abc123") === false, "read:logs key is DENIED a specific playbook");
  ok(keyAllowsReadToPath(logsKey, "/api/playbooks") === false, "read:logs key is DENIED /api/playbooks alias");
  ok(keyAllowsReadToPath(logsKey, "/api/mobile/playbooks") === false, "read:logs key is DENIED /api/mobile/playbooks alias");
  ok(keyAllowsReadToPath(soarKey, "/api/soar/playbooks") === true, "read:soar key is ALLOWED /api/soar/playbooks");
  ok(keyAllowsReadToPath(["manage:soar"], "/api/soar/executions") === true, "manage:soar (implies read) is ALLOWED /api/soar");

  // ── Security/audit surface: read:logs denied; read:audit / manage:config allowed ──
  for (const p of ["/api/security/audit-events", "/api/security/login-events", "/api/security/sessions/active", "/api/security/lockouts", "/api/audit-events"]) {
    ok(keyAllowsReadToPath(logsKey, p) === false, `read:logs key is DENIED ${p}`);
    ok(keyAllowsReadToPath(auditKey, p) === true, `read:audit key is ALLOWED ${p}`);
  }
  ok(keyAllowsReadToPath(["manage:config"], "/api/security/audit-events") === true, "manage:config is ALLOWED the security audit surface");

  // ── No over-restriction: raw log data + long-tail stay reachable for read:logs ──
  ok(keyAllowsReadToPath(logsKey, "/api/security-logs") === true, "read:logs key STILL reaches /api/security-logs (raw log data — the `pre+'/'` guard prevents /api/security capturing it)");
  ok(keyAllowsReadToPath(logsKey, "/api/logs") === true, "read:logs key still reaches /api/logs");
  ok(keyAllowsReadToPath(logsKey, "/api/health") === true, "unmapped long-tail route stays lenient (/api/health)");
  ok(keyAllowsReadToPath(logsKey, "/api/soar-templates-unrelated") === true, "a name merely PREFIXED by 'soar' but not under /api/soar/ is not captured");

  // ── Bypass rules preserved ────────────────────────────────────────────────
  ok(keyAllowsReadToPath([], "/api/soar/playbooks") === true, "empty-scope (unrestricted) key is governed by owner role, not the floor");
  ok(keyAllowsReadToPath(["admin"], "/api/soar/playbooks") === true, "admin-scope key bypasses the floor");

  // ── The rule uses only real scope ids ─────────────────────────────────────
  for (const s of ["read:soar", "manage:soar", "read:audit", "manage:config"]) {
    ok(VALID_SCOPE_IDS.has(s), `scope '${s}' referenced by the floor is a real catalog scope`);
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  API-key read floor (SOAR + security/audit): ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ SOAR playbooks and the security/audit surface are confined to their read scopes; raw log data is not over-restricted.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
