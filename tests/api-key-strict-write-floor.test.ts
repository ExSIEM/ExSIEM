/**
 * Opt-in strict write-floor for API keys (deferred design item from the API-key
 * audit: MEDIUM — coarse write-floor lets any write-ish scope mutate an UNMAPPED
 * namespace).
 *
 * By default, an unmapped mutating path falls back to the coarse floor (any
 * write-ish scope passes) so long-tail scoped-key integrations keep working — a
 * hard default-deny would be a breaking change. EXSIEM_APIKEY_STRICT_WRITE_FLOOR
 * opts a deployment into a strict posture: an explicit-scope key may mutate an
 * unmapped path only if it holds a management scope (manage:*), so a narrow e.g.
 * write:logs key can no longer reach an unmapped admin namespace. MAPPED paths,
 * admin-scope, and unrestricted (empty-scope) keys behave identically either way.
 *
 * Usage: npx tsx tests/api-key-strict-write-floor.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { keyAllowsWriteToPath, apiKeyStrictWriteFloorEnabled } = await import("../server/apiKeyService");

const UNMAPPED = "/api/some-unmapped-admin-thing"; // not in WRITE_PATH_RULES

console.log("\n=== default (flag off): coarse floor preserved ===");
delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;
ok(apiKeyStrictWriteFloorEnabled() === false, "strict floor is off by default");
ok(keyAllowsWriteToPath(["write:logs"], UNMAPPED) === true,
  "a write:logs key MAY write an unmapped path (coarse floor, no breakage)");
ok(keyAllowsWriteToPath(["use:ai"], UNMAPPED) === true, "any write-ish scope passes on unmapped (default)");

console.log("\n=== strict (flag on): unmapped writes require manage:* ===");
process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = "true";
ok(apiKeyStrictWriteFloorEnabled() === true, "flag parses truthy");
ok(keyAllowsWriteToPath(["write:logs"], UNMAPPED) === false,
  "a narrow write:logs key is DENIED an unmapped path in strict mode");
ok(keyAllowsWriteToPath(["use:ai"], UNMAPPED) === false, "use:ai is denied an unmapped path in strict mode");
ok(keyAllowsWriteToPath(["manage:config"], UNMAPPED) === true,
  "a manage:* key MAY write an unmapped path in strict mode");
ok(keyAllowsWriteToPath(["admin"], UNMAPPED) === true, "admin scope always passes");
ok(keyAllowsWriteToPath([], UNMAPPED) === true, "unrestricted (empty-scope) key always passes");
ok(keyAllowsWriteToPath(null, UNMAPPED) === true, "null scopes = unrestricted");

console.log("\n=== MAPPED paths behave identically regardless of the flag ===");
for (const strict of ["true", ""]) {
  if (strict) process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = strict;
  else delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;
  const label = strict ? "strict" : "default";
  ok(keyAllowsWriteToPath(["write:logs"], "/api/logs") === true, `${label}: write:logs → /api/logs allowed (mapped)`);
  ok(keyAllowsWriteToPath(["write:logs"], "/api/users") === false, `${label}: write:logs → /api/users denied (mapped)`);
  ok(keyAllowsWriteToPath(["manage:users"], "/api/users") === true, `${label}: manage:users → /api/users allowed (mapped)`);
}

console.log("\n=== flag accepts common truthy spellings ===");
for (const v of ["true", "1", "yes", "on", "TRUE"]) {
  process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = v;
  ok(apiKeyStrictWriteFloorEnabled() === true, `'${v}' enables strict mode`);
}
for (const v of ["false", "0", "off", ""]) {
  process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = v;
  ok(apiKeyStrictWriteFloorEnabled() === false, `'${v}' leaves strict mode off`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
