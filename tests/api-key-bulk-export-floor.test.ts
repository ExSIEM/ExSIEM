/**
 * A scoped API key must not be able to mint and download the entire tenant.
 *
 * An API key authenticates AS ITS OWNER, so the scope list is the only thing
 * confining it. `keyAllowsWriteToPath` / `keyAllowsReadToPath` implement that
 * confinement — but both are LENIENT for unmapped paths, deliberately, so
 * long-tail routes keep working. The bulk-export namespace was unmapped:
 *
 *   POST /api/backups              → unmapped write → coarse floor: ANY write-ish
 *                                    scope passes. `write:logs` ("Ingest logs")
 *                                    could MINT a full backup.
 *   GET  /api/backups              → unmapped read  → allowed. Lists it, with its id.
 *   GET  /api/backups/:id/download → unmapped read  → allowed. Returns the ENTIRE
 *                                    TENANT: every table, only field-level auth
 *                                    redaction (backupService.ts).
 *   GET  /api/exports/:tableName   → unmapped read  → allowed. Dumps any single
 *                                    table wholesale — including
 *                                    security_audit_events, the audit trail itself.
 *
 * So an ingest-only key walked the whole chain, and a read-only key scoped to one
 * data type read every data type. This defeats every other rule in the read floor
 * simultaneously: the floor gates /api/logs, /api/alerts, /api/cases, /api/iocs
 * individually and then left open a route that returns all of them at once. The
 * routes' own comments call these "bulk exfiltration point"s.
 *
 * Fixed with a dedicated `export:data` scope on both floors. Deliberately NOT
 * folded into manage:config — a key that manages integrations has no business
 * dumping the database, and a key that dumps the database is not a config key.
 *
 * Behavioural: drives the REAL exported floor functions, so this exercises the
 * decision the auth middleware actually makes rather than matching source text.
 *
 * Usage: npx tsx tests/api-key-bulk-export-floor.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { keyAllowsReadToPath, keyAllowsWriteToPath, API_KEY_SCOPES, VALID_SCOPE_IDS } =
  await import("../server/apiKeyService");

const DOWNLOAD = "/api/backups/b-123/download";
const LIST = "/api/backups";
const EXPORT_TABLE = "/api/exports/security_audit_events";
const STORAGE = "/api/storage-info";

console.log("\n=== the chain an ingest-only key used to walk ===");
{
  const ingest = ["write:logs"];
  ok(keyAllowsWriteToPath(ingest, "/api/logs"), "an ingest key can still POST /api/logs — its actual purpose");
  ok(!keyAllowsWriteToPath(ingest, LIST),
    "…but can no longer MINT a backup (POST /api/backups was unmapped → coarse write floor)");
  ok(!keyAllowsReadToPath(ingest, LIST), "…nor list backups");
  ok(!keyAllowsReadToPath(ingest, DOWNLOAD),
    "…nor download one, which returns every table in the tenant");
  ok(!keyAllowsReadToPath(ingest, EXPORT_TABLE), "…nor dump a table wholesale");
}

console.log("\n=== a narrowly-scoped READ key is confined to what it was granted ===");
{
  const readLogs = ["read:logs"];
  ok(keyAllowsReadToPath(readLogs, "/api/logs"), "a read:logs key still reads logs");
  ok(!keyAllowsReadToPath(readLogs, DOWNLOAD),
    "…but not the full-tenant backup download (which contains logs AND everything else)");
  ok(!keyAllowsReadToPath(readLogs, EXPORT_TABLE), "…and not a wholesale table export");
  ok(!keyAllowsReadToPath(readLogs, LIST), "…and not the backup listing");

  // The point of the fix: the granular read scopes are only meaningful if the
  // bulk route is closed. Check the whole set the floor otherwise protects.
  for (const [scope, ownPath] of [
    ["read:alerts", "/api/alerts"],
    ["read:cases", "/api/cases"],
    ["read:ioc", "/api/iocs"],
    ["read:audit", "/api/audit-logs"],
    ["read:users", "/api/users"],
  ] as const) {
    ok(keyAllowsReadToPath([scope], ownPath), `${scope} reads ${ownPath}`);
    ok(!keyAllowsReadToPath([scope], DOWNLOAD),
      `…and ${scope} can NOT reach the same data via the backup download`);
  }
}

console.log("\n=== export:data grants exactly the bulk-export namespace ===");
{
  const exporter = ["export:data"];
  ok(keyAllowsWriteToPath(exporter, LIST), "export:data can create a backup");
  ok(keyAllowsReadToPath(exporter, LIST), "…list backups");
  ok(keyAllowsReadToPath(exporter, DOWNLOAD), "…download one");
  ok(keyAllowsReadToPath(exporter, EXPORT_TABLE), "…and export a table");
  // …and nothing else it was not granted.
  ok(!keyAllowsReadToPath(exporter, "/api/users"), "but not the user directory");
  ok(!keyAllowsReadToPath(exporter, "/api/audit-logs"), "…nor the audit trail via its own route");
  ok(!keyAllowsWriteToPath(exporter, "/api/users"), "…nor may it mutate users");
  ok(!keyAllowsWriteToPath(exporter, "/api/integrations"), "…nor reconfigure integrations");
}

console.log("\n=== neither config scope implies bulk export, nor the reverse ===");
{
  // A key that manages integrations has no business dumping the database.
  ok(!keyAllowsReadToPath(["manage:config"], DOWNLOAD),
    "manage:config does NOT grant the full-tenant download");
  ok(!keyAllowsWriteToPath(["manage:config"], LIST), "…nor minting a backup");
  ok(!keyAllowsReadToPath(["read:config"], EXPORT_TABLE), "read:config does NOT grant table exports");
  // Storage metadata IS configuration, so it goes the other way.
  ok(keyAllowsReadToPath(["read:config"], STORAGE), "read:config reads storage settings/metadata");
  ok(keyAllowsReadToPath(["manage:config"], STORAGE), "…so does manage:config");
  ok(!keyAllowsReadToPath(["read:logs"], STORAGE),
    "…but read:logs does not (it leaks the backup directory path, counts and sizes)");
  ok(!keyAllowsReadToPath(["export:data"], STORAGE),
    "…and export:data does not need it either — the two are independent");
}

console.log("\n=== the escape hatches behave as documented ===");
{
  ok(keyAllowsReadToPath(["admin"], DOWNLOAD) && keyAllowsWriteToPath(["admin"], LIST),
    "an `admin` key still bypasses both floors, as designed");
  ok(keyAllowsReadToPath([], DOWNLOAD) && keyAllowsReadToPath(null, DOWNLOAD),
    "an unrestricted (empty-scope) key is still governed by the owner's role, not the floor");
}

console.log("\n=== the scope is real, grantable, and described honestly ===");
{
  ok(VALID_SCOPE_IDS.has("export:data"),
    "export:data is a valid scope id, so a key can actually be minted with it");
  const s = API_KEY_SCOPES.find(x => x.id === "export:data");
  ok(!!s, "…and it is advertised in the key UI catalogue");
  ok(/entire tenant/i.test(s?.description ?? ""),
    "…with a description that says what it really grants");
  ok(s?.group === "Administration", "…grouped with the other administrative scopes");
}

console.log("\n=== sub-paths are covered, not just the exact prefix ===");
for (const p of [
  "/api/backups", "/api/backups/", "/api/backups/abc", "/api/backups/abc/download",
  "/api/exports/users", "/api/exports/security_audit_events?format=csv".split("?")[0],
]) {
  ok(!keyAllowsReadToPath(["read:logs"], p), `read:logs is denied ${p}`);
  ok(keyAllowsReadToPath(["export:data"], p), `export:data is allowed ${p}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
