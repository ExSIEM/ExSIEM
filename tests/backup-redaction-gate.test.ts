/**
 * Fail-closed redaction gate for the per-table export (`exportTableData`).
 *
 * The `/api/exports/:tableName` download is an UNENCRYPTED dump. `exportTableData`
 * strips a fixed set of secret columns (`BACKUP_REDACTED_FIELDS`) before
 * serialising. The risk is drift: someone adds a new exported table, or a new
 * secret column to an already-exported table, and forgets to add it to the
 * redaction map — silently leaking cleartext secrets in a downloadable file.
 *
 * This test enumerates the ACTUAL Drizzle columns of every table `exportTableData`
 * exposes and fails the build if any column whose name looks like a secret
 * (/secret|password|token|hash|credential|key/i) is absent from the redaction map.
 * It is source-invariant for the two things it guards (the exposed-table set and
 * the redaction map are both parsed from backupService.ts), so it can't drift out
 * of sync with the implementation.
 *
 * Usage: npx tsx tests/backup-redaction-gate.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { getTableColumns } from "drizzle-orm";
import * as schema from "../shared/schema";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const SECRET_RE = /secret|password|token|hash|credential|key/i;
/**
 * …but a timestamp is not a secret. `tenants.forwarderSecretSetAt` records WHEN
 * a forwarder secret was issued, and matched the heuristic purely on the word
 * "secret" in its name. Excluding columns whose names end in a timestamp suffix
 * keeps the rule general rather than growing a list of specific exemptions —
 * and the value itself is a date, so redacting it would protect nothing.
 */
const TIMESTAMP_SUFFIX_RE = /(^|[a-z])(At|_at)$/;

const src = readFileSync(join(__dirname, "..", "server", "backupService.ts"), "utf8");

// --- Parse BACKUP_REDACTED_FIELDS { tableName: [ "col", ... ], ... } ---
function parseRedactionMap(): Record<string, string[]> {
  const start = src.indexOf("const BACKUP_REDACTED_FIELDS");
  const block = src.slice(start, src.indexOf("};", start) + 2);
  const map: Record<string, string[]> = {};
  const entryRe = /(\w+)\s*:\s*\[([^\]]*)\]/g;
  let m: RegExpExecArray | null;
  while ((m = entryRe.exec(block))) {
    const cols = [...m[2].matchAll(/["']([^"']+)["']/g)].map(c => c[1]);
    map[m[1]] = cols;
  }
  return map;
}

// --- Parse the exposed table maps (tenantedTableMap + globalTableMap):
//     entries of form `snake_name: schemaVar` or shorthand `schemaVar`. ---
function parseExposedTables(): Record<string, string> {
  const result: Record<string, string> = {};
  for (const mapName of ["tenantedTableMap", "globalTableMap"]) {
    const start = src.indexOf(`const ${mapName}`);
    ok(start !== -1, `${mapName} is present in backupService.ts`);
    // body up to the closing `};`
    const brace = src.indexOf("{", start);
    const end = src.indexOf("};", brace);
    const body = src.slice(brace + 1, end);
    // strip type annotation lines / comments, split on commas
    for (const rawTok of body.split(",")) {
      const tok = rawTok.replace(/\/\/.*$/gm, "").trim();
      if (!tok) continue;
      const withColon = tok.match(/^(\w+)\s*:\s*(\w+)$/);
      if (withColon) { result[withColon[1]] = withColon[2]; continue; }
      const shorthand = tok.match(/^(\w+)$/);
      if (shorthand) { result[shorthand[1]] = shorthand[1]; }
    }
  }
  return result;
}

const redactionMap = parseRedactionMap();
const exposed = parseExposedTables();

console.log("\n=== backup export redaction gate ===");
ok(Object.keys(redactionMap).length > 0, "BACKUP_REDACTED_FIELDS parsed with entries");
ok(Object.keys(exposed).length > 0, "exposed-table maps parsed with entries");

for (const [tableName, schemaVar] of Object.entries(exposed)) {
  const table = (schema as any)[schemaVar];
  ok(!!table, `exposed table '${tableName}' resolves to schema.${schemaVar}`);
  if (!table) continue;
  const cols = Object.keys(getTableColumns(table));
  const secretCols = cols.filter(c => SECRET_RE.test(c) && !TIMESTAMP_SUFFIX_RE.test(c));
  const redacted = redactionMap[tableName] || [];
  for (const col of secretCols) {
    ok(
      redacted.includes(col),
      `secret-looking column '${tableName}.${col}' is in BACKUP_REDACTED_FIELDS`,
    );
  }
}

// Sanity: the redaction map must actually name real columns (a typo'd entry is a
// silent no-op, exactly the bug the map's own comment warns about).
for (const [tableName, cols] of Object.entries(redactionMap)) {
  // find any exposed schema var for this table; api_keys is redacted but not
  // exported, so look it up directly by a best-effort camelCase guess too.
  const schemaVar = exposed[tableName]
    || tableName.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
  const table = (schema as any)[schemaVar];
  if (!table) continue; // not resolvable (e.g. non-exported); skip silently
  const real = new Set(Object.keys(getTableColumns(table)));
  for (const col of cols) {
    ok(real.has(col), `redaction entry '${tableName}.${col}' names a real column (not a no-op typo)`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
