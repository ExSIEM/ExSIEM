/**
 * Full-backup truncation must be surfaced in the API/history (item #235).
 *
 * The backup engines (backupService.createDatabaseBackup and
 * secureBackupService.createSecureBackup) cap each table at BACKUP_ROW_CAP rows.
 * Previously the truncation was recorded ONLY inside the backup file's own JSON
 * metadata — the returned BackupMetadata, the persisted backup_records row, and
 * every API response reported a clean "completed", so an operator believed they
 * had a complete backup when they didn't.
 *
 * Fix (additive — status stays "completed" so existing consumers keep working):
 *   - `truncated: boolean` + `truncatedTables: BackupTruncation[]` (table,
 *     rowsKept, rowsTotal, rowsDropped, reason) on the result object,
 *   - persisted in a new backup_records.truncated_tables JSONB column
 *     (CREATE TABLE + ALTER TABLE ... ADD COLUMN IF NOT EXISTS migration),
 *   - mapped back out by getBackupHistory / getSecureBackupHistory,
 *   - echoed by the routes and rendered as an amber "Partial" badge.
 *
 * Behavioral (round-trip through a real Postgres) + source-invariant for the
 * parts that can't run without a 100k-row dataset (the cap itself).
 * Run: npx tsx tests/backup-truncation-surfacing.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@localhost:5432/exsiem";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(40);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; console.log(`  ❌ FAIL: ${msg}`); }
}

async function main() {
  // ── Source invariants (row-cap detection → metadata propagation) ──────────
  console.log("\n=== source: createDatabaseBackup propagates truncation ===");
  const svc = readFileSync(join(__dirname, "..", "server", "backupService.ts"), "utf8");
  ok(/export interface BackupTruncation/.test(svc) &&
     /rowsKept:\s*number/.test(svc) && /rowsDropped:\s*number \| null/.test(svc) &&
     /reason:\s*string/.test(svc),
    "BackupTruncation detail type exists (table/rowsKept/rowsDropped/reason)");
  ok(/truncated\?:\s*boolean/.test(svc) && /truncatedTables\?:\s*BackupTruncation\[\]/.test(svc),
    "BackupMetadata carries truncated + truncatedTables (additive)");
  ok(/metadata\.truncated = truncatedTables\.length > 0/.test(svc) &&
     /metadata\.truncatedTables = truncatedTables/.test(svc),
    "createDatabaseBackup sets truncated/truncatedTables on the RESULT object before the final persist");
  ok(/truncated_tables JSONB NOT NULL DEFAULT '\[\]'::jsonb/.test(svc),
    "backup_records DDL includes the truncated_tables column");
  ok(/ALTER TABLE backup_records ADD COLUMN IF NOT EXISTS truncated_tables/.test(svc),
    "additive migration for pre-existing deployments (ADD COLUMN IF NOT EXISTS)");
  // The persist statement must write the column and the row mapper must read it.
  ok(/INSERT INTO backup_records[^`]*truncated_tables/.test(svc.slice(svc.indexOf("async function persistPlainBackup"))),
    "persistPlainBackup writes truncated_tables");
  const mapper = svc.slice(svc.indexOf("function rowToPlainMeta"), svc.indexOf("async function persistPlainBackup"));
  ok(/truncated:/.test(mapper) && /truncatedTables/.test(mapper),
    "rowToPlainMeta maps truncated + truncatedTables back out of the row");

  console.log("\n=== source: createSecureBackup propagates truncation ===");
  const sec = readFileSync(join(__dirname, "..", "server", "secureBackupService.ts"), "utf8");
  ok(/truncated\?:\s*boolean/.test(sec) && /truncatedTables\?:\s*BackupTruncation\[\]/.test(sec),
    "SecureBackupMetadata carries truncated + truncatedTables");
  ok(/metadata\.truncated = truncatedTables\.length > 0/.test(sec) &&
     /metadata\.truncatedTables = truncatedTables/.test(sec),
    "createSecureBackup sets truncated/truncatedTables on the result before persisting");
  ok(/truncated_tables = EXCLUDED\.truncated_tables/.test(sec),
    "persistSecureBackup upserts truncated_tables");

  console.log("\n=== source: routes + client surface it ===");
  const routes = readFileSync(join(__dirname, "..", "server", "backupRoutes.ts"), "utf8");
  // Assert the PROPERTY, not one spelling of it. This pinned
  // `action: "backup_created"` as a literal, and the route selects the action
  // dynamically — `status === 'completed' ? "backup_created" : "backup_failed"` —
  // so it failed on code that records `truncated` correctly. An external audit
  // spent time disproving it and classified it as a brittle source-shape test,
  // which it was: a gate that fails on correct code gets deleted, taking the real
  // check with it.
  const backupAudit = /auditLog\(SecurityEvents\.DATA_EXPORT, \{[^}]*backup_created[^}]*\}/.exec(routes)?.[0] ?? "";
  ok(backupAudit.length > 0, "the backup route emits a DATA_EXPORT audit event");
  ok(/truncated:/.test(backupAudit),
    "…and that event records the truncated flag, whichever action name it selects");
  ok(/backup_failed/.test(backupAudit),
    "…control: the action really is chosen dynamically, which is why the literal match was wrong");
  const soc = readFileSync(join(__dirname, "..", "server", "routes", "socOperations.ts"), "utf8");
  ok(/truncated: metadata\.truncated === true/.test(soc) && /truncatedTables: metadata\.truncatedTables \?\? \[\]/.test(soc),
    "secure-backup POST response includes truncated + truncatedTables");
  ok(/truncated: h\.truncated === true/.test(soc),
    "secure-backup history response includes truncated");
  const client = readFileSync(join(__dirname, "..", "client", "src", "pages", "backup-dashboard.tsx"), "utf8");
  ok(/backup\.status === "completed" && backup\.truncated/.test(client) && /Partial/.test(client),
    "backup dashboard renders a distinct Partial badge for truncated backups");
  ok(/backup\.status === "completed" && !backup\.truncated/.test(client),
    "green Completed badge is reserved for NON-truncated backups");

  // ── Behavioral: truncation detail round-trips through backup_records ──────
  console.log("\n=== behavioral: history round-trip (real Postgres) ===");
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { ensureBackupTable, getBackupHistory } = await import("../server/backupService");
  const { getSecureBackupHistory } = await import("../server/secureBackupService");

  await ensureBackupTable();
  const T = `trunc-test-${Date.now()}`;
  const idPartial = `backup-trunc-${Date.now()}`;
  const idFull = `backup-full-${Date.now()}`;
  const idSecure = `secure-trunc-${Date.now()}`;
  const detail = [{ table: "alerts", rowsKept: 100000, rowsTotal: 123456, rowsDropped: 23456, reason: "per-table row cap (100000) reached" }];
  try {
    // Simulate what a capped createDatabaseBackup persists (the cap itself
    // needs >100k rows — not feasible in a unit test) and assert the history
    // API distinguishes it from a complete backup.
    await db.execute(sql`
      INSERT INTO backup_records (id, tenant_id, kind, status, tables, total_records, size_bytes, truncated_tables)
      VALUES (${idPartial}, ${T}, 'plain', 'completed', '["alerts"]'::jsonb, 100000, 12345, ${JSON.stringify(detail)}::jsonb),
             (${idFull}, ${T}, 'plain', 'completed', '["alerts"]'::jsonb, 42, 999, '[]'::jsonb),
             (${idSecure}, ${T}, 'secure', 'completed', '["alerts"]'::jsonb, 100000, 12345, ${JSON.stringify(detail)}::jsonb)
    `);

    const history = await getBackupHistory(T);
    const partial = history.find(b => b.id === idPartial);
    const full = history.find(b => b.id === idFull);
    ok(!!partial && !!full, "both plain backups listed by getBackupHistory");
    ok(partial?.truncated === true, "capped backup reports truncated=true in history");
    ok(partial?.truncatedTables?.length === 1 &&
       partial?.truncatedTables?.[0].table === "alerts" &&
       partial?.truncatedTables?.[0].rowsDropped === 23456 &&
       /row cap/.test(partial?.truncatedTables?.[0].reason ?? ""),
      "truncation detail (which table, rows dropped, why) round-trips through the history row");
    ok(full?.truncated === false && (full?.truncatedTables?.length ?? 0) === 0,
      "complete backup reports truncated=false — clearly distinguishable");
    ok(partial?.status === "completed",
      "status stays 'completed' (additive contract — existing consumers unbroken)");

    const secHistory = await getSecureBackupHistory(T);
    const securePartial = secHistory.find(b => b.id === idSecure);
    ok(securePartial?.truncated === true &&
       securePartial?.truncatedTables?.[0]?.rowsDropped === 23456,
      "secure-backup history carries the same truncation detail");
  } finally {
    await db.execute(sql`DELETE FROM backup_records WHERE tenant_id = ${T}`).catch(() => {});
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0); // db pool keeps the loop alive; exit explicitly
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
