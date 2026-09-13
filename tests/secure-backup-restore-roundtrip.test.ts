/**
 * Encrypted backup → restore round-trip against a real database.
 *
 * The app's secure backup (server/secureBackupService.ts) is JSON, so every
 * timestamp column round-trips as an ISO *string*. restoreSecureBackup fed those
 * strings straight into Drizzle's insert, whose timestamp mapper calls
 * value.toISOString() — which throws on a string. The per-row try/catch swallowed
 * it, so EVERY row of EVERY table was skipped and restore silently recovered ZERO
 * rows: a backup you could create but never restore. This is the disaster-recovery
 * path, so a silent no-op is the worst possible failure — it looks like it worked.
 *
 * This test seeds a marker row, backs up, DELETES the row (simulated loss),
 * restores, and asserts the row is actually back — plus the two security
 * properties restore must hold: the passphrase gate, and tenant-forcing (every
 * restored row is stamped with the caller's tenant, so a backup file cannot
 * inject into another tenant). Reverting the date-revive fix drops the restore to
 * 0 rows and fails "the lost row is restored".
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * Run: DATABASE_URL=... npx tsx tests/secure-backup-restore-roundtrip.test.ts
 */
import { randomUUID } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem";
process.env.DATABASE_URL = DATABASE_URL;
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-" + "x".repeat(20);
// A writable backup directory, as tests/secure-backup-whole-file sets one:
// the default is /var/lib/exsiem/backups, which install.sh creates for the
// service user and a CI runner cannot write. Without this createSecureBackup
// recorded the EACCES on the backup row, storagePath came back undefined,
// and the first assertion below was the only honest line in the run.
if (!process.env.BACKUP_DIR) process.env.BACKUP_DIR = mkdtempSync(join(tmpdir(), "exsiem-rt-"));

let pass = 0, fail = 0;
const ok = (n: string, c: boolean, d = "") => { if (c) { pass++; console.log(`  ✓ ${n}${d ? " — " + d : ""}`); } else { fail++; console.log(`  ✗ FAIL: ${n}${d ? " — " + d : ""}`); } };

async function main() {
  // Probe reachability first so an absent DB SKIPs rather than fails.
  const pg = (await import("pg")).default;
  const probe = new pg.Client({ connectionString: DATABASE_URL });
  try { await probe.connect(); await probe.query("select 1"); await probe.end(); }
  catch (e: any) { console.log(`\n⏭  SKIP — no reachable Postgres at DATABASE_URL (${e?.message ?? e}).\n`); process.exit(0); }

  const { createSecureBackup, decryptBackup, restoreSecureBackup } = await import("../server/secureBackupService");
  const { db } = await import("../server/db");
  const { correlationRules } = await import("../shared/schema");
  const { eq, and, like } = await import("drizzle-orm");

  const TENANT = "default";
  const PASS = "Correct-Horse-Battery-Staple-42";
  const marker = `backup-rt-${Date.now()}`;
  const seedId = randomUUID();

  await db.insert(correlationRules).values({
    id: seedId, tenantId: TENANT, name: marker, description: "backup round-trip test",
    ruleType: "threshold", conditions: { field: "message", op: "contains", value: "x" },
    severity: "medium", enabled: true,
  } as any).onConflictDoNothing();
  ok("seed a marker correlation rule", (await db.select().from(correlationRules).where(eq(correlationRules.id, seedId))).length === 1);

  const meta = await createSecureBackup(PASS, "roundtrip-test", TENANT);
  ok("createSecureBackup completes", meta.status === "completed", `${meta.totalRecords} records`);
  ok("backup has a storage path", !!meta.storagePath);
  const path = meta.storagePath!;

  ok("wrong passphrase is rejected (decrypt → null)", (await decryptBackup(path, "wrong-passphrase-xyz")) === null);
  const dec = await decryptBackup(path, PASS);
  ok("correct passphrase decrypts", !!dec?.tables);

  await db.delete(correlationRules).where(eq(correlationRules.id, seedId));
  ok("marker row deleted (simulated loss)", (await db.select().from(correlationRules).where(eq(correlationRules.id, seedId))).length === 0);

  const res = await restoreSecureBackup(path, PASS, TENANT, { mode: "merge" });
  // The core regression: restore must actually recover rows, not silently skip
  // every one on a string-timestamp insert throw.
  ok("restore recovers rows (not a silent zero)", res.totalRestored > 0, `restored ${res.totalRestored}, skipped ${JSON.stringify(res.skipped)}`);
  ok("restore reports no per-row errors", res.errors.length === 0, res.errors.slice(0, 2).join(" | "));
  const back = await db.select().from(correlationRules).where(eq(correlationRules.id, seedId));
  ok("the lost row is restored", back.length === 1 && (back[0] as any).name === marker);
  ok("restored row carries the correct (forced) tenant", back.length === 1 && (back[0] as any).tenantId === TENANT);

  // cleanup
  await db.delete(correlationRules).where(and(eq(correlationRules.tenantId, TENANT), like(correlationRules.name, "backup-rt-%")));

  try {
    const { unlink } = await import("node:fs/promises");
    if (path) await unlink(path).catch(() => {});
  } catch {}

  console.log(`\n=== secure backup restore round-trip: ${pass} passed, ${fail} failed ===`);
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
