/** ExSIEM — release regression test. */
/**
 * OPS-07 / OPS-08 / OPS-09 / OPS-20 — a backup is a recovery point only when it
 * is complete, and a restore reports what it actually did, inside its tenant.
 *
 * OPS-07: a table whose export threw became `[]` plus an "(error)" suffix, and
 *   both backup services then recorded the backup 'completed', non-truncated.
 * OPS-08: merge restore counted an ON CONFLICT DO NOTHING no-op as restored.
 * OPS-09: replace restore's ON CONFLICT (id) DO UPDATE had no ownership
 *   predicate — a globally conflicting id owned by ANOTHER tenant was rewritten
 *   into the restoring tenant.
 * OPS-20: nothing said the in-app backup is a scoped application export.
 *
 * Live: needs DATABASE_URL pointing at a scratch database with the ExSIEM
 * schema pushed (`node tools/db-push.cjs`). It creates two tenants of its own
 * and removes them afterwards.
 *
 * Run: DATABASE_URL=... npx tsx tests/ops-backup-restore-integrity.test.ts
 */
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

console.log("\n── source: both services fail closed and restore is ownership-predicated ──");
{
  const sec = readFileSync(join(process.cwd(), "server", "secureBackupService.ts"), "utf8");
  const plain = readFileSync(join(process.cwd(), "server", "backupService.ts"), "utf8");
  ok(/failedTables\.length > 0\)[\s\S]{0,200}throw new Error/.test(plain), "backupService throws (→ status failed, no file) when any table export failed");
  ok(/failedTables\.length > 0\)[\s\S]{0,200}throw new Error/.test(sec), "secureBackupService does the same");
  ok(/setWhere: eq\(tenantCol, tenantId\)/.test(sec), "replace restore only updates a conflicting row this tenant owns");
  ok(/recoveryScope/.test(plain) && /BACKUP_RECOVERY_SCOPE/.test(sec), "both archives declare their recovery scope");
}

async function live() {
  if (!requireLiveDb("OPS-07/08/09 live backup/restore")) return;
  const backupDir = mkdtempSync(join(tmpdir(), "ops-backup-"));
  process.env.BACKUP_DIR = backupDir;
  process.env.FIELD_ENCRYPTION_KEY ||= "ops-gate-backup-key-0123456789abcdefghijklmnop";
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const sec = await import("../server/secureBackupService");
  const plainSvc = await import("../server/backupService");
  const A = `ops-a-${randomUUID().slice(0, 8)}`;
  const B = `ops-b-${randomUUID().slice(0, 8)}`;
  const ruleId = `ops-rule-${randomUUID().slice(0, 8)}`;
  const pass = "correct horse battery staple";
  try {
    for (const t of [A, B]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@example.invalid"})`);
    await db.execute(sql`INSERT INTO ip_access_rules (id, tenant_id, rule_type, ip_address) VALUES (${ruleId}, ${A}, 'deny', '203.0.113.7')`);

    console.log("\n── OPS-07: a table that cannot be exported fails the backup ──");
    await db.execute(sql`ALTER TABLE alerts RENAME TO alerts_ops_hidden`);
    let brokenSecure: any, brokenPlain: any;
    try {
      brokenSecure = await sec.createSecureBackup(pass, "ops-gate", A);
      brokenPlain = await plainSvc.createDatabaseBackup("ops-gate", A);
    } finally {
      await db.execute(sql`ALTER TABLE alerts_ops_hidden RENAME TO alerts`);
    }
    ok(brokenSecure.status === "failed" && !brokenSecure.storagePath && (brokenSecure.failedTables ?? []).some((f: any) => f.table === "alerts"),
      `secure backup → failed, no file, failedTables names alerts (got status=${brokenSecure.status} path=${brokenSecure.storagePath ?? "none"})`);
    ok(brokenPlain.status === "failed" && !brokenPlain.storagePath && /alerts/.test(brokenPlain.error ?? ""),
      `plain backup → failed, no file, error names alerts (got status=${brokenPlain.status})`);

    const good: any = await sec.createSecureBackup(pass, "ops-gate", A);
    ok(good.status === "completed" && !!good.storagePath, "with every table readable the backup completes");

    console.log("\n── OPS-08: restore counts come from what the database did ──");
    let r: any = await sec.restoreSecureBackup(good.storagePath, pass, A, { mode: "merge" });
    ok(r.outcome?.ipAccessRules?.existing === 1 && r.outcome?.ipAccessRules?.inserted === 0 && (r.restored.ipAccessRules ?? 0) === 0,
      `merge over an existing row → existing=1, restored=0 (got ${JSON.stringify(r.outcome?.ipAccessRules)})`);
    ok(r.ok === true, "…and that is a complete restore (the row is present)");
    await db.execute(sql`DELETE FROM ip_access_rules WHERE id = ${ruleId}`);
    r = await sec.restoreSecureBackup(good.storagePath, pass, A, { mode: "merge" });
    ok(r.outcome?.ipAccessRules?.inserted === 1 && r.restored.ipAccessRules === 1, "merge over a missing row → inserted=1");

    console.log("\n── OPS-09: never overwrite or absorb another tenant's row ──");
    await db.execute(sql`UPDATE ip_access_rules SET tenant_id = ${B}, description = 'tenant B owns this id' WHERE id = ${ruleId}`);
    r = await sec.restoreSecureBackup(good.storagePath, pass, A, { mode: "replace" });
    const after: any = (await db.execute(sql`SELECT tenant_id, description FROM ip_access_rules WHERE id = ${ruleId}`)).rows[0];
    ok(after?.tenant_id === B && after?.description === "tenant B owns this id",
      `replace restore left tenant B's row untouched (tenant=${after?.tenant_id})`);
    ok(r.outcome?.ipAccessRules?.conflicted === 1 && r.ok === false, `…reports it as conflicted and the restore as not ok (got ${JSON.stringify(r.outcome?.ipAccessRules)}, ok=${r.ok})`);
    r = await sec.restoreSecureBackup(good.storagePath, pass, A, { mode: "merge" });
    ok(r.outcome?.ipAccessRules?.conflicted === 1 && r.ok === false, "merge also reports a foreign-owned id as conflicted, not 'existing'");
    r = await sec.restoreSecureBackup(good.storagePath, pass, B, { mode: "replace" });
    ok(r.ok === false && r.totalRestored === 0 && r.errors.some((e: string) => /tenant mismatch/.test(e)),
      "tenant A's archive is refused when restored into tenant B");

    console.log("\n── OPS-20: the archive says what it is ──");
    const dec: any = await sec.decryptBackup(good.storagePath, pass);
    ok(dec?.metadata?.recoveryScope?.wholeDeploymentRecovery === false && dec.metadata.recoveryScope.excludes.some((x: string) => /audit_checkpoints/.test(x)),
      "the archive's metadata carries the recovery scope, including that audit checkpoints are excluded");
    ok(dec?.metadata?.tenantId === A, "…and the tenant it was taken from");
  } finally {
    await db.execute(sql`DELETE FROM ip_access_rules WHERE id = ${ruleId}`).catch(() => {});
    await db.execute(sql`DELETE FROM backup_records WHERE tenant_id IN (${A}, ${B})`).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${A}, ${B})`).catch(() => {});
    rmSync(backupDir, { recursive: true, force: true });
  }
}

await live();
console.log(`\nOPS backup/restore integrity: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
