/** ExSIEM — release regression test. */
/**
 * OPS-20 (round 2) — the in-app secure backup carries what a tenant archive
 * CAN carry towards recovery, and its recoveryScope says exactly that.
 *
 *   - tenant_content_opt_outs: exported and restored (own tenant's rows).
 *   - tenant hierarchy: the tenant's parent link and its children's links are
 *     carried and compared on restore, never written (superadmin-only).
 *   - audit checkpoints: the signatures of the checkpoints that sealed the
 *     archived audit events are carried. Restore keeps an event's seal mark
 *     only when the live checkpoint at that seq is the SAME signed checkpoint
 *     — and the event's created_at is restored to the microsecond, so the
 *     original signed history verifies again. Against a different checkpoint
 *     at that seq (the chain rebuilt) the mark is cleared and the event is
 *     re-sealed; keeping it made verification report tampering on an honest
 *     trail.
 *   - key references: fingerprints of FIELD_ENCRYPTION_KEY, the audit signing
 *     key and the cold keyring ids — never the keys — compared on restore.
 *
 * Live: needs DATABASE_URL pointing at a DISPOSABLE database with the ExSIEM
 * schema pushed. It DELETES every row of audit_checkpoints and
 * security_audit_events (the audit chain is one per deployment; a round-trip
 * of seal state cannot be exercised beside somebody else's chain).
 *
 * Run: DATABASE_URL=... npx tsx tests/ops-backup-recovery-references.test.ts
 */
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const KEY = "ops20-gate-field-key-0123456789abcdefghijklmnopqrstuv";
process.env.FIELD_ENCRYPTION_KEY = KEY;          // auditSeal reads its signing key at import
process.env.AUDIT_SEAL_SETTLE_MS = "0";

console.log("\n── source: scope names what is carried and what is not ──");
{
  const sec = readFileSync(join(process.cwd(), "server", "secureBackupService.ts"), "utf8");
  ok(/references:\s*\[/.test(sec) && /tenantContentOptOuts/.test(sec), "BACKUP_RECOVERY_SCOPE lists references and restores opt-outs");
}

async function live() {
  if (!requireLiveDb("OPS-20 backup recovery references")) return;
  const backupDir = mkdtempSync(join(tmpdir(), "ops20-backup-"));
  process.env.BACKUP_DIR = backupDir;
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const sec = await import("../server/secureBackupService");
  const seal = await import("../server/auditSeal");
  const hier = await import("../server/tenantHierarchy");
  const P = `ops20-p-${randomUUID().slice(0, 8)}`;
  const A = `ops20-a-${randomUUID().slice(0, 8)}`;
  const C = `ops20-c-${randomUUID().slice(0, 8)}`;
  const pass = "correct horse battery staple";
  const rows = async (q: any) => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };
  const resetChain = async () => {
    await db.execute(sql`DELETE FROM audit_checkpoints`);
    await db.execute(sql`DELETE FROM security_audit_events`);
  };
  // created_at with non-zero microseconds, an hour back (well past any settle lag)
  const auditEvent = async (tenant: string, n: number) => {
    const id = randomUUID();
    await db.execute(sql`INSERT INTO security_audit_events (id, event_type, severity, source, description, details, tenant_id, outcome, created_at)
      VALUES (${id}, 'ops20_probe', 'info', 'ops20-gate', ${`event ${n}`}, ${JSON.stringify({ n, k: "v" })}::jsonb, ${tenant}, 'success',
              date_trunc('second', LOCALTIMESTAMP) - interval '1 hour' + (${n * 1000 + 123} || ' microseconds')::interval)`);
    return id;
  };
  try {
    for (const t of [P, A, C]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@example.invalid"})`);
    await hier.setTenantParent(A, P, { parentAccess: "triage" }, null);
    await hier.setTenantParent(C, A, {}, null);
    await db.execute(sql`INSERT INTO tenant_content_opt_outs (tenant_id, content_type, content_id, reason) VALUES (${A}, 'correlation_rule', 'ops20-rule', 'gate')`);
    await resetChain();
    const ev = [await auditEvent(A, 1), await auditEvent(A, 2), await auditEvent(A, 3)];
    const s1 = await seal.sealAuditLog();
    ok(!!s1 && s1.rowCount === 3, `the three events are sealed (got ${JSON.stringify(s1)})`);
    ok((await seal.verifyAuditLog()).ok, "the trail verifies before backup");

    const b: any = await sec.createSecureBackup(pass, "ops20-gate", A);
    ok(b.status === "completed" && !!b.storagePath, `backup completes (got ${b.status} ${b.error ?? ""})`);
    const dec: any = await sec.decryptBackup(b.storagePath, pass);
    const ref = dec?.metadata?.recovery;
    const liveCp = (await rows(sql`SELECT seq, signature FROM audit_checkpoints ORDER BY seq`))[0];

    console.log("\n── the archive carries the references ──");
    ok(ref?.auditCheckpoints?.length === 1 && ref.auditCheckpoints[0].seq === Number(liveCp.seq) && ref.auditCheckpoints[0].signature === liveCp.signature,
      "the checkpoint that sealed the archived events, by seq and signature");
    ok(ref?.tenantHierarchy?.parent?.parentTenantId === P && ref.tenantHierarchy.parent.parentAccess === "triage"
      && ref.tenantHierarchy.children.length === 1 && ref.tenantHierarchy.children[0].tenantId === C,
      `the parent link (with its settings) and the child link (got ${JSON.stringify(ref?.tenantHierarchy)})`);
    ok((dec?.tables?.tenantContentOptOuts ?? []).length === 1, "the tenant's content opt-out");
    const expectRef = "sha256:" + createHash("sha256").update(`exsiem-backup-key-ref\0field-encryption\0${KEY}`).digest("hex").slice(0, 16);
    ok(ref?.keyReferences?.fieldEncryptionKey === expectRef && ref.keyReferences.auditSigningKey.source === "FIELD_ENCRYPTION_KEY",
      "a fingerprint of FIELD_ENCRYPTION_KEY and the signing key's source");
    ok(!JSON.stringify(dec).includes(KEY), "…and never the key itself");
    const scope = dec?.metadata?.recoveryScope;
    ok(scope?.wholeDeploymentRecovery === false && scope.includes.includes("tenantContentOptOuts")
      && scope.references.some((x: string) => /audit checkpoints/.test(x)) && scope.references.some((x: string) => /hierarchy/.test(x))
      && scope.excludes.some((x: string) => /audit_checkpoints table/.test(x)),
      "recoveryScope: opt-outs included; checkpoints/hierarchy/keys referenced; the checkpoint table itself still excluded");

    console.log("\n── same deployment, events lost: the original signed history verifies again ──");
    await db.execute(sql`DELETE FROM security_audit_events WHERE tenant_id = ${A}`);
    ok(!(await seal.verifyAuditLog()).ok, "with the sealed events deleted, verification fails (as it must)");
    let r: any = await sec.restoreSecureBackup(b.storagePath, pass, A, { mode: "merge" });
    ok(r.ok && r.outcome?.securityAuditEvents?.inserted === 3, `restore re-inserts the 3 events (got ${JSON.stringify(r.outcome?.securityAuditEvents)})`);
    ok(r.recovery?.auditAnchors?.present === 1 && r.recovery.auditAnchors.marksKept === 3 && r.recovery.auditAnchors.marksCleared === 0,
      `their checkpoint is present, marks kept (got ${JSON.stringify(r.recovery?.auditAnchors)})`);
    const v1 = await seal.verifyAuditLog();
    ok(v1.ok, `the trail verifies under the ORIGINAL checkpoint (failures: ${JSON.stringify(v1.failures).slice(0, 300)})`);

    console.log("\n── chain rebuilt: a different checkpoint at that seq is not joined ──");
    await resetChain();
    await auditEvent(P, 9);
    const s2 = await seal.sealAuditLog();
    ok(!!s2 && s2.seq === Number(liveCp.seq), `a new chain's checkpoint now holds seq ${liveCp.seq} (got ${JSON.stringify(s2)})`);
    r = await sec.restoreSecureBackup(b.storagePath, pass, A, { mode: "merge" });
    ok(r.recovery?.auditAnchors?.different === 1 && r.recovery.auditAnchors.marksCleared === 3 && r.recovery.auditAnchors.marksKept === 0,
      `the archived checkpoint is reported replaced and the 3 marks cleared (got ${JSON.stringify(r.recovery?.auditAnchors)})`);
    ok(r.recovery.warnings.some((w: string) => /do not verify under their original signed history/.test(w)), "…and the restore says so");
    const marks = await rows(sql`SELECT count(*)::int AS n FROM security_audit_events WHERE tenant_id = ${A} AND sealed_seq IS NOT NULL`);
    ok(marks[0].n === 0, `restored events carry no foreign seal mark (got ${marks[0].n})`);
    const v2 = await seal.verifyAuditLog();
    ok(v2.ok, `the live trail still verifies — no false tamper alarm (failures: ${JSON.stringify(v2.failures).slice(0, 300)})`);
    await seal.sealAuditLog();
    ok((await seal.verifyAuditLog()).ok, "…and after the sealer re-seals them");

    console.log("\n── hierarchy and opt-outs ──");
    await db.execute(sql`DELETE FROM tenant_content_opt_outs WHERE tenant_id = ${A}`);
    await hier.clearTenantParent(A);
    r = await sec.restoreSecureBackup(b.storagePath, pass, A, { mode: "merge" });
    ok(r.outcome?.tenantContentOptOuts?.inserted === 1, `the opt-out is restored (got ${JSON.stringify(r.outcome?.tenantContentOptOuts)})`);
    const link = await rows(sql`SELECT parent_tenant_id FROM tenant_parent_links WHERE tenant_id = ${A}`);
    ok(link.length === 0, "restore never writes the hierarchy (the cleared parent link stays cleared)");
    ok(r.recovery?.hierarchy?.parentMatches === false && r.recovery.hierarchy.written === false
      && r.recovery.warnings.some((w: string) => w.includes(`PUT /api/tenant-hierarchy/${A}/parent`)),
      "…it reports the difference and how a superadmin re-applies it");

    console.log("\n── key references ──");
    process.env.FIELD_ENCRYPTION_KEY = KEY + "-rotated";
    try {
      r = await sec.restoreSecureBackup(b.storagePath, pass, A, { mode: "merge" });
    } finally { process.env.FIELD_ENCRYPTION_KEY = KEY; }
    const fk = (r.recovery?.keyReferences ?? []).find((k: any) => k.key === "FIELD_ENCRYPTION_KEY");
    ok(fk?.matches === false && r.recovery.warnings.some((w: string) => /FIELD_ENCRYPTION_KEY differs/.test(w)),
      `a different FIELD_ENCRYPTION_KEY is reported (got ${JSON.stringify(fk)})`);
    r = await sec.restoreSecureBackup(b.storagePath, pass, A, { mode: "merge" });
    ok((r.recovery?.keyReferences ?? []).find((k: any) => k.key === "FIELD_ENCRYPTION_KEY")?.matches === true, "the same key matches");
  } finally {
    await db.execute(sql`DELETE FROM tenant_content_opt_outs WHERE tenant_id IN (${P}, ${A}, ${C})`).catch(() => {});
    await db.execute(sql`DELETE FROM tenant_parent_links WHERE tenant_id IN (${C}, ${A})`).catch(() => {});
    await db.execute(sql`DELETE FROM security_audit_events WHERE tenant_id IN (${P}, ${A}, ${C})`).catch(() => {});
    await db.execute(sql`DELETE FROM audit_checkpoints`).catch(() => {});
    await db.execute(sql`DELETE FROM backup_records WHERE tenant_id IN (${P}, ${A}, ${C})`).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${C}, ${A}, ${P})`).catch(() => {});
    rmSync(backupDir, { recursive: true, force: true });
  }
}

await live();
console.log(`\nOPS-20 backup recovery references: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
