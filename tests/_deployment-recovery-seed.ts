/** ExSIEM — release regression test. */
/**
 * Seeds a disposable ExSIEM database for tests/deployment-recovery-roundtrip.test.sh
 * (OPS-20): a two-tenant hierarchy, a sealed audit trail, and three local cold
 * objects — one encrypted under a key that has since been RETIRED to the
 * keyring, one envelope-encrypted under the current primary, one plaintext.
 *
 *   seed     — the above. Prints KEY=VALUE lines the harness checks against.
 *   tamper   — edit one sealed audit event in place (the chain must then fail).
 *
 * Environment: DATABASE_URL (disposable!), FIELD_ENCRYPTION_KEY, COLD_STORAGE_PATH,
 * DR_KEY_OLD / DR_KEY_NEW (64 hex each). Not a test on its own.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import { gzipSync } from "node:zlib";

async function main() {
  const mode = process.argv[2];
  process.env.AUDIT_SEAL_SETTLE_MS = "0";
  await import("../server/bootTimezone");
  const { db, pool } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  try {
    if (mode === "tamper") {
      await db.execute(sql`UPDATE security_audit_events SET description = 'altered after sealing'
                           WHERE id = (SELECT id FROM security_audit_events WHERE sealed_seq IS NOT NULL ORDER BY created_at LIMIT 1)`);
      return;
    }
    if (mode !== "seed") throw new Error("usage: seed | tamper");
    const seal = await import("../server/auditSeal");
    const hier = await import("../server/tenantHierarchy");
    const enc = await import("../server/coldTierEncryption");
    const P = `dr-p-${randomUUID().slice(0, 8)}`, A = `dr-a-${randomUUID().slice(0, 8)}`;
    for (const t of [P, A]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@example.invalid"})`);
    await hier.setTenantParent(A, P, { parentAccess: "triage" }, null);
    for (let n = 1; n <= 3; n++) {
      await db.execute(sql`INSERT INTO security_audit_events (id, event_type, severity, source, description, details, tenant_id, outcome, created_at)
        VALUES (${randomUUID()}, 'dr_probe', 'info', 'dr-gate', ${`event ${n}`}, ${JSON.stringify({ n })}::jsonb, ${A}, 'success',
                date_trunc('second', LOCALTIMESTAMP) - interval '1 hour' + (${n * 1000 + 321} || ' microseconds')::interval)`);
    }
    const s = await seal.sealAuditLog();
    if (!s || s.rowCount !== 3) throw new Error(`seal did not cover the 3 events: ${JSON.stringify(s)}`);
    const v = await seal.verifyAuditLog({});
    if (!v.ok) throw new Error("the seeded trail does not verify");

    const cold = process.env.COLD_STORAGE_PATH!;
    const put = async (key: string, bytes: Buffer, meta: { alg?: string; iv?: Buffer; tag?: Buffer; keyId?: string | null }) => {
      const full = join(cold, key);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, bytes);
      await db.execute(sql`INSERT INTO log_object_references
        (tenant_id, object_key, storage_backend, file_format, file_size_bytes, row_count, partition_date, min_timestamp, max_timestamp,
         is_encrypted, encryption_key_id, encryption_algorithm, encryption_iv, encryption_auth_tag)
        VALUES (${A}, ${key}, 'local', 'ndjson', ${bytes.length}, 1, now(), now(), now(),
                ${!!meta.alg}, ${meta.keyId ?? null}, ${meta.alg ?? null}, ${meta.iv?.toString("hex") ?? null}, ${meta.tag?.toString("hex") ?? null})`);
    };
    const plain = gzipSync(Buffer.from(JSON.stringify({ message: "cold row" }) + "\n"));
    // 1: written while OLD was the primary key.
    process.env.EXSIEM_COLD_MASTER_KEY = process.env.DR_KEY_OLD;
    delete process.env.EXSIEM_COLD_MASTER_KEY_RING;
    enc._resetColdKeyCaches();
    const k1 = `cold/${A}/2026/11/01/old-key.ndjson.gz`;
    const e1 = enc.encryptColdBlob(plain, `${A}:${k1}`);
    await put(k1, e1.ciphertext, { alg: e1.algorithm, iv: e1.iv, tag: e1.authTag });
    // 2: after rotation — NEW is primary, OLD retired to the ring.
    process.env.EXSIEM_COLD_MASTER_KEY = process.env.DR_KEY_NEW;
    process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ "kek-retired": process.env.DR_KEY_OLD });
    enc._resetColdKeyCaches();
    const k2 = `cold/${A}/2026/11/02/envelope.ndjson.gz`;
    const e2 = enc.encryptColdBlobEnvelope(plain, `${A}:${k2}`);
    await put(k2, e2.ciphertext, { alg: e2.algorithm, iv: e2.iv, tag: e2.authTag, keyId: e2.wrappedKey });
    // 3: plaintext.
    await put(`cold/${A}/2026/11/03/plain.ndjson.gz`, plain, {});
    console.log(`TENANT_PARENT=${P}`);
    console.log(`TENANT_CHILD=${A}`);
    console.log(`CHECKPOINT_SEQ=${s.seq}`);
  } finally {
    await pool.end().catch(() => {});
  }
}
main().then(() => process.exit(0), (e) => { console.error(`seed failed: ${e?.stack ?? e}`); process.exit(1); });
