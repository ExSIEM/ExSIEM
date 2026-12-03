/** ExSIEM — release regression test. */
/**
 * A cold-tier key rotation, done the way docs/CONFIGURATION.md says, keeps every
 * envelope-encrypted object readable and can be finished.
 *
 * 1. unwrapDek looked a wrapped data key's KEK up ONLY by the id stored with it.
 *    That id is EXSIEM_COLD_MASTER_KEY_ID, or — when it was never set, the
 *    default — an auto-generated fingerprint. An operator who rotated and filed
 *    the old key in EXSIEM_COLD_MASTER_KEY_RING under any other name (the docs
 *    give no reason to guess the fingerprint) made every envelope object written
 *    under it unreadable. Now the named key is tried first, then every ring key
 *    (AES-GCM authenticates the unwrap, so a wrong key fails cleanly).
 * 2. rewrapColdTierKeys had no caller, and took the first 10,000 envelope
 *    references of ANY key once — past that it re-scanned already-current rows
 *    forever. It now walks only references not yet on the primary, by id, to the
 *    end, and counts failures; tools/exsiem-cold-rekey.ts runs it.
 *
 * Run:  DATABASE_URL=... npx tsx tests/cold-key-rotation-reads-and-rewraps.test.ts
 */
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function threw(fn: () => unknown): string | null {
  try { fn(); return null; } catch (e: any) { return String(e?.message ?? e); }
}

const T = "cold-key-rotation-tenant";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const A = randomBytes(32).toString("hex"), B = randomBytes(32).toString("hex"), C = randomBytes(32).toString("hex");
const PLAIN = Buffer.from("cold object bytes");
const AAD = `${T}:cold/${T}/x.parquet`;

async function main() {
  delete process.env.EXSIEM_COLD_MASTER_KEY_FILE;
  delete process.env.EXSIEM_COLD_MASTER_KEY_ID;
  delete process.env.EXSIEM_COLD_MASTER_KEY_RING;
  process.env.EXSIEM_COLD_ENVELOPE_ENCRYPTION = "true";
  process.env.EXSIEM_COLD_MASTER_KEY = A;
  const enc = await import("../server/coldTierEncryption.ts");
  enc._resetColdKeyCaches();

  console.log("\n=== an object written under the old key reads after rotation, whatever the ring calls it ===");
  const oldIdA = enc.coldPrimaryKeyId();
  const e = enc.encryptColdBlobEnvelope(PLAIN, AAD);
  ok(/^kek-[0-9a-f]{12}$/.test(String(oldIdA)) && e.wrappedKey.startsWith(`env:1:${oldIdA}:`), `with no key id set, the stored id is the auto fingerprint (${oldIdA})`);

  process.env.EXSIEM_COLD_MASTER_KEY = B;
  process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ "old-2026": A }); // NOT the fingerprint
  enc._resetColdKeyCaches();
  const err = threw(() => {
    const back = enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, e.wrappedKey, AAD);
    if (!back.equals(PLAIN)) throw new Error("decrypted to different bytes");
  });
  ok(err === null, `the old object decrypts with the retired key filed as "old-2026" (${err ?? "ok"})`);
  const rewrapped = enc.rewrapColdKey(e.wrappedKey);
  ok(rewrapped.startsWith(`env:1:${enc.coldPrimaryKeyId()}:`) && enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, rewrapped, AAD).equals(PLAIN),
    "…and its data key re-wraps to the new primary, blob untouched");

  process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ unrelated: C });
  enc._resetColdKeyCaches();
  const wrong = threw(() => enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, e.wrappedKey, AAD));
  ok(wrong !== null && /not in the keyring/.test(wrong) && /EXSIEM_COLD_MASTER_KEY_RING/.test(wrong), "a ring without the right key still fails closed, saying what to add");

  if (!process.env.DATABASE_URL) {
    console.log("WARN  DATABASE_URL not set — the re-wrap pass and the CLI are NOT VERIFIED.");
  } else {
    console.log("\n=== the re-wrap pass reaches every object not yet on the primary, and says what failed ===");
    // Rotation state: primary B, A in the ring.
    process.env.EXSIEM_COLD_MASTER_KEY = A;
    delete process.env.EXSIEM_COLD_MASTER_KEY_RING;
    enc._resetColdKeyCaches();
    const underA = Array.from({ length: 5 }, () => enc.encryptColdBlobEnvelope(PLAIN, AAD).wrappedKey);
    process.env.EXSIEM_COLD_MASTER_KEY = B;
    process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ "old-2026": A });
    enc._resetColdKeyCaches();
    const primaryB = enc.coldPrimaryKeyId()!;
    const underB = Array.from({ length: 2 }, () => enc.encryptColdBlobEnvelope(PLAIN, AAD).wrappedKey);

    const { db } = await import("../server/db.ts");
    const { rewrapColdTierKeys } = await import("../server/storageTieringEngine.ts");
    const rows = async (q: any) => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };
    await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T).catch(() => {});
    await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'ColdRekey','ck@local') ON CONFLICT (id) DO NOTHING`);
    const now = new Date();
    const add = async (i: string, wrapped: string) => {
      await db.execute(sql`INSERT INTO log_object_references
          (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp,
           partition_date, file_format, compression_format, file_size_bytes, encryption_algorithm, encryption_key_id)
        VALUES (${T}, ${`cold/${T}/${i}.parquet`}, 'cold', 'local', 'local', 1, ${now}, ${now}, ${now}, 'parquet', 'brotli', 1,
                'aes-256-gcm-env', ${wrapped})`);
    };
    for (const [i, w] of underA.entries()) await add(`a${i}`, w);
    for (const [i, w] of underB.entries()) await add(`b${i}`, w);
    await add("broken", "env:1:gone-key:00:00:00");

    const r = await rewrapColdTierKeys({ tenantId: T, pageSize: 2 });
    ok(r.scanned === 6, `only the 6 references not on the primary are visited, across pages of 2 (scanned ${r.scanned})`);
    ok(r.rewrapped === 5 && r.failed === 1, `5 re-wrapped, the broken one counted as failed (${r.rewrapped} / ${r.failed})`);
    const onB = await rows(sql`SELECT count(*)::int AS n FROM log_object_references WHERE tenant_id=${T} AND encryption_key_id LIKE ${`env:1:${primaryB}:%`}`);
    ok(Number(onB[0].n) === 7, `every readable object is now on the primary (${onB[0].n} of 7)`);
    const again = await rewrapColdTierKeys({ tenantId: T, pageSize: 2 });
    ok(again.scanned === 1 && again.rewrapped === 0, "a second run visits only what is still not on the primary");

    console.log("\n=== the operator command ===");
    const env = { ...process.env, EXSIEM_COLD_MASTER_KEY: B, EXSIEM_COLD_MASTER_KEY_RING: JSON.stringify({ "old-2026": A }) };
    const cli = (args: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(ROOT, "tools", "exsiem-cold-rekey.ts"), ...args], { env, encoding: "utf8", cwd: ROOT, timeout: 300_000 });
    const c1 = cli(["--tenant", T]);
    ok(c1.status === 2 && /1 failed/.test(c1.stdout), `tools/exsiem-cold-rekey.ts exits 2 while an object cannot be re-wrapped (exit ${c1.status}: ${c1.stdout.trim().split("\n").pop()})`);
    await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T} AND object_key LIKE '%broken%'`);
    const c2 = cli(["--tenant", T]);
    ok(c2.status === 0 && /0 failed/.test(c2.stdout), `…and 0 once every object is on the primary (exit ${c2.status})`);

    await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  }

  console.log(`\n=== cold-key-rotation-reads-and-rewraps: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ A cold-key rotation keeps envelope objects readable and can be completed.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
