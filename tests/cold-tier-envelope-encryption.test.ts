/**
 * Cold-tier envelope encryption (per-file DEK wrapped by a KEK keyring).
 *
 * The direct scheme encrypts every cold blob with the one master key. Envelope
 * encryption generates a random per-file Data Encryption Key (DEK), encrypts the blob
 * with the DEK (tenant/object AAD as before), and WRAPS the DEK with the master KEK —
 * storing the wrapped DEK in encryption_key_id. Payoff:
 *   - KEK rotation re-wraps only the tiny DEKs (no multi-GB blob re-encrypt), and
 *   - a leaked single DEK exposes ONE file, not the whole tier.
 * The writer is opt-in (EXSIEM_COLD_ENVELOPE_ENCRYPTION); the reader routes on the
 * algorithm marker so both schemes read back, and legacy direct blobs are unaffected.
 */
import { randomBytes } from "crypto";

// A stable pair of 32-byte KEKs (hex) for the tests — set BEFORE importing the module.
const KEK_A = randomBytes(32).toString("hex");
const KEK_B = randomBytes(32).toString("hex");
process.env.EXSIEM_COLD_MASTER_KEY = KEK_A;
process.env.EXSIEM_COLD_MASTER_KEY_ID = "kA";
delete process.env.EXSIEM_COLD_MASTER_KEY_RING;
delete process.env.EXSIEM_COLD_ENVELOPE_ENCRYPTION;

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

const enc: any = await import("../server/coldTierEncryption.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function threw(fn: () => unknown): string | null {
  try { fn(); return null; } catch (e: any) { return String(e?.message ?? e); }
}

const PLAIN = Buffer.from("the quick brown fox — cold tier log payload ".repeat(50), "utf8");
const AAD = "tenant-A:cold/tenant-A/2026-01-01/1.parquet";

console.log("\n=== envelope round-trip + AAD binding ===");
{
  const e = enc.encryptColdBlobEnvelope(PLAIN, AAD);
  ok(e.algorithm === "aes-256-gcm-env", "algorithm marker is aes-256-gcm-env");
  ok(typeof e.wrappedKey === "string" && e.wrappedKey.startsWith("env:1:kA:"), "wrappedKey is env:1:<primaryId=kA>:…");
  ok(!e.ciphertext.equals(PLAIN), "ciphertext differs from plaintext");
  const back = enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, e.wrappedKey, AAD);
  ok(back.equals(PLAIN), "decrypts back to the exact plaintext with the right AAD");
  // Cross-tenant swap protection: a different AAD must fail the GCM auth.
  ok(threw(() => enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, e.wrappedKey, "tenant-B:other")) !== null,
    "a different tenant/object AAD fails the auth tag (no cross-tenant blob swap)");
  // Tamper: flip one ciphertext byte → auth fails.
  const tampered = Buffer.from(e.ciphertext); tampered[0] ^= 0xff;
  ok(threw(() => enc.decryptColdBlobEnvelope(tampered, e.iv, e.authTag, e.wrappedKey, AAD)) !== null,
    "a flipped ciphertext byte fails the auth tag");
}

console.log("\n=== per-file DEK: each blob gets a fresh DEK + IV ===");
{
  const a = enc.encryptColdBlobEnvelope(PLAIN, AAD);
  const b = enc.encryptColdBlobEnvelope(PLAIN, AAD);
  ok(a.wrappedKey !== b.wrappedKey, "two encrypts of the same plaintext yield DIFFERENT wrapped DEKs");
  ok(!a.ciphertext.equals(b.ciphertext), "…and different ciphertext (fresh DEK/IV each), no key reuse across files");
}

console.log("\n=== unified dispatcher reads both envelope AND legacy direct blobs ===");
{
  const e = enc.encryptColdBlobEnvelope(PLAIN, AAD);
  const viaAuto = enc.decryptColdBlobAuto(e.ciphertext, e.iv, e.authTag, e.algorithm, e.wrappedKey, AAD);
  ok(viaAuto.equals(PLAIN), "decryptColdBlobAuto handles envelope (with wrappedKey)");
  // Legacy direct scheme still works through the same dispatcher (no wrappedKey).
  const d = enc.encryptColdBlob(PLAIN, AAD);
  const viaAuto2 = enc.decryptColdBlobAuto(d.ciphertext, d.iv, d.authTag, d.algorithm, null, AAD);
  ok(viaAuto2.equals(PLAIN), "decryptColdBlobAuto handles the legacy direct scheme (algorithm aes-256-gcm-aad)");
  ok(threw(() => enc.decryptColdBlobAuto(e.ciphertext, e.iv, e.authTag, e.algorithm, null, AAD)) !== null,
    "an envelope blob with a missing wrapped key fails clearly");
}

console.log("\n=== KEK rotation: re-wrap the DEK to a new KEK WITHOUT re-encrypting the blob ===");
{
  // 1. Encrypt under KEK-A (primary).
  const e = enc.encryptColdBlobEnvelope(PLAIN, AAD);
  ok(e.wrappedKey.startsWith("env:1:kA:"), "blob's DEK is wrapped by KEK-A");

  // 2. Rotate: KEK-B becomes primary; KEK-A retained in the ring so old DEKs unwrap.
  process.env.EXSIEM_COLD_MASTER_KEY = KEK_B;
  process.env.EXSIEM_COLD_MASTER_KEY_ID = "kB";
  process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ kA: KEK_A });
  enc._resetColdKeyCaches();
  ok(enc.coldPrimaryKeyId() === "kB", "primary KEK is now kB after rotation");

  // 3. Re-wrap the DEK (tiny metadata op — the blob bytes are NOT touched).
  const rewrapped = enc.rewrapColdKey(e.wrappedKey);
  ok(rewrapped.startsWith("env:1:kB:"), "the DEK is re-wrapped under KEK-B");
  ok(rewrapped !== e.wrappedKey, "the wrapped-key metadata changed");

  // 4. The ORIGINAL, unchanged ciphertext still decrypts with the re-wrapped key.
  const back = enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, rewrapped, AAD);
  ok(back.equals(PLAIN), "the untouched blob decrypts via the KEK-B-wrapped DEK — rotation without blob re-encrypt ✅");

  // 5. Idempotent: re-wrapping an already-primary key is a no-op.
  ok(enc.rewrapColdKey(rewrapped) === rewrapped, "re-wrapping a primary-wrapped DEK is a no-op");

  // 6. A DEK wrapped by a KEK no longer in the keyring fails with a clear error.
  delete process.env.EXSIEM_COLD_MASTER_KEY_RING; // drop KEK-A
  enc._resetColdKeyCaches();
  const err = threw(() => enc.decryptColdBlobEnvelope(e.ciphertext, e.iv, e.authTag, e.wrappedKey, AAD));
  ok(err !== null && /KEK 'kA' not in the keyring/.test(err), "a DEK wrapped by a retired-and-removed KEK fails with a clear keyring error");

  // restore keyring for any later assertions
  process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ kA: KEK_A });
  enc._resetColdKeyCaches();
}

console.log("\n=== flag + wiring source invariants ===");
{
  ok(enc.coldEnvelopeEnabled() === false, "envelope WRITER is opt-in (default off)");
  const eng = read("server/storageTieringEngine.ts");
  ok(/async function encryptColdForWrite/.test(eng), "the writer has a unified encryptColdForWrite (envelope vs direct)");
  ok(/mod\.coldEnvelopeEnabled\(\)/.test(eng) && /encryptColdBlobEnvelope/.test(eng), "it selects envelope when the flag is on");
  ok(/encryption_key_id\s*=\s*\$\{encryptionKeyId\}/.test(eng), "the ref UPDATE persists the wrapped DEK in encryption_key_id");
  ok(/export async function rewrapColdTierKeys/.test(eng), "a KEK-rotation batch (rewrapColdTierKeys) is exported");
  const rdr = read("server/coldTierQuery.ts");
  ok(/decryptColdBlobAuto/.test(rdr) && /encryptionKeyId/.test(rdr), "the reader routes through decryptColdBlobAuto with the wrapped key");
}

console.log(`\n=== cold-tier-envelope-encryption: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Per-file DEKs wrapped by a KEK keyring; AAD-bound; KEK rotation re-wraps DEKs without re-encrypting blobs; both schemes read back.");
process.exit(0);
