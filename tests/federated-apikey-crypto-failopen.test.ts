/**
 * Federated peer API-key decryption must NOT fail open (server/federatedSearch.ts).
 *
 * encryptApiKey writes AES-256-GCM, but decryptApiKey caught the GCM auth-tag failure
 * (decipher.final() throw) and fell through to a repeating-key XOR fallback that ALWAYS
 * returns a value. So a tampered GCM ciphertext was never rejected — the tamper was
 * silently masked as "legacy data," nullifying the AEAD integrity guarantee, and the
 * XOR fallback itself provides no confidentiality. Fix: tag GCM blobs with a 4-byte
 * magic so decrypt identifies them unambiguously and an auth-tag failure THROWS instead
 * of returning XOR garbage. Legacy formats stay readable for migration.
 *
 * Pure - no DB. Run: npx tsx tests/federated-apikey-crypto-failopen.test.ts
 */
import { createHash } from "crypto";

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";
// getEncryptionKey() prefers FIELD_ENCRYPTION_KEY over SESSION_SECRET; set a valid
// SESSION_SECRET too only so the transitive auth.ts import passes its startup check.
process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
process.env.FIELD_ENCRYPTION_KEY = "b7f3a1c95e2d84076af1c3d90e5b2a7148c6f0329dbe4157a80c2f6935d4e1b8";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

async function main() {
  const { encryptApiKey, decryptApiKey } = await import("../server/federatedSearch");

  // --- round trip ---
  const secret = "federated-peer-bearer-8f2a1c";
  const enc = encryptApiKey(secret);
  ok(decryptApiKey(enc) === secret, "round-trip: encrypt then decrypt returns the original secret");

  // The stored blob is magic-tagged GCM ("EFK1" prefix), not the old unmarked format.
  const raw = Buffer.from(enc, "base64");
  ok(raw.subarray(0, 4).toString("ascii") === "EFK1", "ciphertext carries the EFK1 GCM magic prefix");

  // --- the headline: tampering MUST throw, not fail open ---
  {
    const t = Buffer.from(enc, "base64");
    t[t.length - 1] ^= 0xff; // flip a ciphertext byte
    let threw = false;
    try { decryptApiKey(t.toString("base64")); } catch { threw = true; }
    ok(threw, "a tampered ciphertext byte THROWS (auth-tag verified, no fail-open to XOR)");
  }
  {
    const t = Buffer.from(enc, "base64");
    t[6] ^= 0x01; // flip an IV byte (inside the magic-tagged region)
    let threw = false;
    try { decryptApiKey(t.toString("base64")); } catch { threw = true; }
    ok(threw, "a tampered IV byte THROWS");
  }
  {
    // Flip a byte of the auth tag specifically.
    const t = Buffer.from(enc, "base64");
    t[4 + 12] ^= 0x80; // first tag byte (after 4 magic + 12 IV)
    let threw = false;
    try { decryptApiKey(t.toString("base64")); } catch { threw = true; }
    ok(threw, "a tampered auth-tag byte THROWS");
  }

  // --- wrong key must throw, not silently XOR ---
  {
    const other = encryptApiKey(secret);
    process.env.FIELD_ENCRYPTION_KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    // re-import a fresh module instance so getEncryptionKey picks up the new key?
    // getEncryptionKey reads env at call time, so the same import observes the change.
    let threw = false;
    try { decryptApiKey(other); } catch { threw = true; }
    ok(threw, "decrypting with the wrong key THROWS (no silent XOR garbage)");
    process.env.FIELD_ENCRYPTION_KEY = "b7f3a1c95e2d84076af1c3d90e5b2a7148c6f0329dbe4157a80c2f6935d4e1b8";
  }

  // --- legacy XOR blobs remain readable (migration compat) ---
  {
    // Reproduce the historical XOR encoding: bytes ^ sha256(key)[i % 32], base64.
    const key = createHash("sha256").update(process.env.FIELD_ENCRYPTION_KEY as string).digest();
    const legacyPlain = "legacy-xor-peer-key";
    const pb = Buffer.from(legacyPlain, "utf8");
    const xored = Buffer.alloc(pb.length);
    for (let i = 0; i < pb.length; i++) xored[i] = pb[i] ^ key[i % key.length];
    // Ensure this legacy blob does NOT accidentally start with the magic (astronomically
    // unlikely, but assert the classification is clean for this fixture).
    ok(xored.subarray(0, 4).toString("ascii") !== "EFK1", "legacy XOR fixture is not magic-tagged");
    ok(decryptApiKey(xored.toString("base64")) === legacyPlain, "a legacy XOR-stored key still decrypts (migration compatibility)");
  }

  console.log("");
  console.log("  Federated API-key crypto fail-open: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - federated API-key decryption verifies the GCM auth tag and throws on tamper; no fail-open.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
