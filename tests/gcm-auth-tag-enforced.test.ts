/**
 * Every AES-256-GCM decryption enforces the full 16-byte authentication tag
 * (EX-SEC-002).
 *
 * Node's createDecipheriv() accepts a tag of 4, 8, 12, 13, 14, 15 or 16 bytes at
 * setAuthTag() unless `authTagLength` is given. Six of ExSIEM's decrypt paths
 * omitted it (the cold tier's envelope path was the one that did not), so a
 * stored value whose tag had been cut to 4 bytes still decrypted to the right
 * plaintext — reproduced on decryptField() — and the integrity guarantee fell
 * from 128 bits to as few as 32 on any path where a database row, backup or
 * object-metadata record could be edited. isEncrypted()'s 32-hex-char check
 * covers most callers of decryptField; not every path goes through it, and the
 * other five had no equivalent.
 *
 * Two layers here: (1) the real functions are driven with tags shortened to
 * 15/12/8/4 bytes and must refuse; (2) the source is scanned so no
 * createDecipheriv("aes-256-gcm") call can be added without `authTagLength`.
 *
 * Run: npx tsx tests/gcm-auth-tag-enforced.test.ts
 */
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

process.env.NODE_ENV ??= "test";
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "gcm-gate-secret-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= randomBytes(32).toString("hex");
process.env.ORI_ENCRYPTION_KEY ??= randomBytes(32).toString("hex");
process.env.EXSIEM_COLD_MASTER_KEY ??= randomBytes(32).toString("hex");

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const SHORT = [15, 12, 8, 4];
function refuses(fn: () => unknown): boolean { try { fn(); return false; } catch { return true; } }

async function main() {
  console.log("\n=== decryptField (server/security.ts) — the reproduced case ===");
  const sec = await import("../server/security");
  const plain = "exsiem-sensitive-secret";
  const enc = sec.encryptField(plain);
  const [salt, iv, tag, ct] = enc.split(":");
  ok(sec.decryptField(enc) === plain, "a full 16-byte tag still decrypts");
  for (const n of SHORT) {
    const v = [salt, iv, tag.slice(0, n * 2), ct].join(":");
    ok(refuses(() => sec.decryptField(v)), `a ${n}-byte tag is refused (it decrypted to the plaintext before)`);
  }
  ok(refuses(() => sec.decryptField([salt, iv, tag + "00", ct].join(":"))), "a 17-byte tag is refused");
  ok(refuses(() => sec.decryptField([salt.slice(0, 30), iv, tag, ct].join(":"))), "a short salt is refused, not passed through as the input");
  ok(refuses(() => sec.decryptField([salt, iv.slice(0, 22), tag, ct].join(":"))), "a short IV is refused");
  const flipped = (tag.slice(0, 2) === "00" ? "ff" : "00") + tag.slice(2);
  ok(refuses(() => sec.decryptField([salt, iv, flipped, ct].join(":"))), "a modified full-length tag is refused (AEAD still authenticates)");
  ok(sec.decryptField("not-encrypted-at-all") === "not-encrypted-at-all", "a value that is not a 4-part frame is still returned unchanged (legacy plaintext columns)");

  console.log("\n=== federated API keys (server/federatedSearch.ts) ===");
  const fed = await import("../server/federatedSearch");
  const fenc = fed.encryptApiKey("fed-key-0123456789");
  ok(fed.decryptApiKey(fenc) === "fed-key-0123456789", "round-trips with the full tag");
  {
    // base64( "EFK1" || iv(12) || tag(16) || ct ) — cut 12 bytes out of the tag region
    const buf = Buffer.from(fenc, "base64");
    const cut = Buffer.concat([buf.subarray(0, 4 + 12 + 4), buf.subarray(4 + 12 + 16)]);
    ok(refuses(() => fed.decryptApiKey(cut.toString("base64"))), "a magic-tagged blob with a shortened tag is refused, not silently decrypted or fallen through");
  }

  console.log("\n=== cold-tier direct blobs (server/coldTierEncryption.ts) ===");
  const cold = await import("../server/coldTierEncryption");
  cold._resetColdKeyCaches?.();
  const r = cold.encryptColdBlob(Buffer.from("cold-object-bytes"), "tenant-a/obj-1");
  ok(cold.decryptColdBlob(r.ciphertext, r.iv, r.authTag, r.algorithm, "tenant-a/obj-1").toString() === "cold-object-bytes", "round-trips with the full tag");
  for (const n of SHORT) {
    ok(refuses(() => cold.decryptColdBlob(r.ciphertext, r.iv, r.authTag.subarray(0, n), r.algorithm, "tenant-a/obj-1")), `direct blob: a ${n}-byte tag is refused before any key is tried`);
  }

  console.log("\n=== Ori tokens (server/oriService.ts) ===");
  const { OriService } = await import("../server/oriService");
  const ori: any = new OriService();
  const tok = ori.encryptToken("ori-token-value", "tenant-a");
  ok(ori.decryptToken(tok, "tenant-a") === "ori-token-value", "round-trips with the full tag");
  {
    const parts = tok.split(":");
    for (const n of SHORT) {
      const cut = [parts[0], parts[1], parts[2].slice(0, n * 2), parts[3], parts[4]].join(":");
      ok(refuses(() => ori.decryptToken(cut, "tenant-a")), `token: a ${n}-byte tag is refused`);
    }
  }

  console.log("\n=== per-tenant log DEK records (server/logStorageService.ts) ===");
  const { logStorageService } = await import("../server/logStorageService");
  const svc: any = logStorageService;
  const key = randomBytes(32);
  const rec = svc.encrypt(Buffer.from("dek-material"), key);
  ok(svc.decrypt(rec, key).toString() === "dek-material", "round-trips with the full tag");
  for (const n of SHORT) {
    ok(refuses(() => svc.decrypt({ ...rec, authTag: rec.authTag.slice(0, n * 2) }, key)), `key record: a ${n}-byte stored tag is refused`);
  }

  console.log("\n=== source: no GCM decipher without an explicit tag length ===");
  const offenders: string[] = [];
  let sites = 0;
  for (const f of readdirSync(join(ROOT, "server"))) {
    if (!f.endsWith(".ts")) continue;
    const src = readFileSync(join(ROOT, "server", f), "utf8");
    for (const m of src.matchAll(/createDecipheriv\(([^;]*?)\);/gs)) {
      if (!/gcm|ALGO|ALGORITHM|AES_ALG/i.test(m[1]) && !/aes-256-gcm/.test(src)) continue;
      sites++;
      if (!/authTagLength\s*:\s*(16|AUTH_TAG_LENGTH|TAG_LEN)\b/.test(m[1])) offenders.push(`${f}: createDecipheriv(${m[1].replace(/\s+/g, " ").slice(0, 60)}…)`);
    }
  }
  ok(sites >= 8, `the scan found the GCM decipher sites [${sites}] — an empty scan would make this check vacuous`);
  ok(offenders.length === 0, `every createDecipheriv(aes-256-gcm) passes authTagLength${offenders.length ? "\n      " + offenders.join("\n      ") : ""}`);
  const backup = readFileSync(join(ROOT, "server/secureBackupService.ts"), "utf8");
  ok(/buf\.length < IV_LENGTH \+ AUTH_TAG_LENGTH \+ 1/.test(backup), "secureBackupService.decryptValue refuses a blob too short to hold iv + 16-byte tag + ciphertext");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ every AES-256-GCM decryption enforces the full 128-bit tag.");
}
main().catch((e) => { console.error(e); process.exit(1); });
