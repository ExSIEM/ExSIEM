/** ExSIEM — release regression test. */
/**
 * A field encrypted WITHOUT a context is `salt:iv:tag:ciphertext`; one encrypted
 * with a context carries a marker, `…:ciphertext:a1`. decryptField told them
 * apart by whether the string ended in ":a1" — and a one-byte ciphertext is two
 * hex digits, so an unbound one-character value whose ciphertext byte came out
 * 0xa1 was taken for a bound value and refused: one encryption in 256.
 *
 * It surfaced as tests/field-key-separation failing in CI roughly once in a
 * hundred runs ("value is bound to a context and none was presented") and never
 * locally. Here the colliding value is produced on purpose, by encrypting until
 * one comes out ending in ":a1".
 */
// server/security imports the database module, which refuses to load without a
// URL. Nothing here connects: the pool is lazy and no query is made. (The first
// version of this gate ran green with an .env beside it and failed in CI's
// security-gate job, which has no database.)
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.FIELD_ENCRYPTION_KEY ||= "gate-field-key-0123456789abcdef0123456789abcdef";
process.env.SESSION_SECRET ||= "gate-session-secret-fedcba9876543210fedcba9876543210";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const { encryptField, decryptField, isEncrypted } = await import("../server/security");
const tryDecrypt = (v: string, ctx?: string): string => { try { return decryptField(v, ctx); } catch (e: any) { return `THREW ${e?.message ?? e}`; } };

console.log("=== an unbound value whose one ciphertext byte is 0xa1 ===");
let collide = "", tries = 0;
while (!collide && tries < 20_000) { tries++; const v = encryptField("x"); if (v.endsWith(":a1")) collide = v; }
ok(collide !== "", `produced one in ${tries} encryptions (expected about 256)`);
ok(collide.split(":").length === 4, "it is the four-field, unbound frame");
ok(tryDecrypt(collide) === "x", `it decrypts without a context (${tryDecrypt(collide)})`);
ok(/^THREW/.test(tryDecrypt(collide, "tenant-a/field")), "…and is still refused where a context is required — it is not bound to one");
ok(isEncrypted(collide), "isEncrypted recognises it");

console.log("\n=== every one-character value, many times over ===");
let bad = 0, n = 0;
for (let i = 0; i < 400; i++) { const ch = String.fromCharCode(33 + (i % 90)); n++; if (tryDecrypt(encryptField(ch)) !== ch) bad++; }
ok(bad === 0, `${n} one-character values all decrypt (${bad} failed; the old check failed about ${Math.round(n / 256)})`);

console.log("\n=== the bound frame is unchanged ===");
const b = encryptField("x", "tenant-a/field");
ok(b.split(":").length === 5 && b.endsWith(":a1"), "a value encrypted with a context has five fields and the marker");
ok(tryDecrypt(b, "tenant-a/field") === "x", "it decrypts with its context");
ok(/^THREW/.test(tryDecrypt(b)), "it is refused without one");
ok(/^THREW/.test(tryDecrypt(b, "tenant-b/field")), "…and with another's");
// A bound one-byte value whose ciphertext byte is itself a1: `…:a1:a1`.
let bb = "", t2 = 0;
while (!bb && t2 < 20_000) { t2++; const v = encryptField("x", "ctx"); if (v.endsWith(":a1:a1")) bb = v; }
ok(bb !== "" && tryDecrypt(bb, "ctx") === "x" && /^THREW/.test(tryDecrypt(bb)), `a bound value whose ciphertext is also a1 keeps both rules (found in ${t2})`);

console.log(`\n=== a-one-byte-secret-always-decrypts: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
