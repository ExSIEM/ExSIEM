/**
 * Cases/cold-tier audit fixes (re-run on current main):
 *  - MEDIUM (silent wrong results) — the non-ClickHouse long-range federated query
 *    concatenated cold rows onto the PG rows with NO id-dedup, so an event present in
 *    both Postgres (still hot/warm) and an overlapping cold object was returned twice
 *    and inflated totalCount. Now dedups against the PG ids (mirrors the CH branch).
 *  - LOW — the NDJSON cold object key lacked the random suffix the parquet path has
 *    (same-ms cross-node collision → overwrite → unreadable object). Suffix added.
 *  - LOW — a corrupt/truncated .ndjson.gz fell back to raw.toString() and silently
 *    returned 0 rows; now gated on the gzip magic and surfaced loudly.
 *  - LOW — the GCM auth-tag length wasn't validated on decrypt (Node accepts 12–16B);
 *    a wrong-length tag now fails closed.
 *  - LOW — case close `closedBy` came from req.body (bare varchar, no FK) → attribution
 *    spoof; now always the authenticated user.
 *
 * The crypto is exercised end-to-end (exported, pure given a key); the DB-bound
 * fixes are pinned with source invariants.
 */
process.env.EXSIEM_COLD_MASTER_KEY = process.env.EXSIEM_COLD_MASTER_KEY || "a".repeat(64); // 32-byte hex test key
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function throws(fn: () => any): boolean { try { fn(); return false; } catch { return true; } }

const enc: any = await import("../server/coldTierEncryption.ts");
const { encryptColdBlob, decryptColdBlob } = enc;

console.log("\n=== cold-tier GCM: round-trip, AAD binding, tamper, tag length ===");
{
  const pt = Buffer.from("sensitive archived log line\n", "utf8");
  const aad = "tenant-A:cold/tenant-A/2026/01/01/abc.ndjson.gz";
  const e = encryptColdBlob(pt, aad);
  ok(Buffer.compare(decryptColdBlob(e.ciphertext, e.iv, e.authTag, e.algorithm, aad), pt) === 0, "round-trips with the correct AAD");
  ok(throws(() => decryptColdBlob(e.ciphertext, e.iv, e.authTag, e.algorithm, "tenant-B:other")), "wrong AAD (cross-tenant swap) fails the tag check");
  const bad = Buffer.from(e.ciphertext); bad[0] ^= 0xff;
  ok(throws(() => decryptColdBlob(bad, e.iv, e.authTag, e.algorithm, aad)), "tampered ciphertext fails the tag check");
  // The new fix: a wrong-length (truncated) GCM tag is rejected before use.
  ok(throws(() => decryptColdBlob(e.ciphertext, e.iv, e.authTag.subarray(0, 12), e.algorithm, aad)), "a 12-byte (short) auth tag is rejected");
  ok(throws(() => decryptColdBlob(e.ciphertext, e.iv, Buffer.alloc(0), e.algorithm, aad)), "an empty auth tag is rejected");
  // Each encrypt uses a fresh random IV (no nonce reuse).
  const e2 = encryptColdBlob(pt, aad);
  ok(Buffer.compare(e.iv, e2.iv) !== 0, "a fresh random IV per object (no nonce reuse)");
  ok(e.iv.length === 12 && e.authTag.length === 16, "12-byte IV + 16-byte tag");
}

console.log("\n=== corrupt-gzip detection (magic-gated) ===");
{
  // Faithful model of the fixed decode decision.
  const decide = (raw: Buffer): "gunzip" | "plain" => (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) ? "gunzip" : "plain";
  ok(decide(gzipSync(Buffer.from("{}\n"))) === "gunzip", "a real gzip object is decompressed");
  ok(decide(Buffer.from('{"a":1}\n{"b":2}\n')) === "plain", "a plain NDJSON object is read as-is (legit fallback)");
  // A buffer with gzip MAGIC but corrupt body → real gunzipSync throws (→ our code
  // surfaces + skips rather than silently returning garbage).
  const { gunzipSync } = await import("node:zlib");
  const corrupt = Buffer.concat([Buffer.from([0x1f, 0x8b]), Buffer.from("not a valid deflate stream")]);
  ok(decide(corrupt) === "gunzip" && throws(() => gunzipSync(corrupt)), "gzip magic + corrupt body throws (surfaced, not silently empty)");
}

console.log("\n=== federated dedup logic (non-CH branch) ===");
{
  // Model: cold rows sharing an id with a PG row must be dropped; null-id rows kept.
  const pg = [{ id: "1" }, { id: "2" }];
  const cold = [{ id: "2" }, { id: "3" }, { id: null }];
  const pgIds = new Set(pg.map(r => r.id).filter(v => v != null));
  const deduped = cold.filter((r: any) => r.id == null || !pgIds.has(r.id));
  ok(deduped.length === 2, "a cold row duplicating a PG id is dropped (2 unique remain)");
  ok(!deduped.some((r: any) => r.id === "2"), "the overlapping id '2' is not double-counted");
  ok(deduped.some((r: any) => r.id == null), "a null-id cold row is retained");
}

console.log("\n=== source invariants ===");
{
  const exql = read("server/exqlEngine.ts");
  // 650316fd wrapped the deduped rows in shapeTierRows (display pipes project
  // every tier's rows once). The dedup is what this pins, so the wrapper is
  // allowed and the id predicate itself is required.
  ok(/const pgIds = new Set\(rows\.map\(\(r: any\) => r\.id\)\.filter\(\(v: any\) => v != null\)\);\s*const coldDeduped = (?:shapeTierRows\()?coldFiltered\.filter\(\(r: any\) => r\.id == null \|\| !pgIds\.has\(r\.id\)\)/.test(exql),
    "the non-CH cold fan-out dedups cold rows against PG ids");
  ok(/totalCount \+= coldDeduped\.length;/.test(exql), "totalCount counts the deduped cold rows");

  const eng = read("server/storageTieringEngine.ts");
  ok(/\$\{Date\.now\(\)\}-\$\{Math\.random\(\)\.toString\(36\)\.slice\(2, 6?8?\)\}\.ndjson\.gz/.test(eng),
    "the NDJSON object key carries a random suffix (collision-safe)");

  const cold = read("server/coldTierQuery.ts");
  ok(/const isGz = raw\.length >= 2 && raw\[0\] === 0x1f && raw\[1\] === 0x8b;/.test(cold), "corrupt-gzip fix gates on the gzip magic bytes");
  ok(/has gzip magic but failed to decompress[\s\S]*continue;/.test(cold), "a corrupt gzip is surfaced (error log) and skipped, not silently empty");

  const encSrc = read("server/coldTierEncryption.ts");
  ok(/authTag\.length !== 16/.test(encSrc), "decrypt validates the 16-byte GCM tag length");

  const cases = read("server/caseRoutes.ts");
  const closeIdx = cases.indexOf('status === "closed" || status === "resolved"');
  const closeBlock = cases.slice(closeIdx, closeIdx + 400);
  ok(/updates\.closedBy = userId;/.test(closeBlock) && !/updates\.closedBy = closedBy/.test(closeBlock),
    "case close attributes closedBy to the authenticated user, not req.body");
}

console.log(`\n=== cold-tier-hardening: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ GCM round-trip/AAD/tamper/tag-length; corrupt-gzip surfaced; federated dedup; NDJSON suffix; honest close attribution.");
process.exit(0);
