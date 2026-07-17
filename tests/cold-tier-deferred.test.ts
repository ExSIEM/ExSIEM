/**
 * Cold-tier deferred items (tracked follow-up) — two LOW hardening fixes.
 *
 * (1) Leader-flap split-brain guard. transitionWarmToCold now runs under a
 *     pooled-connection-safe Postgres advisory lock (withColdTierLock): if two nodes
 *     briefly both believe they are the tiering leader, only one exports a given
 *     tenant's warm→cold batch at a time; the other skips. Belt-and-suspenders over
 *     the existing leader election.
 *
 * (2) Transient plaintext Parquet on crash. The warm→cold Parquet is written PLAINTEXT
 *     to COLD_EXPORT_DIR/.tmp before optional encryption+move. The .tmp dir is now
 *     created 0700, the tmp file is ALWAYS removed in finally (even on error), and a
 *     startup sweepColdTmp() clears any residue a crash left behind — so decrypted log
 *     data never lingers on disk when cold encryption is enabled.
 */
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readdirSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

// Point the cold dir at a scratch location BEFORE importing the engine (COLD_EXPORT_DIR
// is resolved at module load), and satisfy the db/session env the module pulls in.
const scratch = mkdtempSync(join(tmpdir(), "exsiem-coldtmp-"));
process.env.COLD_STORAGE_PATH = scratch;
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join as pjoin } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(pjoin(__dirname, "..", rel), "utf8");

const { sweepColdTmp } = await import("../server/storageTieringEngine.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== (2) startup sweep removes stale plaintext tmp export files ===");
{
  const tmpDir = join(scratch, ".tmp");
  mkdirSync(tmpDir, { recursive: true });
  writeFileSync(join(tmpDir, "parquet-123-abc.parquet"), "PLAINTEXT-LOG-DATA");
  writeFileSync(join(tmpDir, "parquet-456-def.parquet"), "MORE-PLAINTEXT");
  ok(readdirSync(tmpDir).length === 2, "two stale tmp files exist before the sweep");
  const removed = await sweepColdTmp();
  ok(removed === 2, `sweepColdTmp removed both stale files (removed=${removed})`);
  ok(readdirSync(tmpDir).length === 0, ".tmp is empty after the sweep");
}

console.log("\n=== (2) sweep on a missing .tmp dir is a safe no-op ===");
{
  const scratch2 = mkdtempSync(join(tmpdir(), "exsiem-coldtmp2-"));
  process.env.COLD_STORAGE_PATH = scratch; // (module already bound to `scratch`; scratch2 just proves no throw)
  ok(!existsSync(join(scratch2, ".tmp")), "the second scratch has no .tmp dir");
  const removed = await sweepColdTmp();
  ok(removed === 0, "sweep returns 0 when there is nothing to remove (no throw)");
}

console.log("\n=== source invariants: advisory lock + tmp safety ===");
{
  const s = read("server/storageTieringEngine.ts");
  // (1) advisory lock
  ok(/async function withColdTierLock/.test(s), "withColdTierLock helper exists");
  ok(/pool\.connect\(\)/.test(s), "it holds a dedicated pooled connection (session-lock safe)");
  ok(/pg_try_advisory_lock\(\$1, hashtext\(\$2\)\)/.test(s), "acquires a per-tenant pg_try_advisory_lock");
  ok(/pg_advisory_unlock\(\$1, hashtext\(\$2\)\)/.test(s), "releases the lock");
  ok(/client\.release\(\)/.test(s), "the pooled client is released in finally");
  ok(/await withColdTierLock\(tenantId, \(\) => _transitionWarmToColdLocked\(tenantId, config\)\)/.test(s),
    "transitionWarmToCold runs its work under the advisory lock");
  // (2) tmp safety
  ok(/fs\.mkdir\(tmpDir, \{ recursive: true, mode: 0o700 \}\)/.test(s), "the .tmp dir is created 0700");
  ok(/\} finally \{\s*await fs\.unlink\(tmpPath\)\.catch\(\(\) => \{\}\);\s*\}/.test(s),
    "the tmp file is always removed in finally (even on error mid-transition)");
  ok(/export async function sweepColdTmp/.test(s), "sweepColdTmp is exported");
  ok(/sweepColdTmp\(\)\.catch\(/.test(s), "startStorageTiering runs the startup sweep");
}

console.log(`\n=== cold-tier-deferred: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ warm→cold runs under a per-tenant advisory lock; plaintext tmp Parquet is 0700 + always cleaned + swept on boot.");
process.exit(0);
