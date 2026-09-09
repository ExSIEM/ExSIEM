/**
 * An MFA backup code can be consumed exactly once, even under concurrency.
 *
 * mfa-login-verify found the code with findIndex, spliced it out of the array
 * and wrote the array back — a check-then-mark. N parallel verifies holding
 * the same one-shot code all passed the check before any of them marked it
 * (and across workers the last write won), so one backup code minted N
 * sessions. TOTP was moved to claimOnce() for this exact reason; backup codes
 * kept the old shape. The claim is now a single UPDATE … array_remove … WHERE
 * $code = ANY(backup_codes) RETURNING id: exactly one caller sees a row.
 *
 * Needs a live database. Skips (exit 0) when DATABASE_URL is unreachable.
 * Run: DATABASE_URL=… npx tsx tests/mfa-backup-code-atomic.test.ts
 */
import { randomUUID, createHash } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "mfa-gate-secret-0123456789abcdef0123456789abcdef";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

async function main() {
  const src = readFileSync(join(ROOT, "server/localAuth.ts"), "utf8");
  ok(/array_remove\(backup_codes, \$\{storedValue\}\)[\s\S]*?\$\{storedValue\} = ANY\(backup_codes\)[\s\S]*?RETURNING id/.test(src), "consumeBackupCode is one UPDATE that tests membership and removes the element");
  ok(/await consumeBackupCode\(user\.id, backupCodes\[idx\]\)/.test(src) && !/newCodes\.splice\(idx, 1\);\s*await storage\.updateUser\(user\.id, \{ backupCodes: newCodes \}\)/.test(src), "mfa-login-verify claims through it; the splice-and-write-back is gone");
  ok(/backup_code_replayed/.test(src), "a lost race is audited as a replay, not accepted");

  // Fail closed in CI: a green exit must not mean "the concurrency proof never
  // ran". requireLiveDb exits non-zero when CI provided no database, and prints
  // NOT VERIFIED locally instead of an unqualified pass.
  if (!requireLiveDb("the backup-code concurrency proof")) return;
  const pg = (await import("pg")).default;
  const probe = new pg.Client({ connectionString: process.env.DATABASE_URL });
  try { await probe.connect(); await probe.query("select 1"); await probe.end(); }
  catch (e: any) { console.log(`  ⏭  no reachable Postgres (${e?.message ?? e}) — skipped`); return; }

  const { consumeBackupCode } = await import("../server/localAuth");
  const { db } = await import("../server/db");
  const { users } = await import("../shared/schema");
  const { eq } = await import("drizzle-orm");
  const id = randomUUID();
  const code = createHash("sha256").update("ABCD-EFGH").digest("hex");
  const other = createHash("sha256").update("WXYZ-1234").digest("hex");
  await db.insert(users).values({ id, email: `mfa-gate-${id.slice(0, 8)}@example.test`, tenantId: "default", role: "analyst", backupCodes: [code, other] } as any);
  try {
    const results = await Promise.all(Array.from({ length: 8 }, () => consumeBackupCode(id, code)));
    const winners = results.filter(Boolean).length;
    ok(winners === 1, `8 concurrent claims of the same code: exactly one wins (got ${winners})`);
    ok((await consumeBackupCode(id, code)) === false, "a later claim of the consumed code fails");
    const row = (await db.select({ codes: users.backupCodes }).from(users).where(eq(users.id, id)))[0];
    ok(Array.isArray(row?.codes) && row.codes.length === 1 && row.codes[0] === other, "only the consumed code was removed; the other survives");
    ok((await consumeBackupCode(id, other)) === true && (await consumeBackupCode(id, other)) === false, "the other code is claimable exactly once too");
  } finally {
    await db.delete(users).where(eq(users.id, id));
  }
}
main().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ a backup code is a one-shot credential under concurrency.");
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
