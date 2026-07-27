/**
 * TOTP codes and SAML assertions must be single-use ACROSS THE FLEET, not per process.
 * Needs a real Postgres.
 *
 * Both replay caches were per-process in-memory Maps. ExSIEM runs multi-worker
 * (cluster.ts) and can run multi-node, so a captured-but-still-valid TOTP code or SAML
 * assertion replayed against a DIFFERENT worker hit a cold cache and was ACCEPTED — the
 * single-use guarantee held per process, not per fleet, which is exactly what a replay
 * attack defeats. The old shape was also a check-then-mark TOCTOU: two concurrent
 * requests carrying the same code both passed the check before either marked it.
 *
 * The guard is now one atomic INSERT … ON CONFLICT claim in a shared table, so exactly
 * one caller can ever win — across workers, nodes, and concurrent requests.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/auth-replay-guard-shared.test.ts
 */
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a real DB)."); process.exit(2); }
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "a7f3c1e9b2d84605f8a1c3e7b9d20486f5a3c1e9b7d2048"; // high-entropy literal (auth.ts rejects placeholders)
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✓", m); } else { failed++; console.log("  ✗ FAIL:", m); } };

async function main() {
  const { claimOnce, _resetLocalReplayState } = await import("../server/authReplayGuard");
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const suffix = Math.abs(Number(process.pid)).toString(36);

  // ── 1. First use wins; a second use inside the window is refused ─────────────
  {
    const key = `totp:user-a-${suffix}:123456`;
    ok((await claimOnce(key, 90_000)) === true, "first use of a code is accepted (claimed)");
    ok((await claimOnce(key, 90_000)) === false, "the SAME code presented again is refused (replay)");
  }

  // ── 2. The cross-worker case: a fresh module instance must still refuse ──────
  // A second worker has an EMPTY in-process cache. Under the old per-process Map this is
  // precisely where a replay succeeded; the shared store must still refuse it.
  {
    const key = `totp:user-b-${suffix}:654321`;
    ok((await claimOnce(key, 90_000)) === true, "worker A claims the code");
    _resetLocalReplayState(); // simulate a different worker: cold local state
    ok((await claimOnce(key, 90_000)) === false,
      "worker B (cold cache) still REFUSES it — the guarantee is fleet-wide, not per-process");
  }

  // ── 3. Concurrency: exactly one winner among simultaneous claims ────────────
  // Closes the old check-then-mark TOCTOU.
  {
    const key = `saml:assertion-${suffix}`;
    const results = await Promise.all(Array.from({ length: 12 }, () => claimOnce(key, 600_000)));
    const winners = results.filter(Boolean).length;
    ok(winners === 1, `exactly ONE of 12 concurrent claims wins (got ${winners}) — no check-then-mark race`);
  }

  // ── 4. Expiry: once the window passes, the artifact may be claimed again ────
  {
    const key = `totp:user-c-${suffix}:111111`;
    ok((await claimOnce(key, 40)) === true, "claim with a very short TTL");
    await new Promise((r) => setTimeout(r, 120));
    ok((await claimOnce(key, 40)) === true,
      "after the window expires the key is claimable again (codes are not blocked forever)");
  }

  // ── 5. Distinct artifacts do not collide ────────────────────────────────────
  {
    ok((await claimOnce(`totp:user-d-${suffix}:222222`, 90_000)) === true, "a different code is unaffected");
    ok((await claimOnce(`totp:user-e-${suffix}:222222`, 90_000)) === true, "the same code for a DIFFERENT user is unaffected");
  }

  await db.execute(sql`DELETE FROM auth_replay_guard WHERE key LIKE ${"%" + suffix + "%"}`).catch(() => {});

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  console.log("\n✅ TOTP/SAML single-use is enforced fleet-wide.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
