/**
 * Cluster-wide single-use guard for authentication artifacts (TOTP codes, SAML
 * assertion IDs).
 *
 * Both replay caches used to be per-process in-memory Maps. ExSIEM runs multi-worker
 * (cluster.ts) and can run multi-node, so a captured-but-still-valid TOTP code or SAML
 * assertion replayed against a DIFFERENT worker hit a cold cache and was accepted: the
 * single-use guarantee held per process, not per fleet. That is the whole point of the
 * guard, so it has to be shared state.
 *
 * It also merges the old check-then-mark pair into ONE atomic claim. The previous shape
 * (`if (isReplayed(x)) reject; ... markUsed(x)`) is itself a TOCTOU: two concurrent
 * requests carrying the same code both pass the check before either marks, so even a
 * single process could accept the same code twice.
 *
 * The claim is a single INSERT … ON CONFLICT that also handles expiry:
 *   - no row, or a row whose window has passed  → we take it, returns true (first use)
 *   - a live row                                → nobody updates, returns false (REPLAY)
 * Postgres serialises the conflicting writers, so exactly one caller can ever win.
 *
 * Failure policy: on a DB error we fall back to the in-process map and log. Failing the
 * login outright would be pointless — every auth path already needs the DB to load the
 * user, so a DB outage fails the login anyway — and the fallback still blocks the
 * same-worker replay it always did.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("auth-replay");

// Local fallback, used only when the shared store is unreachable.
const _local = new Map<string, number>();
const LOCAL_MAX = 20_000;

function localClaim(key: string, ttlMs: number, nowMs: number): boolean {
  const prev = _local.get(key);
  if (prev !== undefined && prev > nowMs) return false; // live → replay
  if (_local.size > LOCAL_MAX) {
    for (const [k, exp] of _local) if (exp <= nowMs) _local.delete(k);
    if (_local.size > LOCAL_MAX) _local.clear();
  }
  _local.set(key, nowMs + ttlMs);
  return true;
}

let _tableReady: Promise<void> | null = null;
function ensureTable(): Promise<void> {
  if (_tableReady) return _tableReady;
  {
    const p: Promise<void> = db.execute(sql`
      CREATE TABLE IF NOT EXISTS auth_replay_guard (
        key text PRIMARY KEY,
        expires_at timestamptz NOT NULL
      )
    `).then(async () => {
      // Expired rows are dead weight; index the sweep column.
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_auth_replay_expires ON auth_replay_guard (expires_at)`)
        .catch(() => { /* index is an optimisation, not a correctness requirement */ });
    }).catch((e: any) => {
      _tableReady = null; // let a later call retry
      throw e;
    });
    _tableReady = p;
    return p;
  }
}

/**
 * Atomically claim `key` for `ttlMs`. Returns true when the caller is the FIRST to claim
 * it (i.e. this use is legitimate), false when a live claim already exists (a REPLAY).
 */
export async function claimOnce(key: string, ttlMs: number): Promise<boolean> {
  const nowMs = Date.now();
  try {
    await ensureTable();
    const expires = new Date(nowMs + ttlMs);
    const res: any = await db.execute(sql`
      INSERT INTO auth_replay_guard (key, expires_at)
      VALUES (${key}, ${expires})
      ON CONFLICT (key) DO UPDATE SET expires_at = EXCLUDED.expires_at
        WHERE auth_replay_guard.expires_at <= now()
      RETURNING key
    `);
    const rows = res?.rows ?? res ?? [];
    // Opportunistically drop expired rows so the table cannot grow without bound.
    if (Math.random() < 0.01) {
      db.execute(sql`DELETE FROM auth_replay_guard WHERE expires_at <= now() - INTERVAL '1 hour'`)
        .catch(() => { /* best-effort */ });
    }
    return rows.length > 0;
  } catch (e: any) {
    log.warn(
      `shared replay store unavailable (${e?.message ?? String(e)}) — falling back to the per-process guard; ` +
      `cross-worker replay is not blocked while this persists`,
    );
    return localClaim(key, ttlMs, nowMs);
  }
}

/** Test seam: drop the in-process fallback state. */
export function _resetLocalReplayState(): void {
  _local.clear();
}
