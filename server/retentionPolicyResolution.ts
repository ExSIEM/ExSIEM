/**
 * ExSIEM — which retention policy governs a tenant?
 *
 * `retention_policies` has NO unique constraint on `tenant_id` (nor on
 * `is_default`), and `POST /api/retention-policies` is a plain INSERT — so a
 * tenant legitimately ends up with several policy rows, and only ONE of them can
 * govern. Every reader was picking a different one:
 *
 *   storage.getRetentionPolicyForTenant  ORDER BY created_at DESC LIMIT 1  (newest)
 *   storage.getDefaultRetentionPolicy    LIMIT 1, no ORDER BY              (arbitrary)
 *   retentionEngine (×2 bulk fetches)    inArray + Map, last row wins      (arbitrary)
 *   retentionEngine (×2 default fetches) LIMIT 1, no ORDER BY              (arbitrary)
 *   storageTieringEngine (×3)            same two shapes                   (arbitrary)
 *   routes PATCH /api/tenants/:id        LIMIT 1, no ORDER BY              (arbitrary)
 *
 * "Arbitrary" means physical heap order, which changes under ordinary DELETE +
 * autovacuum slot reuse. Measured on a real database: after a filler policy was
 * deleted and the space reclaimed, a newly created legal-hold policy landed in
 * the freed low slot, so the *older* purge policy sorted last —
 *
 *   UI / storage shows the admin -> PROBE-hold-NEW    purgeAllowed=false
 *   retention ENGINE enforces    -> PROBE-purge-OLD   purgeAllowed=true
 *
 * The admin's console said the tenant was under legal hold while the engine was
 * cleared to destroy that tenant's security logs, alerts, offenses, IOCs and
 * login history. Every hold/auto-delete guard in the codebase is correct and is
 * simply asked about the wrong row.
 *
 * This module is the single precedence rule: NEWEST WINS, exactly as the storage
 * layer (and therefore the UI) already reported. `id` breaks a tie, because
 * `created_at` defaults to `now()` — which is identical for rows inserted in one
 * transaction — and NULLS LAST so a row with no timestamp can never outrank a
 * real one.
 *
 * Deliberately dependency-free (schema + drizzle only) so storage, the routes
 * and both engines can all import it without an import cycle.
 */
import { retentionPolicies } from "@shared/schema";
import { sql } from "drizzle-orm";

/**
 * ORDER BY fragment for the single-row queries. Pair with `.limit(1)` to get the
 * governing policy directly from Postgres.
 */
export const POLICY_PRECEDENCE_SQL = sql`${retentionPolicies.createdAt} DESC NULLS LAST, ${retentionPolicies.id} DESC`;

// The `id DESC` tiebreak is compared by Postgres under the database collation
// and by `outranksPolicy` below with JS string `>`; the two must agree or a bulk
// reader and a single-row reader could still split. They do, for these ids:
// `gen_random_uuid()` emits lowercase [0-9a-f] with hyphens at FIXED positions,
// so a collation that ignores hyphens strips the same offsets from every value
// and preserves the relative order, and digits precede letters in both byte
// order and ICU. Measured: 12 rounds x 25 policies inserted in one transaction
// (identical `created_at`, i.e. a genuine tie) -> 0 disagreements between the
// SQL ORDER BY and the comparator.

/** True when `candidate` outranks `incumbent` under the precedence rule above. */
export function outranksPolicy(candidate: any, incumbent: any): boolean {
  if (!candidate) return false;
  if (!incumbent) return true;

  const a = candidate.createdAt ?? candidate.created_at ?? null;
  const b = incumbent.createdAt ?? incumbent.created_at ?? null;
  const ta = a == null ? null : new Date(a).getTime();
  const tb = b == null ? null : new Date(b).getTime();
  const va = ta == null || Number.isNaN(ta) ? null : ta;   // NULLS LAST: an unusable
  const vb = tb == null || Number.isNaN(tb) ? null : tb;   // timestamp ranks lowest

  if (va !== null && vb === null) return true;
  if (va === null && vb !== null) return false;
  if (va !== null && vb !== null && va !== vb) return va > vb;

  // Same instant (or both unusable) — fall back to id DESC so the choice is
  // stable across processes and across restarts, rather than heap order.
  const ia = String(candidate.id ?? "");
  const ib = String(incumbent.id ?? "");
  return ia > ib;
}

/**
 * Collapse a bulk `retention_policies` fetch to exactly one governing policy per
 * tenant. Replaces the `for (…) map.set(p.tenantId, p)` loops, which kept
 * whichever row Postgres happened to return last.
 */
export function pickPolicyPerTenant(rows: any[]): Map<string, any> {
  const byTenant = new Map<string, any>();
  for (const p of rows ?? []) {
    const tid = p?.tenantId ?? p?.tenant_id;
    if (!tid) continue;
    const incumbent = byTenant.get(tid);
    if (!incumbent || outranksPolicy(p, incumbent)) byTenant.set(tid, p);
  }
  return byTenant;
}

/** The governing policy from a set of candidates (e.g. every `is_default` row). */
export function pickGoverningPolicy(rows: any[]): any | undefined {
  let best: any | undefined;
  for (const p of rows ?? []) if (!best || outranksPolicy(p, best)) best = p;
  return best;
}
