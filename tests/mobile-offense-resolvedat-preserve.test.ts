/**
 * Mobile offense close must PRESERVE the first resolution time (SLA/MTTR integrity).
 *
 * MTTR / SLA-resolution compliance is computed as (resolved_at − created_at)
 * (reportGenerator.ts, routes.ts:17174). Every offense-status write path preserves the
 * FIRST resolution time via COALESCE(resolved_at, now()) — the single PATCH, the bulk
 * update, and the SOC-ops bulk — so a later resolved→closed transition doesn't move the
 * clock. The mobile path (server/mobileRoutes.ts) was the lone outlier: it stamped
 * `resolvedAt = new Date()` UNCONDITIONALLY on resolve/close, and since `resolved` isn't
 * a terminal status its own guard blocks, a resolved→closed transition OVERWROTE the
 * original resolution time with the (later) close time — inflating MTTR and mis-reporting
 * a within-SLA resolution as an SLA breach.
 *
 * Fix: resolvedAt = COALESCE(offenses.resolvedAt, now()) when resolving; null on reopen.
 *
 * This models the OLD (overwrite) vs NEW (COALESCE preserve-first) semantics — the SQL
 * `COALESCE(resolved_at, now())` is exactly `resolved_at ?? now` — over the concrete
 * "resolved at 10:30, closed at 14:00" scenario, plus a source-invariant.
 *
 * Usage: npx tsx tests/mobile-offense-resolvedat-preserve.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const RESOLVING = (s: string) => s === "resolved" || s === "closed";
// OLD (buggy): unconditional stamp.
const oldResolvedAt = (_prev: number | null, status: string, now: number): number | null =>
  RESOLVING(status) ? now : null;
// NEW (fix): COALESCE(resolved_at, now()) === prev ?? now.
const newResolvedAt = (prev: number | null, status: string, now: number): number | null =>
  RESOLVING(status) ? (prev ?? now) : null;

const CREATED = 0;
const RESOLVE_T = 30 * 60_000;   // 10:30 (created 10:00) → MTTR 30 min
const CLOSE_T = 4 * 60 * 60_000; // 14:00
const SLA_MS = 60 * 60_000;      // 60-minute resolution SLA

// ── The bug: OLD logic overwrites on resolved → closed ──────────────────────────
{
  let r = oldResolvedAt(null, "resolved", RESOLVE_T);            // 10:30
  r = oldResolvedAt(r, "closed", CLOSE_T);                        // overwritten → 14:00
  const mttr = (r! - CREATED);
  ok(r === CLOSE_T, "OLD logic: resolved→closed OVERWRITES resolvedAt with the close time (the bug)");
  ok(mttr > SLA_MS, `OLD logic: MTTR reads ${mttr / 60000}min → mis-reported as an SLA BREACH (was resolved in 30min)`);
}

// ── The fix: NEW logic preserves the first resolution time ──────────────────────
{
  let r = newResolvedAt(null, "resolved", RESOLVE_T);            // 10:30
  r = newResolvedAt(r, "closed", CLOSE_T);                        // preserved → 10:30
  const mttr = (r! - CREATED);
  ok(r === RESOLVE_T, "NEW logic: resolved→closed PRESERVES the first resolution time (COALESCE)");
  ok(mttr <= SLA_MS, `NEW logic: MTTR reads ${mttr / 60000}min → correctly within SLA`);
}

// ── Both clear resolvedAt on reopen; a fresh resolve stamps now ─────────────────
ok(newResolvedAt(RESOLVE_T, "investigating", CLOSE_T) === null, "reopen (non-resolving status) clears resolvedAt");
ok(newResolvedAt(null, "resolved", RESOLVE_T) === RESOLVE_T, "a first-time resolve with no prior resolvedAt stamps now()");
ok(newResolvedAt(RESOLVE_T, "closed", CLOSE_T) === RESOLVE_T && newResolvedAt(RESOLVE_T, "resolved", CLOSE_T) === RESOLVE_T,
  "an already-resolved offense keeps its time through both closed and re-resolved writes");

// ── Source-invariant: mobileRoutes uses the COALESCE pattern, not unconditional now ─
console.log("\nSource-invariant:");
const src = readFileSync(join(ROOT, "server", "mobileRoutes.ts"), "utf8");
ok(/resolvedAt: isResolving \? sql`COALESCE\(\$\{offenses\.resolvedAt\}, now\(\)\)` : null/.test(src),
  "mobileRoutes sets resolvedAt via COALESCE(offenses.resolvedAt, now()) (preserve-first), clearing on reopen");
ok(!/const resolvedAt = \(status === 'resolved' \|\| status === 'closed'\) \? new Date\(\) : null;/.test(src),
  "the old unconditional `resolvedAt = new Date()` stamp is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
