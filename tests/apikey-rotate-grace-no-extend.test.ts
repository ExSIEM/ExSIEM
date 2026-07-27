/**
 * API-key rotation grace window must never EXTEND the retired secret's life.
 *
 * `POST /api/api-keys/:id/rotate` mints a fresh secret and retires the old one,
 * either immediately (graceHours=0) or after a caller-chosen grace window of up
 * to 168h. The retirement was implemented as an unconditional overwrite:
 *
 *     expiresAt: new Date(Date.now() + graceHours * 3600_000)
 *
 * That is only a retirement when the source key has NO expiry (or one further
 * out than the window). When the source key's policy expiry falls INSIDE the
 * window the overwrite moves the expiry LATER — rotation, a containment action,
 * silently hands the old secret extra life:
 *
 *   key K expiresAt = now + 1h  →  rotate(graceHours=168)  →  K expiresAt = now + 168h
 *
 * K keeps authenticating for another six days past the expiry its policy set,
 * and the audit record still reports `graceHours: 168` — so the extension leaves
 * no trace distinguishable from a normal rotation. The auth path honours
 * expiresAt (`apiKeyRoutes.ts` fetch guard, `auth.ts` key verification), so the
 * extra window is real usable credential lifetime, not a cosmetic field.
 *
 * `rotationRetireAt()` now takes whichever instant comes FIRST, so grace can
 * only ever shorten. Behavioral (the pure helper) + source-invariant (the route
 * uses it and no longer overwrites unconditionally).
 *
 * Usage: npx tsx tests/apikey-rotate-grace-no-extend.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { rotationRetireAt } = await import("../server/apiKeyRoutes");

const H = 3600_000;
const NOW = Date.UTC(2026, 0, 1, 0, 0, 0); // fixed clock — no wall-time flake

console.log("\n=== grace may only SHORTEN the retired secret's life ===");

// The headline regression: source expires in 1h, caller asks for a 168h grace.
{
  const existing = new Date(NOW + 1 * H);
  const got = rotationRetireAt(existing, 168, NOW);
  ok(got.getTime() === existing.getTime(),
    "source expiring in 1h + graceHours=168 retires at the ORIGINAL 1h expiry (not 168h)");
  ok(got.getTime() <= NOW + 168 * H,
    "retirement never lands after the requested window");
}

// Any source expiry inside the window wins, at several scales.
for (const [existingH, graceH] of [[1, 24], [12, 24], [23.5, 24], [0.5, 168], [100, 168]] as const) {
  const existing = new Date(NOW + existingH * H);
  const got = rotationRetireAt(existing, graceH, NOW);
  ok(got.getTime() === existing.getTime(),
    `expiry in ${existingH}h with graceHours=${graceH} retires at ${existingH}h (grace does not extend)`);
}

console.log("\n=== grace still applies when it is the shorter of the two ===");
{
  // Source expires far out (or never) — grace is the real retirement and must bite.
  const existing = new Date(NOW + 30 * 24 * H); // 30 days
  const got = rotationRetireAt(existing, 24, NOW);
  ok(got.getTime() === NOW + 24 * H,
    "source expiring in 30d with graceHours=24 retires at 24h (grace shortens)");
}
ok(rotationRetireAt(null, 24, NOW).getTime() === NOW + 24 * H,
  "never-expiring source (null) retires at the grace window");
ok(rotationRetireAt(undefined, 1, NOW).getTime() === NOW + 1 * H,
  "undefined expiry is treated as never-expiring → grace applies");
ok(rotationRetireAt("", 6, NOW).getTime() === NOW + 6 * H,
  "empty-string expiry is treated as never-expiring → grace applies");
ok(rotationRetireAt("not-a-date", 6, NOW).getTime() === NOW + 6 * H,
  "unparseable expiry falls back to the grace window (fails closed, never NaN)");

console.log("\n=== ISO-string expiries are handled identically to Date ===");
{
  const iso = new Date(NOW + 2 * H).toISOString();
  ok(rotationRetireAt(iso, 168, NOW).getTime() === NOW + 2 * H,
    "ISO-string expiry inside the window still wins");
}

console.log("\n=== result is always a valid Date, never NaN ===");
for (const v of [null, undefined, "", "garbage", new Date(NOW + H), new Date(NOW + H).toISOString()]) {
  ok(!isNaN(rotationRetireAt(v as any, 24, NOW).getTime()), `valid Date for input ${JSON.stringify(v)}`);
}

console.log("\n=== source: the rotate route uses the helper ===");
const src = readFileSync(join(__dirname, "..", "server", "apiKeyRoutes.ts"), "utf8");
const rotate = src.slice(src.indexOf('"/api/api-keys/:id/rotate"'), src.indexOf('app.delete("/api/api-keys/:id"'));
ok(rotate.length > 200, "located the rotate route body");
ok(/rotationRetireAt\(\s*row\.expiresAt/.test(rotate),
  "rotate derives the retirement instant from rotationRetireAt(row.expiresAt, ...)");
ok(!/expiresAt:\s*new Date\(Date\.now\(\)\s*\+\s*graceHours/.test(rotate),
  "rotate no longer overwrites expiresAt with an unconditional now+graceHours");
ok(/oldKeyRetiresAt/.test(rotate),
  "the audit record carries the instant the old secret actually dies, not just the requested window");
ok(/export function rotationRetireAt/.test(src), "rotationRetireAt is exported for testing");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
