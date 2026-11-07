/**
 * Threshold-rule groupBy must be case-INSENSITIVE (brute-force / password-spray evasion).
 *
 * Threshold rules count "N events sharing an entity" (groupBy user/host/source). The
 * rule CONDITION matcher folds case, but the grouping used the raw, case-preserved value
 * (resolveEntryField) at every site: the SQL candidate narrow (`col = groupVal`), the
 * authoritative in-memory grouping (`=== groupVal`), the per-group cooldown key, and the
 * alert fingerprint discriminator. Windows AD / most IdPs are case-insensitive on the
 * account name, so `admin`/`Admin`/`ADMIN` are ONE account — but each landed in a
 * DISTINCT count-1 group. An attacker sprays one account rotating the username casing and
 * the threshold (e.g. 5 failed logins / 5 min, groupBy user) NEVER accumulates → the
 * detection silently never fires. This blinds the entire threshold-correlation class.
 *
 * Fix: resolveGroupKey folds case, used at every group-key site, with lower(col) in the
 * SQL narrow so all four agree. This proves the fold and that mixed-case attempts now
 * coalesce into one group that meets the threshold, plus source-invariants.
 *
 * Usage: npx tsx tests/threshold-groupby-casefold.test.ts   (no DB needed)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { resolveGroupKey } = await import("../server/realtimePipeline");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── The key is case-folded ──────────────────────────────────────────────────────
console.log("resolveGroupKey folds case:");
ok(resolveGroupKey({ user: "Admin" }, "user") === "admin", `"Admin" → "admin"`);
ok(resolveGroupKey({ user: "ADMIN" }, "user") === "admin", `"ADMIN" → "admin"`);
ok(resolveGroupKey({ user: "aDmIn" }, "user") === "admin", `"aDmIn" → "admin"`);
ok(resolveGroupKey({ user: "" }, "user") === "", "empty stays empty (fail-closed upstream)");
ok(resolveGroupKey({ sourceIp: "10.0.0.5" }, "sourceIp") === "10.0.0.5", "a value with no letters is unchanged (IPv4)");

// ── The evasion is defeated: mixed-case spray coalesces into ONE group ──────────
console.log("\nA password spray rotating the username casing now counts as ONE group:");
const THRESHOLD = 5;
// 5 failed-login attempts against the SAME real account, each a different casing.
const attempts = [{ user: "admin" }, { user: "Admin" }, { user: "ADMIN" }, { user: "aDmin" }, { user: "adMIN" }];
const groupKey = resolveGroupKey(attempts[0], "user"); // "admin"

const foldedCount = attempts.filter((c) => resolveGroupKey(c, "user") === groupKey).length;
ok(foldedCount === 5, `case-folded grouping counts all ${attempts.length} attempts in one group (${foldedCount}) → meets threshold ${THRESHOLD}`);
ok(foldedCount >= THRESHOLD, "→ the brute-force rule FIRES");

// Contrast the OLD case-sensitive grouping (raw string equality): each in its own group.
const rawCount = attempts.filter((c) => String((c as any).user) === "admin").length;
ok(rawCount === 1, `the old case-sensitive grouping counted only ${rawCount} (each casing a distinct count-1 group)`);
ok(rawCount < THRESHOLD, "→ the old code NEVER reached the threshold (the evasion)");

// ── Source-invariants: every group-key site folds, incl. the SQL narrow ─────────
console.log("\nSource-invariant (every group-key derivation folds case):");
const src = readFileSync(join(ROOT, "server", "realtimePipeline.ts"), "utf8");
ok(/export function resolveGroupKey\(entry: any, field: string\): string \{\s*\n\s*return resolveEntryField\(entry, field\)\.toLowerCase\(\);/.test(src),
  "resolveGroupKey folds via resolveEntryField(...).toLowerCase()");
ok(/groupVal = resolveGroupKey\(log, rule\.groupByField\)/.test(src),
  "the threshold trigger derives groupVal via resolveGroupKey");
// DET-38 widened the narrow to `AND (lower(col) = groupVal OR COALESCE(col, '') = '')`
// (empty-column rows stay candidates); the column is still folded with lower().
ok(/AND \(?lower\(\$\{sql\.raw\(col\)\}\) = \$\{groupVal\}/.test(src),
  "the SQL candidate narrow folds the column with lower() to match groupVal");
ok(/survivors\.filter\(\(c\) => resolveGroupKey\(c, rule\.groupByField!\) === groupVal\)/.test(src),
  "the authoritative in-memory grouping uses resolveGroupKey");
ok(/const groupVal = m\.rule\.groupByField \? resolveGroupKey\(m\.log, m\.rule\.groupByField\)/.test(src),
  "the in-flush dedup key uses resolveGroupKey");
ok(!/resolveEntryField\(c, rule\.groupByField!\) === groupVal/.test(src),
  "the old case-sensitive in-memory grouping is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
