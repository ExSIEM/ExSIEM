/** ExSIEM — release regression test. */
/**
 * OPS-06 — the audit chain's row serialization must be injective.
 *
 * Through checkpoint format v4, canonicalizeAuditRow rewrote every unit
 * separator (\x1f) inside a field to a space before joining fields on \x1f, so
 * `left right` and `left\x1fright` produced the same canonical bytes and the
 * same chain root: an edit between the two was invisible to verification.
 *
 * Format v5 escapes instead. Older checkpoints keep the serialization their
 * signatures were computed over, so existing evidence verifies unchanged.
 *
 * Run: npx tsx tests/ops-audit-canonical-injective.test.ts
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

process.env.FIELD_ENCRYPTION_KEY ||= "ops-gate-audit-key-0123456789abcdefghijkl";
// Pure functions only: the pool is never queried, it just has to construct.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
const { canonicalizeAuditRow, chainRoot } = await import("../server/auditSeal");

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const base = { id: "a1", created_at_txt: "2026-01-01T00:00:00.000000", event_type: "login", severity: "info", source: "auth", outcome: "success" };
const spaced = { ...base, description: "left right" };
const separated = { ...base, description: "left\x1fright" };
const escaped = { ...base, description: "left\x1bfright" };

console.log("\n── v5 (current): distinct stored values serialize distinctly ──");
ok(canonicalizeAuditRow(spaced) !== canonicalizeAuditRow(separated), "\"left right\" ≠ \"left\\x1fright\"");
ok(chainRoot([spaced]) !== chainRoot([separated]), "…and their chain roots differ");
ok(canonicalizeAuditRow(separated) !== canonicalizeAuditRow(escaped), "the escape itself cannot be forged by writing the escape sequence literally");
// Field boundaries: moving a separator between two adjacent fields must not collide.
const shiftA = { ...base, description: "x\x1f", details: "y" };
const shiftB = { ...base, description: "x", details: "\x1fy" };
ok(canonicalizeAuditRow(shiftA) !== canonicalizeAuditRow(shiftB), "a separator moved across a field boundary is detected");

console.log("\n── backward verification: pre-v5 bytes are unchanged ──");
const plain = { ...base, description: "nothing special", details: { k: "v" } };
ok(canonicalizeAuditRow(plain, 4) === canonicalizeAuditRow(plain, 5), "a row without \\x1b/\\x1f serializes identically under v4 and v5");
ok(canonicalizeAuditRow(spaced, 4) === canonicalizeAuditRow(separated, 4), "v4 keeps its original (lossy) bytes, so old signatures still verify");

console.log("\n── the sealer writes v5 and the verifier re-hashes under the signed version ──");
const src = readFileSync(join(process.cwd(), "server", "auditSeal.ts"), "utf8");
ok(/const CHECKPOINT_FORMAT = 5;/.test(src) && /VERIFIABLE_FORMATS = \[5, 4, 3, 2\]/.test(src), "format v5 is written and v2–v5 are verifiable");
ok(/chainRoot\(rows, effectiveVersion\)/.test(src), "verification re-hashes with the checkpoint's own (signed) format");
ok(/FROM audit_checkpoints WHERE format_version < 3/.test(src), "only interval-committed (v2) checkpoints act as the legacy watermark");

console.log(`\nOPS audit canonical injective: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
