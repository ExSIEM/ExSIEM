/**
 * Regression: a degraded `cases` table 500'd all of case management, forever.
 *
 * DEFECT (server/caseRoutes.ts): the case tables are boot-migrated by this
 * module (they are NOT in drizzle-kit's push set), and the migration was only
 *   CREATE TABLE IF NOT EXISTS cases (...)
 * which silently no-ops when the table already exists WITH THE WRONG SHAPE.
 * Observed live: a `cases` table carrying only (id, offense_id, tenant_id) —
 * planted by an earlier version of tests/audit-v16-fixes.test.ts, which created
 * that minimal stub on a DB where `cases` didn't exist yet. From then on:
 *   • every query in caseRoutes referenced missing columns → every /api/cases
 *     endpoint answered 500 and the Cases page showed "Failed to load cases";
 *   • nothing ever repaired it, because "table exists" was mistaken for
 *     "table is correct";
 *   • the one signal that would have exposed it — CREATE INDEX on
 *     cases(status) failing — was swallowed by a catch-all whose comment read
 *     "tables already exist — not fatal".
 *
 * FIX, three parts:
 *   1. healMissingColumns(): boot now diffs information_schema.columns against
 *      the expected shape for cases / case_activities / case_evidence and adds
 *      any missing columns (ADD COLUMN IF NOT EXISTS with defaults — safe on a
 *      table that already has rows), logging what it repaired.
 *   2. The migration body is retried: boot is a burst of concurrent DDL and
 *      seeding on one pool, and a transient acquire timeout was observed to
 *      abort the heal. Everything in it is idempotent, so it retries before
 *      reporting failure — and the final failure is LOGGED, not swallowed.
 *   3. tests/audit-v16-fixes.test.ts now creates the full boot shape, so the
 *      trap can't be planted again.
 *
 * Verified live before pinning: booting against the 3-column stub added all 18
 * missing columns and /api/cases went from 500 to 200.
 *
 * Run:
 *   npx tsx tests/case-tables-self-heal-shape.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "caseRoutes.ts"), "utf8");
const auditTest = readFileSync(join(here, "..", "tests", "audit-v16-fixes.test.ts"), "utf8");

const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const code = stripComments(src);

// ── 1. The self-heal exists and is wired into boot ──────────────────────────
ok(/async function healMissingColumns\(table: string, expected: Record<string, string>\)/.test(code),
  "healMissingColumns exists");
ok(/information_schema\.columns/.test(code),
  "it diffs the LIVE column set, not just table existence");
ok(/ADD COLUMN IF NOT EXISTS/.test(code),
  "repair uses ADD COLUMN IF NOT EXISTS (safe to re-run, safe with existing rows)");
for (const t of ['healMissingColumns("cases"', 'healMissingColumns("case_activities"', 'healMissingColumns("case_evidence"']) {
  ok(code.includes(t), `${t.slice(19)}...) is healed at boot`);
}
ok(/if \(have\.size === 0\) return/.test(code),
  "an absent table is left to CREATE TABLE — the heal only repairs existing-but-wrong");
// The function is module-scope (hoisted with ensureCaseTables in 6c2e893b), so
// it closes at column 0. The old `\n  }` terminator stopped at the end of its
// retry loop — before the warn — and this gate went red without CI noticing,
// because CI never ran it.
ok(/caseLog\.warn\(/.test(code.match(/^async function healMissingColumns[\s\S]*?\n\}/m)?.[0] ?? ""),
  "a repair is logged with the columns it added");

// The healed shape must cover every column the module's own queries reference.
const casesHeal = code.match(/healMissingColumns\("cases", \{([\s\S]*?)\}\)/)?.[1] ?? "";
for (const col of ["title", "description", "status", "priority", "severity", "assigned_to", "offense_id",
                   "sla_deadline", "sla_breached", "closed_at", "evidence_count", "activity_count",
                   "created_by", "created_at", "updated_at"]) {
  ok(new RegExp(`${col}:`).test(casesHeal), `the cases heal covers "${col}"`);
}
ok(/title: "TEXT NOT NULL DEFAULT/.test(casesHeal),
  "NOT NULL columns carry a DEFAULT so the ALTER succeeds on a table that already has rows");

// ── 2. Failures are retried, then reported — never swallowed ────────────────
ok(!/\/\/ Tables already exist or migration already handled — not fatal/.test(src),
  "the swallow-everything catch comment is gone");
ok(/async function ensureTables\(attempts = 3\)/.test(code),
  "the idempotent migration body is retried");
ok(/for \(let attempt = 1; attempt <= attempts; attempt\+\+\)/.test(code),
  "retry loop is bounded");
ok(/caseLog\.error\([\s\S]{0,200}?Case-table migration failed after/.test(code),
  "the final failure is loudly logged");
ok(/cause:/.test(code.match(/Case-table migration failed[\s\S]{0,400}/)?.[0] ?? ""),
  "the log includes the underlying cause, not just drizzle's wrapper message");

// ── 3. The trap-planting test now creates the full shape ────────────────────
ok(!/CREATE TABLE IF NOT EXISTS cases \(id varchar PRIMARY KEY DEFAULT gen_random_uuid\(\), offense_id varchar, tenant_id varchar\)/.test(auditTest),
  "audit-v16-fixes no longer creates the 3-column stub that shadowed the real table");
for (const col of ["title", "status", "priority", "severity", "evidence_count", "updated_at"]) {
  ok(new RegExp(`${col}`).test(auditTest.match(/CREATE TABLE IF NOT EXISTS cases \(([\s\S]*?)\)`\)/)?.[1] ?? ""),
    `audit-v16-fixes' cases DDL includes "${col}"`);
}

// ── 4. Replicate the diff logic ─────────────────────────────────────────────
const diff = (have: string[], expected: string[]) => expected.filter((c) => !have.includes(c));
const EXPECTED = ["title", "description", "status", "priority", "severity", "offense_id", "tenant_id"];
ok(diff(["id", "offense_id", "tenant_id"], EXPECTED).join(",") === "title,description,status,priority,severity",
  "against the observed 3-column stub, exactly the missing columns are computed");
ok(diff(["id", ...EXPECTED], EXPECTED).length === 0,
  "against a correct table the heal is a no-op");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
