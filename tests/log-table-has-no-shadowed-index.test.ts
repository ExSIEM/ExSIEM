/** ExSIEM — release regression test. */
/**
 * The log table carries no single-column index that a tenant-led index shadows.
 *
 * WHERE THIS CAME FROM. security_logs is the insert-hot table, and every index
 * on it is paid for on every row. Five of its indexes were on one column each —
 * level, source, category, protocol, "user" — while another index on the same
 * table already led with tenant_id and then that same column. Every read of
 * this table names its tenant, so for a tenant's query the longer index does
 * everything the bare one could.
 *
 * Measured, not assumed (2026-11-15, a 600,000-row copy, three tenants, eight
 * query shapes per column — newest 100, counts, with and without a time window,
 * one tenant, a list of tenants, no tenant):
 *   - with one tenant named, the planner never chose any of the five;
 *   - it chose them only when NO tenant was named, which no screen does;
 *   - paired insert runs with and without the five: 5–15% less time.
 * Three other single-column indexes — action, storage_tier, ai_priority_score —
 * WERE chosen for one tenant's counts (21 ms against 123 ms without), because
 * nothing leads with them behind tenant_id. They stay, and this test says so,
 * so nobody removes them by analogy.
 *
 * WHAT IT HOLDS. Reading the index declarations from the two places that create
 * them (shared/schema.ts and server/dbOptimize.ts): no index on exactly one
 * column X exists alongside an index that begins (tenant_id, X, …).
 *
 * Shown to fail: declare index("idx_security_logs_level").on(table.level) again.
 *
 * Run: npx tsx tests/log-table-has-no-shadowed-index.test.ts
 */
import fs from "node:fs";
import path from "node:path";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};
const ROOT = path.resolve(import.meta.dirname, "..");
const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8");
const noComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

interface Idx { name: string; cols: string[]; from: string }
const snake = (c: string) => c.replace(/[A-Z]/g, (m) => "_" + m.toLowerCase());
const indexes: Idx[] = [];

// shared/schema.ts — the securityLogs table's own index list.
{
  const schema = noComments(read("shared/schema.ts"));
  const at = schema.indexOf('export const securityLogs = pgTable("security_logs"');
  const end = schema.indexOf("\n]);", at);
  const block = schema.slice(at, end);
  for (const m of block.matchAll(/index\("([^"]+)"\)\s*\.on\(([^)]*(?:\([^)]*\)[^)]*)*)\)/g)) {
    const cols = m[2].split(",").map((c) => c.trim()).map((c) => (c.startsWith("table.") ? snake(c.slice(6)) : c));
    indexes.push({ name: m[1], cols, from: "shared/schema.ts" });
  }
  ok(at > 0 && end > at && indexes.length >= 8, `read ${indexes.length} indexes from the table's declaration`);
}
// server/dbOptimize.ts — btree indexes created at startup.
const opt = noComments(read("server/dbOptimize.ts"));
{
  let n = 0;
  for (const m of opt.matchAll(/CREATE INDEX CONCURRENTLY IF NOT EXISTS (\w+) ON security_logs \(([^`]*?)\)(?: WHERE [^`]*)?`/g)) {
    const cols = m[2].split(",").map((c) => c.trim().replace(/\\?"/g, "").replace(/\s+(DESC|ASC)$/i, ""));
    indexes.push({ name: m[1], cols, from: "server/dbOptimize.ts" });
    n++;
  }
  ok(n >= 5, `and ${n} from the startup DDL`);
}

console.log("\n── no bare index beside a tenant-led one on the same column ──");
const shadowOf = (x: string) => indexes.find((j) => j.cols.length >= 2 && j.cols[0] === "tenant_id" && j.cols[1] === x);
const bare = indexes.filter((i) => i.cols.length === 1 && /^\w+$/.test(i.cols[0]));
const shadowed = bare.filter((i) => shadowOf(i.cols[0]));
ok(shadowed.length === 0, `none of the ${bare.length} single-column indexes is shadowed${shadowed.length ? `  [${shadowed.map((i) => `${i.name} by ${shadowOf(i.cols[0])!.name}`).join("; ")}]` : ""}`);

console.log("\n── the five that were ──");
const dropList = opt.slice(opt.indexOf("const DROP_HEAVY_INDEXES = ["));
const drops = dropList.slice(0, dropList.indexOf("\n];"));
for (const [name, col] of [["idx_security_logs_level", "level"], ["idx_security_logs_source", "source"], ["idx_security_logs_category", "category"], ["idx_security_logs_protocol", "protocol"], ["idx_security_logs_user", "user"]]) {
  const by = shadowOf(col);
  ok(!indexes.some((i) => i.name === name) && drops.includes(`\`DROP INDEX CONCURRENTLY IF EXISTS ${name}\``) && !!by,
    `${name} is neither declared nor created, an existing install drops it, and ${by?.name ?? "(nothing)"} serves ${col}`);
}
ok(/for \(const stmt of DROP_HEAVY_INDEXES\)/.test(opt), "through the list the startup actually runs");

console.log("\n── the three that are used ──");
for (const [name, col] of [["idx_security_logs_action", "action"], ["idx_security_logs_storage_tier", "storage_tier"], ["idx_security_logs_priority", "ai_priority_score"]]) {
  ok(indexes.some((i) => i.name === name && i.cols.length === 1 && i.cols[0] === col) && !shadowOf(col) && !drops.includes(name),
    `${name} stays: nothing leads with ${col} behind tenant_id`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} log-table-has-no-shadowed-index: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
