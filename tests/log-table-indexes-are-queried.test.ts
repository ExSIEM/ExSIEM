/** ExSIEM — release regression test. */
/**
 * No index on the log table that nothing can use.
 *
 * WHERE THIS CAME FROM. `security_logs` carried a tsvector GIN index on
 * `message`, created on every install, with a comment saying the query builder
 * "auto-routes single alphanumeric tokens to this index". It did not: there was
 * no `to_tsquery`, no `@@`, anywhere in the server. Every message search is
 * `ILIKE`, which a tsvector index cannot serve — and a word match is not a
 * substring match, so it could not simply have been wired in.
 *
 * An index nothing queries is pure cost, and this one was the largest single
 * cost of an insert on a default install. Measured on a copy of the table with
 * the default index set, 150,000 rows per run: 14.4–15.2 s with it, 9.4–9.5 s
 * without.
 *
 * WHAT IT HOLDS.
 *   1. The index is not created any more, by the startup DDL or the schema.
 *   2. An existing install drops it at startup.
 *   3. The general rule: an expression index is only as useful as the queries
 *      written in that expression. Every `to_tsvector(...)` index anywhere in
 *      the startup DDL or the schema must have a full-text query somewhere in
 *      the server that could use it.
 *   4. The trigram indexes that DO serve message search stay opt-in, and the
 *      switch is documented with what it costs.
 *
 * Shown to fail: put the CREATE INDEX line back in STRUCTURED_GIN_INDEXES.
 *
 * Run: npx tsx tests/log-table-indexes-are-queried.test.ts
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

const opt = read("server/dbOptimize.ts");
const optCode = noComments(opt);
const schema = noComments(read("shared/schema.ts"));

console.log("\n── 1 & 2. the unused index is retired ──");
ok(!/CREATE INDEX[^`]*idx_security_logs_message_tsv/.test(optCode), "the startup DDL does not create idx_security_logs_message_tsv");
ok(!/idx_security_logs_message_tsv/.test(schema), "…and the schema does not declare it (db:push would recreate it)");
ok(/`DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_message_tsv`/.test(optCode), "an existing install drops it at startup");
{
  const dropList = optCode.slice(optCode.indexOf("const DROP_HEAVY_INDEXES = ["));
  ok(/idx_security_logs_message_tsv/.test(dropList.slice(0, dropList.indexOf("];"))) && /for \(const stmt of DROP_HEAVY_INDEXES\)/.test(optCode), "…through the list the startup actually runs");
}

console.log("\n── 3. every full-text index has a query that can use it ──");
{
  const serverFiles: string[] = [];
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
      if (e.isDirectory()) { if (e.name !== "node_modules") walk(`${dir}/${e.name}`); }
      else if (/\.(ts|mjs|sql)$/.test(e.name)) serverFiles.push(`${dir}/${e.name}`);
    }
  };
  walk("server"); walk("shared");
  const all = serverFiles.map((f) => [f, noComments(read(f))] as const);
  const creates = all.flatMap(([f, src]) => [...src.matchAll(/CREATE INDEX[^`;]*to_tsvector\([^`;]*/g)].map((m) => `${f}: ${m[0].slice(0, 90)}`));
  const declared = [...schema.matchAll(/index\("([^"]+)"\)[^\n]*to_tsvector/g)].map((m) => `shared/schema.ts: ${m[1]}`);
  const fullTextQueries = all.filter(([, src]) => /to_tsquery|plainto_tsquery|websearch_to_tsquery|phraseto_tsquery/.test(src)).map(([f]) => f);
  const indexes = [...creates, ...declared];
  ok(serverFiles.length > 300, `read ${serverFiles.length} server and shared files`);
  ok(indexes.length === 0 || fullTextQueries.length > 0,
    indexes.length === 0
      ? "no full-text (tsvector) index is created — and none is needed, since no query is written against one"
      : `the ${indexes.length} full-text index(es) have a full-text query that can use them  [${fullTextQueries.slice(0, 3).join(", ") || `none — unused: ${indexes.join("; ")}`}]`);
}

console.log("\n── 4. the indexes that do serve message search are a documented choice ──");
ok(/const TRGM_INDEXES_ENABLED = process\.env\.ENABLE_TRGM_INDEXES === "true";/.test(optCode) && /idx_security_logs_message_trgm ON security_logs USING gin \(message gin_trgm_ops\)/.test(optCode),
  "the trigram index on message is created only when ENABLE_TRGM_INDEXES=true");
{
  const cfg = read("docs/CONFIGURATION.md"), env = read(".env.example");
  ok(/\| `ENABLE_TRGM_INDEXES` \| `false` \|/.test(cfg) && /roughly half of all insert time/.test(cfg) && /No query ever used it/.test(cfg), "docs/CONFIGURATION.md documents the switch, what it costs, and the index that was removed");
  ok(/^# ENABLE_TRGM_INDEXES=true$/m.test(env), ".env.example carries it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} log-table-indexes-are-queried: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
