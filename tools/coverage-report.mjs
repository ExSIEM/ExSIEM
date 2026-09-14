#!/usr/bin/env node
/**
 * Which server modules does no test read at all?
 *
 * `npm run coverage` runs the DB-free test subset under c8 and writes
 * coverage/lcov.info with `--all`, so a module nothing imported is present at
 * 0% rather than absent. That is the number worth reading first: a module at
 * 40% has a test somewhere that at least loads it; a module at 0% has never
 * been executed by anything under tests/ that can run without a database.
 * Sorted largest first, because an untested 3,000-line module is a different
 * kind of risk from an untested 30-line one.
 *
 * Informational. Nothing gates on a percentage — a threshold would be met by
 * the cheapest test that raises the number, not by the test that matters.
 *
 *   npm run coverage && node tools/coverage-report.mjs [--dir server] [--limit 40] [--json]
 *
 * #StumpIndustriesLLC;)
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const LCOV = join(ROOT, "coverage", "lcov.info");

const argv = process.argv.slice(2);
const flag = (f, d) => { const i = argv.indexOf(f); return i === -1 ? d : argv[i + 1]; };
const dir = flag("--dir", "server").replace(/\/+$/, "");
const limit = Number(flag("--limit", "0")) || Infinity;
const asJson = argv.includes("--json");

if (!existsSync(LCOV)) {
  console.error(`✗ ${relative(ROOT, LCOV)} not found — run \`npm run coverage\` first.`);
  process.exit(2);
}

/** Parse lcov into [{ file, linesFound, linesHit }]. */
function parseLcov(text) {
  const records = [];
  let cur = null;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("SF:")) cur = { file: line.slice(3), linesFound: 0, linesHit: 0 };
    else if (line.startsWith("LF:") && cur) cur.linesFound = Number(line.slice(3));
    else if (line.startsWith("LH:") && cur) cur.linesHit = Number(line.slice(3));
    else if (line === "end_of_record" && cur) { records.push(cur); cur = null; }
  }
  return records;
}

const toRel = (f) => {
  const abs = f.startsWith("/") ? f : join(ROOT, f);
  return relative(ROOT, abs).split(sep).join("/");
};

const all = parseLcov(readFileSync(LCOV, "utf8"))
  .map((r) => ({ ...r, file: toRel(r.file) }))
  .filter((r) => r.file.startsWith(dir + "/") && r.file.endsWith(".ts") && !r.file.endsWith(".d.ts"));

if (all.length === 0) {
  console.error(`✗ no ${dir}/*.ts records in ${relative(ROOT, LCOV)} — was c8 run with --all and --include '${dir}/**'?`);
  process.exit(2);
}

const totalFound = all.reduce((n, r) => n + r.linesFound, 0);
const totalHit = all.reduce((n, r) => n + r.linesHit, 0);
const pct = totalFound ? (100 * totalHit / totalFound) : 0;
const zero = all.filter((r) => r.linesHit === 0).sort((a, b) => b.linesFound - a.linesFound);
const zeroLines = zero.reduce((n, r) => n + r.linesFound, 0);

if (asJson) {
  console.log(JSON.stringify({
    dir, modules: all.length, lines: totalFound, linesHit: totalHit, linePct: Number(pct.toFixed(2)),
    zeroCoverage: zero.map((r) => ({ file: r.file, lines: r.linesFound })),
  }, null, 2));
  process.exit(0);
}

console.log(`\n${dir}/ line coverage (DB-free test subset): ${pct.toFixed(2)}% — ${totalHit.toLocaleString()} of ${totalFound.toLocaleString()} lines across ${all.length} modules`);
console.log(`\n${zero.length} module(s) at 0% — no DB-free test reads them (${zeroLines.toLocaleString()} lines, ${(100 * zeroLines / totalFound).toFixed(1)}% of ${dir}/):\n`);
const shown = zero.slice(0, limit);
const width = Math.max(...shown.map((r) => String(r.linesFound).length), 5);
for (const r of shown) console.log(`  ${String(r.linesFound).padStart(width)}  ${r.file}`);
if (zero.length > shown.length) console.log(`  … ${zero.length - shown.length} more (raise --limit)`);
console.log("\n  A module here is one that can only be exercised through a database-backed gate, or not at all.");
console.log("  The second kind is where the next test goes.\n");
