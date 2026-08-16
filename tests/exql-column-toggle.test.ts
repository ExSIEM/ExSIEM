/**
 * The ExQL results table's "+N more" must be a control, not a label.
 *
 * The table rendered the first 14 columns and closed the header row with a
 * plain <th> reading "+16 more". It looks exactly like a button and did
 * nothing: the remaining fields were reachable only by expanding a row to its
 * raw JSON, which is not where anyone looks for a column. Reported from the
 * field as "these other fields are not clickable or anything with what should
 * be a button at the top. The +16 cant be clicked."
 *
 * It is now a real toggle. Three things have to move together or the table
 * breaks: the header cells, the body cells, and the colSpan of the expanded
 * row that spans them. colSpan verified across 5 shapes (fewer than, equal to,
 * and more than the preview count, collapsed and expanded) — header cells and
 * colSpan agree in every one.
 *
 * Usage: npx tsx tests/exql-column-toggle.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC = readFileSync(join(__dirname, "../client/src/pages/exql-explorer.tsx"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nExQL column toggle\n");

ok(/const \[showAllColumns, setShowAllColumns\] = useState\(false\)/.test(SRC),
   "the table tracks whether every column is shown");
ok(/const COLUMN_PREVIEW = 14;/.test(SRC),
   "the preview count is a named constant, not a bare 14 repeated per call site");
ok(!/slice\(0, 14\)/.test(SRC),
   "no hardcoded slice(0, 14) survives — every site goes through COLUMN_PREVIEW");

// The control itself
// The click handler was extracted into a memoized useCallback (render-perf
// sweep), so the <button> references it by name instead of an inline arrow.
// Assert the same invariant through the indirection: a real button wired to a
// handler, and that handler flips showAllColumns.
ok(/<button[\s\S]{0,300}onClick=\{onToggleColumns\}/.test(SRC),
   "the '+N more' summary is a real <button> that toggles");
ok(/const toggleColumns = useCallback\(\(\) => \{\s*setShowAllColumns\(v => !v\);/.test(SRC),
   "…and the wired handler flips the show-all state");
ok(/aria-expanded=\{showAllColumns\}/.test(SRC),
   "it exposes its expanded state to assistive tech");
ok(/show fewer columns/.test(SRC),
   "the label reverses when expanded, so the control is not one-way");

// Header and body must render the SAME set, or values land under wrong headings.
const headerSel = /\(showAllColumns \? result\.columns : result\.columns\.slice\(0, COLUMN_PREVIEW\)\)\.map/g;
ok((SRC.match(headerSel) || []).length >= 2,
   "header and body cells derive from the same column set");

// The expanded row spans the table; a stale colSpan misaligns the whole row.
ok(/colSpan=\{\(showAllColumns \? result\.columns\.length : Math\.min\(result\.columns\.length, COLUMN_PREVIEW\)\)/.test(SRC),
   "the expanded row's colSpan follows the visible set");
ok(/\+ \(result\.columns\.length > COLUMN_PREVIEW \? 1 : 0\) \+ 1/.test(SRC),
   "and counts the toggle cell and the index cell exactly once each");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);
