/**
 * The queue cursor is the row's id, so a reorder under it cannot move it to another record.
 *
 * WHAT WAS WRONG. cases.tsx and offenses.tsx kept the keyboard cursor as a
 * row INDEX (`useState(-1)`) and reset it only on a page or filter change.
 * The rows reorder for other reasons: after `a` the case queue rescores and
 * re-sorts (the assignment changes the workflow half of the score), so the
 * index now named a different case and Enter opened one the analyst never
 * looked at; the offense queue orders by lastUpdated (storage.ts) so `i`
 * moved the acknowledged row to the top and the cursor sat on whatever slid
 * into its slot.
 *
 * WHAT THIS PINS. Section 1 plays those two reorders through the pure
 * helpers in client/src/hooks/use-queue-cursor.ts: an id survives a
 * re-sort and resolves to its NEW index; a row that leaves the list reads
 * as -1; the updater arithmetic the pages use (j/k bounded moves, Esc)
 * composes with it. Section 2 pins the hook's shape — the index is derived
 * every render, the setter keeps the index-based signature the pages'
 * bindings were written against, and its identity is stable — and both
 * queues' use of it.
 *
 * Run: npx tsx tests/queue-cursor-is-an-id.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { cursorIndexFor, cursorIdAt } from "../client/src/hooks/use-queue-cursor";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** What the hook does, as the pages drive it: an index in, an id stored, an index out against the current list. */
function drive(ids: readonly string[], cursorId: string | null, next: number | ((i: number) => number)) {
  const idx = typeof next === "function" ? next(cursorIndexFor(ids, cursorId)) : next;
  return cursorIdAt(ids, idx);
}

console.log("\n=== 1. the two reorders that moved the old cursor ===");
{
  // The case queue: cursor on the second case, `a` rescores and the list re-sorts.
  const before = ["c-top", "c-mine", "c-third"];
  let cursorId: string | null = null;
  cursorId = drive(before, cursorId, (i) => Math.min(before.length - 1, i + 1)); // j
  cursorId = drive(before, cursorId, (i) => Math.min(before.length - 1, i + 1)); // j
  ok(cursorId === "c-mine" && cursorIndexFor(before, cursorId) === 1, "two j's land on the second case");
  const after = ["c-third", "c-top", "c-mine"]; // rescored: the claimed case drops to the bottom
  ok(cursorIndexFor(after, cursorId) === 2, `after the re-sort the cursor is still on c-mine, now at index 2 — Enter opens the case the analyst looked at  [${cursorIndexFor(after, cursorId)}]`);
  ok(after[1] !== "c-mine", "(a row index of 1 would now have named a different case)");

  // The offense queue: `i` on the third row moves it to the top (ordered by lastUpdated).
  const q = ["o-1", "o-2", "o-3"];
  const oc: string | null = drive(q, null, 2);
  const reordered = ["o-3", "o-1", "o-2"];
  ok(oc === "o-3" && cursorIndexFor(reordered, oc) === 0, "acknowledging the third offense moves it to the top, and the cursor moves WITH it");

  // A row that leaves the list (closed, filtered out): nothing is under the cursor.
  ok(cursorIndexFor(["o-1", "o-2"], "o-3") === -1, "a row no longer listed reads as -1");
  ok(drive(["o-1", "o-2"], "o-3", (i) => Math.min(1, i + 1)) === "o-1", "…and the next j starts from the top");

  // The pages' own arithmetic composes: bounded k, Esc, out of range.
  ok(drive(q, "o-1", (i) => Math.max(0, i - 1)) === "o-1", "k at the top stays at the top");
  ok(drive(q, "o-2", -1) === null, "Esc (setCursor(-1)) clears it");
  ok(drive(q, null, 99) === null && cursorIdAt(q, 99) === null, "an index past the end stores nothing");
  ok(cursorIndexFor(q, null) === -1, "nothing stored is -1, so the first j lands on the top");
}

console.log("\n=== 2. the hook and the two queues ===");
{
  const hook = read("client/src/hooks/use-queue-cursor.ts");
  ok(/const \[cursorId, setCursorId\] = useState<string \| null>\(null\);\s*const cursor = cursorIndexFor\(ids, cursorId\);/.test(hook),
    "the hook stores an id and derives the index from the current list every render");
  ok(/const setCursor = useCallback\(\(next: number \| \(\(i: number\) => number\)\) => \{\s*const idx = typeof next === "function" \? next\(cursorRef\.current\) : next;\s*setCursorId\(cursorIdAt\(idsRef\.current, idx\)\);\s*\}, \[\]\);/.test(hook),
    "…its setter keeps the index-based signature the bindings use, reads the current index for an updater, and is stable");
  for (const [file, list, ids] of [["client/src/pages/cases.tsx", "casesData", "caseIds"], ["client/src/pages/offenses.tsx", "offenses", "offenseIds"]] as const) {
    const page = read(file);
    ok(new RegExp(`const ${ids} = useMemo\\(\\(\\) => ${list}\\.map\\(\\((c|o)\\) => (c|o)\\.id\\), \\[${list}\\]\\);\\s*const \\{ cursor, setCursor \\} = useQueueCursor\\(${ids}\\);`).test(page),
      `${file} takes its cursor from the hook over the list it renders`);
    ok(!/const \[cursor, setCursor\] = useState\(-1\)/.test(page), `…and no longer keeps a bare index in state`);
    ok(/setCursor\(\(i\) => Math\.min\(last, i \+ 1\)\)/.test(page) && /setCursor\(\(i\) => Math\.max\(0, i - 1\)\)/.test(page) && /setCursor\(-1\)/.test(page),
      `…while j / k / Esc read exactly as before`);
  }
  ok(/it stays on the same case when the list reorders under it/.test(read("README.md")), "README's key table says the cursor follows the case");
}

console.log(`\n=== queue-cursor-is-an-id: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
