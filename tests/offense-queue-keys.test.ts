/**
 * The offense queue answers the same keys as the case queue.
 *
 * WHAT THIS REPRODUCES. cases.tsx has a keyboard cursor over the queue —
 * j / k move it, Enter opens the case under it, a assigns to me, x selects,
 * / jumps to search, Esc clears, ? lists them — with a guard for anything
 * being typed into and for open dialogs. offenses.tsx had no keyboard
 * handling at all: an analyst who had learned j / k on the case queue got
 * nothing on the offense queue, and every action there was a mouse trip.
 *
 * WHAT IT IS NOW. The offense queue binds the same vocabulary over a cursor
 * that is highlighted, scrolled into view, and reset when the rows under it
 * change (page, filter, search): j / k / arrows move, Enter opens the
 * offense's PAGE (where the offense page's own keys work), a assigns to me,
 * i acknowledges (investigating, through the queue's existing status path),
 * x selects for a bulk action, / focuses search, Esc clears the cursor and
 * the selection, ? opens the shared sheet. A closed or false-positive
 * offense answers a / i with why it will not change.
 *
 * HOW IT IS CHECKED. The keys the handler handles are DERIVED from its
 * switch; the sheet must list exactly those (with ↓ ↑ Esc as their display
 * names); the letters shared with the case queue must mean the same thing.
 * Then each binding is pinned to its action, the guards to their conditions,
 * the cursor to its reset and its highlight.
 *
 * Run: npx tsx tests/offense-queue-keys.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const page = stripComments(read("client/src/pages/offenses.tsx"));
const casePage = stripComments(read("client/src/pages/cases.tsx"));

/** The keys a page's keydown switch handles, from the switch itself. */
function boundKeys(src: string): string[] {
  const start = src.indexOf("const onKey = (e: KeyboardEvent) => {");
  const end = src.indexOf('window.addEventListener("keydown", onKey', start);
  const body = start >= 0 && end > start ? src.slice(start, end) : "";
  return [...body.matchAll(/case "([^"]+)":/g)].map((m) => m[1]);
}
/** The keys a sheet lists, split on " / " and mapped back from display names. */
function listedKeys(src: string, name: string): string[] {
  const start = src.indexOf(`const ${name}: ReadonlyArray<Shortcut> = [`);
  const end = src.indexOf("];", start);
  const body = start >= 0 ? src.slice(start, end) : "";
  const display: Record<string, string> = { "↓": "ArrowDown", "↑": "ArrowUp", "Esc": "Escape" };
  return [...body.matchAll(/\["([^"]+)", "/g)].flatMap((m) => m[1].split(" / ").map((k) => display[k] ?? k));
}

console.log("\n=== 1. the handler exists, and the sheet lists exactly what it handles ===");
const keys = boundKeys(page);
{
  ok(keys.length >= 11, `the offense queue handles keys  [${keys.join(" ")}]`);
  const listed = listedKeys(page, "OFFENSE_QUEUE_SHORTCUTS");
  ok(listed.length > 0 && [...keys].sort().join("|") === [...listed].sort().join("|"),
    `the ? sheet lists exactly the keys the handler handles  [sheet: ${listed.join(" ")}]`);
  ok(/<ShortcutsDialog\s+open=\{shortcutsOpen\}\s+onClose=\{\(\) => setShortcutsOpen\(false\)\}\s+shortcuts=\{OFFENSE_QUEUE_SHORTCUTS\}/.test(page),
    "…and the sheet the page mounts is rendered from that list");
  for (const k of ["j", "k", "ArrowDown", "ArrowUp", "Enter", "a", "i", "x", "/", "?", "Escape"]) ok(keys.includes(k), `${k} is bound`);
}

console.log("\n=== 2. the letters the two queues share mean the same thing ===");
{
  const caseKeys = boundKeys(casePage);
  const shared = keys.filter((k) => caseKeys.includes(k));
  ok(shared.length >= 9, `the queues share keys  [${shared.join(" ")}]`);
  const both = (re: RegExp) => re.test(page) && re.test(casePage);
  ok(both(/case "j":\s*case "ArrowDown":\s*e\.preventDefault\(\);\s*setCursor\(\(i\) => Math\.min\(last, i \+ 1\)\);/), "j / ↓ move down, bounded by the last row, on both");
  ok(both(/case "k":\s*case "ArrowUp":\s*e\.preventDefault\(\);\s*setCursor\(\(i\) => Math\.max\(0, i - 1\)\);/), "k / ↑ move up, bounded by the first, on both");
  ok(both(/case "Enter":\s*if \(cursor >= 0\) \{ e\.preventDefault\(\); openCursor\(cursor\); \}/), "Enter opens the row under the cursor on both");
  ok(both(/case "\/":\s*e\.preventDefault\(\);\s*searchRef\.current\?\.focus\(\);/), "/ jumps to search on both");
  ok(both(/case "\?":\s*e\.preventDefault\(\);\s*setShortcutsOpen\(true\);/), "? opens the sheet on both");
  ok(both(/case "Escape":\s*setCursor\(-1\);/), "Esc clears the cursor on both");
  ok(/case "x": \{\s*if \(cursor < 0\) return;\s*e\.preventDefault\(\);\s*const o = offenses\[cursor\];\s*if \(o\) toggleOffense\(o\.id\);/.test(page)
     && /case "x": \{\s*if \(cursor < 0\) return;\s*e\.preventDefault\(\);\s*const c = casesData\[cursor\];\s*if \(c\) toggleSelect\(c\.id\);/.test(casePage),
    "x selects the row under the cursor for a bulk action on both");
}

console.log("\n=== 3. each binding does its thing; the guards and the cursor hold ===");
{
  ok(/const openCursor = useCallback\(\(idx: number\) => \{\s*const o = offenses\[idx\];\s*if \(o\) setLocation\(`\/offenses\/\$\{o\.id\}`\);/.test(page),
    "Enter opens the offense's PAGE, where the offense page's own keys work");
  ok(/updateOffenseMutation\.mutate\(\{ id: o\.id, data: \{ assignedTo: myUserId \} \}\);/.test(page), "a assigns the offense under the cursor to me through the queue's own update");
  ok(/if \(o\.assignedTo === myUserId\) \{ toast\(\{ title: "Already yours", description: o\.title \}\); return; \}/.test(page), "…and says so when it already is");
  ok(/if \(o\.status !== "investigating"\) handleStatusChange\(o\.id, "investigating"\);/.test(page), "i acknowledges through the queue's existing status path");
  const frozen = page.match(/if \(o\.status === "closed" \|\| o\.status === "false_positive"\) \{\s*toast\(\{ title: "Frozen"/g) ?? [];
  ok(frozen.length === 2, `a and i on a frozen offense explain rather than ask the server  [${frozen.length} of 2]`);
  ok(/if \(tag === "input" \|\| tag === "textarea" \|\| tag === "select" \|\| t\?\.isContentEditable\) \{\s*if \(e\.key === "Escape"\) \(t as HTMLElement\)\.blur\(\);\s*return;\s*\}/.test(page),
    "nothing is stolen from a field being typed into — except Esc, which leaves it");
  ok(/if \(isCreateModalOpen \|\| shortcutsOpen\) return;/.test(page),
    "…nor while any of the queue's dialogs is open — the detail modal is gone, so only Create Offense and the shortcuts sheet remain");
  ok(/if \(e\.metaKey \|\| e\.ctrlKey \|\| e\.altKey\) return;/.test(page), "…nor from a modifier combination");
  ok(/useEffect\(\(\) => \{ setCursor\(-1\); \}, \[offensePage, debouncedSearch, statusFilter, severityFilter\]\);/.test(page),
    "the cursor resets when the rows under it change — page, search, filter");
  ok(/rowRefs\.current\[cursor\]\?\.scrollIntoView\(\{ block: "nearest" \}\);/.test(page), "…and the row under it is scrolled into view");
  ok(/ref=\{\(el\) => \{ rowRefs\.current\[idx\] = el; \}\}/.test(page) && /data-cursor=\{idx === cursor \? "true" : undefined\}/.test(page),
    "…each row is reachable by index and marked when it is the one");
  ok(/ring-2 ring-primary/.test(page), "…and visibly highlighted");
  ok(/<Input\s+ref=\{searchRef\}/.test(page), "/ has a search box to jump to");
  ok(/case "Escape":\s*setCursor\(-1\);\s*setSelectedOffenseIds\(new Set\(\)\);/.test(page), "Esc clears the selection as well as the cursor");
  const readme = read("README.md");
  ok(/The offense \*\*queue\*\* answers the case queue's keys too/.test(readme), "README says so");
}

console.log("\n=== 4. the cursor is the row's id, so a reorder under it cannot move it to another record ===");
{
  // tests/queue-cursor-is-an-id.test.ts exercises the hook; this pins both
  // queues to it. The index-based bindings above are unchanged — `cursor` is
  // still the index into the list as it is now, derived from the stored id.
  ok(/const caseIds = useMemo\(\(\) => casesData\.map\(\(c\) => c\.id\), \[casesData\]\);\s*const \{ cursor, setCursor \} = useQueueCursor\(caseIds\);/.test(casePage),
    "the case queue's cursor is an id resolved against the current list");
  ok(/const offenseIds = useMemo\(\(\) => offenses\.map\(\(o\) => o\.id\), \[offenses\]\);\s*const \{ cursor, setCursor \} = useQueueCursor\(offenseIds\);/.test(page),
    "…and so is the offense queue's");
  ok(!/const \[cursor, setCursor\] = useState\(-1\)/.test(page) && !/const \[cursor, setCursor\] = useState\(-1\)/.test(casePage),
    "…neither keeps a bare index in state any more");
}

console.log(`\n${"═".repeat(60)}\n  offense-queue-keys: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
