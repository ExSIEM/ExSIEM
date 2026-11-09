/**
 * Narrowing builds on the query that ran; the URL window round-trips every
 * range the page offers; Ctrl+Enter runs; Pause holds the stream.
 *
 * WHAT WAS WRONG.
 *   7.  refineSearch built the pivot on `searchQueryRef` — the Ask AI
 *       textarea — while handleSearch in Search mode ran `exqlText` or the
 *       quick filters and never set it. The first facet click ran
 *       `| where user = "x"` ALONE under a "Narrowed" toast.
 *   9.  LOG_SEARCH_SPEC allowed `1h, 24h, 7d, 30d, custom`; the page offers
 *       `90d`, which decoded to `24h` on Back, refresh or a shared link. A
 *       restored custom range fed one run only and never reached the From/To
 *       inputs, so the next narrow or tenant chip sent `custom` with no dates,
 *       which the server reads as the last 24 hours.
 *   36. Both textareas accepted only metaKey, so Ctrl+Enter did nothing on
 *       Windows and Linux while the hint said ⌘+Enter. Live Logs' Pause
 *       discarded every event, contradicting its own "freeze the view while
 *       the stream continues" comment.
 *
 * WHAT THIS PINS. Section 1 drives the real spec and date helpers: `90d`
 * survives encode → decode, and an ISO bound comes back as the local
 * datetime-local value the input shows. Sections 2-4 pin the page code to
 * the behaviour: the pivot reads the RAN query into the visible bar, the
 * restore fills the inputs, an unbounded custom range is refused at every
 * request site, both keys run, and Live Logs holds and counts while paused.
 *
 * Run: npx tsx tests/log-search-narrows-what-ran.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { decodeQueueState, encodeQueueState, LOG_SEARCH_SPEC } from "../client/src/lib/queueUrlState";
import { isoToLocalInput, localInputToIso } from "../client/src/lib/dates";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the URL carries every range the page offers, and a custom bound comes back into its input ===");
{
  const ls = read("client/src/pages/log-search.tsx");
  const offered = [...ls.matchAll(/<SelectItem value="([^"]+)">Last [^<]+<\/SelectItem>/g)].map((m) => m[1]);
  ok(offered.includes("90d") && offered.length >= 5, `the page offers these presets: ${offered.join(", ")}`);
  for (const r of offered) {
    const qs = encodeQueueState({ ...decodeQueueState("", LOG_SEARCH_SPEC), q: "sshd", range: r }, LOG_SEARCH_SPEC);
    ok(decodeQueueState(qs, LOG_SEARCH_SPEC).range === r, `${r} survives encode → decode  [${qs}]`);
  }
  ok(decodeQueueState("?q=sshd&range=90d", LOG_SEARCH_SPEC).range === "90d", "a shared 90-day link decodes to 90d, not the 24-hour default");
  const iso = "2026-03-02T14:05:00.000Z";
  const local = isoToLocalInput(iso);
  ok(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(local), `an ISO bound renders as a datetime-local value  [${local}]`);
  ok(localInputToIso(local) === new Date(iso).toISOString().slice(0, 16) + ":00.000Z",
    "…and converting it back yields the same instant (to the minute the input keeps)");
  ok(isoToLocalInput("") === "" && isoToLocalInput("not a date") === "" && isoToLocalInput(undefined) === "",
    "a missing or unparseable bound is an empty input, never NaN");
}

console.log("\n=== 2. narrowing builds on the query that RAN, into the visible search bar ===");
{
  const ls = read("client/src/pages/log-search.tsx");
  ok(/const ranQueryRef = useRef\(""\);\s*ranQueryRef\.current = searchResults\?\.query \?\? "";/.test(ls),
    "the executed query (searchResults.query) is read off a ref");
  ok(/const base = ranQueryRef\.current\.trim\(\);\s*const next = base \? `\$\{base\} \| where \$\{fragment\}` : `where \$\{fragment\}`;/.test(ls),
    "refineSearch builds the pivot on that ran query");
  ok(!/const next = `\$\{searchQueryRef\.current\.trim\(\)\} \| where \$\{fragment\}`/.test(ls),
    "…and no longer on the Ask AI textarea");
  ok(/setExqlText\(next\);\s*setSearchMode\("search"\);\s*const ranFields = resultFieldsRef\.current;\s*const fields: SearchRunFields = ranFields \? \{ \.\.\.ranFields, query: next, broadenToRawEvidence: undefined, executionMode: "deterministic" \} : \{ \.\.\.searchFieldsRef\.current\(next\), executionMode: "deterministic" \};\s*searchMutation\.mutate\(fields\);\s*lastRunRef\.current = next;/.test(ls),
    "…writes it into the search bar, switches to Search mode and runs it deterministically");
  ok(/searchRunToQueueState\(fields, fromCaseIdRef\.current \?\? "", "search"\)/.test(ls),
    "…and the URL records the run as a Search-mode run of exactly that query");
  ok(/\}, \[searchMutation\.mutate, toast\]\);/.test(ls), "…with the callback identity still stable (the memoised result list keeps one onPivot)");
}

console.log("\n=== 3. a restored custom range reaches the inputs; an empty one is refused everywhere a search starts ===");
{
  const ls = read("client/src/pages/log-search.tsx");
  ok(/if \(view\.range === "custom"\) \{\s*setCustomStartDate\(isoToLocalInput\(view\.from\)\);\s*setCustomEndDate\(isoToLocalInput\(view\.to\)\);\s*\}/.test(ls),
    "the URL restore writes the custom bounds into the From/To inputs");
  ok(/const unboundedCustomRange = \(\)\s*=>\s*timeRange === "custom" && !localInputToIso\(customStartDate\) && !localInputToIso\(customEndDate\);/.test(ls),
    "one predicate names a custom range with neither bound");
  ok(/const runSearch = \(query: string, scopeOverride\?: \{ scopeAll\?: true; tenantIds\?: string\[\] \}\) => \{\s*if \(unboundedCustomRange\(\)\) \{\s*toast\(\{ title: "Custom range needs a From or To"/.test(ls),
    "runSearch (the button, the post-create refetch and the tenant chip) refuses it with a toast");
  ok(/const refineSearch = useCallback\(\(fragment: string, label: string\) => \{\s*setIsLogDetailOpen\(false\);\s*if \(unboundedCustomRangeRef\.current\(\)\) \{\s*toast\(\{ title: "Custom range needs a From or To"/.test(ls),
    "…and so does narrowing, through a ref so its identity stays stable");
}

console.log("\n=== 4. Ctrl+Enter runs, the hint names the key in front of the analyst, and Pause holds the stream ===");
{
  const ls = read("client/src/pages/log-search.tsx");
  const runKeys = ls.match(/e\.key === "Enter" && \(e\.metaKey \|\| e\.ctrlKey\)/g) ?? [];
  ok(runKeys.length === 2, `both textareas run on Ctrl+Enter OR ⌘+Enter  [${runKeys.length} sites]`);
  ok(!/e\.key === "Enter" && e\.metaKey\)/.test(ls) && !/e\.key === "Enter" && e\.metaKey \{/.test(ls), "…and no site is metaKey-only any more");
  ok(/const RUN_KEY_HINT = typeof navigator !== "undefined" && \/Mac\|iPhone\|iPad\|iPod\/\.test\(/.test(ls) && /\? "⌘\+Enter"\s*: "Ctrl\+Enter";/.test(ls),
    "the hint is chosen by platform");
  ok(/Press \{RUN_KEY_HINT\} to search/.test(ls) && /Runs exactly what you type \(\{RUN_KEY_HINT\}\)/.test(ls), "…and both boxes show it");
  ok(!/Press ⌘\+Enter to search/.test(ls), "the hard-coded ⌘+Enter hint is gone");

  const ll = read("client/src/pages/live-logs.tsx");
  ok(!/if \(isPausedRef\.current\) return;/.test(ll), "Live Logs no longer discards events while paused");
  ok(/const target = isPausedRef\.current \? heldRef\.current : pendingRef\.current;\s*target\.push\(entry\);/.test(ll),
    "…an event that arrives while paused is HELD");
  ok(/const overflow = target\.length - maxLogsRef\.current;\s*if \(overflow > 0\) target\.splice\(0, overflow\);/.test(ll),
    "…capped at the buffer size, oldest first");
  ok(/setHeldWhilePaused\(heldRef\.current\.length\);/.test(ll) && /\{heldWhilePaused\} new while paused/.test(ll),
    "…and counted on the page as \"N new while paused\"");
  ok(/const togglePause = \(\) => \{\s*if \(isPaused\) \{\s*const held = heldRef\.current\.splice\(0\);\s*if \(held\.length > 0\) \{\s*pendingRef\.current\.push\(\.\.\.held\);/.test(ll)
     && /onClick=\{togglePause\}/.test(ll),
    "Resume releases what was held through the same flush the stream uses");
  ok(/heldRef\.current = \[\];\s*setHeldWhilePaused\(0\);/.test(ll), "…and Clear drops the held buffer too");
}

console.log("\n=== 5. README ===");
{
  const readme = read("README.md");
  ok(/builds on the query that ran/.test(readme), "README's Log Search row says narrowing builds on the query that ran");
  ok(/90-day/.test(readme) && /From\/To inputs/.test(readme), "…and that the URL carries the 90-day range and restores the custom bounds");
  ok(/Ctrl\+Enter or ⌘\+Enter/.test(readme), "…and that both run keys work");
  ok(/new while paused/.test(readme), "README's Live Logs row says Pause holds and counts what arrives");
}

console.log(`\n=== log-search-narrows-what-ran: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
