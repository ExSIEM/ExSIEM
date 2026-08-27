/**
 * Live-stream delivery contract: the tail must survive the service worker,
 * and typing a filter must visibly do something.
 *
 * Two field reports from the owner, same page:
 *
 * 1. "It doesn't always refresh the first time you go to the page without
 *    Ctrl+Shift+R." The service worker answered EVERY /api/ GET through
 *    respondWith(fetch(request)) — including the SSE live streams. The browser
 *    may terminate an idle service worker at any time, and a stream relayed
 *    through the worker then dies SILENTLY: the EventSource fires no error,
 *    never auto-reconnects, and the pane freezes under a green LIVE badge.
 *    A hard refresh bypasses the SW, which is exactly why it "fixed" it.
 *
 * 2. "When I type in 8.8.8.8 and press enter it does nothing in live logs."
 *    Search was a server-side filter over FUTURE stream events only. The rows
 *    already in the buffer were never re-filtered, Enter was wired to nothing,
 *    and the debounce meant even the stream filter lagged the keystroke.
 *
 * Run: npx tsx tests/live-stream-fixes.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
}

const sw = stripComments(readFileSync(join(ROOT, "client", "public", "sw.js"), "utf8"));
const page = stripComments(readFileSync(join(ROOT, "client", "src", "pages", "live-logs.tsx"), "utf8"));

console.log("\n=== the service worker never owns an SSE stream ===");
{
  const bailIdx = sw.indexOf('includes("text/event-stream")');
  const apiIdx = sw.indexOf("networkFirstWithSync(request)");
  ok(bailIdx !== -1, "the fetch handler recognizes Accept: text/event-stream");
  ok(apiIdx !== -1, "the /api/ network-first branch still exists for normal API calls");
  ok(bailIdx !== -1 && apiIdx !== -1 && bailIdx < apiIdx,
    "…and the SSE bail-out runs BEFORE the /api/ branch can respondWith the stream");
  // The bail must be a plain return (no respondWith): not calling respondWith is
  // what hands the connection to the network stack for the tab's lifetime.
  const bailBlock = sw.slice(bailIdx, sw.indexOf("}", sw.indexOf("return", bailIdx)) + 1);
  ok(!/respondWith/.test(bailBlock), "the bail-out returns WITHOUT respondWith — the browser owns the connection");
  for (const p of ['"/api/logs/live"', '"/api/stream/"', '"/api/system/update/stream"']) {
    ok(sw.includes(p), `belt-and-suspenders path ${p} is named explicitly`);
  }
}

console.log("\n=== typing a filter narrows the buffer you are looking at ===");
{
  ok(page.includes("const visibleLogs = useMemo("),
    "a client-side visibleLogs derivation exists over the buffered rows");
  const vis = page.slice(page.indexOf("const visibleLogs"), page.indexOf("const applyFiltersNow"));
  ok(/searchFilter\.trim\(\)\.toLowerCase\(\)/.test(vis),
    "…driven by the RAW searchFilter (first keystroke), not the debounced copy");
  ok(/l\.message\?\.toLowerCase\(\)\.includes\(q\)/.test(vis) &&
     /l\.source\?\.toLowerCase\(\)\.includes\(q\)/.test(vis) &&
     /l\.sourceIp\?\.toLowerCase\(\)\.includes\(q\)/.test(vis),
    "…matching message, source, AND sourceIp — same fields the server filters");
  ok(/levelFilterActive/.test(vis) && /activeLevels\.length !== ALL_LEVELS\.length/.test(vis),
    "…and with all severity chips active, no level predicate applies (unknown levels still shown)");
  ok(page.includes("{visibleLogs.map((log) => (") && !page.includes("{logs.map((log) => ("),
    "the rows actually render from visibleLogs, not the raw buffer");
}

console.log("\n=== Enter applies now, and an empty match says so ===");
{
  ok((page.match(/if \(e\.key === "Enter"\) applyFiltersNow\(\)/g) ?? []).length >= 2,
    "Enter on Search and Exclude skips the debounce and reconnects the stream immediately");
  const apply = page.slice(page.indexOf("const applyFiltersNow"), page.indexOf("const toggleLevel"));
  ok(/setDebouncedSearch\(searchFilter\)/.test(apply) && /setDebouncedExclude\(excludeFilter\)/.test(apply),
    "…by promoting the raw filter values to the debounced (stream-side) state");
  ok(page.includes('data-testid="no-matching-buffered"') &&
     page.includes("buffered events match the current filters"),
    "zero matches over a non-empty buffer renders its own state, not the dead-stream pane");
  ok(page.includes("of {logs.length.toLocaleString()} buffered shown"),
    "the stats card reports shown-vs-buffered honestly");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
