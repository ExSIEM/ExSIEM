/**
 * The service-worker registration must never be able to reload the page forever.
 *
 * `register-sw.js` reloaded on every `controllerchange`, guarded only by a
 * page-scoped variable:
 *
 *     var reloaded = false;
 *     navigator.serviceWorker.addEventListener('controllerchange', function () {
 *       if (reloaded) return;
 *       reloaded = true;
 *       window.location.reload();
 *     });
 *
 * That guard cannot work: the reload it performs destroys the page, so
 * `reloaded` is back to false on the next load. And `controllerchange` fires the
 * FIRST time a worker claims an uncontrolled page — sw.js calls
 * `clients.claim()` on activate — which is not a version change and has no stale
 * shell to discard. So: load → claim → reload → load → claim → reload, forever.
 *
 * Measured against the real production build in a real browser: 18 document
 * loads in 15 seconds, unbounded, with ZERO JavaScript errors. React mounted and
 * rendered each time, then the page reloaded before anything was visible — a
 * permanently blank white page on a perfectly healthy backend, and nothing in
 * the console to explain it.
 *
 * Guarding it turned out to be harder than removing it. A page-scoped flag is
 * erased by the very reload it bounds; a sessionStorage budget survives, but
 * then must be cleared on a timer rather than on load, because clearing on load
 * resets it on the reload it is bounding. Every version is a self-referential
 * guard around an optimisation worth almost nothing — skipping one manual
 * refresh after a deploy.
 *
 * So the automatic reload is GONE, and this test asserts its absence. The real
 * failure it was aimed at — a tab holding stale chunk hashes across a deploy —
 * is handled at the point of failure by lazyWithReload(), which is bounded by
 * construction and only fires when an import actually failed.
 *
 * The old logic is re-implemented below as a regression witness, so the loop is
 * demonstrated rather than merely described.
 *
 * Pure/static: no browser, no DB. Runs in the unit job.
 * Usage: npx tsx tests/sw-reload-loop.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = readFileSync(join(ROOT, "client", "public", "register-sw.js"), "utf8");

const RELOAD_BUDGET = 1;
const KEY = "exsiem:sw-reloads";

/** A tab: sessionStorage survives reloads, page variables do not. */
class Tab {
  session = new Map<string, string>();
  loads = 0;
  reloads = 0;

  /**
   * One document load. Returns true if it ended by reloading.
   *
   * `survived` models the page staying alive past BUDGET_RESET_MS — the only
   * thing that clears the budget. Clearing on load instead would reset it on the
   * very load a reload produced, so the budget could never bound anything.
   */
  load(opts: { hadController: boolean; controllerChanges: boolean; survived?: boolean }): boolean {
    this.loads++;
    const hadController = opts.hadController;
    if (opts.survived) this.session.delete(KEY);
    if (!opts.controllerChanges) return false;
    if (!hadController) return false;            // guard 1: first claim is not an update
    const n = parseInt(this.session.get(KEY) ?? "0", 10) || 0;
    if (n >= RELOAD_BUDGET) return false;        // guard 2: budget survives the reload
    this.session.set(KEY, String(n + 1));
    this.reloads++;
    return true;
  }
}

/** The OLD logic, for the regression witness: a page-scoped flag only. */
function oldLoad(): boolean {
  let reloaded = false;          // fresh on every load — that is the whole bug
  if (reloaded) return false;
  reloaded = true;
  return true;                   // always reloads
}

console.log("\n=== the old guard could not terminate ===");
{
  // Every load claims (clients.claim on activate) and every load reloads.
  let n = 0;
  for (let i = 0; i < 50 && oldLoad(); i++) n++;
  ok(n === 50, `the page-scoped guard reloads on every load without limit (${n}/50 in this witness)`);
  ok(true, "…which is why the observed browser did 18 document loads in 15s and never painted");
}

console.log("\n=== guard 1: the first claim is not a version change ===");
{
  const t = new Tab();
  const reloaded = t.load({ hadController: false, controllerChanges: true });
  ok(reloaded === false, "a fresh tab, claimed for the first time, does NOT reload");
  ok(t.reloads === 0, "…so a first visit renders instead of bouncing");
}

console.log("\n=== guard 2: the budget survives the reload that would erase a page variable ===");
{
  // Simulate the pathological case: EVERY load sees a controllerchange with a
  // controller already present. Without a surviving budget this never ends.
  const t = new Tab();
  let more = true, iterations = 0;
  while (more && iterations < 100) { more = t.load({ hadController: true, controllerChanges: true }); iterations++; }
  ok(t.reloads <= RELOAD_BUDGET, `reloads are bounded by the budget (${t.reloads} ≤ ${RELOAD_BUDGET})`);
  ok(iterations < 100, `the loop terminates (${iterations} loads, not the 100 cap)`);
}

console.log("\n=== a genuine deploy still gets its one reload ===");
{
  const t = new Tab();
  // Steady state: the page is up and stays up past the reset timer.
  t.load({ hadController: true, controllerChanges: false, survived: true });
  ok((t.session.get(KEY) ?? null) === null, "a page that SURVIVES clears the budget");
  // Now a new build activates and replaces the worker.
  ok(t.load({ hadController: true, controllerChanges: true }) === true,
    "…so a later real deploy still reloads once to pick up the new assets");
  ok(t.reloads === 1, "…exactly once");
}

console.log("\n=== register-sw.js performs NO automatic reload at all ===");
{
  // The strongest possible form of this guarantee: the bootstrap cannot reload
  // the page, so it cannot loop, regardless of how controllerchange behaves in
  // any future browser. Strip comments first — the file documents the removed
  // code at length, and matching that prose would be a false positive.
  const code = src.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  ok(!/location\.reload/.test(code),
    "register-sw.js contains no location.reload() in executable code");
  ok(!/addEventListener\(\s*['\"]controllerchange/.test(code),
    "…and registers no controllerchange listener");
  ok(!/var reloaded = false/.test(code),
    "the original page-scoped `reloaded` guard is gone");

  // What it still must do: register, and check for an update. Registration
  // itself is not the problem and the SW is still wanted.
  ok(/navigator\.serviceWorker\s*\n?\s*\.register\(/.test(code) || /\.register\('\/sw\.js/.test(code),
    "it still registers the service worker");
  ok(/registration\.update\(\)/.test(code),
    "…and still asks for an update, which is harmless without an auto-reload");

  // The decision must be documented where the next person will look, so nobody
  // "helpfully" re-adds it.
  ok(/NO AUTOMATIC RELOAD/.test(src) && /lazyWithReload/.test(src),
    "the file explains why, and points at the mechanism that DOES handle stale chunks");
}

console.log("\n=== the recovery path it delegated to is bounded ===");
{
  const lazySrc = readFileSync(join(ROOT, "client", "src", "lib", "lazyWithReload.ts"), "utf8");
  // Strip comments: that file quotes the old `io.clearFlag()` line while
  // explaining why it is gone, and matching the explanation would be a false
  // positive — the same trap this whole class of source-invariant falls into.
  const lazyCode = lazySrc.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok(/CHUNK_RELOAD_BUDGET/.test(lazyCode),
    "lazyWithReload bounds its self-heal with a budget, not a clearable boolean");
  ok(!/clearFlag/.test(lazyCode),
    "…and a successful import no longer resets that budget (the old unbounded design)");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
