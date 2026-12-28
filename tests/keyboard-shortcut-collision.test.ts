/**
 * The Cases/Offenses queue's own "/" shortcut was unreliable: the global
 * search palette could steal the same keypress.
 *
 * WHAT THIS REPRODUCES. GlobalSearch.tsx mounts once inside AppShell and
 * attaches a `window.addEventListener("keydown", ...)` — bare, default
 * bubble phase — that opens the ⌘K command palette on a bare "/" (unless
 * the user is already typing into a field). cases.tsx and offenses.tsx each
 * document their OWN "/" shortcut ("Jump to search", SHORTCUTS /
 * OFFENSE_QUEUE_SHORTCUTS) and register a second, independent
 * `window.addEventListener("keydown", ...)` — also bare, also bubble phase —
 * that focuses the queue's inline search box instead.
 *
 * Two listeners on the same target, same phase, both acting on the same
 * key, neither calling stopPropagation: BOTH fire on every "/" keypress.
 * GlobalSearch's handler never checked `e.defaultPrevented`, so it had no
 * way to know a page had already claimed the key. Which one an analyst
 * actually saw depended on React's effect-mount ordering between AppShell
 * and the routed page — not something the code controlled or the docs
 * described. The observable failure: pressing "/" on the Cases or Offenses
 * queue, expecting the cursor in the queue's own search box (as the "?"
 * shortcuts sheet says), instead popped the unrelated global palette open
 * as a modal overlay, stealing focus into ITS OWN input via Radix's dialog
 * focus trap.
 *
 * WHAT IT IS NOW. cases.tsx and offenses.tsx register their keydown
 * listener in the CAPTURE phase (`{ capture: true }` / matching
 * `removeEventListener`); GlobalSearch checks `e.defaultPrevented` before
 * opening on "/". A capture-phase listener on a given target always runs
 * before a bubble-phase listener on the SAME target, for the same event —
 * this is standard DOM dispatch order and holds regardless of which
 * `addEventListener` call happened first, so the fix does not depend on
 * React's effect-mount ordering at all.
 *
 * HOW IT IS CHECKED. Section 1 proves the general mechanism in a REAL
 * browser (Chromium via Playwright, not a hand-reasoned description of DOM
 * semantics): a synthetic page registers a bubble-phase "global" listener
 * and, separately, a capture-phase "local" listener that calls
 * preventDefault(), in BOTH registration orders (local-then-global and
 * global-then-local) — proving order-independence — and confirms the local
 * listener always runs first and the global listener always observes
 * `defaultPrevented === true`. Section 2 pins the actual source: both pages
 * register in the capture phase (and remove with the matching flag, or the
 * listener leaks across re-renders), and GlobalSearch's "/" branch checks
 * `e.defaultPrevented` before the typing check.
 *
 * Run: npx tsx tests/keyboard-shortcut-collision.test.ts   (no database)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { browserLaunchOptions, withShortTmp, NO_BROWSER_HELP } from "./_browser";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}


async function proveOrderIndependence(registerLocalFirst: boolean): Promise<string[]> {
  // This dev container ships a pre-installed sandboxed Chromium at this
  // path (see tests/page-walk.mjs); CI has no such path and installs its
  // own via playwright-core instead, so the executablePath override is
  // conditional on the path actually existing here, never assumed.
  const launchOpts: Parameters<typeof chromium.launch>[0] = { args: ["--no-sandbox"] };
  Object.assign(launchOpts, browserLaunchOptions(launchOpts.args as string[])); // tests/_browser.ts: every usual location, not one
  const browser = await withShortTmp((env) => chromium.launch({ ...launchOpts, env: env as Record<string, string> })).catch((e) => { console.error(NO_BROWSER_HELP); throw e; });
  try {
    const page = await browser.newPage();
    await page.setContent("<!doctype html><html><body></body></html>");
    // A real function reference here (even a plain arrow assigned to a
    // const) gets serialized via .toString() by Playwright, and tsx/esbuild
    // wraps named function expressions in a `__name(fn, "name")` helper call
    // that only exists in the Node module scope — not in the browser page —
    // so it throws `__name is not defined` on evaluation. A source STRING
    // sidesteps the transform entirely: it is raw text, evaluated as-is.
    await page.evaluate(`
      (function(localFirst) {
        window.order = [];
        function local(e) {
          if (e.key !== "/") return;
          window.order.push("local-handled");
          e.preventDefault();
        }
        function global(e) {
          if (e.key !== "/") return;
          window.order.push("global-saw-defaultPrevented=" + e.defaultPrevented);
        }
        if (localFirst) {
          window.addEventListener("keydown", local, true); // capture
          window.addEventListener("keydown", global); // bubble
        } else {
          window.addEventListener("keydown", global); // bubble
          window.addEventListener("keydown", local, true); // capture
        }
      })(${JSON.stringify(registerLocalFirst)});
    `);
    await page.keyboard.press("/");
    const order: string[] = await page.evaluate("window.order");
    return order;
  } finally {
    await browser.close();
  }
}

console.log("\n=== 1. the real browser: a capture-phase listener always runs before a bubble-phase one on the same target ===");
{
  const localFirst = await proveOrderIndependence(true);
  ok(localFirst[0] === "local-handled", `registered local-then-global: the capture-phase local handler still ran first  [${JSON.stringify(localFirst)}]`);
  ok(localFirst[1] === "global-saw-defaultPrevented=true", "…and the bubble-phase global handler observed defaultPrevented=true");

  const globalFirst = await proveOrderIndependence(false);
  ok(globalFirst[0] === "local-handled", `registered global-then-local (REVERSED order): the capture-phase local handler STILL ran first — order-independent  [${JSON.stringify(globalFirst)}]`);
  ok(globalFirst[1] === "global-saw-defaultPrevented=true", "…proving the fix does not depend on which component mounts (and registers) first");
}

console.log("\n=== 2. the source: both pages claim capture phase, and GlobalSearch honors it ===");
{
  const globalSearch = stripComments(read("client/src/components/GlobalSearch.tsx"));
  const slashBranch = globalSearch.slice(
    globalSearch.indexOf('if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {'),
    globalSearch.indexOf("setOpen(true);") + "setOpen(true);".length,
  );
  ok(/if \(e\.defaultPrevented\) return;/.test(slashBranch),
    "GlobalSearch's \"/\" branch checks e.defaultPrevented before the typing check and before opening the palette");
  ok(slashBranch.indexOf("if (e.defaultPrevented) return;") < slashBranch.indexOf("setOpen(true);"),
    "…and the check runs BEFORE setOpen(true), not after");

  for (const [file, pageName] of [
    ["client/src/pages/cases.tsx", "cases.tsx"],
    ["client/src/pages/offenses.tsx", "offenses.tsx"],
  ] as const) {
    const src = stripComments(read(file));
    ok(/window\.addEventListener\("keydown", onKey, true\);/.test(src),
      `${pageName} registers its "/" handler in the capture phase`);
    ok(/window\.removeEventListener\("keydown", onKey, true\);/.test(src),
      `${pageName}'s cleanup removes with the SAME capture flag — a mismatched flag leaks the listener on every re-render`);
    ok(/case "\/":\s*\n\s*e\.preventDefault\(\);\s*\n\s*searchRef\.current\?\.focus\(\);/.test(src),
      `${pageName}'s "/" case still calls preventDefault() before focusing its own search box`);
  }
}

console.log(`\n${"═".repeat(60)}\n  keyboard-shortcut-collision: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
