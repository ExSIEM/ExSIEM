/**
 * importWithReload — the self-healing dynamic-import core behind lazyWithReload
 * (client/src/lib/lazyWithReload.ts).
 *
 * It exists so a tab held across a deploy, asking for a content-hashed chunk the
 * new build removed, reloads once to pick up the fresh index.html instead of
 * showing a dead page. That purpose is intact.
 *
 * What it got wrong was the guard. It was a BOOLEAN that any SUCCESSFUL import
 * cleared:
 *
 *     const mod = await factory();
 *     io.clearFlag();            // ← ends the "streak"
 *
 * An app with many lazy pages imports several chunks per load. Page A succeeds
 * and clears the flag; page B fails, sees no flag, sets it and reloads; after the
 * reload A succeeds and clears it again, B fails again, reload — forever.
 *
 * The old version of this test asserted a single failure in isolation and
 * concluded "never loops", which is exactly why the bug shipped: the loop needs
 * an ALTERNATING success/failure pattern ACROSS reloads to appear, and nothing
 * exercised that. The first case below is that pattern, run against a faithful
 * re-implementation of the old guard, so the regression is witnessed rather than
 * asserted.
 *
 * The symptom is brutal and silent: the page never stays up long enough to be
 * usable, and every reload discards the exception that would explain it — a
 * blank/flashing UI on a healthy backend with an empty console.
 *
 * The guard is now a COUNT that only grows and is never cleared by a success, so
 * it cannot be defeated that way. Past the budget the error propagates to the
 * ErrorBoundary: a visible error is strictly better than an invisible loop.
 *
 * Run: npx tsx tests/chunk-reload.test.ts
 */
import {
  importWithReload, CHUNK_RELOAD_BUDGET, RELOAD_WINDOW_MS,
  activeReloadCount, nextReloadRaw, type ReloadIO,
} from "../client/src/lib/lazyWithReload";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; fails.push(msg); console.log("  ❌", msg); }
};

/** A tab. The counter lives in "sessionStorage", so it survives reloads. */
function makeTab() {
  let count = 0, reloads = 0;
  const io: ReloadIO = {
    getCount: () => count,
    increment: () => { count++; },
    reload: () => { reloads++; },
  };
  return { io, get count() { return count; }, get reloads() { return reloads; } };
}

/** The OLD boolean guard, re-implemented as the regression witness. */
function makeOldTab() {
  let flag = false, reloads = 0;
  return {
    reloads: () => reloads,
    /** One page load importing several chunks. Returns true if it reloaded. */
    load(outcomes: boolean[]): boolean {
      for (const succeeds of outcomes) {
        if (succeeds) { flag = false; continue; }             // clearFlag() on success
        if (!flag) { flag = true; reloads++; return true; }   // setFlag() + reload()
      }
      return false;
    },
  };
}

async function main() {
  console.log("\n=== the old boolean guard could not terminate ===");
  {
    // Every load: one chunk succeeds, then one fails — what a real app does.
    const old = makeOldTab();
    let loads = 0;
    while (loads < 60 && old.load([true, false])) loads++;
    ok(loads === 60,
      `a success-then-failure pattern reloads on every load, without limit (${loads}/60 in this witness)`);
    ok(old.reloads() === 60, "…because each success wipes the guard the previous failure set");
  }

  console.log("\n=== the budget survives a success, so the loop terminates ===");
  {
    const tab = makeTab();
    let loads = 0;
    for (; loads < 60; loads++) {
      await importWithReload(async () => ({ default: "A" }), tab.io);   // a chunk that works
      const p = importWithReload(async () => { throw new Error("ChunkLoadError"); }, tab.io)
        .then(() => "settled", () => "settled");
      const r = await Promise.race([p, new Promise((res) => setTimeout(() => res("pending"), 20))]);
      if (r !== "pending") break;   // it threw instead of reloading → loop is over
    }
    ok(tab.reloads <= CHUNK_RELOAD_BUDGET,
      `reloads are bounded by the budget (${tab.reloads} ≤ ${CHUNK_RELOAD_BUDGET})`);
    ok(loads < 60, `the loop terminates (${loads} loads, not the 60 cap)`);
  }

  console.log("\n=== the original purpose still works ===");
  {
    const tab = makeTab();
    const mod = await importWithReload(async () => ({ default: 42 }), tab.io);
    ok((mod as any).default === 42, "a successful import returns the module");
    ok(tab.reloads === 0, "…and never reloads");
  }
  {
    const tab = makeTab();
    const p = importWithReload(async () => { throw new Error("ChunkLoadError"); }, tab.io);
    const race = await Promise.race([
      p.then(() => "resolved", () => "rejected"),
      new Promise((r) => setTimeout(() => r("pending"), 120)),
    ]);
    ok(race === "pending", "a stale-chunk failure hangs pending until the reload navigates away");
    ok(tab.reloads === 1, "…having reloaded once to fetch the fresh index.html");
  }

  console.log("\n=== a HUNG import (never settles) self-heals instead of spinning forever ===");
  {
    // The reported "pages spinning, nothing happening; a full refresh fixes it":
    // a dynamic import that never resolves OR rejects leaves React.lazy suspended
    // forever. A short timeout must convert that hang into the SAME bounded reload.
    const tab = makeTab();
    const p = importWithReload<{ default: number }>(
      () => new Promise(() => {}),   // never settles — the hang
      tab.io,
      30,                            // 30ms timeout for the test
    );
    const race = await Promise.race([
      p.then(() => "resolved", () => "rejected"),
      new Promise((r) => setTimeout(() => r("pending"), 200)),
    ]);
    ok(race === "pending", "a hung import triggers the reload (then hangs pending until navigation)");
    ok(tab.reloads === 1, "…having reloaded once, exactly like a stale-chunk rejection");
  }
  {
    // Past the budget, a hung import must surface (ErrorBoundary), not reload again.
    const tab = makeTab();
    for (let i = 0; i < CHUNK_RELOAD_BUDGET; i++) tab.io.increment();
    let threw = false;
    try { await importWithReload(() => new Promise(() => {}), tab.io, 30); } catch { threw = true; }
    ok(threw, "a persistently-hung import past the budget surfaces the error instead of looping");
  }

  console.log("\n=== past the budget, the error becomes VISIBLE ===");
  {
    const tab = makeTab();
    for (let i = 0; i < CHUNK_RELOAD_BUDGET; i++) tab.io.increment();
    let threw = false;
    try {
      await importWithReload(async () => { throw new Error("ChunkLoadError"); }, tab.io);
    } catch { threw = true; }
    ok(threw, "a persistently-missing chunk rethrows to the ErrorBoundary");
    ok(tab.reloads === 0, "…instead of reloading again — a visible error beats an invisible loop");
  }

  console.log("\n=== an unreadable counter fails CLOSED ===");
  {
    // If sessionStorage throws (private mode, storage disabled) the browser IO
    // reports the budget as already spent. Refusing to self-heal is safe;
    // looping is not.
    const io: ReloadIO = {
      getCount: () => CHUNK_RELOAD_BUDGET,
      increment: () => { },
      reload: () => { throw new Error("must not reload"); },
    };
    let threw = false;
    try { await importWithReload(async () => { throw new Error("ChunkLoadError"); }, io); } catch { threw = true; }
    ok(threw, "with no usable counter it surfaces the error rather than risking a loop");
  }

  console.log("\n=== the reload budget is a ROLLING WINDOW (self-heals across deploys, still caps a loop) ===");
  {
    const W = RELOAD_WINDOW_MS;
    // Fresh tab: no budget spent.
    ok(activeReloadCount(null, 0) === 0, "no stored state → 0 reloads counted");
    // A tight loop within the window accumulates and then caps.
    let raw = nextReloadRaw(null, 1000);                 // reload #1 at t=1s
    ok(activeReloadCount(raw, 1000) === 1, "after 1 reload in-window the count is 1");
    raw = nextReloadRaw(raw, 3000);                       // reload #2 at t=3s
    ok(activeReloadCount(raw, 3000) === 2, "a 2nd reload within the window accumulates to 2");
    ok(activeReloadCount(raw, 5000) >= CHUNK_RELOAD_BUDGET, "…so a 3rd attempt in-window sees the budget spent (loop is capped)");
    // The SAME failure a full window later gets a fresh budget → self-heals instead
    // of stranding the tab (the "refresh every time" bug).
    ok(activeReloadCount(raw, 3000 + W + 1) === 0, "once the window lapses the budget resets (a later stale-chunk failure can auto-reload again)");
    // Robust to legacy/corrupt values.
    ok(activeReloadCount("2", 0) === 0, "a legacy plain-integer value resets cleanly (one-time)");
    ok(activeReloadCount("not json", 0) === CHUNK_RELOAD_BUDGET, "an unparseable value fails closed (never loops)");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ importWithReload self-heals a stale chunk and cannot loop.");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
