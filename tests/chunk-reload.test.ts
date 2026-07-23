/**
 * Unit test for importWithReload — the self-healing dynamic-import core behind
 * lazyWithReload (client/src/lib/lazyWithReload.ts).
 *
 * Guards the fix for "new feature pages don't load / half the buttons are dead
 * with red console errors after an update": a stale tab requests a
 * content-hashed chunk the new build removed → ChunkLoadError. The page must
 * self-heal by reloading ONCE (to fetch the fresh index.html + new hashes), and
 * must NOT reload-loop on a genuinely-missing chunk.
 *
 * Run: npx tsx tests/chunk-reload.test.ts
 */
import { importWithReload, type ReloadIO } from "../client/src/lib/lazyWithReload";

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; console.log("  ❌", msg); }
};

function makeIO() {
  let flag = false, reloads = 0, cleared = 0, sets = 0;
  const io: ReloadIO = {
    getFlag: () => flag,
    setFlag: () => { flag = true; sets++; },
    clearFlag: () => { flag = false; cleared++; },
    reload: () => { reloads++; },
  };
  return { io, get flag() { return flag; }, get reloads() { return reloads; }, get cleared() { return cleared; }, get sets() { return sets; } };
}

async function main() {
  // 1. Success returns the module and clears any prior reload streak.
  {
    const h = makeIO();
    const mod = await importWithReload(async () => ({ default: 42 }), h.io);
    ok((mod as any).default === 42, "successful import returns the module");
    ok(h.cleared === 1 && h.reloads === 0, "success clears the guard, never reloads");
  }

  // 2. First failure (guard unset) → sets guard + reloads exactly once, and hangs
  //    (never resolves/rejects) so no error renders before the reload navigates.
  {
    const h = makeIO();
    const p = importWithReload(async () => { throw new Error("ChunkLoadError"); }, h.io);
    const race = await Promise.race([
      p.then(() => "resolved", () => "rejected"),
      new Promise((r) => setTimeout(() => r("pending"), 150)),
    ]);
    ok(race === "pending", "first failure hangs pending until reload (no error surfaced)");
    ok(h.reloads === 1 && h.sets === 1, "first failure reloads exactly once and sets the guard");
  }

  // 3. Failure while guard already set → rethrows (no second reload → no loop).
  {
    const h = makeIO();
    h.io.setFlag(); // simulate we already reloaded once this streak
    let threw = false;
    try {
      await importWithReload(async () => { throw new Error("ChunkLoadError"); }, h.io);
    } catch { threw = true; }
    ok(threw, "persistent failure after one reload rethrows to the ErrorBoundary");
    ok(h.reloads === 0, "does NOT reload again (no reload loop)");
  }

  // 4. A clean load after a prior streak clears the guard for future navigations.
  {
    const h = makeIO();
    h.io.setFlag();
    await importWithReload(async () => ({ default: "ok" }), h.io);
    ok(h.flag === false, "successful load clears a previously-set guard");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Chunk-reload self-heal: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ importWithReload reloads once on a stale-chunk failure and never loops.");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
