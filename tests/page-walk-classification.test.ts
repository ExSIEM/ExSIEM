/**
 * The page-walk's verdict logic — the part that decides pass, retry or fail.
 *
 * tests/page-walk.mjs only runs with a built dist/, a seeded database and a
 * real browser, so on every other machine its judgement is unexercised. That
 * judgement has already been wrong in both directions on CI:
 *
 *   - 24 infrastructure stalls were recorded as permanently broken pages
 *     because a failed navigation leaves the observation empty, and emptiness
 *     disqualified the retry.
 *   - /ai-models was reported "RELOADED 2×" — a reload loop, the single defect
 *     this walker was built to catch — when the extra document load was
 *     lazyWithReload's own bounded, deliberate self-heal after a chunk import
 *     stalled on a starved runner. The walker could not tell the two apart
 *     because it never read the flag the app writes to say which it was.
 *
 * Both directions matter. A walker that cries wolf gets its findings ignored;
 * a walker that excuses reloads cannot fail on the bug it exists for. This
 * pins the boundary between them.
 *
 * Run: npx tsx tests/page-walk-classification.test.ts
 */
// @ts-ignore — plain ESM helper shared with the browser-driving walker
import { classifyVisit, selfHealReloads, CHUNK_RELOAD_FLAG } from "./lib/page-walk-classify.mjs";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

const GOOD_TEXT = "EXSIEM SUPER ADMIN DASHBOARD HUB Dashboard Hub Dashboard SOC Command Center";
const base = {
  crashed: false, kids: 2, text: GOOD_TEXT, loads: "1",
  chunkFlag: null as string | null, errs: [] as string[], server5xx: [] as string[], attempt: 1,
};
const flag = (n: number) => JSON.stringify({ n, t: Date.now() });

console.log("\n=== a healthy page is clean ===");
{
  const r = classifyVisit({ ...base });
  ok(!r.bad && !r.transient, "one load, real content, no errors → not bad, not retried");
}

console.log("\n=== the self-heal reload is recognised, and only with the app's own evidence ===");
{
  const healed = classifyVisit({ ...base, loads: "2", chunkFlag: flag(1) });
  ok(healed.bad, "a self-heal reload is still reported (it means a chunk import failed)");
  ok(healed.selfHealed && !healed.reloadLoop, "…classified as SELF-HEAL, not as a reload loop");
  ok(healed.transient, "…and retried once, because the app recovered by design");
  ok(/SELF-HEAL RELOAD/.test(healed.why), `…and says so in the reason (${healed.why})`);

  const unexplained = classifyVisit({ ...base, loads: "2" });
  ok(unexplained.bad && unexplained.reloadLoop, "two loads with NO chunk flag → reload loop, the defect");
  ok(!unexplained.transient, "…and is NEVER retried away");
  ok(/no chunk self-heal flag/.test(unexplained.why), "…and the reason states the evidence is missing");
}

console.log("\n=== the reload-loop detector can still fail — the whole point of the walker ===");
{
  // The real loop measured against production: ~1.4 document loads per second,
  // blank page, zero console errors. It carried a flag too, in the version of
  // lazyWithReload whose budget a success could clear.
  for (const loads of ["3", "4", "9"]) {
    const r = classifyVisit({ ...base, loads, chunkFlag: flag(2) });
    ok(r.bad && r.reloadLoop && !r.selfHealed, `${loads} loads is a LOOP even with the self-heal flag set`);
    ok(!r.transient, `…and ${loads} loads is never retried away`);
  }
  const blank = classifyVisit({ ...base, loads: "2", kids: 0, text: "", chunkFlag: flag(1) });
  ok(blank.bad && !blank.selfHealed, "a self-heal that rendered NOTHING is not a recovery — still broken");
  ok(!blank.transient, "…and is not retried away");
  const crashedHeal = classifyVisit({ ...base, loads: "2", crashed: true, chunkFlag: flag(1) });
  ok(crashedHeal.bad && !crashedHeal.selfHealed, "a self-heal that landed on the ErrorBoundary is still broken");
}

console.log("\n=== a self-heal that repeats on the retry is a real fault ===");
{
  const second = classifyVisit({ ...base, loads: "2", chunkFlag: flag(1), attempt: 2 });
  ok(second.bad && !second.transient, "self-healing AGAIN on the retry is reported, not excused");
}

console.log("\n=== infrastructure stalls are retried; real defects never are ===");
{
  const nav = classifyVisit({ ...base, kids: 0, text: "", loads: "1", errs: ["NAV: page.goto: Timeout 45000ms exceeded."] });
  ok(nav.bad && nav.stallOnly && nav.transient, "a pure navigation timeout is a stall → retried once");
  const wedge = classifyVisit({ ...base, kids: 0, text: "", errs: ["WEDGED: route did not settle within 75s — page recreated"] });
  ok(wedge.bad && wedge.stallOnly && wedge.transient, "the watchdog firing is a stall → retried once");
  const navSecond = classifyVisit({ ...base, kids: 0, text: "", errs: ["NAV: page.goto: Timeout 120000ms exceeded."], attempt: 2 });
  ok(navSecond.bad && !navSecond.transient, "a stall that PERSISTS across the retry is reported as broken");

  const jsErr = classifyVisit({ ...base, errs: ["TypeError: Cannot read properties of undefined"] });
  ok(jsErr.bad && !jsErr.transient && !jsErr.stallOnly, "an uncaught JS error is a defect, never retried");
  const fivexx = classifyVisit({ ...base, server5xx: ["500 /api/offenses"] });
  ok(fivexx.bad && !fivexx.transient, "a 5xx is a server fault, never retried");
  const boom = classifyVisit({ ...base, crashed: true });
  ok(boom.bad && !boom.transient, "the ErrorBoundary is a defect, never retried");
  const shell = classifyVisit({ ...base, kids: 2, text: "Loading" });
  ok(shell.bad && !shell.transient, "an empty shell that actually rendered is a defect, never retried");
  // Emptiness OBSERVED after a real navigation must not be laundered into a
  // stall by an accompanying watchdog message.
  const observedEmpty = classifyVisit({ ...base, kids: 0, text: "Loading", errs: ["WEDGED: route did not settle within 75s — page recreated"] });
  ok(observedEmpty.bad && !observedEmpty.transient, "emptiness seen on a page that DID render text is not a stall");
}

console.log("\n=== the flag parser reads only what the app actually wrote ===");
{
  ok(selfHealReloads(null) === 0, "no flag → no self-heal");
  ok(selfHealReloads("") === 0, "empty flag → no self-heal");
  ok(selfHealReloads("not json") === 0, "unparseable flag → no self-heal (never launder a reload)");
  ok(selfHealReloads(JSON.stringify({ t: Date.now() })) === 0, "flag with no count → no self-heal");
  ok(selfHealReloads(JSON.stringify({ n: 0, t: Date.now() })) === 0, "flag counting zero reloads → no self-heal");
  ok(selfHealReloads(JSON.stringify({ n: 2, t: Date.now() })) === 2, "flag counting two reloads is read as two");
  ok(selfHealReloads("1") === 1, "the legacy plain-integer flag is still evidence of a deliberate reload");
  // Ground truth, not a copy: read the key out of the app source. If someone
  // renames CHUNK_RELOAD_FLAG in lazyWithReload.ts, the walker would silently
  // stop finding the evidence and start reporting every self-heal as a reload
  // loop again. That must break here, loudly.
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "client", "src", "lib", "lazyWithReload.ts"), "utf8");
  const declared = src.match(/CHUNK_RELOAD_FLAG\s*=\s*"([^"]+)"/)?.[1];
  ok(!!declared, `lazyWithReload.ts declares CHUNK_RELOAD_FLAG (${declared})`);
  ok(declared === CHUNK_RELOAD_FLAG, `the walker reads the SAME key the app writes (app: ${declared}, walker: ${CHUNK_RELOAD_FLAG})`);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
