/** ExSIEM — release regression test. */
/**
 * The security brief card does not wait a minute for a model.
 *
 * GET /api/security-brief has its numbers in milliseconds and a deterministic
 * sentence ready, but awaited the model's narration inline for as long as the
 * provider allows — 60 seconds a try. With a slow or hung model endpoint the
 * dashboard card waited that long to show the sentence it already had
 * (2026-12-27). It waits BRIEF_MODEL_WAIT_MS now.
 *
 *   npx tsx tests/a-dashboard-card-does-not-wait-a-minute.test.ts
 */
import { readFileSync } from "node:fs";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const { answerWithin, BRIEF_MODEL_WAIT_MS } = await import("../server/lib/answerWithin");
const after = <T,>(ms: number, v: T, fail = false) => new Promise<T>((res, rej) => setTimeout(() => (fail ? rej(new Error("late failure")) : res(v)), ms));

let unhandled = 0;
process.on("unhandledRejection", () => { unhandled++; });

ok(await answerWithin(after(10, "narrative"), 200) === "narrative", "an answer inside the wait is the answer");
const t0 = Date.now();
ok(await answerWithin(after(400, "late"), 60) === null && Date.now() - t0 < 300, `a slow answer gives null at the deadline, not when it arrives  [${Date.now() - t0} ms]`);
ok(await answerWithin(after(10, null as any, true), 200).then(() => "resolved", () => "rejected") === "rejected", "a failure inside the wait is still a failure — the caller's catch runs");
ok(await answerWithin(after(120, null as any, true), 30) === null, "a failure after the deadline is null");
await new Promise((r) => setTimeout(r, 450));
ok(unhandled === 0, `…and the late rejection is not left unhandled  [${unhandled}]`);
ok(BRIEF_MODEL_WAIT_MS >= 3_000 && BRIEF_MODEL_WAIT_MS <= 15_000, `the card's wait is seconds, not a minute  [${BRIEF_MODEL_WAIT_MS} ms]`);

const routes = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");
const brief = routes.slice(routes.indexOf('app.get("/api/security-brief"'), routes.indexOf("Security brief error"));
ok(/const answer = await answerWithin\(aiModelProvider\.chat\(/.test(brief) && /\), BRIEF_MODEL_WAIT_MS\);/.test(brief), "the brief's model call is bounded by it");
ok(/if \(!narrative\) \{/.test(brief), "and the deterministic sentence is what a late model leaves in place");

console.log(`\n${failed === 0 ? "✅" : "❌"} a-dashboard-card-does-not-wait-a-minute: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
