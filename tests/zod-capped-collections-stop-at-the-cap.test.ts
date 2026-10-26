/** ExSIEM — release regression test. */
/**
 * GHSA-mrhx-c7xc-m3w5 (EXSIEM-109-004): an oversized capped collection must fail
 * at its cap, not after parsing every element.
 *
 * zod 3 checks `.max()` on an array, records the failure, and then parses every
 * element anyway — one issue object per failing element. On zod 3.25.76 a 10 MB
 * body (the limit on /api/agents and the other ingest prefixes) against
 * updateAgentConfigSchema's `dnsBlocklist: z.array(z.string().max(253)).max(10000)`
 * is 5.2 million issues, 1.29 GB of retained heap and 12.6 s of synchronous
 * parse — and PATCH /api/agents/:id/config then serialises every one of them
 * into its 400 body. The only upstream fix is zod 4 (4.6.6), a major this repo has
 * not taken yet, so the advisory is a recorded exception
 * (security/advisory-exceptions.json) and server/lib/zodCollectionCap.ts is its
 * mitigation: the 4.6.6 rule, applied to zod 3's ZodArray and ZodSet.
 *
 * This file proves four things, in this order:
 *   1. CONTROL — before the module loads, the installed zod really does parse
 *      past the cap (so a pass below is not a pass against a zod that never had
 *      the defect).
 *   2. THE FIX — after it loads, an oversized capped array/set yields exactly the
 *      one size issue zod 3 would have raised first, in bounded time, sync and
 *      async, nested, and through a real ExSIEM schema.
 *   3. NOTHING ELSE CHANGED — within-cap, uncapped, `.min()` and exact-too-small
 *      inputs produce the same issues as before the module loaded.
 *   4. IT IS WIRED — server/index.ts imports it, and the zod in the tree is still
 *      the major it is written for (on zod 4 it must be deleted, with the
 *      exception it backs).
 *
 * Run: npx tsx tests/zod-capped-collections-stop-at-the-cap.test.ts   (no database)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const issuesOf = (r: { success: boolean; error?: z.ZodError }) => (r.success ? [] : r.error!.issues);
const shape = (r: { success: boolean; error?: z.ZodError }) =>
  JSON.stringify(issuesOf(r).map((i: any) => [i.code, i.path.join("."), i.message, i.maximum ?? null, i.minimum ?? null, i.exact ?? null]));
const timed = <T>(fn: () => T): [T, number] => { const t = process.hrtime.bigint(); const v = fn(); return [v, Number(process.hrtime.bigint() - t) / 1e6]; };

// ── Schemas and inputs, built BEFORE the module loads ───────────────────────
const N = 200_000; // ~400 KB of JSON as `[0,0,…]` — well inside the 1 MB default body limit
const capped = z.object({ list: z.array(z.string().max(253)).max(100, "at most 100 entries") });
const exact = z.array(z.number()).length(3);
const cappedSet = z.set(z.string()).max(5);
const minOnly = z.array(z.string()).min(2);
const uncapped = z.array(z.string());
let refinementRan = 0;
const refined = z.array(z.string()).max(10).refine((a) => { refinementRan++; return a.length > 0; });

const oversized = { list: new Array(N).fill(0) };
const withinCapBad = { list: ["ok", 7, "fine", false] };
const withinCapGood = { list: ["a", "b"] };

console.log("\n=== 1. control: the installed zod parses past the cap ===");
const zodVersion: string = JSON.parse(readFileSync(join(ROOT, "node_modules", "zod", "package.json"), "utf8")).version;
const zodMajor = Number(zodVersion.split(".")[0]);
console.log(`  (zod ${zodVersion} in node_modules)`);
const [controlOversized, controlMs] = timed(() => capped.safeParse(oversized));
const controlIssues = issuesOf(controlOversized).length;
ok(zodMajor !== 3 || controlIssues > N,
  `zod ${zodVersion} without the mitigation: a ${N.toLocaleString()}-element array against .max(100) yields ${controlIssues.toLocaleString()} issues in ${controlMs.toFixed(0)} ms — the defect is present, so the assertions below are measuring a fix`);
const before = {
  withinCapBad: shape(capped.safeParse(withinCapBad)),
  withinCapGood: shape(capped.safeParse(withinCapGood)),
  exactSmall: shape(exact.safeParse([1])),
  exactBadElems: shape(exact.safeParse([1, "x", 3])),
  minOnly: shape(minOnly.safeParse([1])),
  uncappedSmall: shape(uncapped.safeParse(["a", 1])),
  setWithin: shape(cappedSet.safeParse(new Set(["a", "b"]))),
};

// ── Load the mitigation exactly as the server does ──────────────────────────
const { ZOD_COLLECTION_CAP } = await import("../server/lib/zodCollectionCap");

console.log("\n=== 2. the fix: an oversized capped collection stops at its cap ===");
ok(zodMajor === 3,
  `zod is still major 3 (${zodVersion}). On zod >= 4.6.6 capped collections are fixed upstream: delete server/lib/zodCollectionCap.ts, its import in server/index.ts, this test, and the GHSA-mrhx-c7xc-m3w5 entry in security/advisory-exceptions.json`);
ok(ZOD_COLLECTION_CAP.installed === true, `the mitigation installed (${ZOD_COLLECTION_CAP.reason})`);

{
  const [r, ms] = timed(() => capped.safeParse(oversized));
  const issues = issuesOf(r) as any[];
  ok(!r.success && issues.length === 1,
    `${N.toLocaleString()} elements against .max(100): exactly one issue (got ${issues.length.toLocaleString()})`);
  ok(issues[0]?.code === "too_big" && issues[0]?.maximum === 100 && issues[0]?.type === "array" && issues[0]?.exact === false,
    "…the same too_big/maximum/type/exact zod 3 raises for a .max() failure");
  ok(issues[0]?.message === "at most 100 entries", `…carrying the schema's own message (${issues[0]?.message})`);
  ok(issues[0]?.path?.join(".") === "list", `…at the array's path (${issues[0]?.path?.join(".")})`);
  ok(ms < 250, `…in bounded time: ${ms.toFixed(1)} ms (control: ${controlMs.toFixed(0)} ms)`);
}
{
  const r = exact.safeParse(new Array(N).fill("x"));
  const issues = issuesOf(r) as any[];
  ok(issues.length === 1 && issues[0].code === "too_big" && issues[0].exact === true && issues[0].maximum === 3,
    `.length(3) with ${N.toLocaleString()} elements: one exact too_big issue (got ${issues.length.toLocaleString()})`);
}
{
  const big = new Set<unknown>(); for (let i = 0; i < 50_000; i++) big.add(i);
  const issues = issuesOf(cappedSet.safeParse(big)) as any[];
  ok(issues.length === 1 && issues[0].code === "too_big" && issues[0].type === "set" && issues[0].maximum === 5,
    `a Set of 50,000 against .max(5): one too_big issue of type "set" (got ${issues.length.toLocaleString()})`);
}
{
  refinementRan = 0;
  const r = refined.safeParse(new Array(1000).fill("x"));
  ok(!r.success && refinementRan === 0, "a refinement chained after .max() does not run on an oversized array");
}
{
  const r = await capped.safeParseAsync(oversized);
  ok(!r.success && issuesOf(r).length === 1, `the async path stops at the cap too (got ${issuesOf(r).length.toLocaleString()} issues)`);
}
{
  // A real schema, through the import path the routes use. PATCH
  // /api/agents/:id/config parses req.body with it under the 10 MB prefix limit.
  const { updateAgentConfigSchema } = await import("../shared/schema");
  const [r, ms] = timed(() => updateAgentConfigSchema.safeParse({ dnsBlocklist: new Array(N).fill(0) }));
  const issues = issuesOf(r as any) as any[];
  ok(issues.length === 1 && issues[0].code === "too_big" && issues[0].maximum === 10000 && issues[0].path.join(".") === "dnsBlocklist",
    `updateAgentConfigSchema.dnsBlocklist (.max(10000)) with ${N.toLocaleString()} entries: one issue in ${ms.toFixed(1)} ms (got ${issues.length.toLocaleString()})`);
}

console.log("\n=== 3. nothing else changed ===");
ok(shape(capped.safeParse(withinCapBad)) === before.withinCapBad,
  "within the cap, every bad element is still reported, identically");
ok(shape(capped.safeParse(withinCapGood)) === before.withinCapGood && capped.safeParse(withinCapGood).success,
  "a valid array within the cap still parses");
ok(shape(exact.safeParse([1])) === before.exactSmall, ".length() too SMALL is unchanged (not a cap)");
ok(shape(exact.safeParse([1, "x", 3])) === before.exactBadElems, ".length() at the exact size still checks its elements");
ok(shape(minOnly.safeParse([1])) === before.minOnly, ".min() is unchanged");
ok(shape(uncapped.safeParse(["a", 1])) === before.uncappedSmall, "an uncapped array is unchanged");
ok(shape(cappedSet.safeParse(new Set(["a", "b"]))) === before.setWithin, "a Set within its cap is unchanged");
{
  // Stated limit, asserted so nobody reads this module as covering it: an
  // UNCAPPED array is still parsed element by element (as it is on zod 4.6.7).
  const r = uncapped.safeParse(new Array(10_000).fill(0));
  ok(issuesOf(r).length === 10_000, "an uncapped array is still parsed element by element — the documented limit, not covered here");
}

console.log("\n=== 4. it is wired where requests are parsed ===");
{
  const src = readFileSync(join(ROOT, "server", "index.ts"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/^import\s+["']\.\/lib\/zodCollectionCap["'];?\s*$/m.test(src),
    "server/index.ts imports ./lib/zodCollectionCap for its side effect");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} zod-capped-collections-stop-at-the-cap: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
