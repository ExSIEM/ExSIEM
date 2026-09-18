/**
 * asyncHandler turns a rejecting handler into an answered request.
 *
 * WHY THIS IS NOT JUST A LINT FIX. server/nodeRegistry.ts carried ten
 * @typescript-eslint/no-misused-promises findings — nine route handlers and a
 * timer callback — and every one of them already wrapped its body in a
 * try/catch, so none could actually hang. Wrapping them to make a linter quiet
 * would be exactly the "quietly fixed to look responsive" this repo's working
 * agreement warns about.
 *
 * The wrapper earns its place by being a real guarantee rather than a cast: a
 * handler that rejects — through a bug ADDED later, outside the try, or thrown
 * by middleware the handler calls — reaches next(), and server/index.ts's error
 * middleware logs it with redaction and answers the request. Before, that
 * request stayed open until the client gave up.
 *
 * So this file tests the behaviour on both sides:
 *   1. the wrapper forwards a rejection to next() and does NOT rethrow;
 *   2. it leaves a handler that resolves completely alone (next is untouched);
 *   3. it returns a SYNCHRONOUS function — returning the promise would move the
 *      lint finding rather than remove it, and would not help Express either;
 *   4. a synchronous throw is forwarded too, not propagated to the caller;
 *   5. nodeRegistry's registrations actually use it, and its timer callback no
 *      longer hands setInterval a promise-returning function.
 *
 * Run: npx tsx tests/async-handler-wrapper.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { asyncHandler } from "../server/lib/asyncHandler";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const tick = () => new Promise((r) => setTimeout(r, 0));

console.log("\n=== 1. a rejecting handler reaches next() instead of hanging the request ===");
{
  const boom = new Error("database is gone");
  let nexted: unknown = "untouched";
  const wrapped = asyncHandler(async () => { await tick(); throw boom; });
  let threw = false;
  try { wrapped({} as any, {} as any, ((e: unknown) => { nexted = e; }) as any); }
  catch { threw = true; }
  ok(!threw, "calling the wrapped handler does not throw at the call site (Express would not catch it)");
  await tick(); await tick();
  ok(nexted === boom, "…the rejection is handed to next() — the error middleware answers the request");
}

console.log("\n=== 2. a handler that resolves is left alone ===");
{
  let nexted: unknown = "untouched";
  let ran = false;
  const wrapped = asyncHandler(async () => { await tick(); ran = true; return "ignored"; });
  wrapped({} as any, {} as any, ((e: unknown) => { nexted = e; }) as any);
  await tick(); await tick();
  ok(ran, "the handler body runs");
  ok(nexted === "untouched", "…and next() is never called, so the response is the handler's own");
}

console.log("\n=== 3. the wrapper is synchronous ===");
{
  // Returning the promise would hand Express a promise-returning function
  // again: the lint finding would move to the wrapper and the request would
  // still be unprotected. The whole point is that Express gets void.
  const wrapped = asyncHandler(async () => { await tick(); });
  const returned = wrapped({} as any, {} as any, (() => {}) as any);
  ok(returned === undefined,
    `asyncHandler returns void, not a promise (got ${returned === undefined ? "undefined" : typeof returned})`);
}

console.log("\n=== 4. a synchronous throw is forwarded too ===");
{
  const boom = new Error("threw before any await");
  let nexted: unknown = "untouched";
  const wrapped = asyncHandler(() => { throw boom; });
  let threw = false;
  try { wrapped({} as any, {} as any, ((e: unknown) => { nexted = e; }) as any); }
  catch { threw = true; }
  // Promise.resolve(fn(...)) evaluates fn eagerly, so a synchronous throw
  // escapes the wrapper unless the call is inside a try. The first version of
  // asyncHandler had no try and this assertion is what found it.
  ok(!threw, "a handler that throws synchronously does not throw at the call site");
  ok(nexted === boom, "…it is forwarded to next() like a rejection, so the guarantee does not depend on the throw's shape");
}

console.log("\n=== 5. nodeRegistry actually uses it ===");
{
  const src = readFileSync(join(ROOT, "server", "nodeRegistry.ts"), "utf8");
  ok(/import \{ asyncHandler \} from "\.\/lib\/asyncHandler"/.test(src), "server/nodeRegistry.ts imports asyncHandler");
  const registrations = (src.match(/^  app\.(?:get|post|put|patch|delete)\(/gm) || []).length;
  const wrapped = (src.match(/asyncHandler\(async \(/g) || []).length;
  ok(registrations > 0, `it registers ${registrations} route(s)`);
  ok(wrapped === registrations,
    `every async registration is wrapped (${wrapped} of ${registrations}) — an unwrapped one is a request that can hang`);
  // The timer: setInterval must not be handed a promise-returning function.
  ok(!/setInterval\(checkOfflineNodes/.test(src),
    "the health monitor no longer passes an async function straight to setInterval");
  ok(/setInterval\(\(\) => \{ void checkOfflineNodes\(\); \}/.test(src),
    "…it discards the promise explicitly instead");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
