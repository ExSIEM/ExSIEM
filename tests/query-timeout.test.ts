/**
 * Client request-timeout contract (anti-infinite-spinner).
 *
 * The app's default query function and apiJson/apiRequest used a bare fetch()
 * with no timeout and retry:false, so a backend that accepted the connection but
 * never responded (blocked event loop, request queued behind a saturated pool,
 * hung worker) left every page's query stuck in `isLoading` FOREVER — the
 * reported "pages are spinning and nothing is happening". fetchWithTimeout bounds
 * every request so a stuck backend surfaces a retryable error instead.
 *
 * Runs in Node (fetch/AbortController are global); it never touches the network —
 * global.fetch is stubbed.
 */
import { fetchWithTimeout, queryRetry } from "../client/src/lib/queryClient";

let pass = 0, fail = 0;
function ok(name: string, cond: boolean) {
  if (cond) pass++; else { fail++; console.log(`  ❌ ${name}`); }
}
const realFetch = globalThis.fetch;

async function run() {
  // 1. A fetch that NEVER settles must be aborted by the timeout and reported as
  //    a friendly, retryable error — not hang forever.
  globalThis.fetch = ((_url: any, init: any) =>
    new Promise((_resolve, reject) => {
      // Honor the abort signal the helper installs, the way real fetch does.
      init?.signal?.addEventListener("abort", () => {
        const e: any = new Error("aborted"); e.name = "AbortError"; reject(e);
      });
    })) as any;
  let timedOut = false, msg = "";
  const t0 = Date.now();
  try {
    await fetchWithTimeout("/api/anything", {}, 100);
  } catch (e: any) { timedOut = true; msg = e?.message ?? String(e); }
  const elapsed = Date.now() - t0;
  ok("a never-responding request rejects (does not hang forever)", timedOut);
  ok("the rejection is the friendly retryable timeout message", /timed out/i.test(msg));
  ok("it aborts at ~the timeout, not much later", elapsed < 2000);

  // 2. A fast, successful response passes through untouched.
  globalThis.fetch = (async () => new Response("{}", { status: 200 })) as any;
  let okResp = false;
  try { const r = await fetchWithTimeout("/api/ok", {}, 5000); okResp = r.status === 200; }
  catch { okResp = false; }
  ok("a fast successful response is returned normally", okResp);

  // 3. A caller-initiated abort (React Query cancel on unmount / tenant switch)
  //    is NOT rewritten into a timeout error — it propagates as a plain abort so
  //    React Query treats it as a cancellation, not a failure.
  globalThis.fetch = ((_url: any, init: any) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        const e: any = new Error("aborted"); e.name = "AbortError"; reject(e);
      });
    })) as any;
  const caller = new AbortController();
  const p = fetchWithTimeout("/api/slow", {}, 10_000, caller.signal);
  caller.abort();
  let callerAbortMsg = "";
  try { await p; } catch (e: any) { callerAbortMsg = e?.message ?? String(e); }
  ok("a caller abort is not disguised as a timeout error", !/timed out/i.test(callerAbortMsg));

  globalThis.fetch = realFetch;

  // 4. Retry policy: transient failures self-heal (so a page no longer needs a
  //    manual refresh), but client errors fail fast and retries are bounded.
  ok("a timed-out request is retried", queryRetry(0, new Error("The request timed out. Please try again.")) === true);
  ok("a 500 is retried", queryRetry(0, new Error("500: The server ran into a problem.")) === true);
  ok("a network error is retried", queryRetry(1, new Error("Failed to fetch")) === true);
  ok("retries are bounded (stops after 2)", queryRetry(2, new Error("500: boom")) === false);
  ok("a 404 is NOT retried (status prefix)", queryRetry(0, new Error("404: not found")) === false);
  ok("a 403 friendly message is NOT retried", queryRetry(0, new Error("You don't have permission to perform this action.")) === false);
  ok("an expired session is NOT retried", queryRetry(0, new Error("Your session has expired. Please sign in again.")) === false);

  console.log(`\nclient request-timeout contract: ${pass} passed, ${fail} failed`);
  if (fail > 0) process.exit(1);
  console.log("✅ request timeout invariants hold");
}
run().catch((e) => { console.error(e); process.exit(1); });
