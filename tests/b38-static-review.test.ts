/**
 * B38 static code review — the three new code-quality findings stay closed.
 *
 * 1. /api/_debug/parse-log must NOT echo the raw exception message to the
 *    client (defense-in-depth even behind requireAdmin): generic body,
 *    server-side log.
 * 2. The catch blocks the review named (IP enrichment, both backtests) use
 *    `return res.status(500)` so a future statement added after the try/catch
 *    can never produce a second response (ERR_HTTP_HEADERS_SENT).
 * 3. The observability page's setModeMutation converts EVERY failure path —
 *    network TypeError, non-2xx, malformed body — into a thrown standard
 *    Error for React Query's onError, and prefers the server's JSON message
 *    over the (HTTP/2-empty) statusText.
 *
 * The review's two "carried" findings are pinned elsewhere and were already
 * closed when B38's snapshot was cut: exql-direct-route-validation.test.ts
 * proves structuredExQLPreflight rejects the audit's repro cases with 400s,
 * and ingest-rejection-classification.test.ts proves the classified ingest
 * response contract.
 *
 * Run: npx tsx tests/b38-static-review.test.ts
 */
import { readFileSync } from "fs";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

const routes = readRouteSource();

console.log("=== 1. debug parse-log endpoint returns a generic error ===");
{
  const at = routes.indexOf('app.post("/api/_debug/parse-log"');
  ok(at >= 0, "endpoint exists");
  const body = routes.slice(at, at + 1400);
  ok(!/json\(\{\s*error:\s*e\?\.message/.test(body), "raw exception message is NOT echoed to the client");
  ok(body.includes('return res.status(500).json({ error: "Parse failed" })'), "generic failure body");
  ok(/routeLog\.error\(`\/_debug\/parse-log failed/.test(body), "…while the real message goes to the server log");
}

console.log("\n=== 2. named catch blocks return their 500 ===");
{
  ok(routes.includes('return res.status(500).json({ error: "Enrichment failed" })'),
    "IP-enrichment catch returns res.status(500)");
  ok(routes.includes('return res.status(500).json({ message: "Detection rule backtest failed" })'),
    "detection-rule backtest catch returns res.status(500)");
  ok(routes.includes('return res.status(500).json({ error: "Backtest failed" })'),
    "correlation-rule backtest catch returns res.status(500)");
}

console.log("\n=== 3. observability setModeMutation throws standard Errors ===");
{
  const ui = readFileSync(new URL("../client/src/pages/observability.tsx", import.meta.url), "utf8");
  const at = ui.indexOf("const setModeMutation");
  ok(at >= 0, "setModeMutation exists");
  const body = ui.slice(at, at + 1400);
  ok(/mutationFn:\s*async/.test(body), "mutationFn is async (rejections become thrown Errors)");

  // These three guarantees were originally asserted as INLINE code in this one
  // mutation — `if (!r.ok)`, `d?.message || d?.error`, `.catch(() => null)`.
  // They have since moved into the shared apiRequest chain, which is where they
  // belong: pinned inline, they were only ever true for whichever mutation
  // someone remembered to copy them into. This file's assertions kept looking
  // for the copy and had been failing ever since, which is how a red assertion
  // becomes furniture. Re-pointed at where the behaviour actually lives, so it
  // now covers EVERY caller rather than this one.
  ok(/apiRequest\(/.test(body),
    "setModeMutation routes through apiRequest rather than a hand-rolled fetch that could skip the error handling");

  const qc = readFileSync(new URL("../client/src/lib/queryClient.ts", import.meta.url), "utf8");
  // Scoped to apiRequest's OWN body, not the file. throwIfResNotOk is called
  // from several helpers here, so a file-wide match stays green even if
  // apiRequest stops calling it — an assertion that cannot fail, which is the
  // fault being corrected in this block rather than one to reintroduce.
  const reqAt = qc.indexOf("export async function apiRequest");
  ok(reqAt >= 0, "apiRequest exists");
  const reqBody = qc.slice(reqAt, reqAt + 900);
  ok(/await throwIfResNotOk\(res\);/.test(reqBody) &&
     /if \(!res\.ok\)\s*\{[\s\S]{0,240}?throw new Error\(/.test(qc),
    "non-2xx throws an Error for onError");
  ok(/const m = j\?\.message \|\| j\?\.error;/.test(qc),
    "…preferring the server's JSON message over empty statusText");
  // The JSON parse is wrapped, so a non-JSON or truncated error body falls
  // through to a friendly status instead of throwing inside the error path and
  // replacing the real failure with a parse error.
  ok(/await res\.clone\(\)\.json\(\);[\s\S]{0,200}?\}\s*catch/.test(qc) &&
     /return friendlyStatus\(res\.status\);/.test(qc),
    "a malformed error body cannot mask the failure");
}

console.log(`\n=== b38-static-review: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
