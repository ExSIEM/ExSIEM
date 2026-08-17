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

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

const routes = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");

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
  ok(/if \(!r\.ok\)/.test(body) && /throw new Error\(/.test(body), "non-2xx throws an Error for onError");
  ok(/d\?\.message \|\| d\?\.error/.test(body), "…preferring the server's JSON message over empty statusText");
  ok(/\.catch\(\(\) => null\)/.test(body), "a malformed error body cannot mask the failure");
}

console.log(`\n=== b38-static-review: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
