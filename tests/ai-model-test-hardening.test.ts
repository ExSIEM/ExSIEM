/**
 * POST /api/ai-models/:id/test is a model probe, not a loopback proxy.
 *
 * Loopback endpoints are admitted for local model types (Ollama/vLLM on this
 * host). Three details turned that into a request/response oracle against any
 * loopback service for a tenant admin: the "already has /chat/completions"
 * check matched anywhere in the URL STRING (so `/api/pull?x=/chat/completions`
 * was POSTed verbatim), custom headers were forwarded as-is, and the whole
 * upstream JSON body came back to the caller in `data`.
 */
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

// The route corpus: testAiModel lives in server/routes/aiModels.ts since the split.
const src = readRouteSource();
const start = src.indexOf("async function testAiModel(");
const fn = src.slice(start, src.indexOf("\n}\n", start)).replace(/\/\/[^\n]*/g, "");
ok(start > 0, "testAiModel found");

ok(/isLoopbackEndpoint\(model\.endpoint\) && \/\[\?#\]\/\.test\(String\(model\.endpoint\)\)/.test(fn),
  "a loopback endpoint with a query string or fragment is refused");
ok(/new URL\(testEndpoint\)\.pathname/.test(fn), "the completion-path check reads URL.pathname, not the whole string");
ok(/\/\\\/chat\\\/completions\$\/i\.test\(testPath\)/.test(fn), "…anchored at the end of the path");
ok(/\/\\\/api\\\/chat\$\/i\.test\(ollamaPath\)/.test(fn), "the Ollama branch does the same");
ok(!/data: data,/.test(fn), "the raw upstream body is never echoed to the caller");
ok(/assistantText: /.test(fn), "only the extracted assistant text (and model name) is returned");

console.log(`\n  AI model test hardening: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
