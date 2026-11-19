/** ExSIEM — release regression test. */
/**
 * The connection test has to test the connection inference makes.
 *
 * "Test Connection" is the one button an operator presses before deciding a
 * model works. It is worth exactly as much as the URL it POSTs to resembles the
 * URL an inference call builds — and for the commonest local setup there is, it
 * did not resemble it at all.
 *
 * WHAT INFERENCE DOES. aiModelProvider.getBaseUrl runs the stored endpoint
 * through normalizeOpenAiCompatibleBaseUrl and hands it to the OpenAI SDK, which
 * appends exactly `/chat/completions`. Both discovery paths store an Ollama model
 * with the OpenAI-compatible base — `${endpoint}/v1` — and ollamaDiscovery's own
 * comment calls that "the convention every consumer of ai_models.endpoint appends
 * /chat/completions-style paths to".
 *
 * WHAT THE TEST DID, measured against a stand-in daemon serving exactly the two
 * routes Ollama serves (`/api/chat` at the root, `/v1/chat/completions`):
 *
 *   stored `…:11434/v1`   inference → /v1/chat/completions   test → /v1/api/chat
 *                         a path Ollama does not serve. HTTP 404, reported as
 *                         "Model 'llama3.2:1b' not found — verify the model name
 *                         and endpoint path", for a model that answers fine.
 *
 *   stored `…:11434`      inference → /chat/completions (404) test → /api/chat (200)
 *                         green test, broken inference — the exact failure the
 *                         V75-AI-002 repair set out to close, left open in the
 *                         branch beside the one it fixed.
 *
 *   stored `…:8000`       inference → /chat/completions (404) test → /v1/chat/completions
 *   (modelType local)     (200). Same again: the test added a `/v1` segment that
 *                         nothing else in the product adds.
 *
 * An operator whose working local model fails its own connection test has no
 * reason to enable it — which is one way a live Ollama ends up behind a "No AI
 * model is enabled" banner.
 *
 * This drives the real testAiModel against a real HTTP server and compares the
 * URL it dials with the URL the real getBaseUrl/SDK rule produces. Nothing is
 * asserted about source text.
 *
 * Usage: npx tsx tests/ai-model-test-connection-path.test.ts     (no database required)
 */
import http from "node:http";
import { testAiModel } from "../server/routes/aiModels";
import { normalizeOpenAiCompatibleBaseUrl } from "../server/aiModelProvider";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) { passed++; } else { fails.push(msg); } };

/** Exactly what Ollama serves, and nothing else. */
const hits: string[] = [];
const srv = http.createServer((req, res) => {
  hits.push(req.url!);
  const json = (code: number, body: unknown) => {
    res.writeHead(code, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (req.url === "/api/chat") return json(200, { message: { content: "OK" }, model: "llama3.2:1b" });
  if (req.url === "/v1/chat/completions") return json(200, { choices: [{ message: { content: "OK" } }], model: "llama3.2:1b" });
  return json(404, { error: "404 page not found" });
});
await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
const base = `http://127.0.0.1:${(srv.address() as any).port}`;

/** The URL aiModelProvider will actually POST to for this row. */
const inferenceTarget = (endpoint: string) => `${normalizeOpenAiCompatibleBaseUrl(endpoint)}/chat/completions`;
/** The URL testAiModel actually POSTs to, observed at the socket. */
const testTarget = async (model: any) => {
  hits.length = 0;
  const result: any = await testAiModel(model);
  return { url: hits.length ? base + hits[hits.length - 1] : null, result };
};

try {
  // ── 1. The row both discovery paths write ────────────────────────────────
  {
    const row = { name: "llama3.2:1b", displayName: "Ollama: llama3.2:1b", modelType: "ollama", endpoint: `${base}/v1` };
    const { url, result } = await testTarget(row);
    ok(url === inferenceTarget(row.endpoint),
      `an auto-discovered Ollama row is tested at the URL inference uses — expected ${inferenceTarget(row.endpoint)}, dialled ${url}`);
    ok(url !== `${base}/v1/api/chat`,
      "…and specifically NOT /v1/api/chat, which Ollama does not serve");
    ok(result.success === true,
      `…so a model that answers normally passes its own test — got "${result.message}"`);
  }

  // ── 2. A base stored without /v1 must fail, because inference fails ──────
  // Making this green was worse than making it red: it certified a row that
  // could not serve a single request.
  {
    for (const [label, row] of [
      ["ollama", { name: "llama3.2:1b", displayName: "d", modelType: "ollama", endpoint: base }],
      ["local", { name: "some-model", displayName: "d", modelType: "local", endpoint: base }],
    ] as const) {
      const { url, result } = await testTarget(row);
      ok(url === inferenceTarget(row.endpoint),
        `${label}: a base with no /v1 is tested where inference posts — expected ${inferenceTarget(row.endpoint)}, dialled ${url}`);
      ok(result.success === false,
        `${label}: …and the test FAILS, because inference would fail identically`);
      ok(/OpenAI-compatible API under \/v1/.test(String(result.message)),
        `${label}: …with the fix named, not "verify the model name" — got "${result.message}"`);
    }
  }

  // ── 3. Ollama's native path is still tested natively ─────────────────────
  // It is the one spelling the OpenAI SDK cannot drive, so a native POST is the
  // only meaningful check available for it.
  {
    const row = { name: "llama3.2:1b", displayName: "d", modelType: "ollama", endpoint: `${base}/api/chat` };
    const { url, result } = await testTarget(row);
    ok(url === `${base}/api/chat`, `a stored native chat route is tested as-is — dialled ${url}`);
    ok(result.success === true, "…and passes against a daemon that serves it");
  }

  // ── 4. Every other spelling agrees with inference too ────────────────────
  {
    for (const endpoint of [`${base}/v1/chat/completions`, `${base}/v1/`, `${base}/v1`]) {
      const { url } = await testTarget({ name: "llama3.2:1b", displayName: "d", modelType: "local", endpoint });
      ok(url === inferenceTarget(endpoint),
        `"${endpoint}" resolves to one target for both paths — inference ${inferenceTarget(endpoint)}, test ${url}`);
    }
  }

  // ── 5. The guards the test carries are not weakened by any of this ───────
  {
    const ssrf = await testAiModel({ name: "m", displayName: "d", modelType: "openai", endpoint: "http://169.254.169.254/latest/meta-data/" });
    ok(ssrf.success === false && /not allowed/i.test(String(ssrf.message)),
      "a metadata-service endpoint is still refused before anything is dialled");
    const oracle: any = await testAiModel({ name: "m", displayName: "d", modelType: "ollama", endpoint: `${base}/v1?x=/api/chat` });
    ok(oracle.success === false && /plain base URL/i.test(String(oracle.message)),
      "a loopback endpoint carrying a query string is still refused — the request/response oracle stays closed");
    const none = await testAiModel({ name: "m", displayName: "d", modelType: "custom_api" });
    ok(none.success === false && /no endpoint URL is configured/.test(String(none.message)),
      "a model with no endpoint is still reported as untestable rather than simulated green");
  }
} finally {
  srv.close();
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Model test-connection path: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ The connection test dials the URL an inference call builds, for every stored spelling.");
process.exit(0);
