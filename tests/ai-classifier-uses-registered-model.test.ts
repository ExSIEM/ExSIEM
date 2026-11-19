/** ExSIEM — release regression test. */
/**
 * The real-time stream classifier must ask for a model the host actually has.
 *
 * `callOllamaClassify` sent `process.env.OLLAMA_CLASSIFIER_MODEL || "llama3.2:3b"`
 * — a name this file invented, never checked against the models the operator had
 * installed, registered and enabled. An operator running Ollama with
 * `llama3.2:1b` had every batch POST `"model":"llama3.2:3b"` to a healthy daemon
 * and get back HTTP 404 `model 'llama3.2:3b' not found`.
 *
 * Two things then went wrong at once:
 *
 *   - `isOllamaServiceError` matched `/Ollama HTTP \d/`, so a 404 from a server
 *     that was answering in milliseconds counted as an OUTAGE and opened the
 *     shared circuit breaker — for every tenant, on every batch, indefinitely.
 *   - the only trace was one `warn` reading "Ollama HTTP 404", naming neither the
 *     model asked for, nor the server, nor the remedy. No inference event, no
 *     health event, nothing on the harness page.
 *
 * Measured before the fix against a daemon that answers exactly as Ollama does:
 * `aiUsed:false`, `circuitOpen:true`, and an sshd brute-force line scored 0.35
 * "monitor" by heuristics where the model had returned 0.9 "investigate".
 *
 * DB-free: `storage.getAiModels` is replaced with the rows the ai_models table
 * would have held, and the Ollama daemon is a local HTTP server with a real
 * installed-model set. Everything else is the shipping code path.
 *
 * Usage: npx tsx tests/ai-classifier-uses-registered-model.test.ts
 */
import http from "node:http";
import { storage } from "../server/storage";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

// ── A daemon that behaves like Ollama: 404 for a model it does not have ──────
const installed = new Set<string>(["llama3.2:1b"]);
const asked: Array<{ model: string }> = [];
const srv = http.createServer((req, res) => {
  let b = ""; req.on("data", (c) => (b += c));
  req.on("end", () => {
    const body = JSON.parse(b || "{}");
    asked.push({ model: body.model });
    if (!installed.has(body.model)) {
      res.writeHead(404, { "content-type": "application/json" });
      return res.end(JSON.stringify({ error: `model '${body.model}' not found` }));
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      response: JSON.stringify([{ threatScore: 0.9, category: "brute_force", mitreTechnique: "T1110", confidence: 0.9, recommendedAction: "investigate" }]),
    }));
  });
});
await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
const port = (srv.address() as any).port;
const BASE = `http://127.0.0.1:${port}`;
process.env.OLLAMA_BASE_URL = BASE;
delete process.env.OLLAMA_CLASSIFIER_MODEL;

// What the ai_models table holds: one enabled Ollama model on this host.
const setModels = (rows: any[]) => { (storage as any).getAiModels = async () => rows; };
const REGISTERED = {
  id: "m1", name: "llama3.2:1b", displayName: "Ollama: llama3.2:1b", modelType: "ollama",
  endpoint: `${BASE}/v1`, isEnabled: true, priority: 1, tier: "cpu_small",
};
setModels([REGISTERED]);

const { aiClassifier, resolveClassifierModel, resetClassifierModelCache, isOllamaServiceError } =
  await import("../server/aiStreamClassifier");

// ── 1. The registered, enabled model is the one that gets asked for ──────────
resetClassifierModelCache();
{
  const picked = await resolveClassifierModel();
  ok(picked.name === "llama3.2:1b",
    `WRONG MODEL: a registered, enabled llama3.2:1b on this Ollama host resolved to '${picked.name}' ` +
    `(source: ${picked.source}) — the classifier asks for a model the host does not have`);
}

// ── 2. An explicit operator choice still wins ────────────────────────────────
resetClassifierModelCache();
process.env.OLLAMA_CLASSIFIER_MODEL = "qwen2.5:7b";
ok((await resolveClassifierModel()).name === "qwen2.5:7b",
  "OLLAMA_CLASSIFIER_MODEL must take precedence over the registered model");
delete process.env.OLLAMA_CLASSIFIER_MODEL;

// ── 3. A model registered on ANOTHER host is not installed on this one ───────
resetClassifierModelCache();
setModels([{ ...REGISTERED, name: "llama3.2:70b", endpoint: "http://gpu-box.internal:11434/v1" }]);
{
  const picked = await resolveClassifierModel();
  ok(picked.name !== "llama3.2:70b",
    `WRONG HOST: a model registered against gpu-box.internal was selected for the Ollama daemon at ${BASE}`);
}

// ── 4. A 404 is the server saying "not installed", not "I am down" ───────────
ok(isOllamaServiceError(new Error("Ollama HTTP 404 for model 'llama3.2:3b' at " + BASE)) === false,
  "CIRCUIT TRIPPED BY A HEALTHY SERVER: HTTP 404 (model not installed) is classified as an Ollama outage");
ok(isOllamaServiceError(new Error("Ollama HTTP 400 for model 'x' at " + BASE)) === false,
  "HTTP 400 (bad request) is classified as an Ollama outage");
for (const status of [500, 502, 503, 429, 408]) {
  ok(isOllamaServiceError(new Error(`Ollama HTTP ${status} for model 'x' at ${BASE}`)) === true,
    `OUTAGE MISSED: HTTP ${status} must still open the circuit breaker`);
}
ok(isOllamaServiceError({ code: "ECONNREFUSED" }) === true, "ECONNREFUSED must still open the circuit breaker");
ok(isOllamaServiceError({ name: "AbortError" }) === true, "a timeout must still open the circuit breaker");

// ── 5. End to end: the log is classified BY THE MODEL, not by heuristics ─────
resetClassifierModelCache();
setModels([REGISTERED]);
asked.length = 0;
{
  const result = await (aiClassifier as any).enqueue({
    id: "gate-log-1", tenantId: "gate-tenant", level: "error", source: "sshd", category: "auth",
    message: "Failed password for root from 10.0.0.5 port 52334 ssh2",
  });
  ok(result.aiUsed === true,
    `HEURISTICS ONLY: the classifier fell back to heuristics with an enabled model installed ` +
    `(asked for: ${asked.map((a) => a.model).join(", ") || "nothing"})`);
  ok(asked.length > 0 && asked[0].model === "llama3.2:1b",
    `WRONG MODEL ON THE WIRE: asked Ollama for ${JSON.stringify(asked.map((a) => a.model))}, ` +
    `the installed + registered model is llama3.2:1b`);
  ok(result.threatScore === 0.9 && result.recommendedAction === "investigate",
    `MODEL VERDICT LOST: brute-force line scored ${result.threatScore}/${result.recommendedAction}, ` +
    `the model returned 0.9/investigate`);
  ok((aiClassifier as any).getStats().circuitOpen === false,
    "the circuit breaker opened on a successful classification");
}

// ── 6. A genuinely missing model must not stop AI for everyone ───────────────
resetClassifierModelCache();
process.env.OLLAMA_CLASSIFIER_MODEL = "not-installed:13b";
asked.length = 0;
{
  const result = await (aiClassifier as any).enqueue({
    id: "gate-log-2", tenantId: "gate-tenant", level: "error", source: "sshd", category: "auth",
    message: "Failed password for root from 10.0.0.5 port 52335 ssh2",
  });
  ok(result.aiUsed === false, "a missing model cannot produce an AI result");
  ok((aiClassifier as any).getStats().circuitOpen === false,
    "CIRCUIT TRIPPED BY A HEALTHY SERVER: a 404 for an uninstalled model opened the shared circuit breaker, " +
    "stopping AI classification for every tenant against a daemon that answered in milliseconds");
}
delete process.env.OLLAMA_CLASSIFIER_MODEL;

srv.close();
console.log(`\nai-classifier-uses-registered-model: ${passed} passed, ${fails.length} failed`);
for (const f of fails) console.error(`  FAIL: ${f}`);
process.exit(fails.length === 0 ? 0 : 1);
