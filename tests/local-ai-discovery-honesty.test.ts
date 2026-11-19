/** ExSIEM — release regression test. */
/**
 * Discovery must find what is there, and must not claim what is not.
 *
 * Three separate ways `server/localAiDiscovery.ts` misreported reality, all of
 * which end at the same console banner an operator reads:
 *
 *  1. THE BOOT SWEEP ONLY EVER LOOKED AT LOOPBACK. probeKnownPort built
 *     `http://127.0.0.1:${port}` itself, so the startup path (index.ts →
 *     autoDiscoverLocalAi → discoverAllLocalServers) had no host-gateway
 *     candidate at all. In the ordinary deployment — ExSIEM in a container,
 *     Ollama on the host — loopback is the CONTAINER, so a running daemon with
 *     models pulled was found by nothing at boot. The on-demand route had the
 *     right candidate list (ollamaDiscovery.ollamaEndpoints) and the boot path
 *     did not reach it.
 *
 *  2. ANY HTTP SERVER COUNTED AS AN AI SERVER. Probe strategy 3 accepted
 *     `resp.status < 500` — "alive" — and registered whatever answered as an
 *     OpenAI-compatible server exposing a model literally named `default`. Since
 *     ai_models.name is globally unique, the first such row also blocks every
 *     other tenant from registering a real one.
 *
 *  3. A CONFIGURED ENDPOINT THAT FAILED LOOKED EXACTLY LIKE NO ENDPOINT.
 *     probeAnyEndpoint returned null, the null was filtered out, and the caller
 *     logged "No local AI servers detected". An operator who set OLLAMA_BASE_URL
 *     and restarted could not tell whether ExSIEM had read it, tried it and
 *     failed, or never looked.
 *
 * Everything here runs against real HTTP servers on loopback. No daemon, no
 * database, no network.
 *
 * Usage: npx tsx tests/local-ai-discovery-honesty.test.ts
 */
import http from "node:http";
import {
  probeAnyEndpoint, scanEnvEndpoints, scanBasesFor, ollamaModelFacts, SERVER_PROFILES,
} from "../server/localAiDiscovery";
import { ollamaEndpoints } from "../server/ollamaDiscovery";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

function serve(handler: http.RequestListener): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, "127.0.0.1", () => {
      const a = s.address() as any;
      resolve({ url: `http://127.0.0.1:${a.port}`, close: () => new Promise<void>((r) => s.close(() => r())) });
    });
  });
}
const json = (status: number, body: unknown): http.RequestListener => (_q, res) => {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
};

void (async () => {
  // ── 1. The boot sweep must reach a host-gateway Ollama ─────────────────────
  {
    const ollamaProfile = SERVER_PROFILES.find((p) => p.modelType === "ollama")!;
    const bases = scanBasesFor(ollamaProfile, { } as NodeJS.ProcessEnv);
    // Read the truth from ollamaDiscovery rather than pinning a copy of it: the
    // two lists disagreeing is the defect, so they are compared, not duplicated.
    for (const candidate of ollamaEndpoints({} as NodeJS.ProcessEnv)) {
      ok(bases.includes(candidate),
        `the BOOT sweep must probe every candidate the on-demand path probes — ${candidate} is missing from ${JSON.stringify(bases)}`);
    }
    ok(bases.some((b) => b.includes("host.docker.internal") || b.includes("172.17.0.1")),
      `the boot sweep must have a host-gateway candidate: a containerised ExSIEM cannot reach the host's Ollama on 127.0.0.1 — got ${JSON.stringify(bases)}`);

    // OLLAMA_BASE_URL must reach the boot sweep, not only the on-demand route.
    const configured = scanBasesFor(ollamaProfile, { OLLAMA_BASE_URL: "http://gpu-box:11434/v1/" } as any);
    ok(configured[0] === "http://gpu-box:11434",
      `OLLAMA_BASE_URL must be the FIRST thing the boot sweep tries (normalised) — got ${JSON.stringify(configured.slice(0, 2))}`);

    // Non-Ollama profiles stay on loopback: sweeping 13 ports across the host
    // gateway at every boot is a port scan of the operator's network.
    const lmStudio = SERVER_PROFILES.find((p) => p.name === "LM Studio")!;
    ok(scanBasesFor(lmStudio, {} as any).every((b) => b.startsWith("http://127.0.0.1:")),
      "profiles other than Ollama are swept on loopback only");
  }

  // ── 2. Only an inference API counts as an inference server ─────────────────
  {
    const notAi = await serve((_q, res) => { res.writeHead(404, { "Content-Type": "text/html" }); res.end("<html>Not Found</html>"); });
    ok((await probeAnyEndpoint(notAi.url)) === null,
      "a plain web server answering 404 with an HTML page is not an AI server");
    await notAi.close();

    const authWall = await serve(json(401, { error: "unauthorized" }));
    ok((await probeAnyEndpoint(authWall.url)) === null,
      "a 401 auth wall proves an HTTP server, not a chat-completions API");
    await authWall.close();

    const unrelated = await serve(json(200, { status: "ok", service: "exsiem-web" }));
    ok((await probeAnyEndpoint(unrelated.url)) === null,
      "an unrelated 200 JSON health endpoint (ExSIEM's own web port answers like this) is not an AI server");
    await unrelated.close();

    const gone = await serve(json(405, { error: "method not allowed" }));
    ok((await probeAnyEndpoint(gone.url)) === null, "a 405 is a routing miss, not a model");
    await gone.close();
  }

  // ── 3. …and a real one still is ────────────────────────────────────────────
  // The reason strategy 3 exists: llamafile serves /v1/chat/completions without
  // /v1/models. Tightening the evidence must not lose it.
  {
    const llamafile = await serve((req, res) => {
      if (req.url?.includes("/chat/completions")) {
        return json(200, { id: "cmpl-1", model: "LLaMA_CPP", choices: [{ message: { role: "assistant", content: "hi" } }] })(req, res);
      }
      return json(404, { error: "not found" })(req, res);
    });
    const found = await probeAnyEndpoint(llamafile.url);
    ok(found !== null && found.models[0] === "LLaMA_CPP",
      `a server that answers /v1/chat/completions with a completion must be found, named by the model it reports — got ${JSON.stringify(found)}`);
    await llamafile.close();

    // A request-aware API that rejects the probe's CONTENT is also evidence.
    const strict = await serve((req, res) => {
      if (req.url?.includes("/chat/completions")) return json(400, { error: { message: "model 'default' is required" } })(req, res);
      return json(404, {})(req, res);
    });
    ok((await probeAnyEndpoint(strict.url)) !== null,
      "a 400 with a JSON API error about the request body is a request-aware API");
    await strict.close();

    // An OpenAI-compatible inventory is still the first and best strategy.
    const vllm = await serve(json(200, { object: "list", data: [{ id: "Qwen2.5-7B-Instruct" }] }));
    const v = await probeAnyEndpoint(vllm.url);
    ok(v !== null && v.models[0] === "Qwen2.5-7B-Instruct", "an OpenAI /v1/models inventory is read as before");
    await vllm.close();
  }

  // ── 4. An Ollama probe must keep the facts Ollama reported ─────────────────
  {
    const tags = {
      models: [
        { name: "llama3.2:1b", size: 1321098329, details: { parameter_size: "1.2B", quantization_level: "Q8_0" } },
        { name: "nomic-embed-text:latest", size: 274302450, details: { parameter_size: "137M", quantization_level: "F16" } },
      ],
    };
    const facts = ollamaModelFacts(tags);
    ok(facts.length === 2 && facts[0].parameterSize === "1.2B" && facts[0].quantization === "Q8_0",
      `Ollama states parameter_size and quantization_level for every model — they must survive the probe boundary, got ${JSON.stringify(facts[0])}`);

    const daemon = await serve((req, res) => {
      if (req.url === "/api/tags") return json(200, tags)(req, res);
      return json(404, { error: "not found" })(req, res);
    });
    const found = await probeAnyEndpoint(daemon.url);
    ok(found !== null && found.serverType === "Ollama", "an Ollama daemon is recognised by /api/tags");
    ok(found?.modelFacts?.find((f) => f.name === "llama3.2:1b")?.quantization === "Q8_0",
      `probeAnyEndpoint must carry the daemon's own quantisation through — got ${JSON.stringify(found?.modelFacts)}`);
    await daemon.close();
  }

  // ── 5. A configured endpoint that fails must be named, not dropped ─────────
  {
    // Port 1 refuses instantly; nothing here waits on a timeout.
    const scan = await scanEnvEndpoints({
      OLLAMA_BASE_URL: "http://127.0.0.1:1",
      LOCAL_AI_ENDPOINTS: "http://127.0.0.1:2",
    } as any);
    ok(scan.servers.length === 0, "neither dead endpoint is reported as a server");
    ok(scan.failures.length === 2,
      `both CONFIGURED endpoints that failed must be reported — got ${JSON.stringify(scan.failures)}`);
    ok(scan.failures.some((f) => f.url === "http://127.0.0.1:1" && f.setting === "OLLAMA_BASE_URL"),
      "…each named with the setting that configured it, so the operator knows which line to fix");
    ok(scan.failures.some((f) => f.url === "http://127.0.0.1:2" && f.setting === "LOCAL_AI_ENDPOINTS"),
      "…including LOCAL_AI_ENDPOINTS entries");

    // Nothing configured is a different event and must not be reported as failure.
    const none = await scanEnvEndpoints({} as any);
    ok(none.failures.length === 0 && none.servers.length === 0,
      "no configured endpoint is not the same event as a configured endpoint failing");

    // A configured endpoint that WORKS is returned and reported as no failure.
    const live = await serve(json(200, { object: "list", data: [{ id: "phi3:14b" }] }));
    const good = await scanEnvEndpoints({ OLLAMA_BASE_URL: live.url } as any);
    ok(good.servers.length === 1 && good.failures.length === 0,
      `a configured endpoint that answers is registered with no failure recorded — got ${JSON.stringify(good.failures)}`);
    await live.close();
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Local AI discovery honesty: ${passed} passed, ${fails.length} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Discovery looks where the daemon actually is, accepts only an inference API, and names the configured endpoints that failed.");
  process.exit(0);
})();
