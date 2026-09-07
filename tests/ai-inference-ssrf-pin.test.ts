/**
 * AI inference DNS-rebinding pin.
 *
 * A tenant-configured custom AI endpoint passes a store-time public-DNS check, but
 * the OpenAI/Anthropic SDKs' native fetch re-resolves the hostname at connect —
 * so a name that validated public could rebind to an internal/metadata IP before
 * an inference call dials it. guardedFetch pins the connect to a guardedLookup-
 * validated IP (rejecting a private resolution) while keeping Host/SNI as the
 * hostname, and aiModelProvider routes ONLY tenant-configured non-local custom
 * endpoints through it (the default cloud + local paths keep the SDK's fetch).
 *
 * Behavioral SSRF-decision tests (deterministic, no live server) + source
 * invariants on the wiring. Usage: npx tsx tests/ai-inference-ssrf-pin.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
async function reason(fn: () => Promise<unknown>): Promise<string | null> {
  try { await fn(); return null; } catch (e: any) { return String(e?.message ?? e); }
}
const isSsrfBlock = (m: string | null) => !!m && /ssrf|private|loopback|metadata/i.test(m);

async function main() {
  const { guardedFetch } = await import("../server/lib/ssrfGuard.ts");

  console.log("\n=== guardedFetch blocks private / metadata / rebind targets (fail closed) ===");
  ok(isSsrfBlock(await reason(() => guardedFetch("http://127.0.0.1:9/"))), "loopback literal → SSRF-blocked pre-connect");
  ok(isSsrfBlock(await reason(() => guardedFetch("http://169.254.169.254/latest/meta-data/"))), "cloud metadata IP → blocked");
  ok(isSsrfBlock(await reason(() => guardedFetch("http://10.1.2.3/v1/chat"))), "RFC1918 literal → blocked");
  ok(isSsrfBlock(await reason(() => guardedFetch("http://[::1]:8080/"))), "IPv6 loopback → blocked");
  ok(isSsrfBlock(await reason(() => guardedFetch("http://metadata.google.internal/"))), "metadata hostname → blocked");

  console.log("\n=== non-http schemes / junk are rejected (not treated as fetchable) ===");
  ok(!!(await reason(() => guardedFetch("ftp://example.com/x"))), "ftp scheme → rejected");
  ok(!!(await reason(() => guardedFetch("file:///etc/passwd"))), "file scheme → rejected");
  ok(!!(await reason(() => guardedFetch("not a url"))), "invalid URL → rejected");

  console.log("\n=== a public host is NOT pre-blocked (guardedFetch attempts the connection) ===");
  // TEST-NET-3 (RFC5737) public documentation IP, unroutable here → the call fails
  // with a CONNECTION/abort error, NOT an SSRF block: proving public isn't refused.
  const pub = await reason(() => guardedFetch("http://203.0.113.9:9/v1", { signal: AbortSignal.timeout(1500) } as any));
  ok(pub !== null && !isSsrfBlock(pub), `a public IP is attempted (connect/abort error, not SSRF): ${pub?.slice(0, 40)}`);

  console.log("\n=== the OpenAI SDK v5 actually routes requests through the provided fetch ===");
  // Deterministic integration proof (no network): a spy fetch returns a canned
  // completion; the SDK must invoke it and parse the result — confirming a pinned
  // client really connects through the fetch option (guardedFetch), not the SDK's
  // own re-resolving native fetch.
  const { default: OpenAI } = await import("openai");
  let spyCalled = false;
  const spy = async () => new Response(
    JSON.stringify({ id: "x", object: "chat.completion", created: 0, model: "gpt-4o",
      choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }),
    { status: 200, headers: { "content-type": "application/json" } });
  const spyFetch = async (u: any, i: any) => { spyCalled = true; return spy(); };
  const client = new OpenAI({ apiKey: "sk-test", baseURL: "http://example.invalid/v1", fetch: spyFetch as any, maxRetries: 0 });
  const r = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }], max_tokens: 1 });
  ok(spyCalled === true, "the OpenAI SDK invokes the provided fetch option (pinned clients connect via guardedFetch)");
  ok(r?.choices?.[0]?.message?.content === "ok", "the SDK parses a Response returned by the custom fetch (streaming/Response plumbing is compatible)");

  console.log("\n=== aiModelProvider pins every non-loopback custom endpoint ===");
  const amp = readFileSync(join(__dirname, "..", "server", "aiModelProvider.ts"), "utf8");
  ok(/import\s*\{\s*guardedFetch\s*\}\s*from\s*['"]\.\/lib\/ssrfGuard['"]/.test(amp), "imports guardedFetch");
  // The pin decision must gate on the endpoint being a LOOPBACK LITERAL, NOT on
  // modelType: a local-typed model (ollama/vllm) can hold a public HOSTNAME
  // endpoint (LOCAL_AI_ENDPOINTS=http://gpu-box:port / admin-probed remote), and
  // keying the skip on modelType left that hostname on the SDK's native fetch — an
  // inference-time DNS-rebind SSRF. Only genuine loopback literals stay unpinned.
  ok(/private shouldPinEndpoint\(/.test(amp) &&
     /return !!endpoint && !this\.isLoopbackLiteralEndpoint\(endpoint\) && isAllowedFetchUrl\(endpoint, modelType\)/.test(amp),
    "shouldPinEndpoint: pins any non-loopback custom endpoint (gated on loopback-literal, not modelType, so local-typed remote runtimes are pinned)");
  ok(/private isLoopbackLiteralEndpoint\(/.test(amp) &&
     /h === 'localhost' \|\| \/\^127\\\.\/\.test\(h\) \|\| h === '::1' \|\| h\.startsWith\('::ffff:127\.'\)/.test(amp),
    "isLoopbackLiteralEndpoint recognizes localhost / 127.x / ::1 / ::ffff:127.x");
  // Round three threaded the model's custom headers (defaultHeaders) into the same
  // constructor; the pin decision still selects guardedFetch and nothing else.
  ok(/new OpenAI\(\{\s*apiKey, baseURL,\s*\.\.\.\(headers \? \{ defaultHeaders: headers \} : \{\}\),\s*\.\.\.\(pin \? \{ fetch: guardedFetch as any \} : \{\}\),\s*\}\)/.test(amp),
    "the OpenAI client uses guardedFetch only when pinned");
  ok(/-\$\{pin \? 'pin' : 'std'\}/.test(amp), "the client cache key includes the pin flag (no pinned/unpinned aliasing)");
  // Every OpenAI client-creation site threads the pin decision.
  ok((amp.match(/shouldPinEndpoint\(/g) || []).length >= 4, "all createOpenAIClient sites (+ the definition) thread shouldPinEndpoint");
  // The default Anthropic path (no custom endpoint) is unchanged — no pinning needed.
  ok(/createAnthropicClient\(apiKey: string, headers\?: Record<string, string>\): Anthropic/.test(amp) && !/new Anthropic\(\{[^}]*fetch/.test(amp),
    "the Anthropic default-cloud client is unchanged (not a rebinding surface; no custom fetch)");

  console.log(`\n=== ai-inference-ssrf-pin: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Custom AI endpoints now connect through an IP-pinned fetch — DNS rebinding to internal is blocked.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
