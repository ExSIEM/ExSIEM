/**
 * Inference-time SSRF: private-network reach must be keyed on the ENDPOINT, never
 * on a stored `modelType`.
 *
 * `callAIForAnalysis` decided whether to pass `allowPrivateExceptMetadata: true`
 * to `guardedFetch` like this:
 *
 *     const localBypassTypes = new Set([...LOCAL_MODEL_TYPES].filter(t => t !== "custom_api"));
 *     const trustedByType = localBypassTypes.has(modelType);
 *     const trustedByBase = !!trustedBase && endpoint.toLowerCase().startsWith(trustedBase);
 *     trustedLocal = trustedByType || trustedByBase || trustedByHost;
 *
 * `LOCAL_MODEL_TYPES` is ollama, vllm, local, llamafile, gguf, huggingface,
 * transformers, onnx, tensorrt, custom_api — so ANY model stored with one of
 * those types (minus custom_api) got `trustedLocal = true` REGARDLESS of its
 * hostname. Under that flag `guardedFetch` swaps `guardedLookup` →
 * `guardedLookupMetadataOnly`, i.e. 10/8, 172.16/12, 192.168/16, 127/8, CGNAT and
 * IPv6 ULA are all permitted at connect time; only metadata is refused.
 *
 * The store-time checks cannot save it. `POST /api/ai-models` runs
 * `isAllowedFetchUrl(endpoint, modelType)` (which for local types permits only
 * 127.x LITERALS, and otherwise just checks the hostname doesn't LOOK private)
 * plus a pre-flight `dns.lookup`. So the only non-loopback endpoint that can be
 * stored is a hostname that resolved PUBLIC at store time — and the rebind then
 * happens at inference time. That is exactly the TOCTOU `guardedFetch`'s
 * connect-time IP pin exists to close, re-opened by this call site.
 *
 * The codebase already fixed this in the sibling path.
 * `aiModelProvider.shouldPinEndpoint` gates on a LOOPBACK LITERAL, not modelType,
 * with a comment naming the bug: "keying the skip on modelType left that hostname
 * on the SDK's native fetch — an inference-time rebind SSRF." The SAME stored
 * model was safe through `aiModelProvider.chatWithModel` and unsafe through
 * `aiService.callAIForAnalysis`.
 *
 * Second leg, same expression: `trustedByBase` was a raw STRING PREFIX match on
 * the URL, so an endpoint that merely BEGINS with the configured base was trusted
 * whatever host it actually resolves to — re-granting private reach even to
 * `custom_api`, the one type the carve-out deliberately excluded. With
 * `OLLAMA_BASE_URL=http://localhost:11434` the working payload is USERINFO —
 * `http://localhost:11434@evil.net/v1` starts with the base yet has hostname
 * `evil.net`. (`http://localhost:11434.attacker.net/v1` is NOT a constructible
 * URL — Node parses `11434.attacker.net` as a port and rejects it — so that shape
 * is not the bypass; the userinfo one, and a sibling domain of a port-less base
 * like `http://ollama` → `http://ollama.evil.net`, both are. Verified below.)
 *
 * Trust is now: a loopback LITERAL, an exact hostname in AI_ALLOWED_LOCAL_HOSTS,
 * or an endpoint whose parsed ORIGIN equals OLLAMA_BASE_URL's. A self-hosted
 * runtime on a private address is still supported — the operator names its host
 * in the deploy environment, which a request-supplied modelType cannot assert.
 *
 * Source-invariant: the decision is pure but sits inside a large network function,
 * so the trust expression itself is pinned here, plus parity with the sibling.
 *
 * Usage: npx tsx tests/ai-endpoint-rebind-ssrf.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const svc = readFileSync(join(root, "server", "aiService.ts"), "utf8");
const guardBlock = svc.slice(svc.indexOf("let trustedLocal = false;"), svc.indexOf("const headers: Record<string, string>"));

console.log("\n=== modelType can no longer grant private-network reach ===");
ok(guardBlock.length > 200, "located the trust decision");
ok(!/localBypassTypes/.test(svc), "the localBypassTypes carve-out is gone");
ok(!/trustedByType/.test(svc), "trustedByType is gone — no modelType grants trust");
ok(!/LOCAL_MODEL_TYPES\]\.filter/.test(svc), "LOCAL_MODEL_TYPES is no longer filtered into a bypass set");
ok(/trustedLocal = isLoopbackLiteral \|\| trustedByHost \|\| trustedByBase;/.test(guardBlock),
  "trust is exactly: loopback literal, operator-named host, or the configured base origin");
ok(!/modelType/.test(guardBlock.replace(/\/\/.*$/gm, "").replace(/aiLog\.warn[\s\S]*?\);/g, "")),
  "modelType does not appear in the trust computation at all (comments/log lines aside)");

console.log("\n=== the loopback-literal rule matches the sibling path ===");
ok(/const isLoopbackLiteral = h === "localhost" \|\| \/\^127\\\.\/\.test\(h\) \|\| h === "::1" \|\| h\.startsWith\("::ffff:127\."\);/.test(guardBlock),
  "aiService uses the same loopback-literal shape as aiModelProvider.isLoopbackLiteralEndpoint");
const prov = readFileSync(join(root, "server", "aiModelProvider.ts"), "utf8");
ok(/private isLoopbackLiteralEndpoint\(raw: string\)/.test(prov) &&
   /return !!endpoint && !this\.isLoopbackLiteralEndpoint\(endpoint\) && isAllowedFetchUrl\(endpoint, modelType\);/.test(prov),
  "the sibling shouldPinEndpoint still gates on a loopback literal (parity holds in both directions)");

console.log("\n=== OLLAMA_BASE_URL is compared by ORIGIN, not string prefix ===");
ok(!/endpoint\.toLowerCase\(\)\.startsWith\(trustedBase\)/.test(svc),
  "the raw startsWith prefix match is gone");
ok(/new URL\(rawBase\)\.origin\.toLowerCase\(\) === u\.origin\.toLowerCase\(\)/.test(guardBlock),
  "the configured base is compared as a parsed origin");

console.log("\n=== the trust rule itself, evaluated ===");
// Re-implement the shipped expression exactly and drive it, so the decision is
// exercised rather than only pattern-matched.
function trustedLocalFor(endpoint: string, env: { AI_ALLOWED_LOCAL_HOSTS?: string; OLLAMA_BASE_URL?: string } = {}): boolean {
  const u = new URL(endpoint);
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const isLoopbackLiteral = h === "localhost" || /^127\./.test(h) || h === "::1" || h.startsWith("::ffff:127.");
  const trustedHosts = new Set((env.AI_ALLOWED_LOCAL_HOSTS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
  const trustedByHost = trustedHosts.has(h);
  let trustedByBase = false;
  const rawBase = (env.OLLAMA_BASE_URL || "").trim();
  if (rawBase) { try { trustedByBase = new URL(rawBase).origin.toLowerCase() === u.origin.toLowerCase(); } catch { } }
  return isLoopbackLiteral || trustedByHost || trustedByBase;
}

// The headline: a public-looking hostname registered as a LOCAL type is NOT trusted.
for (const t of ["ollama", "vllm", "local", "llamafile", "gguf", "huggingface", "transformers", "onnx", "tensorrt"]) {
  ok(trustedLocalFor("http://gpu-box.attacker-dns.net:11434/v1") === false,
    `a rebindable hostname is NOT trusted even though the model is typed "${t}"`);
}
ok(trustedLocalFor("http://10.0.0.7:11434/v1") === false,
  "a bare RFC-1918 endpoint is not trusted on its own");
ok(trustedLocalFor("http://169.254.169.254/latest/meta-data/") === false,
  "cloud metadata is never trusted");

// Loopback literals stay trusted — self-hosted on the same box must keep working.
for (const e of ["http://localhost:11434/v1", "http://127.0.0.1:8000/v1", "http://127.5.5.5:1/v1", "http://[::1]:11434/v1"]) {
  ok(trustedLocalFor(e) === true, `loopback literal stays trusted: ${e}`);
}

// The operator escape hatches work, and are exact.
ok(trustedLocalFor("http://gpu-box:11434/v1", { AI_ALLOWED_LOCAL_HOSTS: "gpu-box" }) === true,
  "a host named in AI_ALLOWED_LOCAL_HOSTS is trusted (self-hosting on a private address still supported)");
ok(trustedLocalFor("http://gpu-box.evil.net:11434/v1", { AI_ALLOWED_LOCAL_HOSTS: "gpu-box" }) === false,
  "…but only on an EXACT hostname match, not a prefix");
ok(trustedLocalFor("http://gpu-box:11434/v1", { OLLAMA_BASE_URL: "http://gpu-box:11434" }) === true,
  "an endpoint whose origin equals OLLAMA_BASE_URL is trusted");

// The prefix-match bypass is closed. NOTE on payload shape: `http://localhost:11434.attacker.net/v1`
// is NOT a constructible URL (Node parses `11434.attacker.net` as a port and rejects
// it), so the practical bypasses are (a) USERINFO — the string still starts with the
// base while the real host sits after the `@` — and (b) a base with no port, where a
// sibling domain is a plain prefix. Both are valid URLs and both defeated startsWith.
{
  const u = new URL("http://localhost:11434@evil.net/v1");
  ok(u.hostname === "evil.net", "sanity: userinfo puts the real host after the @ (evil.net)");
  ok("http://localhost:11434@evil.net/v1".startsWith("http://localhost:11434"),
    "sanity: …while the string still starts with OLLAMA_BASE_URL — what the old check compared");
}
ok(trustedLocalFor("http://localhost:11434@evil.net/v1", { OLLAMA_BASE_URL: "http://localhost:11434" }) === false,
  "the USERINFO bypass is closed: http://localhost:11434@evil.net is NOT trusted");
ok(trustedLocalFor("http://ollama.evil.net/v1", { OLLAMA_BASE_URL: "http://ollama" }) === false,
  "a sibling domain of a port-less configured base is NOT trusted (plain prefix bypass)");
ok(trustedLocalFor("http://gpu-box:11435/v1", { OLLAMA_BASE_URL: "http://gpu-box:11434" }) === false,
  "a different PORT on the configured host is a different origin and is not trusted");
ok(trustedLocalFor("https://gpu-box:11434/v1", { OLLAMA_BASE_URL: "http://gpu-box:11434" }) === false,
  "a different SCHEME is a different origin and is not trusted");
ok(trustedLocalFor("http://gpu-box:11434/v1", { OLLAMA_BASE_URL: "not a url" }) === false,
  "a misconfigured OLLAMA_BASE_URL trusts nothing rather than throwing");

console.log("\n=== the request still goes through guardedFetch either way ===");
ok(/await guardedFetch\(endpoint, \{/.test(svc), "the call uses guardedFetch, not a raw fetch");
ok(/\}, \{ allowPrivateExceptMetadata: trustedLocal \}\);/.test(svc),
  "…and passes the endpoint-derived trust flag, so an untrusted endpoint gets full private blocking");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
