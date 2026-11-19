/** ExSIEM — release regression test. */
/**
 * ExSIEM can be TOLD where Ollama is, and the place it guesses actually resolves.
 *
 * WHAT WENT WRONG, on a real operator's box. They had `llama3.2:1b` installed
 * and running. The console said:
 *
 *     No AI model is enabled — the harness cannot serve any request
 *     Every task routes to a model, and this tenant has none enabled.
 *     23 inferences in the last 24h had nowhere to go.
 *
 * Two defects, both in how ExSIEM looks for a local daemon:
 *
 *   1. `server/ollamaDiscovery.ts` probed a hardcoded array of three URLs and
 *      read NO environment variable. `OLLAMA_BASE_URL` is documented in
 *      docs/CONFIGURATION.md and ships commented-out in .env.example, and it
 *      does work — but only for the generic probe in localAiDiscovery.ts. So
 *      the one setting the documentation tells an operator to use was wired to
 *      one of the two code paths, and an Ollama on another host or port was
 *      unreachable with no way to say otherwise.
 *
 *   2. One of those three was `host.docker.internal`, commented "Docker bridge".
 *      That name is a Docker Desktop convenience. On Linux it does not resolve
 *      unless the container is given `extra_hosts: host.docker.internal:host-gateway`,
 *      and no compose file in this repository did that. The candidate that exists
 *      for precisely the common case — ExSIEM in a container, Ollama on the host —
 *      resolved on no Linux server.
 *
 * Neither is visible from a unit test of the probe, because the probe's failure
 * mode is "returns null", which is indistinguishable from "Ollama really is not
 * installed". That is why it reached an operator: every layer above it reported
 * the absence honestly, and the absence was wrong.
 *
 * WHAT THIS PINS. The candidate list is built from the environment, an operator
 * can override it, a value copied out of the models page (which ends in `/v1`)
 * is normalised rather than 404ing, and both shipped compose topologies map the
 * host gateway so the Docker candidate means something on Linux.
 *
 * Run:  npx tsx tests/ollama-discovery-reachable.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";
import { ollamaEndpoints, normalizeOllamaBase } from "../server/ollamaDiscovery";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); }
  else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};
const eq = (name: string, actual: unknown, expected: unknown) =>
  ok(JSON.stringify(actual) === JSON.stringify(expected), `${name} — got ${JSON.stringify(actual)}`);

// ── 1. The operator can say where Ollama is ──────────────────────────────────
console.log("\n1. OLLAMA_BASE_URL is honoured by the Ollama path, not only the generic one");
{
  const withEnv = ollamaEndpoints({ OLLAMA_BASE_URL: "http://192.168.1.50:11434" } as any);
  ok(withEnv[0] === "http://192.168.1.50:11434",
    `a configured address is probed FIRST, ahead of the guesses (${withEnv[0]})`);
  ok(withEnv.length > 1, "…and the defaults still follow it, so a wrong value is not a lockout");

  const bare = ollamaEndpoints({} as any);
  ok(!bare.some((u) => /192\.168/.test(u)), "with nothing configured the list is the defaults alone");
  ok(bare.includes("http://localhost:11434") && bare.includes("http://127.0.0.1:11434"),
    "…which still include both loopback spellings");

  // Read per call, not frozen at import: an operator edits .env and restarts,
  // and a test must be able to set it.
  const a = ollamaEndpoints({ OLLAMA_BASE_URL: "http://a:11434" } as any);
  const b = ollamaEndpoints({ OLLAMA_BASE_URL: "http://b:11434" } as any);
  ok(a[0] !== b[0], "the list is built per call, so it reflects the environment as it is now");

  // A blank or whitespace value is not an address.
  eq("an empty setting contributes no candidate", ollamaEndpoints({ OLLAMA_BASE_URL: "   " } as any)[0], "http://localhost:11434");
}

// ── 2. A value copied out of the console is not a 404 ────────────────────────
console.log("\n2. the /v1 suffix an operator will paste is normalised");
{
  // ai_models.endpoint stores the OpenAI-compatible base ending in /v1, and the
  // models page shows it. This probe appends Ollama's NATIVE /api/tags, so an
  // unnormalised /v1 asks for /v1/api/tags and 404s — and the operator is told
  // Ollama is not installed, which is the exact wrong answer.
  eq("a /v1 suffix is stripped", normalizeOllamaBase("http://host:11434/v1"), "http://host:11434");
  eq("…including with a trailing slash", normalizeOllamaBase("http://host:11434/v1/"), "http://host:11434");
  eq("a plain trailing slash goes too", normalizeOllamaBase("http://host:11434/"), "http://host:11434");
  eq("surrounding whitespace goes", normalizeOllamaBase("  http://host:11434  "), "http://host:11434");
  eq("an address that needs nothing is untouched", normalizeOllamaBase("http://host:11434"), "http://host:11434");
  // A path that merely CONTAINS v1 is not the suffix.
  eq("a host called v1 is not a suffix", normalizeOllamaBase("http://v1:11434"), "http://v1:11434");
  eq("the configured value is normalised on the way into the list",
    ollamaEndpoints({ OLLAMA_BASE_URL: "http://host:11434/v1/" } as any)[0], "http://host:11434");
}

// ── 3. The Docker candidate resolves on Linux ────────────────────────────────
console.log("\n3. the shipped compose topologies map the host gateway");
{
  const defaults = ollamaEndpoints({} as any);
  ok(defaults.includes("http://host.docker.internal:11434"),
    "host.docker.internal is still a candidate — it is the Docker Desktop answer");
  ok(defaults.some((u) => /172\.17\.0\.1/.test(u)),
    "…and so is the docker0 gateway, for a container started by hand with no extra_hosts");

  for (const file of ["docker-compose.yml", "deploy/docker-compose.yml"]) {
    const doc: any = loadYaml(readFileSync(join(ROOT, file), "utf8"));
    const app = doc?.services?.exsiem;
    ok(!!app, `${file}: has an exsiem service`);
    const hosts: string[] = ([] as string[]).concat(app?.extra_hosts ?? []);
    ok(hosts.some((h) => /^host\.docker\.internal[:=]host-gateway$/.test(String(h).trim())),
      `${file}: maps host.docker.internal to host-gateway, so the candidate resolves on Linux (${JSON.stringify(hosts)})`);
  }
}

// ── 4. The refusal names the way out ─────────────────────────────────────────
console.log("\n4. 'not detected' tells the operator what to do about it");
{
  const src = readFileSync(join(ROOT, "server/ollamaDiscovery.ts"), "utf8");
  const notFound = /message:\s*"Ollama not detected[^"]*"/.exec(src)?.[0] ?? "";
  ok(/OLLAMA_BASE_URL/.test(notFound),
    "the not-detected message names OLLAMA_BASE_URL — the whole defect was a documented setting this path ignored");
  ok(/container/i.test(notFound),
    "…and names the container case, which is the one where every default candidate is wrong");
  ok(/endpoints_checked:\s*ollamaEndpoints\(\)/.test(src),
    "the response reports the list it ACTUALLY probed, not a constant that no longer describes it");
  ok(!/const OLLAMA_ENDPOINTS\s*=/.test(src),
    "the hardcoded array is gone, so there is one source of the candidate list");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ollama discovery reachable: ${passed} passed, ${failed} failed`);
if (failed) { console.log("Failures:\n  - " + fails.join("\n  - ")); process.exit(1); }
