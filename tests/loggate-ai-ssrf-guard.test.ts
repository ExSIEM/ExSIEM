/**
 * The log-gate AI classifier must route its tenant-configured model endpoint through
 * the shared SSRF guard (server/logGate.ts classifyBatchWithAI), not a hand-rolled
 * lexical private-IP list + raw fetch.
 *
 * model.endpoint is tenant-admin config (aiModels table, POST /api/ai-models). The old
 * inline check was lexical-only: it matched a few dotted RFC1918 / 127. / 169.254.
 * prefixes on the hostname string and then called raw fetch(). It missed decimal/hex
 * IP encodings, IPv4-mapped IPv6, cloud-metadata hostnames, CGNAT/Alibaba metadata,
 * and — critically — any DNS name that RESOLVES (or rebinds) to an internal address,
 * because it never resolved the host. So a tenant admin could set
 * endpoint = http://2130706433 (decimal 127.0.0.1) or a public name pointing at
 * 169.254.169.254 and the ingest-time batch would fetch it: blind SSRF to internal /
 * metadata targets. guardedFetch resolves the host and PINS the socket to the checked
 * IP, closing all of these.
 *
 * Pure - no DB. Run: npx tsx tests/loggate-ai-ssrf-guard.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";

import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

// The exact lexical list the old logGate inline check used.
const OLD_PRIVATE_RANGES = [/^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^169\.254\./, /^127\./, /^0\.0\.0\.0$/, /^::1$/, /^localhost$/i];
function oldLexicalBlocks(host: string): boolean {
  const h = host.toLowerCase();
  return OLD_PRIVATE_RANGES.some((p) => p.test(h));
}

async function main() {
  const { isPrivateHost, guardedFetch } = await import("../server/lib/ssrfGuard");

  console.log("=== the old lexical list MISSED these; the shared guard catches them ===");
  const bypassHosts = [
    ["2130706433", "decimal 127.0.0.1"],
    ["0x7f000001", "hex 127.0.0.1"],
    ["metadata.google.internal", "GCP metadata hostname"],
    ["100.100.100.200", "Alibaba metadata / CGNAT"],
    ["::ffff:169.254.169.254", "IPv4-mapped-IPv6 metadata"],
  ];
  for (const [host, label] of bypassHosts) {
    ok(oldLexicalBlocks(host) === false, `old lexical list did NOT block ${host} (${label}) — the gap`);
    ok(isPrivateHost(host) === true, `shared isPrivateHost blocks ${host} (${label})`);
  }
  // Sanity: the guard doesn't over-block a normal public host.
  ok(isPrivateHost("api.openai.com") === false, "a normal public host is not blocked");

  console.log("\n=== guardedFetch rejects the encoded-internal endpoints before connecting ===");
  for (const [host, label] of bypassHosts) {
    // literal IP-encoded hosts are rejected pre-connect; DNS-name metadata hosts too.
    let threw = false;
    try {
      await guardedFetch(`http://${host.includes(":") ? "[" + host + "]" : host}/v1/chat/completions`, { method: "POST" });
    } catch { threw = true; }
    ok(threw, `guardedFetch rejects http://${host} (${label})`);
  }

  console.log("\n=== source invariant: logGate routes the AI endpoint through guardedFetch ===");
  {
    const src = readFileSync(join(process.cwd(), "server/logGate.ts"), "utf8");
    const start = src.indexOf("async function classifyBatchWithAI");
    ok(start > 0, "found classifyBatchWithAI");
    // Take the WHOLE function, not a fixed-size window — a previous 3500-char
    // slice went stale as the function's SSRF commentary grew and the
    // guardedFetch call moved past the cutoff, failing on code that was
    // correct. The function ends where the next top-level section starts.
    let end = src.indexOf("\n// ── Gate stats", start);
    if (end < 0) end = src.indexOf("\nasync function ", start + 1);
    if (end < 0) end = src.length;
    const fn = src.slice(start, end);
    // Semantic assertion: the fetch of the model endpoint goes through
    // guardedFetch, whatever the options form (init object, per-call guard
    // options like { allowPrivateExceptMetadata: … }, or none).
    ok(/await\s+guardedFetch\(\s*endpoint\b/.test(fn),
      "classifyBatchWithAI calls guardedFetch on the model endpoint");
    // Negative: no bare `fetch(` anywhere in the classify path (the lookbehind
    // keeps `guardedFetch(` from matching).
    ok(!/(?<![A-Za-z0-9_$.])fetch\(/.test(fn),
      "no raw `fetch(` to the model endpoint remains in the classify path");
    ok(!/const privateRanges = \[/.test(fn),
      "the old hand-rolled `privateRanges` lexical list is gone");
    ok(/import \{ guardedFetch \} from '\.\/lib\/ssrfGuard'/.test(src),
      "logGate imports guardedFetch from the shared ssrfGuard");
    // The operator-only (not tenant-controllable) local-LLM allowlist is preserved.
    ok(/AI_ALLOWED_LOCAL_HOSTS|OLLAMA_BASE_URL/.test(fn),
      "a self-hosted local LLM stays reachable only via the operator-set allowlist");
    // Fail-safe branch: a guard rejection (or unreachable endpoint) must KEEP
    // the logs, never drop them because the classifier was blocked.
    ok(/ssrf-blocked/.test(fn) && /keep:\s*true/.test(fn),
      "a blocked/unreachable model endpoint fails safe — unknown logs are kept, not dropped");
  }

  console.log("");
  console.log("  logGate AI SSRF guard: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - the log-gate AI classifier resolves + pins its endpoint via guardedFetch; encoded/metadata/rebinding SSRF is blocked.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
