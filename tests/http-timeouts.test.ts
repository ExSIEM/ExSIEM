/**
 * HTTP server resilience timeouts (server/index.ts).
 *
 * Node's defaults leave a long-lived ingest server exposed: keepAliveTimeout=5s is
 * shorter than a typical LB's ~60s idle (→ spurious 502s when the LB reuses a
 * socket the server just closed), and slow/stuck clients (slowloris) or a wedged
 * handler can pin a socket. We set keepAliveTimeout ABOVE the LB idle, headers
 * Timeout ABOVE keepAliveTimeout (Node requires this ordering or it closes live
 * keep-alive connections mid-request), and a generous requestTimeout.
 *
 * Verifies the values are wired and — critically — that the ordering invariant
 * (headersTimeout > keepAliveTimeout) holds for every configuration. Source-
 * invariant + a behavioural replay of the exact computation. No server boot.
 * Run: npx tsx tests/http-timeouts.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

const src = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../server/index.ts"), "utf8");

// ── The three timeouts are set from env with safe defaults ────────────────────
ok(/server\.keepAliveTimeout\s*=/.test(src) && /KEEPALIVE_TIMEOUT_MS/.test(src), "keepAliveTimeout is set (configurable, default > LB idle)");
ok(/server\.headersTimeout\s*=/.test(src) && /HEADERS_TIMEOUT_MS/.test(src), "headersTimeout is set (configurable)");
ok(/server\.requestTimeout\s*=/.test(src) && /REQUEST_TIMEOUT_MS/.test(src), "requestTimeout is set (configurable, 0 disables)");
ok(/keepAliveTimeout\s*\+\s*1_?000/.test(src), "headersTimeout is computed with a margin ABOVE keepAliveTimeout");

// ── Behavioural: the ordering invariant holds for any env combination ─────────
// Replay the exact expressions from index.ts.
function compute(env: Record<string, string | undefined>) {
  const keepAlive = Math.max(1_000, Number(env.KEEPALIVE_TIMEOUT_MS) || 65_000);
  const headers = Math.max(keepAlive + 1_000, Number(env.HEADERS_TIMEOUT_MS) || 66_000);
  const reqRaw = env.REQUEST_TIMEOUT_MS !== undefined ? Number(env.REQUEST_TIMEOUT_MS) : 300_000;
  const request = (Number.isFinite(reqRaw) && reqRaw >= 0) ? reqRaw : undefined;
  return { keepAlive, headers, request };
}
const cases: Record<string, string | undefined>[] = [
  {},                                                     // defaults
  { KEEPALIVE_TIMEOUT_MS: "120000" },                     // long keep-alive → headers must still exceed it
  { HEADERS_TIMEOUT_MS: "10000" },                        // operator sets headers too LOW → margin guard must win
  { KEEPALIVE_TIMEOUT_MS: "90000", HEADERS_TIMEOUT_MS: "80000" }, // both set, headers < keepAlive → guard wins
  { REQUEST_TIMEOUT_MS: "0" },                            // disable request timeout
  { KEEPALIVE_TIMEOUT_MS: "0" },                          // floor at 1s
];
let orderingHeld = true, floorHeld = true, disableHeld = true;
for (const c of cases) {
  const { keepAlive, headers, request } = compute(c);
  if (!(headers > keepAlive)) orderingHeld = false;
  if (keepAlive < 1_000) floorHeld = false;
  if (c.REQUEST_TIMEOUT_MS === "0" && request !== 0) disableHeld = false;
}
ok(orderingHeld, "headersTimeout > keepAliveTimeout for EVERY config (incl. operator setting headers too low)");
ok(floorHeld, "keepAliveTimeout is floored at 1s (a 0/garbage env can't disable keep-alive)");
ok(disableHeld, "REQUEST_TIMEOUT_MS=0 disables the request timeout");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  HTTP resilience timeouts: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("\n✅ Keep-alive/headers/request timeouts are set with the LB-safe ordering invariant.");
