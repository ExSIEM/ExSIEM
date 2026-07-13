/**
 * Rate-limit loopback exemption must not disable throttling behind a same-host proxy.
 *
 * The auth/api limiters exempt a loopback TCP peer so genuinely-local clients (CI,
 * health checks, monitoring hitting 127.0.0.1:PORT directly) aren't throttled. But
 * on a bare-metal install where nginx runs on the SAME host and does
 * `proxy_pass http://127.0.0.1:PORT`, EVERY proxied request also has a loopback
 * peer — so the exemption disabled brute-force / API throttling for all external
 * traffic. A same-host proxy forwards the client in X-Forwarded-For while a direct
 * local client sends neither, so the exemption is now gated on "loopback peer AND
 * no forwarding header". DB-free (pure predicate).
 *
 * Usage: npx tsx tests/rate-limit-loopback-exempt.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const reqLike = (peer: string, headers: Record<string, string | undefined> = {}) =>
  ({ socket: { remoteAddress: peer }, headers } as any);

async function main() {
  const { isLocalRateLimitExempt } = await import("../server/security.ts");

  console.log("\n=== a genuinely-local client (no proxy) is exempt ===");
  ok(isLocalRateLimitExempt(reqLike("127.0.0.1")) === true, "loopback peer, no XFF → exempt (direct local: CI / health check)");
  ok(isLocalRateLimitExempt(reqLike("::1")) === true, "IPv6 loopback ::1, no XFF → exempt");
  ok(isLocalRateLimitExempt(reqLike("::ffff:127.0.0.1")) === true, "IPv4-mapped loopback, no XFF → exempt");

  console.log("\n=== a same-host reverse proxy forwarding an external client is NOT exempt ===");
  ok(isLocalRateLimitExempt(reqLike("127.0.0.1", { "x-forwarded-for": "203.0.113.7" })) === false,
    "loopback peer WITH X-Forwarded-For → NOT exempt (the brute-force bypass is closed)");
  ok(isLocalRateLimitExempt(reqLike("127.0.0.1", { "forwarded": 'for=203.0.113.7' })) === false,
    "loopback peer WITH a Forwarded header → NOT exempt");
  ok(isLocalRateLimitExempt(reqLike("::1", { "x-forwarded-for": "198.51.100.9" })) === false,
    "IPv6 loopback proxy → NOT exempt");

  console.log("\n=== a non-loopback peer is never exempt ===");
  ok(isLocalRateLimitExempt(reqLike("203.0.113.7")) === false, "public peer → not exempt");
  ok(isLocalRateLimitExempt(reqLike("10.0.0.5")) === false, "RFC1918 peer → not exempt");
  ok(isLocalRateLimitExempt(reqLike("172.18.0.4", { "x-forwarded-for": "203.0.113.7" })) === false,
    "Docker container-IP peer (shipped deploy) → not exempt, unaffected by the change");
  ok(isLocalRateLimitExempt(reqLike("")) === false, "missing peer → not exempt (fail closed)");

  console.log("\n=== spoofing X-Forwarded-For can't grant exemption (peer is the real socket) ===");
  ok(isLocalRateLimitExempt(reqLike("203.0.113.7", { "x-forwarded-for": "127.0.0.1" })) === false,
    "a public client sending X-Forwarded-For: 127.0.0.1 is still NOT exempt");

  console.log(`\n=== rate-limit-loopback-exempt: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Brute-force throttling stays on behind a same-host reverse proxy.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
