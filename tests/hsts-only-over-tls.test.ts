/**
 * HSTS is emitted only on a TLS request (EX-OPS-009).
 *
 * Both header middlewares sent Strict-Transport-Security on EVERY production
 * response — helmet's `hsts` option in security.ts and the hand-rolled block in
 * securityHardening.ts — while the deployment notes said the app "sets it when
 * it sees an https connection". A plain-HTTP probe of the production bundle
 * returned the header. Browsers ignore HSTS over HTTP, so this was not a
 * vulnerability; it was a false signal to an operator diagnosing a proxy.
 *
 * Both paths now go through server/hsts.ts, which requires req.secure — true
 * on a direct TLS listener and, behind the configured trusted proxy, for
 * X-Forwarded-Proto: https. This drives the real middlewares with fake req/res
 * objects under NODE_ENV=production and checks the source so no third emitter
 * can reappear.
 *
 * Run: npx tsx tests/hsts-only-over-tls.test.ts
 */
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

process.env.NODE_ENV = "production";
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "hsts-gate-secret-0123456789abcdef0123456789abcdef";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

function fakeRes() {
  const headers: Record<string, string> = {};
  return {
    headers,
    setHeader(k: string, v: string) { headers[k.toLowerCase()] = v; },
    removeHeader(k: string) { delete headers[k.toLowerCase()]; },
    getHeader(k: string) { return headers[k.toLowerCase()]; },
  } as any;
}

async function main() {
  const { shouldEmitHsts, hstsMiddleware, HSTS_VALUE } = await import("../server/hsts");

  console.log("\n=== the decision itself ===");
  ok(shouldEmitHsts({ secure: false } as any, "production") === false, "production + plain HTTP → no HSTS");
  ok(shouldEmitHsts({ secure: true } as any, "production") === true, "production + TLS → HSTS");
  ok(shouldEmitHsts({ secure: true } as any, "development") === false, "development + TLS → no HSTS (unchanged)");
  ok(shouldEmitHsts({ secure: undefined } as any, "production") === false, "an unknown scheme is treated as plain HTTP, not TLS");

  console.log("\n=== the shared middleware (security.ts, after helmet) ===");
  let res = fakeRes(); let nexted = false;
  hstsMiddleware({ secure: false } as any, res, () => { nexted = true; });
  ok(nexted && res.getHeader("strict-transport-security") === undefined, "plain HTTP: no header, next() still called");
  res = fakeRes();
  hstsMiddleware({ secure: true } as any, res, () => {});
  ok(res.getHeader("strict-transport-security") === HSTS_VALUE, `TLS: header set to "${HSTS_VALUE}"`);
  ok(/^max-age=31536000; includeSubDomains$/.test(HSTS_VALUE), "the value is 1 year + subdomains; preload is NOT implied (it is consent to permanent list inclusion for the whole domain — HSTS_PRELOAD=true opts in)");

  console.log("\n=== the probe-route middleware (securityHardening.securityHeaders) ===");
  const { securityHeaders } = await import("../server/securityHardening");
  res = fakeRes(); nexted = false;
  securityHeaders({ secure: false, path: "/api/health" } as any, res, () => { nexted = true; });
  ok(nexted && res.getHeader("strict-transport-security") === undefined, "plain HTTP /api/health: no HSTS (this is the header the scan saw)");
  ok(res.getHeader("x-content-type-options") === "nosniff", "…while the other security headers are still emitted");
  res = fakeRes();
  securityHeaders({ secure: true, path: "/api/health" } as any, res, () => {});
  ok(res.getHeader("strict-transport-security") === HSTS_VALUE, "TLS /api/health: HSTS emitted");

  console.log("\n=== no third emitter, and helmet's unconditional one is off ===");
  const sec = readFileSync(join(ROOT, "server/security.ts"), "utf8");
  ok(/hsts:\s*false/.test(sec), "security.ts: helmet hsts is disabled (helmet cannot see req.secure)");
  ok(/app\.use\(hstsMiddleware\)/.test(sec), "security.ts: hstsMiddleware is installed in its place");
  const hard = readFileSync(join(ROOT, "server/securityHardening.ts"), "utf8");
  ok(/shouldEmitHsts\(req\)/.test(hard), "securityHardening.ts: gates on shouldEmitHsts(req)");
  const emitters: string[] = [];
  for (const f of readdirSync(join(ROOT, "server"))) {
    if (!f.endsWith(".ts") || f === "hsts.ts") continue;
    const src = readFileSync(join(ROOT, "server", f), "utf8").replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
    const setsIt = /setHeader\(\s*["']Strict-Transport-Security["']/.test(src);
    const viaHelmet = /hsts:\s*\{/.test(src);
    if (viaHelmet || (setsIt && !/shouldEmitHsts\(/.test(src))) emitters.push(f);
  }
  ok(emitters.length === 0, `no server module emits Strict-Transport-Security without going through shouldEmitHsts()${emitters.length ? " — found: " + emitters.join(", ") : ""}`);
  const nginx = readFileSync(join(ROOT, "deploy/nginx.conf"), "utf8");
  ok(/only meaningful over TLS: the app sets it/.test(nginx), "deploy/nginx.conf's description of the app's behaviour is now true");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ HSTS is emitted only over TLS, from one place.");
}
main().catch((e) => { console.error(e); process.exit(1); });
