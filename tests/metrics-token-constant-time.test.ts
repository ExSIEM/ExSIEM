/**
 * The Prometheus /metrics bearer-token gate must use a constant-time compare
 * (server/routes/metrics.ts prometheusMetrics).
 *
 * METRICS_TOKEN gates scrapers on an untrusted network (per the module docstring). The
 * check used a plain `auth !== `Bearer ${token}``, which short-circuits at the first
 * differing byte over the public fixed "Bearer " prefix — a byte-by-byte token-recovery
 * timing side-channel, the one non-constant-time secret compare in a codebase that uses
 * crypto.timingSafeEqual everywhere else (updateService/nodeRegistry/agentMtls/…). Fix:
 * length-guard + timingSafeEqual.
 *
 * Behavioral test drives the real handler; a source invariant pins the constant-time path.
 * Run: npx tsx tests/metrics-token-constant-time.test.ts
 */
process.env.METRICS_ENABLED = "true";
process.env.METRICS_TOKEN = "t0psecret-metrics-token-abcdef";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";

import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function fakeRes() {
  const r: any = { statusCode: 0, body: "", headers: {} };
  r.status = (c: number) => { r.statusCode = c; return r; };
  r.end = () => { r.ended = true; return r; };
  r.send = (b: any) => { r.body = b; r.sent = true; return r; };
  r.setHeader = (k: string, v: string) => { r.headers[k] = v; return r; };
  return r;
}

async function main() {
  const { prometheusMetrics } = await import("../server/routes/metrics");

  // ── behavioral: correct token → 200, wrong/absent → 401 ──
  {
    const res = fakeRes();
    prometheusMetrics({ headers: { authorization: `Bearer ${process.env.METRICS_TOKEN}` } } as any, res);
    ok(res.statusCode === 200 && res.sent, "correct Bearer token → 200 with metrics body");
  }
  {
    const res = fakeRes();
    prometheusMetrics({ headers: { authorization: "Bearer wrong-token-of-diff-len" } } as any, res);
    ok(res.statusCode === 401, "a wrong token → 401");
  }
  {
    const res = fakeRes();
    // same LENGTH as the expected "Bearer <token>", differing in the middle — exercises
    // the timingSafeEqual path (length guard passes, content compare fails).
    const expectedLen = (`Bearer ${process.env.METRICS_TOKEN}`).length;
    const sameLenWrong = "Bearer " + "x".repeat(expectedLen - "Bearer ".length);
    ok(sameLenWrong.length === expectedLen, "same-length wrong header constructed");
    prometheusMetrics({ headers: { authorization: sameLenWrong } } as any, res);
    ok(res.statusCode === 401, "a same-length wrong token → 401 (constant-time path rejects)");
  }
  {
    const res = fakeRes();
    prometheusMetrics({ headers: {} } as any, res);
    ok(res.statusCode === 401, "an absent Authorization header → 401 (no crash on undefined)");
  }

  // ── source invariant (revert-gate): the compare uses timingSafeEqual, not `!==` ──
  {
    const src = readFileSync(join(process.cwd(), "server/routes/metrics.ts"), "utf8");
    ok(/import \{ timingSafeEqual \} from "crypto"/.test(src), "metrics.ts imports timingSafeEqual");
    const fn = src.slice(src.indexOf("export function prometheusMetrics"));
    ok(/timingSafeEqual\(got, expected\)/.test(fn), "the token compare routes through timingSafeEqual");
    ok(/got\.length !== expected\.length/.test(fn), "a length guard precedes timingSafeEqual (avoids a throw on unequal lengths)");
    ok(!/auth !== `Bearer \$\{token\}`/.test(fn), "the old non-constant-time `auth !== `Bearer ${token}`` compare is gone");
  }

  console.log("");
  console.log("  Metrics token constant-time: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - the /metrics bearer gate compares the token in constant time; no byte-by-byte timing recovery.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
