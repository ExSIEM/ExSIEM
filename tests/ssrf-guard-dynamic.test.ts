/**
 * Dynamic (runtime) regression test for the connect-time SSRF guard `safeFetchJson`
 * (server/lib/ssrfGuard.ts) — the primitive every outbound-fetch SSRF fix relies on
 * (webhook/notification delivery, federated search, MISP, cloud pollers, object store,
 * SOAR api_call, AI endpoints).
 *
 * Unlike the source-invariant checks in security-regression.test.ts, this stands up
 * REAL loopback HTTP servers and drives REAL requests, asserting the guard's actual
 * behaviour: it blocks literal private/loopback/metadata targets, refuses to follow
 * 3xx redirects, caps the response body, and — the key DNS-rebinding defence — rejects
 * a genuine PUBLIC hostname that RESOLVES to a private address at connect time
 * (guardedLookup), not just at a pre-flight check.
 *
 * Self-contained: only node builtins + safeFetchJson (no DB). The rebinding assertion
 * uses `localtest.me`/`*.nip.io` (public names that resolve to 127.0.0.1); if that DNS
 * is unavailable in the runner it is skipped, not failed.
 *
 * Run: npx tsx tests/ssrf-guard-dynamic.test.ts
 */
import http from "node:http";
import { lookup as dnsLookup } from "node:dns";
import { safeFetchJson } from "../server/lib/ssrfGuard";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: boolean, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; failures.push(msg); console.log("  ❌", msg); }
};

const listen = (s: http.Server): Promise<number> =>
  new Promise((r) => s.listen(0, "127.0.0.1", () => r((s.address() as any).port)));

async function threwWith(fn: () => Promise<unknown>, re: RegExp): Promise<boolean> {
  try { await fn(); return false; } catch (e: any) { return re.test(String(e?.message ?? e)); }
}

function resolvesToLoopback(host: string): Promise<boolean> {
  return new Promise((r) => dnsLookup(host, (e, addr) => r(!e && (addr === "127.0.0.1" || String(addr).startsWith("127.")))));
}

(async () => {
  // An "internal service" (cloud metadata / internal API) on loopback that returns a secret.
  const hits: string[] = [];
  const internal = http.createServer((req, res) => {
    hits.push(req.url || "");
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"secret":"INTERNAL-CREDENTIAL"}');
  });
  let redirectTo = "";
  const redirector = http.createServer((_req, res) => { res.writeHead(302, { Location: redirectTo }); res.end(); });
  const bigBody = http.createServer((_req, res) => { res.writeHead(200); res.end('{"pad":"' + "A".repeat(2_000_000) + '"}'); });

  const iPort = await listen(internal);
  const rPort = await listen(redirector);
  const bPort = await listen(bigBody);
  redirectTo = `http://127.0.0.1:${iPort}/latest/meta-data/`;

  console.log("\n── safeFetchJson connect-time SSRF guard (dynamic) ──\n");

  // 1. Literal loopback / private / metadata targets are blocked before any connect.
  ok(await threwWith(() => safeFetchJson(`http://127.0.0.1:${iPort}/`), /private|loopback|metadata|SSRF/i),
    "literal 127.0.0.1 is blocked");
  ok(await threwWith(() => safeFetchJson(`http://169.254.169.254/latest/meta-data/`), /private|metadata|SSRF/i),
    "cloud-metadata 169.254.169.254 is blocked");
  ok(await threwWith(() => safeFetchJson(`http://10.0.0.1/`), /private|SSRF/i),
    "RFC1918 10.0.0.1 is blocked");
  ok(hits.length === 0, "no blocked request ever reached the internal service");

  // 2. DNS-rebinding defence: a PUBLIC hostname that RESOLVES to loopback must be
  //    rejected at connect (guardedLookup), even though its literal host looks public.
  const rebindHost = "localtest.me";
  if (await resolvesToLoopback(rebindHost)) {
    hits.length = 0;
    ok(await threwWith(() => safeFetchJson(`http://${rebindHost}:${iPort}/attack`), /resolved to private|private|SSRF/i),
      `rebinding host ${rebindHost}→127.0.0.1 is rejected at connect (guardedLookup)`);
    ok(hits.length === 0, "rebinding request did not reach the internal service");
  } else {
    console.log(`  ⏭  rebinding assertion skipped (${rebindHost} did not resolve to loopback in this runner)`);
  }

  // 3. Redirect refusal: reach the redirector via the operator bypass, then confirm
  //    safeFetchJson does NOT follow the 302 into the internal service.
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  {
    hits.length = 0;
    const resp = await safeFetchJson(`http://127.0.0.1:${rPort}/`);
    const body = resp.text();
    ok(!resp.ok && resp.status === 302 && !/INTERNAL-CREDENTIAL/.test(body) && hits.length === 0,
      "a 302 to an internal target is returned un-followed (no redirect-based SSRF)");
  }

  // 4. Response body is capped.
  ok(await threwWith(() => safeFetchJson(`http://127.0.0.1:${bPort}/`, { maxBytes: 64 * 1024 }), /cap|exceed|body/i),
    "oversized response body is rejected by the maxBytes cap");

  // 5. Proof the guard (not the network) is the blocker: with the bypass ON, the same
  //    loopback target succeeds and returns the body.
  {
    const resp = await safeFetchJson(`http://127.0.0.1:${iPort}/allowed`);
    const j = resp.json() as { secret?: string };
    ok(resp.ok && j?.secret === "INTERNAL-CREDENTIAL",
      "operator bypass reaches loopback (confirms the guard blocked cases 1–2, not the network)");
  }
  delete process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;

  internal.close(); redirector.close(); bigBody.close();

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  safeFetchJson SSRF-guard dynamic tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ All safeFetchJson SSRF-guard runtime invariants hold!");
  process.exit(0);
})().catch((e) => { console.error("FATAL", e); process.exit(1); });
