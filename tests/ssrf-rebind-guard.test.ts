/**
 * SSRF / DNS-rebinding guard on server-side fetches (EDR pollers + integrations).
 *
 * The EDR collectors and outbound integrations validate a tenant-configured URL
 * with isPublicFetchUrlSafe(), but native fetch RE-RESOLVES DNS at connect time,
 * so a hostname that passed the check could rebind to a loopback / RFC1918 /
 * 169.254.169.254 metadata address before the socket connects (TOCTOU) — SSRF
 * into the SIEM host. safeFetchJson closes this: it pins the validated IP into
 * the socket (lookup: guardedLookup — the guard IS the resolver, so the connected
 * IP is the checked IP) and never follows redirects.
 *
 * This pins the behavioural payoff: a REACHABLE local server is refused by the
 * guard (the same URL only succeeds with the explicit on-prem bypass flag), and
 * the response surface the pollers rely on (headers.get / AbortSignal / no-redirect
 * / json / text) works.
 *
 * ssrfGuard is standalone (no DB), so no env bootstrap is needed.
 */
import http from "node:http";
import { safeFetchJson } from "../server/lib/ssrfGuard.ts";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
async function rejects(p: Promise<any>): Promise<boolean> {
  try { await p; return false; } catch { return true; }
}

async function main() {
  // A tiny local server standing in for a hostname that resolves to a private IP.
  const server = http.createServer((req, res) => {
    if (req.url === "/redirect") { res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" }); res.end(); return; }
    if (req.url === "/hang") { /* never responds — exercises the abort/timeout path */ return; }
    res.writeHead(200, { "Content-Type": "application/json", "Retry-After": "30" });
    res.end(JSON.stringify({ hello: "world" }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as any).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    console.log("\n=== the guard refuses private/loopback/metadata targets (SSRF payoff) ===");
    ok(await rejects(safeFetchJson(`${base}/json`)), "a request to a loopback address is refused");
    ok(await rejects(safeFetchJson(`http://localhost:${port}/json`)), "a hostname (localhost) resolving to loopback is refused");
    ok(await rejects(safeFetchJson("http://169.254.169.254/latest/meta-data/")), "the cloud-metadata address is refused");
    ok(await rejects(safeFetchJson("http://[::1]/")), "IPv6 loopback is refused");
    ok(await rejects(safeFetchJson("ftp://example.com/")), "a non-http(s) scheme is refused");

    console.log("\n=== contrast: the guard is what blocks it — the server IS reachable ===");
    // Same URL the guard refused above now succeeds with the on-prem bypass, proving
    // the refusal was the guard actively preventing a real, reachable connection —
    // not the server being down.
    process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
    try {
      const r = await safeFetchJson(`${base}/json`);
      ok(r.ok && r.status === 200, "with the bypass flag the same local URL connects (200)");
      ok(r.json().hello === "world", "json() parses the body");
      ok((await Promise.resolve(r.text())).includes("world"), "text() returns the raw body");

      console.log("\n=== response surface the pollers depend on ===");
      ok(r.headers["retry-after"] === "30", "response headers are exposed, lowercased (Retry-After)");

      // Redirects are never followed — a 3xx to the metadata plane must not be chased.
      const red = await safeFetchJson(`${base}/redirect`);
      ok(!red.ok && red.status === 302, "a redirect is returned as a non-ok 3xx, not followed");
      ok(red.headers["location"] === "http://169.254.169.254/latest/meta-data/", "the redirect target is visible but not fetched");

      // An AbortSignal (as the pollers pass via AbortSignal.timeout) aborts the request.
      ok(await rejects(safeFetchJson(`${base}/hang`, { signal: AbortSignal.timeout(150) })), "an AbortSignal aborts an in-flight request");
    } finally {
      delete process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;
    }

    console.log("\n=== and the guard is back on once the flag is cleared ===");
    ok(await rejects(safeFetchJson(`${base}/json`)), "with the flag cleared the loopback target is refused again");
  } finally {
    server.close();
  }

  console.log(`\n=== ssrf-rebind-guard: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Server-side fetches pin the validated IP and refuse private/redirect targets.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
