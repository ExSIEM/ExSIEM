/**
 * The integration "test connection" route must fetch through the SSRF-pinned guard,
 * not raw global fetch — closing a DNS-rebinding TOCTOU (server/routes/productionSiem.ts).
 *
 * The route validates a tenant-supplied endpoint URL with a one-shot pre-flight DNS
 * check (isAllowedCloudApiUrl) and then issued the actual request with Node's GLOBAL
 * fetch, which re-resolves the host at connect time. A low-TTL name could answer the
 * pre-check with a public IP and rebind to 169.254.169.254 / 10.x / 127.0.0.1 for the
 * real request — a blind SSRF returning an internal reachability/status oracle. The
 * fix routes the request through guardedFetch, whose resolver IS the socket's own
 * lookup, so the connected IP is the checked IP (internal/metadata refused) and no 3xx
 * is followed to an internal host.
 *
 * (1) source-invariant: the test-connection block uses guardedFetch and no raw
 *     fetch(testUrl ...); (2) behavioral: guardedFetch refuses exactly the internal
 *     targets a rebind would land on, while an ordinary public literal is allowed to
 *     attempt (not blocked by the guard).
 * Run: npx tsx tests/ssrf-test-connection-rebind.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

async function main() {
  // ── (1) Source-invariant: the route uses the pinned guard, not raw fetch ─────
  const src = strip(read("server/routes/productionSiem.ts"));
  ok(/guardedFetch\(\s*testUrl\s*,/.test(src), "test-connection route calls guardedFetch(testUrl, …)");
  ok(!/[^.\w]fetch\(\s*testUrl\b/.test(src), "test-connection route no longer calls raw fetch(testUrl …) (the rebindable path)");
  ok(/import\s*\{[^}]*guardedFetch[^}]*\}\s*from\s*["'][^"']*ssrfGuard["']/.test(read("server/routes/productionSiem.ts")),
    "guardedFetch is imported from ssrfGuard");

  // ── (2) Behavioral: the guard refuses the internal targets a rebind resolves to ─
  const { guardedFetch } = await import("../server/lib/ssrfGuard");
  const internal = [
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/", // cloud metadata
    "http://127.0.0.1:9/",     // loopback v4
    "http://[::1]:9/",         // loopback v6
    "http://10.0.0.5/",        // RFC1918
    "http://192.168.1.1/",     // RFC1918
    "http://[::ffff:169.254.169.254]/", // IPv4-mapped IPv6 metadata
  ];
  for (const u of internal) {
    let blocked = false;
    try { await guardedFetch(u, { method: "HEAD", signal: AbortSignal.timeout(2000) }); }
    catch (e: any) { blocked = /SSRF blocked|private|loopback|metadata/i.test(String(e?.message ?? e)); }
    ok(blocked, `guardedFetch refuses the internal rebind target ${u}`);
  }

  // Control: a public literal is NOT rejected by the guard itself (it may fail to
  // connect in a sandbox, but the rejection must NOT be an SSRF block).
  let ssrfBlockedPublic = false;
  try { await guardedFetch("http://93.184.216.34/", { method: "HEAD", signal: AbortSignal.timeout(2000) }); }
  catch (e: any) { ssrfBlockedPublic = /SSRF blocked/i.test(String(e?.message ?? e)); }
  ok(!ssrfBlockedPublic, "a public IP literal is not SSRF-blocked by the guard (only internal targets are)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  SSRF test-connection rebind guard: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ The test-connection route fetches through the IP-pinned guard — a rebind to metadata/internal is refused at connect time.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
