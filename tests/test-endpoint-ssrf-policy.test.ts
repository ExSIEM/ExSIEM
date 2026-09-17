/**
 * "Test connection" endpoints are outbound requests made on the caller's behalf
 * and must obey the same host policy as every other integration.
 *
 * 1. POST /api/storage/test handed a tenant-supplied customEndpoint to the AWS
 *    SDK with NO check — the four sibling routes that persist/test it did — and
 *    echoed the SDK error, HTTP status and code, so an admin could map internal
 *    services one host:port at a time (169.254.169.254 included). The file-wide
 *    ">= 4 guards" gate stayed green: the vacuous-gate failure mode CLAUDE.md
 *    describes.
 * 2. POST /api/ldap/test opened a raw TCP connection (and a cleartext bind) to
 *    any host:port and returned the socket error verbatim: an authenticated
 *    internal port scanner. It now applies isPublicFetchUrlSafe's host policy
 *    (private/loopback refused unless EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS,
 *    metadata never) and returns fixed strings.
 * 3. The cluster transport's plaintext branch used redirect-following fetch,
 *    which forwards x-cluster-key across a cross-origin 3xx.
 *
 * Run: npx tsx tests/test-endpoint-ssrf-policy.test.ts
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { readRouteSource } from "./_route-source";

process.env.NODE_ENV ??= "test";
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "ssrf-gate-secret-0123456789abcdef0123456789abcdef";
delete process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;
delete process.env.WEBHOOK_ALLOW_PRIVATE;

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

async function timed<T>(fn: () => Promise<T>): Promise<[T, number]> { const t = Date.now(); const r = await fn(); return [r, Date.now() - t]; }

async function main() {
  console.log("\n=== /api/ldap/test host policy (driving the real function) ===");
  const ldap = await import("../server/ldapSync");
  const base = { baseDn: "dc=x", bindDn: "cn=x", bindPassword: "x", userFilter: "(objectClass=user)", tenantId: "t1" } as any;
  for (const [host, port, why] of [["127.0.0.1", 6379, "loopback"], ["10.0.0.5", 389, "RFC1918"], ["169.254.169.254", 80, "cloud metadata"], ["localhost", 5432, "localhost"], ["0x7f000001", 22, "hex-encoded loopback"]] as const) {
    const [r, ms] = await timed(() => ldap.testLdapConnection({ ...base, host, port }));
    ok(!r.success && /private, loopback and metadata targets are refused/.test(r.message) && ms < 1500,
      `${host}:${port} (${why}) is refused by policy in ${ms}ms — no socket was opened`);
    ok(!/ECONN|ETIMEDOUT|refused by|EHOSTUNREACH/.test(r.message) || /targets are refused/.test(r.message), "…and the reply carries no socket-level detail");
  }
  ok(!(await ldap.ldapTargetAllowed("10.0.0.5", 70000)) && !(await ldap.ldapTargetAllowed("", 389)), "an out-of-range port or empty host is refused");
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  ok(await ldap.ldapTargetAllowed("10.0.0.5", 389), "with the operator opt-in, a private LDAP server is allowed (same knob as HTTP integrations)");
  ok(!(await ldap.ldapTargetAllowed("169.254.169.254", 80)), "…but the metadata service is refused even then");
  {
    // A closed loopback port under the opt-in: the connection fails, and the
    // caller gets the FIXED string, not the ECONNREFUSED text.
    const [r, ms] = await timed(() => ldap.testLdapConnection({ ...base, host: "127.0.0.1", port: 1 }));
    // ldapjs surfaces a refused connect either on the 'error' event or as the
    // bind callback's error, depending on timing; both are fixed strings now.
    ok(!r.success && ["Connection failed (see server log)", "Bind failed: check the bind DN and password"].includes(r.message) && !/ECONN|refused|ETIMEDOUT|EHOSTUNREACH/.test(r.message) && ms < 6000,
      `a real connection failure returns a fixed message with no socket detail (${r.message}, ${ms}ms)`);
  }
  delete process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;
  const ls = read("server/ldapSync.ts");
  ok(!/Connection failed: \$\{err\.message\}/.test(ls) && !/Bind failed: \$\{err\.message\}/.test(ls), "ldapSync no longer echoes err.message to the caller");

  console.log("\n=== /api/storage/test validates customEndpoint like its siblings ===");
  const rt = readRouteSource();
  const i = rt.indexOf('app.post("/api/storage/test"');
  const block = rt.slice(i, rt.indexOf("\n  app.", i + 10));
  ok(i > 0 && /customEndpoint && !\(await isPublicFetchUrlSafe\(customEndpoint\)\)/.test(block), "the storage test route refuses a private/loopback/metadata customEndpoint before probeObjectStore");
  ok(block.indexOf("isPublicFetchUrlSafe(customEndpoint)") < block.indexOf("probeObjectStore("), "…and the check runs BEFORE the SDK connects");

  console.log("\n=== cluster plaintext transport never follows a redirect ===");
  const ct = read("server/lib/clusterTls.ts");
  ok(/fetch\(url as any, \{ \.\.\.\(options as any\), redirect: "error" \}\)/.test(ct), 'clusterTls plaintext branch passes redirect: "error"');
  ok(!/return \(await fetch\(url as any, options\)\)/.test(ct), "…and the redirect-following call is gone");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ test-connection endpoints obey the outbound host policy and leak no probe detail.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
