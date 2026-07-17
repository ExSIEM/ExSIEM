/**
 * Object-store SSRF guard (cold-tier deferred item, now fixed).
 *
 * The S3/MinIO object I/O (readFromS3Bucket / writeToS3Bucket / deleteFromS3Bucket in
 * logStorageService.ts) used global fetch() — which re-resolves DNS at connect time
 * and follows redirects — so an admin-configured customEndpoint validated once as
 * public could later DNS-rebind (or 302-redirect) to the cloud metadata IP
 * (169.254.169.254) and leak instance IAM credentials. It could NOT simply switch to
 * the strict guardedFetch, which blocks ALL private hosts and would break legitimate
 * on-prem MinIO (default localhost:9000) and private-LAN S3.
 *
 * Fix: a new `isMetadataHost` classifier + guardedFetch({allowPrivateExceptMetadata})
 * that pins the connection and blocks ONLY cloud metadata / link-local, while
 * permitting operator-configured private/loopback endpoints. The three S3 calls now
 * use it.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const guard: any = await import("../server/lib/ssrfGuard.ts");
const { isMetadataHost, isPrivateHost, guardedFetch } = guard;

console.log("\n=== isMetadataHost blocks cloud metadata / link-local ONLY ===");
{
  for (const h of ["169.254.169.254", "169.254.0.1", "metadata.google.internal", "metadata", "100.100.100.200", "fe80::1", "fd00:ec2::254", "::ffff:169.254.169.254"]) {
    ok(isMetadataHost(h) === true, `blocks metadata/link-local: ${h}`);
  }
}

console.log("\n=== isMetadataHost PERMITS legitimate on-prem / public object stores ===");
{
  for (const h of ["127.0.0.1", "localhost", "10.0.0.5", "192.168.1.10", "172.16.0.3", "fd12:3456::1", "8.8.8.8", "s3.amazonaws.com", "minio.corp.local", "203.0.113.9"]) {
    ok(isMetadataHost(h) === false, `permits (not metadata): ${h}`);
  }
  // And these ARE private (strict guard blocks them) — proving the two classifiers differ.
  ok(isPrivateHost("127.0.0.1") === true && isMetadataHost("127.0.0.1") === false, "loopback: private (strict) but not metadata (object-store)");
  ok(isPrivateHost("10.0.0.5") === true && isMetadataHost("10.0.0.5") === false, "RFC1918: private (strict) but not metadata (object-store)");
}

console.log("\n=== guardedFetch literal-host guard ===");
{
  const reason = async (p: Promise<any>) => { try { await p; return "resolved"; } catch (e: any) { return String(e?.message ?? e); } };
  // Strict (default) blocks a private literal.
  ok((await reason(guardedFetch("http://127.0.0.1:9/"))).includes("SSRF blocked"), "strict guardedFetch blocks a loopback literal");
  // Metadata-only STILL blocks a metadata literal.
  ok((await reason(guardedFetch("http://169.254.169.254/latest/meta-data/", {}, { allowPrivateExceptMetadata: true }))).includes("SSRF blocked"),
    "object-store guardedFetch blocks the metadata literal (169.254.169.254)");
  ok((await reason(guardedFetch("http://metadata.google.internal/", {}, { allowPrivateExceptMetadata: true }))).includes("SSRF blocked"),
    "object-store guardedFetch blocks metadata.google.internal");
  // Metadata-only does NOT reject a private literal on SSRF grounds (on-prem MinIO):
  // the request proceeds to connect and fails with a NETWORK error, not "SSRF blocked".
  const privResult = await reason(guardedFetch("http://127.0.0.1:9/", {}, { allowPrivateExceptMetadata: true }));
  ok(privResult !== "resolved" && !privResult.includes("SSRF blocked"),
    `object-store guardedFetch permits a loopback endpoint (connect error, not SSRF-blocked: ${privResult.slice(0, 40)})`);
}

console.log("\n=== source invariants: wiring ===");
{
  const g = read("server/lib/ssrfGuard.ts");
  ok(/export function isMetadataHost/.test(g), "isMetadataHost is exported");
  ok(/allowPrivateExceptMetadata\?: boolean/.test(g), "guardedFetch accepts allowPrivateExceptMetadata");
  ok(/const blockLiteral = opts\.allowPrivateExceptMetadata \? isMetadataHost : isPrivateHost;/.test(g), "the literal guard switches on the option");
  ok(/const lookup = opts\.allowPrivateExceptMetadata \? guardedLookupMetadataOnly : guardedLookup;/.test(g), "the connect-time lookup switches on the option");

  const svc = read("server/logStorageService.ts");
  ok(/import \{ guardedFetch \} from "\.\/lib\/ssrfGuard";/.test(svc), "logStorageService imports guardedFetch");
  ok((svc.match(/guardedFetch\(url, \{[\s\S]*?\}, \{ allowPrivateExceptMetadata: true \}\)/g) || []).length >= 3,
    "all three S3 object-I/O calls (GET/PUT/DELETE) use the metadata-guarded fetch");
  ok(!/await fetch\(url, \{/.test(svc), "no raw global fetch(url, …) remains in the S3 signer paths");
}

console.log(`\n=== object-store-ssrf: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ metadata/link-local blocked, on-prem private permitted; S3 object I/O is SSRF-pinned.");
process.exit(0);
