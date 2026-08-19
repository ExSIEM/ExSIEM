/**
 * The audit middleware must not tax — or be weaponized through — the
 * machine-ingest firehose.
 *
 * Two defects, found by CPU-profiling the live single-event ingest path
 * (tools/bench-hec-ingest.mjs pan-single, 4 vCPU VM):
 *
 *   1. EVERY POST was audited (`auditMethods.includes('POST') → true`), so a
 *      sender that cannot batch — a PAN-OS/Panorama HTTP server profile posts
 *      one event per request — generated one full audit entry (sanitized
 *      headers + body, serialized) per EVENT, at hundreds/sec, into the
 *      365-day audit log, duplicating events that are already durably stored
 *      in security_logs. sanitizeObject was a top-5 per-request CPU cost.
 *
 *   2. sanitizeRequestBody had no Buffer guard. The HEC receiver's raw-capture
 *      body is a Buffer, and `{...buffer}` enumerates one numeric key PER
 *      BYTE — a 20 MB batch became a 20-million-key clone on the event loop.
 *      Worse: FAILED requests are always audited, so an UNAUTHENTICATED
 *      sender could post 20 MB garbage with a bad token and make the 401
 *      path eat that clone every time — a request-amplified CPU/memory DoS.
 *      index.ts' NUL-strip middleware carries exactly this guard, with a
 *      comment explaining why; the audit path was the one walker without it.
 *
 * What is pinned: firehose 2xx POSTs are exempt from per-request audit while
 * FAILED ones (>=400) still audit; Buffers (top-level and nested) are
 * summarized, never spread; long string bodies truncate; and secret redaction
 * — the reason sanitizeObject exists — is unchanged at every depth.
 *
 * Run: npx tsx tests/audit-firehose-exemption.test.ts
 *
 * Stump Industries, LLC
 */
import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

async function main() {
  const { sanitizeRequestBody } = await import("../server/middleware/audit.ts");

  console.log("\n=== Buffer bodies are summarized, never spread ===");
  {
    const big = Buffer.alloc(5 * 1024 * 1024, 0x41);
    const t0 = process.hrtime.bigint();
    const out = sanitizeRequestBody(big, "/services/collector/event");
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    ok(typeof out === "string" && out.includes(`${big.length}-byte`),
      "a raw Buffer body becomes a byte-count summary");
    ok(ms < 50, `…in O(1), not O(bytes) (${ms.toFixed(2)}ms for 5 MB — the per-byte spread took seconds)`);

    const nested = sanitizeRequestBody({ note: "x", payload: Buffer.alloc(1024, 0x42) }, "/x");
    ok(typeof nested.payload === "string" && nested.payload.includes("1024-byte"),
      "a Buffer NESTED in a parsed body is summarized too");

    const long = sanitizeRequestBody("A".repeat(100_000), "/x");
    ok(typeof long === "string" && long.length < 3_000 && long.includes("100000 bytes total"),
      "an oversize string body truncates with its true size recorded");
  }

  console.log("\n=== secret redaction is unchanged ===");
  {
    const out = sanitizeRequestBody({
      user: "jsmith",
      password: "hunter2",
      nested: { apiKey: "k-123", deeper: { connectionString: "postgres://u:p@h/db", webhookUrl: "https://x/y?token=z" } },
      token: "t-999",
    }, "/api/x");
    ok(out.password === "[REDACTED]" && out.token === "[REDACTED]",
      "top-level password/token still redact");
    ok(out.nested.apiKey === "[REDACTED]" && out.nested.deeper.connectionString === "[REDACTED]"
       && out.nested.deeper.webhookUrl === "[REDACTED]",
      "nested apiKey/connectionString/webhookUrl still redact at depth");
    ok(out.user === "jsmith", "non-secret fields pass through untouched");
  }

  console.log("\n=== firehose audit exemption wiring ===");
  {
    const src = read("server/middleware/audit.ts");
    ok(/INGEST_FIREHOSE_PREFIXES/.test(src) &&
       /"\/services\/collector"/.test(src) && /"\/api\/hec"/.test(src) &&
       /"\/api\/logs\/ingest"/.test(src) && /"\/api\/agents\/logs"/.test(src) && /"\/api\/otlp"/.test(src),
      "the firehose prefix list covers HEC, /api/logs/ingest, agents, and OTLP");
    ok(/if \(isIngestFirehose\(req\.path\) && res\.statusCode < 400\) return false;/.test(src),
      "shouldAuditRequest exempts ONLY successful (<400) firehose requests — its first check, before the audit-all-POSTs rule");
    // Failed firehose requests must keep flowing into the audit trail: the
    // exemption is status-gated, and the >=400 branch below shouldAuditRequest
    // still builds its errorData unconditionally.
    ok(/if \(res\.statusCode >= 400\)/.test(src),
      "…while the >=400 error-audit path remains for bad credentials/oversize/malformed");
    ok(/Buffer\.isBuffer\(body\)/.test(src) && /Buffer\.isBuffer\(obj\)/.test(src),
      "both sanitizers carry the Buffer guard (top-level body and nested object walk)");

    // The same per-byte-walk defect lived in detectSQLInjection: Object.entries
    // on a 5 MB Buffer body is ~5.2 million [index, byte] pairs — measured 11
    // SECONDS of event-loop stall, reachable UNAUTHENTICATED because the scan
    // runs before any credential check. Every entry is a number checkValue
    // ignores, so the walk performed no detection at all. Pin the guard.
    const hard = read("server/securityHardening.ts");
    ok(/typeof req\.body === "object" && !Buffer\.isBuffer\(req\.body\)\) \{\s*\n\s*for \(const \[key, val\] of Object\.entries\(req\.body\)\)/.test(hard),
      "detectSQLInjection skips Buffer bodies (unauthenticated 5MB POST stalled the event loop ~11s; bytes are numbers checkValue ignores anyway)");
    ok(/if \(Buffer\.isBuffer\(req\.body\)\) return next\(\);/.test(hard),
      "…and sanitizeBody's existing Buffer guard remains");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
}

main().catch((e) => { console.error(e); process.exit(1); });
