/**
 * The 365-day audit log never stores a credential-bearing header or query.
 *
 * Every mutating request is audited with its headers and query string. The
 * header allow-list masked authorization / cookie / x-api-key / x-auth-token
 * only, while the server authenticates with x-node-secret, x-cluster-key,
 * x-webhook-token, x-enrollment-token and x-auth-access-token as well — none
 * masked — and three of the four query captures were raw (`?token=` on the
 * webhook route is a POST, so it was audited every call). The webhook token is
 * hashed at rest precisely so it never sits in plaintext, and then it was
 * written verbatim to a log kept for a year and bundled by collect-logs.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const { sanitizeHeaders } = await import("../server/middleware/audit");

  console.log("\n── headers the server authenticates with are masked ──");
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "user-agent": "curl/8",
    authorization: "Bearer abc",
    cookie: "sid=1",
    "x-api-key": "exs_1",
    "x-auth-token": "t1",
    "x-auth-access-token": "t2",
    "x-node-secret": "node-1",
    "x-cluster-key": "cluster-1",
    "x-webhook-token": "hook-1",
    "x-enrollment-token": "enrol-1",
    "x-agent-token": "agent-1",
    "x-forwarder-secret": "fwd-1",
    "x-some-future-secret": "future-1",
    "x-custom-signing-key": "key-1",
  };
  const out = sanitizeHeaders(headers);
  for (const name of Object.keys(headers)) {
    if (name === "content-type" || name === "user-agent") {
      ok(out[name] === headers[name], `${name} is preserved (not a credential)`);
    } else {
      ok(out[name] === "[REDACTED]", `${name} is redacted`);
    }
  }

  console.log("\n── no raw req.query reaches the audit / error / slow-request records ──");
  const src = readFileSync(new URL("../server/middleware/audit.ts", import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");
  ok(!/query: req\.query\b/.test(src), "every `query:` capture goes through sanitizeQuery()");
  ok((src.match(/query: sanitizeQuery\(req\.query\)/g) ?? []).length >= 4, "…at all four capture sites");

  console.log(`\n  Audit log header redaction: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
