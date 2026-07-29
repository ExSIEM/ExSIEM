/**
 * Regression gate: the post-parse IOC email extractor must not be a polynomial
 * ReDoS on the ingest hot path.
 *
 * parseLogLine() runs `_extractIOCsFromMessage` on every parsed event's message
 * (bounded by _MAX_PARSE_BYTES = 16 KB). The email pattern was
 *   /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
 * whose local-part class includes `.`, so on a long dotted delimiter-free run it
 * matches the whole tail at every start offset then backtracks — clean O(n²).
 * Because `_IOC_TRIGGER` fires on a lone `@` OR `http://`, a single 16 KB line of
 * dotted noise carrying one `@` cost ~1.3 s of single-threaded CPU (22 s at 64 KB
 * pre-cap), stalling ingest for every tenant. The fix bounds every quantifier to
 * RFC 5321 ceilings (local ≤64, domain ≤255, TLD ≤24), making the scan linear
 * while still matching every real address.
 *
 * This test fails if the quantifier bounds are reverted (the adversarial line goes
 * back to seconds) or if the bounds are tightened enough to drop a valid address.
 *
 * Self-contained (dummy DB/secret env; no live DB).
 * Run:  npx tsx tests/parser-ioc-email-redos.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ ${msg}`); }
}
const rep = (s: string, n: number) => s.repeat(n);
const timeParse = (line: string): number => {
  const t = process.hrtime.bigint();
  parseLogLine(line);
  return Number(process.hrtime.bigint() - t) / 1e6;
};

console.log("── IOC email extractor ReDoS gate ──");

// A1: dotted no-@ run reachable via the http:// trigger (message = raw-oversized
// or generic message up to 16 KB). Pre-fix ~260ms; must stay well under.
const httpDotted = ("http://" + rep("a.", 20000)).slice(0, 16000) + " end";
const tA1 = timeParse(httpDotted);
console.log(`  A1 http-triggered dotted run: ${tA1.toFixed(1)}ms`);
ok(tA1 < 250, `16 KB http-triggered dotted run parses in <250ms (${tA1.toFixed(1)}ms)`);

// A2: the worst case — a real `@` near the start (so it survives the 16 KB cap
// and fires `_IOC_TRIGGER`) followed by a long dotted domain that never resolves
// to a valid `.TLD` boundary, so the old regex backtracks catastrophically
// (pre-fix multi-hundred-ms to seconds at 16 KB).
const atFail = ("user@" + rep("b.", 20000)).slice(0, 16000);
const tA2 = timeParse("msg=" + atFail);
console.log(`  A2 @-present, no-TLD backtrack bait: ${tA2.toFixed(1)}ms`);
ok(tA2 < 250, `16 KB @-present backtrack bait parses in <250ms (${tA2.toFixed(1)}ms)`);

// A3: many short valid emails — must remain linear and bounded.
const manyEmails = rep("contact a@b.co ", 1000);
const tA3 = timeParse(manyEmails);
console.log(`  A3 many valid emails: ${tA3.toFixed(1)}ms`);
ok(tA3 < 250, `many-email line parses in <250ms (${tA3.toFixed(1)}ms)`);

// B: correctness — the bounded pattern still surfaces real addresses as IOCs.
console.log("\n── Correctness: real emails still extracted ──");
const withEmail = parseLogLine("user alice.bob@example.com failed login from 10.0.0.1 padding text here");
const iocs = withEmail.iocs ?? [];
ok(iocs.includes("email:alice.bob@example.com"),
  `real address surfaced as IOC (got ${JSON.stringify(iocs)})`);

const ukEmail = parseLogLine("audit: admin@corp.co.uk performed action=delete on record 42 here now padding");
ok((ukEmail.iocs ?? []).includes("email:admin@corp.co.uk"),
  `multi-label TLD address surfaced (got ${JSON.stringify(ukEmail.iocs)})`);

console.log(`\n  IOC email ReDoS gate: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("✅ IOC email extractor is linear and still correct.");
