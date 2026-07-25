/**
 * The per-source multiline start-pattern must pass the canonical ReDoS guard before
 * it is compiled and run against every syslog line (server/syslogServer.ts _mlStartRe).
 *
 * A Log Source's `multiline.startPattern` is compiled with `new RegExp(...)` and then
 * tested against EVERY incoming line on the ingest hot path. It was the one regex-
 * compile path in the server that skipped `isSafeRegex` (parser engine, gate rules,
 * ExQL, sigma import all gate it), so a catastrophic-backtracking pattern could stall
 * the receiver. Not reachable via the API today (the source create/update schemas
 * strip parserConfig.multiline), but this closes it as defense-in-depth on the hot
 * path: an unsafe (or uncompilable) pattern now falls back to the safe built-in start
 * heuristic instead of being compiled.
 *
 * Behavioral: drives the REAL _mlStartRe. A returned regex that matches a custom token
 * proves the custom pattern was accepted; a fall-back-to-default is proven by the
 * default NOT matching that token (and matching a PRI-prefixed line).
 * Run: npx tsx tests/syslog-multiline-redos.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

const cfg = (startPattern?: string): any => ({ multiline: startPattern === undefined ? {} : { startPattern } });

async function main() {
  const { _mlStartRe } = await import("../server/syslogServer");
  const { isSafeRegex } = await import("../server/customParserEngine");

  // Sanity: the guard itself must reject a classic catastrophic pattern and accept a benign one.
  ok(isSafeRegex("(a+)+$") === false, "isSafeRegex rejects the classic catastrophic (a+)+$");
  ok(isSafeRegex("^CUSTOMTAG") === true, "isSafeRegex accepts a benign anchored literal");

  // A benign custom pattern is honored: the returned regex matches its token…
  const safe = _mlStartRe(cfg("^CUSTOMTAG"));
  ok(safe.test("CUSTOMTAG event begins here") === true, "a benign custom start pattern IS compiled and used");
  ok(safe.test("a normal continuation line") === false, "  …and correctly does not match a non-matching line");

  // A catastrophic pattern is REJECTED → falls back to the default heuristic, which
  // does NOT match a bare run of 'a' (proving the dangerous regex was never compiled/used).
  const unsafe = _mlStartRe(cfg("(a+)+$"));
  ok(unsafe.test("aaaaaaaaaaaaaaaaaaaa") === false, "a catastrophic start pattern falls back to the safe default (not the dangerous regex)");
  ok(unsafe.test("<13>Jan  1 00:00:00 host msg") === true, "  …and the fallback default still matches a real PRI/BSD line");

  // An uncompilable pattern also falls back to the default (no throw on the hot path).
  const broken = _mlStartRe(cfg("(unclosed"));
  ok(broken.test("<13>hello") === true, "an uncompilable pattern falls back to the default heuristic (no crash)");

  // No pattern → the default heuristic.
  const none = _mlStartRe(cfg(undefined));
  ok(none.test("<134>2026-07-25T00:00:00 host app: msg") === true, "no custom pattern uses the default (matches PRI/ISO)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Syslog multiline start-pattern ReDoS guard: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ The ingest-hot-path multiline start pattern is ReDoS-guarded; unsafe/uncompilable patterns fall back safely.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
