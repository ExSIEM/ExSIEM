/** ExSIEM — release regression test. */
/**
 * Looking for IPv6 addresses in a line raises no exception per clock time.
 *
 * WHERE THIS CAME FROM. extractIPs (server/parsers/common.ts) asks Node's URL
 * parser whether a colon-separated token is an IPv6 address. It asked with
 * `new URL()` inside try/catch — and a clock time (09:00:01) is a
 * colon-separated token, so nearly every log line raised and caught one
 * exception. Measured on the bundled server (2026-11-16), a line no vendor
 * parser claims cost 958 µs with the throw and 383 µs without it.
 * `URL.canParse()` is the same parser answering false instead of throwing.
 *
 * WHAT IT HOLDS.
 *   1. The verdicts are unchanged: real addresses in, clock times and ratios out.
 *   2. No URL object is constructed while scanning (so nothing is thrown).
 *   3. The source of extractIPs does not construct a URL.
 *
 * Run: npx tsx tests/address-scan-raises-no-exception.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { extractIPs } from "../server/parsers/common";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

// 1 — verdicts
const cases: Array<[string, string[]]> = [
  ["2026-11-16 09:00:01 worker-7 finished batch 9912 in 41ms", []],
  ["ratio 1:1:1 at 12:34:56.789", []],
  ["login from 2001:db8::1 port 22", ["2001:db8::1"]],
  ["peer [::1] up", ["::1"]],
  ["mapped ::ffff:10.1.2.3 seen", ["10.1.2.3", "::ffff:10.1.2.3"]],
  ["link fe80::1. Then quiet", ["fe80::1"]],
  ["sekurlsa::logonpasswords", []],
  ["09:00:01 src=10.0.0.5 dst=2001:db8:0:0:0:0:0:2", ["10.0.0.5", "2001:db8:0:0:0:0:0:2"]],
  ["bad ::: and 1::2::3", []],
];
for (const [line, want] of cases) {
  const got = extractIPs(line);
  check(`verdict: ${line}`, JSON.stringify(got) === JSON.stringify(want), `got ${JSON.stringify(got)}`);
}

// 2 — nothing constructed, so nothing thrown
const RealURL = globalThis.URL;
let constructed = 0;
class CountingURL extends RealURL { constructor(u: string | URL, b?: string | URL) { constructed++; super(u, b); } }
(globalThis as { URL: typeof URL }).URL = CountingURL;
try {
  for (let i = 0; i < 50; i++) extractIPs("2026-11-16 09:00:01 host app[12]: 12:34:56 ratio 1:1:1 from 2001:db8::1");
} finally { (globalThis as { URL: typeof URL }).URL = RealURL; }
check("scanning fifty lines constructs no URL object", constructed === 0, `${constructed} constructed`);

// 3 — the source
const src = fs.readFileSync(path.join(ROOT, "server/parsers/common.ts"), "utf8");
const start = src.indexOf("export function extractIPs");
const body = src.slice(start, src.indexOf("\n}\n", start));
const code = body.split("\n").filter((l) => !l.trim().startsWith("//")).join("\n");
check("extractIPs is found in server/parsers/common.ts", start > 0 && body.length > 200);
check("extractIPs asks with URL.canParse", /URL\.canParse\(/.test(code));
check("extractIPs does not construct a URL", !/new URL\(/.test(code));

console.log(`\n${failed === 0 ? "✅" : "❌"} address-scan-raises-no-exception: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
