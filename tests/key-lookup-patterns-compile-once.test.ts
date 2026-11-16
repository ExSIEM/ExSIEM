/** ExSIEM — release regression test. */
/**
 * Parsing a line compiles no pattern: key lookups reuse the ones they built.
 *
 * WHERE THIS CAME FROM. Four helpers look a KEY up in the record text —
 * _kvq, _kvqLoose, _kvMatch (server/parsers/common.ts) and the key=value
 * backfill (server/parsers/kvGenericFallback.ts). Each built its pattern with
 * `new RegExp` on every call, and the enrichment pass calls them dozens of
 * times per line; parseCEF rebuilt its header pattern per line too. Measured on
 * the bundled server (2026-11-16, µs per line, before → after compiling once):
 *     Apache access 34 → 18    CEF 32 → 18    key=value firewall 22 → 12
 *     RFC 5424 25 → 14         sshd 17 → 14   unclaimed text 160 → 124
 * A JSON application log moved little (47 → 43): its cost is elsewhere.
 * 8,594 corpus strings parsed byte-identically before and after.
 *
 * WHAT IT HOLDS.
 *   1. Once a line type has been seen, parsing it again constructs no RegExp —
 *      for eight line types, through the real parseLogLine.
 *   2. The helpers answer as they did (quoted values, loose separators, the
 *      object guard, a key holding a pattern character).
 *   3. The table of compiled patterns is bounded: keys taken from data cannot
 *      grow it past its cap.
 *
 * Run: npx tsx tests/key-lookup-patterns-compile-once.test.ts
 */
import { parseLogLine } from "../server/logParsers";
import { _kvq, _kvqLoose, _kvMatch, _keyReCacheSizesForTest } from "../server/parsers/common";

let passed = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

const lines: Record<string, string> = {
  "JSON application log": JSON.stringify({ app: "billing", requestId: "a1b2", durationMs: 41, customer: "c-99", outcome: "ok", region: "eu", path: "/v1/invoices", worker: 7 }),
  "JSON with timestamp/level/message": JSON.stringify({ timestamp: "2026-02-01T10:00:00Z", level: "info", message: "x" }),
  "sshd syslog": "<38>Nov 16 09:00:01 web01 sshd[1234]: Accepted password for alice from 10.0.0.5 port 4242 ssh2",
  "RFC 5424": "<165>1 2026-11-16T09:00:01.003Z host1 myapp 4321 ID47 - user login succeeded for bob from 192.0.2.10",
  "unclaimed text": "2026-11-16 09:00:01 worker-7 finished batch 9912 in 41ms rows=1200 ok",
  "CEF": "CEF:0|Acme|Thing|1.0|100|Something happened|5|src=10.0.0.1 dst=10.0.0.2 spt=1232 act=blocked",
  "Apache access": '192.0.2.1 - - [16/Nov/2026:09:00:01 +0000] "GET /index.html HTTP/1.1" 200 1043 "-" "curl/8.0"',
  "key=value firewall": "date=2026-11-16 time=09:00:01 devname=FGT1 logid=0000000013 type=traffic subtype=forward srcip=10.1.1.1 dstip=8.8.8.8 action=accept",
};

// 1 — no pattern compiled once the line type has been seen
for (const [name, line] of Object.entries(lines)) for (let i = 0; i < 5; i++) parseLogLine(line, "t1", "src-" + name);
const RealRegExp = globalThis.RegExp;
let constructed = 0;
(globalThis as { RegExp: RegExpConstructor }).RegExp = new Proxy(RealRegExp, {
  construct(target, args) { constructed++; return new target(...(args as [string, string?])); },
});
const counts: Record<string, number> = {};
try {
  for (const [name, line] of Object.entries(lines)) { constructed = 0; parseLogLine(line, "t1", "src-" + name); counts[name] = constructed; }
} finally { (globalThis as { RegExp: RegExpConstructor }).RegExp = RealRegExp; }
for (const [name, n] of Object.entries(counts)) check(`${name}: parsing it again compiles no pattern`, n === 0, `${n} compiled`);

// 2 — same answers
check("_kvq reads a quoted value whole", _kvq('user="John Doe" action=login', "user") === "John Doe");
check("_kvq reads a bare value to the delimiter", _kvq("user=jdoe,action=login", "user") === "jdoe");
check("_kvq does not find a key inside another word", _kvq("xuser=nope", "user") === undefined);
check("_kvq treats a dot in the key literally", _kvq("srcxip=1 src.ip=10.0.0.1", "src.ip") === "10.0.0.1");
check("_kvq tries the keys in order", _kvq("b=2 a=1", "a", "b") === "1");
check("_kvqLoose accepts a bare space as separator", _kvqLoose("policy allow-web seen", "policy") === "allow-web");
check("_kvqLoose refuses a value that is the next pair", _kvqLoose("threat=Phishing url action=quarantined", "url") === undefined);
check("_kvMatch reads key=value", _kvMatch("status_code=404 method=GET", ["status_code"], "[1-5]\\d{2}") === "404");
check("_kvMatch reads a JSON pair", _kvMatch('{"method":"POST","x":1}', ["method", "verb"], "GET|POST") === "POST");
check("_kvMatch declines a key whose value is an object", _kvMatch('{"userAgent":{"raw":"x"}}', ["userAgent"], '[^"]{1,300}') === undefined);
check("_kvMatch keeps two value patterns for one key apart",
  _kvMatch("cmd=a b,c", ["cmd"], "[^,;]{1,300}") === "a b" && _kvMatch("cmd=a b,c", ["cmd"], "[a-z]") === "a");

// 3 — bounded
const before = _keyReCacheSizesForTest();
for (let i = 0; i < before.max + 500; i++) { _kvq("k=v", "datakey" + i); _kvqLoose("k=v", "datakey" + i); _kvMatch("k=v", ["datakey" + i], "\\w+"); }
const after = _keyReCacheSizesForTest();
check(`the tables stop at ${after.max} patterns each`, after.kvq === after.max && after.kvqLoose === after.max && after.kvMatch === after.max, JSON.stringify(after));
check("a lookup past the cap still answers", _kvq("fresh_key_zz=ok", "fresh_key_zz") === "ok");

console.log(`\n${failed === 0 ? "✅" : "❌"} key-lookup-patterns-compile-once: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
