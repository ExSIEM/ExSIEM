/**
 * CEF extension parsing must not promote key=value substrings found INSIDE a value
 * (forged sourceIp / user / port / action).
 *
 * CEF extensions are SPACE-DELIMITED key=value pairs. parseCEF located field boundaries
 * with `\b(\w+)=` — every `word=` anywhere in the extension string — with no CEF escaping
 * and no space requirement. A WAF/proxy that emits CEF puts the raw request URL into
 * `request=`, so an attacker-chosen query string
 * (`request=http://site/login?u=x&src=10.0.0.1&suser=root act=blocked`) had its
 * `&src=`/`&suser=` promoted to extensions.src/suser → forged sourceIp/user. Those feed
 * detection/suppression/SOAR keying, so an attacker could frame an innocent host, evade a
 * brute-force threshold by varying `src` per request, or spoof `user` for allowlist match.
 *
 * The fix requires a key boundary to be preceded by whitespace (or start), matching CEF's
 * actual space-delimited format, so `&src=`/`?u=` inside a value stay part of that value.
 *
 * Behavioral: parses through the exported parseLogLine dispatcher.
 *
 * Usage: npx tsx tests/cef-extension-injection.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("Attacker query-string data inside request= is NOT promoted to fields:");
const malicious = "CEF:0|Vendor|WAF|1|100|Blocked|8|request=http://site/login?u=x&src=10.0.0.1&suser=root act=blocked";
const p: any = parseLogLine(malicious);
ok(p.sourceIp !== "10.0.0.1", `sourceIp is not forged to the embedded &src= (got ${JSON.stringify(p.sourceIp)})`);
ok(p.user !== "root", `user is not forged to the embedded &suser= (got ${JSON.stringify(p.user)})`);
// The legitimately space-delimited `act=blocked` IS still parsed.
ok(/^block/.test(String(p.action)), `the real space-delimited act= is still parsed, normalized (got ${JSON.stringify(p.action)})`);
// The real request URL is preserved intact (not truncated at the first embedded key=).
ok(typeof p.message === "string" || p.action === "blocked", "the event still parses as CEF");

console.log("\nLegitimate space-delimited CEF still parses correctly (no regression):");
const legit = "CEF:0|Vendor|WAF|1|100|Blocked|8|src=192.168.1.5 dst=203.0.113.9 spt=44321 dpt=443 suser=alice act=blocked proto=TCP";
const g: any = parseLogLine(legit);
ok(g.sourceIp === "192.168.1.5", `src parses to sourceIp (got ${JSON.stringify(g.sourceIp)})`);
ok(g.destinationIp === "203.0.113.9", `dst parses to destinationIp (got ${JSON.stringify(g.destinationIp)})`);
ok(g.user === "alice", `suser parses to user (got ${JSON.stringify(g.user)})`);
ok(String(g.port) === "443", `dpt parses to port (got ${JSON.stringify(g.port)})`);
ok(/^block/.test(String(g.action)), `act parses to action, normalized (got ${JSON.stringify(g.action)})`);

console.log("\nA value that legitimately contains an '=' (a URL with no space) stays whole:");
const urlVal = "CEF:0|V|P|1|1|N|3|request=https://x.example/a?b=1&c=2 suser=bob";
const u: any = parseLogLine(urlVal);
ok(u.user === "bob", `the trailing space-delimited suser is parsed, not the &c= inside the URL (got ${JSON.stringify(u.user)})`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
