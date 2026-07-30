/**
 * Sophos XG / SFOS firewall syslog: authenticated-user extraction.
 *
 * Sophos XG (SFOS) emits the authenticated user as the field `user_name=`
 * (with the underscore) across firewall, web-filter, and authentication logs.
 * A real user-based firewall-rule event looks like:
 *
 *   device="SFW" ... log_type="Firewall" log_component="Firewall Rule"
 *   log_subtype="Allowed" status="Allow" ... fw_rule_id=12
 *   user_name="john.doe" user_gp="Sales" sourceip=10.40.1.15 ...
 *
 * The parser's user regex was `\buser(?:name)?="?...`, which matches `user=`
 * and `username=` but NOT the real `user_name=` field. Result: every
 * authenticated Sophos XG event silently lost its user attribution (`user`
 * came back undefined), breaking user-pivoted correlation/UEBA on those logs.
 *
 * Fix (server/logParsers.ts, parseSophosXG): accept the optional underscore —
 * `\buser(?:_?name)?=`. `user_gp=` and similar still don't match.
 *
 * Run: npx tsx tests/sophos-xg-username-extraction.test.ts
 */
import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } };

// Real Sophos XG authenticated firewall-rule event (quoted user_name).
const quoted = 'device="SFW" date=2026-07-02 time=10:15:42 timezone="UTC" device_name="XG135" device_id=C0100ABCDEF0123 log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" status="Allow" priority=Information duration=0 fw_rule_id=12 user_name="john.doe" user_gp="Sales" sourceip=10.40.1.15 destinationip=140.82.121.4 protocol="TCP" srcport=52001 dstport=443 application="HTTPS"';

// Sophos XG web-filter denial with an UNQUOTED user_name (both forms occur).
const unquoted = 'device="SFW" date=2026-07-02 time=10:31:09 timezone="UTC" device_name="XG135" log_type="Content Filtering" log_component="HTTP" log_subtype="Denied" priority=Warning fw_rule_id=3 user_name=alice.roe user_gp=Engineering src_ip=10.40.1.22 dst_ip=93.184.216.34 dst_port=443 url="https://blocked.example/" category="Gambling"';

// A Sophos XG event with NO user_name (only device fields) must NOT invent one.
const noUser = 'device="SFW" date=2026-07-02 time=10:23:10 timezone="UTC" device_name="XG135" log_type="IDP" log_component="IPS" log_subtype="Drop" priority=Warning signature_id=57628 signature_msg="SERVER-WEBAPP Attempted directory traversal" src_ip=45.61.184.10 dst_ip=10.40.1.50 protocol="TCP" src_port=41201 dst_port=80';

const rq = parseLogLine(quoted);
ok(rq?.parserUsed === "sophos-xg", `quoted line routes to sophos-xg parser (got ${rq?.parserUsed})`);
// The load-bearing assertion — fails on revert of the regex fix.
ok(rq?.user === "john.doe", `quoted user_name extracted as "john.doe" (got ${JSON.stringify(rq?.user)})`);
ok(rq?.sourceIp === "10.40.1.15", `sourceip still extracted (got ${rq?.sourceIp})`);

const ru = parseLogLine(unquoted);
ok(ru?.parserUsed === "sophos-xg", `unquoted line routes to sophos-xg parser (got ${ru?.parserUsed})`);
ok(ru?.user === "alice.roe", `unquoted user_name extracted as "alice.roe" (got ${JSON.stringify(ru?.user)})`);

const rn = parseLogLine(noUser);
ok(rn?.parserUsed === "sophos-xg", `no-user line routes to sophos-xg parser (got ${rn?.parserUsed})`);
// user_gp must not be mistaken for a user, and absence must stay undefined.
ok(rn?.user === undefined, `no user_name -> user stays undefined (got ${JSON.stringify(rn?.user)})`);

console.log("");
console.log(`  Sophos XG user_name extraction: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("OK - Sophos XG authenticated events surface their user_name.");
