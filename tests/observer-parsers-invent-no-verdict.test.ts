/**
 * `action` answers one question: did a control permit or refuse this?
 *
 * A product that only OBSERVES cannot answer it. A reputation lookup, a sandbox
 * detonation, a posture check, a monitoring alert, a cloud audit record — none of
 * them permits or refuses anything. 33 parsers answered anyway, by mapping a
 * SEVERITY judgement onto the verdict column:
 *
 *     action: isMalicious ? "deny" : "allow"      // GreyNoise, a lookup
 *     action: isNonCompliant ? "deny" : "allow"   // AWS Config, a posture check
 *     action: isDangerous ? "deny" : "allow"      // Linode, an audit record
 *
 * Both directions were wrong and both mattered. `linode_delete` of
 * prod-db-replica-02, status `finished`, was recorded as `action="block"` — a
 * destructive operation that SUCCEEDED, filed under the word for things that were
 * stopped. And the `allow` arm is the more dangerous one, as the Qualys note in
 * pack16 already said when the same verdicts were removed from Inspector, Macie,
 * SCC, Sumo and Panther: a GreyNoise lookup on 8.8.8.8 came back `allow`, so any
 * rule reading "not blocked" treated a bare reputation lookup as a permitted event.
 *
 * Two more were degenerate — `isConnected ? "allow" : "allow"` — where the
 * predicate was computed and discarded, so a VPN session ENDING reported as access
 * granted. AnyConnect's was unsound on its own terms as well: the fallback tested
 * the whole line, and "disconnect" contains "connect".
 *
 * Dropping the verdict loses nothing. The finding still lives in `level`,
 * `category` and `message`, which is where it always belonged; assertion 3 pins
 * that so a future "fix" cannot quietly delete the record instead of the claim.
 *
 * Usage: npx tsx tests/observer-parsers-invent-no-verdict.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const parse = (line: string) => { try { return parseLogLine(line) as any; } catch { return null; } };

console.log("\nobserver parsers invent no verdict\n");

// ── 1. Records from products that enforce nothing carry no verdict ───────────
//
// Each line is a realistic record for its vendor, and each one used to come back
// with a verdict the product never gave. The parser is named so a dispatch change
// that routes the line elsewhere shows up as a failure here rather than silently
// making the assertion vacuous — the way a check aimed at the wrong parser did in
// an earlier round.
const OBSERVERS: Array<[string, string, string]> = [
  ["linode", "an audit record of a delete that SUCCEEDED",
   '{"id":842731,"action":"linode_delete","created":"2026-08-05T18:03:44","duration":0,"entity":{"id":58201743,"label":"prod-db-replica-02","type":"linode","url":"/v4/linode/instances/58201743"},"username":"ops-contractor","status":"finished"}'],
  ["linode", "an audit record of a create",
   '{"id":842732,"action":"linode_create","created":"2026-08-05T18:05:00","duration":0,"entity":{"id":58201744,"label":"web-03","type":"linode"},"username":"ops-contractor","status":"finished"}'],
  ["digitalocean", "a droplet destroy that COMPLETED",
   '{"type":"action","actor":{"name":"jmalik","email":"jmalik@acme.example"},"action":{"id":2384712847,"type":"destroy","status":"completed","started_at":"2026-08-05T18:03:44Z","resource_id":401293847,"resource_type":"droplet"}}'],
  ["greynoise", "a reputation lookup returning MALICIOUS",
   '{"ip":"45.155.205.233","noise":true,"riot":false,"classification":"malicious","name":"Mirai","link":"https://viz.greynoise.io/ip/45.155.205.233","last_seen":"2026-08-05"}'],
  ["greynoise", "a reputation lookup returning BENIGN (the dangerous direction)",
   '{"ip":"8.8.8.8","noise":false,"riot":true,"classification":"benign","name":"Google Public DNS","link":"https://viz.greynoise.io/ip/8.8.8.8","last_seen":"2026-08-05"}'],
  ["alienvault-otx", "an OTX indicator lookup",
   '{"indicator":"185.220.101.44","type":"IPv4","pulse_info":{"count":7,"pulses":[{"name":"Tor Exit Nodes","tags":["tor"]}]},"reputation":-4}'],
  ["pulsedive", "a Pulsedive indicator lookup",
   '{"indicator":"evil-c2.example","type":"domain","risk":"critical","stamp_updated":"2026-08-05 18:00:00","threats":[{"name":"Cobalt Strike"}]}'],
  ["aws-config", "a posture check on a bucket that is STILL unencrypted",
   '{"configRuleName":"s3-bucket-server-side-encryption-enabled","complianceType":"NON_COMPLIANT","configurationItem":{"resourceType":"AWS::S3::Bucket","resourceId":"unencrypted-bucket","configurationItemCaptureTime":"2026-08-05T18:00:00.000Z"}}'],
  ["aws-config", "a posture check that PASSED (the dangerous direction)",
   '{"configRuleName":"s3-bucket-server-side-encryption-enabled","complianceType":"COMPLIANT","configurationItem":{"resourceType":"AWS::S3::Bucket","resourceId":"encrypted-bucket","configurationItemCaptureTime":"2026-08-05T18:00:00.000Z"}}'],
  // Score-threshold lookups. These use a comparison rather than a named
  // predicate (`score >= 40 ? "deny" : "allow"`), which is how they survived the
  // first sweep of this class — worth keeping named here for the next one.
  ["abuseipdb", "an AbuseIPDB score lookup, confidence 100",
   '{"data":{"ipAddress":"118.25.6.39","abuseConfidenceScore":100,"countryCode":"CN","isp":"Tencent Cloud Computing","usageType":"Data Center","totalReports":842,"numDistinctUsers":210,"lastReportedAt":"2026-07-21T18:04:11+00:00"}}'],
  ["abuseipdb", "an AbuseIPDB lookup that came back CLEAN (the dangerous direction)",
   '{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":0,"countryCode":"US","isp":"Google LLC","usageType":"Data Center","totalReports":3,"lastReportedAt":"2026-06-01T00:00:00+00:00"}}'],
  ["virustotal", "a VirusTotal file report",
   '{"data":{"id":"9f2c4a1b","type":"file","attributes":{"last_analysis_stats":{"malicious":42,"suspicious":3,"harmless":12,"undetected":5},"meaningful_name":"invoice.exe"}}}'],
  ["recorded-future", "a Recorded Future risk score",
   '{"entity":{"type":"ip","name":"89.248.165.74"},"risk":{"score":89,"rules":[{"rule":"Recent Botnet Traffic","criticality":4}]},"timestamp":"2026-07-21T12:00:00Z"}'],
];
for (const [parser, what, line] of OBSERVERS) {
  const r = parse(line);
  ok(r?.parserUsed === parser,
    `1: ${what} still routes to ${parser} (got ${JSON.stringify(r?.parserUsed)}) — ` +
    `if this fails the verdict assertion below proves nothing`);
  if (r?.parserUsed !== parser) continue;
  ok(r?.action == null,
    `1: ${parser} — ${what} — carries NO verdict, because the product gave none ` +
    `(got ${JSON.stringify(r?.action)})`);
}

// ── 2. A session that ended is not access being granted ──────────────────────
const SESSIONS: Array<[string, string, string | null, string]> = [
  ["cisco-anyconnect-syslog", "session started", "allow",
   'cisco-anyconnect: VPN_session_started user=jsmith GROUP=CORP_SSL src=10.130.140.150 action=connect duration=0'],
  ["cisco-anyconnect-syslog", "session ended", "teardown",
   'cisco-anyconnect: VPN_session_ended user=jsmith GROUP=CORP_SSL src=10.130.140.150 action=disconnect duration=3600'],
  ["forticlient-vpn-json", "tunnel up", "allow",
   '{"vpntype":"ssl","action":"tunnel-up","user":"jsmith","srcip":"203.0.113.5"}'],
  ["forticlient-vpn-json", "tunnel down", "teardown",
   '{"vpntype":"ssl","action":"tunnel-down","user":"jsmith","srcip":"203.0.113.5"}'],
  ["forticlient-vpn-json", "ssl-login", "allow",
   '{"vpntype":"ssl","action":"ssl-login","user":"jsmith","srcip":"203.0.113.5"}'],
];
for (const [parser, what, want, line] of SESSIONS) {
  const r = parse(line);
  ok(r?.parserUsed === parser, `2: ${what} routes to ${parser} (got ${JSON.stringify(r?.parserUsed)})`);
  if (r?.parserUsed !== parser) continue;
  ok(r?.action === want,
    `2: ${parser} — ${what} — action is ${JSON.stringify(want)} ` +
    `(got ${JSON.stringify(r?.action)}; both arms used to say "allow")`);
}

// ── 3. The finding survives — only the claim about enforcement is gone ───────
//
// The failure mode of a fix like this one is deleting the record along with the
// invented verdict. The severity and the text must still be there.
const SURVIVES: Array<[string, string, string, RegExp]> = [
  ["greynoise", "error",
   '{"ip":"45.155.205.233","noise":true,"riot":false,"classification":"malicious","name":"Mirai","last_seen":"2026-08-05"}',
   /45\.155\.205\.233[\s\S]*malicious/],
  ["aws-config", "warn",
   '{"configRuleName":"s3-bucket-server-side-encryption-enabled","complianceType":"NON_COMPLIANT","configurationItem":{"resourceType":"AWS::S3::Bucket","resourceId":"unencrypted-bucket","configurationItemCaptureTime":"2026-08-05T18:00:00.000Z"}}',
   /NON_COMPLIANT/],
  ["linode", "warn",
   '{"id":842731,"action":"linode_delete","created":"2026-08-05T18:03:44","entity":{"id":1,"label":"prod-db-replica-02","type":"linode"},"username":"ops-contractor","status":"finished"}',
   /linode_delete[\s\S]*prod-db-replica-02/],
];
for (const [parser, level, line, re] of SURVIVES) {
  const r = parse(line);
  if (r?.parserUsed !== parser) { ok(false, `3: ${parser} still claims its own record`); continue; }
  ok(r?.level === level, `3: ${parser} still grades the finding (level ${JSON.stringify(level)}, got ${JSON.stringify(r?.level)})`);
  ok(re.test(String(r?.message ?? "")), `3: ${parser} still says what happened in the message (got ${JSON.stringify(String(r?.message).slice(0, 90))})`);
}

// ── 4. No verdict ternary is degenerate ──────────────────────────────────────
//
// Reads the parser sources rather than pinning a list: `x ? "allow" : "allow"`
// computes a predicate and throws it away, so the column asserts one value
// unconditionally while looking as though it varies. There were four; the two in
// reachable parsers are fixed above.
//
// The remaining one is RECORDED, NOT FIXED: parseGCPAuditJson has
// `isWrite ? "allow" : "allow"`, but it is shadowed — a real GCP audit record with
// `logName` and a `status.code` of 7 routes to the `gcp` parser, which correctly
// returns "block" for PERMISSION_DENIED. That finding did not reproduce end to
// end, so it is not fixed and not claimed. This assertion therefore ratchets the
// count rather than demanding zero.
const DEGENERATE_CEILING = 1;   // may only shrink
const dir = join(ROOT, "server/parsers");
let degenerate = 0;
const degenerateWhere: string[] = [];
for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
  const src = readFileSync(join(dir, f), "utf8");
  src.split("\n").forEach((l, i) => {
    const m = /^\s*action:\s*\w+\s*\?\s*"([^"]+)"\s*:\s*"([^"]+)"/.exec(l);
    if (m && m[1] === m[2]) { degenerate++; degenerateWhere.push(`${f}:${i + 1}`); }
  });
}
console.log(`  degenerate verdict ternaries remaining: ${degenerate} ${degenerateWhere.length ? `(${degenerateWhere.join(", ")})` : ""}`);
ok(degenerate <= DEGENERATE_CEILING,
  `4: \`action: x ? "v" : "v"\` sites ${degenerate} <= ceiling ${DEGENERATE_CEILING} ` +
  `(may only shrink — the column asserts one value while looking as though it varies) ` +
  `[${degenerateWhere.join(", ")}]`);
if (degenerate < DEGENERATE_CEILING) {
  fails.push(`4: LOWER THE RATCHET — degenerate is ${degenerate}, ceiling still ${DEGENERATE_CEILING}`);
  failed++;
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ products that only observe no longer answer a question about enforcement");
