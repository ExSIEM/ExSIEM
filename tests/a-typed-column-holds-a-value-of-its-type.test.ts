/**
 * The guards that keep a wrong value out of a typed column let one through.
 *
 * `safeIp`, `safePort`, `safeProto` and `safeUser` exist for one reason, stated
 * in safeIp's own comment: these are `text` and `int` columns, so a non-value
 * "passes into storage silently and then poisons every IP-keyed feature at
 * once". Three of the four were doing less than that.
 *
 * Probed with 36 strings that are not values — placeholders, JS artifacts,
 * brackets, dotted addresses, out-of-range numbers:
 *
 *   safeProto accepted 25 of 36      safePort accepted 6 of 36
 *
 * `safeProto` took any string of 24 characters or less, so the protocol column
 * held `v1`, `x`, `{}`, `true`, `(none)`, `sslx1` and `logon-type-3` — four of
 * those in the corpus today. It also mapped the NUMBER 0 to `hopopt`, an IPv6
 * extension header that no firewall means when it writes `proto=0` for a flow
 * with no protocol.
 *
 * `safePort` used `parseInt`, which reads a leading number and discards the
 * rest — so a parser that handed it an address stored the first octet as a
 * port: `"1.2.3"` became 1, `"255.255.255.255"` became 255, `"0.0.0.0"` became
 * 0. And it accepted 0, which is reserved and never an endpoint: firewalls and
 * netflow exporters write it for a flow that HAS no port, which is exactly the
 * corpus's SonicWall "Ping of death blocked" record.
 *
 * Both are now pass-lists in the shape `_houseCategory` already uses, and the
 * trade is the same: a name nobody listed resolves to an EMPTY column rather
 * than a wrong one.
 *
 * TWO PARSERS BYPASSED THE GUARD ENTIRELY, which is why a chokepoint has to be
 * checked and not assumed. snare-windows wrote `logon-type-3` into `protocol`
 * directly — a Windows logon type in the network column — and the logon type
 * has a column that means it: `fields.logonType` reaches ECS
 * `winlog.logon_type`, which is what a type-3/type-10 rule reads, and the
 * normalizer names it (`logon_type_name: "Network"`) for free. Stamus
 * lowercased its own protocol field by hand, so its placeholder `x` reached
 * the column.
 *
 * RECORDED, NOT CHANGED: `safeIp` accepts `0.0.0.0`, `255.255.255.255` and
 * `::`. They are syntactically valid addresses and no corpus record carries
 * one, so there is no measured loss to point at — and `0.0.0.0` is the real
 * source address of a DHCP DISCOVER, so refusing it would discard a record
 * that means what it says. Section 5 pins the three as a known, deliberate
 * acceptance rather than leaving them to look like an oversight.
 *
 * Usage: npx tsx tests/a-typed-column-holds-a-value-of-its-type.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { safeIp, safePort, safeProto, safeUser } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\na typed column holds a value of its type\n");

// ── 1. The protocol column holds a protocol ────────────────────────────────
{
  const NOT_PROTOCOLS = ["v1", "x", "sslx1", "logon-type-3", "forms", "saml", "saml20", "plain",
    "{}", "[]", "true", "false", "(none)", "NaN", "0.0.0.0", "99999", "a".repeat(30)];
  for (const v of NOT_PROTOCOLS) {
    ok(safeProto(v) === undefined, `1: ${JSON.stringify(v)} is not a protocol (got ${JSON.stringify(safeProto(v))})`);
  }
  // …and everything the corpus legitimately carries still resolves, which is
  // what makes the pass-list a narrowing rather than a demolition.
  const REAL = ["tcp", "udp", "icmp", "dns", "esmtp", "ethernet/ip", "ftp", "http", "http/2.0",
    "https", "ikev2", "ipv6-opts", "kerberos", "modbus", "ntlm", "radius", "rdp", "s7", "s7comm",
    "smb", "smb2", "smtp", "ssh", "ssl/tls"];
  for (const v of REAL) {
    ok(safeProto(v) === v, `1: ${v} still resolves (got ${JSON.stringify(safeProto(v))})`);
  }
  ok(safeProto("TCP") === "tcp" && safeProto("Udp") === "udp",
    "1: case still folds to one spelling");
  // The IANA numbers still work — except 0.
  ok(safeProto(6) === "tcp" && safeProto("17") === "udp" && safeProto(1) === "icmp",
    "1: IANA protocol numbers still resolve");
  ok(safeProto(0) === undefined && safeProto("0") === undefined,
    `1: protocol 0 is "unspecified" to every exporter that writes it, not HOPOPT (got ${JSON.stringify(safeProto(0))})`);
}

// ── 2. The port column holds a port ────────────────────────────────────────
{
  ok(safePort(0) === undefined && safePort("0") === undefined,
    `2: port 0 is reserved and never an endpoint (got ${JSON.stringify(safePort(0))})`);
  // The parseInt hazard: an address handed to a port guard.
  for (const [v, was] of [["1.2.3", 1], ["255.255.255.255", 255], ["0.0.0.0", 0], ["10.0.0.8", 10]] as Array<[string, number]>) {
    ok(safePort(v) === undefined,
      `2: ${JSON.stringify(v)} is an address, not port ${was} (got ${JSON.stringify(safePort(v))})`);
  }
  for (const v of ["80x", "443 ", "-1", "65536", "99999", "{}", "NaN", "eighty"]) {
    const got = safePort(v);
    ok(got === undefined || (v.trim() === "443" && got === 443),
      `2: ${JSON.stringify(v)} is not a port (got ${JSON.stringify(got)})`);
  }
  // Real ports still resolve, including the string forms and the edges.
  for (const [v, want] of [[443, 443], ["443", 443], [1, 1], [65535, 65535], ["8080", 8080]] as Array<[unknown, number]>) {
    ok(safePort(v) === want, `2: ${JSON.stringify(v)} is port ${want} (got ${JSON.stringify(safePort(v))})`);
  }
}

// ── 3. The user column holds something that could be a name ────────────────
{
  for (const v of ["{}", "[]", "[object Object]", "NaN", "...", '""', "''", "-", "n/a", "none", "<none>"]) {
    ok(safeUser(v) === undefined, `3: ${JSON.stringify(v)} is not a principal (got ${JSON.stringify(safeUser(v))})`);
  }
  // A username can be almost anything, and refusing a plausible one would be
  // inventing a rule. These stay.
  for (const v of ["0", "x", "true", "localhost", "example.com", "svc_backup", "a.reyes"]) {
    ok(safeUser(v) === v, `3: ${JSON.stringify(v)} is a plausible account name and stays (got ${JSON.stringify(safeUser(v))})`);
  }
}

// ── 4. The two parsers that bypassed the guard ─────────────────────────────
{
  // The corpus's own Snare line, not an invented one: this parser's gate is
  // the tab-delimited MSWinEventLog framing, and a hand-written imitation of
  // it fell to `raw` — which the first draft of this gate did.
  const snare = parseLogLine("FIN-DC-01\tMSWinEventLog\t1\tSecurity\t48213\tSun Aug 09 14:22:31 2026\t4625\tMicrosoft-Windows-Security-Auditing\tN/A\tN/A\tFailure Audit\tFIN-DC-01\tLogon\t\tAn account failed to log on. Subject: Security ID: S-1-0-0 Account Name: - Logon Type: 3 Account For Which Logon Failed: Security ID: S-1-0-0 Account Name: amcguire Account Domain: CORP Failure Information: Failure Reason: Unknown user name or bad password. Status: 0xC000006D Sub Status: 0xC000006A Network Information: Workstation Name: FIN-WS-2214 Source Network Address: 10.44.2.117 Source Port: 51820") as any;
  ok(snare?.parserUsed === "snare-windows", `4: the record reaches snare-windows (${snare?.parserUsed})`);
  ok(snare?.protocol === undefined,
    `4: a Windows security event reports no transport (got ${JSON.stringify(snare?.protocol)})`);
  ok(snare?.fields?.logonType === 3,
    `4: …and the logon type is in the column that means it (got ${JSON.stringify(snare?.fields?.logonType)})`);
  const np: any = normalizeParsedLine(snare, undefined, undefined);
  ok(np?.winlog?.logon_type === 3 && np?.winlog?.logon_type_name === "Network",
    `4: …which reaches winlog.logon_type and gets its name for free (${JSON.stringify(np?.winlog?.logon_type)}/${JSON.stringify(np?.winlog?.logon_type_name)})`);
  // Stamus: its own placeholder must not reach the column.
  const stamus = parseLogLine(JSON.stringify({ stamus_version: "x", threat_signature: "x",
    kill_chain: "x", src_ip: "10.0.0.5", proto: "x", signature_severity: "x" })) as any;
  ok(stamus?.protocol === undefined,
    `4: Stamus's placeholder protocol is refused (parser=${stamus?.parserUsed}, got ${JSON.stringify(stamus?.protocol)})`);
  const stamusReal = parseLogLine(JSON.stringify({ stamus_version: "1", threat_signature: "ET TROJAN",
    kill_chain: "c2", src_ip: "10.0.0.5", proto: "TCP", signature_severity: "high" })) as any;
  ok(stamusReal?.protocol === "tcp",
    `4: …and a real one still resolves (got ${JSON.stringify(stamusReal?.protocol)})`);
}

// ── 5. Measured over the corpus, both directions ───────────────────────────
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const protocols = new Set<string>();
  const ports = new Set<number>();
  const unspecifiedAddrs: string[] = [];
  let withProtocol = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any = null;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      if (typeof p.protocol === "string") { protocols.add(p.protocol); withProtocol++; }
      if (typeof p.port === "number") ports.add(p.port);
      for (const k of ["sourceIp", "destinationIp"]) {
        if (p[k] === "0.0.0.0" || p[k] === "255.255.255.255" || p[k] === "::") unspecifiedAddrs.push(`${p.parserUsed}.${k}`);
      }
    }
  }
  // The column is still populated — this narrowed it, it did not empty it.
  // 268 at the time of writing: the narrowing cost six values, not the column.
  ok(withProtocol >= 260, `5: ${withProtocol} corpus records still carry a protocol`);
  const leaked = [...protocols].filter((v) => safeProto(v) !== v);
  ok(leaked.length === 0,
    `5: every protocol value in the corpus is one the guard accepts (${leaked.join(", ")})`);
  ok(!ports.has(0), `5: no corpus record stores port 0 (${[...ports].filter((x) => x < 1).join(", ")})`);
  ok([...ports].every((x) => Number.isInteger(x) && x >= 1 && x <= 65535),
    `5: every stored port is in range (${[...ports].filter((x) => !(Number.isInteger(x) && x >= 1 && x <= 65535)).join(", ")})`);
  // The deliberate acceptance, pinned as a number so it stays a decision.
  ok(safeIp("0.0.0.0") === "0.0.0.0" && safeIp("255.255.255.255") === "255.255.255.255" && safeIp("::") === "::",
    "5: the unspecified and broadcast addresses are still accepted — recorded, not fixed");
  ok(unspecifiedAddrs.length === 0,
    `5: …and no corpus record carries one, which is why there is nothing to point at (${unspecifiedAddrs.slice(0, 3).join(", ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a typed column holds a value of its type");
