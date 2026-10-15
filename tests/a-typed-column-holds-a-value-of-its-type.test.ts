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
const { safeIp, safePort, safeProto, safeUser, normalizeAction: normalizeActionLive,
  normalizeOutcomeFields: normalizeOutcomeFieldsLive } = await import("../server/parsers/common");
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
      let p: any;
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

// ── 6. The action column holds a verdict ───────────────────────────────────
// `normalizeAction` returns an unrecognised value AS-IS, which its own comment
// calls "so no data is lost" — a deliberate choice, and the right one for a
// vendor word nobody has mapped yet. It also meant the column rules match on
// accepted anything. Probed with 29 non-values, 19 came back unchanged.
//
// Three shapes are refused now, each with a reason the library had already
// written down somewhere else.
{
  // A NUMBER. Seven corpus parsers put one here — Trivy and Defender for Cloud
  // `9001`, Puppet, Siemplify, Tekton and Entra ID `200`, cosign `7`. The LEEF
  // parser makes the argument in its own comment: "a PURELY NUMERIC EventID is
  // an identifier, not a verdict. `action="41"` matches no rule and, being
  // per-event, gives the outcome column unbounded cardinality."
  for (const v of ["200", "9001", "7", "0", "-1", "3.5", "99999"]) {
    ok(normalizeActionLive(v) === undefined,
      `6: ${JSON.stringify(v)} is an identifier, not a verdict (got ${JSON.stringify(normalizeActionLive(v))})`);
  }
  // A SERIALISER ARTIFACT.
  for (const v of ["{}", "[]", "[object Object]", "...", "(none)", "<none>", "not_available", '""', "''"]) {
    ok(normalizeActionLive(v) === undefined,
      `6: ${JSON.stringify(v)} is what a producer writes when there was no value (got ${JSON.stringify(normalizeActionLive(v))})`);
  }
  // AN HTTP METHOD says what was requested, not whether it was allowed, and
  // `fields.httpMethod` is the column that means it.
  for (const v of ["GET", "get", "POST", "PUT", "HEAD", "PATCH", "OPTIONS", "TRACE"]) {
    ok(normalizeActionLive(v) === undefined,
      `6: ${JSON.stringify(v)} is a method, not a verdict (got ${JSON.stringify(normalizeActionLive(v))})`);
  }
  // THE TWO THAT ARE NOT REFUSED, and the blast radius is what said so. Both
  // are real verbs, and taking them out cost four records a legitimate `allow`
  // — a MQTT client connecting, and Postgres, MySQL and osquery connections —
  // while the Oracle audit record's fallback then produced the literal `[7`.
  ok(normalizeActionLive("connect") === "allow" && normalizeActionLive("connected") === "allow",
    `6: connect is a real action and keeps its mapping (got ${JSON.stringify(normalizeActionLive("connect"))})`);
  ok(normalizeActionLive("delete") === "delete",
    `6: delete is what a mail or file product did, and nine parsers use it (got ${JSON.stringify(normalizeActionLive("delete"))})`);
  // The whole vocabulary still works — this narrowed the column, it did not
  // replace the funnel.
  for (const [v, want] of [["blocked", "block"], ["DENY", "block"], ["allowed", "allow"],
                           ["Quarantined", "quarantine"], ["detected", "detect"], ["mfa", "challenge"],
                           ["login_failed", "login_failed"], ["teardown", "teardown"], ["6", undefined]] as Array<[string, string | undefined]>) {
    ok(normalizeActionLive(v) === want,
      `6: ${JSON.stringify(v)} -> ${JSON.stringify(want)} (got ${JSON.stringify(normalizeActionLive(v))})`);
  }
  // …and the placeholder words it always refused still are.
  for (const v of ["unknown", "n/a", "null", "nil", "-", "??"]) {
    ok(normalizeActionLive(v) === undefined, `6: ${JSON.stringify(v)} is still refused`);
  }
}

// ── 7. An observer states no verdict, and keeps the method ─────────────────
// zeek's http branch set `action` to the request METHOD, with a comment
// claiming "http.log's method IS the request action". It is not, and Zeek
// permits and refuses nothing — the property
// tests/observer-parsers-invent-no-verdict.test.ts exists to keep. The corpus's
// own http.log line, not an invented one: the first draft of this section
// hand-rolled a TSV that did not reach the parser and then passed anyway on an
// `ok(true)` escape hatch, which is the decoration this suite is not allowed
// to ship.
{
  const r: any = parseLogLine("1751465000.123456\tCabcHTTP1\t10.0.0.15\t51000\t93.184.216.34\t80\t1\tGET\twww.example.com\t/index.html\t-\t1.1\tMozilla/5.0\t-\t0\t1234\t200\tOK\t-\t-\t(empty)\t-\t-\t-\t-\t-\t-\tFHkR2p1abc\t-\ttext/html");
  ok(r?.parserUsed === "zeek-http", `7: the line reaches zeek-http (${r?.parserUsed})`);
  ok(r?.action === undefined,
    `7: an observer states no verdict — the method is not one (got ${JSON.stringify(r?.action)})`);
  ok(r?.fields?.httpMethod === "GET",
    `7: …and the method keeps a typed home (got ${JSON.stringify(r?.fields?.httpMethod)})`);
  // conn_state is different and stays: SF, REJ, RSTO and S0 are the
  // connection's own outcome, which is the closest thing a conn record has.
  ok(normalizeActionLive("REJ") === "REJ" || normalizeActionLive("REJ") === "rej",
    `7: a Zeek conn_state is still an action (got ${JSON.stringify(normalizeActionLive("REJ"))})`);
}

// …and Cloudflare had the same hole, one field deeper: its HTTP-request
// dataset carries no Action, and the parser's last resort was
// `ClientRequestMethod` — so `action=GET` claimed a verdict nothing had
// decided, AND the method existed in no typed column at all. When the action
// column stopped accepting a method, the value had nowhere left to be.
{
  const line = JSON.stringify({
    ClientIP: "203.0.113.120", ClientRequestHost: "www.example.com",
    ClientRequestMethod: "GET", ClientRequestURI: "/api/v1/data",
    EdgeResponseStatus: 200, EdgeStartTimestamp: "2026-06-30T18:00:00Z", RayID: "7a1b2c3d4e5f6a7b",
  });
  const r: any = parseLogLine(line);
  ok(r?.parserUsed === "cloudflare", `7: the record reaches the Cloudflare parser (${r?.parserUsed})`);
  ok(r?.action === undefined,
    `7: no Action and no WAF verdict means no verdict (got ${JSON.stringify(r?.action)})`);
  ok(r?.fields?.httpMethod === "GET",
    `7: …and the method it did state now has a column (got ${JSON.stringify(r?.fields?.httpMethod)})`);
  // A real WAF verdict still wins, so this narrowed the chain without
  // emptying it.
  const blocked: any = parseLogLine(JSON.stringify({
    ClientIP: "203.0.113.120", ClientRequestHost: "www.example.com", ClientRequestMethod: "POST",
    WAFAction: "block", EdgeResponseStatus: 403, EdgeStartTimestamp: "2026-06-30T18:00:00Z", RayID: "x1",
  }));
  ok(blocked?.action === "block" && blocked?.fields?.httpMethod === "POST",
    `7: a WAF verdict is still the action, with the method beside it (${JSON.stringify(blocked?.action)}/${JSON.stringify(blocked?.fields?.httpMethod)})`);
}

// ── 8. A record that states its own action gets it ─────────────────────────
// The eleven numeric actions were not empty columns waiting to be filled —
// their lines said what happened one field over, and the parser was reading
// `status=200` instead. Refusing the number lets the record's own words
// through.
{
  const line = "2026-08-01T10:00:00 host1 siemplify: case_id=9001 user=jdoe src_ip=203.0.113.5 "
    + "dst_ip=10.0.0.8 status=200 state=success severity=high action=blocked";
  const r: any = parseLogLine(line);
  ok(r?.action === "block",
    `8: the line says action=blocked, so that is the verdict — not its HTTP status (got ${JSON.stringify(r?.action)})`);
}

// ── 9. Measured over the corpus ────────────────────────────────────────────
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const actions = new Set<string>();
  let withAction = 0, zeekHttp = 0, zeekHttpWithMethod = 0, zeekHttpWithAction = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      if (typeof p.action === "string") { actions.add(p.action); withAction++; }
      if (String(p.parserUsed) === "zeek-http") {
        zeekHttp++;
        if (p.fields?.httpMethod) zeekHttpWithMethod++;
        if (typeof p.action === "string" && /^(get|post|put|head|patch|options|trace)$/i.test(p.action)) zeekHttpWithAction++;
      }
    }
  }
  ok(withAction > 2000, `9: ${withAction} corpus records still carry an action`);
  const numeric = [...actions].filter((v) => /^[-+]?\d+(?:\.\d+)?$/.test(v));
  ok(numeric.length === 0, `9: no action value is a bare number (${numeric.join(", ")})`);
  const methods = [...actions].filter((v) => /^(get|post|put|head|patch|options|trace)$/i.test(v));
  ok(methods.length === 0, `9: no action value is an HTTP method (${methods.join(", ")})`);
  const artifacts = [...actions].filter((v) => /^(\{\}|\[\]|\[object Object\]|\.{2,}|\(none\)|<none>|not_available)$/i.test(v));
  ok(artifacts.length === 0, `9: no action value is a serialiser artifact (${artifacts.join(", ")})`);
  if (zeekHttp > 0) {
    ok(zeekHttpWithAction === 0, `9: no zeek-http record files its method as the verdict (${zeekHttpWithAction} of ${zeekHttp})`);
    ok(zeekHttpWithMethod === zeekHttp,
      `9: …and every one keeps the method in fields.httpMethod (${zeekHttpWithMethod} of ${zeekHttp})`);
  }
}

// ── 10. The outcome column holds an outcome ────────────────────────────────
//
// `event.outcome` is CLOSED: the field catalogue calls it "whether the action
// succeeded or failed, where the source says so explicitly", and ECS allows
// success / failure / unknown — of which this house already drops `unknown`.
// Ten parsers wrote `outcome: "blocked"` anyway, which is a VERDICT and is
// already in the action column, and two synthetic records defeated the anchored
// lifecycle/remediation refusals with a suffix (`okx1`, `remediatedx1`).
{
  const refused = ["blocked", "allowed", "denied", "okx1", "remediatedx1", "unknown",
    "{}", "pending-review", "200", "deliver", "challenge"];
  for (const v of refused) {
    ok(normalizeOutcomeFieldsLive({ outcome: v })?.outcome === undefined,
      `10: ${JSON.stringify(v)} is not an outcome (got ${JSON.stringify(normalizeOutcomeFieldsLive({ outcome: v })?.outcome)})`);
  }
  // …and the two values that ARE outcomes survive, in one spelling each, which
  // is what keeps the column groupable.
  for (const v of ["success", "Success", "SUCCESSFUL", "succeeded"]) {
    ok(normalizeOutcomeFieldsLive({ outcome: v })?.outcome === "success",
      `10: ${JSON.stringify(v)} is the success outcome (got ${JSON.stringify(normalizeOutcomeFieldsLive({ outcome: v })?.outcome)})`);
  }
  for (const v of ["failure", "Failure", "FAILED", "fail"]) {
    ok(normalizeOutcomeFieldsLive({ outcome: v })?.outcome === "failure",
      `10: ${JSON.stringify(v)} is the failure outcome (got ${JSON.stringify(normalizeOutcomeFieldsLive({ outcome: v })?.outcome)})`);
  }
  // The routing the two earlier tiers do is not disturbed by the pass-list
  // sitting after them: a lifecycle state still reaches findingState.
  ok(normalizeOutcomeFieldsLive({ outcome: "open" })?.findingState === "open",
    `10: a lifecycle state still routes to findingState`);
  ok(normalizeOutcomeFieldsLive({ outcome: "Quarantine" })?.remediationAction === "Quarantine",
    `10: a remediation verb still routes to remediationAction`);
  // Read from the corpus, not from a copy of it: every outcome any record
  // reaches storage with must be one of the two, and a blocked record keeps its
  // verdict in the action column rather than losing it.
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const seen = new Set<string>();
  let withOutcome = 0, blockedNoAction = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { continue; }
      const o = np?.event?.outcome;
      if (typeof o === "string" && o) { seen.add(o); withOutcome++; }
      if (/\bact(?:ion)?\s*[=:]\s*"?block/i.test(line) && !np?.event?.action) blockedNoAction++;
    }
  }
  ok(withOutcome > 300, `10: ${withOutcome} corpus records still reach storage with an outcome`);
  const illegal = [...seen].filter((v) => v !== "success" && v !== "failure");
  ok(illegal.length === 0, `10: no stored outcome is outside the column's vocabulary (${illegal.join(", ")})`);
  ok(blockedNoAction === 0, `10: a record stating a block keeps the verdict in the action column (${blockedNoAction} lost it)`);
}

// ── 11. The HTTP response status column holds an HTTP status ───────────────
//
// The ingest list for `http.response.status_code` includes the bare spelling
// `statusCode`, which on a Windows 4776 credential-validation record is an
// NTSTATUS: `Status: "0xC000006A"` stored 3221225578 as the HTTP status of an
// event that made no HTTP request.
{
  const win4776 = '{"EventID":4776,"Channel":"Security","Computer":"DC-01.corp.local",'
    + '"TimeCreated":"2026-08-27T09:04:00.000Z","PackageName":"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",'
    + '"TargetUserName":"administrator","Workstation":"WKS-99","Status":"0xC000006A"}';
  const p = parseLogLine(win4776);
  ok(String(p?.parserUsed) === "windows-security-audit-json", `11: the 4776 record reaches the Windows parser (${p?.parserUsed})`);
  const np: any = normalizeParsedLine(p!, undefined, win4776);
  ok(np?.http?.response?.status_code === undefined,
    `11: an NTSTATUS is not an HTTP status (got ${JSON.stringify(np?.http?.response?.status_code)})`);
  // …and nothing is lost by refusing it: the code stays verbatim and the
  // record's real verdict is in the column that answers it.
  ok(np?.labels?.statusCode === "0xC000006A", `11: the NTSTATUS is still stored verbatim (${JSON.stringify(np?.labels?.statusCode)})`);
  ok(np?.event?.outcome === "failure", `11: the 4776 verdict is still failure (${JSON.stringify(np?.event?.outcome)})`);
  // Every status any corpus record reaches storage with is a real one.
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const codes = new Set<number>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let q: any;
      try { q = parseLogLine(line); } catch { continue; }
      if (!q) continue;
      let n: any;
      try { n = normalizeParsedLine(q, undefined, line); } catch { continue; }
      const s = n?.http?.response?.status_code;
      if (typeof s === "number") codes.add(s);
    }
  }
  ok(codes.size > 5, `11: ${codes.size} distinct statuses still reach storage`);
  const outOfRange = [...codes].filter((s) => s < 100 || s > 599);
  ok(outOfRange.length === 0, `11: no stored status is outside 100..599 (${outOfRange.join(", ")})`);
}

// ── 12. The CEF peer-host columns hold a hostname ──────────────────────────
//
// CEF's `shost`/`dhost` are host NAMES, and products reuse the keys: Meraki
// sends a MAC address in `dhost`. An address has a typed column of its own and
// must not be restated in a text one under a different meaning.
{
  const cefWith = (ext: string) =>
    `CEF:0|McAfee|Endpoint Security|10.7.0|34060|Firewall traffic blocked|5|${ext} src=10.4.5.6 dst=8.8.8.8 dpt=53 proto=UDP act=blocked`;
  const read = (ext: string) => {
    const line = cefWith(ext);
    const p = parseLogLine(line);
    return { p, np: normalizeParsedLine(p!, undefined, line) as any };
  };
  const named = read("shost=WKS-RL01 dhost=malware.example.com");
  ok(String(named.p?.parserUsed) === "cef", `12: the probe line reaches the CEF parser (${named.p?.parserUsed})`);
  // Lower-case: a peer hostname is canonicalised like the asset's, DNS being
  // case-insensitive. The assertion still pins that shost REACHES the column,
  // which is what this section is for.
  ok(named.np?.source?.domain === "wks-rl01", `12: shost reaches source.domain (${JSON.stringify(named.np?.source?.domain)})`);
  ok(named.np?.destination?.domain === "malware.example.com",
    `12: dhost reaches destination.domain (${JSON.stringify(named.np?.destination?.domain)})`);
  // The hyphen-separated MAC is listed on purpose. The colon form is already
  // refused by the hostname SHAPE (no colons in a host label), so asserting
  // only that one would leave the MAC branch unpinned — a line that cannot
  // fail. Windows and several vendors write `00-18-0A-AA-BB-CC`, which the
  // shape accepts and only that branch refuses.
  for (const bad of ["00:18:0A:AA:BB:CC", "00-18-0A-AA-BB-CC", "203.0.113.9", "::1", "9001"]) {
    const r = read(`dhost=${bad}`);
    ok(r.np?.destination?.domain === undefined,
      `12: ${JSON.stringify(bad)} is not a destination hostname (got ${JSON.stringify(r.np?.destination?.domain)})`);
  }
  // The asset column is NOT reordered by this: shost still wins the hostname
  // chain over the reporting device, which is the choice pack01-cef records.
  const both = read("dvchost=DESK-ENS-08 shost=WIN10-ENG-05");
  ok(both.p?.hostname === "WIN10-ENG-05", `12: the hostname chain is unchanged (${JSON.stringify(both.p?.hostname)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a typed column holds a value of its type");
