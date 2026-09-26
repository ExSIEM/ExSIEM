/**
 * The generic JSON fallback accepted a key in one naming convention and dropped
 * its sibling — in every column, not just the addresses.
 *
 * The fallback's key lists grew one spelling at a time, so they were ragged in
 * both directions — and the canonical name was among the casualties:
 *
 *     read                                    NOT read
 *     source_ip, SourceIP, sourceIPAddress    sourceIp      <- the schema's own name
 *     client_ip, ClientIP, clientIP           clientIp
 *     src_ip                                  srcIp
 *     remoteIp, RemoteIp                      remote_ip
 *     callerIp                                caller_ip
 *     remote_addr                             remoteAddress
 *     client.ip, client.ipAddress             client.ip_address
 *
 * Any JSON product with no dedicated parser therefore reached storage with no
 * peer address at all, which is what IP-keyed thresholds, geo enrichment,
 * threat-intel matching and UEBA entity resolution all run on. Measured over 34
 * real-world spellings: 9 kept, 25 lost. Now 16 kept.
 *
 * Only SIBLINGS of spellings already accepted were added. That makes the
 * existing policy consistent rather than widening it, and the policy is the one
 * already written above that code: a wrong value is worse than an empty one,
 * because an empty field cannot be counted while a fabricated one is treated as
 * real. Section 3 pins what is still refused, so "make the sweep pass" can
 * never become the reason to accept an ambiguous key.
 *
 * Usage: npx tsx tests/a-field-survives-its-own-spelling.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const IP = "203.0.113.77";
// A marker no vendor parser claims, so every probe below is answered by the
// generic JSON fallback and by nothing else. Asserted, not assumed.
const probe = (extra: Record<string, unknown>) =>
  parseLogLine(JSON.stringify({ some_unique_marker_xyz: "v", ...extra, note: "t" })) as any;

console.log("\na field survives its own spelling\n");

// ── 0. The probe really is answered by the fallback ──────────────────────────
{
  const r = probe({ sourceIp: IP });
  ok(r?.parserUsed === "json",
    `0: the probe reaches the generic JSON fallback, so these assertions are about IT ` +
    `(got ${JSON.stringify(r?.parserUsed)})`);
}

// ── 1. Both conventions of every accepted spelling ───────────────────────────
//
// Paired deliberately: each row is a spelling that WAS read next to the sibling
// that was not. If the lists go ragged again, the pair splits.
const SOURCE_KEYS = [
  "source_ip", "sourceIp", "SourceIP", "sourceIPAddress",
  "src_ip", "srcIp",
  "client_ip", "clientIp", "clientIP", "ClientIP",
  "remote_ip", "remoteIp", "RemoteIp",
  "caller_ip", "callerIp", "callerIpAddress",
  "remote_addr", "remoteAddress", "remote_address",
  "ip", "ip_address", "ipAddress", "IpAddress", "IPAddress",
];
for (const k of SOURCE_KEYS) {
  const r = probe({ [k]: IP });
  ok(r?.sourceIp === IP,
    `1: \`${k}\` reaches sourceIp (got ${JSON.stringify(r?.sourceIp)})`);
}

// ── 2. The destination list was ragged the same way ──────────────────────────
const DEST_KEYS = ["dest_ip", "dst_ip", "destination_ip", "destinationIp", "dstIp", "destIp"];
for (const k of DEST_KEYS) {
  const r = probe({ [k]: IP });
  ok(r?.destinationIp === IP,
    `2: \`${k}\` reaches destinationIp (got ${JSON.stringify(r?.destinationIp)})`);
}

// ── 3. What is still refused, and must stay refused ──────────────────────────
//
// The fix was "accept the siblings of what is already accepted", NOT "accept
// anything that looks like an address". These keys have no evidence behind them
// or are actively ambiguous, and the house rule says a wrong value is worse
// than an empty one. `hostIp` is the sharpest: it names the ASSET, not the
// peer, and filing it as sourceIp is the same asset-versus-peer confusion the
// hostname work had to undo.
const STILL_REFUSED = ["hostIp", "host_ip", "addr", "address", "peerAddress", "userIp", "deviceIp", "loginIp"];
for (const k of STILL_REFUSED) {
  const r = probe({ [k]: IP });
  ok(r?.sourceIp !== IP && r?.destinationIp !== IP,
    `3: \`${k}\` is NOT read as a peer address — no evidence, or it names something else ` +
    `(got sourceIp=${JSON.stringify(r?.sourceIp)} destinationIp=${JSON.stringify(r?.destinationIp)})`);
}

// ── 4. The nested spellings two real products actually send ──────────────────
{
  const op = probe({ client: { app_name: "1Password for Mac", ip_address: IP } });
  ok(op?.sourceIp === IP,
    `4: \`client.ip_address\` — 1Password's Events API — reaches sourceIp (got ${JSON.stringify(op?.sourceIp)})`);
  const camel = probe({ client: { ipAddress: IP } });
  ok(camel?.sourceIp === IP, `4: …and its camelCase sibling still does too`);
}

// ── 5. Two parsers that were NOT broken ──────────────────────────────────────
//
// Both were reached by probe lines I had written wrong, and both parse their
// real format correctly. Recorded here rather than "fixed": 1Password events do
// carry `category`, which my first probe omitted, and the MongoDB parser
// targets the database AUDIT log (`atype`/`param`) — not the Atlas admin-API
// event shape I had used. Pinned so the next sweep does not re-raise them.
{
  const op: any = parseLogLine(`{"uuid":"ABC123","session_uuid":"S1","timestamp":"2026-08-10T14:22:31Z","country":"US","category":"credentials_failed","type":"password_secret_bad","target_user":{"uuid":"U1","email":"alice@acme.com","name":"Alice"},"client":{"app_name":"1Password for Mac","ip_address":"203.0.113.9"}}`);
  ok(op?.parserUsed === "1password",
    `5: a real 1Password sign-in failure reaches its own parser (got ${JSON.stringify(op?.parserUsed)})`);
  ok(op?.user === "alice@acme.com" && op?.sourceIp === "203.0.113.9",
    `5: …with the account and the address (got ${JSON.stringify(op?.user)}, ${JSON.stringify(op?.sourceIp)})`);

  const mdb: any = parseLogLine(`{"atype":"authenticate","ts":{"$date":"2026-08-10T14:22:31.123Z"},"local":{"ip":"10.0.0.5","port":27017},"remote":{"ip":"203.0.113.9","port":51234},"users":[],"roles":[],"param":{"user":"alice","db":"admin","mechanism":"SCRAM-SHA-256"},"result":18}`);
  ok(mdb?.parserUsed === "mongodb",
    `5: a real MongoDB audit authenticate reaches its own parser (got ${JSON.stringify(mdb?.parserUsed)})`);
  ok(mdb?.user === "alice" && mdb?.sourceIp === "203.0.113.9",
    `5: …with the account and the peer (got ${JSON.stringify(mdb?.user)}, ${JSON.stringify(mdb?.sourceIp)})`);
  ok(mdb?.action !== undefined && mdb.action !== "allow",
    `5: …and result 18 does not read as permitted (got ${JSON.stringify(mdb?.action)})`);
}

// ── 6. The other four columns had the same raggedness ───────────────────────
//
// The address lists were not special; every key list in the fallback grew one
// spelling at a time. Measured the same way: `user_name` and `UserName` were
// read and `userName` was not; `upn` was read and `UPN` was not; `action` was
// read and `Action` was not; `protocol` was read and `Protocol` was not;
// `MachineName` was read and `machineName` was not; and `port` accepted three
// spellings out of nine.
const SIBLINGS: Array<[string, string, string | number]> = [
  ["user", "userName", "alice"], ["user", "Username", "alice"],
  ["user", "user_principal_name", "alice"], ["user", "UPN", "alice"],
  ["user", "user_name", "alice"], ["user", "UserName", "alice"], ["user", "upn", "alice"],
  ["action", "Action", "block"], ["action", "eventAction", "block"], ["action", "event_action", "block"],
  ["protocol", "Protocol", "tcp"], ["protocol", "Proto", "tcp"], ["protocol", "proto", "tcp"],
  ["hostname", "Hostname", "web-01"], ["hostname", "HostName", "web-01"], ["hostname", "hostName", "web-01"],
  ["hostname", "host_name", "web-01"], ["hostname", "Computer", "web-01"],
  ["hostname", "ComputerName", "web-01"], ["hostname", "computerName", "web-01"],
  ["hostname", "computer_name", "web-01"], ["hostname", "machineName", "web-01"],
  ["hostname", "machine_name", "web-01"], ["hostname", "MachineName", "web-01"],
  ["port", "Port", 4443], ["port", "destination_port", 4443], ["port", "destinationPort", 4443],
  ["port", "DestinationPort", 4443], ["port", "dstPort", 4443], ["port", "dport", 4443],
  ["port", "dst_port", 4443], ["port", "dest_port", 4443],
];
for (const [col, key, val] of SIBLINGS) {
  const r = probe({ [key]: val });
  ok(String(r?.[col]) === String(val),
    `6: \`${key}\` reaches ${col} (got ${JSON.stringify(r?.[col])})`);
}

// ── 7. And what must NOT be read into those columns ─────────────────────────
//
// The rule is "siblings of spellings already accepted", not "anything that
// sounds close". These are DIFFERENT fields, and reading them would invent a
// value rather than report one.
const NOT_SIBLINGS: Array<[string, string, string | number, string]> = [
  ["action", "status", 403, "an HTTP status is not a verdict"],
  ["action", "result", "ok", "`result` is its own field, with its own vocabulary"],
  ["action", "outcome", "success", "so is `outcome`"],
  ["action", "verdict", "clean", "and `verdict`"],
  ["user", "subject", "Re: invoice", "a subject may be an email's subject line"],
  ["user", "login", "alice", "neither lane reads it, so there is no precedent to be consistent with"],
  ["user", "userid", "u-1234", "an id is not a principal"],
  ["user", "user_id", "u-1234", "nor is this one"],
  // `host` is read here already; `Host` is not, on purpose. In a JSON web log
  // it is the HTTP Host header — the destination the client asked for, not the
  // machine that wrote the line.
  ["hostname", "Host", "attacker.example", "an HTTP Host header names the destination, not the emitter"],
];
for (const [col, key, val, why] of NOT_SIBLINGS) {
  const r = probe({ [key]: val });
  ok(String(r?.[col]) !== String(val),
    `7: \`${key}\` is NOT read into ${col} — ${why} (got ${JSON.stringify(r?.[col])})`);
}

// ── 8. The two fallback lanes must agree about the same logical key ─────────
//
// There are TWO generic fallbacks — one for JSON, one for text `key=value` —
// and they had drifted apart. A record's user, address, port or protocol
// therefore depended on which ENCODING the vendor happened to ship, for the
// same logical field.
//
// This section also records a correction. One release ago the JSON lane was
// given a refusal list that included `account` and `principal`, on the grounds
// that an account may name a tenant and that neither had "an accepted sibling
// to be consistent with". The second half was factually wrong — the KV lane
// has always read `account`, `accountname` and `principal` into this column —
// and the first half is not borne out: every real corpus line using those keys
// carries a person or a service account (pfischer, svc_sql, root, jsmith,
// jdoe@EXAMPLE.COM), never a tenant. The lanes are aligned to the one that had
// the precedent, and the refusal assertions that claimed otherwise are gone.
//
// Asserted as AGREEMENT rather than as two lists, so a key taught to one lane
// and not the other fails on the disagreement itself.
{
  const bothLanes = (key: string, val: string, col: string) => {
    const j = probe({ [key]: val }) as any;
    const k = parseLogLine(`uniqmarkerxyz=1 ${key}=${val} note=t`) as any;
    return [j?.[col], k?.[col]];
  };
  const SHARED: Array<[string, string, string]> = [
    ["user", "account", "alice"], ["user", "account_name", "alice"], ["user", "principal", "alice"],
    ["user", "upn", "alice"], ["user", "user_name", "alice"], ["user", "username", "alice"],
    ["sourceIp", "client_ip", "203.0.113.77"], ["sourceIp", "caller_ip", "203.0.113.77"],
    ["sourceIp", "ip_address", "203.0.113.77"], ["sourceIp", "remote_ip", "203.0.113.77"],
    ["sourceIp", "source_ip", "203.0.113.77"],
    ["protocol", "ip_proto", "tcp"], ["protocol", "ipproto", "tcp"], ["protocol", "proto", "tcp"],
  ];
  for (const [col, key, val] of SHARED) {
    const [j, k] = bothLanes(key, val, col);
    ok(String(j) === String(val) && String(k) === String(val),
      `8: \`${key}\` reaches ${col} in BOTH lanes ` +
      `(json ${JSON.stringify(j)}, kv ${JSON.stringify(k)})`);
  }
  // Ports: the KV lane names them differently enough that the shared set is
  // its own list.
  for (const key of ["dst_port", "dest_port", "destination_port", "dport"]) {
    const j = probe({ [key]: 4443 }) as any;
    const k = parseLogLine(`uniqmarkerxyz=1 ${key}=4443 note=t`) as any;
    ok(j?.port === 4443 && k?.port === 4443,
      `8: \`${key}\` reaches port in BOTH lanes (json ${JSON.stringify(j?.port)}, kv ${JSON.stringify(k?.port)})`);
  }
  // And both lanes must keep refusing the same things.
  for (const key of ["login", "userid", "user_id"]) {
    const j = probe({ [key]: "alice" }) as any;
    const k = parseLogLine(`uniqmarkerxyz=1 ${key}=alice note=t`) as any;
    ok(j?.user !== "alice" && k?.user !== "alice",
      `8: \`${key}\` is refused by BOTH lanes (json ${JSON.stringify(j?.user)}, kv ${JSON.stringify(k?.user)})`);
  }
}

// ── 9. CEF defines a short name AND a full name for the same field ──────────
//
// The third lane. CEF's dictionary gives most keys two spellings — `src` and
// `sourceAddress`, `dpt` and `destinationPort`, `suser` and `sourceUserName` —
// and products emit either; ArcSight's own SDK writes the full form. The two
// ADDRESSES already accepted both, which is the intent, but every other field
// accepted only the short name, so a producer using full names lost its port,
// user, protocol, host and action. `deviceAction` was the sharpest: it fell
// through to the CEF header's event Name, so the record carried a confident
// wrong verdict rather than an empty one.
//
// LEEF was swept the same way and needed nothing — all of `src`, `dst`,
// `dstPort`, `dstport`, `usrName`, `proto` and `identHostName` were already
// read. Recorded so the next sweep does not re-open it.
{
  const cef = (ext: string) =>
    parseLogLine("CEF:0|TestVendor|TestProduct|1.0|100|Some Event|5|" + ext) as any;
  const PAIRS: Array<[string, string, string, string]> = [
    ["sourceIp", "src", "sourceAddress", "203.0.113.77"],
    ["destinationIp", "dst", "destinationAddress", "198.51.100.5"],
    ["port", "dpt", "destinationPort", "4443"],
    ["user", "suser", "sourceUserName", "alice"],
    ["user", "duser", "destinationUserName", "bob"],
    ["protocol", "proto", "transportProtocol", "tcp"],
    ["hostname", "dvchost", "deviceHostName", "web-01"],
    ["hostname", "shost", "sourceHostName", "cli-01"],
    ["hostname", "dhost", "destinationHostName", "srv-01"],
  ];
  for (const [col, shortKey, fullKey, val] of PAIRS) {
    for (const key of [shortKey, fullKey]) {
      const r = cef(`${key}=${val}`);
      ok(String(r?.[col]) === val,
        `9: CEF \`${key}\` reaches ${col} (got ${JSON.stringify(r?.[col])})`);
    }
  }
  // `act` and `deviceAction` both normalise, so they are asserted on the
  // normalised value rather than the literal.
  for (const key of ["act", "deviceAction"]) {
    const r = cef(`${key}=blocked`);
    ok(r?.action === "block",
      `9: CEF \`${key}\` reaches action as a verdict (got ${JSON.stringify(r?.action)})`);
    ok(r?.action !== "Some Event",
      `9: …and does NOT fall through to the header's event Name`);
  }

  // The ordering inside `hostname` is a recorded decision — source/destination
  // host ahead of the reporting device, because for an EDR event the endpoint is
  // the asset, not the console. Accepting the full names must not change it.
  const both = cef(`shost=cli-01 dvchost=console-01`);
  ok(both?.hostname === "cli-01",
    `9: the shost-before-dvchost ordering is unchanged (got ${JSON.stringify(both?.hostname)})`);
  const bothFull = cef(`sourceHostName=cli-01 deviceHostName=console-01`);
  ok(bothFull?.hostname === "cli-01",
    `9: …and the full-name spellings keep the same ordering (got ${JSON.stringify(bothFull?.hostname)})`);

  // The schema carries one port and it is the destination, so the SOURCE port
  // must not land there under either spelling.
  for (const key of ["spt", "sourcePort"]) {
    const r = cef(`${key}=51234`);
    ok(r?.port !== 51234,
      `9: CEF \`${key}\` is NOT read as the record's port — that column is the destination ` +
      `(got ${JSON.stringify(r?.port)})`);
  }

  // LEEF, unchanged and pinned.
  const leef = (ext: string) =>
    parseLogLine("LEEF:2.0|TestVendor|TestProduct|1.0|100|^|" + ext) as any;
  const LEEF: Array<[string, string, string]> = [
    ["sourceIp", "src", "203.0.113.77"], ["destinationIp", "dst", "198.51.100.5"],
    ["port", "dstPort", "4443"], ["port", "dstport", "4443"],
    ["user", "usrName", "alice"], ["protocol", "proto", "tcp"],
    ["hostname", "identHostName", "web-01"],
  ];
  for (const [col, key, val] of LEEF) {
    const r = leef(`${key}=${val}`);
    ok(String(r?.[col]) === val, `9: LEEF \`${key}\` reaches ${col} (got ${JSON.stringify(r?.[col])})`);
  }
}

// ── 10. A wrapped event is still an event ───────────────────────────────────
//
// The nested reads had grown as a hand-rolled CROSS-PRODUCT of envelope and
// key: `detail.sourceIPAddress`, `detail.clientIp` and `detail.callerIp` were
// read, `detail.source_ip` was not; `data.srcip`, `data.src_ip` and
// `data.client_ip` were read, `data.ip` was not. Every pair someone happened to
// hit got added, so the gap was combinatorial and widened whenever either list
// grew. Measured: a record carrying `source_ip` and `user` one level down
// inside nineteen real envelope names lost BOTH fields — 0 of 19 found.
//
// One rule now: descend into a named envelope and apply the same key lists the
// top level uses. Applied LAST, so nothing that already resolved can change.
{
  const wrapped = (o: Record<string, unknown>) =>
    parseLogLine(JSON.stringify({ some_unique_marker_xyz: "v", ...o })) as any;
  const IP = "203.0.113.77";

  const ENVELOPES = ["detail", "data", "event", "properties", "Properties", "attributes",
    "details", "context", "record", "payload", "_source", "body", "entry", "log", "logEvent", "fields"];
  for (const env of ENVELOPES) {
    const r = wrapped({ [env]: { source_ip: IP, user: "alice" } });
    ok(r?.sourceIp === IP && r?.user === "alice",
      `10: an event wrapped in \`${env}\` keeps its peer and its actor ` +
      `(got ${JSON.stringify(r?.sourceIp)}, ${JSON.stringify(r?.user)})`);
  }

  // Real shapes, named so a reader can tell what each one is.
  const SHAPES: Array<[string, Record<string, unknown>, string, string | undefined]> = [
    ["Filebeat wrapping ECS", { _source: { client: { ip: IP }, user: { name: "alice" } } }, IP, "alice"],
    ["EventBridge", { detail: { source_ip: IP, user: "alice" } }, IP, "alice"],
    ["Splunk HEC", { event: { src_ip: IP, username: "alice" } }, IP, "alice"],
    ["Azure", { properties: { clientIp: IP, userPrincipalName: "alice@acme.com" } }, IP, "alice@acme.com"],
    ["Fluentd", { record: { remote_addr: IP, account: "alice" } }, IP, "alice"],
    ["Okta-style actor inside an envelope", { detail: { actor: { alternateId: "alice@acme.com" } } }, undefined as any, "alice@acme.com"],
  ];
  for (const [what, o, wantIp, wantUser] of SHAPES) {
    const r = wrapped(o);
    if (wantIp) ok(r?.sourceIp === wantIp, `10: ${what} — peer (got ${JSON.stringify(r?.sourceIp)})`);
    if (wantUser) ok(r?.user === wantUser, `10: ${what} — actor (got ${JSON.stringify(r?.user)})`);
  }

  // The same cleanups the flat paths do, applied inside an envelope.
  ok(wrapped({ data: { client_ip: `${IP}:54321` } })?.sourceIp === IP,
    `10: a MongoDB-style ip:port inside an envelope loses the port, not the address`);
  ok(wrapped({ detail: { x_forwarded_for: `${IP}, 10.0.0.1` } })?.sourceIp === IP,
    `10: an XFF chain inside an envelope yields the origin, not the whole list`);
  ok(wrapped({ detail: { dest_ip: "198.51.100.5" } })?.destinationIp === "198.51.100.5",
    `10: a destination one level down reaches destinationIp`);

  // What is NOT descended into, and why. This is an allow-list with a product
  // behind each entry, not "any object" — descending into an arbitrary
  // sub-object is how a destination gets read as a source, or a lookup result
  // gets read as the event.
  for (const env of ["result", "doc", "json", "raw", "content"]) {
    const r = wrapped({ [env]: { source_ip: IP, user: "alice" } });
    ok(r?.sourceIp !== IP,
      `10: \`${env}\` is NOT descended into — no product grounding, and a result may hold a ` +
      `lookup's answer rather than the event (got ${JSON.stringify(r?.sourceIp)})`);
  }

  // `name` is the actor one level deeper and an event's name one level up.
  // Reading it at envelope level would put a confident wrong principal in the
  // record, which is worse than an empty field.
  ok(wrapped({ detail: { name: "SomeEventName" } })?.user === undefined,
    `10: \`detail.name\` is an event's name, not a person ` +
    `(got ${JSON.stringify(wrapped({ detail: { name: "SomeEventName" } })?.user)})`);
  ok(wrapped({ detail: { user: { name: "alice" } } })?.user === "alice",
    `10: …while \`detail.user.name\` is the actor`);

  // The descent must not override an answer an earlier path already gave.
  //
  // This is asserted against a NESTED earlier path, not a top-level key, and
  // the difference matters: a top-level `source_ip` is resolved by the
  // dispatcher's own chain before this module is consulted at all, so an
  // assertion built on one passes no matter what this module does. Verified by
  // sabotage — inverting the precedence here left the top-level version green.
  // `client.ip` is resolved by THIS module, one line above the descent, so the
  // two can actually compete.
  const both = wrapped({ client: { ip: "10.0.0.1" }, detail: { source_ip: IP } });
  ok(both?.sourceIp === "10.0.0.1",
    `10: an earlier nested path still wins over an envelope (got ${JSON.stringify(both?.sourceIp)})`);
  const bothUser = wrapped({ user: { name: "bob" }, detail: { user: "alice" } });
  ok(bothUser?.user === "bob",
    `10: …and likewise for the actor (got ${JSON.stringify(bothUser?.user)})`);
}

// ── 11. Severity, and the two scales that run in opposite directions ────────
//
// The fallback read exactly two spellings, `level` and `severity`. The schema
// REQUIRES a level, so everything else did not go missing — it came out `info`.
// That is worse than an absent field: an empty one cannot be counted, but a
// confident `info` sits below every alerting threshold while the product
// plainly said ERROR. Measured: ECS `log.level`, ECS
// `log.syslog.severity.name`, OTel `severityText`, and even bare `Level`,
// `LogLevel` and `loglevel` all arrived as `info`.
{
  const lvl = (o: Record<string, unknown>) =>
    (parseLogLine(JSON.stringify({ some_unique_marker_xyz: "v", ...o, msg: "x" })) as any)?.level;

  for (const o of [
    { level: "error" }, { severity: "error" }, { log_level: "error" },
    { Level: "error" }, { LogLevel: "error" }, { logLevel: "error" }, { loglevel: "error" },
    { Severity: "error" }, { severity_label: "ERROR" }, { severityLabel: "ERROR" },
    { severityText: "ERROR" }, { SeverityText: "ERROR" },
    { log: { level: "error" } }, { log: { syslog: { severity: { name: "err" } } } },
  ]) {
    ok(lvl(o) === "error",
      `11: a stated ERROR reaches level from ${JSON.stringify(o)} (got ${JSON.stringify(lvl(o))})`);
  }

  // The syslog scale runs the OTHER WAY: 0 is an emergency, 7 is debug. The one
  // number accepted here is a field DEFINED as that code, and it is mapped
  // explicitly — handing it to normalizeLevel, which reads a bare number on the
  // CEF scale where higher is worse, would turn an emergency into a debug line.
  // These expectations match what the syslog3164 PRI decoder already produces.
  const CODE: Array<[number, string]> = [
    [0, "error"], [1, "error"], [2, "error"], [3, "error"],
    [4, "warn"], [5, "warn"], [6, "info"], [7, "debug"],
  ];
  for (const [code, want] of CODE) {
    const got = lvl({ log: { syslog: { severity: { code } } } });
    ok(got === want,
      `11: syslog severity code ${code} is ${want}, not the CEF reading of the same number ` +
      `(got ${JSON.stringify(got)})`);
  }
  // The inversion, stated as its own assertion: code 0 must NOT be debug.
  ok(lvl({ log: { syslog: { severity: { code: 0 } } } }) !== "debug",
    `11: an emergency is not a debug line`);
  ok(lvl({ log: { syslog: { severity: { code: 7 } } } }) !== "error",
    `11: …and a debug line is not an emergency`);

  // A code outside 0..7 is not a syslog code, so it is ignored rather than
  // guessed at. Note this is protected twice over — the explicit range check,
  // and the fact that indexing the table out of bounds yields undefined — so a
  // sabotage that only removes the range check leaves these green. The sabotage
  // that reds them is CLAMPING the index, which is the mistake a reader would
  // actually make.
  for (const code of [8, -1, 99, 3.5]) {
    ok(lvl({ log: { syslog: { severity: { code } } } }) === "info",
      `11: an out-of-range code (${code}) is ignored, not guessed (got ${JSON.stringify(lvl({ log: { syslog: { severity: { code } } } }))})`);
  }

  // Refused, and not an oversight.
  ok(lvl({ event: { severity: 7 } }) === "info",
    `11: ECS \`event.severity\` is refused — ECS defines it as the PRODUCT's own severity and ` +
    `fixes no direction, so any reading is a guess (got ${JSON.stringify(lvl({ event: { severity: 7 } }))})`);
  // The value here is 9, chosen so the assertion can actually fail. OTel 9 means
  // INFO; read on the CEF scale the same number is an ERROR. A first draft used
  // 17, which normalizeLevel maps to `info` anyway — so accepting the field
  // changed nothing observable and the assertion was decoration. Found by
  // sabotage, which is what the sabotage step is for.
  ok(lvl({ severityNumber: 9 }) === "info",
    `11: OTel \`severityNumber\` is refused — its 1..24 range OVERLAPS the CEF scale with the ` +
    `opposite meaning (OTel 9 is INFO, but 9 read on the CEF scale is an ERROR), so a number ` +
    `alone cannot say which scale it is on (got ${JSON.stringify(lvl({ severityNumber: 9 }))})`);

  // And a product that states its level outright is unaffected by any of this.
  ok(lvl({ level: "debug", Level: "error" }) === "debug",
    `11: a stated \`level\` still wins over a case variant (got ${JSON.stringify(lvl({ level: "debug", Level: "error" }))})`);
}

// ── 12. The two remaining REQUIRED columns with a confident wrong default ────
//
// `level` was the first of these: required by the schema, so a spelling it did
// not read came out `info` rather than empty. `source` and `category` are the
// same shape. A product whose name sat under any other key arrived as the
// literal string "json" — unfilterable and attributed to nothing — and a record
// whose product said "authentication" under a different key arrived as
// "application", a wrong value in a column used for filtering and grouping.
//
// Only rows the FALLBACK answers count here. Two probe keys that looked like
// gaps, `source_type` and `service_name`, are claimed by parseVectorJson and
// parseKongB221Json — dedicated parsers, not this lane — so they are excluded
// from the finding rather than "fixed".
{
  const lane = (o: Record<string, unknown>) => {
    const r = parseLogLine(JSON.stringify({ some_unique_marker_xyz: "v", ...o, msg: "x" })) as any;
    return r;
  };

  for (const k of ["source", "service", "product", "Product", "vendor", "Vendor", "sourcetype",
                   "logSource", "log_source", "deviceProduct", "device_product", "serviceName"]) {
    const r = lane({ [k]: "MyProduct" });
    ok(r?.parserUsed === "json", `12: the \`${k}\` probe is answered by the fallback, not a vendor parser`);
    ok(r?.source === "MyProduct",
      `12: \`${k}\` names the log source instead of the literal "json" (got ${JSON.stringify(r?.source)})`);
  }

  for (const k of ["category", "Category", "type", "Type", "event_type", "eventType",
                   "event_category", "eventCategory", "facility"]) {
    const r = lane({ [k]: "authentication" });
    ok(r?.category === "authentication",
      `12: a stated "authentication" under \`${k}\` reaches category instead of "application" ` +
      `(got ${JSON.stringify(r?.category)})`);
  }

  // `kind` is refused. ECS defines `event.kind` as a small fixed vocabulary —
  // alert, event, metric, state, signal — saying what KIND of record this is,
  // not what domain it belongs to. A different field, not another spelling.
  ok(lane({ kind: "authentication" })?.category === "application",
    `12: \`kind\` is NOT read as a category — ECS event.kind is its own vocabulary ` +
    `(got ${JSON.stringify(lane({ kind: "authentication" })?.category)})`);
  ok(lane({ event: { kind: "authentication" } })?.category === "application",
    `12: …nor is \`event.kind\``);

  // Widening category is only safe because a value outside the house vocabulary
  // answers undefined and falls through. If that stopped holding, every new key
  // would become a route for junk into a filtering column.
  for (const junk of ["SomeRandomProductString", "ComputerPolicyFinished", "", "42"]) {
    ok(lane({ eventType: junk })?.category === "application",
      `12: a non-house value under a newly-read key does not land in category ` +
      `(${JSON.stringify(junk)} -> ${JSON.stringify(lane({ eventType: junk })?.category)})`);
  }

  // Precedence is unchanged, which is deliberate and recorded rather than
  // decided: the existing order prefers a MACHINE name over a PRODUCT name in
  // the source column. That is arguably backwards for a column that attributes
  // the log source, but changing it moves records that resolve today, so it
  // needs its own evidence. Pinned so it cannot change by accident either way.
  ok(lane({ hostname: "web-01", product: "MyProduct" })?.source === "web-01",
    `12: hostname still outranks product in the source column — recorded, not endorsed ` +
    `(got ${JSON.stringify(lane({ hostname: "web-01", product: "MyProduct" })?.source)})`);
  ok(lane({ category: "firewall", eventType: "authentication" })?.category === "firewall",
    `12: a stated \`category\` still outranks \`eventType\``);
}

// ── 13. The last required column, and the one that was never set at all ─────
//
// `message` is required and its fallback is a raw JSON DUMP, so a product whose
// sentence sat under another spelling did not lose it — it buried it. The column
// an analyst reads showed serialised JSON instead of "Failed login for user
// alice from 203.0.113.9". Fifteen spellings did that, including `Message` (what
// Windows and Azure write), `short_message` (REQUIRED by GELF, so every Graylog
// shipper) and `@message` (Logstash).
//
// `application` was not set by this lane AT ALL. That column is optional, so the
// old behaviour was an honest absence rather than a wrong value — which is why
// it is fixed here and not filed as the same severity as the rest.
{
  const SENT = "Failed login for user alice from 203.0.113.9";
  const lane = (o: Record<string, unknown>) =>
    parseLogLine(JSON.stringify({ some_unique_marker_xyz: "v", ...o })) as any;

  for (const k of ["message", "msg", "log", "Message", "MSG", "MessageText", "messageText",
                   "logMessage", "eventMessage", "event_message", "@message",
                   "short_message", "full_message"]) {
    const r = lane({ [k]: SENT });
    ok(r?.parserUsed === "json", `13: the \`${k}\` probe is answered by the fallback`);
    ok(r?.message === SENT,
      `13: the sentence under \`${k}\` reaches the message column instead of a JSON dump ` +
      `(got ${JSON.stringify(String(r?.message).slice(0, 44))})`);
  }

  // GELF specifies short_message as the summary and full_message as the long
  // form with the backtrace, so the summary wins when both are present.
  ok(lane({ short_message: "summary line", full_message: "summary line\n  at foo()\n  at bar()" })?.message
      === "summary line",
    `13: GELF's short_message outranks full_message`);

  // REFUSED, each because it names something narrower or different. A JSON dump
  // is ugly but it does not misrepresent which field is the event's sentence.
  const REFUSED: Array<[string, string]> = [
    ["description", "in a vulnerability record this is static prose about the finding, not a narrative"],
    ["summary", "same"],
    ["reason", "a fragment presented as the whole message"],
    ["text", "no specification behind it — whatever the producer felt like"],
  ];
  for (const [k, why] of REFUSED) {
    const r = lane({ [k]: SENT });
    ok(r?.message !== SENT,
      `13: \`${k}\` is NOT read as the message — ${why} (got ${JSON.stringify(String(r?.message).slice(0, 40))})`);
  }

  // The application column, which this lane never populated.
  for (const k of ["application", "app", "appName", "app_name", "AppName", "program",
                   "processName", "process_name", "ProcessName"]) {
    ok(lane({ [k]: "nginx", message: SENT })?.application === "nginx",
      `13: \`${k}\` names the producing program ` +
      `(got ${JSON.stringify(lane({ [k]: "nginx", message: SENT })?.application)})`);
  }
  ok(lane({ process: { name: "nginx" }, message: SENT })?.application === "nginx",
    `13: …and so does ECS \`process.name\``);

  // `service` is refused here on purpose: the source chain already claims it,
  // and filing one value as both the log source and the producing program states
  // twice over something the record said once.
  const svc = lane({ service: "nginx", message: SENT });
  ok(svc?.source === "nginx" && svc?.application === undefined,
    `13: \`service\` names the source, not also the application ` +
    `(source ${JSON.stringify(svc?.source)}, application ${JSON.stringify(svc?.application)})`);

  // A stated `message` still wins over every alternative.
  ok(lane({ message: "the real one", Message: "a variant", short_message: "another" })?.message === "the real one",
    `13: a stated \`message\` outranks the alternatives`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a field is read whichever way the vendor spelled its key");
