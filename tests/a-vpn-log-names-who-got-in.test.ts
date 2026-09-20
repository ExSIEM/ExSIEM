/**
 * Two VPN parsers existed and could not be reached by the lines that matter.
 *
 * strongSwan's dispatch required an outcome word — `established|failed|
 * deleting|rekeying` — ON TOP of the charon marker. An IPsec log exists to
 * answer two questions, and neither record contains any of those words:
 *
 *   authentication of 'CN=alice' with RSA signature successful   who got in
 *   received AUTHENTICATION_FAILED notify error                  who was refused
 *
 * The second is the sharper failure. `\bfailed\b` cannot match inside
 * `AUTHENTICATION_FAILED`, because `_` is a word character and there is no
 * boundary before `FAILED`. So a gate that names `failed` still missed every
 * IKE authentication failure. `IKE_SA … deleted` (not `deleting`) and the EAP
 * identity lines went the same way — all to generic syslog, with no vpn
 * category, no user and no action.
 *
 * OpenVPN's gate listed `TLS Auth Error`, which is a DIFFERENT message from
 * `TLS Error:` — and `TLS Error: TLS handshake failed` is the line an OpenVPN
 * server writes most when a client cannot get in. Both of its common forms
 * reached `raw`. Separately, parseOpenVPN's own comment has always claimed it
 * matches "the user/ip:port prefix that openvpn-server stamps each line with";
 * nothing implemented it, and that prefix is what carries the USERNAME on every
 * per-client line.
 *
 * Measured: of 15 real lines across the two products, 8 reached no vendor
 * parser. Blast radius over the whole corpus after widening both gates: 0
 * records changed, so nothing was stolen from another parser.
 *
 * Usage: npx tsx tests/a-vpn-log-names-who-got-in.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { _OPENVPN_CLIENT_PREFIX } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\na vpn log names who got in\n");

// ── 1. The strongSwan records the outcome vocabulary excluded ────────────────
const CHARON: Array<[string, string]> = [
  ["a successful RSA authentication — who got in",
   `Aug 10 14:22:31 vpn-01 charon: 12[IKE] authentication of 'CN=alice' with RSA signature successful`],
  ["AUTHENTICATION_FAILED, which \\bfailed\\b cannot match",
   `Aug 10 14:22:31 vpn-01 charon: 12[IKE] received AUTHENTICATION_FAILED notify error`],
  ["a session torn down — `deleted`, not `deleting`",
   `Aug 10 14:22:31 vpn-01 charon: 16[IKE] IKE_SA vpn[1] deleted`],
  ["the EAP identity being offered",
   `Aug 10 14:22:31 vpn-01 charon: 12[IKE] EAP-Identity 'alice' received`],
  ["config matching, which names both peers",
   `Aug 10 14:22:31 vpn-01 charon: 09[CFG] looking for peer configs matching 10.0.0.1[%any]...203.0.113.9[CN=alice]`],
  // The two that always worked, kept so a future narrowing cannot pass by
  // dropping the ones that used to fail.
  ["an IKE_SA established (worked before)",
   `Aug 10 14:22:31 vpn-01 charon: 12[IKE] IKE_SA vpn[1] established between 10.0.0.1[CN=gw]...203.0.113.9[CN=alice]`],
  ["a CHILD_SA established (worked before)",
   `Aug 10 14:22:31 vpn-01 charon: 13[IKE] CHILD_SA net-1{1} established with SPIs c1a2b3c4_i d4e5f6a7_o`],
];
for (const [what, line] of CHARON) {
  const rec: any = parseLogLine(line);
  ok(rec?.parserUsed === "strongswan",
    `1: ${what} — reaches the strongSwan parser (got ${JSON.stringify(rec?.parserUsed)})`);
}

// ── 2. The OpenVPN records that reached `raw` ────────────────────────────────
const OVPN: Array<[string, string, string | undefined]> = [
  ["TLS Error: TLS handshake failed",
   `Fri Aug 10 14:22:31 2026 alice/203.0.113.9:1194 TLS Error: TLS handshake failed`, "203.0.113.9"],
  ["TLS Error: key negotiation timed out",
   `Fri Aug 10 14:22:31 2026 alice/203.0.113.9:1194 TLS Error: TLS key negotiation failed to occur within 60 seconds`, "203.0.113.9"],
  ["an inactivity restart, which only the client prefix identifies",
   `Fri Aug 10 14:22:31 2026 alice/203.0.113.9:1194 [alice] Inactivity timeout (--ping-restart), restarting`, "203.0.113.9"],
  ["the initial TLS packet (worked before)",
   `Fri Aug 10 14:22:31 2026 203.0.113.9:1194 TLS: Initial packet from [AF_INET]203.0.113.9:1194, sid=1a2b3c4d`, "203.0.113.9"],
  ["AUTH_FAILED sent to the client (worked before)",
   `Fri Aug 10 14:22:31 2026 alice/203.0.113.9:1194 SENT CONTROL [alice]: 'AUTH_FAILED' (status=1)`, "203.0.113.9"],
  ["an expired certificate (worked before)",
   `Fri Aug 10 14:22:31 2026 alice/203.0.113.9:1194 VERIFY ERROR: depth=0, error=certificate has expired: CN=alice`, "203.0.113.9"],
];
for (const [what, line, wantIp] of OVPN) {
  const rec: any = parseLogLine(line);
  ok(rec?.parserUsed === "openvpn",
    `2: ${what} — reaches the OpenVPN parser (got ${JSON.stringify(rec?.parserUsed)})`);
  ok(rec?.sourceIp === wantIp,
    `2: …and keeps the client address ${wantIp} (got ${JSON.stringify(rec?.sourceIp)})`);
}

// ── 3. The client prefix is specified, not loose ─────────────────────────────
//
// It is an OR arm of the dispatch gate, so anything it matches is claimed for
// OpenVPN. A pattern that merely looked for a slash would steal URLs, paths and
// CIDR blocks from every other parser.
{
  const YES = [
    `Fri Aug 10 14:22:31 2026 alice/203.0.113.9:1194 anything`,
    `Fri Aug  1 09:05:00 2026 a/10.0.0.1:1 x`,
  ];
  const NO = [
    `Fri Aug 10 14:22:31 2026 GET /api/v1/users HTTP/1.1`,        // a path, not a client
    `Aug 10 14:22:31 host app: 10.0.0.0/24 blocked`,              // CIDR, and no year
    `Fri Aug 10 14:22:31 2026 alice/not-an-ip:1194 x`,            // not a dotted quad
    `Fri Aug 10 14:22:31 2026 alice/203.0.113.9 x`,               // no port
    `alice/203.0.113.9:1194 x`,                                    // no ctime stamp
  ];
  for (const s of YES) {
    ok(_OPENVPN_CLIENT_PREFIX.test(s), `3: the client prefix matches ${JSON.stringify(s.slice(0, 48))}`);
  }
  for (const s of NO) {
    ok(!_OPENVPN_CLIENT_PREFIX.test(s), `3: …and does NOT match ${JSON.stringify(s.slice(0, 48))}`);
  }
}

// ── 4. Three products whose real lines reached no parser at all ──────────────
//
// vsftpd, Unbound and chronyd. Each is asserted on the fields a record is
// useful for, not merely on being claimed by a parser.
{
  const fail: any = parseLogLine(`Fri Aug 10 14:22:31 2026 [pid 812] [alice] FAIL LOGIN: Client "203.0.113.9"`);
  ok(fail?.parserUsed === "vsftpd", `4: a vsftpd failed login is parsed (got ${JSON.stringify(fail?.parserUsed)})`);
  ok(fail?.user === "alice", `4: …and names the account tried (got ${JSON.stringify(fail?.user)})`);
  ok(fail?.sourceIp === "203.0.113.9", `4: …and the client (got ${JSON.stringify(fail?.sourceIp)})`);
  ok(fail?.category === "authentication", `4: …as authentication (got ${JSON.stringify(fail?.category)})`);
  ok(fail?.action !== undefined && fail.action !== "allow",
    `4: …and does not read as permitted (got ${JSON.stringify(fail?.action)})`);

  // A bare CONNECT states that a control channel opened and nothing else.
  // vsftpd has not decided anything yet, so no verdict may be invented — the
  // same rule the observer-parsers gate enforces elsewhere.
  const conn: any = parseLogLine(`Fri Aug 10 14:22:31 2026 [pid 811] CONNECT: Client "203.0.113.9"`);
  ok(conn?.parserUsed === "vsftpd", `4: a vsftpd CONNECT is parsed`);
  ok(conn?.action === undefined,
    `4: …and invents no verdict for it (got ${JSON.stringify(conn?.action)})`);

  const up: any = parseLogLine(
    `Fri Aug 10 14:22:31 2026 [pid 812] [alice] OK UPLOAD: Client "203.0.113.9", "/srv/ftp/payroll.csv", 4821 bytes, 1.23Kbyte/sec`);
  ok(up?.category === "file", `4: an upload is a file event, not an auth one (got ${JSON.stringify(up?.category)})`);
  ok(String(up?.fields?.filePath) === "/srv/ftp/payroll.csv",
    `4: …and names the file (got ${JSON.stringify(up?.fields?.filePath)})`);

  const dns: any = parseLogLine(`Aug 10 14:22:31 dns-01 unbound[812:0] info: 10.0.0.5 evil.example. A IN`);
  ok(dns?.parserUsed === "unbound", `4: an Unbound query is parsed (got ${JSON.stringify(dns?.parserUsed)})`);
  ok(dns?.category === "dns", `4: …as dns`);
  ok(dns?.sourceIp === "10.0.0.5", `4: …and names the client that asked (got ${JSON.stringify(dns?.sourceIp)})`);
  // The trailing dot is unbound's; an indicator has to join across sources.
  ok(String(dns?.fields?.dnsQuery) === "evil.example",
    `4: …and the query keeps no trailing dot (got ${JSON.stringify(dns?.fields?.dnsQuery)})`);

  const step: any = parseLogLine(`Aug 10 14:22:31 ntp-01 chronyd[812]: System clock wrong by 1.234567 seconds, adjustment started`);
  ok(step?.parserUsed === "chronyd", `4: a chronyd clock step is parsed (got ${JSON.stringify(step?.parserUsed)})`);
  ok(step?.level === "warn", `4: …at warn, because a moving clock breaks every time window (got ${JSON.stringify(step?.level)})`);
  ok(String(step?.fields?.clockOffsetSeconds) === "1.234567",
    `4: …and keeps how far it moved (got ${JSON.stringify(step?.fields?.clockOffsetSeconds)})`);
  const sel: any = parseLogLine(`Aug 10 14:22:31 ntp-01 chronyd[812]: Selected source 192.168.1.1`);
  ok(sel?.level === "info", `4: …while ordinary source selection stays info (got ${JSON.stringify(sel?.level)})`);
}

// ── 5. The dispatch prefilter keys on a literal the LINE carries ─────────────
//
// `NG.has(...)` is a NECESSARY condition: if the literal is absent from the
// line the parser is never consulted. Keying it on the product's NAME is the
// trap — vsftpd never writes "vsftpd" in its own log, and a gate hashed on that
// name is unreachable while looking entirely correct. This was caught here,
// after the parser was written and before it shipped.
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
  const src = readFileSync(join(ROOT, "server/logParsers.ts"), "utf8");
  const ng3 = (s: string) =>
    ((s.charCodeAt(0) & 255) << 16) | ((s.charCodeAt(1) & 255) << 8) | (s.charCodeAt(2) & 255);

  // Every `NG.has(N) && /*lit:a,b*/` pair must agree: each literal's first
  // 3-gram has to be one of the numbers guarding it.
  const pairs = [...src.matchAll(/((?:NG\.has\(\d+\)\s*\|\|\s*)*NG\.has\(\d+\))\)?\s*&&\s*\/\*lit:([^*]+)\*\//g)];
  ok(pairs.length > 50, `5: the prefilter pairs were found (${pairs.length})`);
  const bad: string[] = [];
  for (const m of pairs) {
    const nums = new Set([...m[1].matchAll(/NG\.has\((\d+)\)/g)].map((x) => Number(x[1])));
    for (const lit of m[2].split(",").map((x) => x.trim()).filter((x) => x.length >= 3)) {
      if (!nums.has(ng3(lit.toLowerCase()))) bad.push(`${lit} -> ${ng3(lit.toLowerCase())} not in {${[...nums]}}`);
    }
  }
  ok(bad.length === 0,
    `5: every prefilter hash matches the literal it claims to stand for ` +
    `(${bad.length} mismatched: ${bad.slice(0, 3).join(" | ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the records that say who got in, and who was refused, reach a parser");
