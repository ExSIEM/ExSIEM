/**
 * A daemon that logs via syslog still writes its own format.
 *
 * MySQL, Redis, nginx, libvirt and Exim all offer a syslog destination. When one
 * is configured, the daemon's native line becomes the syslog MESSAGE — so every
 * vendor gate, anchored on that native format, looks at the wrong offset and
 * declines. The line then reached the last-resort BSD-syslog normalization,
 * which keeps the framing and the first address and drops the rest.
 *
 * The <PRI> form did not have this problem: step 5 of the dispatcher strips the
 * envelope and re-runs the dispatcher on the payload, precisely so "vendor-
 * specific parsers get their shot". The bare BSD branch never did. So the same
 * record parsed two different ways depending on whether the relay happened to
 * emit a priority — `<27>Aug 23 … mysqld[4412]: … Access denied for user
 * 'root'@'203.0.113.9'` named root, and the identical line without `<27>` named
 * nobody. A failed database login losing its account is the cost, and it applied
 * to every daemon in that list.
 *
 * The fix gives the BSD branch step 5's re-dispatch, with step 5's guards and
 * step 5's ordering (tag-bearing candidate first — for many vendors the syslog
 * tag is the only thing identifying the product). It cannot steal from a vendor
 * gate: it runs after all of them have already declined the full line.
 *
 * Usage: npx tsx tests/daemon-logs-relayed-via-syslog.test.ts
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
const parse = (line: string) => { try { return parseLogLine(line) as any; } catch { return null; } };

console.log("\ndaemon logs relayed via syslog\n");

// ── 1. Bare and relayed reach the same parser ────────────────────────────────
//
// Each pair is one product's native line, then the same line as the daemon's own
// syslog destination emits it — the real program tag, not a synthetic wrapper.
const PAIRS: Array<[string, string, string, string]> = [
  ["mysql-error", "a failed root login from an outside address",
   `2026-08-23T02:11:04.556677Z 0 [ERROR] [MY-010311] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)`,
   `Aug 23 02:11:04 db-prod-02 mysqld[4412]: 2026-08-23T02:11:04.556677Z 0 [ERROR] [MY-010311] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)`],
  ["nginx-error", "an upstream refusal naming the client",
   `2026/08/15 09:12:33 [error] 2938#2938: *18273 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.9`,
   `Aug 15 09:12:33 web-01 nginx: 2026/08/15 09:12:33 [error] 2938#2938: *18273 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.9`],
  ["redis", "a server lifecycle line",
   `34521:M 15 Aug 2026 14:22:31.456 * Ready to accept connections tcp`,
   `Aug 15 14:22:31 cache-01 redis[34521]: 34521:M 15 Aug 2026 14:22:31.456 * Ready to accept connections tcp`],
];
for (const [parser, what, bare, relayed] of PAIRS) {
  const b = parse(bare), r = parse(relayed);
  ok(b?.parserUsed === parser,
    `1: ${parser} — ${what} — the BARE line is the baseline (got ${JSON.stringify(b?.parserUsed)}); ` +
    `if this fails the comparison below proves nothing`);
  if (b?.parserUsed !== parser) continue;
  ok(r?.parserUsed === parser,
    `1: ${parser} — ${what} — the RELAYED line reaches the same parser ` +
    `(got ${JSON.stringify(r?.parserUsed)})`);
  ok(String(r?.user ?? "") === String(b?.user ?? ""),
    `1: ${parser} — relaying does not change who the record is about ` +
    `(bare ${JSON.stringify(b?.user)} vs relayed ${JSON.stringify(r?.user)})`);
  ok(String(r?.sourceIp ?? "") === String(b?.sourceIp ?? ""),
    `1: ${parser} — nor the source address ` +
    `(bare ${JSON.stringify(b?.sourceIp)} vs relayed ${JSON.stringify(r?.sourceIp)})`);
  ok(r?.level === b?.level,
    `1: ${parser} — nor the severity (bare ${JSON.stringify(b?.level)} vs relayed ${JSON.stringify(r?.level)})`);
}

// ── 2. The two relay framings agree ──────────────────────────────────────────
//
// This is the asymmetry the change removes, stated directly: a relay that emits
// a priority and one that does not must not produce different records.
{
  const BODY = `2026-08-23T02:11:04.556677Z 0 [ERROR] [MY-010311] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)`;
  const withPri = parse(`<27>Aug 23 02:11:04 db-prod-02 mysqld[4412]: ${BODY}`);
  const noPri = parse(`Aug 23 02:11:04 db-prod-02 mysqld[4412]: ${BODY}`);
  ok(withPri?.parserUsed === noPri?.parserUsed,
    `2: the same record parses the same way with and without a <PRI> ` +
    `(${JSON.stringify(withPri?.parserUsed)} vs ${JSON.stringify(noPri?.parserUsed)})`);
  ok(noPri?.user === "root",
    `2: …and names root either way (got ${JSON.stringify(noPri?.user)})`);
}

// ── 3. The syslog header still supplies the asset ────────────────────────────
//
// The inner parse cannot see the header, so the host has to survive the
// re-dispatch. It is the only place the emitting machine is named.
{
  const r = parse(`Aug 23 02:11:04 db-prod-02 mysqld[4412]: 2026-08-23T02:11:04.556677Z 0 [ERROR] [MY-010311] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)`);
  ok(r?.hostname === "db-prod-02",
    `3: the server named in the syslog header survives the re-dispatch ` +
    `(got ${JSON.stringify(r?.hostname)})`);
}

// ── 4. An un-vendored daemon still gets the generic shape ────────────────────
//
// The re-dispatch must not turn every BSD line into a false vendor hit. A line
// no parser recognises has to keep falling through exactly as before.
{
  const r = parse(`Aug 23 02:11:04 app-07 myhomegrownd[91]: widget reconciliation finished in 41ms`);
  ok(r?.parserUsed === "syslog3164-bsd",
    `4: an unrecognised daemon line still lands on the generic normalization ` +
    `(got ${JSON.stringify(r?.parserUsed)})`);
  ok(r?.hostname === "app-07" && r?.application === "myhomegrownd",
    `4: …with its framing intact (host ${JSON.stringify(r?.hostname)}, app ${JSON.stringify(r?.application)})`);
}

// ── 5. MySQL's audit records name the client they came from ──────────────────
//
// Separate from the dispatch change and pre-existing: parseMySQLAudit read the
// host into its message text and set no typed column, and only understood the
// `user@host` spelling — MySQL writes aborted connections as
// `user: 'x' host: 'y'`, with no `@` anywhere.
{
  const aborted = parse(`Aug 23 02:12:00 db-prod-02 mysqld[4412]: 2026-08-23T02:12:00.100000Z 12 [Note] [MY-010914] [Server] Aborted connection 12 to db: 'appdb' user: 'appuser' host: '203.0.113.9' (Got an error reading communication packets)`);
  ok(aborted?.user === "appuser",
    `5: the account on an aborted connection (got ${JSON.stringify(aborted?.user)})`);
  ok(aborted?.sourceIp === "203.0.113.9",
    `5: …and the client address reaches a typed column, not just the message ` +
    `(got ${JSON.stringify(aborted?.sourceIp)})`);
  const atForm = parse(`2026-08-23T02:11:04.556677Z 0 [Audit] [MY-010311] [Server] CONNECT for user 'app'@'10.4.9.5' status=0 mysql`);
  ok(atForm?.sourceIp === "10.4.9.5",
    `5: …and the user@host spelling still works (got ${JSON.stringify(atForm?.sourceIp)})`);
}

// ── 6. MySQL's system-log sink states no timestamp of its own ───────────────
//
// `log_sink_syseventlog` leaves the time to syslog, so the server emits only
// `[ERROR] [MY-010311] [Server] …`. Every dispatcher alternative for MySQL began
// with a timestamp, so a server configured that way reached no parser that could
// read it — the SAME failed root login, on the other shape. The gate now also
// accepts MySQL's own `[MY-` + six digits error code, which identifies the
// product without inferring anything from a token invented for a probe.
{
  const DENIED = `[ERROR] [MY-010311] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)`;
  for (const [how, line] of [
    ["relayed", `Aug 23 02:11:04 db-prod-02 mysqld[4412]: ${DENIED}`],
    ["bare payload", DENIED],
  ] as Array<[string, string]>) {
    const r = parse(line);
    ok(r?.parserUsed === "mysql-error",
      `6: the syseventlog shape (${how}) reaches mysql-error (got ${JSON.stringify(r?.parserUsed)})`);
    if (r?.parserUsed !== "mysql-error") continue;
    ok(r?.user === "root", `6: …and names root (${how}, got ${JSON.stringify(r?.user)})`);
    ok(r?.sourceIp === "203.0.113.9", `6: …and the address (${how}, got ${JSON.stringify(r?.sourceIp)})`);
    ok(r?.level === "error", `6: …at error (${how}, got ${JSON.stringify(r?.level)})`);
  }
  // The relayed form has a time to take; the bare payload states none, and
  // ingest time is the honest answer rather than a guess.
  const relayed = parse(`Aug 23 02:11:04 db-prod-02 mysqld[4412]: ${DENIED}`);
  const ts = relayed?.timestamp instanceof Date ? relayed.timestamp : new Date(String(relayed?.timestamp));
  ok(Math.abs(ts.getTime() - Date.now()) > 60_000,
    `6: the relayed record takes the syslog envelope's time, not ingest time (got ${ts.toISOString()})`);
  // A line WITHOUT MySQL's error code must not be claimed on the severity alone.
  const notMysql = parse(`[ERROR] [Server] something entirely unrelated happened`);
  ok(notMysql?.parserUsed !== "mysql-error",
    `6: a bracketed severity without the MY- code is not claimed as MySQL ` +
    `(got ${JSON.stringify(notMysql?.parserUsed)})`);
}

// ── 7. Exim transactions survive the relay ──────────────────────────────────
//
// parseExim's transaction branch was anchored to `^`, so a forwarded line fell
// to the rejection branch below it — which is written for connection events and
// reads no sender or recipient. Every relayed Exim transaction arrived with no
// `user` at all, on the parser for the mail transfer agent itself.
{
  const PAIRS: Array<[string, string, string, string]> = [
    ["inbound", "billing@vendor.example",
     `2026-08-10 14:22:31 1sK9f3-0008e7-Ac <= billing@vendor.example H=mail99.vendor.example [203.0.113.99] P=esmtp S=4211`,
     `Aug 10 14:22:31 mail01 exim[9912]: 2026-08-10 14:22:31 1sK9f3-0008e7-Ac <= billing@vendor.example H=mail99.vendor.example [203.0.113.99] P=esmtp S=4211`],
    ["delivery", "amcguire@acme.example",
     `2026-08-10 14:22:35 1sK9f3-0008e7-Ac => amcguire@acme.example R=dnslookup T=remote_smtp H=mx.acme.example [10.44.0.25]`,
     `Aug 10 14:22:35 mail01 exim[9912]: 2026-08-10 14:22:35 1sK9f3-0008e7-Ac => amcguire@acme.example R=dnslookup T=remote_smtp H=mx.acme.example [10.44.0.25]`],
  ];
  for (const [dir, addr, bare, relayed] of PAIRS) {
    const b = parse(bare), r = parse(relayed);
    ok(b?.user === addr, `7: the BARE ${dir} transaction is the baseline (got ${JSON.stringify(b?.user)})`);
    ok(r?.user === addr,
      `7: the RELAYED ${dir} transaction still names the address ` +
      `(got ${JSON.stringify(r?.user)})`);
    ok(r?.action === b?.action,
      `7: …and the same direction (bare ${JSON.stringify(b?.action)} vs relayed ${JSON.stringify(r?.action)})`);
  }
  // The un-anchoring keys on exim's own tag, so a date inside a SUBJECT cannot
  // start a phantom transaction.
  const subject = parse(
    `Aug 10 14:22:40 mail01 exim[9912]: 1sK9f4-0008e8-Bd H=[203.0.113.99] F=<a@b.example> rejected RCPT <c@d.example>: relay not permitted T="2026-08-10 09:00:00 meeting <= agenda"`);
  ok(subject?.parserUsed === "exim" && subject?.action !== "receive",
    `7: a date written inside a subject does not become a transaction ` +
    `(parser ${JSON.stringify(subject?.parserUsed)}, action ${JSON.stringify(subject?.action)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a relayed daemon record parses like the daemon's own line");
