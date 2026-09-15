/**
 * A display name has a space in it, and that is the ordinary case.
 *
 * Three independent copies of one shape lived in the shared path: a value
 * pattern that accepts an OPENING quote and then forbids whitespace, so a
 * quoted value is cut at its first space even though the quotes said exactly
 * where it ended.
 *
 *   server/parsers/common.ts   _extActor        [^\s",;{}[\]|]{1,128}
 *   server/logParsers.ts       kv() backfill    [^\s",;)\]]+
 *   server/parsers/pack02…ts   two generic KV scanners   [^"\s]+
 *
 * The first two are not one vendor's parser — `_extActor` feeds the generic
 * syslog parser AND the dispatcher, and the `kv()` backfill fills the user
 * column for every non-JSON record whose parser left it empty. So
 * `user_name="John Doe"` filed the principal as "John" across the product: an
 * account that joins to nothing, that splits a threshold window instead of
 * filling one, and that reads as a different person. The two generic scanners
 * did the same to every field of every Sophos and WatchGuard record —
 * `msg="ProxyDeny: HTTP Request categories"` became the message "ProxyDeny:".
 *
 * What must NOT change is the unquoted case. The whitespace stop is
 * load-bearing there: without it `user=jdoe action=login` files "jdoe
 * action=login", and the `|` stop is what keeps a pipe-delimited record from
 * doing the same. Spaces are admitted only where the record delimited the value
 * itself. Half this file exists to hold that line.
 *
 * Usage: npx tsx tests/quoted-values-survive-their-own-spaces.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");
const { _extActor } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (l: string): any => { try { return parseLogLine(l); } catch { return null; } };

console.log("\nquoted values survive their own spaces\n");

// ── 1. The shared principal extractor ────────────────────────────────────────
{
  const QUOTED: Array<[string, string, string]> = [
    ["a display name", `device="SFW" user_name="John Doe" srcip=10.0.0.1`, "John Doe"],
    ["a domain-qualified display name", `evt user_name="CORP\\Jane Roe" action=deny`, "CORP\\Jane Roe"],
    ["a JSON principal", `{"user_name": "Jane Q Public", "action": "login"}`, "Jane Q Public"],
    ["three names", `principal="Maria de la Cruz" op=read`, "Maria de la Cruz"],
  ];
  for (const [what, line, want] of QUOTED) {
    ok(_extActor(line) === want,
      `1: ${what} arrives whole (got ${JSON.stringify(_extActor(line))}, want ${JSON.stringify(want)})`);
  }

  // The exclusions that must survive. Each of these is a way the user column
  // gets poisoned if the value is allowed to run on, and each is why the bare
  // branch keeps its original character class exactly.
  const BARE: Array<[string, string, string | undefined]> = [
    ["whitespace ends a bare value", `user=jdoe action=login result=ok`, "jdoe"],
    ["a pipe ends a bare value", `user=ACME\\jrivera|action=Question Asked|object=x`, "ACME\\jrivera"],
    ["a comma ends a bare value", `user=jdoe,action=login`, "jdoe"],
    ["a semicolon ends a bare value", `user=jdoe;action=login`, "jdoe"],
    ["a brace ends a bare value", `user=jdoe}`, "jdoe"],
    ["a quoted placeholder is still refused", `user="unknown"`, undefined],
    ["a bare placeholder is still refused", `user=-`, undefined],
  ];
  for (const [what, line, want] of BARE) {
    ok(_extActor(line) === want,
      `1: ${what} (got ${JSON.stringify(_extActor(line))}, want ${JSON.stringify(want)})`);
  }
}

// ── 2. The dispatcher's backfill, end to end ─────────────────────────────────
//
// _extActor passing is not enough: the column an analyst groups by is filled by
// a SECOND copy of the pattern, in logParsers' enrichment block. These go
// through parseLogLine so that copy is the thing under test.
{
  const r = P(`device="SFW" date=2026-08-12 time=09:15:44 timezone="UTC" device_name="XG230" log_type="Firewall" status="Deny" user_name="John Doe" srcip=198.51.100.77 dstip=10.20.30.40 src_port=44122 dst_port=3389`);
  ok(r?.user === "John Doe", `2: the user column keeps the whole display name (got ${JSON.stringify(r?.user)})`);

  const bare = P(`Aug 25 08:31:00 app01 sshd[1]: user=jdoe action=login result=ok src_ip=10.0.0.5`);
  ok(bare?.user === "jdoe",
    `2: a BARE principal still stops at whitespace — "jdoe action=login" in the user column ` +
    `would be worse than the truncation this fixes (got ${JSON.stringify(bare?.user)})`);

  // The same helper harvests addresses and ports. Those never contain spaces,
  // so the quoted branch must be inert for them.
  const net = P(`Aug 25 08:32:00 fw01 kernel: src_ip=10.0.0.9 dst_ip=203.0.113.4 src_port=1234 dst_port=443`);
  ok(net?.sourceIp === "10.0.0.9" && net?.destinationIp === "203.0.113.4",
    `2: addresses are unaffected (got ${JSON.stringify(net?.sourceIp)}, ${JSON.stringify(net?.destinationIp)})`);
}

// ── 3. The two generic KV scanners ───────────────────────────────────────────
{
  const wg = P(`<134>Aug 25 08:30:00 wgfw Firebox: msg_id="3000-0148" msg="ProxyDeny: HTTP Request categories" policy="HTTPS-Outgoing-00" src_ip=10.1.1.5 dst_ip=203.0.113.9 action="Denied by policy"`);
  ok(wg?.message === "ProxyDeny: HTTP Request categories",
    `3: WatchGuard's message is the whole message (got ${JSON.stringify(wg?.message)})`);
  ok(wg?.action === "block",
    `3: …and a two-word verdict still reaches a verdict (got ${JSON.stringify(wg?.action)})`);

  // Unquoted Sophos records must parse exactly as before — the risk in swapping
  // a generic scanner is that it changes the common case, not the rare one.
  const bare = P(`device=SFW date=2026-08-12 time=09:15:44 log_type=Firewall status=Deny user_name=jdoe srcip=198.51.100.77 dstip=10.20.30.40 src_port=44122 dst_port=3389`);
  ok(bare?.parserUsed === "sophos", `3: a bare Sophos record still routes to sophos (got ${JSON.stringify(bare?.parserUsed)})`);
  ok(bare?.user === "jdoe", `3: …with its bare principal intact (got ${JSON.stringify(bare?.user)})`);
  ok(bare?.sourceIp === "198.51.100.77", `3: …and its addresses (got ${JSON.stringify(bare?.sourceIp)})`);
}

// ── 4. Sophos states its zone in a field, like its sibling parser ────────────
//
// The same defect was fixed for the other SFOS parser two releases ago. This
// instance sits behind a different dispatch path and no corpus record reached
// it, so that round's corpus sweep could not see it. Asserted here under a
// non-UTC clock, because under TZ=UTC it cannot fail.
{
  const line = `device="SFW" date=2026-08-12 time=09:15:44 timezone="UTC" device_name="XG230" log_type="Firewall" status="Deny" srcip=198.51.100.77 dstip=10.20.30.40 src_port=44122 dst_port=3389`;
  const prev = process.env.TZ;
  for (const tz of ["UTC", "America/New_York", "Asia/Kolkata"]) {
    process.env.TZ = tz;
    const r = P(line);
    const got = r?.timestamp != null ? new Date(r.timestamp).toISOString() : null;
    ok(got === "2026-08-12T09:15:44.000Z",
      `4: under TZ=${tz} the deny keeps the firewall's own 09:15:44 UTC (got ${JSON.stringify(got)})`);
  }
  process.env.TZ = prev;
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ quotes say where a value ends; nothing else gets to decide");
