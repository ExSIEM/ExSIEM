/**
 * On an email-security verdict, the party inside the organisation is the RECIPIENT.
 *
 * Nine parsers put the sender in `user`. On a product whose job is to judge
 * messages malicious, the sender of anything it blocked is by definition the
 * adversary — the corpus carries `from_address=alerts@paypa1.com` on a
 * Credential_Phishing rule, and `sender=attacker@evil.io` on a phishing verdict.
 *
 * `user` is the pivot: 81 shipped threshold rules group by it. With the attacker
 * there, a phishing run against fifty staff collapses into ONE principal with
 * fifty events — which can trip an insider-threshold on an address that does not
 * exist in the directory — while the fifty mailboxes that were actually targeted
 * appear nowhere, and "show me what reached this employee" returns nothing.
 *
 * Five of the nine had already extracted the recipient and were printing it into
 * the message before dropping it from the identity column. Area 1 was subtler
 * still: its comment states this rule verbatim and its expression ends
 * `?? sender`, so on the flat per-message shape it emits — which carries no
 * recipient — every record fell through to the attacker anyway.
 *
 * Where a product names no recipient at all, the sender does NOT become the
 * principal by default. It moves to `fields.senderAddress`, which is where the
 * already-correct parsers in this repo put it, and `user` is left empty: naming
 * the wrong party is worse than naming none.
 *
 * Usage: npx tsx tests/email-principal-is-the-recipient.test.ts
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

console.log("\nemail principal is the recipient\n");

// ── 1. The recipient is named, so it is the principal ────────────────────────
//
// Each case names its parser. A dispatch change that routes the line somewhere
// else fails here rather than silently making the identity assertion vacuous —
// two probes in this round did exactly that before being caught.
const ATTACKER = "attacker@evil.io";
const WITH_RECIPIENT: Array<[string, string, string, string]> = [
  ["sublime-security", "cfo@corp.com", "alerts@paypa1.com",
   'sublimesecurity: message_id=<zz99@x.com> rule=Credential_Phishing action=block from_address=alerts@paypa1.com to_address=cfo@corp.com sublime_score=88'],
  ["sublime-security-json", "cfo@corp.com", "alerts@paypa1.com",
   '{"rule":{"name":"Credential_Phishing","score":0.95},"action":"block","message":{"from":{"email":"alerts@paypa1.com"},"to":[{"email":"cfo@corp.com"}]},"created_at":"2026-08-05T10:00:00Z"}'],
  ["fortimail", "finance@corp.com", ATTACKER,
   'date=2026-08-05 time=10:00:00 device_id="FE100D3915" client_ip=198.51.100.7 disposition=quarantine sender=attacker@evil.io recipient=finance@corp.com subject="Invoice"'],
  ["parseExchangeOnlineSyslog", "cfo@corp.com", ATTACKER,
   'ExchangeOnline transport: event=BlockMessage sender=attacker@evil.io recipient=cfo@corp.com rule=Impersonation action=quarantine subject=Urgent wire'],
  ["mimecast-syslog", "ap@corp.com", ATTACKER,
   'mimecast: from=<attacker@evil.io> to=<ap@corp.com> status=reject action=block'],
  ["parseArea1EmailJson", "cfo@corp.com", ATTACKER,
   '{"area1_version":"1.0","final_disposition":"MALICIOUS","phish_score":"95","campaign_id":"CMP-4402","sender":"attacker@evil.io","recipients":["cfo@corp.com"]}'],
  ["parseBarracudaB233Json", "ap@corp.com", ATTACKER,
   '{"barracuda_ess_id":"BESS-2","barracuda_email_threat":"phishing","severity":"high","sender":"attacker@evil.io","recipient":"ap@corp.com","subject":"Invoice"}'],
];
for (const [parser, recipient, sender, line] of WITH_RECIPIENT) {
  const r = parse(line);
  ok(r?.parserUsed === parser,
    `1: the probe still routes to ${parser} (got ${JSON.stringify(r?.parserUsed)}) — ` +
    `otherwise the identity assertion below proves nothing`);
  if (r?.parserUsed !== parser) continue;
  ok(r?.user === recipient,
    `1: ${parser} — the principal is the RECIPIENT ${JSON.stringify(recipient)} ` +
    `(got ${JSON.stringify(r?.user)})`);
  ok(r?.user !== sender,
    `1: ${parser} — and is never the sender ${JSON.stringify(sender)}`);
}

// ── 1c. Exchange message tracking: the direction decides ─────────────────────
//
// A tracking row is a message HOP, not a verdict, so the principal is the sender
// on outbound mail and the recipient on inbound. That was only decidable once
// `direction` became trustworthy — see 1d.
{
  const msgtrk = (dir: string, sender: string, recip: string, evt = "SEND") => [
    "2026-08-10T14:22:31.847Z", "10.44.0.25", "mx-01.acme.example", "203.0.113.99", "mail99.partner.example",
    "08D9F3C1B2D8E7A;2026-08-10T14:22:31.512Z;0", "mx-01\\Default mx-01", "SMTP", evt, "48213",
    "<9f3c1b2d@acme.example>", "9f3c1b2d-8e7a-4c0e-9a2d-5f81c6b0d213", recip, "250 2.1.5 OK", "812048", "1", "", "",
    "Q3 numbers", sender, "bounce@acme.example", "", dir, "9f3c1b2d-8e7a", "203.0.113.99", "10.44.0.25"].join(",");

  const inbound = parse(msgtrk("Incoming", ATTACKER, "amcguire@acme.example", "FAIL"));
  ok(inbound?.parserUsed === "exchange", `1c: the inbound row routes to exchange (got ${JSON.stringify(inbound?.parserUsed)})`);
  ok(inbound?.user === "amcguire@acme.example",
    `1c: on INBOUND mail the principal is the recipient (got ${JSON.stringify(inbound?.user)})`);
  ok(String(inbound?.fields?.senderAddress) === ATTACKER,
    `1c: …and the outside address is kept as senderAddress (got ${JSON.stringify(inbound?.fields?.senderAddress)})`);

  for (const dir of ["Originating", "Outgoing"]) {
    const out = parse(msgtrk(dir, "cfo@acme.example", "partner@vendor.example"));
    ok(out?.user === "cfo@acme.example",
      `1c: on OUTBOUND mail (${dir}) the principal is still the sender (got ${JSON.stringify(out?.user)})`);
  }
  // Unknown direction keeps the previous behaviour rather than guessing.
  const unknown = parse(msgtrk("", "cfo@acme.example", "partner@vendor.example"));
  ok(unknown?.user === "cfo@acme.example",
    `1c: an unreadable direction keeps the old default instead of guessing (got ${JSON.stringify(unknown?.user)})`);
}

// ── 1d. …and the direction is read from something that identifies itself ─────
//
// The column read was only ever safe if the row really is MSGTRK. `_msgtrkSplit`
// checked the column COUNT and nothing else, so a 33-column export of a
// different layout cleared the floor and every positional read landed on the
// wrong field — directionality came back "MAILEDGE01", a SERVER NAME. The schema
// is now confirmed by the source/event-id vocabularies the parser file already
// documents as unambiguous, and when the row is not MSGTRK the direction comes
// from Exchange Online's named `FromEntity:` token instead of a position.
{
  const notMsgtrk = ["2026-07-02T14:15:22.331Z", "203.0.113.77", "MAILEDGE01", "10.10.5.20", "MBX01",
    ";RECEIVE;SMTP;<a1@vendor.example>;250", "08DA1234ABCD5678", "1", "203.0.113.77", "10.10.5.20", "Invoice",
    "sender@vendor.example", "{recipient@example.com}", "RECEIVE", "SMTP", "", "45211", "1", "", "", "Invoice",
    "sender@vendor.example", "MAILEDGE01", "", "ToEntity:Hosted;FromEntity:Internet", "", "", "", "", "", "", ""].join(",");
  const r = parse(notMsgtrk);
  ok(r?.parserUsed === "exchange", `1d: the non-MSGTRK export still parses (got ${JSON.stringify(r?.parserUsed)})`);
  ok(r?.fields?.direction !== "MAILEDGE01",
    `1d: a server name never reaches the direction field (got ${JSON.stringify(r?.fields?.direction)})`);
  ok(r?.fields?.direction === "Incoming",
    `1d: FromEntity:Internet names the direction without any positional guess ` +
    `(got ${JSON.stringify(r?.fields?.direction)})`);
  ok(r?.user === "recipient@example.com",
    `1d: …so this inbound row names the recipient too (got ${JSON.stringify(r?.user)})`);
}

// ── 2. No recipient means no principal, not the attacker ─────────────────────
const SENDER_ONLY: Array<[string, string, string]> = [
  ["parseVadeSecureJson", ATTACKER,
   '{"vade_version":"3.0","filter_verdict":"blocked","threat_category":"phishing","message_id":"<a1@mx.corp.com>","spam_score":"9.2","sender":"attacker@evil.io"}'],
  ["parseAgariEmailJson", "newsletter@lookalike.io",
   '{"agari_version":"2.1","policy_action":"quarantine","dmarc_result":"fail","policy_evaluated":"p=quarantine","header_from":"newsletter@lookalike.io"}'],
  ["parseArea1EmailJson", ATTACKER,
   '{"area1_version":"1.0","final_disposition":"MALICIOUS","phish_score":"95","campaign_id":"CMP-4401","sender":"attacker@evil.io"}'],
  ["parseBarracudaB233Json", ATTACKER,
   '{"barracuda_ess_id":"BESS-1","barracuda_email_threat":"phishing","severity":"high","sender":"attacker@evil.io","subject":"Invoice"}'],
];
for (const [parser, sender, line] of SENDER_ONLY) {
  const r = parse(line);
  ok(r?.parserUsed === parser, `2: the probe still routes to ${parser} (got ${JSON.stringify(r?.parserUsed)})`);
  if (r?.parserUsed !== parser) continue;
  ok(r?.user == null,
    `2: ${parser} — a record naming no recipient leaves the principal EMPTY rather than ` +
    `promoting the sender (got ${JSON.stringify(r?.user)})`);
  ok(String(r?.fields?.senderAddress) === sender,
    `2: …and the sender is not lost — it is in fields.senderAddress ` +
    `(got ${JSON.stringify(r?.fields?.senderAddress)})`);
}

// ── 3. The Fortinet CEF parser serves mail AND network subtypes ──────────────
//
// One `user` expression covers every Fortinet product this function recognises,
// so reordering `recipient` ahead of `sender` had to be checked against the
// non-mail subtypes it also feeds. A FortiGate traffic record has no recipient
// and must be untouched.
{
  const mail = parse('date=2026-08-05 time=10:00:00 devname="FortiMail-400E" devid="FE100D3915" type="emailfilter" subtype="spam" action="quarantine" sender="attacker@evil.io" recipient="finance@corp.com" subject="Invoice"');
  ok(mail?.parserUsed === "fortinet-fortimail", `3: the FortiMail probe routes to fortinet-fortimail (got ${JSON.stringify(mail?.parserUsed)})`);
  ok(mail?.user === "finance@corp.com",
    `3: a FortiMail spam verdict names the RECIPIENT (got ${JSON.stringify(mail?.user)})`);

  const fw = parse('date=2026-08-05 time=10:00:00 devname="FGT-01" devid="FG100D" type="traffic" subtype="forward" action="deny" srcip=10.0.0.5 dstip=8.8.8.8 user="jsmith"');
  ok(fw?.parserUsed === "fortinet-fortigate", `3: the FortiGate probe routes to fortinet-fortigate (got ${JSON.stringify(fw?.parserUsed)})`);
  ok(fw?.user === "jsmith",
    `3: …and a FortiGate traffic record, which has no recipient, is UNCHANGED ` +
    `(got ${JSON.stringify(fw?.user)})`);
}

// ── 4. No email-security parser leaves an attacker in the identity column ────
//
// Ground truth over the corpus rather than a pinned list: any record whose
// `fields.senderAddress` equals its `user` is a parser that picked the sender.
//
// `exchange` was exempt from this when the check was written, because message
// tracking needed a direction-aware identity and `direction` could return a
// server name. Both are fixed (1c, 1d), the exemption is gone, and the assertion
// now covers every parser that names a sender.
{
  const { readFileSync, readdirSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const dir = join(dirname(fileURLToPath(import.meta.url)), "fixtures/parser-corpus");
  let checked = 0;
  const guilty: string[] = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const line = typeof c === "string" ? c : c?.line;
      if (typeof line !== "string") continue;
      const r = parse(line);
      const sender = r?.fields?.senderAddress;
      if (!sender) continue;
      checked++;
      if (r?.user && String(r.user) === String(sender)) guilty.push(`${r.parserUsed} (${sender})`);
    }
  }
  console.log(`  corpus records carrying a senderAddress: ${checked}; ` +
    `naming the sender as principal: ${guilty.length}`);
  ok(guilty.length === 0,
    `4: NO parser names its own senderAddress as the principal, with no exemptions ` +
    `(${guilty.slice(0, 5).join(", ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the mailbox inside the organisation is the principal, not the address that wrote to it");
