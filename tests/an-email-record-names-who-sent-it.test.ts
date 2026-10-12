/** ExSIEM — release regression test. */
/**
 * Who sent it, to whom, about what — the `email.*` section was empty.
 *
 *     email.from.address  3    email.to.address  6
 *     email.subject       5    email.message_id  2        of 3,255 records
 *
 * 105 records are email records by parser or category, and 40 name a sender in
 * their own line, 37 a recipient, 25 a subject and 23 a message id. Phishing
 * triage, BEC detection and exfiltration-by-mail all pivot on exactly these
 * four — group by sender domain, count distinct recipients of one subject,
 * follow a Message-ID from the gateway to the mailbox — and every one resolved
 * to "" on all but a handful. Now 36 / 32 / 18 / 16.
 *
 * Same shape as the cloud section, the source port and the rule columns: the
 * ExNorm ingest lists already name these keys and almost no parser hands them
 * over. What is DIFFERENT here is that the keys are generic. `from`, `to`,
 * `sender`, `subject` and `message_id` are each used for something that is not
 * an email, by products with nothing to do with mail, so a bare harvest on
 * those names is not a near-miss — it is wrong on records it has no business
 * touching. The fifteen the witness refuses, every one from the corpus:
 *
 *   · pingfederate  `subject="jdoe@example.com"`      a SAML/OIDC subject
 *   · suricata      `subject="CN=www.example.com"`    a TLS certificate subject
 *   · snare-windows `Subject: Security ID: …`         the Windows audit block
 *   · parseWindowsProcessCreateJson  same, on a 4688
 *   · nats-server-json / parseNatsSyslog  `subject=NTS-9001`   a message topic
 *   · watchguard    `msg_id="3000-0148"`  its own log id, on 5 records
 *   · parseGCPPubSubJson  `msgid=1`       a Pub/Sub message id
 *   · parseJFrogArtifactoryJson  `subject=x`   a placeholder
 *   · parseTrellixATDJson  `subject={`         a serialiser artifact
 *   · docker-event  `from=nginx:1.25`     an IMAGE
 *
 * PingFederate is the one that settles the design: its subject is shaped
 * exactly like an email address, so "the value looks like an email" is not a
 * usable witness either. The record has to witness ITSELF as an email record,
 * and it can do so two ways — by naming an address-shaped value under a from/to
 * key, or by carrying a house category that maps to ECS `email`. The first
 * admits the Symantec DLP record (`MessageType=SMTP Sender=insider@example.com
 * Subject="card list"`, filed under house category `security`); the second
 * admits Barracuda, Proofpoint, Office 365 and Cofense records whose sender
 * sits under a spelling no list knows. Together they admit 87 and refuse 15.
 *
 * Usage: npx tsx tests/an-email-record-names-who-sent-it.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");
const { ecsCategoriesForHouseCategory } = await import("@shared/logCategory");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nan email record names who sent it\n");

type Rec = { file: string; line: string; p: any; np: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      // `let p: any`, not `= null`: the catch `continue`s, so the initializer is
      // dead and the lint ratchet counts it (this file took the ratchet over its
      // baseline and `main` has been red on it since ac97c8e).
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { np = undefined; }
      records.push({ file: f, line, p, np });
    }
  }
}
ok(records.length > 3000, `0: the corpus parsed (${records.length} records)`);

const read = (line: string) => {
  const p = parseLogLine(line);
  return { p, np: normalizeParsedLine(p!, undefined, line) as any };
};
const addrs = (np: any, side: "from" | "to"): string[] => {
  const v = np?.email?.[side]?.address;
  return v === undefined ? [] : (Array.isArray(v) ? v.map(String) : [String(v)]);
};

// ── 1. The four columns are populated ─────────────────────────────────────
{
  const n = (f: () => boolean[]) => f().filter(Boolean).length;
  const from = records.filter((r) => addrs(r.np, "from").length).length;
  const to = records.filter((r) => addrs(r.np, "to").length).length;
  const subj = records.filter((r) => typeof r.np?.email?.subject === "string" && r.np.email.subject).length;
  const msg = records.filter((r) => typeof r.np?.email?.message_id === "string" && r.np.email.message_id).length;
  ok(from >= 36, `1: email.from.address on ${from} records (floor 36, was 3)`);
  ok(to >= 32, `1: email.to.address on ${to} records (floor 32, was 6)`);
  ok(subj >= 18, `1: email.subject on ${subj} records (floor 18, was 5)`);
  ok(msg >= 16, `1: email.message_id on ${msg} records (floor 16, was 2)`);
  void n;
}

// ── 2. Every stored address is an address, and its record states it ───────
{
  let checked = 0, misshaped = 0, untraceable = 0;
  const SHAPE = /^[^\s@<>",;]{1,96}@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;
  const ex: string[] = [];
  for (const r of records) {
    for (const side of ["from", "to"] as const) {
      for (const a of addrs(r.np, side)) {
        checked++;
        if (!SHAPE.test(a)) { misshaped++; ex.push(`${r.p.parserUsed}: ${side}=${JSON.stringify(a)}`); continue; }
        if (!r.line.toLowerCase().includes(a.toLowerCase())) {
          untraceable++;
          if (ex.length < 5) ex.push(`${r.p.parserUsed} (${r.file}): ${side}=${JSON.stringify(a)} not in its own record`);
        }
      }
    }
  }
  ok(checked >= 60, `2: ${checked} stored addresses to check`);
  ok(misshaped === 0, `2: every one is an email address (${misshaped})\n      ${ex.slice(0, 4).join("\n      ")}`);
  ok(untraceable === 0, `2: every one appears in its own record (${untraceable})\n      ${ex.slice(0, 4).join("\n      ")}`);
  // Same for the two text fields.
  let textChecked = 0, textUntraceable = 0;
  for (const r of records) {
    for (const v of [r.np?.email?.subject, r.np?.email?.message_id]) {
      if (typeof v !== "string" || !v) continue;
      textChecked++;
      if (!r.line.includes(v)) textUntraceable++;
    }
  }
  ok(textChecked >= 30, `2: ${textChecked} stored subjects and message ids to check`);
  ok(textUntraceable === 0, `2: every one appears in its own record (${textUntraceable})`);
}

// ── 3. The address witness reads a non-email-category record ──────────────
//
// A Symantec DLP incident is filed under house category `security`, and it is
// an email record because it says so: `MessageType=SMTP`, a sender and a
// recipient.
{
  const dlp = read('Jul  2 14:59:30 dlp-enforce01 SymantecDLP: IncidentID=889201 PolicyName="PCI - Credit Card Numbers" Severity=High Status=New MessageType=SMTP Sender=insider@example.com Recipients=external@gmail.com Subject="card list" MatchCount=240');
  ok(ecsCategoriesForHouseCategory(dlp.p?.category) === undefined
     || !(ecsCategoriesForHouseCategory(dlp.p?.category) ?? []).includes("email"),
    `3: the DLP record's house category is not an email one (${dlp.p?.category})`);
  ok(addrs(dlp.np, "from").includes("insider@example.com"),
    `3: …and its sender is still read (got ${JSON.stringify(addrs(dlp.np, "from"))})`);
  ok(dlp.np?.email?.subject === "card list",
    `3: …and its subject, because the address witnessed the record (got ${JSON.stringify(dlp.np?.email?.subject)})`);
}

// ── 4. The house-category witness reads a record with no catchable address ─
{
  const cofense = records.find((r) => r.p.parserUsed === "cofense" && r.np?.email?.subject);
  ok(cofense !== undefined, `4: a Cofense record's subject is read from its category alone`);
  ok((ecsCategoriesForHouseCategory(cofense?.p?.category) ?? []).includes("email"),
    `4: …and its category is the witness (${cofense?.p?.category})`);
  // `email_threat` had to reach the category table for this to work at all:
  // five Barracuda records are email records and nothing else could tell.
  ok(JSON.stringify(ecsCategoriesForHouseCategory("email_threat")) === JSON.stringify(["email"]),
    `4: email_threat maps to ECS email (got ${JSON.stringify(ecsCategoriesForHouseCategory("email_threat"))})`);
  const barracuda = records.find((r) => r.p.parserUsed === "barracuda-json" && r.np?.email?.subject);
  ok(barracuda !== undefined, `4: …so the Barracuda email_threat record is read`);
}

// ── 5. THE FIFTEEN REFUSALS, by name ──────────────────────────────────────
//
// Each line below is a real corpus record. None of them is an email record and
// none may acquire an email field.
{
  const cases: Array<[string, string]> = [
    ["a SAML subject", 'Jul  2 10:15:42 sso-01 PingFederate: event=AUTHN_ATTEMPT subject="jdoe@example.com" adapter=HTMLForm status=success ip=203.0.113.5'],
    ["a TLS certificate subject", '{"timestamp":"2026-07-02T14:23:15.000000-0700","flow_id":555666777,"event_type":"tls","src_ip":"10.0.0.20","src_port":51844,"dest_ip":"93.184.216.34","dest_port":443,"tls":{"subject":"CN=www.example.com","issuerdn":"C=US, O=Let\'s Encrypt","version":"TLS 1.3"}}'],
    ["a NATS message topic", '{"server":"nats-1","type":"publish","subject":"NTS-9001","client_id":44,"size":812}'],
    ["a WatchGuard log id", '<134>Aug 18 02:14:33 fw-edge-02 WatchGuard: msg_id="3000-0148" msg="ProxyDeny: blocked GET http://invoice-payments-secure.example/pay" src_ip=10.1.1.5 dst_ip=203.0.113.9 action="Denied by policy"'],
    ["a Pub/Sub message id", '{"resource":{"type":"pubsub_subscription"},"jsonPayload":{"message_id":"1","subscription":"projects/p/subscriptions/s"},"logName":"projects/p/logs/pubsub.googleapis.com%2Fsubscription"}'],
    ["a Docker image", '{"Type":"container","Action":"start","Actor":{"Attributes":{"image":"nginx:1.25","name":"web-1"}},"from":"nginx:1.25","time":1786198931}'],
  ];
  for (const [what, line] of cases) {
    const r = read(line);
    const touched = addrs(r.np, "from").length > 0 || addrs(r.np, "to").length > 0
      || r.np?.email?.subject !== undefined || r.np?.email?.message_id !== undefined;
    ok(!touched, `5: ${what} is not an email field (got ${JSON.stringify(r.np?.email)})`);
  }
  // Swept: no record outside the witness carries an email field. Expressed as
  // "every record with an email field is witnessed", which is the invariant.
  const unwitnessed = records.filter((r) => {
    const has = addrs(r.np, "from").length || addrs(r.np, "to").length
      || r.np?.email?.subject !== undefined || r.np?.email?.message_id !== undefined;
    if (!has) return false;
    const byCategory = (ecsCategoriesForHouseCategory(r.p?.category) ?? []).includes("email");
    const byAddress = addrs(r.np, "from").length > 0 || addrs(r.np, "to").length > 0;
    return !byCategory && !byAddress;
  });
  ok(unwitnessed.length === 0,
    `5: every record with an email field witnessed itself as one (${unwitnessed.length}: ${unwitnessed.slice(0, 3).map((r) => `${r.p.parserUsed}/${r.p.category}`).join(", ")})`);
}

// ── 6. The casings in use ─────────────────────────────────────────────────
//
// A spelling list that does not admit the casings in use is a chokepoint doing
// less than its comment claims — the source port's lesson. Each spelling below
// occurs in the corpus.
{
  const probe = (kv: string) =>
    read(`Jul  2 10:15:42 mail-relay-01 mailgw: event=delivered ${kv} size=4821`);
  for (const kv of ['From="a@corp.example"', 'Sender="a@corp.example"', 'SenderAddress="a@corp.example"',
                    'fromAddress="a@corp.example"', 'senderAddress="a@corp.example"', 'mail_from=<a@corp.example>']) {
    const r = probe(kv);
    ok(addrs(r.np, "from").includes("a@corp.example"),
      `6: ${kv.split(/[=:]/)[0]} names the sender (got ${JSON.stringify(addrs(r.np, "from"))})`);
  }
  for (const kv of ['To="b@corp.example"', 'Rcpt="b@corp.example"', 'Recipients="b@corp.example"',
                    'RecipientAddress="b@corp.example"', 'to_address="b@corp.example"']) {
    const r = probe(`From="a@corp.example" ${kv}`);
    ok(addrs(r.np, "to").includes("b@corp.example"),
      `6: ${kv.split(/[=:]/)[0]} names the recipient (got ${JSON.stringify(addrs(r.np, "to"))})`);
  }
  for (const kv of ['Subject="Quarterly report"', 'subject="Quarterly report"', 'mail_subject="Quarterly report"']) {
    const r = probe(`From="a@corp.example" ${kv}`);
    ok(r.np?.email?.subject === "Quarterly report",
      `6: ${kv.split("=")[0]} names the subject (got ${JSON.stringify(r.np?.email?.subject)})`);
  }
  for (const kv of ['MessageId="x1@corp.example"', 'messageID="x1@corp.example"', 'MsgId="x1@corp.example"',
                    'message_id="x1@corp.example"']) {
    const r = probe(`From="a@corp.example" ${kv}`);
    ok(r.np?.email?.message_id === "x1@corp.example",
      `6: ${kv.split("=")[0]} names the message id (got ${JSON.stringify(r.np?.email?.message_id)})`);
  }
}

// ── 7. Several recipients are several, and each one once ──────────────────
//
// `email.to.address` is an ECS array because a message has more than one
// recipient, and "count distinct recipients of this subject" is the question it
// answers.
{
  const r = read('Jul  2 10:15:42 mail-relay-01 mailgw: From="a@corp.example" rcpt=<b@corp.example> rcpt=<c@corp.example> rcpt=<b@corp.example> Subject="All hands"');
  const to = addrs(r.np, "to");
  ok(to.includes("b@corp.example") && to.includes("c@corp.example"),
    `7: both recipients are read (got ${JSON.stringify(to)})`);
  ok(to.filter((x) => x === "b@corp.example").length === 1,
    `7: …and the repeated one appears once (got ${JSON.stringify(to)})`);
}

// ── 8. A Message-ID is stored without its RFC 5322 delimiters ─────────────
//
// The angle brackets delimit the id, they are not part of it. Storing them made
// one Message-ID two spellings — the grouping-key split this repo has fixed
// repeatedly — so a correlation from the gateway's `<x@y>` to the mailbox's
// `x@y` found nothing.
{
  const r = read('Jul  2 10:15:42 mail-relay-01 mailgw: From="a@corp.example" message_id="<abc123@corp.example>" Subject="Re: invoice"');
  ok(r.np?.email?.message_id === "abc123@corp.example",
    `8: the brackets are delimiters, not the id (got ${JSON.stringify(r.np?.email?.message_id)})`);
  const stored = records
    .map((x) => x.np?.email?.message_id)
    .filter((v): v is string => typeof v === "string" && v !== "");
  const bracketed = stored.filter((v) => /^<|>$/.test(v));
  ok(bracketed.length === 0, `8: no stored message id keeps a delimiter (${bracketed.join(", ")})`);
  // AND THE PARSER'S OWN FIELDS AGREE WITH THE COLUMN. proofpoint-tap-syslog
  // extracted `sender="…"` and `messageID="<…>"` with the delimiters, so the
  // raw spelling survived in `fields` — and therefore in the label bag — beside
  // the clean column value. A rule naming `sender` resolved to the quoted form
  // and one naming `email.from.address` to the clean one: one entity, two
  // grouping keys. Caught by the label ratchet in
  // an-event-says-what-kind-it-is-and-says-it-once, which noticed a label
  // appearing where a duplicate had been.
  const pp = read('Aug  8 12:38:07 tap-relay proofpoint-tap: messagesBlocked threatType=attachment threatStatus=active sender="billing@invoice-secure.example" recipient="ap@corp.example" subject="Overdue invoice" messageID="<a1b2c3@invoice-secure.example>"');
  ok(pp.p?.fields?.sender === "billing@invoice-secure.example",
    `8: the parser's own sender carries no quotes (got ${JSON.stringify(pp.p?.fields?.sender)})`);
  ok(pp.p?.fields?.messageId === "a1b2c3@invoice-secure.example",
    `8: …nor its message id (got ${JSON.stringify(pp.p?.fields?.messageId)})`);
  ok(addrs(pp.np, "from").includes("billing@invoice-secure.example")
     && pp.np?.email?.message_id === "a1b2c3@invoice-secure.example",
    `8: …and the columns agree with them (${JSON.stringify(addrs(pp.np, "from"))} / ${JSON.stringify(pp.np?.email?.message_id)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an email record names who sent it");
