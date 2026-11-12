/** ExSIEM — release regression test. */
/**
 * What kind of event is this, and how many places does one value live?
 *
 * TWO THINGS, both measured over the 3,255-line corpus.
 *
 * `event.category` WAS POPULATED ON 66 RECORDS. All 66 came from one source:
 * the Windows/Sysmon event-id table in the normalizer, which is the only thing
 * that ever wrote the column. Every record carries a house `category` and none
 * of them reached it — so a rule, dashboard or ExQL query naming
 * `event.category`, which the field catalogue advertises alongside the house
 * column, resolved to "" on 98% of the data. 66 -> 1068.
 *
 * The house NAME is mapped, not the record's populated sections, and that is
 * the whole design decision. The normalizer holds the entire normalised record,
 * so a category could be inferred from which sections are filled — a user plus
 * an auth action means authentication, a source and destination address means
 * network. Measured, that is manufacturing: of the 1,164 records whose house
 * category is `security`, 1,048 come from ONE synthetic fixture whose every
 * line carries the same boilerplate (`user=jdoe src_ip=203.0.113.5
 * dst_ip=10.0.0.8 …`), and 801 of them would have been categorised from that
 * template rather than from anything the event says. A table a reader can audit
 * beats an inference fitted to a fixture.
 *
 * So `security` (1,164 records, the largest bucket) stays EMPTY, because ECS
 * has no `security` member and the house name is its default for "a security
 * product said something" — which is every record here. So do `endpoint`/`edr`
 * (an EDR event may be a process, a file, a connection or malware) and the
 * product-class names (`cloud`, `siem`, `soar`, `monitoring`, `mdm`,
 * `ai_platform`, …), none of which name a kind of event.
 *
 * ONE VALUE, ONE HOME. The parser-field label backstop copies every `fields`
 * key under its own name, for custom fields the pick lists do not know. A field
 * already filed under its ECS name is not one of those, so 381 label entries
 * stood beside the column that already held the same value.
 *
 * THE NAIVE VERSION OF THAT FIX BROKE DETECTION, and only a before/after
 * measurement of `resolveEntryField` over the whole corpus showed it:
 *
 *   · Dropping a label whenever its key appears in SOME ingest list would have
 *     removed 716 entries — but on 186 of those the column holds a DIFFERENT
 *     value, because the ingest pick stops at the first spelling it finds (a
 *     record with `action=blocked result=failure` files `blocked`, and the label
 *     is the only copy of `failure` — 151 records in that shape alone), and on
 *     157 more the column is EMPTY and the label is the only copy at all.
 *   · Dropping it on the VALUE test alone still changed resolveEntryField's
 *     answer on 17 records: a rule naming `domain` ("CORP", "CONTOSO"),
 *     `recipients`, `disposition` or `destinationHost` resolved to a value
 *     before and to "" after. Those spellings are INGEST-ONLY — an ingest list
 *     is for reading a raw record, while `resolveExNormField` is what a rule
 *     condition and a groupBy resolve a name through, and the two lists differ.
 *   · Adding the query-side test left 3: `recipients` owns an ARRAY field, and
 *     groupBy/uniqueField resolve through scalarKey, which rejects arrays on
 *     purpose because a group key must be an entity. On an array field the label
 *     IS the scalar resolution.
 *
 * All three conditions together remove 381 and change resolution on nothing.
 * Section 9 is the invariant that keeps it that way: a detector that cannot
 * fire looks exactly like a quiet network, which is the lesson
 * shared/logCategory.ts exists to record.
 *
 * Usage: npx tsx tests/an-event-says-what-kind-it-is-and-says-it-once.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine, _labelValueAlreadyStored } = await import("../server/logNormalizer");
const { resolveEntryField } = await import("../server/realtimePipeline");
const { EXNORM_INGEST, resolveExNormField } = await import("@shared/exnorm");
const { ECS_EVENT_CATEGORIES, ecsCategoriesForHouseCategory } = await import("@shared/logCategory");
const { CANONICAL_BY_FIELD } = await import("../server/ingestValueGuards");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nan event says what kind it is, and says it once\n");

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

// ── 1. The ECS category column is populated ───────────────────────────────
{
  const got = records.filter((r) => Array.isArray(r.np?.event?.category) && r.np.event.category.length);
  ok(got.length >= 1068, `1: event.category on ${got.length} records (floor 1068, was 66)`);
}

// ── 2. Every value is in the ECS vocabulary ───────────────────────────────
//
// Read from shared/logCategory's exported list rather than a copy pinned here.
{
  const allowed = new Set(ECS_EVENT_CATEGORIES);
  ok(allowed.size === 20, `2: the ECS vocabulary has 20 members (got ${allowed.size})`);
  const seen = new Set<string>();
  for (const r of records) for (const c of (r.np?.event?.category ?? [])) seen.add(String(c));
  const illegal = [...seen].filter((c) => !allowed.has(c));
  ok(illegal.length === 0, `2: no stored category is outside the ECS vocabulary (${illegal.join(", ")})`);
  ok(seen.size >= 15, `2: ${seen.size} distinct ECS categories now in use`);
}

// ── 3. The mapping reads the house NAME, spelling-folded ──────────────────
//
// Folding is the point of the module it lives in: a parser that wrote
// `Email-Security` must map the same as one that wrote `email_security`.
{
  for (const spelling of ["email_security", "Email-Security", "EMAIL SECURITY", "email security"]) {
    const got = ecsCategoriesForHouseCategory(spelling);
    ok(got?.length === 1 && got[0] === "email",
      `3: ${JSON.stringify(spelling)} maps to email (got ${JSON.stringify(got)})`);
  }
  // A house name genuinely covering two ECS members says both — which is what
  // event.category being an array is for.
  ok(JSON.stringify(ecsCategoriesForHouseCategory("waf")) === JSON.stringify(["intrusion_detection", "web"]),
    `3: a WAF is intrusion_detection and web (got ${JSON.stringify(ecsCategoriesForHouseCategory("waf"))})`);
  ok(JSON.stringify(ecsCategoriesForHouseCategory("proxy")) === JSON.stringify(["network", "web"]),
    `3: a proxy is network and web (got ${JSON.stringify(ecsCategoriesForHouseCategory("proxy"))})`);
  // Every value the table produces is itself legal.
  const allowed = new Set(ECS_EVENT_CATEGORIES);
  const houses = ["authentication", "network", "firewall", "vpn", "dns", "proxy", "ids", "waf",
    "malware", "threat", "database", "email", "file", "storage", "process", "registry", "web",
    "webserver", "api_gateway", "vulnerability", "configuration", "compliance", "identity", "iam",
    "privileged_access", "threat_intel", "threat_detection", "email_security"];
  const bad = houses.filter((h) => (ecsCategoriesForHouseCategory(h) ?? []).some((c) => !allowed.has(c)));
  ok(bad.length === 0, `3: every mapped value is a legal ECS member (${bad.join(", ")})`);
}

// ── 4. What the table refuses leaves the column empty ─────────────────────
//
// Each name below is a real house category in the corpus. An unmapped name
// resolving to an empty column is the same trade the protocol and action
// pass-lists make.
{
  for (const h of ["security", "endpoint", "edr", "cloud", "cloud_security", "siem", "soar",
                   "monitoring", "itsm", "devops", "mdm", "ai_platform", "ot_security",
                   "container_security", "supply_chain_security", "asset_management",
                   "application", "system", "syslog", "dlp"]) {
    ok(ecsCategoriesForHouseCategory(h) === undefined,
      `4: ${h} determines no ECS category (got ${JSON.stringify(ecsCategoriesForHouseCategory(h))})`);
  }
  // …and the largest bucket really is left alone end to end, not just in the
  // table. Read from the corpus: of the records the house files under
  // `security`, none may acquire an ECS category from that name. (A `security`
  // record CAN still have one from the event-id inference, which outranks the
  // house name — section 5 — so the check is that no such record's category
  // came from the table.)
  const houseSecurity = records.filter((r) => r.p?.category === "security");
  ok(houseSecurity.length > 1000, `4: ${houseSecurity.length} records are house-category security`);
  const invented = houseSecurity.filter((r) => r.np?.event?.category !== undefined
    && r.np?.winlog?.event_id === undefined);
  ok(invented.length === 0,
    `4: none of them gets a category from the house name (${invented.length}: ${invented.slice(0, 3).map((r) => `${r.p.parserUsed}=${JSON.stringify(r.np.event.category)}`).join(", ")})`);
}

// ── 5. The event-id inference outranks the house category ─────────────────
//
// It reads a specific event id and knows that 4624 is authentication, which is
// strictly more than "this came from a product the house files under windows".
{
  const w4624 = '{"EventID":4624,"Channel":"Security","Computer":"DC-01.corp.local","TimeCreated":"2026-08-27T09:04:00.000Z","TargetUserName":"alice","LogonType":"10","IpAddress":"10.0.0.5"}';
  const r = read(w4624);
  ok(JSON.stringify(r.np?.event?.category) === JSON.stringify(["authentication"]),
    `5: a 4624 is authentication (got ${JSON.stringify(r.np?.event?.category)})`);
  // The Sysmon table's own value for event 22 used to be ["network","dns"], and
  // `dns` is NOT an ECS category member — it made that one record the only
  // value in the column outside the vocabulary.
  const sys22 = '{"EventID":22,"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"FIN-WKS-07","QueryName":"evil.example.com","QueryResults":"203.0.113.9","Image":"C:\\\\Windows\\\\System32\\\\svchost.exe","TimeCreated":"2026-08-27T09:04:00.000Z"}';
  const s = read(sys22);
  ok(JSON.stringify(s.np?.event?.category) === JSON.stringify(["network"]),
    `5: a Sysmon DNS query is network, not an invented dns member (got ${JSON.stringify(s.np?.event?.category)})`);
  ok(s.np?.event?.action === "dns-query" && s.np?.event?.dataset === "sysmon.dns",
    `5: …and that it was DNS is still said by the action and dataset (${s.np?.event?.action} / ${s.np?.event?.dataset})`);
  // BUT ONLY WHERE THE INFERENCE RECOGNISED THE ID. The table is keyed on
  // WINDOWS codes and its `default` branch returns `["host"]` — not a
  // recognition, just "a Windows record whose code this table does not know".
  // A record carrying a VENDOR's own event number falls through it, and on four
  // corpus records that fallback outranked a house category that was right.
  const onelogin = read('{"id":123456789,"created_at":"2026-06-30T15:30:00Z","event_type_id":5,"account_id":98765,"user_id":44556677,"user_name":"Jane Smith","ipaddr":"203.0.113.44","notes":"Failed authentication"}');
  ok(JSON.stringify(onelogin.np?.event?.category) !== JSON.stringify(["host"]),
    `5: a vendor event number does not make a sign-in a generic host event (got ${JSON.stringify(onelogin.np?.event?.category)})`);
  const epo = read("<38>Jun 28 11:03:47 EPO-SERVER McAfeeEPO: EventID: 1027 ThreatName: Artemis!A1B2C3D4E5F6 ThreatType: trojan ThreatActionTaken: Cleaned SourceHostName: FIN-WKS-21 UserName: corp\\\\jdoe");
  ok(JSON.stringify(epo.np?.event?.category) === JSON.stringify(["malware"]),
    `5: an ePO threat detection is malware, not a host event (got ${JSON.stringify(epo.np?.event?.category)})`);
  // Swept: no record whose house category maps to something may be filed under
  // the fallback instead.
  const outranked = records.filter((r) => JSON.stringify(r.np?.event?.category) === JSON.stringify(["host"])
    && ecsCategoriesForHouseCategory(r.p?.category) !== undefined);
  ok(outranked.length === 0,
    `5: the fallback never outranks a mapped house category (${outranked.length}: ${outranked.slice(0, 3).map((r) => `${r.p.parserUsed}/${r.p.category}`).join(", ")})`);
}

// ── 6. The house category does NOT become the rule's category ─────────────
//
// `rule.category`'s ingest list reads the bare spelling `category`, so putting
// the house category into the alias record would have filed it as the RULE's
// category on every one of the 3,255 records. It travels as an option instead.
{
  const withRuleCat = records.filter((r) => r.np?.rule?.category !== undefined);
  ok(withRuleCat.length <= 8,
    `6: rule.category stays on the few records that state one (${withRuleCat.length})`);
  const fw = read("2026-07-02T14:23:11Z fw-01 vendorfw: src=10.0.0.1 dst=8.8.8.8 action=allow");
  ok(fw.np?.rule?.category === undefined,
    `6: a firewall record's house category is not its rule category (got ${JSON.stringify(fw.np?.rule?.category)})`);
}

// ── 7. A duplicate label goes; the only copy stays ────────────────────────
{
  // The ceiling counts labels that could be DUPLICATES — it excludes the dotted
  // ECS paths of ARRAY fields, because those are not duplicates and the
  // de-duplication deliberately keeps them: on an array field the label is the
  // only SCALAR resolution a groupBy has (see section 9 and the array
  // condition). Counting them made the ratchet move whenever a round filled a
  // new array column: filling `email.from.address` and `email.to.address` added
  // 65 such labels, and a ceiling that a correct change trips is a ceiling
  // measuring the wrong thing.
  const arrayPath = (k: string): boolean => {
    if (k.indexOf(".") < 0) return false;
    const f: any = resolveExNormField(k);
    return Boolean(f && f.type === "array" && f.name === k);
  };
  const total = records.reduce(
    (s, r) => s + Object.keys(r.np?.labels ?? {}).filter((k) => !arrayPath(k)).length, 0);
  // What is ratcheted is the number of labels THE RULE WOULD DROP that are
  // still there — not the size of the bag. The bag's size was the ceiling
  // until a round added 19 real-format corpus records (F5 ASM, Falco, Grafana,
  // Alertmanager — vendors with many fields no column owns): the total went
  // 4227 → 4267 with none of the 40 a duplicate, because a total over the
  // corpus grows with the corpus. A ceiling a correct change trips measures the
  // wrong thing (the array-path note above is the same lesson). The 9 that
  // remained were labels the residual harvest lifted straight off the raw line
  // (`filePath=` on a CEF record) under a key the parser had also lifted; a
  // final sweep in normalizeParsedLine now applies this same rule to them, so
  // the count is zero and that is where it stays.
  const droppable = records.reduce((s, r) => s + Object.keys(r.np?.labels ?? {}).filter((k) =>
    !arrayPath(k) && r.p?.fields?.[k] !== undefined && _labelValueAlreadyStored(r.np, k, r.p.fields[k])).length, 0);
  ok(droppable <= 0,
    `7: ${droppable} labels duplicate a value their column already holds (ceiling 0 — the harvest sweep in logNormalizer removes them; ${total} label entries in all)`);
  // The value is in the column, the name is query-resolvable, the field is
  // scalar → the label is a duplicate and goes.
  const cef = "CEF:0|McAfee|Endpoint Security|10.7.0|34060|Firewall traffic blocked|5|"
    + "dvchost=DESK-ENS-08 src=10.4.5.6 dst=8.8.8.8 spt=52001 dpt=53 proto=UDP act=blocked";
  const c = read(cef);
  ok(c.np?.source?.port === 52001, `7: the source port is in its column (got ${JSON.stringify(c.np?.source?.port)})`);
  ok(c.np?.labels?.sourcePort === undefined,
    `7: …and not also in the label bag (got ${JSON.stringify(c.np?.labels?.sourcePort)})`);
  // THE COLUMN HOLDS A DIFFERENT VALUE → the label is the only copy of this one.
  // `event.action`'s ingest list reads `action` before `result`, so `blocked`
  // wins the column and `failure` survives only here.
  const two = read("2026-08-01T10:00:00 host1 vendorapp: user=jdoe action=blocked result=failure src_ip=10.0.0.1");
  ok(String(two.np?.event?.action ?? "").toLowerCase() === "block"
     || String(two.np?.event?.action ?? "").toLowerCase() === "blocked",
    `7: the action column holds the action (got ${JSON.stringify(two.np?.event?.action)})`);
  ok(two.np?.labels?.result === "failure",
    `7: …and the differing value keeps its label (got ${JSON.stringify(two.np?.labels?.result)})`);
  // AN INGEST-ONLY SPELLING keeps its label, because the query side cannot
  // reach the value by that name and the label is its only resolution.
  ok(resolveExNormField("domain") === undefined,
    `7: \`domain\` is an ingest-only spelling (got ${JSON.stringify(resolveExNormField("domain")?.name)})`);
}

// ── 8. No label was ADDED, and none of the removals was a key with no home ─
{
  const owners = new Map<string, string[]>();
  for (const [field, sp] of Object.entries(EXNORM_INGEST as Record<string, readonly string[]>)) {
    for (const s of sp ?? []) { const a = owners.get(s) ?? []; a.push(field); owners.set(s, a); }
  }
  let custom = 0;
  for (const r of records) {
    for (const k of Object.keys(r.p?.fields ?? {})) {
      if (owners.has(k)) continue;
      if (r.np?.labels?.[k] !== undefined) custom++;
    }
  }
  ok(custom >= 300,
    `8: ${custom} genuinely custom parser fields still reach the label bag — the tier's whole purpose`);
}

// ── 9. THE INVARIANT: a dropped label did not drop a resolution ───────────
//
// Checked over exactly the keys THIS RULE drops — the value is in a column the
// key feeds, the name is query-resolvable, the field is scalar, and the field
// has no flat column. Other keys reach no label for other reasons (`eventId`,
// `fileName` and `filePath` are routed by the alias map and were never
// labelled), and attributing those to this change would make the gate report
// losses it did not cause: the first version of this section did exactly that,
// flagging 19 where only 1 was real.
//
// This is the check that caught three successive versions of the
// de-duplication. 17 records lost a resolution on the value test alone
// (`domain`, `recipients`, `disposition`, `destinationHost` are ingest-only
// spellings the query side cannot reach), 3 more on the query-side test
// (`recipients` owns an ARRAY field, and groupBy resolves through scalarKey,
// which rejects arrays), and 1 more on the array test (`accountName` reached
// `user.name`, which HAS a flat column its parser left empty). Every one was
// silent.
{
  const owners = new Map<string, string[]>();
  for (const [field, sp] of Object.entries(EXNORM_INGEST as Record<string, readonly string[]>)) {
    for (const spelling of sp ?? []) {
      const a = owners.get(spelling) ?? [];
      a.push(field);
      owners.set(spelling, a);
    }
  }
  const _at = (np: any, path: string) => {
    let cur: any = np;
    for (const seg of path.split(".")) cur = cur?.[seg];
    return cur;
  };
  let checked = 0, lost = 0;
  const ex: string[] = [];
  for (const r of records) {
    const labels = r.np?.labels ?? {};
    const entry = {
      normalizedPayload: r.np, rawPayload: undefined,
      action: r.p.action, user: r.p.user, sourceIp: r.p.sourceIp, destinationIp: r.p.destinationIp,
      hostname: r.p.hostname, port: r.p.port, protocol: r.p.protocol, category: r.p.category,
      message: r.p.message,
    };
    for (const [k, v] of Object.entries(r.p?.fields ?? {})) {
      if (v === undefined || v === null || v === "") continue;
      if (labels[k] !== undefined) continue;
      // ASK THE LIVE RULE which keys it drops, rather than re-deriving its
      // conditions here. A gate that restates the conditions only ever checks
      // the keys the CURRENT rule drops, so widening the rule widens the gate's
      // blind spot with it — and that is not hypothetical: with the conditions
      // restated, sabotaging the rule back to its naive key-name form (the
      // version that silently killed 17 rule resolutions) left this file GREEN.
      // Reading the predicate from source means a rule that drops more is
      // checked on more.
      //
      // Keys whose label is absent for another reason are excluded by the same
      // call: `eventId`, `fileName` and `filePath` are routed by the alias map
      // and were never labelled, and attributing their resolution behaviour to
      // this change made an earlier version of this section report 19 losses
      // where only 1 was real.
      if (!_labelValueAlreadyStored(r.np, k, v)) continue;
      const want = String(v).toLowerCase();
      // OR ITS CANONICAL FORM, read from the canonicaliser table rather than
      // restated here. A column that canonicalises what it stores answers this
      // name with the canonical spelling — `direction: "Incoming"` on two
      // Exchange records resolves to `network.direction: inbound` — and that is
      // the SAME fact, not the failure this section exists to catch. The
      // failure is a name that resolved to a value before and to "" after,
      // which 17 records once did; that is still caught, because "" matches
      // neither form. A rule written against the vendor's spelling was already
      // wrong on the four corpus records that say `inbound`, which is the
      // defect the canonicalisation fixed.
      const canon = Object.entries(CANONICAL_BY_FIELD)
        .filter(([f]) => (owners.get(k) ?? []).includes(f))
        .map(([, fn]) => fn(v))
        .find((x) => x !== undefined);
      const allowed = new Set([want, ...(canon === undefined ? [] : [String(canon).toLowerCase()])]);
      checked++;
      let got: string;
      try { got = String((resolveEntryField as any)(entry, k) ?? ""); } catch { got = "<throw>"; }
      if (!allowed.has(got.toLowerCase())) {
        lost++;
        if (ex.length < 6) ex.push(`${r.p.parserUsed} (${r.file}): ${k} stated ${JSON.stringify(String(v))}, resolves to ${JSON.stringify(got)}`);
      }
    }
  }
  ok(checked >= 300, `9: ${checked} suppressed labels to re-resolve`);
  ok(lost === 0,
    `9: every suppressed label's field name still resolves to its value (${lost} do not)\n      ${ex.join("\n      ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an event says what kind it is, and says it once");
