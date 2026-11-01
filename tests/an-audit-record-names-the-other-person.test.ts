/** ExSIEM — release regression test. */
/**
 * Who was it done TO?
 *
 * `user.target.name` — "the account that was acted upon", by its own
 * description in the model — was written by the Windows pair alone
 * (`TargetUserName`) on 46 of 1,277 non-synthetic corpus records. Every cloud
 * and SaaS audit event names its target under its own spelling, and lost it.
 * Measured by shape rather than by key name, 15 records carry two or more
 * distinct email addresses and store only one; 5 of those are a probe artefact
 * (below), leaving 10 genuine losses across 7 parsers. Seven are fixed here:
 *
 *     office365   MemberAdded        contractor-x@vendor.example       LOST
 *     office365   MemberAdded        external.partner@othertenant...   LOST
 *     mvision casb AnomalousShare    outside@evil.test                 LOST  (x2)
 *     cisco-webex user_deactivated   contractor@example.com            LOST
 *     google ws   CHANGE_PASSWORD    user@example.com                  LOST
 *     atlassian   user_added_to_group newuser@example.com              LOST
 *
 * On a CASB `AnomalousShare` under an `External Sharing` policy, the address
 * the file went TO is the finding. It was in the message and in no column.
 *
 * THIS IS NOT A SPELLING ADDED TO THE MODEL, and the measurement is why.
 * `user.target.name`'s ingest list is the obvious place for a new spelling, and
 * bare `target` is the obvious spelling to add. Over the corpus `target` holds
 * a person on 2 of 16 real records. The other 14 are an EC2 instance id
 * (`i-0a9f3c1b2d8e7a44c`), a host with trailing key=value (`srv-db01
 * protocol=RDP client_ip=…`), a binary (`cmd.exe client_ip=…`), a URL path
 * (`/api/v2/users`) and JSON fragments (`[{`, `{`). Routing it globally would
 * fill a person column with instances, hosts and paths on seven records out of
 * eight — worse than the gap it closes.
 *
 * So each parser lifts the target ITS OWN schema declares, at the point where
 * the vendor's own type marker says the value is a person, and section 3 is
 * what holds that line:
 *
 *   · office365   `Members[0].UPN`     — a UPN by the field's own name
 *   · cisco-webex `targetName` only when `targetType === "USER"`; the same
 *     pair names rooms, devices and licences on other events
 *   · atlassian   the `context[]` entry whose `type` is `user`; the same array
 *     carries `type: "group"` and the `container[]` beside it is the group
 *   · google ws   the `events[].parameters[]` entry NAMED `USER_EMAIL`; the
 *     `owner` parameter on a download is a document's owner, not a target
 *   · mvision casb `target`, which on this product is the share recipient
 *
 * `targetPrincipal` is the second half, because a vendor type marker can sit
 * on a record whose value is still not a name. It refuses anything with
 * whitespace or `=` (a composed message, not a name — `root@db01.internal
 * protocol=SSH action=open` reached it), a path or URL, a bare IP, an instance
 * id, a placeholder, and a KERBEROS REALM CONSTRUCT where the local part
 * equals the domain: `corp.example@corp.example` and `example.com@example.com`
 * are a realm naming itself, and those five records are the probe artefact
 * discounted above — they look like a lost principal only because an email
 * regex matched one.
 *
 * Against a worktree control: 7 records differ, one field, 0 targets lost, and
 * `user.target.name` goes 46 -> 53. The 20 records where the target equals the
 * actor are PRE-EXISTING and deliberate — the model records that on a Windows
 * logon "the target account is the account the event is about" — identical in
 * control and after, and section 5 pins that this change did not add to them.
 *
 * Usage: npx tsx tests/an-audit-record-names-the-other-person.test.ts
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
const { targetPrincipal } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nan audit record names the other person\n");

const SYNTHETIC = "coverage_synth_gates.json";
type Rec = { file: string; line: string; p: any; np: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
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
const real = records.filter((r) => r.file !== SYNTHETIC);
const find = (needle: string) => real.find((r) => r.line.includes(needle));

// ── 1. The guard keeps a principal ────────────────────────────────────────
{
  for (const v of ["contractor-x@vendor.example", "external.partner@othertenant.example",
                   "outside@evil.test", "contractor@example.com", "user@example.com",
                   "newuser@example.com", "jdoe", "a.b-c_d@x.co.uk"]) {
    ok(targetPrincipal(v) === v, `1: ${JSON.stringify(v)} is a principal`);
  }
  // The NetBIOS form, which splitDomainUser splits downstream. The first draft
  // of the guard tested for TWO backslashes while its comment said this form
  // was allowed, and the name class below has no backslash — so this was
  // dropped by both and the comment was wrong about its own code.
  ok(targetPrincipal("CORP\\jdoe") === "CORP\\jdoe", "1: DOMAIN\\user survives the guard");
}

// ── 2. The guard refuses what the corpus actually holds ───────────────────
// Every value below is one a `target` key carries in this corpus, or a shape
// the probe that found this defect mistook for a person.
{
  const REFUSED: Array<[string, string]> = [
    ["i-0a9f3c1b2d8e7a44c", "an EC2 instance id"],
    ["srv-db01 protocol=RDP client_ip=10.40.50.60 duration=0", "a host with trailing key=value"],
    ["cmd.exe client_ip=10.40.50.61 result=unauthorized", "a binary with trailing key=value"],
    ["root@db01.internal protocol=SSH action=open source=203.0.113.31", "a composed message"],
    ["/api/v2/users", "a URL path"],
    ["[{", "a JSON fragment"],
    ["{", "another JSON fragment"],
    ["corp.example@corp.example", "a Kerberos realm naming itself"],
    ["example.com@example.com", "the same shape again"],
    ["krbtgt/CORP.EXAMPLE@CORP.EXAMPLE", "a Kerberos service principal"],
    ["C:\\Windows\\System32\\cmd.exe", "a Windows path"],
    ["203.0.113.9", "a bare IP"],
    ["x", "a placeholder"],
    ["-", "a dash"],
    ["unknown", "the word unknown"],
    ["", "an empty string"],
    ["   ", "whitespace"],
    ["user@", "an address with no domain"],
    ["@domain.com", "an address with no local part"],
    ["123456", "a number"],
  ];
  for (const [v, why] of REFUSED) {
    ok(targetPrincipal(v) === undefined,
      `2: ${why} is refused (${JSON.stringify(v).slice(0, 48)} -> ${JSON.stringify(targetPrincipal(v))})`);
  }
}

// ── 3. The five parsers lift their own vendor-typed target, end to end ────
{
  const CASES: Array<[string, string, string, string]> = [
    ['"UPN":"contractor-x@vendor.example"', "office365", "amcguire@acme.example", "contractor-x@vendor.example"],
    ['"UPN":"external.partner@othertenant.example"', "office365", "admin@example.com", "external.partner@othertenant.example"],
    ['"targetName":"contractor@example.com"', "cisco-webex", "admin@example.com", "contractor@example.com"],
    ['"name":"USER_EMAIL","value":"user@example.com"', "google-workspace", "admin@example.com", "user@example.com"],
    ['"action":"user_added_to_group"', "atlassian", "admin@example.com", "newuser@example.com"],
    ['"mvision_casb_event": "AnomalousShare"', "parseMcAfeeMvisionCasbJson", "mallory@corp.com", "outside@evil.test"],
  ];
  for (const [needle, parser, actor, target] of CASES) {
    const r = find(needle);
    ok(!!r, `3: the ${parser} record containing ${needle.slice(0, 40)} is in the corpus`);
    ok(r?.p?.parserUsed === parser, `3: …claimed by ${parser} (${r?.p?.parserUsed})`);
    ok(r?.np?.user?.name === actor, `3: …actor is ${actor} (${r?.np?.user?.name})`);
    ok(r?.np?.user?.target?.name === target,
      `3: …and the target is ${target} (${r?.np?.user?.target?.name})`);
  }
}

// ── 4. The vendor's type marker is required, not decorative ───────────────
// Flip the marker and the target must disappear. This is what stops a Webex
// room name or an Atlassian group becoming a person.
{
  const WEBEX = {
    created: "2026-07-21T10:15:00.000Z", actorId: "Y2lzY29zcGFyazovL3VzL1BFT1BMRS9hYjEyY2QzNA",
    actorEmail: "admin@example.com", eventType: "user_deactivated",
    targetType: "USER", targetName: "contractor@example.com",
    orgId: "Y2lzY29zcGFyazovL3VzL09SR0FOSVpBVElPTi9lZjU2Z2g3OA", eventCategory: "users",
  };
  const webexTarget = (o: any) => {
    const r: any = parseLogLine(JSON.stringify(o));
    return normalizeParsedLine(r, undefined, JSON.stringify(o))?.user?.target?.name;
  };
  ok(webexTarget(WEBEX) === "contractor@example.com", "4: targetType USER yields the target");
  // The room name is deliberately SPACE-FREE. "Payments War Room" was the
  // first version, and it was refused by targetPrincipal for its spaces — so
  // the assertion passed without the type marker doing any work, which is the
  // wrong reason. A room named like a slug reaches the guard cleanly and only
  // the marker can stop it.
  ok(webexTarget({ ...WEBEX, targetType: "ROOM", targetName: "payments-war-room" }) === undefined,
    "4: targetType ROOM does not — a room is not a person");
  ok(webexTarget({ ...WEBEX, targetType: "DEVICE", targetName: "desk-pro-14" }) === undefined,
    "4: nor does a DEVICE");
  ok(webexTarget({ ...WEBEX, targetType: undefined }) === undefined,
    "4: nor does a missing type marker");

  const ATL = (ctxType: string, name: string) => ({
    id: "abc123", type: "user_management",
    attributes: {
      time: "2026-06-30T20:00:00.000Z", action: "user_added_to_group",
      actor: { id: "557058:abc-123", name: "admin@example.com", email: "admin@example.com" },
      context: [{ id: "557058:def-456", type: ctxType, attributes: { name } }],
      container: [{ id: "grp-1", type: "group", attributes: { name: "jira-administrators" } }],
    },
  });
  const atlTarget = (o: any) => {
    const r: any = parseLogLine(JSON.stringify(o));
    return normalizeParsedLine(r, undefined, JSON.stringify(o))?.user?.target?.name;
  };
  ok(atlTarget(ATL("user", "newuser@example.com")) === "newuser@example.com",
    "4: an Atlassian context entry typed `user` yields the target");
  ok(atlTarget(ATL("group", "jira-administrators")) === undefined,
    "4: one typed `group` does not — a group is not a person");

  // Google Workspace: only the parameters that NAME a person are read.
  const GW = (paramName: string, value: string) => ({
    kind: "admin#reports#activity",
    id: { time: "2026-06-30T13:00:00.000Z", uniqueQualifier: "-1234567890", applicationName: "admin", customerId: "C01abc23" },
    actor: { email: "admin@example.com", profileId: "114511147312345678901" },
    ipAddress: "203.0.113.150",
    events: [{ type: "USER_SETTINGS", name: "CHANGE_PASSWORD", parameters: [{ name: paramName, value }] }],
  });
  const gwTarget = (o: any) => {
    const r: any = parseLogLine(JSON.stringify(o));
    return normalizeParsedLine(r, undefined, JSON.stringify(o))?.user?.target?.name;
  };
  ok(gwTarget(GW("USER_EMAIL", "user@example.com")) === "user@example.com",
    "4: the USER_EMAIL parameter yields the target");
  ok(gwTarget(GW("owner", "boss@example.com")) === undefined,
    "4: the `owner` parameter does not — a document's owner is not the target of the action");
  ok(gwTarget(GW("doc_title", "Confidential Plan")) === undefined,
    "4: nor does a document title");
  // And the actor must not become his own target.
  ok(gwTarget(GW("USER_EMAIL", "admin@example.com")) === undefined,
    "4: a USER_EMAIL equal to the actor is not a second principal");
}

// ── 5. Nothing lost, and no new actor-as-target ───────────────────────────
{
  const withTarget = records.filter((r) => r.np?.user?.target?.name);
  ok(withTarget.length >= 53, `5: user.target.name is populated on ${withTarget.length} records (was 46)`);
  // The Windows path writes TargetUserName to BOTH columns on purpose, which
  // the model records. That count is pre-existing (20) and this change must
  // not grow it: every parser touched here compares against the actor first.
  const sameAsActor = withTarget.filter((r) => r.np.user.target.name === r.np.user?.name);
  ok(sameAsActor.length <= 20,
    `5: records whose target equals the actor stay at the pre-existing 20 (${sameAsActor.length})`);
  for (const parser of ["office365", "cisco-webex", "google-workspace", "atlassian", "parseMcAfeeMvisionCasbJson"]) {
    const bad = withTarget.filter((r) => r.p?.parserUsed === parser && r.np.user.target.name === r.np.user?.name);
    ok(bad.length === 0, `5: ${parser} never stores the actor as its own target (${bad.length})`);
  }
}

// ── 6. Every target THESE parsers store is a principal ────────────────────
// Scoped to the five sites the guard governs, and the first version of this
// section was not — it asserted the guard over EVERY value any parser has ever
// written to the column, and five pre-existing ones failed it. None is a
// parser defect, and each is a reason the guard is deliberately narrower than
// "anything a person could be called":
//
//   · onelogin stores the display name `Priya N`. A name with a space is a
//     person; the guard refuses whitespace because `root@db01.internal
//     protocol=SSH action=open` also has one, and it cannot tell them apart.
//   · windows-security-audit-json stores an LDAP DN,
//     `CN=jdoe,OU=Users,DC=corp,DC=local` — a principal, but refused for the
//     `=` that distinguishes a composed message.
//   · three McAfee ePO records store `CORP\\mrivera` with TWO backslashes,
//     and the RAW FIXTURE LINE has two: `TargetUserName="CORP\\mrivera"` in a
//     non-JSON syslog line, where the fixture's author escaped a backslash as
//     if it were JSON. The parser is faithful to its input. The fixture is the
//     artefact, and it is left alone rather than "fixed" to suit this gate.
//
// So the guard is a filter for what these five parsers LIFT, not a claim about
// every value in the column's history.
{
  const GOVERNED = new Set(["office365", "cisco-webex", "google-workspace",
    "atlassian", "parseMcAfeeMvisionCasbJson"]);
  const stored = records.filter((r) => r.np?.user?.target?.name && GOVERNED.has(String(r.p?.parserUsed)));
  const bad: string[] = [];
  for (const r of stored) {
    const v = String(r.np.user.target.name);
    if (targetPrincipal(v) === undefined && bad.length < 8) {
      bad.push(`${r.p?.parserUsed} (${r.file}): ${JSON.stringify(v)}`);
    }
  }
  ok(stored.length >= 7, `6: ${stored.length} targets from the governed parsers to check`);
  ok(bad.length === 0,
    `6: every target those parsers store is a principal (${bad.length} are not)\n      ${bad.join("\n      ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an audit record names the other person");
