/** ExSIEM — release regression test. */
/**
 * Seven columns that no record in the corpus populated.
 *
 * Of the 91 ExNorm fields with an ingest list, 41 were populated on NONE of the
 * 3,255 corpus records. Most of those are simply not in the corpus. Seven are
 * named by it:
 *
 *     url.extension 0          of 35 URLs that name one
 *     dns.question.name 0      of 6 records that name a query
 *     dns.question.type 0      of 15
 *     dns.response_code 0      of 9
 *     user.id 0                of 8 that name a Windows SID
 *     vulnerability.score.base 0  of 8 that name a CVSS score
 *     cloud.project.id 0       of 14 that name a GCP project
 *
 * `url.extension` answers a whole class of question on its own: executables
 * fetched over HTTP (three records each for `payload.exe`, `setup.exe`,
 * `x.exe`), `.php` requested on a static site, `wp-login.php` probed across a
 * fleet, a `.csv` leaving through a proxy. Asking any of those without the
 * column means a substring scan over the URL, which is neither groupable nor
 * indexable. It is derived rather than ingested — the other six are harvested
 * the way the cloud, rule, hash and email sections were.
 *
 * EVERY ONE OF THE SIX HARVESTED KEYS IS ALSO USED FOR SOMETHING ELSE, and the
 * corpus is where that was found rather than guessed:
 *
 *   · `queryName=jdoe` — the synthetic template's USER, not a DNS name.
 *   · `response_code=403`, `=200`, `=406` — HTTP STATUS CODES, three records.
 *   · `record_type=login_credential` — a Keeper Security VAULT ENTRY kind.
 *   · `CVSS=3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` — a CVSS VECTOR STRING,
 *     three records, beside `CVSS={` and `cvss=[{` which are JSON openers.
 *   · `S-1-0-0` — the Windows NULL SID, written on a 4625 to mean there was no
 *     subject. Storing it as `user.id` manufactures a user that groups across
 *     every failed logon on the estate.
 *   · `project_id=42` — a placeholder.
 *
 * REFUSED FOR WANT OF EVIDENCE, not because it is worthless: the ten records
 * whose query type is a NUMERIC RR code (`RecordType=25`, `=50`, `=6`, `=15`).
 * Those are real code points — 1 is A, 28 is AAAA, 15 is MX — but `RecordType`
 * is not in this column's ingest list, nothing in the corpus says which
 * product's registry those numbers index, and a wrong mapping would put `KEY`
 * on a record that asked for `MX`.
 *
 * THREE LATENT INGEST-LIST TRAPS, stated as NOT REPRODUCING with the evidence.
 * `registry.value` reads the bare spelling `EventType`, which CloudTrail sends
 * as `AwsConsoleSignIn` on 52 records; `registry.data.strings` reads `Details`,
 * which GitLab, Slack and Keycloak send as a JSON OBJECT on 13; and
 * `log.syslog.priority` reads bare `priority`, which GCP sends as `1000` — a
 * value no syslog PRI can take. None of the three fires today, because no
 * parser emits those names into `fields` and the probe confirms it. Section 8
 * pins that they stay empty, so the day a parser does emit one the gate says so
 * rather than the column quietly filling with the wrong thing.
 *
 * Usage: npx tsx tests/seven-columns-that-were-empty-on-every-record.test.ts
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
const { _rawRegistryAdjacentFields } = await import("../server/parsers/common");
const { DNS_RR_TYPES, DNS_RCODES } = await import("../server/dnsRegistries");
const { normalizeLog } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nseven columns that were empty on every record\n");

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
      // dead and the lint ratchet counts it. Third file in this batch to carry it
      // (pack01-cef.ts, an-email-record-names-who-sent-it.test.ts, this one).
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
const at = (np: any, path: string) => {
  let cur: any = np;
  for (const seg of path.split(".")) cur = cur?.[seg];
  return cur;
};
const count = (path: string) => records.filter((r) => {
  const v = at(r.np, path);
  return v !== undefined && v !== null && v !== "";
}).length;

// ── 1. All seven are off zero ─────────────────────────────────────────────
//
// Floors, not pins: a new parser or fixture naming one should push these UP.
{
  const floors: Array<[string, number]> = [
    ["url.extension", 35], ["dns.question.name", 5], ["dns.question.type", 4],
    ["dns.response_code", 1], ["user.id", 7], ["vulnerability.score.base", 4],
    ["cloud.project.id", 13],
  ];
  for (const [path, floor] of floors) {
    ok(count(path) >= floor, `1: ${path} on ${count(path)} records (floor ${floor}, was 0)`);
  }
}

// ── 2. The URL extension is the path's, not the query's ───────────────────
{
  // A CEF record, because `request=` is the one URL spelling every lane reads —
  // the first probe used a squid access line and the proxy parser does not lift
  // its URL, so three of the four assertions passed on `undefined` for the
  // wrong reason and two failed. A probe whose subject never reaches the code
  // under test proves nothing either way.
  const ext = (u: string) => read(`CEF:0|Imperva|SecureSphere|12|SQLi|Attack|7|src=198.51.100.77 request=${u} act=blocked`).np?.url?.extension;
  ok(ext("http://site.example/pay.php?id=1&next=/a.jpg") === "php",
    `2: the extension is the path's, not the query's (got ${JSON.stringify(ext("http://site.example/pay.php?id=1&next=/a.jpg"))})`);
  ok(ext("http://site.example/download/payload.exe") === "exe",
    `2: an executable over HTTP is visible as one (got ${JSON.stringify(ext("http://site.example/download/payload.exe"))})`);
  ok(ext("http://site.example/admin/") === undefined,
    `2: a directory has no extension (got ${JSON.stringify(ext("http://site.example/admin/"))})`);
  ok(ext("http://site.example/api/v1/orders") === undefined,
    `2: a path with no dot has none (got ${JSON.stringify(ext("http://site.example/api/v1/orders"))})`);
  // A purely numeric trailing group is a version, not an extension.
  ok(ext("http://site.example/api/v1.2") === undefined,
    `2: /api/v1.2 yields no extension rather than "2" (got ${JSON.stringify(ext("http://site.example/api/v1.2"))})`);
  // Over the corpus: every stored extension is lower-case alphanumeric and the
  // URL it came from ends in it.
  const stored = records
    .map((r) => ({ e: r.np?.url?.extension, u: String(r.np?.url?.original ?? r.np?.url?.full ?? "") }))
    .filter((x): x is { e: string; u: string } => typeof x.e === "string" && x.e !== "");
  ok(stored.length >= 35, `2: ${stored.length} stored extensions to check`);
  const odd = stored.filter((x) => !/^[a-z0-9]{1,8}$/.test(x.e) || /^\d+$/.test(x.e));
  ok(odd.length === 0, `2: every one is lower-case alphanumeric and not a number (${odd.map((x) => x.e).join(", ")})`);
  const unmatched = stored.filter((x) => !x.u.split(/[?#]/)[0].toLowerCase().endsWith(`.${x.e}`));
  ok(unmatched.length === 0,
    `2: every one is the end of its own URL path (${unmatched.slice(0, 3).map((x) => `${x.e} <- ${x.u}`).join(", ")})`);
}

// ── 3. The three DNS traps ────────────────────────────────────────────────
{
  // A user name under `queryName` — the synthetic template's shape.
  const u = read("2026-08-01T10:00:00 host1 vendorapp: queryName=jdoe src_ip=203.0.113.5 action=allow");
  ok(u.np?.dns?.question?.name === undefined,
    `3: a user name is not a DNS query (got ${JSON.stringify(u.np?.dns?.question?.name)})`);
  // HTTP status codes under `response_code`.
  for (const code of ["403", "200", "406", "0", "1"]) {
    const r = read(`2026-07-02T14:23:11Z gw-01 vendorapp: query_name=a.example.com response_code=${code}`);
    ok(r.np?.dns?.response_code === undefined,
      `3: response_code=${code} is not a DNS rcode (got ${JSON.stringify(r.np?.dns?.response_code)})`);
  }
  // THE RCODE GUARD WAS APPLIED AT ONE READ SITE OF TWO (XNV-004). The harvest
  // refused everything outside the registry; the ingest read site stored
  // whatever arrived under `rcode`, which is where Azure AD's sign-in errors
  // live on nine corpus records.
  for (const junk of ["AccessDenied", "0x534", "50126", "0", "BR"]) {
    ok(normalizeLog({ some_marker_zz: "m", rcode: junk }).normalizedPayload?.dns?.response_code === undefined,
      `3: rcode=${junk} is not a DNS response code at the ingest read site (got ${JSON.stringify(normalizeLog({ some_marker_zz: "m", rcode: junk }).normalizedPayload?.dns?.response_code)})`);
    ok(_rawRegistryAdjacentFields(`rcode=${junk} query_name=a.example.com`)?.["dns.response_code"] === undefined,
      `3: …and the harvest refuses it too`);
  }
  // Zeek writes the name beside the number, and the number comes first.
  const zrc = '{"query":"a.example.com","rcode":3,"rcode_name":"NXDOMAIN"}';
  ok(read(zrc).np?.dns?.response_code === "NXDOMAIN",
    `3: Zeek's rcode_name is read past the numeric rcode before it (got ${JSON.stringify(read(zrc).np?.dns?.response_code)})`);
  ok(normalizeLog({ some_marker_zz: "m", rcode: 3, rcode_name: "NXDOMAIN" }).normalizedPayload?.dns?.response_code === "NXDOMAIN",
    "3: …at the ingest read site as well");
  ok(_rawRegistryAdjacentFields(zrc)?.["dns.response_code"] === "NXDOMAIN",
    `3: …and in the harvest, which scans the line left to right (got ${JSON.stringify(_rawRegistryAdjacentFields(zrc)?.["dns.response_code"])})`);
  const good = read("2026-07-02T14:23:11Z gw-01 vendorapp: query_name=a.example.com rcode=NXDOMAIN");
  ok(good.np?.dns?.response_code === "NXDOMAIN",
    `3: …and a name from the registry is (got ${JSON.stringify(good.np?.dns?.response_code)})`);
  // A vault entry kind under `record_type`.
  const keeperLine = '{"vendor":"keeper","event":"record_accessed","record_type":"login_credential","user":"jdoe@corp.example","record_uid":"abc123"}';
  const keeper = read(keeperLine);
  ok(keeper.np?.dns?.question?.type === undefined,
    `3: a vault entry kind is not a DNS query type (got ${JSON.stringify(keeper.np?.dns?.question?.type)})`);
  // PINNED AT BOTH LAYERS, because each refuses this alone and an assertion only
  // one of them satisfies cannot fail for the other. The HARVEST's registry
  // keeps the value out of `fields` — and therefore out of the label bag; the
  // normalizer's read-site registry also covers a value a PARSER put there,
  // which the harvest cannot see.
  ok(_rawRegistryAdjacentFields(keeperLine)?.["dns.question.type"] === undefined,
    `3: …refused by the harvest itself (got ${JSON.stringify(_rawRegistryAdjacentFields(keeperLine))})`);
  ok(_rawRegistryAdjacentFields('{"rrtype":"A","rrname":"x.example.com"}')?.["dns.question.type"] === "A",
    `3: …while a real RR type passes it (got ${JSON.stringify(_rawRegistryAdjacentFields('{"rrtype":"A","rrname":"x.example.com"}'))})`);
  // ZONE TRANSFER IS A QUERY TYPE (XNV-001). The 33-entry hand-picked selection
  // this guard shipped with omitted AXFR and IXFR, so the one DNS query type
  // this product's own rules hunt for by name could not be stored, and both
  // rules were left matching on message text. Pinned at BOTH read sites,
  // because each refuses a value alone and an assertion only one of them
  // satisfies cannot fail for the other.
  for (const qt of ["AXFR", "IXFR"]) {
    const z = read(`2026-07-02T14:23:11Z ns1 vendorapp: query_name=example.com query_type=${qt} rcode=REFUSED`);
    ok(z.np?.dns?.question?.type === qt,
      `3: a ${qt} zone transfer is a query type (got ${JSON.stringify(z.np?.dns?.question?.type)})`);
    ok(_rawRegistryAdjacentFields(`query_type=${qt} query_name=example.com`)?.["dns.question.type"] === qt,
      `3: …and the harvest's own registry knows it too`);
    ok(normalizeLog({ some_marker_zz: "m", query_type: qt }).normalizedPayload?.dns?.question?.type === qt,
      `3: …and so does the ingest read site`);
  }
  // ZEEK WRITES THE NAME BESIDE THE NUMBER (XNV-002), and the number came first
  // in the line, so a reader that stopped at the first spelling it found stopped
  // at a value the registry refuses — on a record that named its type in full.
  const zeek = '{"ts":1786198951.8,"id.orig_h":"10.44.2.117","id.resp_h":"10.44.0.53","query":"xj9f3c1b2d8e7a.invoice-payments-secure.example","qtype":16,"qtype_name":"TXT","rcode_name":"NXDOMAIN"}';
  ok(read(zeek).np?.dns?.question?.type === "TXT",
    `3: Zeek's qtype_name is read past the numeric qtype before it (got ${JSON.stringify(read(zeek).np?.dns?.question?.type)})`);
  ok(_rawRegistryAdjacentFields(zeek)?.["dns.question.type"] === "TXT",
    `3: …in the harvest, which scans the line left to right (got ${JSON.stringify(_rawRegistryAdjacentFields(zeek)?.["dns.question.type"])})`);
  // At the ingest read site the Zeek shape is also covered by putting
  // `qtype_name` first in the list, so the assertion that can only pass on the
  // candidate SCAN is a numeric under a spelling the list reads EARLIER than
  // the name: `query_type` precedes `rrtype`, and no order fixes that pair.
  ok(normalizeLog({ some_marker_zz: "m", qtype: 28, qtype_name: "AAAA" }).normalizedPayload?.dns?.question?.type === "AAAA",
    `3: …and at the ingest read site`);
  ok(normalizeLog({ some_marker_zz: "m", query_type: 28, rrtype: "AAAA" }).normalizedPayload?.dns?.question?.type === "AAAA",
    `3: …where a numeric under an EARLIER spelling no longer refuses the whole read (got ${JSON.stringify(normalizeLog({ some_marker_zz: "m", query_type: 28, rrtype: "AAAA" }).normalizedPayload?.dns?.question?.type)})`);
  // THE CORPUS RECORD THAT WAS WRONGLY EMPTY: the DNS-tunnelling query. Read out
  // of the corpus rather than restated, so it cannot pass against a copy.
  const tunnel = records.find((r) => /"qtype_name"\s*:\s*"TXT"/.test(r.line));
  ok(tunnel !== undefined, "3: the corpus's Zeek DNS-tunnelling record is still there");
  ok(tunnel === undefined || tunnel.np?.dns?.question?.type === "TXT",
    `3: …and its query type now lands (got ${JSON.stringify(tunnel?.np?.dns?.question?.type)})`);
  // ONE REGISTRY, NOT THREE. Both read sites refuse and admit the same values;
  // a set that drifts in either file is what XNV-001 was.
  const drift = ["AXFR", "IXFR", "NSEC3PARAM", "OPENPGPKEY", "A", "TXT", "login_credential", "direct-ip", "v1"]
    .filter((v) => (_rawRegistryAdjacentFields(`query_type=${v} query_name=a.example.com`)?.["dns.question.type"] !== undefined)
      !== (normalizeLog({ some_marker_zz: "m", query_type: v }).normalizedPayload?.dns?.question?.type !== undefined));
  ok(drift.length === 0, `3: the harvest and the ingest read site agree on every value (${drift.join(", ")})`);
  // A FIREWALL VERDICT UNDER `qtype` is still not a query type — the other
  // corpus record this guard exists for.
  ok(read("2026-07-02T14:23:11Z fw-01 vendorapp: qtype=direct-ip action=allow src_ip=203.0.113.5").np?.dns?.question?.type === undefined,
    "3: a firewall verdict under qtype is refused");
  // …and the numeric RR codes, refused for want of evidence about the registry.
  const numeric = read("2026-07-02T14:23:11Z dns-01 msdns: QueryName=a.example.com RecordType=15");
  ok(numeric.np?.dns?.question?.type === undefined,
    `3: a numeric RR code is refused rather than mapped on a guess (got ${JSON.stringify(numeric.np?.dns?.question?.type)})`);
  // Every stored type and rcode is in its registry — READ FROM THE REGISTRY,
  // not from a copy of it. This assertion used to carry its own 20-entry set,
  // which is the third copy of a list that already existed twice in server/ and
  // is how all three came to disagree (XNV-001).
  const QT = DNS_RR_TYPES;
  // Read from the registry, not from a copy — as for QT above.
  const RC = DNS_RCODES;
  const types = records.map((r) => r.np?.dns?.question?.type).filter((v): v is string => typeof v === "string" && v !== "");
  const codes = records.map((r) => r.np?.dns?.response_code).filter((v): v is string => typeof v === "string" && v !== "");
  ok(types.every((t) => QT.has(t)), `3: every stored query type is an RR type (${types.filter((t) => !QT.has(t)).join(", ")})`);
  ok(codes.every((c) => RC.has(c)), `3: every stored rcode is in the registry (${codes.filter((c) => !RC.has(c)).join(", ")})`);
}

// ── 4. A DNS name is a hostname, and the root dot is a separator ──────────
{
  // Route 53 Resolver writes the fully-qualified form with the root dot. It
  // delimits the zone rather than belonging to the name, and leaving it on made
  // one name two grouping keys.
  const r53 = read('{"version":"1.100000","account_id":"123456789012","vpc_id":"vpc-0abc123","query_timestamp":"2026-07-01T00:30:00Z","query_name":"suspicious-domain.example.com.","query_type":"A","rcode":"NOERROR","srcaddr":"10.0.1.99","srcport":"52341","transport":"UDP"}');
  ok(r53.np?.dns?.question?.name === "suspicious-domain.example.com",
    `4: the root dot is a separator, not part of the name (got ${JSON.stringify(r53.np?.dns?.question?.name)})`);
  // Every stored name has a dot and no trailing one.
  const names = records.map((r) => r.np?.dns?.question?.name).filter((v): v is string => typeof v === "string" && v !== "");
  ok(names.length >= 5, `4: ${names.length} stored DNS names to check`);
  ok(names.every((n) => n.includes(".") && !n.endsWith(".") && n === n.toLowerCase()),
    `4: every one is a lower-case dotted name (${names.filter((n) => !n.includes(".") || n.endsWith(".") || n !== n.toLowerCase()).join(", ")})`);
}

// ── 5. A SID that names an account, and one that names none ──────────────
{
  const real = read('{"EventID":4698,"Channel":"Security","Computer":"FIN-WKS-07","SubjectUserSid":"S-1-5-21-1004336348-1177238915-682003330-1105","SubjectUserName":"jdoe","TaskName":"\\\\Updater","TimeCreated":"2026-08-27T09:04:00.000Z"}');
  ok(real.np?.user?.id === "S-1-5-21-1004336348-1177238915-682003330-1105",
    `5: a real SID reaches user.id (got ${JSON.stringify(real.np?.user?.id)})`);
  // The NULL SID is what Windows writes on a 4625 to say there was no subject.
  // Storing it manufactures a user that groups every failed logon together.
  const nul = read('{"EventID":4625,"Channel":"Security","Computer":"DC-01","SubjectUserSid":"S-1-0-0","TargetUserName":"administrator","LogonType":"3","TimeCreated":"2026-08-27T09:04:00.000Z"}');
  ok(nul.np?.user?.id === undefined,
    `5: the NULL SID names no account (got ${JSON.stringify(nul.np?.user?.id)})`);
  // Every stored SID is SID-shaped and in its own record.
  const sids = records.map((r) => ({ v: r.np?.user?.id, l: r.line, p: r.p.parserUsed }))
    .filter((x): x is { v: string; l: string; p: string } => typeof x.v === "string" && x.v !== "");
  ok(sids.length >= 7, `5: ${sids.length} stored SIDs to check`);
  const bad = sids.filter((x) => !/^S-1-\d+(?:-\d+)*$/.test(x.v) || x.v === "S-1-0-0" || !x.l.includes(x.v));
  ok(bad.length === 0, `5: every one is a SID its record states (${bad.map((x) => `${x.p}=${x.v}`).join(", ")})`);
}

// ── 6. A CVSS base score is a number in 0..10 ─────────────────────────────
{
  const score = read("<134>Aug 18 02:14:33 scanner-01 AwsInspector: finding=CVE-2021-44228 cvssScore=9.8 severity=CRITICAL resource=i-0abcd1234ef56789");
  ok(score.np?.vulnerability?.score?.base === 9.8,
    `6: a base score reaches the column (got ${JSON.stringify(score.np?.vulnerability?.score?.base)})`);
  // A CVSS VECTOR is not a score. Three corpus records state one.
  const vector = read("<134>Aug 18 02:14:33 scanner-01 scanner: cve=CVE-2021-44228 CVSS=3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H severity=critical");
  ok(vector.np?.vulnerability?.score?.base === undefined,
    `6: a CVSS vector string is not a base score (got ${JSON.stringify(vector.np?.vulnerability?.score?.base)})`);
  const outOfRange = read("<134>Aug 18 02:14:33 scanner-01 scanner: cve=CVE-2021-44228 base_score=98 severity=critical");
  ok(outOfRange.np?.vulnerability?.score?.base === undefined,
    `6: 98 is outside the CVSS range (got ${JSON.stringify(outOfRange.np?.vulnerability?.score?.base)})`);
  const scores = records.map((r) => r.np?.vulnerability?.score?.base).filter((v): v is number => typeof v === "number");
  ok(scores.length >= 4, `6: ${scores.length} stored scores to check`);
  ok(scores.every((n) => n >= 0 && n <= 10), `6: every one is in 0..10 (${scores.filter((n) => n < 0 || n > 10).join(", ")})`);
}

// ── 7. The GCP project ────────────────────────────────────────────────────
{
  const gcp = read('{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"compute.googleapis.com","methodName":"v1.compute.instances.delete","authenticationInfo":{"principalEmail":"ops@acme.example"}},"resource":{"labels":{"project_id":"acme-prod"}},"logName":"projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity","timestamp":"2026-08-24T09:25:00Z"}');
  ok(gcp.np?.cloud?.project?.id === "acme-prod",
    `7: the project reaches cloud.project.id (got ${JSON.stringify(gcp.np?.cloud?.project?.id)})`);
  const placeholder = read("2026-07-02T14:23:11Z gw-01 vendorapp: project_id=42 user=jdoe action=allow");
  ok(placeholder.np?.cloud?.project?.id === undefined,
    `7: a one-or-two-digit value is a placeholder, not a project (got ${JSON.stringify(placeholder.np?.cloud?.project?.id)})`);
  const projects = records.map((r) => ({ v: r.np?.cloud?.project?.id, l: r.line }))
    .filter((x): x is { v: string; l: string } => typeof x.v === "string" && x.v !== "");
  ok(projects.length >= 13, `7: ${projects.length} stored projects to check`);
  ok(projects.every((x) => x.l.includes(x.v)), `7: every one appears in its own record`);
}

// ── 8. THE THREE LATENT INGEST-LIST TRAPS ────────────────────────────────
//
// None of these fires today — no parser emits `EventType`, `Details` or
// `priority` into `fields`, which is why the three columns are empty rather
// than wrong. Pinned so that the day one does, this says so.
{
  const ct = '{"eventVersion":"1.08","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","eventType":"AwsConsoleSignIn","awsRegion":"us-east-1","recipientAccountId":"123456789012","userIdentity":{"userName":"alice","type":"IAMUser"},"eventTime":"2026-06-30T14:22:11Z"}';
  ok(read(ct).np?.registry?.value === undefined,
    `8: a CloudTrail eventType is not a registry value (got ${JSON.stringify(read(ct).np?.registry?.value)})`);
  const gl = '{"id":9001,"author_id":44,"entity_type":"Project","change":"visibility","details":{"from":"private","to":"public"},"created_at":"2026-08-24T09:25:00Z","entity_path":"acme/payments"}';
  ok(read(gl).np?.registry?.data?.strings === undefined,
    `8: a GitLab details object is not registry data (got ${JSON.stringify(read(gl).np?.registry?.data?.strings)})`);
  const gcpPri = '{"logName":"projects/p/logs/syslog","resource":{"type":"gce_instance"},"jsonPayload":{"message":"ok"},"priority":1000,"timestamp":"2026-08-24T09:25:00Z"}';
  const pri = read(gcpPri).np?.log?.syslog?.priority;
  ok(pri === undefined || (typeof pri === "number" && pri >= 0 && pri <= 191),
    `8: no syslog priority outside 0..191 (got ${JSON.stringify(pri)})`);
  // Over the corpus, all three stay empty.
  for (const path of ["registry.value", "registry.data.strings"]) {
    ok(count(path) === 0, `8: ${path} is still empty on every record (${count(path)})`);
  }
  const pris = records.map((r) => r.np?.log?.syslog?.priority).filter((v): v is number => typeof v === "number");
  ok(pris.every((n) => n >= 0 && n <= 191), `8: every stored syslog priority is a PRI (${pris.filter((n) => n < 0 || n > 191).join(", ")})`);
}

// ── 9. ONE RULE, BOTH READ SITES ─────────────────────────────────────────
//
// Every guard in section 3-7 was applied to the HARVEST only. `doNormalize`
// reads the same keys off the raw record for the JSON ingress routes with a
// bare `str(pick(…))`, so each trap walked straight into the column by that
// path: `query_name=jdoe` became a DNS question, `SubjectUserSid=S-1-0-0` a
// user, `base_score=50126` a CVSS score, `project_id={` a project, and
// `Suspicious-Domain.Example.com.` a third grouping key for a name the harvest
// had already canonicalised. The rules now live in
// server/ingestValueGuards.ts and BOTH sites call them; this section is what
// stops them diverging again.
{
  const ingest = (rec: Record<string, unknown>, path: string) =>
    at(normalizeLog({ some_marker_zz: "m", EventID: "4625", ...rec }).normalizedPayload, path);
  // [raw key, value, column, the harvest line that carries the same pair]
  const pairs: [string, string, string, string][] = [
    ["queryName", "jdoe", "dns.question.name", "queryName=jdoe"],
    ["query_name", "Suspicious-Domain.Example.com.", "dns.question.name", "query_name=Suspicious-Domain.Example.com."],
    ["query_name", "good.example.com", "dns.question.name", "query_name=good.example.com"],
    ["user_sid", "S-1-0-0", "user.id", "user_sid=S-1-0-0"],
    ["user_sid", "jdoe@corp.example", "user.id", "user_sid=jdoe@corp.example"],
    ["user_sid", "S-1-5-21-1-2-3-1105", "user.id", "user_sid=S-1-5-21-1-2-3-1105"],
    ["cvss_score", "50126", "vulnerability.score.base", "cvss_score=50126"],
    ["cvss_score", "7.5", "vulnerability.score.base", "cvss_score=7.5"],
    ["rcode", "AccessDenied", "dns.response_code", "rcode=AccessDenied"],
    ["rcode", "NXDOMAIN", "dns.response_code", "rcode=NXDOMAIN"],
    ["query_type", "AXFR", "dns.question.type", "query_type=AXFR"],
    ["record_type", "login_credential", "dns.question.type", "record_type=login_credential"],
  ];
  const HARVEST_KEY: Record<string, string> = { "user.id": "user_sid", "vulnerability.score.base": "cvss_score" };
  const disagree: string[] = [];
  for (const [key, value, column, line] of pairs) {
    const got = ingest({ [key]: value }, column);
    const hv = _rawRegistryAdjacentFields(line)?.[HARVEST_KEY[column] ?? column];
    // Compared as "stored or refused", and on the stored VALUE, so a site that
    // canonicalises differently is a disagreement too.
    if (String(got ?? "∅") !== String(hv ?? "∅")) disagree.push(`${line} → ingest ${JSON.stringify(got)} vs harvest ${JSON.stringify(hv)}`);
  }
  ok(disagree.length === 0, `9: the two read sites agree on every value (${disagree.join("; ")})`);
  // And each trap is refused at the ingest site specifically — the site that
  // had no guard at all, so a regression there cannot hide behind the harvest.
  ok(ingest({ queryName: "jdoe" }, "dns.question.name") === undefined, "9: a user name is not a DNS question at ingest");
  ok(ingest({ query_name: "A.Example.com." }, "dns.question.name") === "a.example.com", "9: …and a question is canonicalised at ingest");
  ok(ingest({ SubjectUserSid: "S-1-0-0" }, "user.id") === undefined, "9: the NULL SID is refused at ingest");
  ok(ingest({ base_score: "50126" }, "vulnerability.score.base") === undefined, "9: an error code is not a CVSS score at ingest");
  ok(ingest({ project_id: "{" }, "cloud.project.id") === undefined, "9: a JSON opener is not a project id at ingest");
  ok(ingest({ project_id: "42" }, "cloud.project.id") === undefined, "9: …nor a two-digit number");
  ok(ingest({ project_id: "my-prod-project" }, "cloud.project.id") === "my-prod-project", "9: …while a real project id lands");
  // A non-SID under the CANONICAL user.id is not a mis-map: ECS user.id is a
  // generic identifier, and refusing it would lose a cloud IAM id outright.
  ok(ingest({ "user.id": "AIDAEXAMPLEUSERID" }, "user.id") === "AIDAEXAMPLEUSERID",
    "9: a non-SID under the canonical user.id still lands");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ seven columns that were empty on every record");
