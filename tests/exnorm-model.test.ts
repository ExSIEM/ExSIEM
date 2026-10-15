/**
 * ExNorm — every spelling the model declares is a spelling the product honours.
 *
 * WHAT THIS REPRODUCES. Before shared/exnorm.ts, "normalized field" meant the
 * ECS name the catalog listed, and nothing else: of 58 spellings an analyst
 * might type into a `where` clause — `ip_src`, `SourceAddress`, `dest_port`,
 * `cmdline`, `EventID`, `sha256` — 12 resolved and 46 were "unknown field",
 * failing closed. The rule engine, the ExQL engine, the ingest normalizer and
 * the client each kept their own alias table and none of them agreed. ExNorm is
 * the one declaration; this gate is what makes a declaration mean something.
 *
 * GROUND TRUTH IS THE ENGINES, NOT THE MODEL. Every check below asks the real
 * thing: ExQL's own resolver and validator, the correlation engine's own
 * compiled matcher and group-key resolver, the real normalizer executed over a
 * record that carries exactly one declared key. A model entry that no engine
 * honours fails here, so the model cannot drift into a list of wishes.
 *
 *   1. The model is well-formed: unique names and short names, no two fields
 *      claiming one folded spelling, no dotted alias (unreachable by design).
 *   2. Every canonical name is a catalog field or a typed column, with the
 *      catalog's own data type — ExNorm invents no second vocabulary.
 *   3. ExQL: every short name and alias, in every case and separator
 *      convention, validates and executes against the field's column or path;
 *      the canonical dotted name keeps reading the ECS tree; the base segment
 *      treats a model spelling as a field; junk and the deliberately refused
 *      ambiguous spellings still fail closed.
 *   4. The rule engine: every spelling resolves as a condition (compiled and
 *      interpreted), as a groupBy key and as a uniqueField key, and a control
 *      event without the value does not match.
 *   5. Ingest: every declared ingest key, executed through normalizeLog, lands
 *      at the canonical path (and in the typed column where there is one), and
 *      a record with none of them fabricates no section.
 *   6. The surfaces that show the model — README, docs/EXNORM.md, the rules
 *      guide, the API reference, the Data Fields page, CI — state its counts and
 *      name its gate, recomputed here from the model itself.
 *   7. Raw-key ownership (the 2.1355.0 external validation, XN-001..004): a raw
 *      key is read by one field unless EXNORM_SHARED_INGEST says why not, and
 *      the four reproduced collisions stay fixed — host.ip is the asset's
 *      address (scalar and list), a bare `query` is lifted only with DNS or
 *      database context, a referrer is never the request URL, an explicit
 *      process or file hash stays in its own section.
 *   9. The other JSON ingress routes and the canonical-input contract (the
 *      follow-on, XNF-001..004): the generic /api/logs/ingest JSON branch builds
 *      its row with the same helper and never derives source_ip from host.ip or
 *      the requester's address; the webhook envelope accepts an ECS source
 *      object and a numeric timestamp and says why it refused a payload; flat
 *      canonical network keys survive the webhook; and EVERY model field — all
 *      124 — accepts its own canonical name as raw input, flat and nested.
 *   8. Nested ECS and the direct-ingest contract (the retest, XNR-001..003):
 *      every ingest list reads its own canonical name, so a nested ECS object
 *      — { source: { ip } } — lands; no object is ever stringified into a
 *      field ("[object Object]"); and the row the two push routes store,
 *      server/lib/pushIngestRow.ts, executed over the retest's own payloads,
 *      takes typed columns from the normalizer only, never from host.*.
 *
 * Shown to fail before it shipped, three ways: an alias added to a second field
 * (1 goes red), the ExNorm tier removed from normalizeField (3 goes red), an
 * ingest list emptied in the normalizer (5 goes red).
 *
 * DB-free. Usage: npx tsx tests/exnorm-model.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};
/** One line per invariant, naming the first few offenders rather than one line per field. */
const okAll = (offenders: string[], msg: string) =>
  ok(offenders.length === 0, `${msg}${offenders.length ? `  [${offenders.slice(0, 6).join("; ")}${offenders.length > 6 ? ` +${offenders.length - 6} more` : ""}]` : ""}`);

const TYPED_COLUMNS = new Set(["timestamp", "source", "level", "category", "message", "sourceIp", "destinationIp", "port", "protocol", "action", "user"]);
const NON_SCALAR = new Set(["array", "object"]);
const PROBE = "exnorm-probe-7f2a";
// The integer probe is a Windows event id. One integer field refuses it on
// purpose: the HTTP response status takes only 100..599 (2.1370.0 — an NTSTATUS
// `0xC000006A` and an Istio `response_code: 1` had been stored as HTTP statuses),
// so that field probes with a real status and section 5 pins the refusal.
// …and a CVSS base score is on the 0.0–10.0 scale, so 4625 is not one (2.1383.0
// — `base_score=50126`, an error code, had been stored as a severity score).
const INT_PROBE: Record<string, string> = { "http.response.status_code": "403", "vulnerability.score.base": "7.5" };
const intProbe = (f: { name: string }): string => INT_PROBE[f.name] ?? "4625";
// The string probe is an opaque token. One string field refuses it on purpose:
// a cloud service name is a DOTTED API identifier (s3.amazonaws.com), because
// its ingest list carries the bare spelling `serviceName`, which on a Windows
// service-installation event names wuauserv — so that field probes with a real
// service name and section 5 pins the refusal (main, 2026-10-08).
// …and the DNS query type takes only the RR-type registry, because its ingest
// list carries `record_type`, which on a Keeper Security record is a vault
// entry kind, and `qtype`, which on one firewall record is a verdict (2.1382.0).
// It probes with a real RR type and section 5 pins both refusals.
// A DNS question is a dotted name (`queryName=jdoe` is a user), and a value
// under a key that names a Windows SID must be one (`S-1-0-0` is Windows saying
// there was no subject). Both shapes are server/ingestValueGuards.ts, and both
// are pinned in section 5.
const STR_PROBE: Record<string, string> = {
  "cloud.service.name": "s3.amazonaws.com", "dns.question.type": "AXFR", "dns.response_code": "NXDOMAIN",
  "dns.question.name": "probe.example.com", "user.id": "S-1-5-21-1004336348-1177238915-682003330-1105",
  // A direction is one of ECS's own seven values — `dir` is usually a DIRECTORY
  // and `Incoming` and `inbound` were two grouping keys for one direction.
  "network.direction": "inbound",
  // The transport is a closed vocabulary too (tcp, udp, icmp, …); it reads its
  // own keys since 2026-10-14 (`transport` used to feed network.protocol).
  "network.transport": "udp",
  // …and three more published vocabularies: ECS's three outcomes, the IANA HTTP
  // method registry, and RFC 5424's facility keywords. Each was stored as the
  // record spelled it, so `Success`/`success`/`SUCCESS` and `GET`/`get`/`Get`
  // were three grouping keys apiece.
  "event.outcome": "failure", "http.request.method": "POST",
  "log.syslog.facility.name": "authpriv",
};
const strProbe = (f: { name: string }): string => STR_PROBE[f.name] ?? PROBE;
const getByPath = (o: any, p: string): unknown => p.split(".").reduce((c: any, k) => (c == null ? undefined : c[k]), o);

/** The conventions an analyst might use for one flat spelling. */
function variants(s: string): string[] {
  const out = new Set<string>([s, s.toLowerCase(), s.toUpperCase()]);
  if (s.includes("_")) { out.add(s.replace(/_/g, "-")); out.add(s.replace(/_/g, "")); out.add(s.replace(/_([a-z])/g, (_, c) => c.toUpperCase())); }
  return [...out];
}
/** Only spellings the `where` grammar can read: letters, digits, underscore, dot. */
const whereable = (s: string) => /^[\p{L}_][\p{L}\p{N}_.]*$/u.test(s);

async function main(): Promise<void> {
  const ex: any = await import("../shared/exnorm");
  const cat: any = await import("../server/dataFieldCatalog");
  const exql: any = await import("../server/exqlEngine");
  const rtp: any = await import("../server/realtimePipeline");
  const norm: any = await import("../server/logNormalizer");
  const fields: any[] = ex.EXNORM_FIELDS;
  const models: any[] = ex.EXNORM_MODELS;
  const expectedTarget = (f: any) => f.column ?? `np.${f.name}`;

  console.log("\n=== 1. the model is well-formed ===");
  {
    ok(models.length >= 10 && fields.length >= 100, `a real model: ${models.length} data models, ${fields.length} fields (floors 10 / 100)`);
    const names = fields.map((f) => f.name);
    okAll([...new Set(names.filter((n, i) => names.indexOf(n) !== i))], "canonical names are unique");
    const shorts = fields.map((f) => f.short);
    okAll([...new Set(shorts.filter((n, i) => shorts.indexOf(n) !== i))], "short names are unique");
    const claimed = new Map<string, string>();
    const collisions: string[] = [];
    for (const f of fields) {
      for (const s of ex.exnormSpellings(f)) {
        if (s.includes(".")) continue;
        const k = ex.foldFieldSpelling(s);
        const prev = claimed.get(k);
        if (prev && prev !== f.name) collisions.push(`${s} → ${prev} and ${f.name}`);
        claimed.set(k, f.name);
      }
    }
    okAll(collisions, "no two fields claim one folded spelling");
    okAll(fields.flatMap((f) => f.aliases.filter((a: string) => a.includes(".")).map((a: string) => `${f.name}: ${a}`)),
      "no alias carries a dot (a dotted spelling is matched only as a canonical name)");
    okAll(fields.filter((f) => !f.label || !f.description || !f.models?.length).map((f) => f.name), "every field has a label, a description and a model");
    const modelIds = new Set(models.map((m) => m.id));
    okAll(fields.flatMap((f) => f.models.filter((m: string) => !modelIds.has(m)).map((m: string) => `${f.name}: ${m}`)), "every field's models exist");
    okAll(models.filter((m) => ex.exnormFieldsOf(m.id).length === 0).map((m) => m.id), "every model has at least one field");
    okAll(fields.filter((f) => f.column && !TYPED_COLUMNS.has(f.column)).map((f) => `${f.name}: ${f.column}`), "every column is a typed security_logs column");
    // The resolver folds: the conventions of one spelling are one spelling.
    ok(ex.resolveExNormField("IpSrc")?.name === "source.ip" && ex.resolveExNormField("IP-SRC")?.name === "source.ip" && ex.resolveExNormField("ipsrc")?.name === "source.ip",
      "IpSrc, IP-SRC and ipsrc all resolve to source.ip");
    ok(ex.resolveExNormField("source.address") === undefined, "a catalogued dotted path outside the model is not hijacked by an alias it folds onto (source.address)");
    ok(ex.resolveExNormField("zz_not_a_field") === undefined, "a made-up spelling resolves to nothing");
  }

  console.log("\n=== 2. every canonical name is the catalog's, with the catalog's type ===");
  {
    const byName = new Map<string, any>(cat.BUILT_IN_DATA_FIELDS.map((c: any) => [c.fieldName, c]));
    okAll(fields.filter((f) => !byName.has(f.name) && !TYPED_COLUMNS.has(f.name)).map((f) => f.name),
      "every canonical name is a built-in catalog field or a typed column");
    okAll(fields.filter((f) => byName.has(f.name) && byName.get(f.name).dataType !== f.type).map((f) => `${f.name}: model ${f.type}, catalog ${byName.get(f.name).dataType}`),
      "every field's type is the catalog's dataType");
  }

  console.log("\n=== 3. ExQL: every spelling resolves to the field's column or path ===");
  {
    const wrong: string[] = [], unknown: string[] = [];
    for (const f of fields) {
      const want = expectedTarget(f);
      for (const s of [f.short, ...f.aliases]) {
        for (const v of variants(s)) {
          const got = exql.resolveExQLField(v);
          if (got !== want) wrong.push(`${v} → ${got} (want ${want})`);
          if (whereable(v)) {
            const r = exql.validateExQL(`logs last 1h | where ${v} = "x"`);
            if (r.unknownFields.length) unknown.push(v);
          }
        }
      }
    }
    okAll(wrong, "every short name and alias, in every convention, executes against the field's column or path");
    okAll(unknown, "every whereable spelling passes validation (no 'unknown field')");
    // The canonical dotted name reads the field's typed column when it has one
    // (`user.name` → user, `source.ip` → sourceIp, `log.level` → level) and the
    // ECS tree otherwise. It used to read the tree for every field, which gave
    // `user` and `user.name` different answers on one row and read a path
    // nothing writes for the column-only fields (2026-10-14).
    okAll(fields.filter((f) => f.name.includes(".") && exql.resolveExQLField(f.name) !== (f.column ?? `np.${f.name}`)).map((f) => `${f.name} → ${exql.resolveExQLField(f.name)}`),
      "every canonical dotted name routes to the field's typed column when it has one, else to np.<name> (the normalized document)");
    // The base segment: a model spelling is a field, not free text.
    const base = exql.parseExQLQuery("logs ip_src=203.0.113.9 last 1h");
    ok(base.filters.some((x: any) => x.field === "sourceIp" && x.value === "203.0.113.9"),
      "`logs ip_src=203.0.113.9` filters the sourceIp column rather than searching the message");
    const np = exql.parseExQLQuery("logs cmdline=mimikatz last 1h");
    ok(np.filters.some((x: any) => x.field === "np.process.command_line" && x.value === "mimikatz"),
      "`logs cmdline=mimikatz` filters np.process.command_line");
    const free = exql.parseExQLQuery("logs zz_not_a_field=abc last 1h");
    ok(free.filters.some((x: any) => x.field === "message" && x.operator === "contains" && x.value === "zz_not_a_field=abc"),
      "an unknown key=value in the base segment still searches the message text");
    // Pinned refusals and legacy meanings.
    for (const j of ["zz_not_a_field", "ip_src_zz", "sourceaddressx"]) {
      ok(exql.validateExQL(`logs | where ${j} = "x"`).unknownFields.length === 1, `\`${j}\` is still unknown (fails closed)`);
    }
    for (const [amb, why] of [["hash", "an md5 typed into a sha256 filter would match nothing"], ["query", "DNS and database logs both use it"], ["s_ip", "IIS server ip versus a source ip"]]) {
      ok(exql.validateExQL(`logs | where ${amb} = "x"`).unknownFields.length === 1, `\`${amb}\` stays refused — ${why}`);
    }
    ok(exql.resolveExQLField("src_port") === "np.source.port" && exql.resolveExQLField("srcport") === "np.source.port",
      "`src_port` reads the SOURCE port (it used to read the destination-port column)");
    ok(exql.resolveExQLField("dst_port") === "port" && exql.resolveExQLField("port") === "port", "`dst_port` and `port` keep the port column");
    ok(exql.resolveExQLField("hostname") === "hostname" && exql.resolveExQLField("host") === "hostname", "`hostname` and `host` keep their long-standing ExQL meaning");
    ok(exql.resolveExQLField("source.ip") === "sourceIp" && exql.resolveExQLField("src_ip") === "sourceIp", "`source.ip` and `src_ip` read the same typed column");
  }

  console.log("\n=== 4. the rule engine: every spelling is a condition, a groupBy and a uniqueField ===");
  {
    const cond: string[] = [], group: string[] = [], control: string[] = [], groupCol: string[] = [];
    for (const f of fields) {
      if (NON_SCALAR.has(f.type) || f.name.startsWith("@")) continue;
      const value = f.type === "ip" ? "203.0.113.77" : (f.type === "integer" || f.type === "float" || f.type === "duration") ? intProbe(f) : strProbe(f);
      const entry: any = { id: "p", tenantId: "t-gate", source: "gate", level: "info", category: "gate", message: "probe", normalizedPayload: {}, rawPayload: {} };
      if (f.column) entry[f.column] = value;
      else {
        const segs = f.name.split("."); let node = entry.normalizedPayload;
        for (let i = 0; i < segs.length - 1; i++) node = node[segs[i]] = {};
        node[segs[segs.length - 1]] = value;
      }
      const blank: any = { ...entry, normalizedPayload: {}, rawPayload: {} };
      if (f.column) delete blank[f.column];
      for (const s of [f.short, ...f.aliases]) {
        const rule: any = { id: "r", tenantId: "t-gate", conditions: [{ field: s, operator: "equals", value }] };
        const compiled = rtp.compileRule(rule);
        if (!compiled(entry, {})) cond.push(`${s} (compiled)`);
        if (!rtp._evaluateRuleForTests(entry, rule)) cond.push(`${s} (interpreted)`);
        if (compiled(blank, {}) || rtp._evaluateRuleForTests(blank, rule)) control.push(s);
        if (rtp.resolveGroupKey(entry, s) !== value.toLowerCase()) group.push(`${s} → ${JSON.stringify(rtp.resolveGroupKey(entry, s))}`);
        if (rtp.resolveGroupKey(blank, s) !== "") control.push(`${s} (group)`);
        if (f.column && f.column !== "timestamp" && f.column !== "message" && rtp.normalizeGroupByField(s) !== f.column) groupCol.push(`${s} → ${rtp.normalizeGroupByField(s)}`);
      }
    }
    okAll(cond, "an equals condition on every spelling matches the event carrying the value (compiled and interpreted matchers agree)");
    okAll(control, "a control event without the value does not match and yields no group key (fails closed)");
    okAll(group, "every spelling resolves as a groupBy / uniqueField key");
    okAll(groupCol, "every column-backed spelling groups on its typed column (SQL narrowing)");
    ok(rtp.resolveGroupKey({ sourceIp: "203.0.113.5", normalizedPayload: { source: { ip: "203.0.113.5" } } }, "source.ip") === "203.0.113.5"
       && rtp.resolveGroupKey({ sourceIp: "203.0.113.5", normalizedPayload: {} }, "source.ip") === "203.0.113.5",
      "the canonical dotted name of a column-backed field resolves from the typed column, as its short name does");
    ok(rtp.resolveGroupKey({ normalizedPayload: { process: { name: "cmd.exe" } } }, "process.name") === "cmd.exe",
      "the canonical dotted name of a document-only field still resolves from the normalized document");
  }

  console.log("\n=== 5. ingest: every declared key lands at the canonical path ===");
  {
    const miss: string[] = [], col: string[] = [];
    let total = 0;
    for (const f of fields) {
      if (!f.ingest) continue;
      for (const k of f.ingest) {
        total++;
        const value = f.type === "ip" ? "203.0.113.9" : (f.type === "integer" || f.type === "float" || f.type === "duration") ? intProbe(f) : strProbe(f);
        // winlog.* rides only on a real Windows signal — a record id alone must
        // not fabricate a Windows section, so those two probes carry an event id.
        const ctx = f.name === "winlog.record_id" || f.name === "winlog.activity_id" ? { EventID: "4624" } : {};
        const r = norm.normalizeLog({ some_marker_zz: "m", ...ctx, [k]: value });
        let got = getByPath(r.normalizedPayload, f.name);
        if (Array.isArray(got)) got = got[0];
        if (String(got) !== value) miss.push(`${f.name} via ${k} → ${JSON.stringify(got)}`);
        if (f.column && f.column !== "timestamp" && String(r[f.column]) !== value) col.push(`${f.name} via ${k} → column ${JSON.stringify(r[f.column])}`);
      }
    }
    ok(total >= 400, `the model declares ${total} ingest keys (floor 400)`);
    okAll(miss, "every ingest key, executed through normalizeLog, lands at the canonical path");
    okAll(col, "…and in the typed column where the field has one");
    {
      const at = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "http.response.status_code");
      ok(at({ "sc-status": "4625" }) === undefined, "an HTTP status outside 100..599 (the integer probe, 4625) is refused rather than stored");
      ok(at({ "sc-status": "0xC000006A" }) === undefined, "an NTSTATUS sent as statusCode is refused (it is not an HTTP status)");
      const svc = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "cloud.service.name");
      ok(svc({ serviceName: "wuauserv" }) === undefined, "a bare Windows service name sent as serviceName is refused as a cloud service (not a dotted API identifier)");
      ok(svc({ serviceName: "s3.amazonaws.com" }) === "s3.amazonaws.com", "…while a real cloud service identifier lands");
      const qt = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "dns.question.type");
      ok(qt({ record_type: "login_credential" }) === undefined, "a Keeper vault entry kind sent as record_type is refused as a DNS query type");
      ok(qt({ qtype: "direct-ip" }) === undefined, "…and a firewall verdict sent as qtype is refused too");
      ok(qt({ qtype_name: "TXT" }) === "TXT", "…while Zeek's own qtype_name lands (the corpus's DNS-tunnelling record)");
      ok(qt({ qtype: 28, qtype_name: "AAAA" }) === "AAAA", "…and a numeric qtype beside it does not shadow the name Zeek writes");
      ok(qt({ query_type: "AXFR" }) === "AXFR", "…and a zone transfer is a query type (two shipped rules hunt it)");
      // The response code is the same closed registry, and until 2.1383.0 this
      // read site applied no guard at all while its own raw harvest did.
      const rc = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "dns.response_code");
      ok(rc({ rcode: "AccessDenied" }) === undefined, "an Azure AD sign-in error sent as rcode is refused as a DNS response code");
      ok(rc({ rcode: 50126 }) === undefined, "…and so is an AADSTS error number");
      ok(rc({ rcode: "0x534" }) === undefined, "…and a Windows error code");
      ok(rc({ rcode: 0 }) === undefined, "…and a bare 0, however plausible it looks beside NOERROR");
      ok(rc({ rcode: 3, rcode_name: "NXDOMAIN" }) === "NXDOMAIN", "…while Zeek's rcode_name is read past the numeric rcode before it");
      ok(rc({ rcode: "nxdomain" }) === "NXDOMAIN", "…and a registry name lands, upper-cased");
      // THE OTHER FOUR GUARDS THE HARVEST HAD AND THIS READ SITE DID NOT.
      const qn = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "dns.question.name");
      ok(qn({ queryName: "jdoe" }) === undefined, "a user name sent as queryName is refused as a DNS question");
      ok(qn({ query_name: "Suspicious-Domain.Example.com." }) === "suspicious-domain.example.com",
        "…and a question is one grouping key: root dot removed, case folded");
      const uid = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", EventID: "4625", ...rec }).normalizedPayload, "user.id");
      ok(uid({ SubjectUserSid: "S-1-0-0" }) === undefined, "the NULL SID is refused rather than manufacturing a user");
      ok(uid({ user_sid: "jdoe@corp.example" }) === undefined, "…and a value that is not a SID under a key that names one");
      ok(uid({ SubjectUserSid: "S-1-5-21-1-2-3-1105" }) === "S-1-5-21-1-2-3-1105", "…while a real SID lands");
      ok(uid({ "user.id": "AIDAEXAMPLEUSERID" }) === "AIDAEXAMPLEUSERID", "…and a non-SID under the CANONICAL user.id still lands (ECS generic identifier)");
      const vs = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "vulnerability.score.base");
      ok(vs({ base_score: "50126" }) === undefined, "an error code sent as base_score is refused as a CVSS score");
      ok(vs({ cvss_score: "3.1/AV:N/AC:L/PR:N" }) === undefined, "…and a CVSS vector string is not a score");
      ok(vs({ cvss: "7.5" }) === 7.5, "…while a score on the 0–10 scale lands");
      const pid = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "cloud.project.id");
      ok(pid({ project_id: "{" }) === undefined, "a JSON opener sent as project_id is refused");
      ok(pid({ project_id: "42" }) === undefined, "…and a two-digit number is not an identifier");
      ok(pid({ project_id: "my-prod-project" }) === "my-prod-project", "…while a real project id lands");
      const dir = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "network.direction");
      ok(dir({ dir: "/var/log/nginx" }) === undefined, "a directory path sent as dir is refused as a network direction");
      ok(dir({ direction: "Incoming" }) === "inbound", "…and Incoming is the same direction as inbound, not a second one");
      ok(dir({ direction: "0" }) === undefined, "…while a bare 0 is not mapped: vendors disagree on which direction it numbers");
      const tp = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "network.transport");
      ok(tp({ proto: "http" }) === undefined, "an application protocol is not a transport");
      ok(tp({ proto: "tcp" }) === "tcp", "…while a transport is");
      const oc = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "event.outcome");
      ok(oc({ outcome: "Success" }) === "success" && oc({ outcome: "SUCCESS" }) === "success",
        "Success, SUCCESS and success are ONE outcome, not three grouping keys");
      ok(oc({ outcome: "allowed" }) === undefined, "…while a verdict word is not an outcome at all");
      {
        // …and refusing it loses nothing: the same key feeds event.action, which
        // is where ECS puts a verdict.
        const np: any = norm.normalizeLog({ some_marker_zz: "m", outcome: "allowed" }).normalizedPayload;
        ok(getByPath(np, "event.action") === "allow", "…because it still reaches event.action from the same key (folded to the verdict vocabulary: allowed → allow)");
      }
      const hm = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "http.request.method");
      ok(hm({ method: "get" }) === "GET" && hm({ method: "Get" }) === "GET", "get, Get and GET are ONE method");
      ok(hm({ method: "tools/call" }) === undefined, "…while a JSON-RPC method name is not an HTTP method");
      ok(hm({ method: "google.cloud.bigquery.v2.JobService.InsertJob" }) === undefined, "…nor a GCP audit methodName");
      ok(hm({ method: "PURGE" }) === "PURGE", "…and a cache-invalidation method a real proxy writes still lands");
      const fac = (rec: Record<string, unknown>) => getByPath(norm.normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, "log.syslog.facility.name");
      ok(fac({ facility: "my-facility" }) === undefined, "a word of the source's own is not a syslog facility");
      ok(fac({ facility: "AuthPriv" }) === "authpriv", "…while a keyword from RFC 5424 lands, case folded");
      ok(String(at({ "sc-status": "403" })) === "403", "…while a real status lands");
    }
    const nothing = norm.normalizeLog({ some_marker_zz: "m" }).normalizedPayload;
    okAll(Object.keys(nothing).filter((k) => !["event", "winlog"].includes(k)), "a record with no known key fabricates no section");
    ok(norm.normalizeLog({ outcome: "failure" }).normalizedPayload.event?.outcome === "failure", "an explicit outcome lands at event.outcome");
    ok(norm.normalizeLog({ dst_hostname: "db01" }).normalizedPayload.destination?.domain === "db01", "a destination hostname lands at the catalogued destination.domain");
  }

  console.log("\n=== 6. the surfaces that show the model state its own counts ===");
  {
    const counts = ex.exnormCounts();
    const readme = read("README.md").split("\n").filter((l) => !l.trimStart().startsWith(">")).join("\n");
    ok(/ExNorm/.test(readme) && /docs\/EXNORM\.md/.test(readme), "README names ExNorm and links docs/EXNORM.md");
    const claim = /\*\*(\d+) data models\*\*, \*\*(\d+) fields\*\* and \*\*(\d+) spellings\*\*/.exec(readme);
    ok(claim !== null && Number(claim[1]) === counts.models && Number(claim[2]) === counts.fields && Number(claim[3]) === counts.spellings,
      `README's ExNorm counts are the model's own (${counts.models} models, ${counts.fields} fields, ${counts.spellings} spellings)${claim ? ` [stated ${claim[1]}/${claim[2]}/${claim[3]}]` : " [no claim found]"}`);
    ok(/tests\/exnorm-model\.test\.ts/.test(readme), "README names this gate");
    const doc = read("docs/EXNORM.md");
    const dclaim = /(\d+) data models[^\n]*?(\d+) fields[^\n]*?(\d+) spellings[^\n]*?(\d+) ingest keys/.exec(doc);
    ok(dclaim !== null && Number(dclaim[1]) === counts.models && Number(dclaim[2]) === counts.fields && Number(dclaim[3]) === counts.spellings && Number(dclaim[4]) === counts.ingest,
      `docs/EXNORM.md states the model's counts${dclaim ? ` [stated ${dclaim.slice(1).join("/")}]` : " [no claim found]"}`);
    okAll(fields.filter((f) => !doc.includes(`\`${f.name}\``) || !doc.includes(`\`${f.short}\``)).map((f) => f.name),
      "docs/EXNORM.md lists every field by canonical and short name");
    okAll(models.filter((m) => !doc.includes(`(\`${m.id}\`)`)).map((m) => m.id), "docs/EXNORM.md has a section per model");
    ok(/ExNorm/.test(read("docs/DETECTION_RULES_GUIDE.md")), "the rules guide tells authors any ExNorm spelling works");
    const api = read("docs/API_DOCUMENTATION.md");
    ok(api.includes("`/api/exnorm`") && api.includes("`/api/exnorm/resolve`"), "the API reference lists both ExNorm routes");
    ok(/\/api\/exnorm\/resolve/.test(read("docs/API.md")), "docs/API.md describes the ExNorm endpoints");
    ok(/tests\/exnorm-model\.test\.ts/.test(read(".github/workflows/ci.yml")), "CI runs this gate");
    const page = stripComments(read("client/src/pages/data-fields.tsx"));
    ok(/ExNormModelBrowser/.test(page) && /tab-exnorm-model/.test(page), "the Data Fields page has the ExNorm Model tab");
    ok(/from "@shared\/exnorm"/.test(stripComments(read("client/src/components/ExNormModelBrowser.tsx"))), "the model browser reads the same module the engines do");
    ok(/EXNORM_FIELDS/.test(stripComments(read("client/src/lib/ruleBuilderOptions.ts"))), "the rule builder's field picker offers the ExNorm short names");
    ok(/registerExNormRoutes\(app\)/.test(stripComments(read("server/index.ts"))), "the ExNorm routes are registered at boot");
  }

  console.log("\n=== 7. raw-key ownership: one field per key unless the model says why (XN-001..004) ===");
  {
    const shared: Map<string, string[]> = ex.exnormSharedIngestKeys();
    const allow: Record<string, { fields: string[]; reason: string }> = ex.EXNORM_SHARED_INGEST;
    okAll([...shared].filter(([k, fs]) => !allow[k] || [...fs].sort().join() !== [...allow[k].fields].sort().join())
        .map(([k, fs]) => `${k} → ${fs.join(", ")}`),
      "every raw key read by more than one field is declared in EXNORM_SHARED_INGEST with exactly those fields");
    okAll(Object.keys(allow).filter((k) => !shared.has(k)), "every declared shared key is still actually shared (the list cannot rot)");
    okAll(Object.entries(allow).filter(([, v]) => !v.reason || v.reason.length < 40).map(([k]) => k), "every shared key carries a reason");
    const np = (raw: any) => norm.normalizeLog(raw).normalizedPayload;
    // XN-001 — host.ip is the asset, never the peer.
    { const r = norm.normalizeLog({ "host.ip": "198.51.100.70" });
      ok(r.sourceIp === undefined && r.normalizedPayload.source === undefined && JSON.stringify(r.normalizedPayload.host?.ip) === JSON.stringify(["198.51.100.70"]),
        "XN-001: an ECS record carrying only host.ip stores it at host.ip and nothing at source.ip"); }
    ok(JSON.stringify(np({ host: { ip: ["198.51.100.70", "fd00::70"], name: "web01" } }).host?.ip) === JSON.stringify(["198.51.100.70", "fd00::70"]),
      "XN-001: a nested ECS host.ip LIST keeps both addresses");
    { const r = norm.normalizeLog({ "host.ip": "198.51.100.70", src_ip: "203.0.113.9" });
      ok(r.sourceIp === "203.0.113.9" && r.normalizedPayload.host?.ip?.[0] === "198.51.100.70", "XN-001: with both present each lands in its own place"); }
    // XN-002 — a bare `query` is lifted only with context.
    ok(np({ query: "SELECT * FROM payment_cards" }).dns === undefined && np({ query: "SELECT * FROM payment_cards" }).database?.query === "SELECT * FROM payment_cards",
      "XN-002: a SQL-shaped bare query is a database statement and not a DNS question");
    ok(np({ query: "evil.example.com", qtype: "A" }).dns?.question?.name === "evil.example.com" && np({ query: "evil.example.com", qtype: "A" }).database === undefined,
      "XN-002: a bare query beside a DNS sibling key is the DNS question and not a statement");
    ok(np({ query: "evil.example.com" }).dns?.question?.name === "evil.example.com" && np({ query: "evil.example.com" }).database === undefined,
      "XN-002: a hostname-shaped bare query is the DNS question");
    ok(np({ query: "something plain" }).dns === undefined && np({ query: "something plain" }).database === undefined,
      "XN-002: a bare query with no context is lifted into neither section");
    // qtype alone legitimately sets dns.question.type; the question NAME is what must stay empty.
    ok(np({ query: "SELECT 1", qtype: "A" }).dns?.question?.name === undefined && np({ query: "SELECT 1", qtype: "A" }).database === undefined,
      "XN-002: a bare query with contradictory context is lifted into neither");
    // XN-003 — a referrer is not the request URL.
    { const r = np({ "http.request.referrer": "https://referrer.example/path" });
      ok(r.url === undefined && r.http?.request?.referrer === "https://referrer.example/path", "XN-003: an ECS referrer alone yields the referrer and no url.*"); }
    { const r = np({ url: "/index.html", referer: "https://referrer.example/path" });
      ok(r.url?.original === "/index.html" && r.http?.request?.referrer === "https://referrer.example/path", "XN-003: with both present the two stay distinct"); }
    // XN-004 — explicit hashes stay in their own section.
    const H = "a".repeat(64);
    { const r = np({ "process.hash.sha256": H }); ok(r.process?.hash?.sha256 === H && r.file === undefined, "XN-004: an explicit process hash reaches process.hash only"); }
    { const r = np({ "file.hash.sha256": H }); ok(r.file?.hash?.sha256 === H && r.process === undefined, "XN-004: an explicit file hash reaches file.hash only"); }
    // EXSIEM-106-004 — XN-004's second half, "bare spellings land in both,
    // declared as such", was itself wrong. A bare hash is UNSCOPED evidence:
    // a file-create row carries the acting process AND the created file's
    // hash, so filling process.hash.* from a bare key stated that the acting
    // process has the dropped file's hash. It reads into file.hash.* only.
    { const r = np({ sha256: H });
      ok(r.file?.hash?.sha256 === H && r.process === undefined,
        `106-004: a bare sha256 is unscoped — the file column only (process ${JSON.stringify(r.process)})`); }
    { const r = np({ sha256: H, CommandLine: "cmd /c whoami", Image: "C:\\Windows\\System32\\cmd.exe" });
      ok(r.file?.hash?.sha256 === H && r.process?.hash?.sha256 === undefined,
        `106-004: …and stays unscoped even beside a command line: the process column takes a key that NAMES the process (got ${JSON.stringify(r.process?.hash)})`); }
    { const r = np({ image_sha256: H, CommandLine: "cmd /c whoami" });
      ok(r.process?.hash?.sha256 === H, `106-004: a key that names the process does reach it (got ${JSON.stringify(r.process?.hash?.sha256)})`); }
    // Sysmon's `Hashes=` is the one bare form the process column still takes,
    // and only on a row that states what RAN and names no other file as the
    // subject — EventID 1 does, EventID 11 (FileCreate) does not.
    { const r = np({ Hashes: `SHA256=${H.toUpperCase()}`, CommandLine: "cmd /c whoami" });
      ok(r.process?.hash?.sha256 === H && r.file?.hash?.sha256 === H,
        "106-004: Sysmon Hashes= on a ProcessCreate row lands in both, lower-cased"); }
    { const r = np({ Hashes: `SHA256=${H.toUpperCase()}` });
      ok(r.file?.hash?.sha256 === H && r.process === undefined,
        `106-004: …with nothing saying a process ran, the file column only (process ${JSON.stringify(r.process)})`); }
    { const r = np({ Hashes: `SHA256=${H.toUpperCase()}`, CommandLine: "cmd /c whoami", TargetFilename: "C:\\Temp\\payload.dll" });
      ok(r.file?.hash?.sha256 === H && r.process?.hash?.sha256 === undefined,
        `106-004: …and a row naming another file as the subject keeps it off the process column (got ${JSON.stringify(r.process?.hash)})`); }
    ok(/XN-001/.test(read("docs/EXNORM.md")) && /EXNORM_SHARED_INGEST/.test(read("docs/EXNORM.md")), "docs/EXNORM.md records the audit dispositions and the shared-key policy");
  }

  console.log("\n=== 8. nested ECS objects and the direct-ingest row (XNR-001..003) ===");
  {
    const push: any = await import("../server/lib/pushIngestRow");
    const np = (raw: any) => norm.normalizeLog(raw).normalizedPayload;
    const nest = (path: string, value: unknown): any => {
      const out: any = {}; const segs = path.split("."); let node = out;
      for (let i = 0; i < segs.length - 1; i++) node = node[segs[i]] = {};
      node[segs[segs.length - 1]] = value; return out;
    };
    okAll(fields.filter((f) => f.ingest && !f.ingest.includes(f.name)).map((f) => f.name),
      "every ingest list reads the field's own canonical ECS name (a nested ECS object is reached only through it)");
    const nested: string[] = [];
    for (const f of fields) {
      if (!f.ingest || !f.name.includes(".")) continue;
      const value = f.type === "ip" ? "203.0.113.9" : (f.type === "integer" || f.type === "float" || f.type === "duration") ? intProbe(f) : strProbe(f);
      const ctx = f.name === "winlog.record_id" || f.name === "winlog.activity_id" ? { EventID: "4624" } : {};
      const raw = { some_marker_zz: "m", ...ctx, ...nest(f.name, value) };
      const r = norm.normalizeLog(raw);
      let got = getByPath(r.normalizedPayload, f.name);
      if (Array.isArray(got)) got = got[0];
      if (String(got) !== value) nested.push(`${f.name} → ${JSON.stringify(got)}`);
      if (f.column && f.column !== "timestamp" && String(r[f.column]) !== value) nested.push(`${f.name} column → ${JSON.stringify(r[f.column])}`);
    }
    okAll(nested, "every ingest field also lands when sent as a NESTED ECS object (and fills its typed column)");
    // XNR-002: the retest's exact payload.
    { const r = norm.normalizeLog({ message: "EXNORM_CANONICAL_NESTED_NETWORK", source: { ip: "203.0.113.9" }, destination: { ip: "203.0.113.10" } });
      ok(r.sourceIp === "203.0.113.9" && r.destinationIp === "203.0.113.10" && r.normalizedPayload.source?.ip === "203.0.113.9" && r.normalizedPayload.destination?.ip === "203.0.113.10",
        "XNR-002: nested canonical source.ip and destination.ip each keep their own direction, typed columns included"); }
    // XNR-003: the retest's object matrix — no field ever holds "[object Object]".
    const matrix: Array<[string, any, (p: any) => boolean]> = [
      ["process", { process: { name: "powershell.exe" } }, (p) => p.process?.name === "powershell.exe"],
      ["file", { file: { path: "C:\\Temp\\agent.exe" } }, (p) => p.file?.path === "C:\\Temp\\agent.exe"],
      ["url.full", { url: { full: "https://example.test/download" } }, (p) => p.url?.original === "https://example.test/download"],
      ["url.original", { url: { original: "https://example.test/download" } }, (p) => p.url?.original === "https://example.test/download"],
      ["user", { user: { name: "alice" } }, (p) => p.user?.name === "alice"],
      ["host", { host: { ip: "198.51.100.71" } }, (p) => p.host?.ip?.[0] === "198.51.100.71" && p.host?.name === undefined],
      ["email", { email: { from: { address: ["a@x.test"] }, to: { address: ["b@x.test", "c@x.test"] } } }, (p) => p.email?.from?.address?.[0] === "a@x.test" && p.email?.to?.address?.length === 2],
    ];
    const coerced: string[] = [];
    for (const [label, raw, check] of matrix) {
      const p = np(raw);
      if (JSON.stringify(p).includes("[object Object]")) coerced.push(`${label}: [object Object]`);
      else if (!check(p)) coerced.push(`${label}: ${JSON.stringify(p)}`);
    }
    okAll(coerced, "XNR-003: a nested object is read by its path, never stringified into a field");
    // The direct-ingest row: the retest's payloads through the exact function both push routes use.
    const now = new Date("2026-10-03T00:00:00Z");
    const row = (raw: any) => push.pushedLogRow(raw, norm.normalizeLog(raw), { now, sourceName: "Push Source" });
    { const r = row({ message: "EXNORM_RETEST_NESTED_HOST_001", host: { ip: ["198.51.100.70", "fd00::70"] } });
      ok(r.sourceIp === undefined && r.destinationIp === undefined && JSON.stringify(r.normalizedPayload.host?.ip) === JSON.stringify(["198.51.100.70", "fd00::70"]),
        "XNR-001: a host-only ECS record stores NO source_ip and keeps both host addresses");
      ok(r.source === "Push Source" && !JSON.stringify(r).includes("[object Object]"), "XNR-001: …and a nested host object is never stringified into the source column"); }
    { const r = row({ message: "x", host: { name: "web01" } }); ok(r.source === "web01", "a nested host.name still names the source, as a scalar"); }
    { const r = row({ message: "x", source_ip: "203.0.113.5", destinationIp: "203.0.113.6" });
      ok(r.sourceIp === "203.0.113.5" && r.destinationIp === "203.0.113.6", "the legacy flat spellings the routes always accepted still fill the typed columns"); }
    { const r = row({ message: "x", source_ip: { nested: true }, hostname: { nested: true }, category: { nested: true } });
      ok(r.sourceIp === undefined && r.source === "Push Source" && r.category === "ingested" && !JSON.stringify(r).includes("[object Object]"),
        "an object where a scalar belongs is ignored, never stringified"); }
    { const r = row({ message: 42, level: "CRIT", timestamp: 1704067200 });
      ok(r.message === "42" && r.level === "error" && r.timestamp.toISOString() === "2024-01-01T00:00:00.000Z",
        "a numeric message is text, CRIT is error, and an epoch-seconds timestamp is not filed in 1970"); }
    { const r = row({ message: "x".repeat(70000) }); ok(r.message.length < 70000 && /truncated 4464 chars/.test(r.message), "an oversized message is cut and says so"); }
    { const r = row({ message: "x", timestamp: "bad" }); const r2 = row({ message: "x", "@timestamp": "not a date" });
      ok(r.timestamp.getTime() === now.getTime() && r2.timestamp.getTime() === now.getTime(), "a malformed timestamp becomes the receive time, never an Invalid Date that would 500 the insert"); }
    // The routes themselves: both push handlers use the helper and keep no fallback of their own.
    const routes = stripComments(read("server/routes/productionSiem.ts"));
    ok((routes.match(/pushedLogRow\(obj, normalizeLog\(obj\)/g) ?? []).length === 2, "both push handlers build their row with pushedLogRow");
    ok(!/host\?\.ip|host\.ip|obj\.host\?\.name|obj\.source_ip|obj\.dest_ip/.test(routes), "productionSiem.ts keeps no raw-object fallback of its own for the typed columns");
    ok(!/host\?\.ip|host\.ip/.test(stripComments(read("server/lib/pushIngestRow.ts"))), "the row helper never reads host.ip");
    ok(/XNR-001/.test(read("docs/EXNORM.md")), "docs/EXNORM.md records the retest dispositions");
  }

  console.log("\n=== 9. the other JSON ingress routes and the canonical-input contract (XNF-001..004) ===");
  {
    const push: any = await import("../server/lib/pushIngestRow");
    const now = new Date("2026-10-03T00:00:00Z");
    const row = (raw: any) => push.pushedLogRow(raw, norm.normalizeLog(raw), { now, sourceName: "http-ingest" });
    const nest = (path: string, value: unknown): any => {
      const out: any = {}; const segs = path.split("."); let node = out;
      for (let i = 0; i < segs.length - 1; i++) node = node[segs[i]] = {};
      node[segs[segs.length - 1]] = value; return out;
    };
    // XNF-001 — the follow-on's generic-API payload, through the row every JSON ingress now builds.
    { const r = row({ message: "EXNORM_FOLLOW_ON_GENERIC", host: { ip: ["198.51.100.81", "fd00::81"], name: "endpoint-generic" },
        source: { ip: "203.0.113.81" }, destination: { ip: "203.0.113.82" }, process: { name: "cmd.exe" }, file: { path: "/tmp/x" }, url: { full: "https://e.test/d" } });
      ok(r.sourceIp === "203.0.113.81" && r.destinationIp === "203.0.113.82" && JSON.stringify(r.normalizedPayload.host?.ip) === JSON.stringify(["198.51.100.81", "fd00::81"]),
        "XNF-001: nested source and destination fill the typed columns; host.ip stays the host's");
      ok(r.source === "endpoint-generic" && r.normalizedPayload.process?.name === "cmd.exe" && r.normalizedPayload.url?.original === "https://e.test/d" && !JSON.stringify(r).includes("[object Object]"),
        "XNF-001: …the normalized payload is populated and nothing is stringified"); }
    { const r = row({ message: "host only", host: { ip: ["198.51.100.81"] } });
      ok(r.sourceIp === undefined, "XNF-001: a host-only record stores no source_ip — not the host's address, not the requester's"); }
    const routes = stripComments(read("server/routes.ts"));
    const jsonStart = routes.indexOf('contentType.includes("application/json")');
    const jsonBranch = routes.slice(jsonStart, routes.indexOf('const text = typeof req.body === "string"', jsonStart));
    ok(jsonBranch.length > 0 && /pushedLogRow\(obj, normalizeLog\(obj\)/.test(jsonBranch), "the generic /api/logs/ingest JSON branch builds its row with pushedLogRow");
    ok(!/host\?\.ip|host\.ip|req\.ip/.test(jsonBranch), "…and derives source_ip neither from host.ip nor from the requester's address");
    // XNF-002 — the webhook envelope.
    const { webhookLogSchema } = await import("../server/routes/productionSiem");
    ok(webhookLogSchema.safeParse({ message: "x", source: { ip: "203.0.113.9" }, destination: { ip: "203.0.113.10" } }).success,
      "XNF-002: the webhook envelope accepts a nested ECS source object");
    ok(webhookLogSchema.safeParse({ message: "x", source: "nginx", timestamp: 1704067200, level: 3 }).success,
      "XNF-002: …and a string source, a numeric timestamp and a numeric level");
    ok(!webhookLogSchema.safeParse({ message: "x".repeat(10001) }).success, "XNF-002: a transport limit is still a transport limit (message over 10 000 chars)");
    ok(/details: firstRejection/.test(stripComments(read("server/routes/productionSiem.ts"))), "XNF-002: a refused webhook payload says which field failed");
    // XNF-003 — the follow-on's flat payload through the row helper the webhook uses.
    { const r = row({ "source.ip": "203.0.113.93", "destination.ip": "203.0.113.94", "process.name": "cmd.exe", message: "flat" });
      ok(r.sourceIp === "203.0.113.93" && r.destinationIp === "203.0.113.94" && r.normalizedPayload.source?.ip === "203.0.113.93" && r.normalizedPayload.destination?.ip === "203.0.113.94" && r.normalizedPayload.process?.name === "cmd.exe",
        "XNF-003: flat canonical source.ip and destination.ip survive alongside process.name"); }
    // XNF-004 — every field accepts its own canonical name as raw input, flat and nested.
    const sample = (f: any): unknown => f.type === "ip" ? "203.0.113.9" : f.type === "integer" ? intProbe(f) : f.type === "float" || f.type === "duration" ? "7.5"
      : f.type === "boolean" ? true : f.type === "array" ? ["x-one", "x-two"] : f.type === "object" ? { k: "v" } : f.type === "datetime" ? "2026-01-01T00:00:00Z" : strProbe(f);
    const same = (got: unknown, want: unknown) => JSON.stringify(got) === JSON.stringify(want) || String(got) === String(want);
    const flatMiss: string[] = [], nestMiss: string[] = [];
    let accepted = 0;
    for (const f of fields) {
      const want = sample(f);
      const ctx = f.name === "winlog.record_id" || f.name === "winlog.activity_id" ? { EventID: "4624" } : {};
      if (f.column) {
        // Column-only fields are the row helper's: message, source, category, timestamp, level.
        const probeWant = f.column === "level" ? "error" : want;
        const expect = f.column === "timestamp" ? "2026-01-01T00:00:00.000Z" : probeWant;
        const rr = row({ ...ctx, [f.name]: probeWant });
        const colv = f.column === "timestamp" ? rr.timestamp?.toISOString?.() : (rr as any)[f.column];
        if (!same(colv, expect)) flatMiss.push(`${f.name} → column ${f.column}=${JSON.stringify(colv)}`); else accepted++;
        continue;
      }
      let got = getByPath(norm.normalizeLog({ some_marker_zz: "m", ...ctx, [f.name]: want }).normalizedPayload, f.name);
      if (!same(got, want)) flatMiss.push(`${f.name} → ${JSON.stringify(got)}`); else accepted++;
      if (f.name.includes(".")) {
        got = getByPath(norm.normalizeLog({ some_marker_zz: "m", ...ctx, ...nest(f.name, want) }).normalizedPayload, f.name);
        if (!same(got, want)) nestMiss.push(`${f.name} → ${JSON.stringify(got)}`);
      }
    }
    okAll(flatMiss, `every field accepts its own canonical name as raw input  [${accepted} of ${fields.length}]`);
    okAll(nestMiss, "…and as a nested ECS object");
    ok(accepted === fields.length, `the canonical-input contract covers all ${fields.length} fields (the follow-on counted 64)`);
    ok(/XNF-001/.test(read("docs/EXNORM.md")) && /EXNORM_PASSTHROUGH_FIELDS|canonical passthrough/i.test(read("docs/EXNORM.md")), "docs/EXNORM.md records the follow-on dispositions and the canonical-input contract");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} exnorm-model: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
