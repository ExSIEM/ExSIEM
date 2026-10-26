/** ExSIEM — release regression test. */
/**
 * Five products whose parser only a fixture could reach.
 *
 * The ledger carried these as `five-products-gated-on-invented-version-markers`
 * with the note "Ironscales, FortiSIEM, Devo, AT&T USM and BlackBerry UEM each
 * reach no parser". MEASURED, THAT WAS FALSE: every one of them reaches its
 * parser. Each has a record in `coverage_synth_gates.json` carrying the
 * invented `<vendor>_version` marker, and that record is claimed by
 * `parseIronscalesJson`, `parseATTUSMJson`, `parseFortiSIEMJson`,
 * `parseDevoJson` and `parseBlackBerryUEMSyslog` respectively.
 *
 * The defect is the other way round. A record shaped the way the VENDOR
 * actually emits it reached the generic `json` parser instead, losing the
 * vendor attribution and every field the parser would have lifted. The
 * invented marker was the only key to the door.
 *
 * WHAT THE EVIDENCE SAYS, product by product — gathered from vendor
 * documentation and from implementations written against the live APIs, never
 * from this repo's own fixtures, which is the whole point:
 *
 *   · IRONSCALES — FIXED HERE. A Get Incident Details response carries
 *     `incident_id`, `classification` (Attack / False Positive / Spam),
 *     `company_id`, `first_reported_date`, `affected_mailbox_count`, and
 *     nested `mail_server` and `federation` objects. The parser's SECOND gate
 *     demanded `mailbox` or `simulation_id`, neither of which a real incident
 *     has: the first gate admitted the record on `incident_id` and the second
 *     dropped it.
 *
 *   · AT&T / LevelBlue USM ANYWHERE — FIXED HERE. None of its five markers
 *     (`usm_version`, `alarm_id`, `otx_pulse`, `event_name`, `sensor_id`) is a
 *     field USM emits. A real alarm names itself by `uuid`, and carries
 *     `rule_id`, `status`, `priority`, `timestamp_occured`, `sensor_uuid` and
 *     an `events` array. Four independent implementations agree on that shape
 *     — FortiSOAR's connector schema, BlinkOps' Get Alarm sample, Cortex
 *     XSOAR, and D3 Security's filter keys — which is why it is treated as
 *     evidence where one third-party page would not be.
 *
 *   · FORTISIEM — NOT A DEFECT, and reported as not reproducing. FortiSIEM
 *     forwards to an external SIEM as CEF, mapping `phCustId` to
 *     `cn1Label=CustomerID` and `incidentId` to `cn2Label=IncidentID`. A real
 *     FortiSIEM CEF line is already claimed by `parseCEF` and attributed
 *     `Fortinet/FortiSIEM`, and the corpus's `incidentId=9001` record reaches
 *     `fortisiem-alert`. The KV parser gated on `fortisiem_version=` is for a
 *     shape Fortinet does not emit; it is left in place rather than deleted,
 *     because a relay may compose one, but it is not what makes FortiSIEM
 *     work.
 *
 *   · DEVO — THE PREMISE IS WRONG. Devo is a log DESTINATION, not a source:
 *     data arrives tagged `cef0.<vendor>.<product>` and lands in a table of
 *     that same name whose first field is `eventdate`. There is no documented
 *     outbound "Devo log" for a SIEM to parse, so `devo_version=`,
 *     `table_name=`, `relay_id=` and `ingest_rate=` describe a wire format
 *     that does not exist. Widening that parser would be inventing one.
 *
 *   · BLACKBERRY UEM — STILL OPEN. Its logs are TXT and CSV files, and the
 *     syslog setting routes "log events" with no field layout documented
 *     anywhere public. Nothing was found to support or replace `uem_version=`,
 *     `device_pin=` or `activation_type=`, so it stays open rather than being
 *     guessed at.
 *
 * Citrix ShareFile, the second open entry, stays open for the same reason:
 * no ShareFile audit-log field documentation was found at all, so
 * `sharefile_audit_event` has nothing to be replaced with.
 *
 * `incident_id` and `uuid` ARE NOT ENOUGH ON THEIR OWN and sections 3 and 4
 * are what keeps that true. They are among the commonest field names in
 * security JSON, and these parsers sit in a chain of ~3,900 others, so each
 * real record must carry its identifier AND a field distinctive to its
 * product. `timestamp_occured` — the vendor's own misspelling of "occurred" —
 * is the best detector in the whole set, because a field name nobody else has
 * cannot collide with anybody.
 *
 * Against a worktree control the corpus is unchanged: 0 of 3,255 records
 * differ, so nothing was hijacked from another parser to get here.
 *
 * Usage: npx tsx tests/a-real-vendor-record-reaches-its-own-parser.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const P10 = await import("../server/parsers/pack10-batch-147-json-parsers-logstash-fluentd-vect");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\na real vendor record reaches its own parser\n");

/** A documented IRONSCALES Get Incident Details response. No invented keys. */
const IRONSCALES_REAL = {
  incident_id: 48213,
  classification: "Attack",
  company_id: 9112,
  first_reported_date: "2026-10-20T14:22:31Z",
  affected_mailbox_count: 3,
  mail_server: { type: "o365" },
  federation: { enabled: false },
};
/** A documented USM Anywhere alarm. No invented keys. */
const USM_REAL = {
  uuid: "a1b2c3d4-1111-2222-3333-444455556666",
  rule_id: "rule-7781",
  status: "open",
  priority: 5,
  timestamp_occured: "2026-10-20T14:22:31Z",
  sensor_uuid: "9f3c1b2d-aaaa-bbbb-cccc-ddddeeeeffff",
  events: [{ uuid: "e1111111-2222-3333-4444-555566667777" }],
};
/** A FortiSIEM CEF line in the shape Fortinet documents forwarding. */
const FORTISIEM_CEF =
  "CEF:0|Fortinet|FortiSIEM|6.7.7|PH_RULE_LOGIN_FAILURE|Excessive Login Failures|7|"
  + "cn1Label=CustomerID cn1=1 cn2Label=IncidentID cn2=48213 src=203.0.113.99 suser=jdoe";

// ── 1. A documented-real record reaches its vendor parser, end to end ─────
// Through parseLogLine, which is the dispatcher the ingest paths run — not the
// parser function in isolation, because an n-gram pre-gate and ~3,900 rival
// parsers sit between a line and its parser.
{
  const iron: any = parseLogLine(JSON.stringify(IRONSCALES_REAL));
  ok(iron?.parserUsed === "parseIronscalesJson",
    `1: a documented IRONSCALES incident reaches parseIronscalesJson (got ${iron?.parserUsed})`);
  ok(iron?.source === "ironscales", `1: …attributed to ironscales (${iron?.source})`);

  const usm: any = parseLogLine(JSON.stringify(USM_REAL));
  ok(usm?.parserUsed === "parseATTUSMJson",
    `1: a documented USM Anywhere alarm reaches parseATTUSMJson (got ${usm?.parserUsed})`);
  ok(usm?.source === "att-usm", `1: …attributed to att-usm (${usm?.source})`);
  ok(/a1b2c3d4-1111/.test(String(usm?.message)),
    `1: …and the alarm's own uuid is in the message (${usm?.message})`);

  // FortiSIEM: the finding is that this already worked.
  const forti: any = parseLogLine(FORTISIEM_CEF);
  ok(forti?.parserUsed === "cef", `1: a FortiSIEM CEF line is claimed by the CEF parser (${forti?.parserUsed})`);
  ok(/FortiSIEM/i.test(String(forti?.source)),
    `1: …and attributed to FortiSIEM without any version marker (${forti?.source})`);
}

// ── 2. The fixtures that used to be the ONLY way in still work ────────────
// Widening a gate must not narrow it. These are the synthetic records the
// ledger's note was written from.
{
  const cases: Array<[string, string]> = [
    ['{"ironscales_version":"3.2.1","simulation_id":"9001"}', "parseIronscalesJson"],
    ['{"usm_version":"3.2.1","event_name":"v1"}', "parseATTUSMJson"],
    ['{"fortisiem_version":"3.2.1","rule_name":"v1"}', "parseFortiSIEMJson"],
    ['{"devo_version":"3.2.1","relay_id":"v1"}', "parseDevoJson"],
    ['{"uem_version":"3.2.1","container_id":"v1"}', "parseBlackBerryUEMJson"],
  ];
  for (const [line, want] of cases) {
    const r: any = parseLogLine(line);
    ok(r?.parserUsed === want, `2: the ${want} fixture still reaches it (${r?.parserUsed})`);
  }
}

// ── 3. An identifier alone does not claim a record ────────────────────────
// `incident_id` and `uuid` are among the commonest keys in security JSON. A
// parser that claimed every record carrying one would hijack the chain.
{
  for (const [obj, why] of [
    [{ incident_id: 1 }, "incident_id alone"],
    [{ incident_id: 1, severity: "high", message: "something" }, "incident_id with generic fields"],
    [{ uuid: "x", rule_id: "y" }, "uuid + rule_id alone"],
    [{ uuid: "x", status: "open", priority: 5 }, "uuid with generic fields"],
  ] as Array<[Record<string, unknown>, string]>) {
    const iron = (P10 as any).parseIronscalesJson(obj);
    const usm = (P10 as any).parseATTUSMJson(obj);
    ok(iron === null, `3: ${why} is not an IRONSCALES incident (${iron?.source ?? "declined"})`);
    ok(usm === null, `3: ${why} is not a USM alarm (${usm?.source ?? "declined"})`);
  }
}

// ── 4. Each distinctive marker is load-bearing on its own ─────────────────
// Remove the distinctive field and the record must stop being claimed; that is
// what proves the marker, not the identifier, is doing the work.
{
  const IRON_MARKERS = ["affected_mailbox_count", "mail_server", "federation"];
  for (const k of IRON_MARKERS) {
    const only: any = { incident_id: 48213, [k]: (IRONSCALES_REAL as any)[k] ?? 1 };
    ok((P10 as any).parseIronscalesJson(only) !== null,
      `4: incident_id + ${k} is enough for IRONSCALES`);
    ok((P10 as any).parseIronscalesJson({ incident_id: 48213 }) === null,
      `4: …and incident_id without ${k} is not`);
  }
  // These three were in the marker list in 2.1399.0 and are not distinctive:
  // `classification` beside an incident id is how a New Relic or a Blackpoint
  // alert was claimed as an IRONSCALES incident (EXSIEM-109-005). They are
  // still documented IRONSCALES fields and still read; they no longer decide
  // ownership. tests/an-incident-id-and-a-classification-are-not-an-ironscales-incident.test.ts
  // holds that through the full dispatcher.
  for (const k of ["classification", "company_id", "first_reported_date"]) {
    ok((P10 as any).parseIronscalesJson({ incident_id: 48213, [k]: (IRONSCALES_REAL as any)[k] }) === null,
      `4: incident_id + ${k} is NOT enough for IRONSCALES (EXSIEM-109-005)`);
  }
  const USM_MARKERS = ["timestamp_occured", "sensor_uuid", "alarm_sensor_sources",
    "rule_intent", "rule_method", "rule_strategy", "priority_label"];
  for (const k of USM_MARKERS) {
    const only: any = { uuid: "a1b2c3d4", [k]: (USM_REAL as any)[k] ?? "x" };
    ok((P10 as any).parseATTUSMJson(only) !== null, `4: ${k} beside a uuid identifies a USM alarm`);
  }
  // The vendor's misspelling is the detector worth naming — beside the alarm's
  // identity. In 2.1399.0 this asserted the misspelling identified USM ON ITS
  // OWN, and so did every other marker: `{"priority_label":"High"}` alone was
  // stored as `ATTUSM: alarm=?` (EXSIEM-109-006). A marker is not an alarm;
  // tests/a-usm-word-without-an-alarm-id-is-not-a-usm-alarm.test.ts holds that
  // through the full dispatcher.
  ok((P10 as any).parseATTUSMJson({ uuid: "a1b2c3d4", timestamp_occured: "2026-10-20T14:22:31Z" }) !== null,
    "4: `timestamp_occured`, the vendor's own misspelling, identifies a USM alarm beside its uuid");
  ok((P10 as any).parseATTUSMJson({ timestamp_occured: "2026-10-20T14:22:31Z" }) === null,
    "4: …but not on its own: a marker without an alarm identity is not an alarm (EXSIEM-109-006)");
  ok((P10 as any).parseATTUSMJson({ uuid: "a1b2c3d4", timestamp_occurred: "2026-10-20T14:22:31Z" }) === null,
    "4: …and the CORRECT spelling does not, because USM does not send it");
}

// ── 5. The widened markers are documented, not invented ───────────────────
// The marker lists live in source and are read from it, so a key added without
// evidence has to be added here too — where this comment is.
{
  const src = readFileSync(join(ROOT, "server", "parsers",
    "pack10-batch-147-json-parsers-logstash-fluentd-vect.ts"), "utf8");
  const iron = /_IRONSCALES_DISTINCTIVE = \[([^\]]+)\]/.exec(src)?.[1] ?? "";
  const usm = /_USM_DISTINCTIVE = \[([^\]]+)\]/.exec(src)?.[1] ?? "";
  ok(iron.length > 0 && usm.length > 0, "5: both marker lists are named constants in source");
  const DOCUMENTED_IRON = new Set(["affected_mailbox_count", "mail_server", "federation",
    "classification", "company_id", "first_reported_date"]);
  const DOCUMENTED_USM = new Set(["timestamp_occured", "sensor_uuid", "alarm_sensor_sources",
    "rule_intent", "rule_method", "rule_strategy", "priority_label"]);
  for (const [list, documented, who] of [[iron, DOCUMENTED_IRON, "IRONSCALES"],
                                         [usm, DOCUMENTED_USM, "USM"]] as Array<[string, Set<string>, string]>) {
    const keys = [...list.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    const undocumented = keys.filter((k) => !documented.has(k));
    ok(undocumented.length === 0,
      `5: every ${who} marker is one the vendor documents (${undocumented.join(", ") || "none undocumented"})`);
    // IRONSCALES keeps three: the three weak fields left the list (EXSIEM-109-005).
    ok(keys.length >= (who === "IRONSCALES" ? 3 : 6), `5: ${who} declares ${keys.length} documented markers`);
    // No invented `<vendor>_version` marker was ADDED to the evidence lists.
    // The first version of this check scanned a character window after the
    // constant's name, which ran into the function body below — where the
    // ORIGINAL `usm_version` gate legitimately still lives — and failed on
    // code it was never meant to read. Read the extracted keys instead.
    const invented = keys.filter((k) => /_version$/.test(k));
    ok(invented.length === 0,
      `5: and no \`_version\` marker is in the ${who} list (${invented.join(", ") || "none"})`);
  }
}

// ── 6. Nothing was hijacked from the corpus ───────────────────────────────
// Widening two gates inside a 3,900-parser chain is exactly how another
// product's records get stolen. Every corpus record must still be claimed by
// the parser that claimed it before, which the round measured as 0 of 3,255
// differing against a worktree control; this re-asserts the part a test can
// hold on its own — that neither widened parser claims a record belonging to
// someone else.
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  let records = 0;
  const stolen: string[] = [];
  const WIDENED = new Set(["parseIronscalesJson", "parseATTUSMJson"]);
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      records++;
      let r: any;
      try { r = parseLogLine(line); } catch { continue; }
      if (!WIDENED.has(String(r?.parserUsed))) continue;
      // A record the widened parsers claim must actually name that vendor.
      // `incident_id` used to count as naming IRONSCALES here, which is why this
      // check could not see a New Relic or Blackpoint incident being claimed
      // (EXSIEM-109-005); only the vendor's own name or structure counts now.
      const low = line.toLowerCase();
      const own = r.parserUsed === "parseIronscalesJson"
        ? /ironscales|simulation_id|affected_mailbox_count|"mail_server"|"federation"/.test(low)
        : /usm|alarm_id|otx_pulse|timestamp_occured|sensor_uuid/.test(low);
      if (!own && stolen.length < 6) stolen.push(`${r.parserUsed} claimed ${line.slice(0, 80)}`);
    }
  }
  ok(records > 3000, `6: the whole corpus parsed (${records} records)`);
  ok(stolen.length === 0,
    `6: neither widened parser claims a record that is not its vendor's (${stolen.length})\n      ${stolen.join("\n      ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a real vendor record reaches its own parser");
