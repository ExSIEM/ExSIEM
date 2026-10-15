/** ExSIEM — release regression test. */
/**
 * The code that names the event type, in the column ECS puts it in.
 *
 * `event.code` was empty on ALL 1,277 non-synthetic corpus records, while 109
 * of them state an identification code. ECS defines the field as
 * "Identification code for this event … Some event sources use event codes to
 * identify messages unambiguously, regardless of message language or wording
 * adjustments over time. An example of this is the Windows Event ID", and its
 * documented example value is `4648`. The ExNorm model declares the column with
 * `cim: "signature_id"`, and server/dataFieldCatalog.ts advertises it.
 *
 * TWO THINGS WERE IN THE WAY, and both are the same shape — the value is
 * present, one dotted name away from the question an analyst would ask.
 *
 *   · THE WINDOWS EVENT ID RESOLVED TO `event.id`. 65 records, holding `4625`,
 *     `4688`, `4624`, Sysmon `1`/`3`/`5` — 40 distinct values over 65 records,
 *     which is a CLASS code and not a unique id. `event.id` is not declared in
 *     the ExNorm model at all, and ECS defines it as "Unique ID to describe the
 *     event" (example `8a4f500d`). So the one column ECS names for a Windows
 *     Event ID was the one column that never held one.
 *
 *   · THE CEF SIGNATURE ID REACHED NOTHING. `signatureId` is CEF header field
 *     5, deviceEventClassId, which the CEF specification defines as the
 *     identifier for the event TYPE. 38 corpus records state one — Suricata
 *     SIDs, FMC's `1:58722`, F5 ASM support ids, FortiGate `00013`, McAfee
 *     `34060`, Kaspersky's `GNRL_EV_APP_STARTUP_BLOCKED`, Vectra's
 *     `hidden_dns_tunnel` — and on 35 of them it reached neither `event.code`
 *     nor `rule.id`. It was carried as a LABEL, which `resolveEntryField`
 *     consults last.
 *
 * Measured through the real compiled matcher (compileRule + buildLowerCache):
 *
 *     event.code   exists      0 -> 103        signature_id exists  42 -> 107
 *     EventCode    exists      0 -> 103        event_code   exists   0 -> 103
 *     event.code = "4625"      0 -> 5
 *
 * `event.id` IS UNCHANGED at 68, deliberately. Moving the Windows id out of it
 * would be the correct ECS reading and a breaking one — `eventId`, `EventID`
 * and `event.id` are what the shipped rules and the field picker use, and
 * re-pointing them needs the false-positive bench, which needs a live database
 * this container does not have. Section 3 pins that it still resolves.
 *
 * THE LABEL BAG LOST 38 ENTRIES and no resolution with them (section 5). A
 * value that reaches a column is dropped from `labels` by the de-duplication
 * shipped in 2.1382.0, and three earlier attempts at that de-duplication each
 * broke a resolution silently. The invariant is re-asserted here rather than
 * assumed: every record that carried `labels.signatureId` still answers
 * `signatureId` with the same value.
 *
 * A KNOWN SPLIT, recorded rather than quietly folded: PAN-OS writes the class
 * `THREAT` on an 11.1.2 record and `threat` on a 10.2 one, so `event.code`
 * holds one code under two spellings and an `equals` query finds one of them.
 * It is NOT case-folded, because unlike `event.action` and `event.outcome` —
 * closed vocabularies this repo does fold — a vendor code is an identifier
 * whose case is part of what the vendor documents: folding would turn
 * `GNRL_EV_APP_STARTUP_BLOCKED` into something no Kaspersky document contains.
 * Section 7 pins the mitigation that does hold: `contains` lowercases both
 * sides, so it finds both, and it will keep passing if a later round decides
 * the fold is worth it.
 *
 * Usage: npx tsx tests/the-code-that-names-the-event-type.test.ts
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
const { compileRule, buildLowerCache, resolveEntryField } = await import("../server/realtimePipeline");
const { EXNORM_INGEST } = await import("@shared/exnorm");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nthe code that names the event type\n");

/** The normalizer alone, on a fields map, with no line to parse. */
const norm = (fields: Record<string, unknown>): { code?: string; id?: string } => {
  const np: any = normalizeParsedLine({ source: "t", message: "m", fields } as any, undefined, "m");
  return { code: np?.event?.code, id: np?.event?.id };
};

type Rec = { file: string; line: string; p: any; np: any; entry: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    if (f === "coverage_synth_gates.json") continue;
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
      records.push({
        file: f, line, p, np,
        entry: {
          id: String(records.length), tenantId: "t", normalizedPayload: np, action: p.action,
          user: p.user, sourceIp: p.sourceIp, destinationIp: p.destinationIp, hostname: p.hostname,
          port: p.port, protocol: p.protocol, category: p.category, message: p.message, rawLine: line,
        },
      });
    }
  }
}
ok(records.length > 1200, `0: the non-synthetic corpus parsed (${records.length} records)`);
const find = (needle: string): Rec | undefined => records.find((r) => r.line.includes(needle));

// ── 1. The model declares the spellings this reads ────────────────────────
// Read from EXNORM_INGEST, not a copy: a spelling removed from the model fails
// here rather than silently emptying the column.
{
  const keys = (EXNORM_INGEST as Record<string, string[]>)["event.code"] ?? [];
  for (const k of ["EventCode", "event_code", "event.code", "signatureId", "signature_id"]) {
    ok(keys.includes(k), `1: the model's event.code ingest declares ${k} (${keys.join(", ")})`);
  }
}

// ── 2. An explicit code outranks the Windows event id ─────────────────────
{
  ok(norm({ EventCode: "Lsa-Change" }).code === "Lsa-Change", "2: an explicit EventCode is the code");
  ok(norm({ event_code: "Lsa-Change" }).code === "Lsa-Change", "2: the snake_case spelling too");
  ok(norm({ EventID: 4625 }).code === "4625", "2: a Windows event id becomes the code");
  ok(norm({ signatureId: "34060" }).code === "34060", "2: a CEF signature id becomes the code");
  // Precedence: what the source called a CODE wins over the id it is derived from.
  ok(norm({ EventCode: "Lsa-Change", EventID: 4625 }).code === "Lsa-Change",
    "2: an explicit code outranks the Windows id");
  ok(norm({ signatureId: "34060", EventID: 4625 }).code === "34060",
    "2: a signature id outranks the Windows id");
  ok(norm({ user: "x" }).code === undefined, "2: a record stating no code gets no code");
  // The fallback does not invent: the id must be present to be used.
  ok(norm({ EventID: 4625 }).id === "4625", "2: and event.id still holds it");
}

// ── 3. event.id is NOT broken by this ─────────────────────────────────────
{
  const withId = records.filter((r) => r.np?.event?.id !== undefined);
  ok(withId.length >= 60, `3: event.id is still populated on ${withId.length} records (want >= 60)`);
  // Every record that has an id also has the code, and they agree unless the
  // source stated a code of its own.
  const disagree = withId.filter((r) => r.np?.event?.code === undefined);
  ok(disagree.length === 0,
    `3: every record with an event.id also has an event.code (${disagree.length} do not)`);
  const w4625 = find('"EventID":4625');
  ok(!!w4625, "3: the 4625 record is in the corpus");
  ok(w4625?.np?.event?.id === "4625", `3: it still answers event.id (${w4625?.np?.event?.id})`);
  ok(w4625?.np?.event?.code === "4625", `3: and now answers event.code (${w4625?.np?.event?.code})`);
}

// ── 4. The CEF signature id reaches the column ────────────────────────────
{
  for (const [needle, code] of [
    ["CEF:0|McAfee|Endpoint Security|10.7.0|34060", "34060"],
    ["GNRL_EV_APP_STARTUP_BLOCKED", "GNRL_EV_APP_STARTUP_BLOCKED"],
    ["hidden_dns_tunnel", "hidden_dns_tunnel"],
    ["PAN-OS|11.1.2|THREAT", "THREAT"],
  ] as Array<[string, string]>) {
    const r = find(needle);
    ok(!!r, `4: the ${code} record is in the corpus`);
    ok(r?.np?.event?.code === code, `4: it stores event.code ${code} (${r?.np?.event?.code})`);
  }
  const coded = records.filter((r) => r.np?.event?.code !== undefined);
  ok(coded.length >= 95, `4: event.code is populated on ${coded.length} records (was 0, want >= 95)`);
  // Nothing empty or whitespace reached the column.
  const blank = coded.filter((r) => !String(r.np.event.code).trim());
  ok(blank.length === 0, `4: no blank code was stored (${blank.length})`);
}

// ── 5. The label bag shed its duplicates and lost no resolution ───────────
// The invariant three earlier de-duplication attempts each broke silently.
{
  const stillLabelled = records.filter((r) => r.np?.labels?.signatureId !== undefined);
  ok(stillLabelled.length === 0,
    `5: signatureId no longer duplicates the column as a label (${stillLabelled.length} still do)`);
  let checked = 0, lost = 0;
  const ex: string[] = [];
  for (const r of records) {
    const stated = r.p?.fields?.signatureId;
    if (stated === undefined || stated === null || stated === "") continue;
    checked++;
    let got: string;
    try { got = String((resolveEntryField as any)(r.entry, "signatureId") ?? ""); } catch { got = "<throw>"; }
    if (got !== String(stated)) {
      lost++;
      if (ex.length < 6) ex.push(`${r.p?.parserUsed}: stated ${JSON.stringify(String(stated))}, resolves to ${JSON.stringify(got)}`);
    }
  }
  ok(checked >= 30, `5: ${checked} records state a signatureId to re-resolve`);
  ok(lost === 0,
    `5: every stated signatureId still resolves to its value (${lost} do not)\n      ${ex.join("\n      ")}`);
}

// ── 6. A SAVED RULE reaches it ────────────────────────────────────────────
{
  const hits = (field: string, operator: string, value: string): number => {
    const match = compileRule({ id: "r", tenantId: "t", name: "r", conditions: [{ field, operator, value }] } as any);
    return records.filter((r) => { try { return match(r.entry as any, buildLowerCache(r.entry as any)); } catch { return false; } }).length;
  };
  const code = hits("event.code", "exists", "");
  const ecKey = hits("EventCode", "exists", "");
  const snake = hits("event_code", "exists", "");
  const sig = hits("signature_id", "exists", "");
  const w4625 = hits("event.code", "equals", "4625");
  ok(code >= 95, `6: a rule asking event.code exists reaches ${code} records (was 0, want >= 95)`);
  ok(ecKey >= 95, `6: the EventCode spelling reaches ${ecKey} (was 0)`);
  ok(snake >= 95, `6: the event_code spelling reaches ${snake} (was 0)`);
  ok(sig >= 100, `6: signature_id reaches ${sig} (was 42, want >= 100)`);
  ok(w4625 >= 5, `6: event.code equals 4625 reaches ${w4625} records (was 0, want >= 5)`);
  // Collateral: the existing answer still works.
  ok(hits("event.id", "exists", "") >= 60, "6: event.id's reach is unchanged (>= 60)");
  ok(hits("eventId", "exists", "") >= 60, "6: the eventId spelling is unchanged (>= 60)");
}

// ── 7. The PAN-OS case split, and the query that survives it ──────────────
// `contains` lowercases both sides in evaluateCondition, so it finds the class
// whichever way the version spelled it. This stays true if a later round folds.
{
  const hits = (field: string, operator: string, value: string): number => {
    const match = compileRule({ id: "r", tenantId: "t", name: "r", conditions: [{ field, operator, value }] } as any);
    return records.filter((r) => { try { return match(r.entry as any, buildLowerCache(r.entry as any)); } catch { return false; } }).length;
  };
  const anyCase = hits("event.code", "contains", "threat");
  ok(anyCase >= 2,
    `7: event.code contains "threat" finds the class in both spellings (${anyCase}, want >= 2)`);
  const panos = records.filter((r) => /^threat$/i.test(String(r.np?.event?.code ?? "")));
  ok(panos.length >= 2, `7: PAN-OS states the class on ${panos.length} records`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the code that names the event type");
