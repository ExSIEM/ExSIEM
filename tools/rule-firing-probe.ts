// ── Which rules fire on THIS line? ───────────────────────────────────────────
//
// The question every rule fix starts and ends with, asked against the real
// engine rather than against a regex you paste into a scratch file. Give it a
// JSON array of raw log lines; it prints HIT/MISS and names every rule that
// matched.
//
//   npm run rules:probe -- lines.json
//   npm run rules:probe -- lines.json --reseed     # after editing a rule
//
// The file is a JSON array of strings, each a raw log line exactly as it would
// arrive — syslog frame and all, or a bare JSON object.
//
// ── The trap this tool exists to avoid ───────────────────────────────────────
//
// THERE ARE TWO INGEST PATHS AND THEY PRODUCE DIFFERENT EVENTS. A probe that
// models one of them gives confidently wrong answers about the other, and this
// repo has twice acted on such an answer:
//
//   · Syslog text  → parseLogLine, then normalizeParsedLine(parsed, undefined,
//     raw) — which logGate calls — and the result is stored as
//     normalizedPayload. A probe that stops at parseLogLine omits the
//     normaliser, and seventeen rules were declared unable to fire on that
//     reading. All seventeen resolved once the normaliser was added.
//
//   · Structured JSON → normalizeLog(object), which keeps the RAW OBJECT as
//     rawPayload. resolveEntryField reads own-properties off it, so fields with
//     no ECS mapping at all — repository, file_id, email_id, dst_host —
//     resolve here and nowhere else. Omitting this path produced a second
//     wrong answer, six rules that time.
//
// A JSON record can arrive by EITHER path — as a line in a stream, or as a body
// posted to /api/siem/log-sources — so for JSON input both are evaluated and the
// union is reported, tagged [parsed] / [pushed]. Sending JSON down the pushed
// path ALONE was a third wrong answer: normalizeLog sets neither `source` nor
// `message`, while parseLogLine's own JSON parsers set both, so azure-scoped
// rules read as unable to fire on a perfectly ordinary Azure activity record.
//
// The tag matters. A rule that fires only on [pushed] will not fire for a
// customer shipping the same records by syslog, and vice versa.
//
// Anything that claims a rule cannot fire must still be checked by hand before
// a rule is edited on it.
//
// A MISS here means no rule matched the CONDITIONS. Threshold and time-window
// logic is not simulated — a threshold rule shows as a HIT on one event because
// its pattern matched, which is what you are usually asking about when you have
// just rewritten that pattern.

import { readFileSync } from "fs";
import * as rp from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import { normalizeParsedLine, normalizeLog } from "../server/logNormalizer";

const args = process.argv.slice(2);
const reseed = args.includes("--reseed");
const file = args.find((a) => !a.startsWith("--"));

if (!file) {
  console.error("usage: npm run rules:probe -- <lines.json> [--reseed]");
  console.error("       <lines.json> is a JSON array of raw log lines");
  process.exit(2);
}

if (reseed) {
  const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
  const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules");
  await seedOutOfBoxRules("default");
  await seedCloudDetectionRules("default");
  try {
    const { seedAiSecurityRules } = await import("../server/aiSecurityRules");
    await (seedAiSecurityRules as any)("default");
  } catch { /* optional pack */ }
  console.log("reseeded\n");
}

await rp.ensureRulesLoaded(60_000);
const snap: any[] = (rp as any)._compiledRulesSnapshot();

// ── A MISS and an EMPTY LIBRARY are different answers, and this tool used to
// print the same thing for both.
//
// `ensureRulesLoaded` returns false on timeout rather than throwing — that is
// deliberate, so a server with a slow database still starts and reports
// not-ready — but here it meant a probe run against a database that had stopped
// printed "13 hit, 0 miss" inverted: THIRTEEN CONFIDENT MISSES on lines that in
// fact matched nine rules. It read as the most serious finding of the session
// (ransomware encrypting a file share raising nothing; `Failed password for
// root` raising nothing) and every one of them was this tool's dead connection.
//
// Nothing downstream could have caught it. The whole point of the probe is that
// it is the thing you check a rule against, so a wrong answer here is a wrong
// answer everywhere, and the failure mode is silent and in the SAFE-looking
// direction: it never invents a hit, it only ever hides one.
//
// So: refuse to report. The floor is deliberately generous — any real library
// is four figures — because this is guarding against zero and near-zero, not
// policing the count.
const MIN_RULES = 200;
if (snap.length < MIN_RULES) {
  console.error(`\n✗ REFUSING TO PROBE: only ${snap.length} compiled rule(s) loaded (expected ≥ ${MIN_RULES}).`);
  console.error(`  Every line would read MISS, and a MISS from this tool is what a rule gets rewritten on.`);
  console.error(`  Check DATABASE_URL and that the database is up:`);
  console.error(`    pg_ctlcluster 16 main start`);
  console.error(`    psql "$DATABASE_URL" -tAc "select count(*) from correlation_rules"`);
  console.error(`  Then re-run with --reseed if the table is empty.`);
  process.exit(2);
}
console.log(`(${snap.length} compiled rules loaded)`);

let hits = 0;
let misses = 0;

/** The parsed-line path: what logGate does with a line of text. */
function asParsedLineEvent(raw: string): any {
  const p: any = parseLogLine(raw);
  let np: any;
  try { np = normalizeParsedLine(p as any, undefined, raw); } catch { np = undefined; }
  return {
    tenantId: "default",
    source: p?.source ?? "unknown",
    level: p?.level ?? "info",
    category: p?.category ?? "general",
    message: p?.message ?? "",
    sourceIp: p?.sourceIp, destinationIp: p?.destinationIp,
    user: p?.user, action: p?.action, protocol: p?.protocol, port: p?.port,
    normalizedPayload: np,
    rawPayload: { raw },
    timestamp: new Date(),
  };
}

/** The pushed-object path: what the log-sources endpoints do with a JSON body.
 *
 *  Mirrors server/routes/productionSiem.ts — read it there rather than guessing,
 *  because the differences from the parsed path decide which rules can fire:
 *
 *    · `message` falls back to JSON.stringify(obj), so for a vendor record with
 *      no `message` key the WHOLE JSON is the message.
 *
 *      That is NOT the only way a nested field becomes matchable, and assuming
 *      it was is a mistake worth naming here: compileRule widens a POSITIVE
 *      substring/regex test on `message` to the message AND THE ORIGINAL RAW
 *      LINE, so a property the compact parsed message drops is still matchable
 *      on the parsed path. Negations are deliberately not widened — raw-line
 *      content must never suppress an alert — so a `not_regex` on `message`
 *      really does see the compact message alone. Testing a rule's regex against
 *      the parsed message by hand therefore UNDERSTATES what the engine matches;
 *      run it through here instead.
 *    · `source` falls back to the LOG SOURCE'S CONFIGURED NAME, which is
 *      whatever the customer typed. A rule requiring source to contain "azure"
 *      is relying on that name, so it is effectively parsed-path-only.
 *    · `category` comes straight off obj.category — set on Azure records
 *      ("AuditLogs", "Administrative"), absent on many others.
 *
 *  PROBE_SOURCE_NAME stands in for the configured name; the default deliberately
 *  does NOT contain a vendor token, so a rule leaning on the source name shows
 *  up as not firing rather than quietly passing.
 */
function asPushedObjectEvent(trimmed: string): any | null {
  let obj: any;
  try { obj = JSON.parse(trimmed); } catch { return null; }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) return null;
  const norm: any = (normalizeLog as any)(obj);
  const msg = obj.message ?? obj.msg ?? obj.log?.message ?? JSON.stringify(obj);
  return {
    tenantId: "default",
    message: typeof msg === "string" ? msg : String(msg),
    level: obj.level ?? obj.severity ?? obj.log?.level ?? "info",
    source: (typeof obj.source === "string" ? obj.source : null) ?? obj.host?.name ?? obj.hostname
      ?? (process.env.PROBE_SOURCE_NAME || "pushed-log-source"),
    category: (typeof obj.category === "string" ? obj.category : null) ?? obj.type ?? obj.log?.logger
      ?? "ingested",
    timestamp: new Date(),
    ...norm,
  };
}

function firings(ev: any): string[] {
  return [...rp._fullScanMatchIds(ev)]
    .map((id) => snap.find((r) => String(r.id) === String(id))?.name ?? id)
    .map(String);
}

for (const raw of JSON.parse(readFileSync(file, "utf8")) as string[]) {
  const trimmed = raw.trim();

  // BOTH PATHS ARE EVALUATED FOR JSON, and the union is reported. An earlier
  // version of this file routed anything starting with `{` to normalizeLog
  // ALONE — which reads as modelling both paths and is not: parseLogLine has
  // its own JSON parsers, and they are where a vendor's structured record gets
  // its `source`, `category` and a flattened `message`. Azure is the case that
  // exposed it. normalizeLog sets neither `source` nor `message`, so an Azure
  // activity record came back blank and every azure-scoped rule read as unable
  // to fire — the same false-dead conclusion the header warns about, produced
  // by the tool written to prevent it.
  //
  // A JSON record can genuinely arrive either way: as a line in a stream (the
  // parsed-line path) or as a body posted to /api/siem/log-sources (the pushed
  // path). Neither is more correct, so a rule that fires on either is live, and
  // the label says which — a rule that fires only on the pushed path will not
  // fire for a customer shipping the same records by syslog.
  const paths: Array<[string, any]> = [["parsed", asParsedLineEvent(raw)]];
  if (trimmed.startsWith("{")) {
    const pushed = asPushedObjectEvent(trimmed);
    if (pushed) paths.push(["pushed", pushed]);
  }

  const byRule = new Map<string, string[]>();
  for (const [label, ev] of paths) {
    for (const n of firings(ev)) {
      byRule.set(n, [...(byRule.get(n) ?? []), label]);
    }
  }

  if (byRule.size) hits++; else misses++;
  const shown = String(paths[0][1].message || trimmed);
  console.log(`\n${byRule.size ? "HIT " : "MISS"} ${shown.slice(0, 98)}`);
  for (const [n, where] of byRule) {
    // Only worth naming the path when there is more than one to distinguish.
    console.log(`      → ${n}${paths.length > 1 ? `   [${where.join("+")}]` : ""}`);
  }
}

console.log(`\n${hits} hit, ${misses} miss`);
process.exit(0);
