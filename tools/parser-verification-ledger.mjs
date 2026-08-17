#!/usr/bin/env node
// What do the parsers actually EXTRACT — not just what do they match.
//
// 3,840 parsers ship. A corpus of 2,911 real vendor lines reaches 2,501 of them
// and leaves none unparsed, which sounds like the job is done. It is not the
// question. A parser can run, return a tidy `message`, and set nothing else — and
// every rule keyed on a FIELD is then blind to that entire log source.
//
// That is not hypothetical. It is the mechanism behind a whole class of rule
// defects already fixed this session:
//
//   · a threshold rule groups by `user`; the parser never set `user`, so the
//     window never fills and the rule cannot fire (tests/unique-field-resolution)
//   · a rule reads `source` to scope itself to Office 365; the parser set
//     source="syslog", so the rule was silent on the very logs it was written for
//   · a rule reads `action`; absent, so `not_contains` matched EVERY log
//
// So this ledger grades a parser by what it puts on the event, not by whether it
// ran. Three statuses, all measured:
//
//   RICH        Beyond message/source/level it extracts at least one IDENTITY or
//               NETWORK field — user, hostname, sourceIp, destinationIp, action,
//               port, protocol. Rules keyed on fields can see this source.
//   THIN        It parses, and yields nothing a field-keyed rule can use. Not
//               always wrong — some sources genuinely carry only text — but every
//               threshold, groupBy and uniqueField rule is blind to it.
//   UNEXERCISED No corpus line reaches it. Neither working nor broken; unexamined.
//
// The THIN list is the worklist, ordered by how many corpus lines land on each,
// because a thin parser on a high-volume source blinds more rules than a thin
// parser on a rarity.
//
// HONEST LIMITS. A parser is graded on the lines this corpus happens to contain:
// a parser that extracts a user from an auth line and nothing from a heartbeat
// line is RICH on the strength of the auth line, which is correct — the parser
// can do it — but says nothing about the heartbeat. And THIN is a lead, not a
// verdict: some log lines really do carry only a message, and inventing fields
// that are not there would be worse than leaving them empty.
//
// Run: npx tsx tools/parser-verification-ledger.mjs [--write] [--json-out=PATH]

import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const WRITE = process.argv.includes("--write");
const JSON_OUT_FILE = (process.argv.find((a) => a.startsWith("--json-out=")) ?? "").slice("--json-out=".length);
const LIMIT = Number((process.argv.find((a) => a.startsWith("--limit=")) ?? "--limit=25").slice(8));
const ROOT = new URL("..", import.meta.url).pathname;
const LEDGER_PATH = `${ROOT}tests/fixtures/parser-verification-ledger.json`;

// The fields a correlation rule can actually key on. `message`, `source` and
// `level` are deliberately excluded: every parser sets those, so counting them
// would grade every parser RICH and measure nothing.
const USEFUL_FIELDS = ["user", "targetUser", "hostname", "sourceIp", "destinationIp",
                       "action", "port", "protocol", "eventId", "url", "fileHash", "process"];

export function buildParserLedger(parseLogLine) {
  const src = [`${ROOT}server/logParsers.ts`, ...readdirSync(`${ROOT}server/parsers`).filter((f) => f.endsWith(".ts")).sort().map((f) => `${ROOT}server/parsers/${f}`)]
    .map((f) => readFileSync(f, "utf8")).join("\n"); // barrel + mechanically-split packs
  const declared = new Set([...src.matchAll(/parserUsed:\s*"([^"]+)"/g)].map((m) => m[1]));

  const dir = `${ROOT}tests/fixtures/parser-corpus`;
  const lines = [];
  const collect = (o) => {
    if (typeof o === "string") { lines.push(o); return; }
    if (Array.isArray(o)) { o.forEach(collect); return; }
    if (o && typeof o === "object") {
      if (typeof o.line === "string") lines.push(o.line);
      else Object.values(o).forEach(collect);
    }
  };
  for (const f of readdirSync(dir)) if (f.endsWith(".json")) collect(JSON.parse(readFileSync(`${dir}/${f}`, "utf8")));

  const stat = new Map(); // parserUsed -> { lines, richLines, fields:Set }
  let unparsed = 0;
  for (const l of lines) {
    const p = parseLogLine(l);
    if (!p) { unparsed++; continue; }
    const name = p.parserUsed || "(unlabelled)";
    if (!stat.has(name)) stat.set(name, { lines: 0, richLines: 0, fields: new Set(), softFields: new Set(), sample: l.slice(0, 90), sampleFull: l });
    const s = stat.get(name);
    s.lines++;
    let rich = false;
    for (const f of USEFUL_FIELDS) {
      const v = p[f];
      if (v !== undefined && v !== null && v !== "") { s.fields.add(f); rich = true; }
    }
    if (rich) s.richLines++;
    // The `fields` bag is queryable but is NOT a typed column, so it must not
    // move a parser to RICH — that would inflate the headline number with
    // values no threshold or groupBy rule can key on. It does discharge a
    // "dropped" marker though: `process` has no column at all, so without this
    // every parser that correctly surfaces a process name through `fields`
    // would be reported as dropping it, forever, with no possible fix.
    for (const k of Object.keys(p.fields ?? {})) {
      if (p.fields[k] !== undefined && p.fields[k] !== null && p.fields[k] !== "") s.softFields.add(k);
    }
  }

  // THIN on its own does not distinguish "the line carried no field" from "the
  // field was right there and the parser dropped it". Only the second is a
  // defect, so the raw line is checked for the markers a field WOULD have.
  const DROPPED = [
    { field: "sourceIp", re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/ },
    { field: "hostname", re: /"(?:hostName|host_name|hostname|computerName|device_name)"\s*:|(?:^|\s)(?:host|dvc|hostname)=/i },
    { field: "user", re: /"(?:user|userName|user_name|account|principal|upn|actor)"\s*:|(?:^|\s)(?:user|usr|suser|account)=/i },
    { field: "action", re: /"(?:action|policy_action|filter_verdict|final_disposition|disposition|verdict|outcome|result)"\s*:|(?:^|\s)(?:act|action)=/i },
    { field: "process", re: /"(?:processName|process_name|proc|image|exe)"\s*:/i },
    { field: "port", re: /"(?:port|dport|dst_port|destinationPort)"\s*:|(?:^|\s)(?:dpt|dport|spt)=/i },
  ];

  // RICH is a floor, not a clean bill of health: a parser that sets ONE field
  // and drops five is graded RICH and, until now, was never inspected again.
  // That is the same defect as a THIN parser dropping its only field, just
  // less total. So the drop check runs on EVERY parser.
  //
  // The difference is what counts as "already covered". A raw IPv4 in the line
  // is satisfied by sourceIp OR destinationIp — a parser that correctly filed
  // the only address as a destination has dropped nothing, and reporting it
  // would bury the real findings. Same for user/targetUser and process (which
  // most parsers surface through `fields`, not a column). Each marker therefore
  // names the SET of fields that discharge it.
  const SATISFIED_BY = {
    sourceIp: ["sourceIp", "destinationIp"],
    hostname: ["hostname"],
    user: ["user", "targetUser"],
    action: ["action"],
    process: ["process"],
    port: ["port"],
  };
  for (const [, s] of stat) {
    const present = DROPPED.filter((d) => d.re.test(s.sampleFull ?? s.sample)).map((d) => d.field);
    // THIN parsers set nothing, so every marker present is a drop — unchanged.
    s.dropped = s.richLines > 0
      ? present.filter((f) => !(SATISFIED_BY[f] ?? [f]).some((k) => s.fields.has(k) || s.softFields.has(k)))
      : present;
  }

  const rows = [...stat.entries()].map(([name, s]) => ({
    name, lines: s.lines, richLines: s.richLines,
    fields: [...s.fields].sort(),
    status: s.richLines > 0 ? "RICH" : "THIN",
    dropped: s.dropped ?? [],
    sample: s.sample,
  })).sort((a, b) => b.lines - a.lines || a.name.localeCompare(b.name));

  const rows0DroppedCount = rows.filter((r) => r.status === "THIN" && r.dropped.length).length;
  const rich = rows.filter((r) => r.status === "RICH").length;
  const thin = rows.filter((r) => r.status === "THIN").length;
  return {
    summary: {
      declaredParsers: declared.size,
      corpusLines: lines.length,
      unparsed,
      exercised: rows.length,
      rich, thin,
      thinWithDroppedFields: rows0DroppedCount,
      richWithDroppedFields: rows.filter((r) => r.status === "RICH" && r.dropped.length).length,
      unexercised: declared.size - rows.length,
    },
    rows,
  };
}

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { summary, rows } = buildParserLedger(parseLogLine);

  if (WRITE) {
    writeFileSync(LEDGER_PATH, JSON.stringify({
      note: "Generated by tools/parser-verification-ledger.mjs --write. Do not hand-edit.",
      summary,
      byParser: Object.fromEntries(rows.map((r) => [r.name, r.status])),
    }, null, 2) + "\n");
    console.log(`  ledger written: ${LEDGER_PATH}`);
  }
  if (JSON_OUT_FILE) { writeFileSync(JSON_OUT_FILE, JSON.stringify({ summary, rows })); return; }

  const pct = (n, d) => `${((100 * n) / d).toFixed(1)}%`;
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Parser verification ledger — what the parsers EXTRACT");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  ${summary.declaredParsers} parsers declared; ${summary.corpusLines} real vendor lines;` +
              ` ${summary.unparsed} unparsed.`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  RICH        ${String(summary.rich).padStart(5)}  ${pct(summary.rich, summary.declaredParsers).padStart(6)}  sets a field a rule can key on`);
  console.log(`  THIN        ${String(summary.thin).padStart(5)}  ${pct(summary.thin, summary.declaredParsers).padStart(6)}  parses, but every field-keyed rule is blind to it`);
  console.log(`  UNEXERCISED ${String(summary.unexercised).padStart(5)}  ${pct(summary.unexercised, summary.declaredParsers).padStart(6)}  no corpus line reaches it`);
  console.log("───────────────────────────────────────────────────────────────");
  const thinRows = rows.filter((r) => r.status === "THIN");
  console.log(`  THIN parsers, busiest first — each blinds every threshold, groupBy`);
  console.log(`  and uniqueField rule on that source (${thinRows.length} total):`);
  if (!thinRows.length) console.log("    none");
  const droppers = thinRows.filter((r) => r.dropped.length).sort((a, b) => b.dropped.length - a.dropped.length || b.lines - a.lines);
  console.log(`    ${droppers.length} of them had a field IN THE LINE and dropped it — those first:`);
  for (const r of droppers.slice(0, LIMIT)) {
    console.log(`    ${String(r.lines).padStart(4)} line(s)  ${r.name}   dropped: ${r.dropped.join(", ")}`);
    console.log(`               ${r.sample}`);
  }
  if (droppers.length > LIMIT) console.log(`    … +${droppers.length - LIMIT} more with dropped fields (--limit=N)`);
  if (thinRows.length > LIMIT) console.log(`    … +${thinRows.length - LIMIT} more (--limit=N)`);
  console.log("───────────────────────────────────────────────────────────────");
  // RICH ends the grading, not the work. A parser that sets one field and
  // drops four is graded RICH and used to fall off this report entirely —
  // the same defect as a THIN parser dropping its only field, just quieter.
  const partial = rows.filter((r) => r.status === "RICH" && r.dropped.length)
    .sort((a, b) => b.dropped.length - a.dropped.length || b.lines - a.lines);
  console.log(`  RICH but PARTIALLY blind — extracts something, and still drops a`);
  console.log(`  field that was in the line (${partial.length} total). RICH is a floor, not a`);
  console.log(`  clean bill of health:`);
  if (!partial.length) console.log("    none");
  for (const r of partial.slice(0, LIMIT)) {
    console.log(`    ${String(r.lines).padStart(4)} line(s)  ${r.name}   sets: ${r.fields.join(",") || "-"}   dropped: ${r.dropped.join(", ")}`);
    console.log(`               ${r.sample}`);
  }
  if (partial.length > LIMIT) console.log(`    … +${partial.length - LIMIT} more (--limit=N)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: THIN is a lead, not a verdict. Some lines");
  console.log("  really do carry only text, and inventing a field that is not");
  console.log("  there is worse than leaving it empty. And a parser is graded on");
  console.log("  the lines this corpus happens to hold — RICH means it CAN extract,");
  console.log("  not that it does so on every line that source can emit.");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });
}
