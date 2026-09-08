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
// So both paths are modelled below, and a line beginning with `{` is sent
// through the JSON path the way ingest would send it. Anything that claims a
// rule cannot fire must be checked by hand before a rule is edited on it.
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

let hits = 0;
let misses = 0;

for (const raw of JSON.parse(readFileSync(file, "utf8")) as string[]) {
  const trimmed = raw.trim();
  let ev: any = null;

  // Path 2 — structured JSON. normalizeLog keeps the raw object as rawPayload,
  // which is the only place an unmapped field can be resolved from.
  if (trimmed.startsWith("{")) {
    try {
      ev = { tenantId: "default", message: trimmed, ...(normalizeLog as any)(JSON.parse(trimmed)) };
    } catch { /* not JSON after all — fall through to the syslog path */ }
  }

  // Path 1 — syslog text. normalizeParsedLine is what logGate applies; leaving
  // it out is the mistake described in the header.
  if (!ev) {
    const p: any = parseLogLine(raw);
    let np: any;
    try { np = normalizeParsedLine(p as any, undefined, raw); } catch { np = undefined; }
    ev = {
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

  const names = [...rp._fullScanMatchIds(ev)]
    .map((id) => snap.find((r) => String(r.id) === String(id))?.name ?? id);
  if (names.length) hits++; else misses++;
  console.log(`\n${names.length ? "HIT " : "MISS"} ${String(ev.message ?? "").slice(0, 98)}`);
  for (const n of names) console.log(`      → ${n}`);
}

console.log(`\n${hits} hit, ${misses} miss`);
process.exit(0);
