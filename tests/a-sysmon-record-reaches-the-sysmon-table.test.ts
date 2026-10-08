/** ExSIEM — release regression test. */
/**
 * The Sysmon table was unreachable for most Sysmon records.
 *
 * `inferFromEventId` has a Sysmon branch that knows ids 1, 3, 11, 12, 13 and
 * 22 — process creation, network connection, file creation, registry writes,
 * DNS query: the whole reason anyone deploys Sysmon. It was reached only when
 * `channel.includes("sysmon")`, which means a winlogbeat-shaped record carrying
 * `Microsoft-Windows-Sysmon/Operational`.
 *
 * Measured over the corpus: of ten records on a Sysmon-range id, EIGHT came
 * from a parser that had already identified them as Sysmon — `sysmon` six
 * times, `parseSysmonJson` twice — and every one normalised as `category:
 * ["host"], dataset: windows.security`, the "no idea" placeholder, because none
 * carried a channel. The classification existed and the record could not reach
 * it. The previous release recorded this instead of guessing at it.
 *
 * The parser's own answer is the right discriminator, not merely a convenient
 * one, and the other two of those ten records are the proof: OneLogin events 5
 * and 6 sit squarely in the Sysmon id range and are not Sysmon at all.
 * Deciding from the id alone would have called a OneLogin event a Sysmon
 * process creation. Section 2 is that refusal.
 *
 * `parserUsed` travels to the normalizer as an OPTION, never as a key in the
 * flat record: everything in that record is data and reaches
 * winlog.event_data, and which parser read the line is not a field of the
 * event.
 *
 * Usage: npx tsx tests/a-sysmon-record-reaches-the-sysmon-table.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeLog, normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
// Through normalizeParsedLine, which is the path the parse pipeline uses and
// the only one that carries the parser's identity.
const viaParser = (eventId: number, parserUsed: string, extra: Record<string, unknown> = {}): any =>
  (normalizeParsedLine({ parserUsed, fields: { eventId, ...extra } } as any, undefined, undefined) as any)?.event ?? {};

console.log("\na sysmon record reaches the sysmon table\n");

// ── 1. The parser's own identification is enough ───────────────────────────
{
  const CASES: Array<[number, string, string, string]> = [
    [1, "process creation", "process", "sysmon.process"],
    [3, "network connection", "network", "sysmon.network"],
    [11, "file creation", "file", "sysmon.file"],
    [13, "registry value set", "registry", "sysmon.registry"],
    [22, "DNS query", "network", "sysmon.dns"],
  ];
  for (const [id, name, cat, dataset] of CASES) {
    for (const parser of ["sysmon", "parseSysmonJson", "sysmon-json"]) {
      const e = viaParser(id, parser);
      ok(JSON.stringify(e.category).includes(`"${cat}"`),
        `1: ${parser} event ${id} (${name}) is ${cat} (got ${JSON.stringify(e.category)})`);
      ok(e.dataset === dataset && e.module === "sysmon",
        `1: …and comes from ${dataset} rather than windows.security (got ${JSON.stringify(e.dataset)})`);
    }
  }
}

// ── 2. …and a parser that is NOT Sysmon keeps the Windows table ────────────
// The refusal that makes section 1 sound. These ids collide with OneLogin's
// own event numbering, and two corpus records prove it.
{
  for (const [id, parser] of [[5, "onelogin"], [6, "onelogin"], [1, "okta"], [3, "cisco-asa"],
                              [11, "azure-ad"], [22, "crowdstrike"]] as Array<[number, string]>) {
    const e = viaParser(id, parser);
    ok(e.module !== "sysmon" && e.dataset !== "sysmon.process",
      `2: ${parser} event ${id} is not read as Sysmon (got ${JSON.stringify(e.dataset)})`);
  }
  // Specifically: a OneLogin event 1 must not become a process creation.
  ok(viaParser(1, "onelogin").action !== "process-created",
    "2: a OneLogin event 1 is not a Sysmon process creation");
  // And with no witness at all, the Windows table answers — which is what a
  // bare `EventID: 1` from an unknown source should get.
  const bare = (normalizeLog({ EventID: 1, Channel: "Application" }) as any)?.normalizedPayload?.event ?? {};
  ok(bare.module !== "sysmon",
    `2: an event 1 with no Sysmon witness is not Sysmon (got ${JSON.stringify(bare.module)})`);
}

// ── 3. The provider name is a witness too, and the channel still is ────────
{
  const byProvider = (normalizeLog({ EventID: 1, provider_name: "Microsoft-Windows-Sysmon" }) as any)
    ?.normalizedPayload?.event ?? {};
  ok(byProvider.module === "sysmon" && byProvider.dataset === "sysmon.process",
    `3: a record that names its provider needs no channel (got ${JSON.stringify(byProvider.dataset)})`);
  const byChannel = (normalizeLog({ EventID: 1, Channel: "Microsoft-Windows-Sysmon/Operational" }) as any)
    ?.normalizedPayload?.event ?? {};
  ok(byChannel.module === "sysmon" && byChannel.dataset === "sysmon.process",
    "3: the channel, which was the only witness before, still works");
}

// ── 4. The Sysmon ids added with it ────────────────────────────────────────
{
  const CASES: Array<[number, string, string, string]> = [
    [2, "file creation time changed — timestomping", "file", "change"],
    [5, "process terminated", "process", "end"],
    [6, "driver loaded", "process", "info"],
    [7, "image loaded", "process", "info"],
    [8, "CreateRemoteThread", "process", "change"],
    [10, "ProcessAccess — how LSASS credential theft looks", "process", "access"],
    [14, "registry key renamed", "registry", "change"],
    [15, "alternate data stream created", "file", "creation"],
    [23, "file delete archived", "file", "deletion"],
    [25, "process tampering", "process", "change"],
    [26, "file delete logged", "file", "deletion"],
  ];
  for (const [id, name, cat, type] of CASES) {
    const e = viaParser(id, "sysmon");
    ok(JSON.stringify(e.category) === JSON.stringify([cat]),
      `4: event ${id} — ${name} — is ${cat} (got ${JSON.stringify(e.category)})`);
    ok(JSON.stringify(e.type) === JSON.stringify([type]),
      `4: …and type ${type} (got ${JSON.stringify(e.type)})`);
    ok(e.module === "sysmon",
      `4: …from the Sysmon module, not windows.security`);
  }
  // 6 and 7 are `info` rather than a guess: ECS has a `library` category for a
  // module load and this table has never emitted that value. The dataset is the
  // win either way.
  ok(viaParser(7, "sysmon").dataset === "sysmon.process",
    "4: an image load at least comes from the right dataset");
}

// ── 5. One action, one spelling ────────────────────────────────────────────
// Reaching the table also means the table's action wins over the parser's, so
// the two spellings of one Sysmon action collapse — `process_create` and
// `process-created` were two grouping keys for one event. Safe because nothing
// keys on the underscored form, and that is read from the rule library rather
// than asserted: if someone adds such a rule, this goes red and says so.
{
  const e = viaParser(1, "sysmon", {});
  ok(e.action === "process-created",
    `5: the canonical action is the table's (got ${JSON.stringify(e.action)})`);
  const ruleSrc = readdirSync(join(ROOT, "server", "rules"))
    .filter((f) => f.endsWith(".ts"))
    .map((f) => readFileSync(join(ROOT, "server", "rules", f), "utf8"))
    .join("\n")
    // Comments are prose ABOUT coverage, not rule content.
    .replace(/^[ \t]*\/\/[^\n]*$/gm, "");
  const underscored = ["process_create", "network_connection", "registry_value_set", "file_create"]
    .filter((v) => new RegExp(`value: "[^"]*${v}`).test(ruleSrc) || new RegExp(`"${v}"`).test(ruleSrc));
  ok(underscored.length === 0,
    `5: no shipped rule keys on the underscored spelling, so collapsing them breaks nothing (${underscored.join(", ")})`);
}

// ── 6. Measured over the corpus ────────────────────────────────────────────
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  let sysmonRecords = 0, stillPlaceholder = 0, nonSysmonOnSysmonIds = 0, keptOnWindows = 0;
  const SYSMON_IDS = new Set([1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 22, 23, 25, 26]);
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
      const eid = p?.fields?.eventId;
      if (typeof eid !== "number" || !SYSMON_IDS.has(eid)) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { continue; }
      const isSysmonParser = /sysmon/i.test(String(p.parserUsed ?? ""));
      if (isSysmonParser) {
        sysmonRecords++;
        if (JSON.stringify(np?.event?.category) === JSON.stringify(["host"])) stillPlaceholder++;
      } else {
        nonSysmonOnSysmonIds++;
        if (np?.event?.module !== "sysmon") keptOnWindows++;
      }
    }
  }
  ok(sysmonRecords >= 8, `6: the corpus carries ${sysmonRecords} Sysmon-parsed records on a Sysmon id`);
  ok(stillPlaceholder === 0,
    `6: none of them still normalises as a generic host event (${stillPlaceholder})`);
  ok(nonSysmonOnSysmonIds >= 2 && keptOnWindows === nonSysmonOnSysmonIds,
    `6: and all ${nonSysmonOnSysmonIds} records that merely SHARE those ids stayed off the Sysmon table (${keptOnWindows})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a Sysmon record reaches the Sysmon table, and a lookalike does not");
