/** ExSIEM — release regression test. */
/**
 * A USM word without an alarm id is not a USM alarm (EXSIEM-109-006, the
 * 2.1399.0 release assessment, Medium).
 *
 * 2.1399.0 taught parseATTUSMJson the fields LevelBlue / AT&T USM Anywhere
 * actually sends — `timestamp_occured` (the vendor's own misspelling),
 * `sensor_uuid`, `alarm_sensor_sources`, `rule_intent`, `rule_method`,
 * `rule_strategy`, `priority_label` — and said a real record must carry its
 * identifier AND one of them. The code did not do that: any ONE marker
 * bypassed both of the parser's gates, so `{"priority_label":"High"}` or
 * `{"rule_method":"correlation"}` on its own reached parseATTUSMJson through
 * the full dispatcher and was stored as `ATTUSM: alarm=?` — an alarm with no
 * alarm in it, claimed early in the JSON chain from whoever else sends a
 * priority label. The 2.1399.0 gate asserted exactly that, marker by marker.
 *
 * Now the documented path needs the alarm's identity — `uuid`, which is how
 * the vendor's API reference fetches an alarm and the first field of the
 * alarm object it returns, or `alarm_id`, the spelling this parser has always
 * read — AND a distinctive marker. The original gate (`usm_version` /
 * `alarm_id` / `otx_pulse` with `event_name` / `sensor_id`) is kept as it was.
 *
 * Every check goes through parseLogLine, the dispatcher the ingest paths run.
 *
 * Usage: npx tsx tests/a-usm-word-without-an-alarm-id-is-not-a-usm-alarm.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const dispatch = (o: unknown): any => parseLogLine(JSON.stringify(o));
const USM = "parseATTUSMJson";

console.log("\na USM word without an alarm id is not a USM alarm\n");

/** One value per marker, in the shape the vendor uses for it. */
const MARKERS: Record<string, unknown> = {
  timestamp_occured: "1517932134000",
  sensor_uuid: "9f3c1b2d-aaaa-bbbb-cccc-ddddeeeeffff",
  alarm_sensor_sources: ["9f3c1b2d-aaaa-bbbb-cccc-ddddeeeeffff"],
  rule_intent: "Delivery & Attack",
  rule_method: "AWS IAM Role Access Failure",
  rule_strategy: "Brute Force Authentication",
  priority_label: "medium",
};
const UUID = "a1b2c3d4-1111-2222-3333-444455556666";

// ── 1. A marker alone, or every marker together, is not an alarm ──────────
{
  for (const [k, v] of Object.entries(MARKERS)) {
    const r = dispatch({ [k]: v });
    ok(r?.parserUsed !== USM, `1: ${k} alone is not a USM alarm (got ${r?.parserUsed}: ${r?.message})`);
  }
  const all = dispatch({ ...MARKERS });
  ok(all?.parserUsed !== USM, `1: all seven markers with no identity are not a USM alarm (got ${all?.parserUsed}: ${all?.message})`);
  // The assessor's two records, verbatim.
  for (const obj of [{ priority_label: "High" }, { rule_method: "correlation" }]) {
    const r = dispatch(obj);
    ok(r?.parserUsed !== USM && !/^ATTUSM: alarm=\?/.test(String(r?.message)),
      `1: ${JSON.stringify(obj)} is not stored as an ATTUSM alarm (got ${r?.parserUsed}: ${r?.message})`);
  }
  // `id` is not an alarm identity: no USM document keys an alarm by it.
  const byId = dispatch({ id: 7, priority_label: "High", rule_method: "correlation" });
  ok(byId?.parserUsed !== USM, `1: a generic \`id\` beside markers is not a USM alarm (got ${byId?.parserUsed})`);
  // …and an empty identity is no identity.
  const empty = dispatch({ uuid: "  ", priority_label: "High" });
  ok(empty?.parserUsed !== USM, `1: a blank uuid beside a marker is not a USM alarm (got ${empty?.parserUsed})`);
}

// ── 2. The identity alone is not an alarm either ──────────────────────────
// `uuid` is one of the commonest keys in security JSON.
{
  for (const obj of [{ uuid: UUID }, { uuid: UUID, status: "open", priority: 5, rule_id: "r-1" }]) {
    const r = dispatch(obj);
    ok(r?.parserUsed !== USM, `2: ${Object.keys(obj).join(" + ")} is not a USM alarm (got ${r?.parserUsed})`);
  }
}

// ── 3. The identity and a marker together are, through the dispatcher ────
{
  for (const [k, v] of Object.entries(MARKERS)) {
    const r = dispatch({ uuid: UUID, [k]: v });
    ok(r?.parserUsed === USM, `3: uuid + ${k} reaches ${USM} through parseLogLine (got ${r?.parserUsed})`);
    ok(String(r?.message).includes(`alarm=${UUID}`), `3: …and names the alarm (${r?.message})`);
  }
  const legacyId = dispatch({ alarm_id: "AL-9001", priority_label: "high" });
  ok(legacyId?.parserUsed === USM && /alarm=AL-9001/.test(String(legacyId?.message)),
    `3: alarm_id, the spelling the parser always read, is an identity too (got ${legacyId?.parserUsed}: ${legacyId?.message})`);

  /** An alarm in the shape the vendor's API reference returns. No invented keys. */
  const ALARM = {
    uuid: UUID, has_alarm: true, needs_enrichment: false, suppressed: false, status: "open",
    priority: 20, priority_label: "low",
    rule_intent: "Delivery & Attack", rule_method: "AWS IAM Role Access Failure", rule_strategy: "Brute Force Authentication",
    timestamp_occured: "1517932134000", timestamp_received: "1517932135000",
    alarm_sensor_sources: ["9f3c1b2d-aaaa-bbbb-cccc-ddddeeeeffff"],
    events: [{ uuid: "e1111111-2222-3333-4444-555566667777" }],
  };
  const r = dispatch(ALARM);
  ok(r?.parserUsed === USM && r?.source === "att-usm", `3: a documented USM Anywhere alarm reaches ${USM} (got ${r?.parserUsed} / ${r?.source})`);
  ok(String(r?.message).includes(UUID) && /event=Delivery & Attack/.test(String(r?.message)),
    `3: …naming its uuid and its rule (${r?.message})`);
  // The synthetic record the parser was first written against still works.
  ok(parseLogLine('{"usm_version":"3.2.1","event_name":"v1"}')?.parserUsed === USM,
    "3: the legacy fixture still reaches the parser");
}

// ── 4. On every corpus record, the seven words without an identity claim nothing ──
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  let objects = 0, claimed = 0;
  const examples: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string" || !line.trimStart().startsWith("{")) continue;
      let obj: any;
      try { obj = JSON.parse(line); } catch { continue; }
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
      if (obj.uuid !== undefined || obj.alarm_id !== undefined) continue;   // has an identity: not this check's question
      let before: any;
      try { before = parseLogLine(line); } catch { continue; }
      if (before?.parserUsed === USM) continue;
      objects++;
      const after = dispatch({ ...MARKERS, ...obj });
      if (after?.parserUsed === USM && ++claimed <= 6) examples.push(`${f}: ${before?.parserUsed} → ${USM}: ${line.slice(0, 90)}`);
    }
  }
  console.log(`  corpus: ${objects} JSON objects without a uuid or alarm_id re-dispatched with all seven USM markers`);
  ok(objects > 500, `4: the corpus supplied ${objects} JSON objects`);
  ok(claimed === 0, `4: ${USM} claims none of them (${claimed} claimed)\n      ${examples.join("\n      ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a USM word without an alarm id is not a USM alarm");
