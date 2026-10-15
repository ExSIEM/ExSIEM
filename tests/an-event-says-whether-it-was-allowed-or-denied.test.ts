/** ExSIEM — release regression test. */
/**
 * Did the thing happen, or was it stopped? Asked of `event.type`.
 *
 * `event.type` is declared in shared/exnorm.ts as "The ECS type list INFERRED
 * for the event: start, end, creation, denied, …" and server/dataFieldCatalog.ts
 * offers `start`, `end`, `creation`, `denied` to an analyst as its sample
 * values. NOTHING INFERRED IT. The one writer was the Windows/Sysmon event-id
 * table in the normalizer — the same single writer `event.category` had before
 * 2.1384.0 — so the column was filled on 65 of the 1,277 non-synthetic corpus
 * records, and `denied`, the value the field picker suggests first, was stored
 * on ONE.
 *
 * Measured through the REAL compiled matcher (compileRule + buildLowerCache,
 * which is what a saved rule runs), over the 1,277 non-synthetic records:
 *
 *     event.type contains "denied"        2 -> 309
 *     event.type contains "allowed"       0 -> 152
 *     event.type contains "connection"    2 -> 117
 *     event.type exists                  78 -> 552
 *
 * and `event.category` unchanged at 205 / 153 / 737, which is section 7's
 * collateral check.
 *
 * WHY THIS IS NOT PARSING VENDOR ENGLISH. The inference reads `event.action`
 * AFTER normalizeAction has folded it, so by the time it is consulted `blocked`,
 * `DENY`, `drop`, `reject`, `reset-both`, `discard`, `terminated`, FortiWeb's
 * `Alert_Deny`, PAN-OS's `block-url` and Purview's `BlockAccess` are all the
 * single token `block` — and ECS's own word for that verdict is `denied`.
 * Likewise `permit`, `accepted`, `granted`, `authorized` and `established` are
 * all `allow`, which is ECS's `allowed`. Section 3 feeds the vendor spellings
 * through the live `normalizeAction` to prove the fold is what carries them,
 * rather than restating the mapping.
 *
 * `connection` comes from the record's SHAPE, not a word: an event the house
 * category files under `network` that names BOTH endpoints. That is ECS's own
 * firewall example — `event.category: ["network"]` with
 * `event.type: ["connection", "denied"]` — and it is why the field is a list.
 *
 * WHAT IS REFUSED (section 4), each because mapping it would invent an answer:
 * `detect` (41 records — an observation is not a verdict, the same line
 * _deriveOutcome already draws for event.outcome), `quarantine` (24 — ECS has
 * no quarantine type and both candidates overclaim), bare `fail` (26 — the
 * repo's own argument: "a `quarantine_failed` is a failed quarantine"), and the
 * lifecycle verbs `create`/`delete`/`modify` (9+8+3 — normalizeAction passes
 * those through UNFOLDED, so matching them here would be regexing vendor
 * English in the one module that exists to avoid it).
 *
 * THE EVENT-ID TABLE STILL WINS (section 8). Where it recognised the event it
 * knows more than a verdict does, so the verdict only fills an empty column —
 * exactly as event.category's house table is outranked by it. Three corpus
 * records exercise that precedence: Defender 1116 and AppLocker 8004 both carry
 * `action=block` and keep the table's `["info"]`.
 *
 * Usage: npx tsx tests/an-event-says-whether-it-was-allowed-or-denied.test.ts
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
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
const { ECS_EVENT_TYPES, ECS_TYPE_BY_VERDICT, ecsEventTypes } = await import("../server/ingestValueGuards");
const { normalizeAction } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nan event says whether it was allowed or denied\n");

const SYNTHETIC = "coverage_synth_gates.json";

type Rec = { file: string; line: string; p: any; np: any; entry: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    if (f === SYNTHETIC) continue;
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

// ── 1. Everything this can emit is an ECS event.type ──────────────────────
// The ECS specification's allowed values, read from the exported list rather
// than a copy, so a value added to the mapping without being allowed fails here.
{
  const allowed = new Set(ECS_EVENT_TYPES);
  ok(allowed.size === 17, `1: the ECS type vocabulary has 17 members (${allowed.size})`);
  for (const v of ["allowed", "denied", "connection", "end", "start", "creation", "info"]) {
    ok(allowed.has(v), `1: ECS_EVENT_TYPES declares ${v}`);
  }
  // EVERY verdict the table maps, read from the table itself and run through
  // the live function — so a verdict added with a value ECS does not allow, or
  // a verdict added that should have been refused, fails here and not only in
  // the corpus sweep below.
  const produced = new Set<string>();
  const verdicts = Object.keys(ECS_TYPE_BY_VERDICT);
  ok(verdicts.length === 4, `1: four verdicts name an ECS type (${verdicts.join(", ")})`);
  for (const a of verdicts) {
    const types = ecsEventTypes(a, undefined, false);
    ok(types !== undefined && types.length === 1,
      `1: the verdict ${JSON.stringify(a)} yields exactly one type (${JSON.stringify(types)})`);
    for (const t of types ?? []) produced.add(t);
  }
  for (const t of ecsEventTypes(undefined, ["network"], true) ?? []) produced.add(t);
  const outside = [...produced].filter((t) => !allowed.has(t));
  ok(outside.length === 0, `1: nothing outside the ECS vocabulary is emitted (${outside.join(", ")})`);
  ok(produced.size >= 4, `1: the mapping produces at least 4 distinct types (${produced.size})`);
  // The refused verdicts are not in the table at all — section 4 proves the
  // function refuses them; this proves nobody quietly added one.
  for (const a of ["detect", "quarantine", "fail", "challenge", "deliver", "create", "delete", "modify"]) {
    ok(!Object.prototype.hasOwnProperty.call(ECS_TYPE_BY_VERDICT, a),
      `1: ${JSON.stringify(a)} is not in the verdict table`);
  }
}

// ── 2. The column is empty where the record states no verdict ─────────────
{
  ok(ecsEventTypes(undefined, undefined, false) === undefined, "2: no action, no type");
  ok(ecsEventTypes("", undefined, false) === undefined, "2: an empty action states no verdict");
  ok(ecsEventTypes("allow", undefined, false)?.join() === "allowed",
    "2: a verdict alone is enough for the verdict half");
}

// ── 3. The vendor's spelling arrives through normalizeAction's fold ────────
// Each left-hand value is what a product actually writes. The assertion runs
// the LIVE fold, so removing a spelling from normalizeAction fails here too.
{
  const DENIED = ["blocked", "DENY", "deny", "drop", "dropped", "reject", "reset-both",
    "discard", "terminated", "Alert_Deny", "block-url", "BlockAccess", "refused", "sinkhole"];
  const ALLOWED = ["allow", "ALLOWED", "permit", "permitted", "accepted", "granted",
    "authorized", "established", "forwarded", "whitelisted"];
  for (const spelling of DENIED) {
    const folded = normalizeAction(spelling);
    const types = ecsEventTypes(folded, undefined, false);
    ok(types?.join() === "denied",
      `3: ${JSON.stringify(spelling)} folds to ${JSON.stringify(folded)} and types as denied (got ${JSON.stringify(types)})`);
  }
  for (const spelling of ALLOWED) {
    const folded = normalizeAction(spelling);
    const types = ecsEventTypes(folded, undefined, false);
    ok(types?.join() === "allowed",
      `3: ${JSON.stringify(spelling)} folds to ${JSON.stringify(folded)} and types as allowed (got ${JSON.stringify(types)})`);
  }
  // `teardown` is deliberately NOT a block in normalizeAction; it is ECS's `end`.
  ok(ecsEventTypes(normalizeAction("Teardown"), undefined, false)?.join() === "end",
    "3: a teardown is an end, not a denial");
  // The authentication failure that names a denial specifically.
  ok(ecsEventTypes("login_failed", undefined, false)?.join() === "denied",
    "3: login_failed is a denied authentication");
}

// ── 4. The refusals ───────────────────────────────────────────────────────
{
  for (const a of ["detect", "quarantine", "fail", "challenge", "deliver",
                   "create", "created", "delete", "modify", "read", "login", "exec"]) {
    const folded = normalizeAction(a) ?? a;
    ok(ecsEventTypes(folded, undefined, false) === undefined,
      `4: ${JSON.stringify(a)} states no ECS type (folds to ${JSON.stringify(folded)}, got ${JSON.stringify(ecsEventTypes(folded, undefined, false))})`);
  }
}

// ── 5. `connection` needs the category AND both endpoints ─────────────────
{
  ok(ecsEventTypes(undefined, ["network"], true)?.join() === "connection",
    "5: a network event naming both endpoints is a connection");
  ok(ecsEventTypes(undefined, ["network"], false) === undefined,
    "5: one endpoint is not a connection");
  ok(ecsEventTypes(undefined, ["authentication"], true) === undefined,
    "5: two endpoints on a non-network event are not a connection");
  ok(ecsEventTypes(undefined, ["network", "web"], true)?.join() === "connection",
    "5: a multi-valued category containing network still gives a connection");
  // ECS's own firewall shape, which is why the field is a list.
  ok(ecsEventTypes("block", ["network"], true)?.slice().sort().join() === "connection,denied",
    "5: a firewall deny is [connection, denied]");
  ok(ecsEventTypes("allow", ["network"], true)?.slice().sort().join() === "allowed,connection",
    "5: a firewall permit is [connection, allowed]");
}

// ── 6. Every stored value across the corpus is an ECS type ────────────────
{
  const allowed = new Set(ECS_EVENT_TYPES);
  const bad: string[] = [];
  let typed = 0;
  for (const r of records) {
    const t = r.np?.event?.type;
    if (t === undefined) continue;
    ok(Array.isArray(t), `6: event.type is a list on ${r.p?.parserUsed} (${r.file})`);
    typed++;
    for (const v of Array.isArray(t) ? t : [t]) {
      if (!allowed.has(String(v)) && bad.length < 6) bad.push(`${r.p?.parserUsed} (${r.file}): ${JSON.stringify(v)}`);
    }
  }
  ok(typed >= 500, `6: event.type is populated on at least 500 records (${typed})`);
  ok(bad.length === 0, `6: no stored event.type is outside the ECS vocabulary\n      ${bad.join("\n      ")}`);
}

// ── 7. A SAVED RULE reaches it ────────────────────────────────────────────
// compileRule + buildLowerCache is what the pipeline runs, so this measures the
// question an analyst actually asks. The floors are below the measured values
// (309 / 152 / 117 / 552); the control, before the inference, answered 2/0/2/78.
{
  const hits = (field: string, operator: string, value: string): number => {
    const match = compileRule({ id: "r", tenantId: "t", name: "r", conditions: [{ field, operator, value }] } as any);
    return records.filter((r) => { try { return match(r.entry as any, buildLowerCache(r.entry as any)); } catch { return false; } }).length;
  };
  const denied = hits("event.type", "contains", "denied");
  const allowed = hits("event.type", "contains", "allowed");
  const conn = hits("event.type", "contains", "connection");
  const exists = hits("event.type", "exists", "");
  ok(denied >= 280, `7: a rule asking event.type contains denied reaches ${denied} records (was 2, want >= 280)`);
  ok(allowed >= 130, `7: a rule asking event.type contains allowed reaches ${allowed} records (was 0, want >= 130)`);
  ok(conn >= 100, `7: a rule asking event.type contains connection reaches ${conn} records (was 2, want >= 100)`);
  ok(exists >= 500, `7: a rule asking event.type exists reaches ${exists} records (was 78, want >= 500)`);
  // Collateral: event.category's reach is untouched by this change.
  ok(hits("event.category", "exists", "") >= 700,
    "7: event.category's reach is unchanged (>= 700)");
  ok(hits("event.category", "contains", "network") >= 200,
    "7: event.category contains network is unchanged (>= 200)");
}

// ── 8. The event-id table outranks the verdict ────────────────────────────
// Three corpus records carry a mapped verdict AND a type the table assigned.
// The table's answer is the specific one, so it keeps the column.
{
  const VERDICTS = new Set(["allow", "block", "login_failed", "teardown"]);
  const FROM_VERDICT = new Set(["allowed", "denied", "end", "connection"]);
  const kept = records.filter((r) => {
    const t = r.np?.event?.type;
    const a = r.np?.event?.action;
    if (!Array.isArray(t) || !VERDICTS.has(String(a))) return false;
    return !t.some((x: unknown) => FROM_VERDICT.has(String(x)));
  });
  ok(kept.length >= 3,
    `8: records whose table-assigned type survives a mapped verdict (${kept.length}, want >= 3)`);
  // Defender 1116 is `action=block` and the table types it `info`; nothing here
  // rewrites that to `denied`.
  const defender = records.find((r) => /"EventID":1116/.test(r.line));
  ok(!!defender, "8: the Defender 1116 record is in the corpus");
  ok(String(defender?.np?.event?.action) === "block",
    `8: the Defender 1116 record states a block (${defender?.np?.event?.action})`);
  ok(defender?.np?.event?.type?.join() === "info",
    `8: and keeps the table's info (${JSON.stringify(defender?.np?.event?.type)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an event says whether it was allowed or denied");
