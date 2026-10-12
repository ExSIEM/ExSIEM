/**
 * B53-UI-001 — the suppression builder must not offer what the engine rejects.
 *
 * The suppression engine matches a CLOSED field set and refuses anything else at
 * the door, which is correct and was itself a prior fix: a field outside the
 * alert shape is worse than inert, because `notExists` on an always-absent field
 * is unconditionally true and one condition silences a tenant's whole alert
 * stream.
 *
 * The builder did not hold up its half. Its field control was free text, and
 * FIELD_VALUE_SUGGESTIONS carried a `severity` key that belonged to NEITHER
 * builder's field list — so an operator who typed the natural word `severity`
 * was met with a value dropdown offering critical/high/medium/low, which reads
 * as confirmation that the field exists. The rule was then rejected on submit.
 *
 * The interesting part is why `severity` is not simply aliased to `level`.
 * Alert severity reads critical/high/medium/low; `level` carries the LOG level,
 * error/warn/info/debug. Silently rewriting `severity equals high` to `level
 * equals high` would produce a rule that looks right and can never match — a
 * quiet failure replacing a loud one. So the builder names the field AND its
 * vocabulary and lets the operator choose the value.
 *
 * This pins: the offer, the guidance, the edit-time refusal, and — because a
 * contract test that never runs the engine proves nothing — that the rule the
 * operator actually wanted still suppresses a real alert.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

async function main() {
  const {
    SUPPRESSION_FIELDS, CORRELATION_FIELDS, FIELD_VALUE_SUGGESTIONS,
    valueSuggestionsFor, isSuppressionField, suppressionFieldHint,
  } = await import("../client/src/lib/ruleBuilderOptions.ts");
  const { isSuppressionField: engineAccepts, SUPPRESSION_ALERT_FIELDS, shouldSuppress } =
    await import("../server/suppressionEngine.ts") as any;
  // GROUND TRUTH FOR THE LEVEL VOCABULARY, read from the column the suppression
  // alert's `level` actually comes from. `buildSuppressionAlert(triggerLog)`
  // copies it off the log, so the four enum members are the only values a
  // condition on `level` can ever meet.
  const { securityLogs } = await import("@shared/schema") as any;
  const LEVELS: string[] = securityLogs.level.enumValues;

  const suppressionValues = SUPPRESSION_FIELDS.map((f: any) => f.value);
  const correlationValues = CORRELATION_FIELDS.map((f: any) => f.value);

  // ── 1. No value suggestion advertises a field that does not exist ──────────
  console.log("\n=== every value-suggestion key is a real field in some builder ===");
  const offerable = new Set([...suppressionValues, ...correlationValues]);
  const orphans = Object.keys(FIELD_VALUE_SUGGESTIONS).filter((k) => !offerable.has(k));
  ok(orphans.length === 0,
    `no orphaned suggestion keys (${orphans.join(", ") || "none"})`,
    "a suggestion for a field no builder offers is reachable only by typing it, and confirms the guess");
  ok(!("severity" in FIELD_VALUE_SUGGESTIONS),
    "`severity` is gone from FIELD_VALUE_SUGGESTIONS — it was the reported one");
  ok(valueSuggestionsFor("severity").length === 0,
    "…so typing `severity` gets no encouraging value list");
  // `warning` IS NOT A LEVEL, and this assertion used to require it. The store's
  // enum is error/warn/info/debug (shared/schema.ts) and `buildSuppressionAlert`
  // copies `level` straight off the trigger log, so `level equals warning` could
  // never match anything — offering it was the same defect as the `severity`
  // suggestion two lines up, one spelling further on. 21481d9 removed it and
  // this gate, pinning the old list, went red on the fix. The rule is now the
  // ENUM rather than a copy of one value from it.
  ok(LEVELS.length >= 3 && LEVELS.includes("warn"),
    `the level vocabulary is read from the column (${LEVELS.join("/")})`);
  const offered = valueSuggestionsFor("level");
  const notReal = offered.filter((v: string) => !LEVELS.includes(v));
  ok(notReal.length === 0,
    `every value suggested for \`level\` is one the store can hold (${notReal.join(", ") || "all real"})`,
    "a suggestion the column cannot hold is a wrong answer with autocomplete — B53-UI-001, one spelling on");
  ok(offered.includes("warn"),
    "…and the warning level an operator redirected from `severity` is still offered, under the name the store uses");

  // ── 2. The client's notion of a valid field is the engine's ────────────────
  console.log("\n=== client and engine agree on what a suppression field is ===");
  ok(!isSuppressionField("severity"), "client: `severity` is not a suppression field");
  ok(!engineAccepts("severity"), "engine: `severity` is not a suppression field");
  ok(isSuppressionField("level") && engineAccepts("level"), "both accept `level`");
  const disagreements = [...new Set([...suppressionValues, ...SUPPRESSION_ALERT_FIELDS])]
    .filter((f: string) => isSuppressionField(f) !== engineAccepts(f));
  ok(disagreements.length === 0,
    `client and engine agree on every field (${disagreements.join(", ") || "no disagreement"})`);

  // ── 3. The guidance names the field AND its vocabulary ─────────────────────
  console.log("\n=== an unusable field is explained, not just refused ===");
  ok(suppressionFieldHint("level") === null, "a valid field produces no complaint");
  ok(suppressionFieldHint("") === null, "an empty field is not yet an error (nothing typed)");
  const sevHint = suppressionFieldHint("severity") ?? "";
  ok(sevHint.includes("level"), "the `severity` hint names `level`", sevHint);
  ok(/error|warn|info|debug/.test(sevHint),
    "…and gives level's actual vocabulary, so the operator does not pick an alert severity", sevHint);
  ok(/alert severit\w* like "high" never appear/i.test(sevHint),
    "…and says plainly that alert severities never appear there", sevHint);
  const unknownHint = suppressionFieldHint("banana") ?? "";
  ok(unknownHint.includes("level") && unknownHint.includes("sourceIp"),
    "an unrecognised field is told the whole supported set", unknownHint);

  // ── 4. The builder refuses while editing, not on submit ───────────────────
  console.log("\n=== the field control offers the closed set, and blocks submit ===");
  const page = read("client/src/pages/suppression-rules.tsx");
  ok(/<Select\s[\s\S]{0,400}?value=\{cond\.field\}/.test(page),
    "the field control is a Select over the supported fields, not a free-text box");
  ok(!/<ComboboxInput[\s\S]{0,200}?value=\{cond\.field\}/.test(page),
    "…and no longer a pick-or-type control for the field");
  ok(/suppressionFieldHint\(cond\.field\)/.test(page),
    "the row renders the guidance for an unusable field");
  ok(/conditions\.some\(\(c\) => !isSuppressionField\(c\.field\)\)/.test(page),
    "Create Rule is disabled while any condition names a field the engine will reject");
  // An unrecognised field can still ARRIVE from an older rule, the API, or a
  // suggestion. Blanking it silently would rewrite someone's rule into a
  // different one; it has to stay visible and flagged.
  ok(/not a suppression field/.test(page),
    "a field that arrives from elsewhere is shown and flagged rather than silently dropped");

  // ── 5. The rule the operator wanted actually suppresses ───────────────────
  // Contract assertions above are all about what is OFFERED. This runs the real
  // matcher, so "use level instead" is advice that demonstrably works.
  console.log("\n=== `level contains warning` suppresses a matching alert ===");
  const rule = (conditions: any[]) => [{
    id: "r1", tenantId: "t", name: "n", isActive: true, conditions,
    suppressDurationMinutes: 0, expiresAt: null,
  }];
  // THE LEVEL THE PIPELINE ACTUALLY PRODUCES. This fixture said `warning`, which
  // the column cannot hold, so the section proved a suppression that could never
  // fire on a real alert — the engine's `contains` was exercised against a shape
  // nothing emits.
  const warnAlert = { message: "disk almost full", level: "warn", category: "system", source: "host1" };
  const errAlert = { message: "disk failure", level: "error", category: "system", source: "host1" };
  const levelWarn = [{ field: "level", operator: "contains", value: "warn" }];

  ok(shouldSuppress(warnAlert, rule(levelWarn)).suppressed === true,
    "the redirected rule suppresses the warning it was written for");
  ok(shouldSuppress(errAlert, rule(levelWarn)).suppressed === false,
    "…and leaves an error alert alone");
  // The whole reason the engine allowlists fields: notExists on an always-absent
  // field is unconditionally true, so an unknown field is not merely inert — it
  // would silence the tenant. This is the behaviour the refusal protects.
  ok(shouldSuppress(errAlert, rule([{ field: "severity", operator: "notExists", value: "" }])).suppressed === false,
    "`severity notExists` does NOT silence everything — the engine fails it closed");
  ok(shouldSuppress(errAlert, rule([{ field: "level", operator: "notExists", value: "" }])).suppressed === false,
    "…while `level notExists` on an alert that HAS a level is correctly false");

  console.log(`\n=== suppression-field-contract: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ The builder offers only what the engine accepts, and says what to use instead.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
