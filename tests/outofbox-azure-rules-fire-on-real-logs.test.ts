/**
 * Regression: two ENABLED out-of-box rules gated on a DEAD source condition.
 *
 * "Azure Storage Blob Container Made Public" and "Azure Subscription Hijacking
 * Attempt" (server/outOfBoxRules.ts) each AND-ed:
 *   { field: "source",  operator: "contains", value: "Azure" }
 *   { field: "message", operator: "regex",   value: "…" }
 * But `parseAzureLog` (server/logParsers.ts) sets `source = obj.resourceId`
 * (e.g. "/subscriptions/…/Microsoft.Storage/…"), which does NOT contain the
 * literal substring "Azure". The two conditions were therefore only jointly
 * satisfiable by DIFFERENT logs — for the canonical Azure Activity Log event
 * each rule targets, the message regex matched but the source gate did not, so
 * the rule could NEVER fire. (Other "Azure …" source values come from unrelated
 * parsers whose messages don't carry the storage-ACL / subscription-transfer
 * tokens.)
 *
 * Fix: gate `source` on the real resourceId shape (or the "azure" fallback
 * source) via regex `(?i)(azure|/subscriptions/)`, and add the real Azure
 * operationName message tokens (containers/write…publicAccess=Container,
 * Microsoft.Subscription/changeDirectory, billingSubscriptions/transfer) so the
 * rules fire on genuine parsed Azure logs.
 *
 * Drives the REAL pack (OUT_OF_BOX_RULES), REAL parseLogLine, and the REAL
 * correlation compiler (compileRule + the loader's safeRegex/ReDoS gate).
 *
 * History: the original revert-proof asserted the parsed source could never
 * contain "azure". The parser source-cardinality normalization (2.73x) made the
 * azure parser emit literally `source: "azure"`, so that premise is gone. What
 * must hold across BOTH parser generations: the rules' source gate matches the
 * bounded "azure" AND the legacy resourceId shape, so the rules keep firing on
 * rows written by either parser build.
 *
 * Run:
 *   DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *   SESSION_SECRET="$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")" \
 *   npx tsx tests/outofbox-azure-rules-fire-on-real-logs.test.ts
 */
import { randomBytes } from "crypto";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so with static imports the assignment ran too
// late and this gate died on its own import graph with "DATABASE_URL must be
// set" — which is why it was never wired into CI. Dynamic imports run in
// source order.
const { OUT_OF_BOX_RULES, parseLogLine } = await import("../server/outOfBoxRules");
const { compileRule } = await import("../server/realtimePipeline");
const { isSafeRegexShape } = await import("../server/customParserEngine");

process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");




let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

function loaderSafeRegex(pattern: string): RegExp | undefined {
  if (!pattern) return undefined;
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  if (!isSafeRegexShape(cleaned)) return undefined;
  try { return new RegExp(cleaned, "i"); } catch { return undefined; }
}

function compileSeededRule(rule: any) {
  const conditions = (rule.conditions as any[]) || [];
  const compiled: any = {
    id: rule.id || rule.name,
    name: rule.name,
    tenantId: "",
    severity: rule.outputSeverity || "medium",
    conditions: conditions.map((c: any) => ({
      field: c.field || "message",
      operator: c.operator || "contains",
      value: c.value || "",
      regex: c.operator === "regex" || c.operator === "not_regex" ? loaderSafeRegex(c.value) : undefined,
    })),
  };
  compiled.match = compileRule(compiled);
  return compiled;
}

const byName = (n: string) => {
  const r = (OUT_OF_BOX_RULES as any[]).find(x => x.name === n);
  if (!r) throw new Error(`out-of-box rule not found: ${n}`);
  return r;
};

// Realistic Azure Activity Log events (the shape parseAzureLog keys on).
const blobEvent = JSON.stringify({
  time: "2026-07-31T10:00:00Z",
  resourceId: "/subscriptions/aaaa-bbbb/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1/blobServices/default/containers/data",
  operationName: "Microsoft.Storage/storageAccounts/blobServices/containers/write",
  resultType: "Success", callerIpAddress: "20.1.2.3", caller: "attacker@contoso.com",
  properties: { result: "Success", targetResources: [{ modifiedProperties: [{ displayName: "publicAccess", oldValue: "None", newValue: "Container" }] }] },
});
const subEvent = JSON.stringify({
  time: "2026-07-31T10:05:00Z", resourceId: "/subscriptions/aaaa-bbbb",
  operationName: "Microsoft.Billing/billingAccounts/xxxx/billingSubscriptions/transfer/action",
  resultType: "Success", callerIpAddress: "20.1.2.4", caller: "attacker@contoso.com", properties: { result: "Success" },
});
// Benign Azure event — passes the source gate but must be gated OUT by the message regex.
const benignEvent = JSON.stringify({
  time: "2026-07-31T11:00:00Z",
  resourceId: "/subscriptions/aaaa-bbbb/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1",
  operationName: "Microsoft.Compute/virtualMachines/read",
  resultType: "Success", callerIpAddress: "20.1.2.9", caller: "user@contoso.com", properties: { result: "Success" },
});

for (const [name, ev] of [
  ["Azure Storage Blob Container Made Public", blobEvent],
  ["Azure Subscription Hijacking Attempt", subEvent],
] as const) {
  const rule = byName(name);
  const conds = (rule.conditions as any[]) || [];
  const parsed = parseLogLine(ev);
  ok(parsed && parsed.parserUsed === "azure", `${name}: fixture did not parse as azure (got ${parsed?.parserUsed})`);

  // The source gate must match BOTH source generations: the bounded "azure"
  // emitted since the parser source-cardinality normalization, and the legacy
  // resourceId shape ("/subscriptions/…") still present on rows ingested by
  // older builds. A gate that matches only one silently drops the other's rows.
  const srcCond = conds.find((c: any) => c.field === "source");
  ok(!!srcCond, `${name}: rule has no source condition`);
  if (srcCond) {
    ok(srcCond.operator === "regex", `${name}: source gate is not a regex (got ${srcCond.operator})`);
    const rx = loaderSafeRegex(srcCond.value);
    ok(!!rx, `${name}: source gate regex rejected by the ReDoS shape gate`);
    if (rx) {
      ok(rx.test("azure"), `${name}: source gate misses the current bounded source "azure"`);
      ok(rx.test("/subscriptions/aaaa-bbbb/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/x"),
         `${name}: source gate misses the legacy resourceId-shaped source`);
    }
  }

  // every regex condition must be accepted by the production ReDoS gate.
  for (const c of conds) {
    if (c.operator === "regex") {
      ok(loaderSafeRegex(c.value) !== undefined, `${name}: regex rejected by ReDoS shape gate (silent non-fire): ${c.value}`);
    }
  }
  // the compiled rule fires on the realistic parsed Azure log.
  const compiled = compileSeededRule(rule);
  ok(compiled.match(parsed, {}) === true, `${name}: compiled rule did NOT fire on a realistic parsed Azure log`);
}

// Neither rule may fire on a benign Azure VM-read (source gate passes; message regex must exclude).
{
  const parsed = parseLogLine(benignEvent);
  for (const name of ["Azure Storage Blob Container Made Public", "Azure Subscription Hijacking Attempt"]) {
    const compiled = compileSeededRule(byName(name));
    ok(compiled.match(parsed, {}) === false, `${name}: over-fired on a benign Azure VM-read event`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
