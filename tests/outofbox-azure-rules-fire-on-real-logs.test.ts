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
 * Proves fails-on-revert: the PRE-FIX `source contains "Azure"` does NOT match
 * the real parsed source.
 *
 * Run:
 *   DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *   SESSION_SECRET="$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")" \
 *   npx tsx tests/outofbox-azure-rules-fire-on-real-logs.test.ts
 */
import { randomBytes } from "crypto";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");

import { OUT_OF_BOX_RULES, parseLogLine } from "../server/outOfBoxRules";
import { compileRule } from "../server/realtimePipeline";
import { isSafeRegexShape } from "../server/customParserEngine";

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

  // (revert guard) no source condition may be the dead `contains "Azure"` form.
  for (const c of conds) {
    if (c.field === "source" && c.operator === "contains") {
      ok(false, `${name}: source still uses dead \`contains "${c.value}"\` gate`);
    }
  }
  // fails-on-revert PROOF: the old `source contains "Azure"` does NOT match the real parsed source.
  ok(!(parsed!.source || "").toLowerCase().includes("azure"),
     `${name}: real parsed source unexpectedly contains "azure" — revert-proof invalid`);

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
