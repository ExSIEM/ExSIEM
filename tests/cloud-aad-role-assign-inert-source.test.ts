/**
 * Regression: the shipped out-of-box correlation rule "Azure Global Administrator
 * Role Assigned" (server/outOfBoxRules.ts) gated its AAD-audit detection on
 *   { field: "source", operator: "contains", value: "azure-ad" }
 * but parseAzureLog — the parser that handles the "Add member to role" AAD audit
 * event — sets source = obj.resourceId (e.g. "/tenants/.../providers/Microsoft.aadiam"),
 * which contains NO "azure-ad" substring (and never "azure" for the aadiam provider).
 * source="azure-ad" is emitted only by parseAzureADSignIn, whose message is a
 * sign-in string that can never contain "Add member to role". So the AND-ed rule
 * was INERT: it could never fire on the AAD role-assignment stream it targets.
 *
 * Its sibling AAD-audit rules (OAuth consent, conditional-access) were already
 * migrated to gate on `category contains "AuditLogs"` (which parseAzureLog DOES
 * emit for these events); this rule was missed. The fix switches the dead source
 * gate to the same verified `category contains "AuditLogs"` discriminator, keeping
 * the (realistic) operation+role message regex as the real selector.
 *
 * Drives the REAL parser (parseLogLine) and the REAL compiled rule-eval closure
 * (compileRule + buildLowerCache) — a static grep would miss the case-sensitivity
 * and parser-field interaction.
 *
 * Run:  npx tsx tests/cloud-aad-role-assign-inert-source.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:u@127.0.0.1:5432/none";

// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { parseLogLine } = await import("../server/logParsers");
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");



let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Faithful mirror of realtimePipeline.safeRegex core: strip PCRE inline flags,
// compile case-insensitive (the shipped rules use the (?i) prefix).
function mkRegex(v: string): RegExp { return new RegExp(v.replace(/^\(\?[imsx]+\)/i, ""), "i"); }
function compile(conds: Array<{ field: string; operator: string; value: string }>) {
  return compileRule({
    id: "t", name: "t", tenantId: "t", severity: "high",
    conditions: conds.map(c => ({
      field: c.field, operator: c.operator, value: c.value,
      regex: (c.operator === "regex" || c.operator === "not_regex") ? mkRegex(c.value) : undefined,
    })),
    timeWindowMs: 300000, threshold: 1, groupByField: null, enabled: true,
  } as any);
}

// ── A realistic Azure Monitor AAD AuditLogs diagnostic export: Global Admin added ──
const aadRoleAdd = JSON.stringify({
  time: "2026-07-29T10:00:00Z",
  resourceId: "/tenants/aaaa-bbbb-cccc/providers/Microsoft.aadiam",
  operationName: "Add member to role",
  category: "AuditLogs",
  resultType: "success",
  level: "Informational",
  callerIpAddress: "203.0.113.7",
  correlationId: "corr-123",
  properties: {
    activityDisplayName: "Add member to role",
    result: "success",
    initiatedBy: { user: { userPrincipalName: "attacker@contoso.com", ipAddress: "203.0.113.7" } },
    targetResources: [
      { displayName: "victim@contoso.com",
        modifiedProperties: [
          { displayName: "Role.DisplayName", oldValue: null, newValue: "\"Global Administrator\"" },
        ] },
    ],
  },
});

const log = parseLogLine(aadRoleAdd) as any;
const lc = buildLowerCache(log);

// The parser's own behaviour that makes the source gate dead:
ok(log.parserUsed === "azure", `AAD audit routed to parseAzureLog (got ${log.parserUsed})`);
ok(typeof log.source === "string" && !log.source.toLowerCase().includes("azure-ad"),
   `source ("${log.source}") must NOT contain "azure-ad" — the dead gate`);
ok(String(log.category).toLowerCase().includes("auditlogs"),
   `category ("${log.category}") must contain "AuditLogs" — the live gate`);
ok(/Add member to role/i.test(log.message) && /Global Administrator/i.test(log.message),
   `message must carry the operation + role name (got: ${log.message})`);

// The shipped message regex (unchanged by the fix).
const MSG = { field: "message", operator: "regex",
  value: "(?i)(Add member to role|RoleAssignment).*(Global Administrator|Company Administrator|62e90394-69f5-4237-9190-012177145e10)" };

// The message discriminator alone matches — proves the ONLY blocker is the source gate.
ok(compile([MSG])(log, lc) === true, "message regex alone matches the parsed AAD audit event");

// BEFORE (the bug): source contains azure-ad AND message  → never fires.
const before = compile([{ field: "source", operator: "contains", value: "azure-ad" }, MSG]);
ok(before(log, lc) === false, "PRE-FIX rule (source contains 'azure-ad') is INERT on the AAD role-add event");

// AFTER (the fix): category contains AuditLogs AND message → fires.
const after = compile([{ field: "category", operator: "contains", value: "AuditLogs" }, MSG]);
ok(after(log, lc) === true, "POST-FIX rule (category contains 'AuditLogs') FIRES on the AAD role-add event");

// Guard: the fixed rule must NOT fire on an ordinary Azure AD *sign-in* (source=azure-ad,
// category=authentication) — no over-broadening, category gate keeps it audit-scoped.
const signIn = parseLogLine(JSON.stringify({
  userPrincipalName: "user@contoso.com", appDisplayName: "Office 365",
  ipAddress: "198.51.100.9", status: { errorCode: 0 }, createdDateTime: "2026-07-29T10:05:00Z",
})) as any;
ok(after(signIn, buildLowerCache(signIn)) === false,
   "POST-FIX rule does NOT fire on a benign Azure AD sign-in (category-scoped, not over-broad)");

// ── Assert the shipped source-of-truth actually carries the fixed condition ──
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const here = dirname(fileURLToPath(import.meta.url));
// Rule definitions live in the server/rules/packNN-*.ts split of outOfBoxRules.ts.
const src = [join(here, "..", "server", "outOfBoxRules.ts"),
  ...readdirSync(join(here, "..", "server", "rules")).filter((f) => /^pack\d+.*\.ts$/.test(f)).sort()
    .map((f) => join(here, "..", "server", "rules", f))]
  .map((p) => readFileSync(p, "utf8")).join("\n");
const ruleBlock = src.slice(src.indexOf('name: "Azure Global Administrator Role Assigned"'));
const ruleDef = ruleBlock.slice(0, ruleBlock.indexOf("},\n  {"));
ok(!/operator: "contains", value: "azure-ad"/.test(ruleDef),
   "shipped rule no longer carries the dead `source contains azure-ad` gate");
// The category gate was subsequently removed too (see the rule's own comment):
// a tenant shipping Entra audit as raw JSON lands in category "raw", and a
// category gate silenced a Global Administrator grant there. The invariant now
// is that the message regex is the SOLE discriminator — no source gate, no
// category gate — and it still names the operation and the role.
ok(!/field: "category", operator: "contains", value: "AuditLogs"/.test(ruleDef),
   "shipped rule carries no category gate (raw-category Entra audit must still fire)");
ok(/Global Administrator/.test(ruleDef) && /Add member to role/.test(ruleDef),
   "the message regex remains the sole discriminator, naming the operation and role");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
