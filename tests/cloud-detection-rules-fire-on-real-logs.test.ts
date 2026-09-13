/**
 * Regression: three shipped GCP cloud detection rules (server/cloudDetectionRules.ts)
 * gated their `message contains` discriminator on the GCP IAM *permission* string
 * rather than the RPC-style methodName that parseGCPAuditLog actually surfaces into
 * `message`. GCP Cloud Audit Logs record methodName in the fully-qualified RPC form
 * for IAM / Resource Manager / BigQuery (only GCS and Compute use the "collection.verb"
 * permission style). The permission strings live in protoPayload.authorizationInfo,
 * which the parser does NOT surface — so these tokens could never appear in message
 * and the AND-ed rules were INERT:
 *
 *   cloud-gcp-006 (GCP IAM Custom Role Created):
 *      message contains "iam.roles.create"              (real methodName: google.iam.admin.v1.CreateRole)
 *   cloud-gcp-008 (GCP Project Deletion Initiated):
 *      message contains "resourcemanager.projects.delete" (real methodName: …resourcemanager.v3.Projects.DeleteProject)
 *   cloud-gcp-010 (GCP BigQuery Dataset Made Public):
 *      message contains "bigquery.datasets.setIamPolicy" (real methodName: google.cloud.bigquery.v2.DatasetService.SetIamPolicy)
 *
 * The fixes match the real RPC verb ("CreateRole" / "DeleteProject") that IS a
 * substring of the surfaced methodName, and for BigQuery scope on the parsed
 * source (serviceName = bigquery.googleapis.com) + the "allUsers" grant marker that
 * parseGCPAuditLog emits from the request body. Name / severity / MITRE / intent
 * are unchanged.
 *
 * Drives the REAL parser (parseLogLine → parseGCPAuditLog) and the REAL compiled
 * rule-eval closure (compileRule + buildLowerCache), and proves fails-on-revert:
 * the PRE-FIX conditions do NOT match the same real parsed events.
 *
 * Run:
 *   DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *   SESSION_SECRET="$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")" \
 *   npx tsx tests/cloud-detection-rules-fire-on-real-logs.test.ts
 */
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:u@127.0.0.1:5432/none";

// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so with static imports the assignment ran too
// late and this gate died on its own import graph with "DATABASE_URL must be
// set" — which is why it was never wired into CI. Dynamic imports run in
// source order.
const { parseLogLine } = await import("../server/logParsers");
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");



let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Faithful mirror of realtimePipeline.safeRegex core: strip PCRE inline flags,
// compile case-insensitive (mirrors the shipped-rule regex handling; unused for the
// `contains`/`source` conditions here but kept for parity with the harness style).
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

const SRC_GCP = { field: "source", operator: "contains", value: "googleapis.com" };

// A realistic GCP Cloud Audit Log line factory (activity/data_access stream).
function gcpAudit(methodName: string, serviceName: string, request?: any): string {
  return JSON.stringify({
    timestamp: "2026-07-30T10:00:00Z",
    severity: "NOTICE",
    logName: "projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity",
    protoPayload: {
      methodName, serviceName,
      authenticationInfo: { principalEmail: "attacker@acme-prod.iam.gserviceaccount.com" },
      requestMetadata: { callerIp: "203.0.113.5" },
      ...(request ? { request } : {}),
    },
  });
}

// ── Each fixed rule: PRE-FIX (dead) token, POST-FIX (live) conditions, and a real log ──
type Case = {
  label: string;
  line: string;
  expectSourceHas: string;
  pre: Array<{ field: string; operator: string; value: string }>;
  post: Array<{ field: string; operator: string; value: string }>;
};

const cases: Case[] = [
  {
    label: "cloud-gcp-006 GCP IAM Custom Role Created",
    line: gcpAudit("google.iam.admin.v1.CreateRole", "iam.googleapis.com"),
    expectSourceHas: "iam.googleapis.com",
    pre:  [{ field: "message", operator: "contains", value: "iam.roles.create" }, SRC_GCP],
    post: [{ field: "message", operator: "contains", value: "CreateRole" }, SRC_GCP],
  },
  {
    label: "cloud-gcp-008 GCP Project Deletion Initiated",
    line: gcpAudit("google.cloud.resourcemanager.v3.Projects.DeleteProject", "cloudresourcemanager.googleapis.com"),
    expectSourceHas: "cloudresourcemanager.googleapis.com",
    pre:  [{ field: "message", operator: "contains", value: "resourcemanager.projects.delete" }, SRC_GCP],
    post: [{ field: "message", operator: "contains", value: "DeleteProject" }, SRC_GCP],
  },
  {
    label: "cloud-gcp-010 GCP BigQuery Dataset Made Public",
    line: gcpAudit("google.cloud.bigquery.v2.DatasetService.SetIamPolicy", "bigquery.googleapis.com",
      { policy: { bindings: [{ role: "roles/bigquery.dataViewer", members: ["allUsers"] }] } }),
    expectSourceHas: "bigquery.googleapis.com",
    pre:  [{ field: "message", operator: "contains", value: "bigquery.datasets.setIamPolicy" },
           { field: "message", operator: "contains", value: "allUsers" }],
    post: [{ field: "source", operator: "contains", value: "bigquery.googleapis.com" },
           { field: "message", operator: "contains", value: "allUsers" }],
  },
];

for (const c of cases) {
  const log = parseLogLine(c.line) as any;
  const lc = buildLowerCache(log);

  ok(log && log.parserUsed === "gcp", `[${c.label}] routed to parseGCPAuditLog (got ${log?.parserUsed})`);
  ok(typeof log.source === "string" && log.source.includes(c.expectSourceHas),
     `[${c.label}] source is the GCP serviceName "${c.expectSourceHas}" (got "${log.source}")`);

  // BEFORE (the bug): the permission-string token → rule never fires.
  ok(compile(c.pre)(log, lc) === false,
     `[${c.label}] PRE-FIX rule is INERT on the real GCP audit event (fails-on-revert)`);

  // AFTER (the fix): matches the real methodName / source + grant marker → fires.
  ok(compile(c.post)(log, lc) === true,
     `[${c.label}] POST-FIX rule FIRES on the real parsed GCP audit event`);
}

// ── Benign guard: an ordinary GCP audit event must NOT trip any fixed rule ──
const benign = parseLogLine(gcpAudit("storage.buckets.get", "storage.googleapis.com")) as any;
const bl = buildLowerCache(benign);
for (const c of cases) {
  ok(compile(c.post)(benign, bl) === false,
     `[${c.label}] POST-FIX rule does NOT fire on a benign storage.buckets.get event (not over-broad)`);
}
// A BigQuery event WITHOUT an allUsers grant must not trip the public-dataset rule.
const bqPrivate = parseLogLine(
  gcpAudit("google.cloud.bigquery.v2.DatasetService.SetIamPolicy", "bigquery.googleapis.com",
    { policy: { bindings: [{ role: "roles/bigquery.dataViewer", members: ["user:alice@acme.com"] }] } })) as any;
ok(compile(cases[2].post)(bqPrivate, buildLowerCache(bqPrivate)) === false,
   "[cloud-gcp-010] POST-FIX rule does NOT fire on a private BigQuery IAM change (allUsers-scoped)");

// ── Assert the shipped source-of-truth actually carries the fixed conditions ──
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "cloudDetectionRules.ts"), "utf8");
ok(!/value: "iam\.roles\.create"/.test(src), "shipped file no longer carries dead token iam.roles.create");
ok(!/value: "resourcemanager\.projects\.delete"/.test(src), "shipped file no longer carries dead token resourcemanager.projects.delete");
ok(!/value: "bigquery\.datasets\.setIamPolicy"/.test(src), "shipped file no longer carries dead token bigquery.datasets.setIamPolicy");
ok(/value: "CreateRole"/.test(src), "shipped file now matches the real RPC verb CreateRole");
ok(/value: "DeleteProject"/.test(src), "shipped file now matches the real RPC verb DeleteProject");
ok(/value: "bigquery\.googleapis\.com"/.test(src), "shipped file now scopes BigQuery rule on serviceName source");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
