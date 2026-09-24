/**
 * The case command center: one place to see every case and what SOAR did to it.
 *
 * The promise this suite pins, end to end in source: when an offense fires, a
 * case exists for it (every automated creation path, not just manual
 * escalation); every SOAR playbook run knows which case it acted on (a stamped
 * case_id column, resolved at every insert point); the run's outcome lands on
 * the case's own timeline as a "playbook_run" activity that only the engine can
 * write; and the UI surfaces all of it — an Automation panel on case detail, a
 * SOAR digest column and SLA queue tabs on the case list, and a case button on
 * the offense page.
 *
 * Each block names the regression it prevents. Source-invariant (no DOM/DB
 * harness needed here — the DB-backed behaviors are covered by
 * case-auto-create-race / case-escalate-close, which exercise the same code).
 *
 * Usage: npx tsx tests/case-command-center.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(root, p), "utf8");

const schema = read("shared/schema.ts");
const engine = read("server/soarEngine.ts");
const generator = read("server/soarPlaybookGenerator.ts");
const caseRoutes = read("server/caseRoutes.ts");
const routes = readRouteSource();
const pipeline = read("server/realtimePipeline.ts");
const stitching = read("server/alertStitchingEngine.ts");
const ueba = read("server/uebaEngine.ts");
const caseDetail = read("client/src/pages/case-detail.tsx");
const casesPage = read("client/src/pages/cases.tsx");
const offenseDetail = read("client/src/pages/offense-detail.tsx");

console.log("\n=== every SOAR run knows its case ===");
ok(/caseId: varchar\("case_id"\)/.test(schema),
  "soar_playbook_executions carries a case_id column");
ok(/import \{ resolveCaseIdForSoarTrigger, recordPlaybookRunOnCase, createCaseFromSoarAction \} from "\.\/caseRoutes";/.test(engine),
  "the engine imports the case bridge from caseRoutes");
ok((engine.match(/caseId: resolvedCaseId,/g) ?? []).length === 2,
  "executePlaybook stamps the resolved case on BOTH its inserts (waiting_approval and running)");
ok(/caseId: entityCaseId,/.test(engine),
  "checkPlaybookTriggers stamps the case on its pre-inserted auto-trigger row");
ok(/caseId: await resolveCaseIdForSoarTrigger\(tenantId, triggerEntityType, triggerEntityId\)/.test(routes),
  "the manual-execute route's requiresApproval insert stamps the case too (the fourth insert point)");
{
  // Alert-triggered runs resolve alert → offense → case, so an alert playbook
  // still lands on the offense's case.
  const resolver = caseRoutes.slice(
    caseRoutes.indexOf("export async function resolveCaseIdForSoarTrigger"),
    caseRoutes.indexOf("export async function recordPlaybookRunOnCase"),
  );
  ok(/triggerEntityType === "case"/.test(resolver) && /triggerEntityType === "offense"/.test(resolver) &&
     /triggerEntityType === "alert"/.test(resolver) && /alerts\.offenseId/.test(resolver),
    "the resolver handles case, offense, AND alert (via the alert's offense) triggers");
}

console.log("\n=== the run's outcome lands on the case timeline ===");
ok(/"playbook_run"/.test(caseRoutes.slice(caseRoutes.indexOf("caseActivities = pgTable"), caseRoutes.indexOf("caseEvidence = pgTable"))),
  "\"playbook_run\" is a declared case activity type");
{
  const validSet = caseRoutes.match(/const VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*\]\)/)?.[0] ?? "";
  ok(validSet.length > 0 && !/playbook_run/.test(validSet),
    "…but the analyst-facing POST /:id/activities REJECTS it — automation history cannot be forged by hand");
}
{
  const statsIdx = engine.indexOf("last_executed_at = NOW()");
  const recordIdx = engine.indexOf("recordPlaybookRunOnCase(");
  ok(statsIdx > 0 && recordIdx > statsIdx,
    "the terminal persist writes the case-timeline record AFTER the execution row and stats (write-then-log)");
}
ok(/context\.caseId\s*\?\?\s*await resolveCaseIdForSoarTrigger\(/.test(engine),
  "the terminal record re-resolves lazily — a case created AFTER the run started (auto-case race, create_case step) still gets the record");
ok(/case "create_case":/.test(engine) && /create_case: \{/.test(generator),
  "create_case is a real engine action AND in the AI catalog (parity both ways)");

console.log("\n=== when an offense fires, a case exists ===");
for (const [name, src, minCalls] of [
  ["realtimePipeline (correlation + AI-batch offenses)", pipeline, 2],
  ["alertStitchingEngine (the primary automated offense creator)", stitching, 1],
  ["uebaEngine (BLADE offenses)", ueba, 1],
] as const) {
  ok((src.match(/autoCreateCaseForOffense\(/g) ?? []).length >= minCalls,
    `${name} auto-opens the case on offense creation`);
}
{
  const auto = caseRoutes.slice(caseRoutes.indexOf("export async function autoCreateCaseForOffense"));
  ok(/activityType: "linked_offense"/.test(auto) && /Case auto-created from/.test(auto),
    "an auto-created case is born with its provenance as the timeline's first entry");
}

console.log("\n=== the case API answers 'what did automation do' ===");
ok(/app\.get\("\/api\/cases\/:id\/soar", isAuthenticated, enforceTenantIsolation/.test(caseRoutes),
  "GET /api/cases/:id/soar exists with the same auth + tenant stack as sibling case reads");
{
  const soarEp = caseRoutes.slice(caseRoutes.indexOf('"/api/cases/:id/soar"'), caseRoutes.indexOf('app.patch("/api/cases/:id"'));
  ok(/getCaseWithAccessCheck/.test(soarEp),
    "…using the uniform-404 access check");
  ok(/triggerEntityType, "case"/.test(soarEp) && /triggerEntityType, "offense"/.test(soarEp) && /soarPlaybookExecutions\.caseId, id/.test(soarEp),
    "…matching runs by stamped case_id, by case trigger, and by the linked offense's trigger");
  ok(!/executionLog/.test(soarEp),
    "…returning summaries only (step logs can be ~2MB/run; drill-down goes through /api/soar/executions/:id)");
}
ok(/soarRunCount/.test(caseRoutes) && /ARRAY_AGG\(e\.status ORDER BY e\.created_at DESC\)/.test(caseRoutes),
  "the case LIST attaches a per-case SOAR digest (run count + newest status) in one grouped query");
ok(/if \(sla === "breached"\) conditions\.push\(SLA_BREACHED_SQL\);/.test(caseRoutes),
  "?sla=breached reuses SLA_BREACHED_SQL — the one shared predicate, not a second drifting copy");
ok(/const active = qstr\(req\.query\.active\) === "true"/.test(caseRoutes) && /if \(offenseId\) conditions\.push\(eq\(cases\.offenseId, offenseId\)\)/.test(caseRoutes),
  "?active=true and ?offenseId= queue filters exist");

console.log("\n=== disposition survives every layer (boot-created table = 3 places) ===");
ok(/disposition: text\("disposition", \{\s*enum: \["true_positive", "false_positive", "benign", "duplicate"\]/.test(caseRoutes.replace(/\n\s*/g, " ").replace(/ {2,}/g, " ")) || /disposition: text\("disposition"/.test(caseRoutes),
  "cases pgTable declares disposition");
ok(/disposition TEXT,/.test(caseRoutes),
  "…the CREATE TABLE boot DDL declares it");
ok(/disposition: "TEXT",/.test(caseRoutes),
  "…and healMissingColumns adds it to pre-existing DBs (the self-heal contract)");
ok(/VALID_DISPOSITIONS/.test(caseRoutes) && /updates\.disposition = disposition/.test(caseRoutes),
  "PATCH validates and persists it");

console.log("\n=== the UI shows it ===");
ok(/\/api\/cases\/\$\{caseId\}\/soar/.test(caseDetail) && /<AutomationPanel/.test(caseDetail),
  "case detail fetches the case's runs and renders the Automation panel");
ok(/case "playbook_run":/.test(caseDetail),
  "the timeline renders playbook_run entries with their own icon");
ok(/setLocation\(`\/offenses\/\$\{offenseId\}`\)/.test(caseDetail),
  "the linked-offense link goes to THAT offense, not the generic list");
ok(/<ResolveCaseDialog/.test(caseDetail) && /disposition, resolutionNotes/.test(caseDetail),
  "resolving captures a disposition + notes instead of silently flipping status");
ok(/transition\.mutate\("approved"\)/.test(caseDetail),
  "a waiting_approval run can be approved from the case (server still enforces separation of duties)");
ok(/data-testid=\{`queue-tab-\$\{t\.key\}`\}/.test(casesPage) && /"mine"/.test(casesPage) && /"at_risk"/.test(casesPage),
  "the case list has queue tabs (My Cases / Unassigned / SLA At Risk …)");
ok(/<SoarCell count=\{c\.soarRunCount\} lastStatus=\{c\.soarLastStatus\} \/>/.test(casesPage),
  "…and a SOAR digest column");
ok(/setLocation\(`\/offenses\/\$\{c\.offenseId\}`\)/.test(casesPage),
  "…with working offense deep links");
ok(/useEffect\(\(\) => \{ setSelected\(new Set\(\)\); \}, \[casePage/.test(casesPage),
  "…and the bulk-action selection clears on page/filter change (no off-screen victims)");
ok(/<LinkedCaseButton offense=\{offense\}(?: actionRef=\{linkedCaseAction\})? \/>/.test(offenseDetail) && /button-create-case-from-offense/.test(offenseDetail),
  "the offense page has the Case / Create Case control — the one-click path from a fired offense to its case");

console.log("\n=== hardening from the adversarial review of this feature ===");
ok(/PROTECTED_CONTEXT_KEYS = new Set\(\[[^\]]*"caseId"/.test(engine),
  "caseId is a protected context key — a set_variable/storeAs step cannot redirect the engine-only timeline record to an arbitrary case");
{
  const indexTs = read("server/index.ts");
  ok(/ALTER TABLE soar_playbook_executions ADD COLUMN IF NOT EXISTS case_id VARCHAR/.test(indexTs),
    "boot backfills case_id on existing DBs — a bare-metal upgrade that skips db:push doesn't break every execution insert/read");
}
{
  const createCase = engine.slice(engine.indexOf('case "create_case":'), engine.indexOf('case "rate_limit":'));
  ok(/triggerEntityType === "case"/.test(createCase) && /action: "case_linked"/.test(createCase),
    "create_case on a case-triggered run LINKS that case instead of forking a standalone duplicate per run");
}
ok(/if \(persisted\.length === 0\) \{\s*finalStatus = "cancelled";/.test(engine),
  "a cancel landing during the final step is honored everywhere — stats, timeline record, and return value all say cancelled, never phantom-completed");
ok(/if \(playbooks\.length === 0\) return;/.test(engine),
  "checkPlaybookTriggers exits before case resolution when no playbook can fire (no per-alert SELECT tax on quiet tenants)");
ok(/disposition can only be set on a resolved or closed case/.test(caseRoutes),
  "a disposition is a conclusion — PATCH rejects it on a case that stays open");
ok(/if \(disposition === undefined\) updates\.disposition = null;/.test(caseRoutes),
  "…and reopening clears it along with closedAt/closedBy");
ok(/Array\.isArray\(rawLog\) \? rawLog/.test(caseDetail) && /Array\.isArray\(rawLog\?\.steps\)/.test(caseDetail),
  "the step drill-down tolerates both executionLog shapes (engine array, seeded/legacy object) instead of crashing the page");
ok(/if \(linkedLoading && !existing\)/.test(offenseDetail),
  "Create Case is not offered while the linked-case lookup is in flight (no duplicate-case window)");
ok(/closedTime > new Date\(deadline\)\.getTime\(\)/.test(casesPage) && /missed/.test(casesPage),
  "a case resolved AFTER its deadline reads \"missed\", not \"met\" — settled rows report the historical truth");
ok(/\(v === "resolved" \|\| v === "closed"\) && queueTab !== "all"/.test(casesPage),
  "picking a settled status jumps off the active-scoped tabs so the filter can actually match");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
