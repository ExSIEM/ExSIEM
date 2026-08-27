/**
 * The case page's triage contract.
 *
 * Measured baseline, in a real browser against a seeded impossible-travel case:
 * the case page asked the server for exactly FOUR things — the case, dashboard
 * stats, the playbook list and assignable users. It never fetched the offense's
 * artifacts, any enrichment, or any context, even though the server already
 * serves all of them. Nothing in the case body linked anywhere. There was no way
 * to ask anyone outside the SOC a question, so the fact a disposition most often
 * turns on ("is this user meant to be in Japan?") was gathered in an inbox and
 * the case closed with its reasoning off the record.
 *
 * What this pins:
 *  • the page still ASKS for the evidence (the root cause was a starved page);
 *  • containment is offered only where an effector exists, and a failure is
 *    reported as a failure — this product's containment path refuses to claim an
 *    action it did not take, and the UI must not undo that;
 *  • a request for information never LOOKS sent when nothing carried it;
 *  • the request routes are tenant-safe and single-answer;
 *  • "time to first action" counts a HUMAN acting, not the case's own birth
 *    record — the flattering mistake;
 *  • the info-requests query sits above the page's early returns. Placing it
 *    below made it a conditional hook, React rejected it, and the entire case
 *    body stopped rendering. That failure is invisible to tsc and to every
 *    source-level assertion that does not specifically look for it.
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { humanDuration } from "../client/src/components/CaseMetricsStrip";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const page = read("client/src/pages/case-detail.tsx");
const invest = read("client/src/components/CaseInvestigationPanel.tsx");
const rfi = read("client/src/components/CaseInfoRequestPanel.tsx");
const metrics = read("client/src/components/CaseMetricsStrip.tsx");
const routes = read("server/caseRoutes.ts");

console.log("\n=== the case page asks for the evidence it needs ===");
ok(/CaseInvestigationPanel/.test(page), "the investigation panel is mounted on the case");
ok(/offense-artifacts\?offenseId=/.test(invest), "…and it fetches the offense's artifacts");
ok(/\/api\/ioc\/enrich\//.test(invest), "…and can enrich an indicator without leaving the page");
ok(/\/api\/soar\/execute/.test(invest), "…and can dispatch containment from the case");
ok(/CaseInfoRequestPanel/.test(page) && /info-requests/.test(rfi), "questions outside the SOC are asked from the case");
ok(/CaseMetricsStrip/.test(page), "the handling metrics are on the case");

console.log("\n=== containment is offered only where an effector exists ===");
{
  // block_ip / isolate_host / disable_user are the only verbs /api/soar/execute
  // dispatches for real; everything else fails closed server-side. A "Block"
  // button beside a file hash would be a control that cannot work.
  const fn = /function containmentFor\(artifactType: string\)[\s\S]*?\n}/.exec(invest)?.[0] ?? "";
  ok(fn.length > 0, "the artifact→containment mapping is a single reviewable function");
  ok(/case "ip_address":/.test(fn) && /block_ip/.test(fn) && /isolate_host/.test(fn), "an IP offers block and isolate");
  ok(/case "user_account":/.test(fn) && /disable_user/.test(fn), "a user account offers disable");
  ok(/default:\s*\n\s*return \[\];/.test(fn), "every other artifact type offers NO containment button");
  for (const t of ["file_hash", "domain", "url", "email", "registry_key"]) {
    ok(!new RegExp(`case "${t}":`).test(fn), `no containment is offered for ${t} (nothing can carry it out)`);
  }
}

console.log("\n=== a containment that did not happen is reported as a failure ===");
ok(/res\?\.status === "success"/.test(invest), "the UI reads the server's own status rather than assuming success");
ok(/variant: ok \? undefined : "destructive"/.test(invest), "…and a non-success is surfaced destructively, not as a green tick");
ok(/confirm\(`\$\{label\}: \$\{a\.value\}/.test(invest), "containment confirms before dispatching a real action");

console.log("\n=== a question is never shown as sent when nothing carried it ===");
ok(/deliveredVia: string \| null = null/.test(routes), "delivery starts as 'nothing carried it' and must be proven otherwise");
ok(/No notification integration is configured for this tenant/.test(routes),
  "…and an unconfigured tenant is told so plainly, on the record");
ok(/const ok = \(results \?\? \[\]\)\.filter\(\(r: any\) => r\?\.success\)/.test(routes),
  "only a SUCCESSFUL integration result counts as delivered");
ok(/not delivered by ExSIEM — send it yourself/.test(rfi), "the UI says so too, on the pending request");
ok(/row\.deliveredVia \? "Question sent" : "Question recorded — not delivered"/.test(rfi),
  "…and the confirmation toast does not claim a send that did not happen");

console.log("\n=== the request routes are tenant-safe and answer exactly once ===");
for (const r of ["get(\"/api/cases/:id/info-requests\"", "post(\"/api/cases/:id/info-requests\"", "info-requests/:requestId/answer"]) {
  ok(routes.includes(r), `route present: ${r}`);
}
{
  const answerRoute = /info-requests\/:requestId\/answer[\s\S]*?^  \}\);/m.exec(routes)?.[0] ?? "";
  ok(/getCaseWithAccessCheck\(req, res, id\)/.test(answerRoute),
    "the answer route authorizes the case through the shared access check");
  ok(/eq\(caseInfoRequests\.status, "pending"\)/.test(answerRoute),
    "…and only a PENDING request can be answered, so an answer cannot be overwritten");
  ok(/eq\(caseInfoRequests\.tenantId, tenantId\)/.test(answerRoute),
    "…and the update is tenant-scoped");
}
ok(/requireAnalyst/.test(routes.slice(routes.indexOf('post("/api/cases/:id/info-requests"'), routes.indexOf('post("/api/cases/:id/info-requests"') + 200)),
  "asking requires at least analyst — a viewer cannot mail the workforce");

console.log("\n=== an 'asked the manager' timeline entry cannot be forged by hand ===");
{
  const allow = /const VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*\]\)/.exec(routes)?.[0] ?? "";
  ok(allow.length > 0, "the analyst-facing activity allowlist exists");
  ok(!/info_request/.test(allow), "…and it does NOT accept info_request (only the request routes write those)");
  ok(!/playbook_run/.test(allow) && !/ai_summary/.test(allow), "…same as playbook_run and ai_summary");
  ok(/"info_request"/.test(routes), "the timeline enum does carry info_request");
}

console.log("\n=== 'time to first action' means a human acted ===");
{
  const engineSet = /const ENGINE_TYPES = new Set\(\[[^\]]*\]\)/.exec(metrics)?.[0] ?? "";
  ok(/linked_offense/.test(engineSet), "the case's own birth record does not count as an analyst acting");
  ok(/playbook_run/.test(engineSet) && /ai_summary/.test(engineSet) && /sla_breach/.test(engineSet),
    "…nor do engine-written rows");
  ok(/\.sort\(\(x, y\) => new Date\(x\.createdAt!\)\.getTime\(\) - new Date\(y\.createdAt!\)\.getTime\(\)\)/.test(metrics),
    "activities are ordered oldest-first, so 'first' is first however the API returned them");
  ok(/not acted on yet/.test(metrics) && /no containment run/.test(metrics),
    "an absent measurement states the absence rather than showing a zero");
}

console.log("\n=== durations read the way a human reads them ===");
ok(humanDuration(null) === "—", "no measurement renders an em dash, never '0m'");
ok(humanDuration(0) === "0m", "zero minutes is a real measurement and renders as one");
ok(humanDuration(45) === "45m", "45m");
ok(humanDuration(60) === "1h", "exactly an hour has no stray '0m'");
ok(humanDuration(96) === "1h 36m", "96m → 1h 36m");
ok(humanDuration(1440) === "1d", "a day has no stray '0h'");
ok(humanDuration(1500) === "1d 1h", "1500m → 1d 1h");

console.log("\n=== the info-requests hook sits above the page's early returns ===");
{
  // The bug this pins: placed below `if (isLoading) return …` it became a
  // CONDITIONAL hook, React threw, and the whole case body vanished — artifacts,
  // panels and all — with tsc perfectly happy.
  const hookAt = page.indexOf("/info-requests`],");
  const firstEarlyReturn = page.search(/\n  if \(isLoading\) \{/);
  ok(hookAt > 0 && firstEarlyReturn > 0, "both the hook and the loading guard are present");
  ok(hookAt < firstEarlyReturn,
    "the info-requests query is declared BEFORE the first early return (React hooks may not be conditional)");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
