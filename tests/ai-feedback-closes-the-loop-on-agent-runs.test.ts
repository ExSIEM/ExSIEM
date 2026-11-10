/** ExSIEM — release regression test. */
/**
 * Analyst feedback closes the loop on agent runs and AI playbook steps.
 *
 * WHAT IT PINS. ai_feedback_events rated one inference event — one model call.
 * An agent run is many calls and a playbook's ai_triage verdict is what the
 * analyst actually judges, so a rating now has a SUBJECT: `agent_run` by runId,
 * or `ai_triage` / `ai_investigate` by "<executionId>:<stepIndex>". This drives
 * the real service against a live database: a rating by subject is stored and
 * read back, another tenant's rating of the same subject id is invisible, the
 * per-kind agreement stats count what was said, and a rating with neither an
 * inference event nor a subject — or with a subject type nobody defined — is
 * refused. Then the surfaces, by source: the schema and its SQL migration agree,
 * the harness route accepts and serves subjects, the SOAR executions tab offers
 * "Review AI steps" with Right / Partly / Wrong, and the README says so.
 *
 * Shown to fail: with the tenant filter dropped from getFeedbackForSubjects the
 * isolation check goes red (tenant B's row appears in tenant A's answer); with
 * the subject columns removed from the insert, the round trip goes red.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/ai-feedback-closes-the-loop-on-agent-runs.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const code = (p: string) => stripComments(read(p));

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); } }

console.log("\n=== 1. the surfaces, by source ===");
{
  const schema = code("shared/schema.ts");
  const feedbackTable = schema.slice(schema.indexOf('pgTable("ai_feedback_events"'), schema.indexOf('pgTable("ai_health_events"'));
  ok(/subjectType: varchar\("subject_type", \{ length: 40 \}\)/.test(feedbackTable) && /subjectId: varchar\("subject_id"\)/.test(feedbackTable),
    "ai_feedback_events carries subject_type and subject_id");
  const migration = read("migrations/0043_ai_feedback_subject.sql");
  ok(/ADD COLUMN IF NOT EXISTS subject_type VARCHAR\(40\)/.test(migration) && /ADD COLUMN IF NOT EXISTS subject_id VARCHAR/.test(migration),
    "migrations/0043 adds the same two columns, re-runnably, for a database that reaches it without a push");
  const service = code("server/aiFeedbackService.ts");
  ok(/AI_FEEDBACK_SUBJECT_TYPES = \["agent_run", "ai_triage", "ai_investigate"\]/.test(service), "the three subject types are the agent run and the two deciding playbook steps");
  ok(/feedback needs an inference event or a subject/.test(service), "a rating about nothing is refused by the service");
  const routes = code("server/aiHarnessRoutes.ts");
  ok(/subjectType,\s*subjectId,\s*\} = req\.body \?\? \{\}/.test(routes) && /inferenceEventId: inferenceEventId \|\| null/.test(routes),
    "POST /api/ai/harness/feedback accepts subjectType + subjectId and no longer demands an inferenceEventId");
  ok(/router\.get\("\/feedback\/by-subject", \.\.\.mw/.test(routes) && /getFeedbackForSubjects\(req\.tenantId/.test(routes),
    "GET /api/ai/harness/feedback/by-subject answers for the caller's tenant only");
  ok(/getFeedbackSubjectStats\(req\.tenantId\)/.test(routes) && /bySubjectType/.test(routes), "the stats route reports agreement per kind of decision");
  const page = code("client/src/pages/soar-playbooks.tsx");
  ok(/function AiStepReviewButton\(\{ executionId \}/.test(page) && /<AiStepReviewButton executionId=\{execution\.id\} \/>/.test(page),
    "the executions tab renders the review control for a finished run");
  ok(/kind !== "ai_triage" && kind !== "ai_investigate" && kind !== "ai_agent"/.test(page), "…for exactly the three AI step kinds");
  ok(/subjectType: v\.step\.subjectType, subjectId: v\.step\.subjectId, rating: v\.rating/.test(page) && /"\/api\/ai\/harness\/feedback", "POST"/.test(page),
    "…posting the rating against the step's subject");
  ok(/kind === "ai_agent" \? "agent_run" : kind/.test(page) && /typeof runId === "string" && runId \? runId : `\$\{executionId\}:\$\{index\}`/.test(page),
    "an ai_agent step is rated by its runId — the same subject an API or MCP caller rates");
  ok(/rate-correct-\$\{s\.index\}/.test(page) && /rate-partial-\$\{s\.index\}/.test(page) && /rate-incorrect-\$\{s\.index\}/.test(page), "Right, Partly and Wrong are each a button");
  ok(/feedback\/by-subject\?type=\$\{type\}&id=/.test(page) && /Rated \{RATING_LABEL\[latest\.rating\]/.test(page), "…and what was already said is read back and shown");
  const readme = (read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"));
  ok(/### Telling the AI it was wrong/.test(readme) && /\*\*Review AI steps\*\*/.test(readme) && /subjectType/.test(readme), "README explains the review control and the subject fields");
  ok(/\| `GET` \| `\/api\/ai\/harness\/feedback\/by-subject` \|/.test(readme), "…and the API table lists the by-subject route");
}

async function live() {
  if (!requireLiveDb("the feedback round trip")) return;
  const { submitFeedback, getFeedbackForSubjects, getFeedbackSubjectStats } = await import("../server/aiFeedbackService");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenantA = randomUUID(), tenantB = randomUUID();
  const execution = randomUUID(), runId = randomUUID();
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `fb-A-${S}`, `a-${S}@example.test`, tenantB, `fb-B-${S}`, `b-${S}@example.test`]);

    console.log("\n=== 2. a rating by subject is stored and read back ===");
    const triage = await submitFeedback({ tenantId: tenantA, analystId: "analyst-1", rating: "correct", subjectType: "ai_triage", subjectId: `${execution}:0`, notes: "spot on" });
    ok(triage.id && triage.subjectType === "ai_triage" && triage.subjectId === `${execution}:0` && triage.inferenceEventId === null,
      "an ai_triage step's verdict is rated with no inference event");
    const run = await submitFeedback({ tenantId: tenantA, analystId: "analyst-2", rating: "incorrect", subjectType: "agent_run", subjectId: runId, notes: "missed the lateral move" });
    ok(run.subjectType === "agent_run" && run.subjectId === runId && run.rating === "incorrect", "an agent run is rated by its runId");
    const partial = await submitFeedback({ tenantId: tenantA, analystId: "analyst-1", rating: "partial", subjectType: "ai_investigate", subjectId: `${execution}:2` });
    ok(partial.rating === "partial", "an investigation can be partly right");
    const back = await getFeedbackForSubjects(tenantA, [
      { type: "ai_triage", id: `${execution}:0` }, { type: "agent_run", id: runId }, { type: "ai_investigate", id: `${execution}:2` },
    ]);
    ok(back.length === 3 && back.every((r) => r.tenantId === tenantA), `the three ratings come back for the tenant (got ${back.length})`);
    ok(back.find((r) => r.subjectId === runId)?.notes === "missed the lateral move", "…with their notes");

    console.log("\n=== 3. another tenant's rating of the same subject id is invisible ===");
    await submitFeedback({ tenantId: tenantB, analystId: "analyst-B", rating: "correct", subjectType: "agent_run", subjectId: runId });
    const aSees = await getFeedbackForSubjects(tenantA, [{ type: "agent_run", id: runId }]);
    ok(aSees.length === 1 && aSees[0].tenantId === tenantA && aSees[0].rating === "incorrect", "tenant A sees only its own rating of that run");
    const bSees = await getFeedbackForSubjects(tenantB, [{ type: "agent_run", id: runId }]);
    ok(bSees.length === 1 && bSees[0].tenantId === tenantB, "tenant B sees only its own");

    console.log("\n=== 4. agreement per kind of decision ===");
    const stats = await getFeedbackSubjectStats(tenantA);
    ok(stats.ai_triage?.total === 1 && stats.ai_triage?.correct === 1 && stats.ai_triage?.agreementRate === 100, `ai_triage: 1 rated, 100% agreement (got ${JSON.stringify(stats.ai_triage)})`);
    ok(stats.agent_run?.total === 1 && stats.agent_run?.incorrect === 1 && stats.agent_run?.agreementRate === 0, `agent_run: 1 rated, 0% agreement (got ${JSON.stringify(stats.agent_run)})`);
    ok(stats.ai_investigate?.partial === 1, "ai_investigate: the partial counted");
    const statsB = await getFeedbackSubjectStats(tenantB);
    ok(statsB.agent_run?.total === 1 && statsB.ai_triage === undefined, "tenant B's stats are tenant B's");

    console.log("\n=== 5. what is refused ===");
    let refused = "";
    try { await submitFeedback({ tenantId: tenantA, analystId: "x", rating: "correct" }); } catch (e: any) { refused = e?.message ?? String(e); }
    ok(/inference event or a subject/.test(refused), "a rating about nothing is refused");
    refused = "";
    try { await submitFeedback({ tenantId: tenantA, analystId: "x", rating: "correct", subjectType: "vibes" as any, subjectId: "1" }); } catch (e: any) { refused = e?.message ?? String(e); }
    ok(/unknown feedback subject type: vibes/.test(refused), "an undefined subject type is refused");
    const none = await getFeedbackForSubjects(tenantA, [{ type: "vibes", id: runId }]);
    ok(none.length === 0, "…and asked about, answers nothing");
    const { rows } = await pool.query(`SELECT count(*)::int AS n FROM ai_feedback_events WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    ok(rows[0].n === 4, `exactly the four accepted ratings are on disk (got ${rows[0].n})`);
  } finally {
    // generateRecommendations runs after each submit without being awaited; give it a beat before the rows go.
    await new Promise((r) => setTimeout(r, 300));
    await pool.query(`DELETE FROM ai_feedback_events WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]).catch(() => {});
    await pool.query(`DELETE FROM ai_improvement_recommendations WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]).catch(() => {});
    await pool.end();
  }
}

live().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of fails) console.log(`  - ${f}`); }
  process.exit(failed ? 1 : 0);
}).catch((e) => { console.error(e); process.exit(1); });
