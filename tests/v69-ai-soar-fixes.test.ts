/**
 * The three V69 external-validation defects, pinned.
 *
 * An independent first-user validation of 2.1132.0 (V69) confirmed the core
 * SIEM pipeline end-to-end and found three AI-layer defects, each reproduced
 * live against a real model relay:
 *
 *  V69-AI-001 (High)  — POST /api/offenses/:id/ai-summary answered a
 *      confirmed high-severity brute-force offense with "Analysis completed —
 *      no specific threats identified in this context." at confidence 0.9.
 *      The route prompts for markdown PROSE but parses the response with the
 *      STRUCTURED-threat extractor; an empty parse (a parsing gap) was
 *      presented as an absence of threats.
 *
 *  V69-SOAR-001 (High) — an AI-generated, saved, enabled playbook's
 *      query_logs expression (`sourceIp: X AND (message: "Failed password"
 *      OR …)`) was handed to the log store as ONE literal substring, matched
 *      zero of six stored SSH failures, and sent the run down the low-volume
 *      branch with a medium-priority ticket for a high-volume attack.
 *
 *  V69-AI-002 (Medium) — the model health test returned green on any
 *      HTTP-200, including an empty assistant completion (a 10-token budget a
 *      reasoning model can consume without emitting visible text).
 *
 * Run: npx tsx tests/v69-ai-soar-fixes.test.ts   (no DB needed)
 */
// A PLACEHOLDER, not a database. server/lib/soarLogQuery reaches server/db,
// which throws at IMPORT time when DATABASE_URL is unset, and this gate runs in
// the DB-free `typecheck-and-tests` lane. Nothing here opens a connection.
// Same placeholder, same reason, as tests/verdict-fidelity.test.ts.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts): the code this file pins
// moved into a split module and a read of routes.ts alone could not see it.
import { readRouteSource } from "./_route-source";
// BOTH server modules are imported dynamically. ESM hoists every static import
// above the assignment above, so one static server import is enough to reach
// server/db before DATABASE_URL is set — which is exactly how this stayed broken
// while the placeholder line looked like it should have fixed it.
const { compileSoarLogQuery } = await import("../server/lib/soarLogQuery");
const { extractAssistantText } = await import("../server/aiService");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ── V69-SOAR-001: the query grammar is executable, end to end ───────────────

// The validation run's own telemetry shape: six SSH failures from one source.
const sshFailure = (port: number) => ({
  id: `log-${port}`, source: "linux-auth-gateway", hostname: "linux-auth-gateway",
  level: "warn", category: "authentication", sourceIp: "203.0.113.10",
  message: `Failed password for invalid user admin from 203.0.113.10 port ${port} ssh2`,
});
const LOGS = [
  ...[54822, 54823, 54824, 54825, 54826, 54827].map(sshFailure),
  { id: "log-x1", source: "web-edge-proxy", level: "warn", category: "web-access", sourceIp: "203.0.113.10",
    message: '203.0.113.10 - - "GET /admin HTTP/1.1" 401' },
  { id: "log-x2", source: "windows-domain-controller", level: "warn", category: "windows-security", sourceIp: "198.51.100.25",
    message: "An account failed to log on. EventID=4625 AccountName=svc_backup" },
];

console.log("\n=== V69-SOAR-001: the exact evidence query now matches the evidence ===");
{
  // The generated expression from the defect report, template already resolved.
  const q = compileSoarLogQuery('sourceIp: 203.0.113.10 AND (message: "Failed password" OR message: "authentication failure")');
  ok(q.structured && q.errors.length === 0, "the generated field/Boolean expression compiles with no errors");
  const matches = LOGS.filter((l) => q.matches(l));
  ok(matches.length === 6, `it matches exactly the six SSH failures (got ${matches.length}) — the report's regression floor is matchCount >= 6`);
  ok(!matches.some((m) => m.id === "log-x1"), "…and not the same-IP web-proxy line (message term excludes it)");
  ok(q.seedTerm === "203.0.113.10", "the candidate seed is the IP literal (most selective)");
}

console.log("\n=== V69-SOAR-001: grammar semantics ===");
{
  const or = compileSoarLogQuery('message: "Failed password" OR message: "EventID=4625"');
  ok(LOGS.filter((l) => or.matches(l)).length === 7, "OR unions branches (6 ssh + 1 windows)");
  ok(or.seedTerms.length === 2, "…and each top-level OR branch contributes its own candidate seed");
  const and = compileSoarLogQuery("sourceIp: 198.51.100.25 AND category: windows-security");
  ok(LOGS.filter((l) => and.matches(l)).length === 1, "AND intersects field terms");
  const snake = compileSoarLogQuery("source_ip: 198.51.100.25");
  ok(LOGS.filter((l) => snake.matches(l)).length === 1, "snake_case field aliases resolve (source_ip → sourceIp)");
  const bare = compileSoarLogQuery('"Failed password" AND sourceIp: 203.0.113.10');
  ok(LOGS.filter((l) => bare.matches(l)).length === 6, "a bare quoted phrase tests the message/entity fields");
  const plain = compileSoarLogQuery("203.0.113.10");
  ok(plain.structured === false, "a plain term is NOT structured — the engine keeps the original store-side substring search for it");
  const unbalanced = compileSoarLogQuery('(message: "a" OR message: "b"');
  ok(unbalanced.errors.length > 0, "unbalanced parentheses are reported as errors");
  const unknown = compileSoarLogQuery("foobarfield: x AND message: y");
  ok(unknown.errors.some((e) => e.includes("unknown field")), "an unknown field name is reported, not silently degraded");
  const empty = compileSoarLogQuery("");
  ok(empty.errors.length > 0, "an empty query is an error, never a match-everything");
}

console.log("\n=== V69-SOAR-001: engine and generator share the contract ===");
{
  const eng = readFileSync(join(ROOT, "server", "soarEngine.ts"), "utf8");
  ok(/case "query_logs":[\s\S]{0,1800}compileSoarLogQuery\(/.test(eng),
    "soarEngine query_logs compiles the query through the shared contract");
  ok(eng.includes("structured query matched 0 of"),
    "zero matches over a non-empty candidate set carries the execution-time warning the run log shows");
  const gen = readFileSync(join(ROOT, "server", "soarPlaybookGenerator.ts"), "utf8");
  ok(/query_logs[\s\S]{0,1400}sourceIp: \{\{triggerData\.sourceIp\}\} AND/.test(gen),
    "the generator's action catalog documents the executable grammar (field expression example included)");
  ok(/actionType === "query_logs"[\s\S]{0,700}compileSoarLogQuery\(/.test(gen),
    "generation-time validation compiles each query_logs step with the same compiler the engine runs");
}

// ── V69-AI-001: a parsing gap is never presented as an absence of threats ───

console.log("\n=== V69-AI-001: the benign false-negative path is gone ===");
{
  const routes = readRouteSource();
  ok(!routes.includes("no specific threats identified"),
    "the fixed 'no specific threats identified' reassurance no longer exists anywhere in routes.ts");
  const m = /aiRecordUsage\(tenantId, aiEstimateTokens\(aiPrompt\)[\s\S]{0,2500}?generateOffenseTemplate\(offense, summaryType\)/.exec(routes);
  ok(!!m, "the offense-summary model path still ends in the deterministic template as its last resort");
  ok(!!m && /selectOffenseSummary\(\{/.test(m[0]) && /threats: result\.threats/.test(m[0]) && /rawContent: result\.rawContent/.test(m[0]),
    "…and hands both the parsed threats and the model's own prose (rawContent) to the selection");

  // The ordering itself moved to server/offenseSummarySelection.ts. This pin
  // followed it rather than being deleted — but note what happened here: this
  // assertion, and two others in other files, all went red when the code moved
  // and NOTHING about the behaviour changed. Three source pins covering one
  // branch, none of which had ever executed it. The behaviour is now driven for
  // real by tests/v78-offense-summary-selection.test.ts, which is the regression
  // the v78 external validation asked for.
  const sel = readFileSync(join(ROOT, "server", "offenseSummarySelection.ts"), "utf8");
  const threatsAt = sel.indexOf("if (threats.length > 0)");
  const proseAt = sel.indexOf("if (usable.ok)");
  const templateAt = sel.indexOf("opts.template()");
  ok(threatsAt > 0 && proseAt > threatsAt && templateAt > proseAt,
    "the selection prefers parsed threats, then usable prose, then the deterministic template — in that order");
  const ai = readFileSync(join(ROOT, "server", "aiService.ts"), "utf8");
  // Four provider branches return parsed threats (Anthropic, Google, OpenAI,
  // local/OpenAI-compatible); each must also carry the verbatim model text.
  // The rule-based fallback (isRuleBased: true) never called a model and
  // legitimately has no rawContent.
  const rawCarried = (ai.match(/rawContent: \w+/g) ?? []).length;
  ok(rawCarried >= 4,
    `every model-call success return in callAIForAnalysis carries rawContent (found ${rawCarried}, need 4)`);
  ok((ai.match(/parseThreatsFromContent\(/g) ?? []).length - 1 === rawCarried,
    "…one rawContent per parse site (nothing parses model text without also preserving it; -1 for the parser's definition)");
}

// ── V69-AI-002: transport success is not model health ───────────────────────

console.log("\n=== V69-AI-002: the strict extractor sees through empty completions ===");
{
  ok(extractAssistantText({ choices: [{ message: { content: "OK" } }] }) === "OK", "OpenAI chat shape extracts");
  ok(extractAssistantText({ choices: [{ text: "OK" }] }) === "OK", "completions shape extracts");
  ok(extractAssistantText({ message: { content: "OK" } }) === "OK", "Ollama native /api/chat shape extracts");
  ok(extractAssistantText({ content: [{ type: "text", text: "OK" }] }) === "OK", "Anthropic content-array shape extracts");
  ok(extractAssistantText({ candidates: [{ content: { parts: [{ text: "OK" }] } }] }) === "OK", "Gemini shape extracts");
  ok(extractAssistantText({ choices: [{ message: { content: "" } }], usage: { total_tokens: 10 } }) === "",
    "an EMPTY completion extracts as empty — the exact V69 evidence shape");
  ok(extractAssistantText({ id: "x", object: "chat.completion", usage: {} }) === "",
    "an HTTP-200 body with no assistant text is empty — no JSON.stringify fallback to fake content");
}

console.log("\n=== V69-AI-002: the health check requires content, with a budget that allows it ===");
{
  const routes = readRouteSource();
  const start = routes.indexOf("async function testAiModel");
  // The FUNCTION, not a fixed byte count. This used to slice 12,000 characters;
  // testAiModel grew to 14,294 and the string pinned below landed 6 characters
  // past the end of the window, so the gate went red while the ordering it
  // guards was still correct. A window that the code can outgrow makes a gate
  // fail on size rather than on behaviour — and the next person's instinct is to
  // widen the number, which just resets the timer.
  const body = ((): string => {
    if (start < 0) return "";
    const open = routes.indexOf("{", start);
    if (open < 0) return "";
    let depth = 0;
    for (let i = open; i < routes.length; i++) {
      if (routes[i] === "{") depth++;
      else if (routes[i] === "}" && --depth === 0) return routes.slice(start, i + 1);
    }
    return routes.slice(start);
  })();
  ok(start >= 0 && /extractAssistantText\(data\)/.test(body),
    "testAiModel normalizes the provider response through the strict extractor");
  const gate = body.indexOf("extractAssistantText(data)");
  const green = body.indexOf('message: "Model endpoint is responding correctly"');
  ok(gate >= 0 && green >= 0 && gate < green,
    "…and the emptiness check happens BEFORE the green result");
  ok(/degraded: true/.test(body), "an empty completion returns a distinct degraded result, not green");
  ok(!/max_tokens: 10[,\s]/.test(body) && !/num_predict: 10[,\s]/.test(body) && !/maxOutputTokens: 10[,\s]/.test(body),
    "no provider branch keeps the 10-token test budget a reasoning model can consume invisibly");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
