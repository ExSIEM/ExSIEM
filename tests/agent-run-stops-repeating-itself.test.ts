/** ExSIEM — release regression test. */
/**
 * A small model can run one query and then ask for the same query again and
 * again until the step cap. Live run 44965717106 (qwen2.5:1.5b) did exactly
 * that: one real call, three repeats, "limit_reached", and no summary of a
 * result it had held since step 1.
 *
 * The runtime now notices the second repeat in a row, stops spending steps on
 * it and asks for the finish; and when a wrap-up is answered with something
 * that is not a finish, it asks once more before giving up. This scripts those
 * conversations and holds what each one must end as.
 */
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.SESSION_SECRET ||= "gate-only-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ||= "gate-only-fedcba9876543210fedcba9876543210";
const rt = await import("../server/aiAgentRuntime");

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const Q = JSON.stringify({ thought: "search", tool: "query_logs", params: { keyword: "ssh" } });
const E = JSON.stringify({ thought: "enrich", tool: "enrich_ip", params: { ip: "203.0.113.9" } });
const FIN = JSON.stringify({ thought: "done", finish: { summary: "No ssh events in the window.", verdict: "n/a", findings: [], recommended_actions: [], data: {} } });

function scripted(script: string[]) {
  const chats: any[] = []; const ran: string[] = [];
  const deps: Partial<import("../server/aiAgentRuntime").AgentRuntimeDeps> = {
    chat: async (messages: any) => { chats.push(JSON.parse(JSON.stringify(messages))); const next = script.shift(); return next === undefined ? null : { content: next, modelUsed: "scripted" }; },
    catalog: () => [
      { name: "query_logs", description: "Search logs", parameters: "keyword?: string", sideEffect: false },
      { name: "enrich_ip", description: "Enrich an IP", parameters: "ip: string", sideEffect: false },
    ],
    authorize: () => ({ allowed: true }),
    runReadOnly: async (name, params) => { ran.push(name); return { actionName: name, success: true, summary: `${name}: 0 results`, data: { params }, duration: 1 }; },
    runSideEffect: async (name) => { ran.push(name); return { actionName: name, success: true, summary: "done", data: {}, duration: 1 }; },
    identity: async () => null,
    recordProvenance: async () => {}, audit: async () => {},
    estimateTokens: (t: string) => Math.ceil(t.length / 4), now: () => 1_000_000,
  };
  return { deps, chats, ran, left: script };
}
const tenant = { tenantId: "tenant-1", userId: "user-1", role: "analyst", source: "api" as const };
const outcomes = (o: any) => o.steps.map((s: any) => `${s.tool}:${s.outcome}`).join(", ");
const lastUser = (msgs: any[]) => String([...msgs].reverse().find((m) => m.role === "user")?.content ?? "");

console.log("=== 1. the live run: one query, then the same query again and again ===");
{
  const s = scripted([Q, Q, Q, FIN]);
  const out = await rt.runAgentTask({ goal: "Any ssh activity?", limits: { maxSteps: 4 } }, tenant, s.deps);
  ok(s.ran.length === 1, `the query really ran once (${s.ran.length})`);
  ok(outcomes(out) === "query_logs:ran, query_logs:repeated, query_logs:repeated", `after the second repeat in a row no more steps are spent on it (${outcomes(out)})`);
  ok(lastUser(s.chats[3]) === rt.AGENT_REPEAT_FINISH, "the model is then told the result is above and to finish, not to call a tool");
  ok(out.status === "completed" && out.result?.summary === "No ssh events in the window.", `it finishes, and the run is completed with its summary (${out.status})`);
  ok(out.stoppedBecause === null, "…with nothing recorded as a stop reason");
}

console.log("\n=== 2. told to finish, it names the tool again — then summarises when the run is closed ===");
{
  const s = scripted([Q, Q, Q, Q, FIN]);
  const out = await rt.runAgentTask({ goal: "Any ssh activity?", limits: { maxSteps: 8 } }, tenant, s.deps);
  ok(s.ran.length === 1 && out.steps.length === 3, `the fourth request is not run and not counted as a step (${out.steps.length} steps, ${s.ran.length} real call)`);
  ok(lastUser(s.chats[4]) === rt.AGENT_WRAP_UP, "the run is closed with the wrap-up");
  ok(out.status === "completed" && !!out.result, `the summary it then gives is kept (${out.status})`);
}

console.log("\n=== 3. it never finishes ===");
{
  const s = scripted([Q, Q, Q, Q, Q, Q, Q, Q]);
  const out = await rt.runAgentTask({ goal: "Any ssh activity?", limits: { maxSteps: 8 } }, tenant, s.deps);
  ok(out.status === "failed" && out.result === null, `the run is failed, with no invented summary (${out.status})`);
  ok(/kept asking for the same call \(query_logs\) and did not finish when told to/.test(out.stoppedBecause ?? ""), `it says why (${out.stoppedBecause})`);
  ok(/asked twice to summarise, it answered with another tool call \(query_logs\) and then another tool call \(query_logs\)/.test(out.stoppedBecause ?? ""), "…including what it answered when asked to summarise");
  ok(s.chats.length === 6 && s.left.length === 2, `the model is called 6 times and no more — three turns, the refusal, two asks to summarise (${s.chats.length})`);
  ok(s.ran.length === 1 && out.steps.length === 3, "and still one real call, three steps");
}

console.log("\n=== 4. a real limit: the wrap-up is answered with a tool call, then with the finish ===");
{
  const s = scripted([Q, E, Q, FIN]);
  const out = await rt.runAgentTask({ goal: "Any ssh activity?", limits: { maxSteps: 2 } }, tenant, s.deps);
  ok(out.status === "limit_reached" && /step limit \(2 tool calls\)/.test(out.stoppedBecause ?? ""), `the run is limit_reached (${out.status}: ${out.stoppedBecause})`);
  ok(out.result?.summary === "No ssh events in the window.", "the second ask gets the summary, and it is kept");
  ok(/only a finish object is accepted now/.test(lastUser(s.chats[3])), "…that second ask says a finish is the only thing accepted");
  ok(s.ran.length === 2, "the tool call it answered the wrap-up with was not run");
}
{
  const s = scripted([Q, E, Q, Q]);
  const out = await rt.runAgentTask({ goal: "Any ssh activity?", limits: { maxSteps: 2 } }, tenant, s.deps);
  ok(out.status === "limit_reached" && out.result === null && /asked twice to summarise/.test(out.stoppedBecause ?? ""), `no finish either time: limit_reached, no summary, and the record says it was asked twice (${out.stoppedBecause})`);
}

console.log("\n=== 5. one repeat is not a loop ===");
{
  const s = scripted([Q, Q, E, FIN]);
  const out = await rt.runAgentTask({ goal: "Any ssh activity?", limits: { maxSteps: 8 } }, tenant, s.deps);
  ok(outcomes(out) === "query_logs:ran, query_logs:repeated, enrich_ip:ran" && out.status === "completed", `a single repeat followed by a different call carries on as before (${outcomes(out)})`);
  ok(!s.chats.some((m) => lastUser(m) === rt.AGENT_REPEAT_FINISH), "…and is never told to stop");
}

console.log(`\n=== agent-run-stops-repeating-itself: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
