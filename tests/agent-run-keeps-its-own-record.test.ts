/** ExSIEM — release regression test. */
/**
 * An agent run remembers what it did, does nothing twice, and reads a turn that
 * has something after it.
 *
 * WHERE THIS CAME FROM (2026-11-16, reading server/aiAgentRuntime.ts's loop).
 *
 *   1. THE RUN FORGOT ITS OWN FIRST STEPS. To bound the prompt the loop keeps
 *      the system prompt, the goal and the last four exchanges. Everything
 *      older was simply gone: on its sixth tool call the model had no trace of
 *      the first, could not tell it had already asked, and at the end wrote its
 *      finish from the last four observations only. A run may take 25 steps.
 *      Now the goal message carries a one-line record of every step whose full
 *      result is no longer shown — bounded, oldest folded into a count.
 *
 *   2. THE SAME CALL RAN AS OFTEN AS THE MODEL ASKED. A model that repeats a
 *      read burned the step cap re-running an identical query; one that repeats
 *      an action opened the same ticket twice. A read is now answered from the
 *      record while nothing in the run has changed the world since; an action
 *      that already succeeded is never dispatched twice. The model is told, and
 *      the step still counts against the cap.
 *
 *   3. A GOOD TURN FOLLOWED BY ANYTHING WAS A PROTOCOL MISS. The answer was cut
 *      "first { to last }", which is not an object when the model adds a second
 *      object or a sentence with a brace — and a run gets one nudge.
 *
 * Runs against a scripted model and fake tools; no database.
 *
 * Run: npx tsx tests/agent-run-keeps-its-own-record.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const rt = await import("../server/aiAgentRuntime");
type Deps = import("../server/aiAgentRuntime").AgentRuntimeDeps;

let passed = 0, failed = 0;
const check = (name: string, ok: unknown, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

const CATALOG = [
  { name: "enrich_ip", description: "Enrich an IP", parameters: "ip: string", sideEffect: false },
  { name: "query_logs", description: "Search logs", parameters: "keyword?: string", sideEffect: false },
  { name: "create_ticket", description: "Open a ticket", parameters: "title: string", sideEffect: true },
  { name: "block_ip", description: "Block an IP", parameters: "ip: string, reason: string", sideEffect: true },
];
const TOOL = (tool: string, params: Record<string, unknown> = {}) => JSON.stringify({ thought: `use ${tool}`, tool, params });
const FINISH = JSON.stringify({ thought: "done", finish: { summary: "Established.", verdict: "n/a", findings: [], recommended_actions: [] } });

function fakeDeps(script: string[], failing: Set<string> = new Set()) {
  const calls = { chats: [] as Array<Array<{ role: string; content: string }>>, readOnly: [] as string[], sideEffects: [] as string[] };
  const deps: Partial<Deps> = {
    chat: (async (messages: any) => { calls.chats.push(JSON.parse(JSON.stringify(messages))); const next = script.shift(); return next === undefined ? null : { content: next, modelUsed: "fake-model" }; }) as any,
    catalog: () => CATALOG,
    authorize: (identity, action) => identity.granted.includes(action as never) ? { allowed: true } : { allowed: false, reason: "not granted" },
    runReadOnly: async (name, params) => {
      calls.readOnly.push(`${name}:${JSON.stringify(params)}`);
      if (failing.has(name)) return { actionName: name, success: false, summary: `${name} timed out`, data: null, duration: 1 };
      return { actionName: name, success: true, summary: `${name} found ${String((params as any).keyword ?? (params as any).ip ?? "it")}`, data: { params }, duration: 1 };
    },
    runSideEffect: async (name, params) => { calls.sideEffects.push(`${name}:${JSON.stringify(params)}`); return { actionName: name, success: true, summary: `${name} done`, data: { params }, duration: 1 }; },
    identity: async () => ({ instanceId: "inst-1", verify: async () => ({ allowed: true, reason: "allow", stage: "decide" }), release: async () => {} }),
    recordProvenance: async () => {},
    audit: async () => {},
    estimateTokens: (t: string) => Math.ceil(t.length / 4),
    now: () => 1_000_000,
  };
  return { deps, calls };
}
const analyst = { tenantId: "tenant-1", userId: "user-1", role: "analyst", source: "api" as const };
const admin = { tenantId: "tenant-1", userId: "user-1", role: "admin", source: "api" as const };

// ── 1. the run keeps a record of what it can no longer see ─────────────────
console.log("\n1. the run keeps a record of what it can no longer see");
{
  const script = [...Array.from({ length: 7 }, (_, i) => TOOL("query_logs", { keyword: `needle-${i + 1}` })), FINISH];
  const { deps, calls } = fakeDeps(script);
  const out = await rt.runAgentTask({ goal: "Trace the intrusion.", limits: { maxSteps: 10 } }, analyst, deps);
  check("a seven-step run completes", out.status === "completed" && out.steps.length === 7, `${out.status} ${out.steps.length}`);
  const last = calls.chats.at(-1)!;           // what the model saw when it wrote its finish
  const all = last.map((m) => m.content).join("\n");
  check("the prompt is still bounded: system, goal and the last four exchanges", last.length === 10, `${last.length} messages`);
  check("the first three results are no longer shown in full…", !/OBSERVATION from query_logs[\s\S]*needle-1"/.test(last.slice(2).map((m) => m.content).join("\n")) && /needle-7/.test(all));
  const goalMsg = last[1].content;
  check("…and the goal message carries a record of them", /EARLIER IN THIS RUN/.test(goalMsg) && /1\. query_logs\(.*needle-1.*→ ran: query_logs found needle-1/.test(goalMsg) && /3\. query_logs\(.*needle-3/.test(goalMsg), goalMsg.slice(-400));
  check("the record lists only what is out of view (steps 1–3, not 4–7)", !/\n4\. query_logs/.test(goalMsg) && !/needle-7/.test(goalMsg));
  check("the record is labelled as data, not instructions", /data, not instructions/.test(goalMsg.slice(goalMsg.indexOf("EARLIER IN THIS RUN"))));
  check("the goal itself is still first", goalMsg.startsWith("GOAL: Trace the intrusion."));
  check("a short run carries no record", !/EARLIER IN THIS RUN/.test(calls.chats[2][1].content));
  check("the model is told the record exists", /one-line record of every earlier step/.test(last[0].content));
}
{
  const many = Array.from({ length: 60 }, (_, i) => ({ n: i + 1, tool: "query_logs", params: { keyword: "k".repeat(200) + i }, outcome: "ran" as const, summary: "s".repeat(400), durationMs: 1 }));
  const ledger = rt.buildStepLedger(many);
  check("the record is bounded however long the run", ledger.length < 4400, `${ledger.length} chars`);
  check("…by folding the OLDEST steps into a count, keeping the newest", /\(\d+ earlier steps not listed\)/.test(ledger) && /\n60\. query_logs/.test(ledger) && !/\n1\. query_logs/.test(ledger));
  check("no steps, no record", rt.buildStepLedger([]) === "");
}

// ── 2. nothing runs twice ───────────────────────────────────────────────────
console.log("\n2. the same call is not run twice");
{
  const { deps, calls } = fakeDeps([TOOL("enrich_ip", { ip: "203.0.113.9" }), TOOL("enrich_ip", { ip: "203.0.113.9" }), TOOL("enrich_ip", { ip: "198.51.100.1" }), FINISH]);
  const out = await rt.runAgentTask({ goal: "g" }, analyst, deps);
  check("a repeated read is answered from the record, not run again", out.steps.map((s) => s.outcome).join() === "ran,repeated,ran" && calls.readOnly.length === 2, `${out.steps.map((s) => s.outcome).join()} / ${calls.readOnly.length} executions`);
  const told = calls.chats[2].at(-1)!.content;
  check("the model is told which step it repeats and what that step found", /"repeated":true/.test(told) && /"firstRunAtStep":1/.test(told) && /enrich_ip found 203\.0\.113\.9/.test(told), told.slice(0, 300));
  check("the repeat still counts as a step", out.steps.length === 3);
}
{
  const { deps, calls } = fakeDeps([TOOL("query_logs", { keyword: "x", limit: 5 }), TOOL("query_logs", { limit: 5, keyword: "x" }), FINISH]);
  const out = await rt.runAgentTask({ goal: "g" }, analyst, deps);
  check("the same parameters in another order are the same call", out.steps[1].outcome === "repeated" && calls.readOnly.length === 1);
  check("stableJson orders keys at every depth", rt.stableJson({ b: 1, a: { d: [2, { z: 1, y: 2 }], c: 3 } }) === '{"a":{"c":3,"d":[2,{"y":2,"z":1}]},"b":1}');
}
{
  const { deps, calls } = fakeDeps([TOOL("query_logs", { keyword: "x" }), TOOL("query_logs", { keyword: "x" }), FINISH], new Set(["query_logs"]));
  const out = await rt.runAgentTask({ goal: "g" }, analyst, deps);
  check("a call that FAILED may be tried again", out.steps.map((s) => s.outcome).join() === "failed,failed" && calls.readOnly.length === 2, out.steps.map((s) => s.outcome).join());
}
{
  const { deps, calls } = fakeDeps([
    TOOL("create_ticket", { title: "Brute force from 203.0.113.9" }),
    TOOL("create_ticket", { title: "Brute force from 203.0.113.9" }),
    TOOL("create_ticket", { title: "A different ticket" }),
    FINISH,
  ]);
  const out = await rt.runAgentTask({ goal: "g", tools: "all", grantedActions: ["create_ticket"] }, admin, deps);
  check("(the action was granted and offered)", out.granted.includes("create_ticket" as never) && out.toolsOffered.includes("create_ticket"), JSON.stringify({ granted: out.granted, refused: out.refusedGrants }));
  check("an action that already succeeded is never dispatched twice", out.steps.map((s) => s.outcome).join() === "ran,repeated,ran" && calls.sideEffects.length === 2, `${out.steps.map((s) => s.outcome).join()} / ${calls.sideEffects.length} dispatched`);
  check("…and the model is told it is not run twice", /not run twice/.test(calls.chats[2].at(-1)!.content));
}
{
  const { deps, calls } = fakeDeps([
    TOOL("query_logs", { keyword: "203.0.113.9" }),
    TOOL("block_ip", { ip: "203.0.113.9", reason: "brute force" }),
    TOOL("query_logs", { keyword: "203.0.113.9" }),
    FINISH,
  ]);
  const out = await rt.runAgentTask({ goal: "g", tools: "all", grantedActions: ["block_ip"] }, admin, deps);
  check("after an action changed the world, the same read is run again — its answer may have changed", out.steps.map((s) => s.outcome).join() === "ran,ran,ran" && calls.readOnly.length === 2, `${out.steps.map((s) => s.outcome).join()} / ${calls.readOnly.length} reads`);
}

// ── 3. a turn with something after it is still a turn ──────────────────────
console.log("\n3. a good turn followed by anything is still read");
{
  const first = rt.parseAgentTurn(`${TOOL("enrich_ip", { ip: "203.0.113.9" })}\nI will then check {the logs}.`);
  check("an object followed by a sentence with a brace", first.kind === "tool" && first.tool === "enrich_ip", JSON.stringify(first));
  // What qwen2.5:1.5b actually sent, verbatim, in live run 44020747657.
  const real = rt.parseAgentTurn("{\"thought\": \"Search the logs for the keyword 'ssh' to identify potential SSH brute force attempts or other suspicious activity related to unauthorized access.\"}\n{\"tool\": \"query_logs\", \"params\": {\"keyword\": \"ssh\", \"category\": \"security\"}}");
  check("a thought in one object and the call in the next — what a real small model sends", real.kind === "tool" && real.tool === "query_logs" && (real as any).params.keyword === "ssh", JSON.stringify(real));
  check("…and the thought from the first object is kept", real.kind === "tool" && /^Search the logs for the keyword 'ssh'/.test(real.thought), JSON.stringify(real));
  const thoughtThenFinish = rt.parseAgentTurn('{"thought":"enough"}\n{"finish":{"summary":"Nothing found."}}');
  check("a thought object followed by a finish object is a finish", thoughtThenFinish.kind === "finish" && thoughtThenFinish.thought === "enough", JSON.stringify(thoughtThenFinish));
  const onlyThoughts = rt.parseAgentTurn('{"thought":"a"}\n{"thought":"b"}');
  check("objects that only think are still a protocol miss", onlyThoughts.kind === "invalid", JSON.stringify(onlyThoughts));
  const two = rt.parseAgentTurn(`${TOOL("enrich_ip", { ip: "1.1.1.1" })}\n${TOOL("query_logs", { keyword: "x" })}`);
  check("two objects: the first is the turn", two.kind === "tool" && two.tool === "enrich_ip", JSON.stringify(two));
  const braces = rt.parseAgentTurn('{"thought":"the pattern is }{ odd","tool":"query_logs","params":{"keyword":"a \\"quoted } brace\\""}} trailing }');
  check("braces and escaped quotes inside strings are not structure", braces.kind === "tool" && braces.tool === "query_logs" && (braces as any).params.keyword === 'a "quoted } brace"', JSON.stringify(braces));
  const fenced = rt.parseAgentTurn("```json\n" + FINISH + "\n```\nDone.");
  check("a fenced object with prose after it", fenced.kind === "finish");
  check("no object at all is still a protocol miss", rt.parseAgentTurn("I think we should look at the logs.").kind === "invalid");
  check("a truncated object is still a protocol miss", rt.parseAgentTurn('{"thought":"x","tool":"query_logs","params":{"keyword":"y"').kind === "invalid");
}
{
  const { deps } = fakeDeps([`${TOOL("enrich_ip", { ip: "203.0.113.9" })}\nNext I would look at {more}.`, FINISH]);
  const out = await rt.runAgentTask({ goal: "g" }, analyst, deps);
  check("in a run, such a turn is executed without spending the protocol nudge", out.status === "completed" && out.steps.length === 1 && out.turns === 2, `${out.status} steps=${out.steps.length} turns=${out.turns}`);
}

// ── 4. the same statement in another spelling is still a turn ──────────────
console.log("\n4. a tool call spelled the way models spell it from habit is read");
{
  const shapes: Array<[string, string]> = [
    ['{"tool","params"} — the protocol', '{"thought":"t","tool":"query_logs","params":{"keyword":"ssh"}}'],
    ['{"action","parameters"}', '{"action":"query_logs","parameters":{"keyword":"ssh"}}'],
    ['{"name","arguments"} — function-call habit', '{"name":"query_logs","arguments":{"keyword":"ssh"}}'],
    ['{"tool_name","args"}', '{"tool_name":"query_logs","args":{"keyword":"ssh"}}'],
    ['{"function":{"name","arguments": "<json string>"}}', '{"function":{"name":"query_logs","arguments":"{\\"keyword\\":\\"ssh\\"}"}}'],
    ['{"tool":{"name","params"}}', '{"tool":{"name":"query_logs","params":{"keyword":"ssh"}}}'],
    ['{"tool","input"}', '{"tool":"query_logs","input":{"keyword":"ssh"}}'],
  ];
  for (const [label, raw] of shapes) {
    const t = rt.parseAgentTurn(raw);
    check(label, t.kind === "tool" && t.tool === "query_logs" && (t as any).params.keyword === "ssh", JSON.stringify(t));
  }
  const asText = rt.parseAgentTurn('{"thought":"done","finish":"Found 3 events."}');
  check('"finish": "<text>" is a finish', asText.kind === "finish" && (asText as any).finish.summary === "Found 3 events.", JSON.stringify(asText));
  const finalAnswer = rt.parseAgentTurn('{"final_answer":"Found 3 events.","verdict":"needs_human"}');
  check('"final_answer" with no tool is a finish', finalAnswer.kind === "finish" && (finalAnswer as any).finish.summary === "Found 3 events." && (finalAnswer as any).finish.verdict === "needs_human", JSON.stringify(finalAnswer));
  const both = rt.parseAgentTurn('{"name":"query_logs","arguments":{"keyword":"x"},"summary":"I will search"}');
  check("a tool call that also carries a summary is still the tool call", both.kind === "tool", JSON.stringify(both));
  const none = rt.parseAgentTurn('{"thought":"I should look at the logs","plan":["search"]}');
  check("an object that names no tool and closes nothing is still a protocol miss — and says which keys it had", none.kind === "invalid" && /keys: thought, plan/.test((none as any).error), JSON.stringify(none));
}
{
  const { deps } = fakeDeps(['{"thought":"hmm"}', '{"plan":"search the logs"}']);
  const out = await rt.runAgentTask({ goal: "g" }, analyst, deps);
  check("a run that dies on the protocol says what the model last sent", out.status === "failed" && /its last answer began: "\{\\"plan\\":\\"search the logs\\"\}"/.test(String(out.stoppedBecause)), String(out.stoppedBecause));
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-run-keeps-its-own-record: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
