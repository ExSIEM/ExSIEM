/** ExSIEM — release regression test. */
/**
 * A small local model finishing an agent run tends to stop one closing bracket
 * short. qwen2.5:1.5b did it in four scheduled live runs out of five: the run
 * had called its tool, read the result and written its conclusion, and was
 * recorded as "failed: the model stopped answering in the protocol" over one
 * missing `}`.
 *
 * The runtime now reads that finish. This holds both halves: the answers that
 * really came back are read, and nothing that is cut off mid-thought — or that
 * would run a tool — is "repaired" into something the model did not say.
 */
// The runtime's imports load the database module, which refuses to load without
// a URL. Nothing here connects: parseAgentTurn is a pure function over text.
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.SESSION_SECRET ||= "gate-only-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ||= "gate-only-fedcba9876543210fedcba9876543210";
const { parseAgentTurn } = await import("../server/aiAgentRuntime");

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const kind = (s: string) => parseAgentTurn(s).kind;

console.log("=== the answers that failed the live runs ===");
// Run 44770759988, verbatim.
const live = `{"thought":"The query_logs tool did not return any results.","finish":{"summary":"No logs were found for the keyword 'ssh' in the current window.","verdict":"n/a","findings":[],"recommended_actions":[],"data":{}}`;
const t = parseAgentTurn(live) as any;
ok(t.kind === "finish", `the answer from run 44770759988 — one } short — is read as a finish (${t.kind}${t.error ? ": " + t.error : ""})`);
ok(t.finish?.summary === "No logs were found for the keyword 'ssh' in the current window.", "…with exactly the summary the model wrote");
ok(t.thought === "The query_logs tool did not return any results.", "…and its thought");
ok(Array.isArray(t.finish?.findings) && t.finish.findings.length === 0 && t.finish.verdict === null, "…and nothing added: no findings, no verdict");
ok(kind(`{"thought":"x","finish":{"summary":"done","findings":["a","b"]`) === "finish", "two closers short (…]} missing after a string) is read too");
ok(kind("```json\n" + live + "\n```") === "finish", "…and so is the same answer inside a code fence");

console.log("\n=== a complete answer is read as before ===");
ok(kind(live + "}") === "finish", "the same finish, properly closed");
ok(kind(`{"thought":"t","tool":"query_logs","params":{"q":"ssh"}}`) === "tool", "a complete tool call");

console.log("\n=== cut off mid-thought is not 'unclosed' — refused ===");
ok(kind(`{"thought":"x","finish":{"summary":"No logs were fou`) === "invalid", "stops inside a string");
ok(kind(`{"thought":"x","finish":{"summary":"done","findings":["a",`) === "invalid", "stops after a comma");
ok(kind(`{"thought":"x","finish":{"summary":"done","verdict":`) === "invalid", "stops after a colon");
ok(kind(`{"thought":"x","finish":{"summary":"done","verd`) === "invalid", "stops inside a key");
ok(kind(`{"thought":"x","finish":{"summary":"done","findings":["a"}}`) === "invalid", "brackets that do not match are not rearranged");
ok(kind(`{"a":{"b":{"c":{"finish":{"summary":"deep"`) === "invalid", "more than three levels left open is not a slip");
ok(kind(`{"thought":"x","finish":{"verdict":"benign"`) === "invalid", "a finish with no summary is still not a finish");

console.log("\n=== a tool call is never repaired ===");
ok(kind(`{"thought":"t","tool":"query_logs","params":{"q":"ssh","limit":10}`) === "invalid", "a tool call one } short is refused — it may have lost a parameter, and gets the nudge instead");
ok(kind(`{"thought":"t","tool":"isolate_host","params":{"host":"web-1"`) === "invalid", "…including one that would act");

console.log(`\n=== agent-finish-missing-its-last-bracket: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
