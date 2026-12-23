/** ExSIEM — release regression test. */
/**
 * In the visual playbook builder a step can be told what to do, and a new step
 * does nothing dangerous until it is.
 *
 * Found by building a playbook in a browser, one click at a time:
 *
 *   • Add Step created a "Block IP Address" step — the first entry in the list
 *     — so Add Step, Save, Run was a containment action nobody had chosen.
 *   • Query Logs, Create Ticket, Enrichment Lookup and Wait — 153 of the steps
 *     in the 52 shipped playbooks — showed a name and a timeout and no other
 *     field. A Query Logs step added in the builder could not be given a query
 *     and ran with none.
 *   • Three hints suggested `{alert.src_ip}`, a spelling the engine has never
 *     filled in; the engine reads `{{triggerData.sourceIp}}`.
 *
 *   npx tsx tests/the-playbook-builder-can-set-what-a-step-does.test.ts
 */
import { readFileSync } from "node:fs";
import { withSetting, BASIC_STEP_TYPES } from "../client/src/components/PlaybookStepBasics";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const page = readFileSync("client/src/pages/soar-playbooks.tsx", "utf8");
const comp = readFileSync("client/src/components/PlaybookStepBasics.tsx", "utf8");
const engine = readFileSync("server/soarEngine.ts", "utf8");

console.log("\n1. a new step is one that only reads");
{
  const m = page.match(/const NEW_STEP_ACTION = "([a-z_]+)";/);
  ok(!!m, "the builder names what Add Step creates");
  const containment = readFileSync("server/outOfBoxPlaybooks.ts", "utf8").match(/CONTAINMENT_ACTIONS = new Set\(\[([^\]]+)\]\)/)?.[1] ?? "";
  ok(containment.includes("block_ip"), "the server's list of containment actions was found");
  ok(!!m && !containment.includes(`"${m[1]}"`), `it is not a containment action  [${m?.[1]}]`);
  ok(m?.[1] === "query_logs", "it is Query Logs");
  const addStep = page.slice(page.indexOf("const addStep = useCallback"), page.indexOf("const selectedStep = steps.find"));
  ok(/actionType: NEW_STEP_ACTION,/.test(addStep) && !/actionType: "block_ip"/.test(addStep), "Add Step uses it");
  ok(/setSelectedStepId\(newStep\.id\)/.test(addStep), "…and opens the new step's properties");
}

console.log("\n2. the four everyday steps have fields, writing the keys the engine reads");
{
  ok(BASIC_STEP_TYPES.join(",") === "query_logs,create_ticket,enrichment,wait", `the component covers them  [${BASIC_STEP_TYPES.join(", ")}]`);
  ok(/<PlaybookStepBasics step=\{selectedStep\} onChange=\{updateStep\} \/>/.test(page), "the builder's properties panel renders it");
  const reads: Array<[string, string, RegExp]> = [
    ["query_logs", "query", /config\.query\b/],
    ["query_logs", "timeRange", /parseAuthoredDuration\(config\.timeRange\)/],
    ["query_logs", "limit", /typeof config\.limit === "number"/],
    ["create_ticket", "title", /config\.title \|\|/],
    ["create_ticket", "body", /config\.description \|\| config\.body/],
    ["create_ticket", "priority", /config\.severity \?\? config\.priority/],
    ["enrichment", "ioc", /resolvedTarget\(config\.ioc\)/],
    ["wait", "durationSeconds", /config\.durationSeconds \?\? config\.seconds/],
  ];
  for (const [type, key, engineReads] of reads) {
    ok(engineReads.test(engine), `the engine reads ${type}.${key}`);
    ok(new RegExp(`set\\("${key}"`).test(comp), `…and the builder writes ${key}`);
  }
  for (const t of BASIC_STEP_TYPES) ok(comp.includes(`step.actionType === "${t}"`), `${t} has its own fields`);
}

console.log("\n3. clearing a field removes the setting");
{
  ok(JSON.stringify(withSetting({ query: "a" }, "query", "b")) === '{"query":"b"}', "a value is set");
  ok(JSON.stringify(withSetting({ query: "a", limit: 5 }, "query", "")) === '{"limit":5}', "an emptied field is removed, not stored as an empty string");
  ok(JSON.stringify(withSetting({}, "limit", 20)) === '{"limit":20}', "a number stays a number");
  const before = { query: "a" };
  withSetting(before, "query", "z");
  ok(before.query === "a", "the step's own settings object is not changed in place");
}

console.log("\n4. every hint shows a placeholder the engine fills in");
{
  const single = [...page.matchAll(/placeholder=(?:"|\{')[^"'\n]*(?<!\{)\{(?!\{)[a-z]+\.[a-z_]+\}(?!\})/g)].map((m) => m[0]);
  ok(single.length === 0, `no hint uses the single-brace form  [${single.join(" | ") || "none"}]`);
  ok(/placeholder="e\.g\. 10\.0\.0\.1 or \{\{triggerData\.sourceIp\}\}"/.test(page), "Block IP suggests {{triggerData.sourceIp}}");
  ok(/placeholder="Alert triggered: \{\{triggerData\.title\}\}"/.test(page), "the notification template suggests {{triggerData.title}}");
  ok(/value\.replace\(\/\\\{\\\{\(\[\^\}\]\+\)\\\}\\\}\/g/.test(engine), "…which is the form the engine's resolver matches");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-playbook-builder-can-set-what-a-step-does: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
