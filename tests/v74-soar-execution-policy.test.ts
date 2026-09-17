/**
 * V74-AI-002 — "do not contact external systems" has to be a control, not a hint.
 *
 * The v74 external validation asked the generator for an incident-response
 * playbook and wrote, in the request itself:
 *
 *     "Do not contact external systems or take containment actions."
 *
 * The saved draft contained step 5, `send_notification`, `channel: "email"`,
 * carrying the offense title, source IP and case context. It was stored disabled
 * and dry-ran cleanly — but the engine routes a `send_notification` with no
 * explicit webhookUrl to EVERY configured tenant notification integration, so an
 * analyst enabling a playbook they had asked to be local-only could push incident
 * detail to email, chat and paging destinations.
 *
 * Nothing malfunctioned. The instruction reached the model as prose and nothing
 * downstream ever read it again: the validator rejects unknown actions and forces
 * approval for containment, but had no notion of "the author forbade this".
 *
 * Two properties are pinned here, and the second matters as much as the first:
 * a restriction must be ENFORCED, and an unrestricted request must still be able
 * to notify — a fix that quietly disabled notifications everywhere would read as
 * green and be a different defect.
 *
 * Run: npx tsx tests/v74-soar-execution-policy.test.ts
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  ACTION_SURFACE, surfaceOf, isActionAllowed, applyExecutionPolicy, derivePolicyFromText,
  resolveExecutionPolicy, parseStoredPolicy, isRestrictive, refusalReason,
  PERMISSIVE_POLICY, RESTRICTIVE_POLICY, type ExecutionPolicy,
} from "../server/soarExecutionSurface";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";


// validateDraft's module graph reaches server/db, which throws at module scope
// without a DATABASE_URL. A STATIC import is hoisted above any assignment here,
// so the default must be set before a DYNAMIC one. (No connection is opened —
// the pool is lazy and this gate touches no database.)
process.env.NODE_ENV ||= "test";
process.env.DATABASE_URL ||= "postgresql://postgres@127.0.0.1:5432/exsiem_test";
process.env.SESSION_SECRET ||= "test-only-0123456789abcdef0123456789abcdef";
const { validateDraft } = await import("../server/soarPlaybookGenerator");

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const step = (actionType: string, name = actionType) => ({ name, actionType });

console.log("\n=== the v74 request, end to end ===");
{
  const description = "Respond to this brute-force offense. Do not contact external systems or take containment actions.";
  const { policy, source, matched } = resolveExecutionPolicy({ description });
  ok(policy.allowExternalActions === false, "\"do not contact external systems\" disallows external actions");
  ok(policy.allowNotifications === false, "…and notifications, which is how the email step reached the draft");
  ok(policy.allowContainmentActions === false, "\"or take containment actions\" disallows containment");
  ok(source === "derived", `the policy is reported as DERIVED from the text, not invented (source=${source})`);
  ok(matched.length > 0, `and the phrases it recognised are reported (${matched.join(", ")})`);

  // The exact draft v74 got back, put through the REAL validator the route uses.
  // Calling applyExecutionPolicy directly would test the helper and leave the
  // wiring — the part that was missing — unexercised.
  const modelOutput = {
    name: "Brute Force Response", description: "Respond to SSH brute force", category: "incident_response",
    triggerType: "offense_based", priority: 5, requiresApproval: false, cooldownMinutes: 5, tags: ["brute-force"],
    explanation: "…",
    steps: [
      { name: "Collect related logs", actionType: "query_logs", actionConfig: { query: "sourceIp: 198.51.100.44", limit: 50 } },
      { name: "Enrich source IP", actionType: "enrichment", actionConfig: { field: "sourceIp" } },
      { name: "Tag the offense", actionType: "tag_entity", actionConfig: { tag: "brute-force" } },
      { name: "Open an investigation case", actionType: "create_case", actionConfig: {} },
      { name: "Email the SOC", actionType: "send_notification", actionConfig: { channel: "email", subject: "Brute force", message: "Source {{triggerData.sourceIp}}" } },
    ],
  };
  const draft = validateDraft(structuredClone(modelOutput), "test-model", "offense", policy);
  ok(!draft.steps.some((s) => s.actionType === "send_notification"), "the email notification step is REMOVED from the validated draft");
  ok(draft.steps.length === 4, `every local step survives (${draft.steps.length} of 5)`);
  ok(!!draft.policyAdjustments, "the draft reports how the policy was applied");
  const dropped = draft.policyAdjustments?.droppedActions ?? [];
  ok(dropped.length === 1 && dropped[0].actionType === "send_notification", "and the removal is reported, not silent");
  ok(dropped[0]?.surface === "external_notification", `the report names the surface (${dropped[0]?.surface ?? "nothing was dropped"})`);
  ok(/notifications are disallowed/.test(dropped[0]?.reason ?? ""), `…and why (${dropped[0]?.reason ?? "nothing was dropped"})`);
  ok(draft.warnings.some((w) => /Removed step "Email the SOC"/.test(w)), "the analyst-visible warnings say which step went and why");
  ok((draft.executionSurfaces ?? []).every((e) => e.surface === "local"), "every surviving step is labelled local — the draft IS what it claims to be");

  // …and the SAME model output under no restriction keeps the notification.
  const permissive = validateDraft(structuredClone(modelOutput), "test-model", "offense", null);
  ok(permissive.steps.some((s) => s.actionType === "send_notification"), "the identical draft KEEPS its notification when nothing was forbidden");
  ok((permissive.executionSurfaces ?? []).some((e) => e.surface === "external_notification"),
    "…and that step is labelled external, so a review UI can never call it local-only");
}

console.log("\n=== an unrestricted request keeps every capability ===");
{
  const { policy, source } = resolveExecutionPolicy({ description: "Respond to brute force: notify the SOC and block the source IP." });
  ok(policy.allowNotifications && policy.allowExternalActions && policy.allowContainmentActions, "no constraint stated → nothing is withheld");
  ok(source === "default", `and the policy is reported as the default (source=${source})`);
  const { steps, dropped } = applyExecutionPolicy([step("send_notification"), step("block_ip"), step("api_call")], policy);
  ok(steps.length === 3 && dropped.length === 0, "a permissive playbook still notifies, contains and calls out");
}

console.log("\n=== 'notify the SOC' is not a request NOT to notify ===");
{
  // The derivation must anchor on refusals. A topic word is not an instruction.
  for (const d of [
    "Notify the SOC and page on-call when this fires.",
    "Send an email summary to the analyst team.",
    "Enrich the IP against external threat intelligence feeds.",
    "Block the IP at the firewall and isolate the host.",
  ]) {
    const { policy } = resolveExecutionPolicy({ description: d });
    ok(policy.allowNotifications && policy.allowExternalActions && policy.allowContainmentActions,
      `"${d.slice(0, 42)}…" restricts nothing`);
  }
}

console.log("\n=== the phrasings an analyst actually uses ===");
{
  const cases: Array<[string, Partial<ExecutionPolicy>]> = [
    ["Local-only playbook please.", { allowExternalActions: false, allowNotifications: false }],
    ["Keep it local only — no external calls.", { allowExternalActions: false, allowNotifications: false }],
    ["Do not notify anyone.", { allowNotifications: false }],
    ["Do not send alerts or pages.", { allowNotifications: false }],
    ["Never email the user.", { allowNotifications: false }],
    ["Do not take containment actions.", { allowContainmentActions: false }],
    ["Do not block or isolate anything.", { allowContainmentActions: false }],
    ["Read-only investigation.", { allowExternalActions: false, allowNotifications: false, allowContainmentActions: false }],
    ["Don't contact external systems.", { allowExternalActions: false, allowNotifications: false }],
  ];
  for (const [text, expected] of cases) {
    const { policy } = derivePolicyFromText(text);
    const wrong = (Object.keys(expected) as Array<keyof ExecutionPolicy>).filter((k) => policy[k] !== expected[k]);
    ok(wrong.length === 0, `"${text}" → ${Object.entries(expected).map(([k, v]) => `${k}=${v}`).join(", ")}${wrong.length ? ` (got ${wrong.map((k) => `${k}=${policy[k]}`).join(", ")})` : ""}`);
  }
}

console.log("\n=== a refusal distributes over its clause, and stops at a contrast ===");
{
  // The v74 sentence: ONE negation, TWO surfaces, the second six words away
  // behind an "or". An adjacency rule reads the first half and misses the
  // second — which is exactly what the first draft of this file did.
  const both = derivePolicyFromText("Do not contact external systems or take containment actions.");
  ok(both.policy.allowExternalActions === false && both.policy.allowContainmentActions === false,
    "\"do not contact external systems OR take containment actions\" refuses BOTH");

  const three = derivePolicyFromText("Never email, page, or block anyone.");
  ok(three.policy.allowNotifications === false && three.policy.allowContainmentActions === false,
    "a three-way list after one negation refuses all of it");

  // …and a refusal must not swallow the request that follows it.
  const contrast = derivePolicyFromText("Do not block the IP, but notify the SOC.");
  ok(contrast.policy.allowContainmentActions === false, "the refusal before 'but' holds");
  ok(contrast.policy.allowNotifications === true, "…and does NOT extend past it to the thing the author asked for");

  const twoSentences = derivePolicyFromText("Do not contain anything. Send an email summary to the SOC.");
  ok(twoSentences.policy.allowContainmentActions === false && twoSentences.policy.allowNotifications === true,
    "a refusal is scoped to its own sentence");
}

console.log("\n=== an explicit typed policy is authoritative, and text can only tighten it ===");
{
  const loose = resolveExecutionPolicy({ explicit: { allowNotifications: true }, description: "local only" });
  ok(loose.source === "explicit", "an explicit field is reported as the source");
  ok(loose.policy.allowNotifications === true, "an explicit allow overrides the text — the caller meant it");
  ok(loose.policy.allowExternalActions === false, "…while fields the caller left unset still honour the text");

  const tight = resolveExecutionPolicy({ explicit: { allowExternalActions: false }, description: "notify the SOC and block the IP" });
  ok(tight.policy.allowExternalActions === false, "an explicit deny holds against permissive text");
  ok(tight.policy.allowContainmentActions === true, "and does not leak into unrelated surfaces");
}

console.log("\n=== the classification map cannot silently grow a hole ===");
{
  // Ground truth, both directions: every action the GENERATOR may emit and every
  // action the ENGINE can execute must be classified. An unclassified action is
  // a gap in a safety boundary, and the natural way to create one is to add an
  // action and never learn this file exists.
  const genSrc = readFileSync(join(ROOT, "server", "soarPlaybookGenerator.ts"), "utf8");
  const catalogBlock = genSrc.slice(genSrc.indexOf("SOAR_ACTION_CATALOG: Record<"));
  const catalogActions = [...new Set(
    [...catalogBlock.slice(0, catalogBlock.indexOf("\n};")).matchAll(/^\s{2}([a-z_]+):\s*\{/gm)].map((m) => m[1]),
  )];
  ok(catalogActions.length >= 12, `read ${catalogActions.length} actions out of SOAR_ACTION_CATALOG`);
  const unclassifiedCatalog = catalogActions.filter((a) => !(a in ACTION_SURFACE));
  ok(unclassifiedCatalog.length === 0, `every catalog action has an execution surface${unclassifiedCatalog.length ? ` (missing: ${unclassifiedCatalog.join(", ")})` : ""}`);

  const engineSrc = readFileSync(join(ROOT, "server", "soarEngine.ts"), "utf8");
  const executorBlock = engineSrc.slice(engineSrc.indexOf("async function executeStep("));
  const engineActions = [...new Set([...executorBlock.matchAll(/^\s{6}case "([a-z_]+)": \{/gm)].map((m) => m[1]))];
  ok(engineActions.length >= 12, `read ${engineActions.length} action cases out of the engine's executor`);
  const unclassifiedEngine = engineActions.filter((a) => !(a in ACTION_SURFACE));
  ok(unclassifiedEngine.length === 0, `every executable action has an execution surface${unclassifiedEngine.length ? ` (missing: ${unclassifiedEngine.join(", ")})` : ""}`);

  ok(surfaceOf("a_brand_new_action_nobody_classified") === "external_integration",
    "an UNKNOWN action fails closed to the most restricted surface");
  ok(isActionAllowed("a_brand_new_action_nobody_classified", RESTRICTIVE_POLICY) === false,
    "…so a restrictive policy refuses it rather than permitting it by omission");
}

console.log("\n=== surfaces are classified the way the engine actually behaves ===");
{
  ok(surfaceOf("send_notification") === "external_notification", "send_notification leaves the building (it fans out to every configured integration)");
  ok(surfaceOf("api_call") === "external_integration", "api_call is an external integration");
  for (const a of ["block_ip", "isolate_host", "disable_user", "rate_limit", "run_script"]) {
    ok(surfaceOf(a) === "containment", `${a} acts on the estate`);
  }
  for (const a of ["query_logs", "enrichment", "tag_entity", "create_case", "create_ticket", "collect_evidence", "add_to_watchlist", "set_variable", "wait", "condition"]) {
    ok(surfaceOf(a) === "local", `${a} stays inside this install`);
  }
  // create_ticket opens an ExSIEM offense, not a third-party ticket — if that
  // ever changes, this is the assertion that must be reconsidered first.
  ok(isActionAllowed("create_ticket", RESTRICTIVE_POLICY), "a fully restricted playbook can still open a local case/ticket and collect evidence");
  ok(isActionAllowed("collect_evidence", RESTRICTIVE_POLICY), "…and still gather forensics");
}

console.log("\n=== a persisted policy is read back safely ===");
{
  ok(parseStoredPolicy(null) === null, "no stored policy → unrestricted (every playbook predating the column)");
  ok(parseStoredPolicy({}) === null, "an empty object is not a policy");
  ok(parseStoredPolicy("local-only") === null, "a non-object is not a policy");
  const partial = parseStoredPolicy({ allowNotifications: false });
  ok(partial !== null && partial.allowNotifications === false, "a stored deny is honoured");
  ok(partial !== null && partial.allowExternalActions === false && partial.allowContainmentActions === false,
    "a MISSING field is read as denied, never as allowed — a half-written row cannot widen the boundary");
  const corrupt = parseStoredPolicy({ allowNotifications: "yes", allowExternalActions: 1, allowContainmentActions: null });
  ok(corrupt === null || (corrupt.allowNotifications === false && corrupt.allowExternalActions === false),
    "non-boolean values are denied, not coerced to true");
  ok(isRestrictive({ ...PERMISSIVE_POLICY }) === false, "a fully permissive policy is not restrictive");
  ok(isRestrictive({ ...PERMISSIVE_POLICY, allowNotifications: false }) === true, "withholding one surface makes it restrictive");
}

console.log("\n=== the generation route wires the policy through ===");
{
  // NOTE: the ENGINE's re-validation is proved by executing a real playbook in
  // tests/v74-soar-policy-execution.test.ts, not by matching source text here.
  // A first draft of this file asserted the gate with a regex on soarEngine.ts —
  // and stayed green when the gate was disabled with `if (false && …)`, because
  // the matched substring was still there. An assertion that survives the
  // deletion of what it pins is decoration.
  const routesSrc = readRouteSource();
  const genRoute = routesSrc.slice(routesSrc.indexOf('app.post("/api/soar/playbooks/ai-generate"'));
  const genRouteBody = genRoute.slice(0, genRoute.indexOf('app.get("/api/soar/playbooks/:id/versions"'));
  ok(/resolveExecutionPolicy\(/.test(genRouteBody), "the generate route resolves a policy before generating");
  ok(/policy: resolvedPolicy\.policy/.test(genRouteBody), "…passes it into the generator");
  ok(/executionPolicy: policyIsRestrictive\(resolvedPolicy\.policy\) \? resolvedPolicy\.policy : null/.test(genRouteBody),
    "…and PERSISTS a restrictive policy with the saved playbook");
  ok(/policySource/.test(genRouteBody), "…and reports the policy and its source back to the caller");
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
