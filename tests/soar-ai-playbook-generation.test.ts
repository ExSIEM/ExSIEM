/**
 * AI SOAR playbook generation — validation-layer tests
 * (server/soarPlaybookGenerator.ts validateDraft / parseModelJson /
 * SOAR_ACTION_CATALOG).
 *
 * The generator's safety story lives in validation, not in the model call, so
 * these tests run without any AI provider or DB:
 *  - every catalog action type must exist in the engine's executeStep switch
 *    (catalog drift = the prompt teaches actions that would throw at runtime);
 *  - run_script from a model is ALWAYS dropped (shell stays human-authored);
 *  - unknown action types are dropped with a warning, aliases map to real ones;
 *  - containment actions force requiresApproval (human-in-the-loop);
 *  - invented/placeholder endpoints are cleared;
 *  - fenced / prose-wrapped model JSON still parses.
 *
 * Run: npx tsx tests/soar-ai-playbook-generation.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

async function main() {
  const { validateDraft, parseModelJson, SOAR_ACTION_CATALOG } = await import("../server/soarPlaybookGenerator");

  // ── Catalog ↔ engine drift ────────────────────────────────────────────────
  const engineSrc = readFileSync("server/soarEngine.ts", "utf8");
  for (const actionType of Object.keys(SOAR_ACTION_CATALOG)) {
    ok(engineSrc.includes(`case "${actionType}"`),
      `catalog action "${actionType}" is implemented by the engine's executeStep switch`);
  }
  ok(!("run_script" in SOAR_ACTION_CATALOG), "run_script is NOT in the AI catalog (shell stays human-authored)");

  // ── A well-formed model draft passes through ──────────────────────────────
  const good = validateDraft({
    name: "Brute-force response",
    description: "Enrich, branch, contain, notify.",
    category: "threat_containment",
    triggerType: "offense_based",
    triggerConditions: { severity: ["critical", "high"] },
    priority: 8,
    requiresApproval: false,
    cooldownMinutes: 10,
    tags: ["brute-force"],
    explanation: "Investigate before containing.",
    steps: [
      { name: "Enrich source IP", actionType: "enrichment", actionConfig: { field: "sourceIp" }, onSuccess: "continue", onFailure: "continue" },
      { name: "Known bad?", actionType: "condition", actionConfig: { condition: "enrichmentResult.found == true", trueAction: "continue", falseAction: "end" } },
      { name: "Block attacker", actionType: "block_ip", actionConfig: { source: "enrichment_result", reason: "Confirmed bad IP" } },
      { name: "Open ticket", actionType: "create_ticket", actionConfig: { title: "Brute force contained", priority: "high" } },
    ],
  });
  ok(good.steps.length === 4, `valid steps survive (got ${good.steps.length})`);
  ok(good.steps.every((s, i) => s.stepOrder === i + 1), "stepOrder is renumbered sequentially");
  ok(good.playbook.triggerType === "offense_based" && good.playbook.priority === 8, "trigger/priority preserved");
  ok(good.playbook.requiresApproval === true,
    "containment step (block_ip) FORCES requiresApproval even when the model said false");
  ok(good.warnings.some((w) => /approval/i.test(w)), "forced approval is surfaced as a warning");
  ok(good.playbook.tags.includes("ai-generated"), "ai-generated tag is always applied");

  // ── run_script and unknown actions are dropped ────────────────────────────
  const risky = validateDraft({
    name: "x", description: "x", category: "investigation", triggerType: "manual",
    steps: [
      { name: "Shell", actionType: "run_script", actionConfig: { script: "rm -rf /" } },
      { name: "Vendor magic", actionType: "crowdstrike_rtr_session", actionConfig: {} },
      { name: "Notify", actionType: "send_notification", actionConfig: { channel: "email", message: "hi" } },
    ],
  });
  ok(risky.steps.length === 1 && risky.steps[0].actionType === "send_notification",
    "run_script and unknown vendor actions are dropped; the valid step survives");
  ok(risky.warnings.some((w) => /run_script/.test(w)) && risky.warnings.some((w) => /unknown action/i.test(w)),
    "dropped steps are surfaced as warnings");
  ok(risky.playbook.requiresApproval === false, "no containment left → approval not forced");

  // ── Aliases map to engine actions ─────────────────────────────────────────
  const aliased = validateDraft({
    name: "x", description: "x", category: "notification", triggerType: "alert_based",
    steps: [
      { name: "Tell SOC", actionType: "notify", actionConfig: { message: "alert" } },
      { name: "Ban it", actionType: "block", actionConfig: { field: "sourceIp" } },
      { name: "Lookup", actionType: "threat_intel_lookup", actionConfig: { field: "sourceIp" } },
    ],
  });
  ok(aliased.steps.map((s) => s.actionType).join(",") === "send_notification,block_ip,enrichment",
    "intuitive aliases (notify/block/threat_intel_lookup) map to real engine actions");

  // ── Invented endpoints are cleared ────────────────────────────────────────
  const urls = validateDraft({
    name: "x", description: "x", category: "notification", triggerType: "manual",
    steps: [
      { name: "Hook", actionType: "send_notification", actionConfig: { channel: "slack", webhookUrl: "https://hooks.example.com/your-webhook-here", message: "m" } },
      { name: "Call", actionType: "api_call", actionConfig: { url: "not-a-url" } },
    ],
  });
  ok(urls.steps[0].actionConfig.webhookUrl === "" && urls.steps[1].actionConfig.url === "",
    "placeholder/invalid endpoints are cleared for the operator to fill in");
  ok(urls.warnings.filter((w) => /endpoint|URL/i.test(w)).length >= 2, "cleared endpoints are surfaced as warnings");

  // ── Bad trigger type defaults + rejects ───────────────────────────────────
  const badTrigger = validateDraft({
    name: "x", description: "x", category: "investigation", triggerType: "on_detection",
    steps: [{ name: "n", actionType: "query_logs", actionConfig: {} }],
  });
  ok(badTrigger.playbook.triggerType === "manual" && badTrigger.warnings.some((w) => /trigger/i.test(w)),
    "unknown trigger type defaults to manual with a warning");

  let threw = false;
  try { validateDraft({ name: "x", steps: [{ name: "n", actionType: "made_up" }] }); } catch { threw = true; }
  ok(threw, "a draft whose every step is invalid is rejected outright");

  // ── Model-output parsing tolerance ────────────────────────────────────────
  ok(parseModelJson('{"a":1}').a === 1, "bare JSON parses");
  ok(parseModelJson('```json\n{"a":2}\n```').a === 2, "fenced JSON parses");
  ok(parseModelJson('Here is your playbook:\n{"a":3}\nLet me know!').a === 3, "prose-wrapped JSON parses");

  console.log("");
  console.log("  SOAR AI playbook generation validation: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - AI playbook drafts are grounded in the engine catalog, shell-free, and approval-gated for containment.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
