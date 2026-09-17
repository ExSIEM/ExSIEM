/**
 * A containment that did not take must say so.
 *
 * WHAT WAS WRONG. ExSIEM has two containment paths. The server-side one —
 * /api/soar/execute → dispatchContainment → an integration — is already guarded:
 * invariant 681 pins `status = outcome.effected ? "success" : "failed"` so an
 * unreachable effector can never be recorded as success. That invariant exists
 * because a response action that does nothing and reports success is the most
 * dangerous lie a SIEM can tell.
 *
 * The AGENT-executed path had the same hole and no guard. The server queues an
 * action, the agent picks it up from /api/agents/actions/pending, runs it, and
 * POSTs the outcome back. On failure the row in agent_actions reads "failed" —
 * and that is the end of it. No alert, no offence note, nothing on the timeline.
 * An analyst sees a containment dispatched against a compromised host and moves
 * on, while the host is still reachable, still talking to its C2, and still able
 * to move laterally.
 *
 * It was worse than silent. Every outcome was emitted at level "warn", so
 * "isolate-host -> failed" carried exactly the same weight in the log store as
 * "isolate-host -> completed". The one event that needed to stand out was
 * indistinguishable from the routine one.
 *
 * WHAT THIS ASSERTS. That the failure is loud at the point it is known — level
 * error, and a message that states the consequence rather than only the status —
 * and that a rule turns it into a critical alert. Plus the near miss, which is
 * the whole difficulty: a SUCCESSFUL containment must not fire it. A rule that
 * alerts on every containment gets muted, and then the failures are silent again
 * for a different reason.
 *
 *   npx tsx tests/containment-failure-is-loud.test.ts
 */
// A PLACEHOLDER, not a database. Several server modules reach server/db, which
// throws at IMPORT time when DATABASE_URL is unset, and this gate runs in the
// DB-free `typecheck-and-tests` lane. Nothing here opens a connection.
//
// The server imports below are DYNAMIC for the same reason: ESM hoists every
// static import above this assignment, so one static server import is enough to
// reach server/db before the placeholder is set — which is why the line alone
// was not sufficient where it already existed.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

process.env.SESSION_SECRET ||= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";

/** The message the agent really builds, for a given outcome. */
function agentMessage(actionType: string, status: string, detail: string): string {
  const failedOutcome = status !== "completed";
  return `Active response ${actionType} -> ${status}` +
    (detail ? `: ${detail}` : "") +
    (failedOutcome ? " — the endpoint is NOT contained" : "");
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  A containment that did not take must say so");
  console.log("═══════════════════════════════════════════════════════════════");

  const src = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
  const i = src.indexOf("async function actionsTick");
  const tick = src.slice(i, src.indexOf("\n}\n", i));
  ok(i > 0, "actionsTick() is present");

  // ── The agent grades its own outcome ──────────────────────────────────────
  ok(/const failed = outcome\.status !== "completed"/.test(tick),
    "the agent distinguishes a failed outcome from a completed one");
  ok(/level: failed \? "error" : "info"/.test(tick),
    "a failed containment is reported at ERROR; a successful one is routine info");
  ok(!/level: "warn",\s*\n\s*category: "active-response"/.test(tick),
    "…no longer the single flat 'warn' that made success and failure read alike");
  ok(/the endpoint is NOT contained/.test(tick),
    "the message states the CONSEQUENCE, not just a status word — 'failed' alone does not tell an analyst the host is still live");

  // ── A rule turns it into an alert ─────────────────────────────────────────
  const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules");
  const { _compileRuleRegexForTests } = await import("../server/realtimePipeline");
  const compile = _compileRuleRegexForTests as (p: string) => RegExp | undefined;

  const rule = (OUT_OF_BOX_RULES as any[]).find((r) => r.name === "Endpoint Containment Failed — Host Is Not Isolated");
  ok(!!rule, "a shipped rule reacts to a failed containment");
  ok(rule?.outputSeverity === "critical",
    "…at critical — an analyst believing a live host is contained is how an incident widens");
  ok(rule?.isEnabled !== false, "…and it ships enabled");

  if (rule) {
    // Compiled by the PRODUCTION compiler: a pattern the ReDoS shape gate
    // rejects compiles fine under a test's own RegExp and never fires in
    // production, so a test with its own compiler passes on a dead rule.
    const rx = compile(rule.conditions[0].value);
    ok(rx instanceof RegExp,
      "the rule's pattern survives the ReDoS shape gate (otherwise it ships enabled and inert)");

    if (rx) {
      // Every failure shape exsiem-actions.js can produce.
      const failures = [
        agentMessage("isolate-host", "failed", "Command failed: netsh advfirewall set allprofiles state on (exit 1)"),
        agentMessage("kill-process", "failed", "unexpected error: EPERM"),
        agentMessage("isolate-host", "failed", "execute threw: spawn iptables ENOENT"),
      ];
      for (const m of failures) {
        ok(rx.test(m), `fires on: ${m.slice(0, 88)}`);
      }

      // ── THE NEAR MISS ───────────────────────────────────────────────────
      // The successful containment is the common case. A rule that alerts on it
      // too gets muted within a week, and then the failures are silent again.
      const success = agentMessage("isolate-host", "completed", "isolate-host applied");
      ok(!rx.test(success),
        `does NOT fire on a containment that WORKED — ${success.slice(0, 70)}`);
      ok(!rx.test("Active response isolate-host queued for agent web01"),
        "…nor on the action merely being dispatched");
    }
  }

  // ── It does not double-alert ──────────────────────────────────────────────
  // category active-response is not promoted on its category, so a rule is the
  // only route. Checked rather than assumed — four rules were withdrawn for
  // exactly this mistake.
  {
    const { AGENT_DETECTION_CATEGORIES } = await import("../server/agentDetectionAlerts");
    ok(!AGENT_DETECTION_CATEGORIES.has("active-response"),
      "a rule is the ONLY route for category active-response — this does not double-alert");
    ok(/category: "active-response"/.test(tick),
      "…and the outcome really is emitted under that category");
  }

  // ── The server-side path stays guarded ────────────────────────────────────
  // Same defect, other half. Restated here so the two are not fixed apart.
  {
    const rt = readRouteSource();
    ok(/status = outcome\.effected \? "success" : "failed"/.test(rt),
      "the server-side effector still records an unreachable integration as FAILED (invariant 681)");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Containment failure: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA containment that did not take, reported as though it did,");
    console.log("is worse than no containment: the analyst stops looking.");
    process.exit(1);
  }
  console.log("\n✅ a containment that did not take says so, loudly, once.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
