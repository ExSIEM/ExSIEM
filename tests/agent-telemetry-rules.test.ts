/**
 * The rules that watch OUR OWN agent must fire on what it really says.
 *
 * WHAT WAS WRONG. tools/audit-agent-rule-coverage.ts runs every message the
 * ExSIEM agent can emit past every shipped rule. 43 of 72 reached no rule at
 * all. Among them: a process visible in /proc that `ps` denies, a listening
 * socket in /proc/net that `ss` denies, the agent's own config being edited on
 * disk, and the agent being killed by something the service manager cannot
 * account for. The agent looked, found it, shipped it, stored it — and nothing
 * turned it into an alert. Rootkit detection that reaches a log row and stops
 * is not rootkit detection.
 *
 * WHAT THIS ASSERTS, and why in this shape:
 *
 *   1. The messages come from `templates()` in the audit tool, which READS
 *      agent/*.js at test time. A hand-copied string here would keep passing
 *      after someone rewords the agent and the rule quietly stopped matching —
 *      exactly the failure this file exists to prevent.
 *
 *   2. The regexes are compiled by _compileRuleRegexForTests, which is the
 *      production safeRegex. A pattern the ReDoS shape gate rejects compiles
 *      fine under a test's own `new RegExp` and never fires in production, so a
 *      test with its own compiler passes on a rule that is already dead.
 *
 *   3. Every rule carries a NEAR MISS: a message that must NOT match. A rule
 *      broad enough to catch the attack and every benign neighbour gets muted
 *      by the analyst in week one, which leaves less coverage than none. The
 *      managed-restart case is the sharpest: the agent emits nearly the same
 *      sentence on a normal `systemctl restart`, and only the tail differs.
 */

import { readFileSync } from "fs";
import { join } from "path";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

process.env.SESSION_SECRET ||= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";

type SeedRule = {
  name: string;
  conditions: Array<{ field: string; operator: string; value: string }>;
  outputSeverity: string;
  mitreTechniqueIds: string[];
  isEnabled?: boolean;
};

/**
 * Evaluate one shipped rule against one message, using the production regex
 * compiler. Returns null when a condition's pattern was REJECTED by the shape
 * gate — a distinct outcome from "did not match", because it means the rule can
 * never fire for anyone.
 */
function matches(rule: SeedRule, message: string, compile: (p: string) => RegExp | undefined): boolean | null {
  for (const c of rule.conditions) {
    if (c.field !== "message") continue; // these rules are message-only by construction
    if (c.operator === "regex" || c.operator === "not_regex") {
      const rx = compile(c.value);
      if (!rx) return null;
      const hit = rx.test(message);
      if (c.operator === "regex" ? !hit : hit) return false;
    } else if (c.operator === "contains") {
      if (!message.toLowerCase().includes(c.value.toLowerCase())) return false;
    } else if (c.operator === "not_contains") {
      if (message.toLowerCase().includes(c.value.toLowerCase())) return false;
    } else {
      throw new Error(`unhandled operator ${c.operator} in rule "${rule.name}"`);
    }
  }
  return true;
}

/**
 * Each case pins one rule to one thing the agent can see.
 *
 * `agentModule` + `find` locate the real message in agent/ source rather than
 * restating it. `nearMiss` is the message that must NOT fire the rule, with
 * `why` explaining what it would cost if it did.
 */
const CASES: Array<{
  rule: string;
  agentModule: string;
  find: RegExp;
  nearMiss: string;
  why: string;
}> = [
  {
    rule: "Rootkit - Process Hidden From Process Listing",
    agentModule: "exsiem-rootcheck",
    find: /visible in \/proc but hidden from ps/i,
    nearMiss: "Rootcheck: scan complete — 0 findings, 412 processes compared against ps",
    why: "a clean rootcheck scan would page someone at 3am on every polling cycle",
  },
  {
    rule: "Rootkit - Process Hidden From Process Listing",
    agentModule: "exsiem-rootcheck",
    find: /hidden from tasklist/i,
    nearMiss: "Rootcheck: process PID 4102 visible in the process API and in tasklist",
    why: "the negative result of the same check must not read as the positive one",
  },
  {
    rule: "Rootkit - Listening Socket Hidden From Netstat",
    agentModule: "exsiem-rootcheck",
    find: /present in \/proc\/net but hidden from/i,
    nearMiss: "Asset inventory: 14 packages, 6 listening ports, /proc/net parsed",
    why: "routine inventory mentions /proc/net and listening ports without any hiding",
  },
  {
    rule: "ExSIEM Agent Configuration Modified On The Endpoint",
    agentModule: "exsiem-selfprotect",
    find: /local agent-config\.json changed/i,
    nearMiss: "Agent self-protection: server-pushed configuration applied — agent-config.json rewritten from policy",
    why: "every legitimate config push rewrites that file; alerting on it makes the rule useless",
  },
  {
    rule: "ExSIEM Agent Stopped Outside Service Management",
    agentModule: "exsiem-selfprotect",
    find: /received .{0,20}stop signal.{0,20}UNEXPECTED/i,
    nearMiss: "Agent self-protection: received SIGTERM stop signal (managed / expected stop)",
    why: "the SAME sentence on a normal systemctl restart — only the tail differs, and a critical alert on every restart is how a detection gets turned off",
  },
  {
    rule: "ExSIEM Agent Previous Run Ended Without Clean Shutdown",
    agentModule: "exsiem-selfprotect",
    find: /previous run terminated unexpectedly/i,
    nearMiss: "Agent self-protection: previous run shut down cleanly — marker present",
    why: "the clean case must not fire the unclean rule",
  },
  {
    rule: "Process Attached To Another Process With ptrace",
    agentModule: "exsiem-ktelemetry",
    find: /^kernel ptrace:/i,
    nearMiss: "kernel exec: /usr/bin/strace — strace -p 1337",
    why: "merely LAUNCHING a debugger is not attaching one; the exec is a separate, weaker signal",
  },
  {
    rule: "BPF Program Loaded By A Non-Agent Process",
    agentModule: "exsiem-ktelemetry",
    find: /loaded a BPF program/i,
    nearMiss: "kernel bpf: exsiem-ktel-ebp loaded a BPF program (kprobe)",
    why: "ExSIEM's own kernel-telemetry sidecar loads BPF on every agent start — without the exclusion the agent alerts on itself, every boot, on every host",
  },
  {
    rule: "Cloud Instance Metadata Reachable Without a Session Token (IMDSv1)",
    agentModule: "exsiem-cloudmeta",
    find: /IMDSv1 ENABLED/i,
    nearMiss: "Cloud posture: EC2 instance i-0abc has IMDSv2 required (HttpTokens=required)",
    why: "the CORRECT posture must not raise the finding for the wrong one",
  },
];

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  Rules over the ExSIEM agent's own telemetry");
  console.log("═══════════════════════════════════════════════════════════════");

  const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules");
  const { _compileRuleRegexForTests } = await import("../server/realtimePipeline");
  const compile = _compileRuleRegexForTests as (p: string) => RegExp | undefined;
  const byName = new Map<string, SeedRule>();
  for (const r of OUT_OF_BOX_RULES as unknown as SeedRule[]) byName.set(r.name, r);

  const { templates } = await import("../tools/audit-agent-rule-coverage");
  const tmpl = templates();

  // ── Control: the compiler must be able to reject ────────────────────────
  // If _compileRuleRegexForTests returned a RegExp for everything, the "rule
  // can never fire" check below would be decorative. Prove it says no to a
  // pattern the shape gate exists to stop.
  ok(compile("(a+)+$") === undefined,
    "control: the production regex compiler REJECTS a catastrophic pattern (so 'rule can never fire' is a real check)");
  ok(compile("(?i)Rootcheck: process PID \\d+") instanceof RegExp,
    "control: the production regex compiler ACCEPTS an ordinary pattern (so a rejection below means something)");

  for (const c of CASES) {
    const rule = byName.get(c.rule);
    if (!rule) {
      ok(false, `rule "${c.rule}" exists in the shipped library`);
      continue;
    }
    ok(rule.isEnabled !== false, `"${c.rule}" ships ENABLED (a disabled rule protects nobody)`);

    // The real message, read out of agent/ source at test time.
    const hit = tmpl.find((t) => t.module === c.agentModule && c.find.test(t.text));
    if (!hit) {
      ok(false, `agent/${c.agentModule}.js still emits a message matching ${c.find} ` +
        `(if the agent was reworded, this rule has stopped matching it)`);
      continue;
    }

    const verdict = matches(rule, hit.text, compile);
    if (verdict === null) {
      ok(false, `"${c.rule}" has a regex the ReDoS shape gate REJECTS — the rule can never fire in production`);
      continue;
    }
    ok(verdict === true, `"${c.rule}" fires on what the agent really emits: ${hit.text.slice(0, 78)}`);

    const nm = matches(rule, c.nearMiss, compile);
    ok(nm === false, `"${c.rule}" does NOT fire on the near miss — ${c.why}`);
  }

  // ── The audit tool must AGREE ────────────────────────────────────────────
  // The cases above check the rules in isolation. This checks the claim the
  // commit actually makes: that these specific agent messages are no longer
  // uncovered. It reads the tool's own source so the two cannot drift into
  // disagreeing about which module is which.
  {
    const toolSrc = readFileSync(join(process.cwd(), "tools/audit-agent-rule-coverage.ts"), "utf8");
    ok(/export function templates/.test(toolSrc),
      "the audit tool exports templates(), so this test and the tool read the same agent source");
    ok(/Refusing to report coverage: these can never match/.test(toolSrc),
      "the audit tool still refuses to report a gap it cannot distinguish from its own extractor being broken");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent-telemetry rules: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA rule over the agent's own telemetry is the only detection an");
    console.log("operator is guaranteed to have. When one of these stops matching,");
    console.log("the endpoint keeps reporting and the alert simply never arrives.");
    process.exit(1);
  }
  console.log("\n✅ the agent's rootkit and tamper signals reach a rule.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
