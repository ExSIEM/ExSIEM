/**
 * Agent config resolution tests
 *
 * Exercises server/agentConfig.ts — the pure deep-merge of an agent-group
 * config TEMPLATE with an agent's own config OVERRIDES that drives the machine
 * config-pull (GET /api/agents/config). Covers:
 *  - group base only / agent override only / both merged
 *  - agent-specific value wins on a scalar conflict
 *  - nested objects merge key-by-key (recursively)
 *  - arrays are REPLACED wholesale, never element-merged/concatenated
 *  - null / empty / undefined inputs on either side
 *  - undefined override never erases a base value
 *  - effective configUpdatedAt = MAX(agent, group), incl. null handling
 *
 * Same standalone style as tests/agent-queue.test.ts.
 */

import { resolveAgentConfig, effectiveConfigUpdatedAt, AGENT_FLEET_DEFAULTS } from "../server/agentConfig";

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }
// Every resolved config sits on the fleet defaults (AGENT_FLEET_DEFAULTS — the
// asset inventory is on unless a group or agent switches it off), so each
// expectation below is that layer plus what the case adds.
function assertResolved(a: any, e: any, name: string) { assertEq(a, { ...AGENT_FLEET_DEFAULTS, ...e }, name); }

function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent Config Resolution (resolveAgentConfig) Tests");
  console.log("═══════════════════════════════════════════════════════════════");

  // ── Base / override presence ──────────────────────────────────────────────
  section("group-base / agent-override presence");
  assertResolved(resolveAgentConfig({ enableFim: true, fimIntervalSecs: 300 }, {}),
    { enableFim: true, fimIntervalSecs: 300 }, "group template alone is returned when no overrides");
  assertResolved(resolveAgentConfig({}, { enableFim: false }),
    { enableFim: false }, "agent override alone is returned when no group template");
  assertResolved(resolveAgentConfig({ enableFim: true, intervalSecs: 30 }, { intervalSecs: 60 }),
    { enableFim: true, intervalSecs: 60 }, "group + agent merge; agent key added/overridden");

  // ── Agent wins on conflict ────────────────────────────────────────────────
  section("agent-specific value wins");
  assertResolved(resolveAgentConfig({ enableAutoUpgrade: true, upgradeCheckSecs: 3600 }, { upgradeCheckSecs: 300 }),
    { enableAutoUpgrade: true, upgradeCheckSecs: 300 }, "agent's upgradeCheckSecs overrides the group's");
  assertResolved(resolveAgentConfig({ enableFim: true }, { enableFim: false }),
    { enableFim: false }, "agent boolean false overrides group true");

  // ── Nested objects merge recursively ──────────────────────────────────────
  section("nested objects merge key-by-key");
  assertResolved(
    resolveAgentConfig(
      { reported: { a: 1, b: 2 }, opts: { nested: { x: 1, y: 2 } } },
      { reported: { b: 3, c: 4 }, opts: { nested: { y: 9 } } },
    ),
    { reported: { a: 1, b: 3, c: 4 }, opts: { nested: { x: 1, y: 9 } } },
    "nested objects deep-merge; overlapping keys take the agent value",
  );

  // ── Arrays are replaced, not merged ───────────────────────────────────────
  section("arrays replaced wholesale");
  assertResolved(resolveAgentConfig({ fimPaths: ["/etc/passwd", "/etc/shadow"] }, { fimPaths: ["/etc/hosts"] }),
    { fimPaths: ["/etc/hosts"] }, "agent fimPaths replaces the group's list entirely (no concat/merge)");
  assertResolved(resolveAgentConfig({ scaPolicies: ["a", "b", "c"] }, { scaPolicies: [] }),
    { scaPolicies: [] }, "agent empty array replaces the group array (does not inherit)");
  assertResolved(resolveAgentConfig({ tags: ["x"] }, {}),
    { tags: ["x"] }, "group array kept when agent omits the key");
  // An object base with an array override → array replaces object
  assertResolved(resolveAgentConfig({ v: { a: 1 } }, { v: [1, 2] }),
    { v: [1, 2] }, "array override replaces an object base (no merge)");

  // ── null / empty / undefined inputs ───────────────────────────────────────
  section("null / empty / undefined inputs");
  assertResolved(resolveAgentConfig(null, null), {}, "both null → empty object");
  assertResolved(resolveAgentConfig(undefined, undefined), {}, "both undefined → empty object");
  assertResolved(resolveAgentConfig(null, { enableFim: true }), { enableFim: true }, "null group, agent override");
  assertResolved(resolveAgentConfig({ enableFim: true }, null), { enableFim: true }, "group base, null agent");
  assertResolved(resolveAgentConfig({ enableFim: true }, { enableFim: undefined }),
    { enableFim: true }, "undefined override does NOT erase the base value");
  // Non-object inputs are treated as empty (defensive)
  assertResolved(resolveAgentConfig("bogus" as any, 42 as any), {}, "non-object inputs treated as empty");

  // ── The fleet defaults are the bottom layer ───────────────────────────────
  section("fleet defaults sit under the group and the agent");
  assert(resolveAgentConfig(null, null).enableInventory === true, "nothing set → asset inventory on");
  assert(resolveAgentConfig({ enableInventory: false }, null).enableInventory === false, "a group switching it off wins over the default");
  assert(resolveAgentConfig(null, { enableInventory: false }).enableInventory === false, "an agent switching it off wins over the default");
  // null scalar override DOES replace (null is a real value, unlike undefined)
  assertResolved(resolveAgentConfig({ updateVerifyToken: "abc" }, { updateVerifyToken: null }),
    { updateVerifyToken: null }, "null override replaces base (distinct from undefined)");

  // ── Purity: inputs not mutated ────────────────────────────────────────────
  section("purity — inputs not mutated");
  {
    const group = { reported: { a: 1 }, list: [1] };
    const agent = { reported: { b: 2 } };
    const out = resolveAgentConfig(group, agent);
    assertEq(group, { reported: { a: 1 }, list: [1] }, "group input unchanged after merge");
    assertEq(agent, { reported: { b: 2 } }, "agent input unchanged after merge");
    (out.reported as any).a = 999;
    assertEq(group.reported.a, 1, "mutating the result does not leak into the group input");
  }

  // ── effective configUpdatedAt = max ───────────────────────────────────────
  section("effective configUpdatedAt = max(agent, group)");
  const older = new Date("2026-01-01T00:00:00.000Z");
  const newer = new Date("2026-06-01T00:00:00.000Z");
  assertEq(effectiveConfigUpdatedAt(older, newer), newer.toISOString(), "group newer than agent → group wins");
  assertEq(effectiveConfigUpdatedAt(newer, older), newer.toISOString(), "agent newer than group → agent wins");
  assertEq(effectiveConfigUpdatedAt(newer, null), newer.toISOString(), "no group → agent's timestamp");
  assertEq(effectiveConfigUpdatedAt(null, newer), newer.toISOString(), "no agent ts → group's timestamp");
  assertEq(effectiveConfigUpdatedAt(null, null), null, "neither set → null");
  assertEq(effectiveConfigUpdatedAt(older.toISOString(), newer.toISOString()), newer.toISOString(),
    "accepts ISO strings as well as Dates");
  assertEq(effectiveConfigUpdatedAt(newer, newer), newer.toISOString(), "equal timestamps → that timestamp");

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailed assertions:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All agent config resolution tests passed!");
  process.exit(0);
}

main();
