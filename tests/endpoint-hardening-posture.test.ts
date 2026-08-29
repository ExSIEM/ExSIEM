/**
 * Agent SCA results are compliance evidence, and "unevaluated" is not "passed".
 *
 * server/complianceCoverage.ts built its framework matrix purely from ENABLED
 * CORRELATION RULES mapped to ATT&CK techniques. The agent's configuration
 * assessment — which answers "is SSH root login disabled across the fleet" on
 * every host, every day — was written to security_logs as
 * `category: "compliance-sca"` and read back by nothing. This gate pins the
 * aggregation that now reads it, and in particular the two honesty rules that
 * make the number meaningful:
 *
 *   1. A check the agent COULD NOT EVALUATE is counted as unevaluated and left
 *      out of the pass rate entirely. The pre-fix agent returned false for every
 *      failure to evaluate, and `condition: "none"` turned that into "passed" —
 *      so a host that could not be checked reported as compliant. If an
 *      unevaluated result ever reaches the numerator or the denominator here,
 *      the report launders "we don't know" into "we're fine".
 *
 *   2. A control with no rows is `no-evidence`, not a pass and not a failure.
 *
 * Behavioural against a real Postgres.
 * Run: DATABASE_URL=… npx tsx tests/endpoint-hardening-posture.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars-long-x";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "b".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { randomUUID } from "crypto";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "sca-posture-" + randomUUID().slice(0, 8);

const SSH_CONTROLS = { CIS: ["5.2.7"], "PCI-DSS": ["8.3"], SOC2: ["CC6.1"] };
const SHADOW_CONTROLS = { CIS: ["6.1.3"], "PCI-DSS": ["8.2"], SOC2: ["CC6.9"] };

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { computeEndpointHardening } = await import("../server/endpointHardeningPosture");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'sca posture', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => {});
  };
  await cleanup();

  async function emit(host: string, checkId: string, result: string, opts: { reason?: string; controls?: any; agoMs?: number } = {}) {
    const payload = JSON.stringify({
      policyId: "linux-baseline", checkId, title: `title of ${checkId}`, result,
      ...(opts.reason ? { reason: opts.reason } : {}),
      controls: opts.controls ?? (checkId.startsWith("ssh") ? SSH_CONTROLS : SHADOW_CONTROLS),
    });
    const ts = new Date(Date.now() - (opts.agoMs ?? 0));
    await db.execute(sql`INSERT INTO security_logs (tenant_id, source, level, category, message, raw_payload, source_agent_id, timestamp)
      VALUES (${TENANT}, 'compliance-sca', 'info', 'compliance-sca', ${checkId + " " + result}, ${payload}::jsonb, ${"agent-" + host}, ${ts})`);
  }

  console.log("\n=== a decidable control aggregates across hosts ===");
  await emit("a", "ssh_root_login_disabled", "passed");
  await emit("b", "ssh_root_login_disabled", "failed");
  {
    const p = await computeEndpointHardening("SOC2", TENANT);
    ok(p.reportingHosts === 2, `two hosts reported (got ${p.reportingHosts})`);
    const c = p.controls.find((x) => x.controlId === "CC6.1");
    ok(!!c, "the control the checks map to appears in the matrix");
    ok(c?.hostsPassing === 1 && c?.hostsFailing === 1, `one passing, one failing (got ${c?.hostsPassing}/${c?.hostsFailing})`);
    ok(c?.passRate === 50, `pass rate is 50% (got ${c?.passRate})`);
    ok(c?.status === "partial", `status is partial (got ${c?.status})`);
    ok(c?.failingChecks?.[0]?.checkId === "ssh_root_login_disabled", "the failing check is named, so the report says what to fix");
  }

  console.log("\n=== THE CORE RULE: unevaluated never becomes passed ===");
  // Both hosts could not run the shadow-permissions check — the exact case the
  // old boolean engine reported as compliant.
  await emit("a", "shadow_file_not_world_readable", "error", { reason: "command produced no output: stat (exit 127)" });
  await emit("b", "shadow_file_not_world_readable", "error", { reason: "command produced no output: stat (exit 127)" });
  {
    const p = await computeEndpointHardening("SOC2", TENANT);
    const c = p.controls.find((x) => x.controlId === "CC6.9");
    ok(!!c, "the unevaluated control still appears — it is not hidden");
    ok(c?.hostsPassing === 0, `NOT counted as passing (got ${c?.hostsPassing})`);
    ok(c?.hostsFailing === 0, `NOT counted as failing either (got ${c?.hostsFailing})`);
    ok(c?.hostsUnevaluated === 2, `counted as unevaluated (got ${c?.hostsUnevaluated})`);
    ok(c?.passRate === null, `no pass rate is computed at all (got ${c?.passRate}) — a rate over checks nobody ran is not a measurement`);
    ok(c?.status === "unevaluated", `status is "unevaluated" (got ${c?.status})`);
    ok((c?.unevaluatedReasons?.length ?? 0) > 0 && /stat/.test(c!.unevaluatedReasons[0]),
      "the reason is carried through, so the gap is actionable");
    ok(p.outcomeTally.error === 2 && p.outcomeTally.passed === 1 && p.outcomeTally.failed === 1,
      `the tally keeps the four outcomes distinct (got ${JSON.stringify(p.outcomeTally)})`);
  }

  console.log("\n=== an unevaluated result does not dilute a sibling's pass rate ===");
  {
    // A control carrying BOTH a decided and an undecided check must report the
    // rate over the decided ones only — not 1/3, and certainly not 2/3.
    await emit("c", "ssh_root_login_disabled", "passed");
    await emit("c", "ssh_extra_check", "error", { reason: "unreadable", controls: SSH_CONTROLS });
    const p = await computeEndpointHardening("SOC2", TENANT);
    const c = p.controls.find((x) => x.controlId === "CC6.1")!;
    ok(c.hostsUnevaluated === 1, `the undecided result is tracked (got ${c.hostsUnevaluated})`);
    ok(c.passRate === Math.round((2 / 3) * 100),
      `rate is over the DECIDED results only — 2 passed of 3 decided = 67% (got ${c.passRate})`);
    ok(c.hostsPassing + c.hostsFailing === 3, "the denominator excludes the unevaluated result");
  }

  console.log("\n=== the newest result per host+check wins (a fixed host stops counting as failing) ===");
  {
    await emit("b", "ssh_root_login_disabled", "failed", { agoMs: 6 * 60 * 60 * 1000 });
    await emit("b", "ssh_root_login_disabled", "passed"); // remediated, just now
    const p = await computeEndpointHardening("SOC2", TENANT);
    const c = p.controls.find((x) => x.controlId === "CC6.1")!;
    ok(c.hostsFailing === 0, `the remediated host no longer counts as failing (got ${c.hostsFailing})`);
    ok(c.hostsPassing === 3, `it counts as passing exactly once, not twice (got ${c.hostsPassing})`);
  }

  console.log("\n=== absence of evidence is not a verdict ===");
  {
    const p = await computeEndpointHardening("NIST-800-53", TENANT);
    ok(p.controls.length === 0,
      `a framework the shipped checks do not map to yields no controls, not a wall of failures (got ${p.controls.length})`);
    ok(p.totalResults > 0, "…even though results exist for other frameworks — the query ran, it just found no mapping");
  }
  {
    const empty = await computeEndpointHardening("SOC2", "tenant-that-has-nothing-" + randomUUID().slice(0, 6));
    ok(empty.controls.length === 0 && empty.reportingHosts === 0,
      "a tenant with no agents gets an empty posture, not an error");
    ok(/never treated as a pass/i.test(empty.caveat), "the caveat states the unevaluated rule in the artifact itself");
  }

  console.log("\n=== a malformed row cannot corrupt the tally ===");
  {
    await db.execute(sql`INSERT INTO security_logs (tenant_id, source, level, category, message, raw_payload, source_agent_id, timestamp)
      VALUES (${TENANT}, 'compliance-sca', 'info', 'compliance-sca', 'junk', ${'{"result":"definitely-not-an-outcome","checkId":"x"}'}::jsonb, 'agent-z', NOW())`);
    await db.execute(sql`INSERT INTO security_logs (tenant_id, source, level, category, message, raw_payload, source_agent_id, timestamp)
      VALUES (${TENANT}, 'compliance-sca', 'info', 'compliance-sca', 'junk2', ${'"a bare string"'}::jsonb, 'agent-z', NOW())`);
    const p = await computeEndpointHardening("SOC2", TENANT);
    const total = p.outcomeTally.passed + p.outcomeTally.failed + p.outcomeTally.error + p.outcomeTally.not_applicable;
    ok(total === p.totalResults, "every counted result is a recognised outcome; junk rows are dropped, not bucketed");
    ok(!p.controls.some((c) => c.controlId === "x"), "a row with an invalid outcome contributes no control");
  }

  console.log("\n=== the coverage matrix carries it, and never averages it in ===");
  {
    const { computeCoverageMatrix } = await import("../server/complianceCoverage");
    const m = await computeCoverageMatrix("SOC2", TENANT);
    ok(!!m.endpointHardening, "computeCoverageMatrix attaches the endpoint hardening posture");
    ok(m.endpointHardening!.controls.length > 0, "…populated from the same evidence");
    ok(/SEPARATE axis/i.test(m.caveat), "the caveat says the two axes are not merged");
    // The detection percentage must be unaffected by hardening evidence.
    const detectionOnly = m.summary.overallPercent;
    ok(typeof detectionOnly === "number" && detectionOnly >= 0 && detectionOnly <= 100,
      `the coverage percentage stays a rule-content number (got ${detectionOnly})`);

    const { coverageMatrixToCsv } = await import("../server/complianceCoverage");
    const csv = coverageMatrixToCsv(m);
    ok(/ENDPOINT HARDENING/.test(csv), "the auditor CSV carries a distinct endpoint-hardening block");
    ok(/NOT counted as passed/.test(csv), "…and states the unevaluated rule in the exported artifact");
    ok(csv.indexOf("ENDPOINT HARDENING") > csv.indexOf("Control ID,Control Name,Status"),
      "…below the detection matrix rather than interleaved with it");
  }

  await cleanup();
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`).catch(() => {});

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
