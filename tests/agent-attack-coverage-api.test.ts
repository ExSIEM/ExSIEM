/**
 * Endpoint-Agent MITRE ATT&CK coverage — server tests (Wave 9b)
 *
 * Exercises server/agentAttackCoverage.ts without a live DB or Express app:
 *   - the capability→technique map is well-formed (valid Txxxx[.yyy] ids that
 *     all exist in the shared MITRE_FRAMEWORK catalog reused from
 *     server/mitreCoverageRoutes.ts);
 *   - coverage computes correctly — a technique is covered iff an ACTIVE agent
 *     reports an enabling capability OR an enabled rule carries its mitre id;
 *   - agents lacking a capability don't cover its techniques; inactive agents
 *     don't count; rule-based coverage folds in (+ base rollup);
 *   - rollup math (per-tactic + overall %) is correct;
 *   - tenant isolation (coverage only counts this tenant's agents + rules) and
 *     the RBAC/auth gate on the route.
 */

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

async function main() {
  const {
    CAPABILITY_MAP,
    OPERATIONAL_CAPABILITIES,
    computeAgentAttackCoverage,
    agentReportedCapabilities,
  } = await import("../server/agentAttackCoverage");
  const { MITRE_FRAMEWORK } = await import("../server/mitreCoverageRoutes");
  const { MemStorage } = await import("../server/storage");

  // Flatten catalog ids for validation.
  const catalogIds = new Set<string>();
  for (const tac of MITRE_FRAMEWORK as any[]) for (const t of tac.techniques) catalogIds.add(t.id);

  // ── Capability→technique map well-formedness ──────────────────────────────
  section("Capability→technique map");
  {
    const idRe = /^T\d{4}(?:\.\d{3})?$/;
    let allValid = true;
    let allInCatalog = true;
    const caps = new Set<string>();
    let dupCap = false;
    for (const m of CAPABILITY_MAP) {
      if (caps.has(m.capability)) dupCap = true;
      caps.add(m.capability);
      for (const t of m.techniques) {
        if (!idRe.test(t)) { allValid = false; console.log(`    bad id: ${m.capability} → ${t}`); }
        if (!catalogIds.has(t)) { allInCatalog = false; console.log(`    not in catalog: ${m.capability} → ${t}`); }
      }
      // Non-detection kinds must carry NO techniques (honesty — no inflation).
      if (m.kind !== "detection" && m.techniques.length > 0) {
        allValid = false; console.log(`    non-detection with techniques: ${m.capability}`);
      }
      // Detection kinds must have a rationale documented.
      if (m.kind === "detection" && (!m.rationale || m.rationale.length < 10)) {
        allValid = false; console.log(`    missing rationale: ${m.capability}`);
      }
    }
    assert(allValid, "every mapping is well-formed (valid ids, non-detection empty, rationale present)");
    assert(allInCatalog, "every mapped technique exists in the MITRE catalog");
    assert(!dupCap, "no duplicate capability entries");
    const det = CAPABILITY_MAP.filter((m) => m.kind === "detection");
    assert(det.some((m) => m.capability === "credential-guard" && m.techniques.includes("T1003")), "credential-guard → T1003");
    assert(det.some((m) => m.capability === "process-exec" && m.techniques.includes("T1059")), "process-exec → T1059");
    assert(det.some((m) => m.capability === "network-monitor" && m.techniques.includes("T1071")), "network-monitor → T1071");
    assert(det.some((m) => m.capability === "file-integrity" && m.techniques.includes("T1547")), "file-integrity → T1547");
    // Honest exclusions: response/posture carry no technique coverage.
    assert(CAPABILITY_MAP.find((m) => m.capability === "active-response")?.kind === "response", "active-response marked response (not detection)");
    assert(CAPABILITY_MAP.find((m) => m.capability === "compliance-sca")?.kind === "posture", "compliance-sca marked posture (hardening, not a technique)");
    assert(OPERATIONAL_CAPABILITIES.has("live-query") && OPERATIONAL_CAPABILITIES.has("mtls"), "operational capabilities documented");
  }

  // ── Coverage computation — capability gating ──────────────────────────────
  section("Coverage — capability gating");
  {
    const agents = [
      { status: "active", capabilities: ["credential-guard", "process-exec", "network-monitor", "file-integrity"] },
    ];
    const cov = computeAgentAttackCoverage(agents, []);
    const flat = new Map<string, any>();
    for (const tac of cov.tactics) for (const t of tac.techniques) if (!flat.has(t.techniqueId)) flat.set(t.techniqueId, t);

    assert(flat.get("T1003")!.covered === true, "T1003 covered by credential-guard");
    assert(flat.get("T1003")!.source.includes("capability:credential-guard"), "T1003 source names the capability");
    assert(flat.get("T1003")!.agentCount === 1, "T1003 agentCount = 1 (one enabling active agent)");
    assert(flat.get("T1059")!.covered === true, "T1059 covered by process-exec");
    assert(flat.get("T1071")!.covered === true, "T1071 covered by network-monitor");
    assert(flat.get("T1547")!.covered === true, "T1547 covered by file-integrity");
    // A technique no enabled capability covers stays uncovered.
    assert(flat.get("T1486")!.covered === false, "T1486 (ransomware) uncovered — no enabling capability");
    assert(flat.get("T1486")!.source.length === 0, "T1486 has no source");
  }

  // ── Agents WITHOUT a capability don't cover its techniques ────────────────
  section("Coverage — missing capability = no coverage");
  {
    const agents = [{ status: "active", capabilities: ["file-integrity"] }]; // no credential-guard
    const cov = computeAgentAttackCoverage(agents, []);
    const flat = new Map<string, any>();
    for (const tac of cov.tactics) for (const t of tac.techniques) if (!flat.has(t.techniqueId)) flat.set(t.techniqueId, t);
    assert(flat.get("T1003")!.covered === false, "T1003 uncovered when no agent has credential-guard");
    assert(flat.get("T1547")!.covered === true, "T1547 still covered by file-integrity");
  }

  // ── Inactive agents don't contribute ──────────────────────────────────────
  section("Coverage — inactive agents excluded");
  {
    const agents = [{ status: "revoked", capabilities: ["credential-guard"] }];
    const cov = computeAgentAttackCoverage(agents, []);
    const flat = new Map<string, any>();
    for (const tac of cov.tactics) for (const t of tac.techniques) if (!flat.has(t.techniqueId)) flat.set(t.techniqueId, t);
    assert(flat.get("T1003")!.covered === false, "revoked agent's capability does not cover T1003");
    assert(cov.summary.activeAgents === 0, "summary.activeAgents = 0");
  }

  // ── Rule-based coverage folds in (the T1110 flip) ─────────────────────────
  section("Coverage — rule folding");
  {
    const base = computeAgentAttackCoverage([{ status: "active", capabilities: ["credential-guard"] }], []);
    const flatBase = new Map<string, any>();
    for (const tac of base.tactics) for (const t of tac.techniques) if (!flatBase.has(t.techniqueId)) flatBase.set(t.techniqueId, t);
    assert(flatBase.get("T1110")!.covered === false, "T1110 uncovered before rule");

    const withRule = computeAgentAttackCoverage(
      [{ status: "active", capabilities: ["credential-guard"] }],
      [{ id: "rule-abc", mitre: "T1110", enabled: true }],
    );
    const flat = new Map<string, any>();
    for (const tac of withRule.tactics) for (const t of tac.techniques) if (!flat.has(t.techniqueId)) flat.set(t.techniqueId, t);
    assert(flat.get("T1110")!.covered === true, "T1110 covered after adding rule mitre=T1110");
    assert(flat.get("T1110")!.source.includes("rule:rule-abc"), "T1110 source names the rule");
    // A disabled rule must NOT contribute.
    const disabled = computeAgentAttackCoverage([], [{ id: "rd", mitre: "T1486", enabled: false }]);
    const flatD = new Map<string, any>();
    for (const tac of disabled.tactics) for (const t of tac.techniques) if (!flatD.has(t.techniqueId)) flatD.set(t.techniqueId, t);
    assert(flatD.get("T1486")!.covered === false, "disabled rule does not cover T1486");
    // Sub-technique rule rolls up to base.
    const sub = computeAgentAttackCoverage([], [{ id: "rs", mitre: "T1110.003", enabled: true }]);
    const flatS = new Map<string, any>();
    for (const tac of sub.tactics) for (const t of tac.techniques) if (!flatS.has(t.techniqueId)) flatS.set(t.techniqueId, t);
    assert(flatS.get("T1110")!.covered === true, "rule mitre=T1110.003 rolls up to cover base T1110");
    assert(flatS.get("T1110.003")!.covered === true, "and covers the exact sub-technique T1110.003");
  }

  // ── Rollup math ───────────────────────────────────────────────────────────
  section("Rollup math");
  {
    const cov = computeAgentAttackCoverage([{ status: "active", capabilities: ["credential-guard"] }], []);
    // Recompute expected totals from the returned cells. The heatmap/rollup and
    // the gap list are per (tactic,technique) cell, but the SUMMARY headline
    // counters are deduped by technique id — a technique appears under several
    // tactics in MITRE (T1078 ×4, etc.), and both this view and the manager view
    // (mitreCoverageRoutes) dedupe so coveragePercent isn't inflated. So compute
    // both a per-cell tally (for rollup + gaps) and a distinct tally (for summary).
    let total = 0, covered = 0;
    const seen = new Set<string>(), seenCovered = new Set<string>();
    for (const tac of cov.tactics) {
      let tc = 0;
      for (const t of tac.techniques) {
        total++; if (t.covered) { covered++; tc++; }
        seen.add(t.techniqueId); if (t.covered) seenCovered.add(t.techniqueId);
      }
      const roll = cov.summary.tacticRollup.find((r) => r.id === tac.id)!;
      if (roll.covered !== tc || roll.total !== tac.techniques.length) {
        console.log(`    tactic ${tac.id} rollup mismatch`);
      }
    }
    const distinctTotal = seen.size, distinctCovered = seenCovered.size;
    const allTacticRollupsOk = cov.summary.tacticRollup.every((r) => {
      const tac = cov.tactics.find((x) => x.id === r.id)!;
      const tc = tac.techniques.filter((t) => t.covered).length;
      const pct = tac.techniques.length > 0 ? Math.round((tc / tac.techniques.length) * 100) : 0;
      return r.covered === tc && r.total === tac.techniques.length && r.percent === pct;
    });
    assert(allTacticRollupsOk, "per-tactic rollup (covered/total/percent) matches cells");
    assert(cov.summary.totalTechniques === distinctTotal, "summary.totalTechniques counts distinct techniques");
    assert(cov.summary.coveredTechniques === distinctCovered, "summary.coveredTechniques matches distinct covered");
    const expectedPct = distinctTotal > 0 ? Math.round((distinctCovered / distinctTotal) * 100) : 0;
    assert(cov.summary.coveragePercent === expectedPct, "overall coveragePercent is correct (distinct)");
    assert(cov.summary.capabilitiesInFleet.includes("credential-guard"), "capabilitiesInFleet lists reported detection caps");
    assert(cov.gaps.length === total - covered, "gaps count = uncovered cells");
    assert(cov.gaps.every((g) => typeof g.recommendation === "string" && g.recommendation.length > 0), "every gap has a recommendation");
  }

  // ── Empty fleet ───────────────────────────────────────────────────────────
  section("Empty fleet");
  {
    const cov = computeAgentAttackCoverage([], []);
    assert(cov.summary.coveredTechniques === 0, "no agents/rules → nothing covered");
    assert(cov.summary.coveragePercent === 0, "0% with empty fleet");
    assert(cov.summary.totalTechniques > 0, "catalog still enumerated");
  }

  // ── Tenant isolation + capability read via MemStorage ─────────────────────
  section("Tenant isolation (MemStorage)");
  {
    const storage = new MemStorage();
    await storage.createAgent({
      name: "a1", type: "custom", tenantId: "t1", status: "active",
      config: { reported: { capabilities: ["credential-guard", "process-exec"] } },
    } as any);
    await storage.createAgent({
      name: "a2", type: "custom", tenantId: "t2", status: "active",
      config: { reported: { capabilities: ["network-monitor"] } },
    } as any);
    await storage.createAgentDetectionRule({
      tenantId: "t1", name: "bf", severity: "high", target: "log", enabled: true, mitre: "T1110",
      definition: { id: "bf", name: "bf", target: "log", match: { any: [{ field: "line", contains: "Failed password" }] } },
    } as any);
    await storage.createAgentDetectionRule({
      tenantId: "t2", name: "ransom", severity: "critical", target: "process", enabled: true, mitre: "T1486",
      definition: { id: "r", name: "r", target: "process", match: { any: [{ field: "cmd", contains: "x" }] } },
    } as any);

    const t1Agents = await storage.getAgents("t1");
    const t1Rules = await storage.getAgentDetectionRules("t1", true);
    const cov1 = computeAgentAttackCoverage(
      t1Agents.map((a: any) => ({ status: a.status, capabilities: agentReportedCapabilities(a) })),
      t1Rules.map((r: any) => ({ id: r.id, mitre: r.mitre, enabled: r.enabled !== false })),
    );
    const flat1 = new Map<string, any>();
    for (const tac of cov1.tactics) for (const t of tac.techniques) if (!flat1.has(t.techniqueId)) flat1.set(t.techniqueId, t);
    assert(flat1.get("T1003")!.covered === true, "t1: T1003 covered (its own credential-guard agent)");
    assert(flat1.get("T1110")!.covered === true, "t1: T1110 covered (its own rule)");
    assert(flat1.get("T1071")!.covered === false, "t1: T1071 NOT covered (network-monitor belongs to t2)");
    assert(flat1.get("T1486")!.covered === false, "t1: T1486 NOT covered (ransom rule belongs to t2)");
    assert(agentReportedCapabilities(t1Agents[0]).includes("credential-guard"), "agentReportedCapabilities reads config.reported.capabilities");
  }

  // ── Route auth wiring ─────────────────────────────────────────────────────
  section("Route registration + auth gate");
  {
    const mod = await import("../server/agentAttackCoverage");
    const routes: { path: string; mws: any[] }[] = [];
    const fakeApp: any = { get: (path: string, ...mws: any[]) => routes.push({ path, mws }) };
    mod.registerAgentAttackCoverageRoutes(fakeApp);
    const r = routes.find((x) => x.path === "/api/agents/attack-coverage");
    assert(!!r, "GET /api/agents/attack-coverage registered");
    assert(!!r && r.mws.length >= 3, "route has auth + tenant middleware before handler");
    // Handler rejects a request with no tenant context (RBAC/tenant guard).
    let status = 0;
    const req: any = {}; // no tenantId
    const res: any = { status: (c: number) => { status = c; return { json: () => {} }; }, set: () => {}, json: () => {} };
    await r!.mws[r!.mws.length - 1](req, res);
    assert(status === 400, "handler 400s without tenant context");
  }

  // ── Summary ────────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent-attack-coverage server tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent-attack-coverage server tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });
