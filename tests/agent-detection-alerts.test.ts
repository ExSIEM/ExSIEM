/**
 * Agent detection → alert promotion tests (Wave 12)
 *
 * Focuses on the PURE classifier `classifyAgentDetection` from
 * server/agentDetectionAlerts.ts — promote/skip decisions, the critical
 * escalation table, category→enum mapping, threatScore mapping, title +
 * fingerprintKey formation, and fingerprint stability. No live DB required.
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
  const { classifyAgentDetection, AGENT_DETECTION_CATEGORIES } =
    await import("../server/agentDetectionAlerts");
  const { foldLogCategory } = await import("../shared/logCategory");

  // ── Set membership ──────────────────────────────────────────────────────────
  section("AGENT_DETECTION_CATEGORIES");
  // Membership is by CONCEPT, not spelling: the agent stamps `credential-access`,
  // the store holds `credential_access`, and the Set folds on both sides so the
  // routing answer does not depend on which producer wrote the row. This used to
  // pin the hyphen, i.e. the pre-fold defect.
  for (const c of ["persistence", "identity", "credential-access", "container", "network", "process", "malware"]) {
    assert(AGENT_DETECTION_CATEGORIES.has(foldLogCategory(c)), `category set includes ${c} (as ${foldLogCategory(c)})`);
  }
  assert(!AGENT_DETECTION_CATEGORIES.has("file-integrity"), "telemetry category excluded (file-integrity)");
  assert(!AGENT_DETECTION_CATEGORIES.has("general"), "general category excluded");

  // ── Promote / skip decisions ────────────────────────────────────────────────
  section("promote / skip decisions");
  // non-detection category → null even at error level
  assert(classifyAgentDetection({ category: "file-integrity", level: "error", message: "x" }) === null,
    "non-detection category returns null");
  assert(classifyAgentDetection({ category: "compliance-sca", level: "warn", message: "x" }) === null,
    "compliance-sca returns null");
  // detection category but info level and no mitre → null
  assert(classifyAgentDetection({ category: "process", level: "info", message: "ran ls" }) === null,
    "detection + info level + no mitre returns null");
  assert(classifyAgentDetection({ category: "network", level: "debug", message: "conn" }) === null,
    "detection + debug + no mitre returns null");
  // detection + error → promoted
  assert(classifyAgentDetection({ category: "process", level: "error", message: "bad" }) !== null,
    "detection + error is promoted");
  // detection + warn / warning → promoted
  assert(classifyAgentDetection({ category: "network", level: "warn", message: "c2" }) !== null,
    "detection + warn is promoted");
  assert(classifyAgentDetection({ category: "network", level: "warning", message: "c2" }) !== null,
    "detection + warning is promoted");
  // detection + info BUT mitre present → promoted
  assert(classifyAgentDetection({ category: "identity", level: "info", message: "logon",
    metadata: { mitre: { techniqueId: "T1098" } } }) !== null,
    "detection + info + mitre is promoted");

  // ── Base severity from level ────────────────────────────────────────────────
  section("base severity from level");
  assert(classifyAgentDetection({ category: "process", level: "error", message: "x" })!.severity === "high",
    "error → high");
  assert(classifyAgentDetection({ category: "process", level: "warn", message: "x" })!.severity === "medium",
    "warn → medium");
  assert(classifyAgentDetection({ category: "process", level: "warning", message: "x" })!.severity === "medium",
    "warning → medium");
  // info + mitre (non-critical technique) → medium floor
  assert(classifyAgentDetection({ category: "identity", level: "info", message: "x",
    metadata: { mitre: { techniqueId: "T1098" } } })!.severity === "medium",
    "info + non-critical mitre → medium floor");

  // ── Critical escalation table ───────────────────────────────────────────────
  section("critical escalation (T1003/T1078.003/T1610/T1611/T1014)");
  const crit = (tid: string, level = "warn", category = "credential-access") =>
    classifyAgentDetection({ category, level, message: "m", metadata: { mitre: { techniqueId: tid } } })!;
  assert(crit("T1003")!.severity === "critical", "T1003 → critical");
  assert(crit("T1003.001")!.severity === "critical", "T1003.001 (LSASS) → critical (prefix match)");
  assert(crit("T1078.003", "warn", "identity")!.severity === "critical", "T1078.003 → critical");
  assert(crit("T1611", "warn", "container")!.severity === "critical", "T1611 (escape) → critical");
  assert(crit("T1610", "warn", "container")!.severity === "critical", "T1610 (deploy) → critical");
  assert(crit("T1014", "warn", "process")!.severity === "critical", "T1014 (rootkit) → critical");
  // escalation overrides even an error base
  assert(crit("T1003", "error")!.severity === "critical", "T1003 at error also critical");
  // NON-escalating techniques keep base severity
  assert(crit("T1078", "warn", "identity")!.severity === "medium", "T1078 (parent, non-.003) stays medium");
  assert(crit("T1098", "warn", "identity")!.severity === "medium", "T1098 stays medium (warn)");
  assert(crit("T1059", "error", "process")!.severity === "high", "T1059 at error stays high (no escalation)");

  // ── threatScore mapping ─────────────────────────────────────────────────────
  section("threatScore mapping");
  assert(crit("T1003")!.threatScore === 9.0, "critical → 9.0");
  assert(classifyAgentDetection({ category: "process", level: "error", message: "x" })!.threatScore === 7.0,
    "high → 7.0");
  assert(classifyAgentDetection({ category: "process", level: "warn", message: "x" })!.threatScore === 5.0,
    "medium → 5.0");

  // ── category → alerts enum mapping ──────────────────────────────────────────
  section("agent category → alerts.category enum");
  const catOf = (agentCat: string) =>
    classifyAgentDetection({ category: agentCat, level: "error", message: "x" })!.category;
  assert(catOf("malware") === "malware", "malware → malware");
  assert(catOf("credential-access") === "intrusion", "credential-access → intrusion");
  assert(catOf("network") === "intrusion", "network → intrusion");
  assert(catOf("container") === "intrusion", "container → intrusion");
  assert(catOf("persistence") === "intrusion", "persistence → intrusion");
  assert(catOf("identity") === "intrusion", "identity → intrusion");
  assert(catOf("process") === "intrusion", "process → intrusion");

  // ── techniqueId / techniqueName passthrough ─────────────────────────────────
  section("technique id/name passthrough");
  const withTech = classifyAgentDetection({ category: "credential-access", level: "warn", message: "dump",
    metadata: { mitre: { techniqueId: "T1003.001", techniqueName: "LSASS Memory" } } })!;
  assert(withTech.techniqueId === "T1003.001", "techniqueId carried through");
  assert(withTech.techniqueName === "LSASS Memory", "techniqueName carried through");
  const noTech = classifyAgentDetection({ category: "process", level: "error", message: "x" })!;
  assert(noTech.techniqueId === undefined, "techniqueId undefined when no mitre");
  assert(noTech.techniqueName === undefined, "techniqueName undefined when no mitre");

  // ── title formation ─────────────────────────────────────────────────────────
  section("title formation");
  const titled = classifyAgentDetection({ category: "credential-access", level: "warn", message: "dump",
    source: "web-01", metadata: { mitre: { techniqueId: "T1003.001", techniqueName: "LSASS Memory" } } })!;
  assert(titled.title.startsWith("Endpoint detection: "), "title has standard prefix");
  assert(titled.title.includes("LSASS Memory"), "title includes technique name");
  assert(titled.title.includes("T1003.001"), "title includes technique id");
  assert(titled.title.includes("web-01"), "title includes host/source");
  const humanTitle = classifyAgentDetection({ category: "persistence", level: "error", message: "cron added",
    source: "db-02" })!;
  assert(humanTitle.title.includes("Persistence"), "title humanizes category when no technique name");
  assert(humanTitle.title.includes("db-02"), "humanized title includes host");
  assert(!humanTitle.title.includes("(T"), "humanized title has no technique id suffix");
  // long title is clamped
  const longSource = "h".repeat(300);
  const clamped = classifyAgentDetection({ category: "process", level: "error", message: "x", source: longSource })!;
  assert(clamped.title.length <= 160, "over-long title is clamped to <=160 chars");

  // ── fingerprintKey formation + stability ────────────────────────────────────
  section("fingerprintKey formation + stability");
  const baseEntry = { category: "credential-access", level: "warn", message: "dump lsass",
    metadata: { mitre: { techniqueId: "T1003.001" }, id: "evt-1" } };
  const fpA = classifyAgentDetection(baseEntry, { tenantId: "t1", agentId: "a1" })!.fingerprintKey;
  const fpA2 = classifyAgentDetection({ ...baseEntry }, { tenantId: "t1", agentId: "a1" })!.fingerprintKey;
  assert(fpA === fpA2, "identical detections produce identical fingerprintKey");
  assert(fpA.includes("t1") && fpA.includes("a1"), "fingerprintKey includes tenant + agent");
  assert(fpA.includes("credential-access") && fpA.includes("T1003.001"), "fingerprintKey includes category + technique");
  assert(fpA.includes("evt-1"), "fingerprintKey uses metadata.id discriminator");
  // different tenant → different key
  const fpTenant = classifyAgentDetection(baseEntry, { tenantId: "t2", agentId: "a1" })!.fingerprintKey;
  assert(fpTenant !== fpA, "different tenant → different fingerprintKey");
  // different agent → different key
  const fpAgent = classifyAgentDetection(baseEntry, { tenantId: "t1", agentId: "a2" })!.fingerprintKey;
  assert(fpAgent !== fpA, "different agent → different fingerprintKey");
  // different event id → different key
  const fpEvt = classifyAgentDetection({ ...baseEntry, metadata: { mitre: { techniqueId: "T1003.001" }, id: "evt-2" } },
    { tenantId: "t1", agentId: "a1" })!.fingerprintKey;
  assert(fpEvt !== fpA, "different metadata.id → different fingerprintKey");
  // no metadata.id → falls back to changeType + message prefix, still stable
  const noIdEntry = { category: "persistence", level: "warn", message: "new cron job /etc/cron.d/x",
    metadata: { changeType: "added" } };
  const fpNoId1 = classifyAgentDetection(noIdEntry, { tenantId: "t1", agentId: "a1" })!.fingerprintKey;
  const fpNoId2 = classifyAgentDetection({ ...noIdEntry }, { tenantId: "t1", agentId: "a1" })!.fingerprintKey;
  assert(fpNoId1 === fpNoId2, "no-id detections stable via changeType+message fallback");
  const fpNoId3 = classifyAgentDetection({ ...noIdEntry, message: "new cron job /etc/cron.d/y" },
    { tenantId: "t1", agentId: "a1" })!.fingerprintKey;
  assert(fpNoId3 !== fpNoId1, "different message → different fallback fingerprintKey");
  // missing ctx still yields a stable key (empty tenant/agent segments)
  const fpNoCtx = classifyAgentDetection(baseEntry)!.fingerprintKey;
  assert(typeof fpNoCtx === "string" && fpNoCtx.includes("credential-access"), "classify works without ctx");

  // ── pre-detection content-pack events (category "detection", string mitre) ───
  section("pre-detection 'detection' category with string mitre");
  {
    assert(AGENT_DETECTION_CATEGORIES.has("detection"), "category set includes detection");
    // The agent pre-detection engine emits metadata.mitre as a bare STRING.
    const preDet = classifyAgentDetection({
      category: "detection", level: "error",
      message: "Pre-detection: Office application spawning a shell",
      source: "web-01",
      metadata: { mitre: "T1566.001", ruleId: "oob-office-spawns-shell", ruleName: "Office application spawning a shell" },
    } as any);
    assert(preDet !== null, "pre-detection event promotes");
    assert(preDet!.techniqueId === "T1566.001", "string mitre extracted as techniqueId");
    assert(preDet!.category === "intrusion", "detection category maps to intrusion");
    assert(preDet!.severity === "high", "error-level detection is high");
    // A credential-dumping content-pack hit (string mitre) still escalates to critical.
    const critHit = classifyAgentDetection({
      category: "detection", level: "error", message: "comsvcs MiniDump of lsass",
      metadata: { mitre: "T1003.001", ruleId: "oob-lsass-comsvcs" },
    } as any);
    assert(critHit!.severity === "critical", "T1003.001 string-mitre detection escalates to critical");
    // Info level WITH a technique still promotes (rule hits carry a technique).
    const infoWithTech = classifyAgentDetection({
      category: "detection", level: "info", message: "rule match",
      metadata: { mitre: "T1053.003" },
    } as any);
    assert(infoWithTech !== null, "info-level detection with a technique still promotes");
  }

  // ── robustness ──────────────────────────────────────────────────────────────
  section("robustness");
  assert(classifyAgentDetection(null as any) === null, "null entry → null");
  assert(classifyAgentDetection({ level: "error", message: "x" } as any) === null, "missing category → null");
  assert(classifyAgentDetection({ category: "process", message: "x" } as any) === null,
    "missing level + no mitre → null");

  // ── Summary ─────────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent-detection-alerts tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent-detection-alerts tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });
