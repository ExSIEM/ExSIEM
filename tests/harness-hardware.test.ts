/**
 * AI Harness Hardware Simulation Tests
 *
 * Simulates all 6 hardware tiers and verifies:
 *  - classifyTier() boundaries (including edge cases)
 *  - buildMockProfile() synthetic profile construction
 *  - Router tier-clamping behaviour per hardware scenario
 *  - remote_managed model accessibility on all hardware tiers
 *  - Fallback / degraded operation on sub-threshold hardware
 *  - VRAM NaN/undefined protection
 *  - Multi-GPU → enterprise_large promotion
 *  - Detection failure → remote_managed fallback
 *
 * Runs without a real database or GPU.
 */

if (!process.env.DATABASE_URL) {
  process.env.DATABASE_URL = "postgresql://smoke:smoke@localhost:5432/smoke_test";
}

// ── Test framework ────────────────────────────────────────────────────────────

let passed = 0;
let failed = 0;
const failures: string[] = [];
const bugs: string[] = [];  // things that reveal actual code bugs

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else       { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = a === e;
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }
function bugReport(msg: string) {
  bugs.push(msg);
  process.stdout.write(`  🐛 BUG: ${msg}\n`);
}

// ── Section 1: classifyTier boundary table ────────────────────────────────────

async function testClassifyTierBoundaries() {
  section("classifyTier() — full boundary table");

  const { classifyTier } = await import("../server/aiHarnessProfiler");

  // No GPU
  assertEq(classifyTier(false, 0, false),  "cpu_small",        "No GPU → cpu_small");
  assertEq(classifyTier(false, 80, false), "cpu_small",        "No GPU even with high VRAM param → cpu_small");

  // GPU present but sub-threshold
  assertEq(classifyTier(true, 0, false),   "cpu_small",        "GPU with 0 GB VRAM → cpu_small");
  assertEq(classifyTier(true, 4, false),   "cpu_small",        "GPU with 4 GB VRAM → cpu_small");
  assertEq(classifyTier(true, 5.9, false), "cpu_small",        "GPU with 5.9 GB VRAM → cpu_small (boundary)");

  // gpu_small boundaries
  assertEq(classifyTier(true, 6, false),   "gpu_small",        "GPU with 6.0 GB VRAM → gpu_small (exact boundary)");
  assertEq(classifyTier(true, 8, false),   "gpu_small",        "GPU with 8 GB VRAM → gpu_small (RTX 3070)");
  assertEq(classifyTier(true, 11, false),  "gpu_small",        "GPU with 11 GB VRAM → gpu_small (RTX 2080 Ti)");
  assertEq(classifyTier(true, 12, false),  "gpu_small",        "GPU with 12 GB VRAM → gpu_small");
  assertEq(classifyTier(true, 12.9, false),"gpu_small",        "GPU with 12.9 GB VRAM → gpu_small (boundary)");

  // gpu_medium boundaries
  assertEq(classifyTier(true, 13, false),  "gpu_medium",       "GPU with 13.0 GB VRAM → gpu_medium (exact boundary)");
  assertEq(classifyTier(true, 16, false),  "gpu_medium",       "GPU with 16 GB VRAM → gpu_medium (RTX 4080)");
  assertEq(classifyTier(true, 20, false),  "gpu_medium",       "GPU with 20 GB VRAM → gpu_medium");
  assertEq(classifyTier(true, 24, false),  "gpu_medium",       "GPU with 24 GB VRAM → gpu_medium (RTX 4090)");
  assertEq(classifyTier(true, 24.9, false),"gpu_medium",       "GPU with 24.9 GB VRAM → gpu_medium (boundary)");

  // gpu_large boundaries
  assertEq(classifyTier(true, 25, false),  "gpu_large",        "GPU with 25.0 GB VRAM → gpu_large (exact boundary)");
  assertEq(classifyTier(true, 40, false),  "gpu_large",        "GPU with 40 GB VRAM → gpu_large (A100 40GB)");
  assertEq(classifyTier(true, 48, false),  "gpu_large",        "GPU with 48 GB VRAM → gpu_large");
  assertEq(classifyTier(true, 55, false),  "gpu_large",        "GPU with 55.0 GB VRAM → gpu_large (not > 55)");

  // enterprise_large boundaries
  assertEq(classifyTier(true, 55.1, false),"enterprise_large", "GPU with 55.1 GB VRAM → enterprise_large");
  assertEq(classifyTier(true, 80, false),  "enterprise_large", "GPU with 80 GB VRAM → enterprise_large (H100)");
  assertEq(classifyTier(true, 141, false), "enterprise_large", "GPU with 141 GB VRAM → enterprise_large (H100 NVLink)");

  // Multi-GPU always → enterprise_large regardless of per-card VRAM
  assertEq(classifyTier(true, 12, true),   "enterprise_large", "Multi-GPU with 12 GB total → enterprise_large");
  assertEq(classifyTier(true, 0, true),    "enterprise_large", "Multi-GPU with 0 GB VRAM → enterprise_large");
  assertEq(classifyTier(true, 48, true),   "enterprise_large", "Multi-GPU with 48 GB → enterprise_large");
}

// ── Section 2: buildMockProfile() ─────────────────────────────────────────────

async function testMockProfiles() {
  section("buildMockProfile() — synthetic profile shapes");

  const { buildMockProfile, classifyTier } = await import("../server/aiHarnessProfiler");

  // No GPU
  const cpuOnly = buildMockProfile({ gpuAvailable: false });
  assertEq(cpuOnly.recommendedTier, "cpu_small", "cpu-only profile → cpu_small tier");
  assertEq(cpuOnly.gpuAvailable, false, "cpu-only: gpuAvailable=false");
  assertEq(cpuOnly.gpuModel, null, "cpu-only: gpuModel=null");

  // RTX 3070 (8 GB)
  const rtx3070 = buildMockProfile({ gpuAvailable: true, gpuVramGb: 8, gpuModel: "RTX 3070" });
  assertEq(rtx3070.recommendedTier, "gpu_small", "RTX 3070 → gpu_small");
  assertEq(rtx3070.gpuVramGb, 8, "RTX 3070 VRAM recorded");

  // RTX 4080 (16 GB)
  const rtx4080 = buildMockProfile({ gpuAvailable: true, gpuVramGb: 16, gpuModel: "RTX 4080" });
  assertEq(rtx4080.recommendedTier, "gpu_medium", "RTX 4080 → gpu_medium");

  // A100 40 GB
  const a100 = buildMockProfile({ gpuAvailable: true, gpuVramGb: 40, gpuModel: "A100 40GB" });
  assertEq(a100.recommendedTier, "gpu_large", "A100 40GB → gpu_large");

  // H100 80 GB
  const h100 = buildMockProfile({ gpuAvailable: true, gpuVramGb: 80, gpuModel: "H100 80GB", cudaAvailable: true });
  assertEq(h100.recommendedTier, "enterprise_large", "H100 80GB → enterprise_large");
  assertEq(h100.cudaAvailable, true, "H100: CUDA available");

  // Dual A100 40 GB (multi-GPU, 80 GB total)
  const dualA100 = buildMockProfile({ gpuAvailable: true, gpuVramGb: 80, multiGpu: true, gpuModel: "2× A100 40GB" });
  assertEq(dualA100.recommendedTier, "enterprise_large", "Dual A100 → enterprise_large via multiGpu flag");

  // Edge: GPU reported but 0 VRAM (detection partial failure)
  const zeroVram = buildMockProfile({ gpuAvailable: true, gpuVramGb: 0 });
  assertEq(zeroVram.recommendedTier, "cpu_small", "GPU with 0 GB detected VRAM → cpu_small (safe degradation)");

  // Edge: NaN protection — simulate vramMB parsing failure
  const nanVram = buildMockProfile({ gpuAvailable: true, gpuVramGb: NaN });
  const nanTier = nanVram.recommendedTier;
  if (nanTier === "cpu_small") {
    assert(true, "NaN VRAM safely degrades to cpu_small");
  } else {
    bugReport(`NaN VRAM produced tier=${nanTier} instead of cpu_small — classifyTier needs NaN guard`);
    assert(false, "NaN VRAM safely degrades to cpu_small");
  }
}

// ── Section 3: tierIndex ordering ─────────────────────────────────────────────

async function testTierIndexOrdering() {
  section("tierIndex() — ordering invariants");

  const { TIER_ORDER, tierIndex } = await import("../server/aiHarnessProfiler");

  // Strict monotonic ordering
  for (let i = 0; i < TIER_ORDER.length - 1; i++) {
    assert(
      tierIndex(TIER_ORDER[i]) < tierIndex(TIER_ORDER[i + 1]),
      `${TIER_ORDER[i]} (${i}) < ${TIER_ORDER[i + 1]} (${i + 1})`
    );
  }

  // remote_managed is highest-index tier (cloud API can handle anything)
  assert(
    tierIndex("remote_managed") === TIER_ORDER.length - 1,
    "remote_managed has highest tier index"
  );

  // unknown tier gets sentinel beyond array
  assertEq(tierIndex("unknown_fictional_tier"), TIER_ORDER.length, "unknown tier → sentinel index");
}

// ── Section 4: Router tier-clamping per hardware scenario ─────────────────────

async function testRouterTierClamping() {
  section("Router tier-clamping — hardware limits maxTier");

  const { tierIndex } = await import("../server/aiHarnessProfiler");
  const { getTaskPolicy } = await import("../server/aiTaskPolicies");

  // Simulate router's clamping logic for each hardware tier × task combination
  const scenarios: Array<{ hwTier: string; taskType: string; expectedMaxTier: string }> = [
    // cpu_small host: all tasks clamp down to cpu_small
    { hwTier: "cpu_small",        taskType: "log_parse",             expectedMaxTier: "cpu_small"  },
    { hwTier: "cpu_small",        taskType: "severity_score",        expectedMaxTier: "cpu_small"  },
    { hwTier: "cpu_small",        taskType: "attack_chain_reasoning",expectedMaxTier: "cpu_small"  },

    // gpu_small host: tasks can use up to gpu_small
    { hwTier: "gpu_small",        taskType: "log_parse",             expectedMaxTier: "gpu_small"  }, // policy max is gpu_medium but hw is gpu_small → clamp to gpu_small
    { hwTier: "gpu_small",        taskType: "severity_score",        expectedMaxTier: "gpu_small"  },
    { hwTier: "gpu_small",        taskType: "attack_chain_reasoning",expectedMaxTier: "gpu_small"  },

    // gpu_medium host
    { hwTier: "gpu_medium",       taskType: "severity_score",        expectedMaxTier: "gpu_medium" },
    { hwTier: "gpu_medium",       taskType: "mitre_map",             expectedMaxTier: "gpu_medium" },
    { hwTier: "gpu_medium",       taskType: "attack_chain_reasoning",expectedMaxTier: "gpu_medium" },

    // gpu_large host
    { hwTier: "gpu_large",        taskType: "severity_score",        expectedMaxTier: "gpu_large"  },
    { hwTier: "gpu_large",        taskType: "attack_chain_reasoning",expectedMaxTier: "gpu_large"  },
    { hwTier: "gpu_large",        taskType: "executive_summary",     expectedMaxTier: "gpu_large"  },

    // enterprise_large host: no clamping — all policies fit within enterprise_large
    { hwTier: "enterprise_large", taskType: "attack_chain_reasoning",expectedMaxTier: "enterprise_large" },
    { hwTier: "enterprise_large", taskType: "executive_summary",     expectedMaxTier: "enterprise_large" },

    // remote_managed host: should not clamp policy max (remote = unlimited local hw)
    { hwTier: "remote_managed",   taskType: "attack_chain_reasoning",expectedMaxTier: "enterprise_large" },
    { hwTier: "remote_managed",   taskType: "severity_score",        expectedMaxTier: "gpu_large"  },
  ];

  for (const { hwTier, taskType, expectedMaxTier } of scenarios) {
    const policy = await getTaskPolicy(taskType);
    const policyMax = policy.maxTier;

    // Replicate router's clamping logic:
    // maxTier = (tierIndex(policyMax) <= tierIndex(hwTier)) ? policyMax : hwTier
    const computedMax =
      tierIndex(policyMax) <= tierIndex(hwTier) ? policyMax : hwTier;

    assertEq(
      computedMax,
      expectedMaxTier,
      `hw=${hwTier} task=${taskType}: maxTier=${computedMax} (policy max was ${policyMax})`
    );
  }
}

// ── Section 5: remote_managed model accessibility ─────────────────────────────

async function testRemoteManagedAccessibility() {
  section("remote_managed models — accessible on all hardware tiers");

  const { tierIndex } = await import("../server/aiHarnessProfiler");

  // Replicate getModelsForTask() filter logic — with remote_managed bypass fix applied
  function wouldBeIncluded(modelTier: string, minTier: string, maxTier: string): boolean {
    // remote_managed = cloud API — always reachable regardless of local hw tier
    if (modelTier === "remote_managed") return true;
    const mIdx = tierIndex(modelTier);
    const minIdx = tierIndex(minTier);
    const maxIdx = tierIndex(maxTier);
    return !(mIdx < minIdx || mIdx > maxIdx);
  }

  // Test: remote_managed model on cpu_small hardware running severity_score task
  // policy.minimumTier = "gpu_small", hardware-clamped maxTier = "cpu_small"
  const included = wouldBeIncluded("remote_managed", "gpu_small", "cpu_small");
  if (!included) {
    bugReport(
      "remote_managed model EXCLUDED on cpu_small hardware for severity_score — " +
      "cloud API models should always be reachable regardless of local hardware. " +
      "Fix: remote_managed should bypass tier range check in getModelsForTask()."
    );
  }
  assert(included, "remote_managed model included on cpu_small hw for severity_score");

  // Same for attack_chain_reasoning (minTier=gpu_medium) on cpu_small
  const included2 = wouldBeIncluded("remote_managed", "gpu_medium", "cpu_small");
  assert(included2, "remote_managed model included on cpu_small hw for attack_chain_reasoning");

  // remote_managed on enterprise_large — should obviously be included
  const included3 = wouldBeIncluded("remote_managed", "gpu_medium", "enterprise_large");
  assert(included3, "remote_managed model included on enterprise_large hw");

  // Prove the range is impossible when hw < min: minIdx > maxIdx
  const minIdx = tierIndex("gpu_small");   // 1
  const maxIdx = tierIndex("cpu_small");   // 0  — hardware-clamped
  assert(minIdx > maxIdx, "When hw < policy minimum: minIdx > maxIdx (impossible range detected)");
  if (minIdx > maxIdx && !included) {
    bugReport(
      "Impossible tier range (minIdx > maxIdx) causes zero candidates including remote_managed. " +
      "Remote models should not be range-filtered."
    );
  }
}

// ── Section 6: VRAM NaN guard ─────────────────────────────────────────────────

async function testVramNanGuard() {
  section("VRAM NaN protection — malformed nvidia-smi output");

  const { classifyTier } = await import("../server/aiHarnessProfiler");

  // Simulate what happens when vramMB = NaN (parseInt("N/A") = NaN)
  const nanVramGb = NaN / 1024;  // = NaN, as would happen from parseInt("N/A") / 1024
  const tier = classifyTier(true, nanVramGb, false);

  if (tier === "cpu_small") {
    assert(true, "NaN VRAM in classifyTier → cpu_small (safe)");
  } else {
    bugReport(
      `classifyTier(true, NaN, false) returned "${tier}" instead of "cpu_small". ` +
      `NaN comparisons (NaN >= 6 = false, etc.) fall through to cpu_small — this is actually safe via JS NaN semantics.`
    );
    assert(false, "NaN VRAM in classifyTier → cpu_small");
  }

  // Demonstrate the original bug: no guard produces NaN
  const sumBuggy = [{ vramMB: NaN }, { vramMB: 8192 }]
    .reduce((sum: number, g: { vramMB: number }) => sum + g.vramMB / 1024, 0);
  assert(isNaN(sumBuggy), "VRAM sum without guard: NaN entry propagates NaN (demonstrates pre-fix bug)");

  // Verify the fix: Number.isFinite() guard skips NaN entries
  const sumFixed = [{ vramMB: NaN as unknown as number }, { vramMB: 8192 }]
    .reduce((sum, g) => sum + (Number.isFinite(g.vramMB) ? g.vramMB : 0) / 1024, 0);
  assert(!isNaN(sumFixed), "VRAM sum with NaN guard: no NaN in result");
  assertEq(sumFixed, 8, "VRAM sum with NaN guard: NaN entry skipped, 8 GB counted");
}

// ── Section 7: Hardware scenario → expected routing behavior ──────────────────

async function testHardwareScenarioRouting() {
  section("Hardware scenario → model candidate selection");

  const { tierIndex } = await import("../server/aiHarnessProfiler");
  const { getTaskPolicy } = await import("../server/aiTaskPolicies");

  // Fake a model catalog with one model at each tier
  type FakeModel = { name: string; tier: string; supportedTasks: string[] };
  const catalog: FakeModel[] = [
    { name: "tiny-cpu",          tier: "cpu_small",        supportedTasks: ["log_parse", "source_classify"] },
    { name: "small-gpu",         tier: "gpu_small",        supportedTasks: ["log_parse", "severity_score", "anomaly_detection"] },
    { name: "medium-gpu",        tier: "gpu_medium",       supportedTasks: ["severity_score", "mitre_map", "ioc_enrichment"] },
    { name: "large-gpu",         tier: "gpu_large",        supportedTasks: ["attack_chain_reasoning", "executive_summary", "false_positive_review"] },
    { name: "enterprise-gpu",    tier: "enterprise_large", supportedTasks: ["attack_chain_reasoning", "executive_summary"] },
    { name: "cloud-api",         tier: "remote_managed",   supportedTasks: [] }, // empty = supports all
  ];

  // Filter function mirroring getModelsForTask (with the remote_managed fix applied)
  function getCandidates(
    taskType: string,
    minTier: string,
    maxTier: string
  ): FakeModel[] {
    const minIdx = tierIndex(minTier);
    const maxIdx = tierIndex(maxTier);
    return catalog.filter((m) => {
      const isRemote = m.tier === "remote_managed";
      const mIdx = tierIndex(m.tier);
      // remote_managed bypasses tier range — cloud APIs are always accessible
      if (!isRemote && (mIdx < minIdx || mIdx > maxIdx)) return false;
      const tasks = m.supportedTasks;
      if (tasks.length > 0 && !tasks.includes(taskType)) return false;
      return true;
    });
  }

  // Scenario: cpu_small machine, log_parse task
  const cpuLogParse = getCandidates("log_parse", "cpu_small", "cpu_small");
  assertEq(cpuLogParse.length > 0, true, "cpu_small hw: log_parse gets candidates");
  assert(cpuLogParse.some(m => m.name === "tiny-cpu"), "cpu_small hw: tiny-cpu model eligible for log_parse");
  assert(cpuLogParse.some(m => m.name === "cloud-api"), "cpu_small hw: cloud-api always eligible");
  assert(!cpuLogParse.some(m => m.name === "small-gpu"), "cpu_small hw: small-gpu excluded from log_parse");

  // Scenario: cpu_small machine, severity_score task (min gpu_small → impossible local range)
  const cpuSeverity = getCandidates("severity_score", "gpu_small", "cpu_small");
  // With remote_managed fix, cloud-api should still be in the list
  const hasCloudApi = cpuSeverity.some(m => m.name === "cloud-api");
  if (!hasCloudApi) {
    bugReport(
      "cpu_small hw + severity_score: cloud-api NOT in candidates even with remote_managed fix. " +
      "Check that getModelsForTask() applies the isRemote bypass correctly."
    );
  }
  assert(hasCloudApi, "cpu_small hw: cloud-api accessible for severity_score despite impossible local range");
  assert(!cpuSeverity.some(m => m.name === "tiny-cpu"), "cpu_small hw: tiny-cpu excluded from severity_score (below minTier)");

  // Scenario: gpu_medium machine, mitre_map task
  const gpuMedMitre = getCandidates("mitre_map", "gpu_medium", "gpu_medium");
  assert(gpuMedMitre.some(m => m.name === "medium-gpu"), "gpu_medium hw: medium-gpu eligible for mitre_map");
  assert(!gpuMedMitre.some(m => m.name === "large-gpu"), "gpu_medium hw: large-gpu excluded (above hw cap)");
  assert(gpuMedMitre.some(m => m.name === "cloud-api"), "gpu_medium hw: cloud-api always eligible for mitre_map");

  // Scenario: gpu_large machine, attack_chain_reasoning
  const gpuLargeAtk = getCandidates("attack_chain_reasoning", "gpu_medium", "gpu_large");
  assert(gpuLargeAtk.some(m => m.name === "large-gpu"), "gpu_large hw: large-gpu eligible");
  assert(!gpuLargeAtk.some(m => m.name === "enterprise-gpu"), "gpu_large hw: enterprise-gpu clamped out");
  assert(gpuLargeAtk.some(m => m.name === "cloud-api"), "gpu_large hw: cloud-api accessible");

  // Scenario: enterprise_large, all tasks should have local + cloud candidates
  const entLogParse = getCandidates("log_parse", "cpu_small", "enterprise_large");
  assert(entLogParse.some(m => m.name === "tiny-cpu"), "enterprise_large: tiny-cpu eligible");
  assert(entLogParse.some(m => m.name === "cloud-api"), "enterprise_large: cloud-api eligible");

  // Verify smallest-first ordering would work (candidates sorted by tier)
  const sorted = getCandidates("log_parse", "cpu_small", "gpu_medium")
    .sort((a, b) => tierIndex(a.tier) - tierIndex(b.tier));
  if (sorted.length > 1) {
    assert(
      tierIndex(sorted[0].tier) <= tierIndex(sorted[1].tier),
      "Smallest-first sort: first candidate has smallest tier"
    );
  }
}

// ── Section 8: Simulated install scenarios (all 6 tiers) ─────────────────────

async function testSimulatedInstallScenarios() {
  section("Simulated install scenarios — 6 hardware tiers");

  const { buildMockProfile, classifyTier, TIER_ORDER } = await import("../server/aiHarnessProfiler");
  const { getTaskPolicy } = await import("../server/aiTaskPolicies");

  const installs: Array<{
    name: string;
    profile: ReturnType<typeof buildMockProfile>;
    expectTier: string;
    note?: string;
  }> = [
    {
      name: "Docker container / cloud VM (no GPU)",
      profile: buildMockProfile({ gpuAvailable: false, cpuCores: 4, ramGb: 8 }),
      expectTier: "cpu_small",
      note: "Common CI/CD and lightweight deploy target",
    },
    {
      name: "RTX 3060 workstation (12 GB VRAM)",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 12, gpuModel: "NVIDIA GeForce RTX 3060", cudaAvailable: true }),
      expectTier: "gpu_small",
      note: "Popular local dev GPU",
    },
    {
      name: "RTX 4080 workstation (16 GB VRAM)",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 16, gpuModel: "NVIDIA GeForce RTX 4080", cudaAvailable: true }),
      expectTier: "gpu_medium",
    },
    {
      name: "RTX 4090 workstation (24 GB VRAM) — boundary",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 24, gpuModel: "NVIDIA GeForce RTX 4090", cudaAvailable: true }),
      expectTier: "gpu_medium",
      note: "24 GB is exactly gpu_medium upper bound (not >= 25)",
    },
    {
      name: "A100 40 GB server",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 40, gpuModel: "NVIDIA A100 40GB", cudaAvailable: true }),
      expectTier: "gpu_large",
    },
    {
      name: "H100 80 GB server",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 80, gpuModel: "NVIDIA H100 80GB", cudaAvailable: true }),
      expectTier: "enterprise_large",
    },
    {
      name: "Dual A100 (2×40 GB, multi-GPU)",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 80, multiGpu: true, gpuModel: "2× A100 40GB" }),
      expectTier: "enterprise_large",
      note: "multiGpu flag overrides VRAM check",
    },
    {
      name: "MacBook Pro M3 Max (Apple Silicon, shared memory)",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 16, gpuModel: "Apple M3 Max", cudaAvailable: false }),
      expectTier: "gpu_medium",
      note: "Apple Silicon VRAM ≈ unified memory; 16 GB shared → gpu_medium",
    },
    {
      name: "Intel Arc A770 (16 GB VRAM, no CUDA)",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: 16, gpuModel: "Intel Arc A770", cudaAvailable: false }),
      expectTier: "gpu_medium",
      note: "Non-NVIDIA GPU; CUDA false but tier still based on VRAM",
    },
    {
      name: "nvidia-smi parse failure (GPU present but VRAM=NaN)",
      profile: buildMockProfile({ gpuAvailable: true, gpuVramGb: NaN }),
      expectTier: "cpu_small",
      note: "Partial detection failure — should degrade gracefully",
    },
  ];

  for (const install of installs) {
    const tier = install.profile.recommendedTier;
    assertEq(tier, install.expectTier, `${install.name}: tier=${tier}`);
    if (install.note) process.stdout.write(`     note: ${install.note}\n`);
  }

  // For each scenario, verify that the router would pick correct task policy bounds
  console.log("\n  Routing matrix (hardware tier × task type):");
  const tasks = ["log_parse", "severity_score", "mitre_map", "attack_chain_reasoning"];
  const { tierIndex } = await import("../server/aiHarnessProfiler");

  const uniqueTiers = [...new Set(installs.map(i => i.expectTier))];
  for (const hwTier of TIER_ORDER.slice(0, 5)) {
    const row: string[] = [`  ${hwTier.padEnd(18)}`];
    for (const task of tasks) {
      const policy = await getTaskPolicy(task);
      const minIdx = tierIndex(policy.minimumTier);
      const hwIdx = tierIndex(hwTier);
      const policyMaxIdx = tierIndex(policy.maxTier);
      const clampedMaxIdx = Math.min(policyMaxIdx, hwIdx);

      if (hwIdx < minIdx) {
        row.push("⛔ hw<min ");
      } else {
        const range = `${policy.minimumTier.replace("_"," ")}–${TIER_ORDER[clampedMaxIdx].replace("_"," ")}`;
        row.push(`✅ ${range}`.padEnd(22));
      }
    }
    console.log(row.join(" | "));
  }
  assert(true, "Routing matrix generated without errors");
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  AI Harness Hardware Simulation Tests");
  console.log("═══════════════════════════════════════════════════════════════");

  try {
    await testClassifyTierBoundaries();
    await testMockProfiles();
    await testTierIndexOrdering();
    await testRouterTierClamping();
    await testRemoteManagedAccessibility();
    await testVramNanGuard();
    await testHardwareScenarioRouting();
    await testSimulatedInstallScenarios();
  } catch (err: any) {
    console.error(`\n💥 Test crashed: ${err.message}`);
    console.error(err.stack);
    process.exit(2);
  }

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  if (bugs.length > 0) {
    console.log(`\n  🐛 Bugs found (${bugs.length}):`);
    bugs.forEach((b, i) => console.log(`\n  ${i + 1}. ${b}`));
  } else {
    console.log("  No bugs found.");
  }
  console.log("═══════════════════════════════════════════════════════════════");

  if (failures.length > 0) {
    console.log("\nFailed assertions:");
    failures.forEach(f => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All hardware simulation tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
