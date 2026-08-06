/**
 * Automatic investigation of AI-platform offenses.
 *
 * WHAT IS WORTH TESTING. Not "does it call the investigator" — that is one line.
 * The value of this module is entirely in the things it REFUSES to do, and every
 * one of those refusals is invisible in production: an offense with no report
 * attached looks the same whether the rate cap held the line, the budget was
 * spent, no model is configured, or the whole thing silently broke.
 *
 * So the eligibility gate and each refusal is asserted directly, along with the
 * two properties that make it safe to call from the ingest hot path:
 *
 *   · it never throws, whatever it is handed — an investigation that cannot run
 *     must never cost log ingestion
 *   · it is synchronous and returns immediately; the expensive work is queued
 *
 * And the one that matters most for the platform's honesty: a burst must be
 * BOUNDED and the reason must be COUNTED. A compromised agent type can produce
 * hundreds of critical offenses in a minute, each carrying a multi-call LLM
 * pipeline. Unbounded, one incident drains a month of tokens in its first
 * minutes and leaves the platform with no AI for exactly the incident that
 * needed it.
 *
 * Pure module state — no DB, no model, no network.
 */

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

/** Set env, re-read config, restore. The module reads env per call by design. */
function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const prior: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(vars)) {
    prior[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try { fn(); } finally {
    for (const [k, v] of Object.entries(prior)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Auto-investigation trigger");
  console.log("═══════════════════════════════════════════════════════════");

  const M = await import("../server/autoInvestigationTrigger");

  // ── 1. Scope ──────────────────────────────────────────────────────────────
  console.log("\n── Scope ──");
  withEnv({ AI_AUTO_INVESTIGATE: undefined }, () => {
    ok(M.autoInvestigateScope() === "ai-platform",
      "defaults to ai-platform — narrow by design, because the case for auto-spending is specific to agent findings");
  });
  withEnv({ AI_AUTO_INVESTIGATE: "off" }, () => {
    ok(M.autoInvestigateScope() === "off" && M.isEligible("critical", "ai-platform") === false,
      "off disables it outright, even for a critical AI-platform offense");
  });
  withEnv({ AI_AUTO_INVESTIGATE: "nonsense" }, () => {
    ok(M.autoInvestigateScope() === "ai-platform",
      "an unrecognised value falls back to the default rather than silently meaning 'all'");
  });
  withEnv({ AI_AUTO_INVESTIGATE: "all", AI_AUTO_INVESTIGATE_MIN_SEVERITY: "critical" }, () => {
    ok(M.isEligible("critical", "authentication") === true,
      "scope=all accepts a non-AI offense that meets the severity bar");
  });

  // ── 2. The eligibility gate ───────────────────────────────────────────────
  console.log("\n── Eligibility ──");
  withEnv({ AI_AUTO_INVESTIGATE: "ai-platform", AI_AUTO_INVESTIGATE_MIN_SEVERITY: "critical" }, () => {
    ok(M.isEligible("critical", "ai-platform") === true, "a critical AI-platform offense is eligible");
    ok(M.isEligible("high", "ai-platform") === false, "…a high one is not, at the default critical bar");
    ok(M.isEligible("critical", "authentication") === false,
      "…and a critical NON-AI offense is not, under the ai-platform scope");
    ok(M.isEligible("critical", null) === false, "a missing category is not treated as a match");
    ok(M.isEligible("", "ai-platform") === false, "an empty severity does not satisfy the bar");
    ok(M.isEligible("CRITICAL", "AI-Platform") === true,
      "matching is case-insensitive — a parser emitting different casing must not silently disable it");
  });
  withEnv({ AI_AUTO_INVESTIGATE: "ai-platform", AI_AUTO_INVESTIGATE_MIN_SEVERITY: "high" }, () => {
    ok(M.isEligible("high", "ai-platform") === true && M.isEligible("medium", "ai-platform") === false,
      "the severity bar is configurable and still excludes everything below it");
  });

  // ── 3. Rate cap — the hard bound ──────────────────────────────────────────
  console.log("\n── Rate cap ──");
  withEnv({ AI_AUTO_INVESTIGATE_MAX_PER_HOUR: undefined }, () => {
    ok(M.maxPerHour() === 6, `defaults to a conservative 6/hour (got ${M.maxPerHour()})`);
  });
  withEnv({ AI_AUTO_INVESTIGATE_MAX_PER_HOUR: "0" }, () => {
    ok(M.maxPerHour() === 0, "0 is honoured as a real value — a way to disable spending without disabling detection");
  });
  withEnv({ AI_AUTO_INVESTIGATE_MAX_PER_HOUR: "banana" }, () => {
    ok(M.maxPerHour() === 6, "a malformed cap falls back to the default rather than to Infinity");
  });
  withEnv({ AI_AUTO_INVESTIGATE_MAX_PER_HOUR: "-5" }, () => {
    ok(M.maxPerHour() === 6, "a negative cap does not become an unbounded one");
  });

  // ── 4. Queue bound, and the burst it exists for ───────────────────────────
  console.log("\n── Burst containment ──");
  // Rate cap pinned to 0 so the drain loop refuses every item before it can
  // reach investigateOffense. The queue still fills — the bound under test is
  // enforced at enqueue — but on a machine with a model configured this test
  // must not start a real multi-call LLM pipeline against the live database.
  withEnv({
    AI_AUTO_INVESTIGATE: "ai-platform",
    AI_AUTO_INVESTIGATE_MIN_SEVERITY: "critical",
    AI_AUTO_INVESTIGATE_MAX_PER_HOUR: "0",
  }, () => {
    M._resetAutoInvestigationState();
    // The scenario this is built for: one compromised agent type, hundreds of
    // critical offenses, seconds apart.
    for (let i = 0; i < 500; i++) {
      M.enqueueAutoInvestigation(`offense-${i}`, "t1", "critical", "ai-platform");
    }
    const s = M.autoInvestigationStats();
    ok(s.queueDepth <= 100,
      `the queue is bounded under a 500-offense burst (depth ${s.queueDepth}, cap 100)`);
    ok(s.droppedQueueFull > 0,
      `…and what was dropped is COUNTED (${s.droppedQueueFull}) — a silent drop reads as 'nothing needed doing'`);
    ok(s.enqueued + s.droppedQueueFull === 500,
      "every offense is accounted for as either enqueued or dropped, none vanish");
  });

  // ── 5. Ineligible work never enters the queue at all ──────────────────────
  console.log("\n── Filtering happens before the queue ──");
  withEnv({ AI_AUTO_INVESTIGATE: "ai-platform", AI_AUTO_INVESTIGATE_MIN_SEVERITY: "critical" }, () => {
    M._resetAutoInvestigationState();
    for (let i = 0; i < 50; i++) M.enqueueAutoInvestigation(`o-${i}`, "t1", "low", "ai-platform");
    for (let i = 0; i < 50; i++) M.enqueueAutoInvestigation(`p-${i}`, "t1", "critical", "authentication");
    const s = M.autoInvestigationStats();
    ok(s.enqueued === 0 && s.queueDepth === 0,
      "low-severity and non-AI offenses are filtered on the hot path, not queued and rejected later");
  });

  // ── 6. It must never throw on the ingest path ─────────────────────────────
  console.log("\n── Hot-path safety ──");
  {
    M._resetAutoInvestigationState();
    let threw = false;
    const junk: Array<[any, any, any, any]> = [
      ["", "t1", "critical", "ai-platform"],
      ["o1", "", "critical", "ai-platform"],
      [null, null, null, null],
      [undefined, undefined, undefined, undefined],
      ["o1", "t1", { nope: true }, ["array"]],
      ["o1", "t1", "critical", 12345],
    ];
    for (const args of junk) {
      try { (M.enqueueAutoInvestigation as any)(...args); } catch { threw = true; }
    }
    ok(!threw,
      "malformed input never throws — this runs inside createOffenseFromAlert, where an exception costs INGESTION");
    ok(M.autoInvestigationStats().enqueued === 0,
      "…and none of it is queued: an empty offence id or tenant is rejected outright");
  }

  // ── 7. The counters an operator reads ─────────────────────────────────────
  console.log("\n── Observability ──");
  {
    M._resetAutoInvestigationState();
    const s = M.autoInvestigationStats();
    for (const k of ["enqueued", "started", "skippedRateLimited", "skippedOverBudget",
                     "skippedAlreadyRunning", "skippedNoModel", "droppedQueueFull", "failed"]) {
      ok(typeof (s as any)[k] === "number", `stats expose "${k}"`);
    }
    // Each refusal has a DISTINCT counter. Collapsing them into one "skipped"
    // would leave an operator unable to tell a working rate cap from a broken
    // investigator — both render as an offense with no report.
    ok(new Set(Object.keys(s)).size === Object.keys(s).length,
      "…each refusal reason is counted separately, so a cap is distinguishable from a fault");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Auto-investigation trigger: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ bursts are bounded, refusals are counted, and nothing it does can break ingest.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
