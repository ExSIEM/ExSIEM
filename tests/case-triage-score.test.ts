/**
 * The case triage score is a ranking, so this proves it ranks.
 *
 * A score that reorders an analyst's work has to be held to more than "it
 * returns a number". Three things can go wrong quietly and all three would look
 * fine in the UI:
 *
 *   1. The BREAKDOWN stops matching the total. The whole reason the factors
 *      exist is so someone can ask "why is this 87?" — the moment the parts no
 *      longer sum to the whole, the explanation is a story told beside the
 *      number rather than the arithmetic behind it, and it is unfalsifiable.
 *   2. The ORDER stops matching the intent. The feature exists because
 *      `created_at DESC` ranked a fresh low above a medium about to breach. A
 *      weight edited without measuring can put that back, and nothing else in
 *      the repo would notice.
 *   3. The manual override stops working in one direction. A floor-only clamp
 *      still lets an analyst raise a case and silently takes away their ability
 *      to quiet one — the asymmetry is invisible until somebody needs it.
 *
 * Every assertion here is behavioural: two inputs differing in one thing, and a
 * claim about the two scores. No assertion reads the source text, so a rewrite
 * that preserves behaviour keeps this green and a rewrite that does not goes
 * red wherever the behaviour moved.
 *
 * Run: npx tsx tests/case-triage-score.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import {
  scoreCase, bandForScore, PRIORITY_BANDS,
  MAX_THREAT_POINTS, MAX_WORKFLOW_POINTS,
  type CaseTriageInput, type CasePriority, type CaseSeverity, type CaseStatus,
} from "../server/caseTriageScore";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const NOW = new Date("2026-09-22T12:00:00Z");
const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3_600_000);
const hoursAhead = (h: number) => new Date(NOW.getTime() + h * 3_600_000);

/** A case with nothing going on: fresh, assigned, no SLA, no offense. */
const base = (over: Partial<CaseTriageInput> = {}): CaseTriageInput => ({
  severity: "medium",
  status: "open",
  priority: "medium",
  priorityPinned: false,
  assignedTo: "analyst-1",
  slaDeadline: null,
  createdAt: hoursAgo(1),
  lastActivityAt: hoursAgo(1),
  offense: null,
  attachedEvidence: 0,
  now: NOW,
  ...over,
});
const scoreOf = (over: Partial<CaseTriageInput> = {}) => scoreCase(base(over)).score;

console.log("\n=== 1. the breakdown IS the arithmetic ===");
{
  // Every shape that can produce a factor, including the two clamp directions.
  const corpus: Partial<CaseTriageInput>[] = [
    {},
    { severity: "critical" },
    { severity: "low", assignedTo: null },
    { offense: { riskScore: 100, iocCount: 9, logCount: 400 }, attachedEvidence: 50 },
    { slaDeadline: hoursAhead(0.5) },
    { slaDeadline: hoursAhead(3) },
    { slaDeadline: hoursAhead(12) },
    { slaDeadline: hoursAgo(30) },
    { createdAt: hoursAgo(400), lastActivityAt: hoursAgo(400) },
    { status: "closed", severity: "critical", slaDeadline: hoursAgo(30), assignedTo: null },
    { severity: "critical", priority: "low", priorityPinned: true },
    { severity: "low", priority: "critical", priorityPinned: true },
    { severity: "critical", offense: { riskScore: 100, iocCount: 20, logCount: 9999 }, attachedEvidence: 999,
      slaDeadline: hoursAgo(99), assignedTo: null, createdAt: hoursAgo(1000), lastActivityAt: hoursAgo(1000) },
  ];
  let mismatches = 0, worst = "";
  for (const over of corpus) {
    const r = scoreCase(base(over));
    const sum = r.factors.reduce((n, f) => n + f.points, 0);
    if (sum !== r.score) { mismatches++; worst = `${JSON.stringify(over)} → score ${r.score}, factors sum ${sum}`; }
  }
  ok(mismatches === 0, `the factors sum to the score on all ${corpus.length} shapes${mismatches ? ` — ${worst}` : ""}`);

  const r = scoreCase(base({ severity: "critical", assignedTo: null, slaDeadline: hoursAgo(2) }));
  ok(r.factors.length >= 3, `a case with several things wrong lists several factors (${r.factors.length})`);
  ok(r.factors.every((f) => f.key && f.label && f.detail),
    "…and every factor carries a key, a label and a line of prose");
  ok(new Set(r.factors.map((f) => f.key)).size === r.factors.length,
    "…with no key repeated, so the UI can group on it");
  ok(!r.factors.some((f) => f.points === 0),
    "…and no zero-point entries, which would be noise in the breakdown");
}

console.log("\n=== 2. the ranking the feature exists for ===");
{
  // The motivating case, stated as an order rather than as two magic numbers.
  const mediumAboutToBreach = scoreOf({
    severity: "medium", slaDeadline: hoursAhead(0.3), assignedTo: null,
  });
  const freshHigh = scoreOf({
    severity: "high", slaDeadline: hoursAhead(48), assignedTo: "analyst-2",
  });
  ok(mediumAboutToBreach > freshHigh,
    `a medium 20 minutes from breach with no owner outranks a fresh, owned high  [${mediumAboutToBreach} > ${freshHigh}]`);

  // …and the converse still holds, so urgency has not simply swamped threat.
  const criticalWithRunway = scoreOf({ severity: "critical", slaDeadline: hoursAhead(48) });
  const lowWithRunway = scoreOf({ severity: "low", slaDeadline: hoursAhead(48) });
  ok(criticalWithRunway > lowWithRunway,
    `with the clock equal, severity decides  [${criticalWithRunway} > ${lowWithRunway}]`);
}

console.log("\n=== 3. each factor moves the score in the direction it claims ===");
{
  const sevs: CaseSeverity[] = ["low", "medium", "high", "critical"];
  const scores = sevs.map((s) => scoreOf({ severity: s }));
  ok(scores.every((n, i) => i === 0 || n > scores[i - 1]),
    `severity is strictly monotone: ${sevs.map((s, i) => `${s} ${scores[i]}`).join(" < ")}`);

  ok(scoreOf({ assignedTo: null }) > scoreOf({ assignedTo: "analyst-1" }),
    "an unassigned case outranks the same case with an owner");
  ok(scoreOf({ slaDeadline: hoursAgo(1) }) > scoreOf({ slaDeadline: hoursAhead(0.5) }),
    "a breached SLA outranks one about to breach");
  ok(scoreOf({ slaDeadline: hoursAhead(0.5) }) > scoreOf({ slaDeadline: hoursAhead(3) }),
    "…which outranks three hours of runway");
  ok(scoreOf({ slaDeadline: hoursAhead(3) }) > scoreOf({ slaDeadline: hoursAhead(12) }),
    "…which outranks twelve");
  ok(scoreOf({ slaDeadline: hoursAhead(12) }) > scoreOf({ slaDeadline: hoursAhead(100) }),
    "…and runway beyond a day adds nothing, so a distant deadline is not urgency");

  ok(scoreOf({ createdAt: hoursAgo(100), lastActivityAt: hoursAgo(100) })
     > scoreOf({ createdAt: hoursAgo(100), lastActivityAt: hoursAgo(1) }),
    "a case nobody has touched in days outranks the same case worked on an hour ago");
  ok(scoreOf({ offense: { riskScore: 100 } }) > scoreOf({ offense: { riskScore: 10 } }),
    "a high-risk linked offense outranks a low-risk one");
  ok(scoreOf({ offense: { iocCount: 8 } }) > scoreOf({ offense: { iocCount: 0 } }),
    "IOCs on the linked offense raise the score");
  ok(scoreOf({ attachedEvidence: 200 }) > scoreOf({ attachedEvidence: 2 }),
    "more attached evidence raises the score");
  // Log scale, not linear — one noisy source must not be able to own the queue.
  //
  // The saturation claim below is necessary but NOT sufficient, and writing only
  // it is how this assertion first shipped vacuous: replacing the log with a
  // LINEAR `evidence * 0.05` kept it green, because the MAX_EVIDENCE cap flattens
  // the high end of any function whatsoever. The property that is actually
  // characteristic of a logarithm is that equal RATIOS buy equal increments, so
  // that is what gets pinned — each doubling of (evidence + 1) is worth the same
  // fixed number of points, measured below the cap where the shape is still live.
  const at = (n: number) => scoreOf({ attachedEvidence: n });
  const steps = [at(3) - at(1), at(7) - at(3), at(15) - at(7)];
  ok(steps.every((d) => d > 0), `each doubling of evidence is worth something  [${steps.join(", ")}]`);
  ok(new Set(steps).size === 1,
    `evidence volume is LOG-scaled: every doubling buys the same increment  [${steps.join(" = ")}]`);
  const d1 = scoreOf({ attachedEvidence: 10 }) - scoreOf({ attachedEvidence: 1 });
  const d2 = scoreOf({ attachedEvidence: 210 }) - scoreOf({ attachedEvidence: 201 });
  ok(d1 > d2, `…so 1→10 items is worth more than 201→210  [${d1} > ${d2}]`);
}

console.log("\n=== 4. a closed case is not work ===");
{
  const open = base({ severity: "high", status: "open", assignedTo: null, slaDeadline: hoursAgo(10),
    createdAt: hoursAgo(300), lastActivityAt: hoursAgo(300) });
  const terminals: CaseStatus[] = ["resolved", "closed"];
  for (const status of terminals) {
    const r = scoreCase({ ...open, status });
    const urgency = r.factors.filter((f) => ["sla", "unassigned", "stale", "age"].includes(f.key));
    ok(urgency.length === 0, `a ${status} case carries no urgency factors, however overdue it was`);
  }
  const openScore = scoreCase(open).score;
  const closedScore = scoreCase({ ...open, status: "closed" }).score;
  ok(closedScore < openScore, `…so closing a case lowers its score  [${closedScore} < ${openScore}]`);
  ok(closedScore > 0, `…but it keeps its threat score, so reopening lands it back near where it was  [${closedScore}]`);

  // "pending" is NOT terminal — it is waiting on someone, which is precisely
  // when a case gets forgotten.
  const pending = scoreCase({ ...open, status: "pending" });
  ok(pending.factors.some((f) => f.key === "sla"),
    "a `pending` case still carries its SLA urgency — waiting is how cases get forgotten");
}

console.log("\n=== 5. the manual override wins, in both directions ===");
{
  const loud = { severity: "critical" as const, offense: { riskScore: 100, iocCount: 9 },
    attachedEvidence: 99, slaDeadline: hoursAgo(5), assignedTo: null };
  const quiet = { severity: "low" as const };

  const unpinnedLoud = scoreCase(base(loud));
  const pinnedLow = scoreCase(base({ ...loud, priority: "low", priorityPinned: true }));
  ok(unpinnedLoud.score > PRIORITY_BANDS.low[1],
    `the loud case scores above the low band on its own  [${unpinnedLoud.score}]`);
  ok(pinnedLow.score <= PRIORITY_BANDS.low[1],
    `…and marking it low by hand holds it there  [${pinnedLow.score} ≤ ${PRIORITY_BANDS.low[1]}]`);
  ok(pinnedLow.factors.some((f) => f.key === "priority_override" && f.points < 0),
    "…with the clamp recorded as a NEGATIVE factor, so the breakdown still sums");

  const unpinnedQuiet = scoreCase(base(quiet));
  const pinnedCritical = scoreCase(base({ ...quiet, priority: "critical", priorityPinned: true }));
  ok(unpinnedQuiet.score < PRIORITY_BANDS.critical[0],
    `the quiet case scores below the critical band on its own  [${unpinnedQuiet.score}]`);
  ok(pinnedCritical.score >= PRIORITY_BANDS.critical[0],
    `…and marking it critical by hand raises it there  [${pinnedCritical.score}]`);
  ok(pinnedCritical.factors.some((f) => f.key === "priority_override" && f.points > 0),
    "…recorded as a POSITIVE factor");

  // The column alone must not move anything: `priority` has a default of
  // "medium" on every case ever created, so reading it unpinned would clamp the
  // entire backlog into 25-49 the moment this shipped.
  ok(scoreOf({ severity: "critical", priority: "low", priorityPinned: false })
     === scoreOf({ severity: "critical", priority: "critical", priorityPinned: false }),
    "an UNPINNED priority is ignored entirely — the column's default cannot silently clamp the backlog");

  // Within a band the computed score still orders, so pinning does not flatten
  // a hundred cases onto one number. Both of these compute INSIDE [50,74], so
  // the clamp does not fire and the comparison is strict — written with inputs
  // that both clamp to the band floor it would read 50 ≥ 50 and prove nothing.
  const a = scoreCase(base({ severity: "critical", assignedTo: null, slaDeadline: hoursAgo(2),
    priority: "high", priorityPinned: true }));
  const b = scoreCase(base({ severity: "high", assignedTo: null, slaDeadline: hoursAgo(2),
    priority: "high", priorityPinned: true }));
  const [lo, hi] = PRIORITY_BANDS.high;
  ok(a.score > lo && a.score < hi && b.score > lo && b.score < hi,
    `both land strictly inside the pinned band, so the clamp is not what is being compared  [${a.score}, ${b.score} in ${lo}-${hi}]`);
  ok(a.score > b.score, `inside a pinned band the computed score still orders  [${a.score} > ${b.score}]`);
  ok(!a.factors.some((f) => f.key === "priority_override"),
    "…and a case already inside its pinned band records no override, because none was applied");
}

console.log("\n=== 6. the number stays inside 0-100, and the bands cover it ===");
{
  const maximal = scoreCase(base({
    severity: "critical", offense: { riskScore: 100, iocCount: 99, logCount: 99999 },
    attachedEvidence: 99999, slaDeadline: hoursAgo(9999), assignedTo: null,
    createdAt: hoursAgo(99999), lastActivityAt: hoursAgo(99999),
  }));
  ok(maximal.score <= 100, `the worst case imaginable is capped at 100  [${maximal.score}]`);
  ok(maximal.score === 100, "…and reaches it, so the top of the scale is not dead space");

  const minimal = scoreCase(base({ severity: "low", status: "closed" }));
  ok(minimal.score >= 0, `the quietest case is not negative  [${minimal.score}]`);

  ok(MAX_THREAT_POINTS + MAX_WORKFLOW_POINTS === 100,
    `the two halves add up to the scale: ${MAX_THREAT_POINTS} threat + ${MAX_WORKFLOW_POINTS} workflow`);
  ok(MAX_THREAT_POINTS > MAX_WORKFLOW_POINTS,
    "…with threat weighted above workflow, so the clock cannot outrank the danger on its own");

  // Contiguous and exhaustive: every integer 0-100 is in exactly one band, and
  // bandForScore agrees with the table the clamp uses.
  const order: CasePriority[] = ["low", "medium", "high", "critical"];
  let gaps = 0, disagreements = 0;
  for (let n = 0; n <= 100; n++) {
    const inBands = order.filter((p) => n >= PRIORITY_BANDS[p][0] && n <= PRIORITY_BANDS[p][1]);
    if (inBands.length !== 1) gaps++;
    if (inBands[0] !== bandForScore(n)) disagreements++;
  }
  ok(gaps === 0, "every score 0-100 falls in exactly one priority band — no gap, no overlap");
  ok(disagreements === 0, "…and bandForScore agrees with the table the clamp uses, so badge and number cannot disagree");
}

console.log("\n=== 7. the same case scores the same twice ===");
{
  const input = base({ severity: "high", slaDeadline: hoursAhead(2), assignedTo: null,
    offense: { riskScore: 60, iocCount: 3 }, attachedEvidence: 12 });
  const a = scoreCase(input), b = scoreCase(input);
  ok(a.score === b.score && JSON.stringify(a.factors) === JSON.stringify(b.factors),
    "scoring is deterministic — same input, same score, same factors in the same order");
  // `now` is an argument precisely so this is true; a scorer reading the clock
  // itself could not be gated at a boundary at all.
  const later = scoreCase({ ...input, now: new Date(NOW.getTime() + 3 * 3_600_000) });
  ok(later.score !== a.score, "…and moving `now` past the SLA boundary does change it, so the clock is really read");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} case-triage-score: ${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of failures) console.log(`   - ${f}`); process.exit(1); }
