/**
 * The eight-step first-run wizard recorded nothing, and said it had.
 *
 * `POST /api/onboarding/complete-step` built a progress object in memory and
 * returned it — `id: \`onb_${userId}\``, `completedSteps: [stepNumber]`,
 * timestamps of `now` — and never touched `onboarding_progress`. Every step
 * answered 200 with a convincing shape, so the wizard advanced. The sibling GET
 * reads the REAL row, so the next reload showed an operator who had completed
 * seven steps that they had completed none, and the eight steps of setup they
 * had typed in were gone.
 *
 * `storage.completeOnboardingStep` had been implemented against the real table
 * the whole time, with **zero callers**. That is the tell: a fabricated
 * response and a working implementation sitting side by side, and no test in
 * the suite that asked which one the route used. This file is that test.
 *
 * Two more defects in the same flow, both reachable only once persistence
 * worked at all:
 *
 *   • Completing the final step advanced `currentStep` to `totalSteps + 1`, so
 *     a finished record rendered "Step 9 of 8" with an empty wizard body.
 *   • **Launch ExSIEM** was `onClick={() => window.location.href = "/"}` — it
 *     navigated without completing step 8, leaving onboarding at 7 of 8
 *     permanently on an account that had finished it.
 *
 * The completion logic is exercised directly against a fake storage layer (no
 * database, so it runs everywhere); the route and the button are pinned at the
 * source, since neither runs without a live instance.
 *
 * Run: npx tsx tests/onboarding-progress-persistence.test.ts
 */
// The completion logic is pure map-and-cap arithmetic, but it lives on
// DatabaseStorage, whose module graph reaches server/db.ts — which throws on an
// unset DATABASE_URL at import time. Same stub the other no-DB behavioural
// tests use; the pool is constructed lazily and never connected here.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();
const storageSrc = readFileSync(join(ROOT, "server", "storage.ts"), "utf8");
const page = readFileSync(join(ROOT, "client", "src", "pages", "onboarding.tsx"), "utf8");
const completeStepRaw = routes.slice(
  routes.indexOf('app.post("/api/onboarding/complete-step"'),
  routes.indexOf('app.get("/api/custom-dashboards"'),
);
// Comment lines are stripped before matching: the fix's own notes quote the
// fabricated shapes they replaced, and an assertion that trips over the
// explanation of the bug is not checking the code.
const completeStep = completeStepRaw.split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");

console.log("\n=== the completion route writes to storage ===");
{
  ok(completeStep.length > 0, "POST /api/onboarding/complete-step located");
  ok(/storage\.completeOnboardingStep\(/.test(completeStep),
    "…and calls storage.completeOnboardingStep — which existed, worked, and had no callers");
  ok(!/id:\s*`onb_\$\{userId\}`/.test(completeStep),
    "…the fabricated `onb_<userId>` record is gone");
  ok(!/completedSteps:\s*\[stepNumber\]/.test(completeStep),
    "…as is `completedSteps: [stepNumber]`, which claimed exactly one completed step no matter what came before");
  ok(/createOnboardingProgress/.test(completeStep),
    "a completion posted before the first GET creates the row rather than recording nothing");
  ok(/status\(500\)/.test(completeStep),
    "…and a write that still fails reports the failure, instead of answering 200 with an invented success");
}

console.log("\n=== the step number is validated as a step number ===");
{
  ok(/Number\.isInteger\(stepNumber\)/.test(completeStep),
    "stepNumber must be an integer — `!stepNumber || typeof !== 'number'` accepted 3.5 and -1 while rejecting 0");
  ok(/stepNumber < 1/.test(completeStep) && /stepNumber > ONBOARDING_TOTAL_STEPS/.test(completeStep),
    "…and within the wizard's range");
  ok(/const ONBOARDING_TOTAL_STEPS = \d+/.test(routes),
    "…against a named constant, not a magic 8 repeated in three places");
}

console.log("\n=== completing the last step leaves a valid record ===");
{
  // The real completion logic, run against an in-memory row. This is the
  // function the route was not calling.
  const { DatabaseStorage } = await import("../server/storage");
  const rows = new Map<string, any>();
  const fake: any = Object.create(DatabaseStorage.prototype);
  fake.getOnboardingProgress = async (userId: string) => rows.get(userId) ?? null;
  fake.updateOnboardingProgress = async (userId: string, patch: any) => {
    const next = { ...rows.get(userId), ...patch };
    rows.set(userId, next);
    return next;
  };

  rows.set("u1", { userId: "u1", currentStep: 1, totalSteps: 8, completedSteps: [], stepData: {}, isCompleted: false });

  for (let step = 1; step <= 7; step++) {
    await fake.completeOnboardingStep("u1", step, { answered: step });
  }
  let row = rows.get("u1");
  ok(row.completedSteps.length === 7, `seven completions accumulate  [${row.completedSteps.join(",")}]`);
  ok(row.currentStep === 8, `…and the wizard sits on step 8  [${row.currentStep}]`);
  ok(row.isCompleted === false, "…not yet complete");
  ok(row.stepData[3]?.answered === 3, "…with each step's answers kept, not overwritten by the next step");

  await fake.completeOnboardingStep("u1", 8, { answered: 8 });
  row = rows.get("u1");
  ok(row.isCompleted === true, "the eighth completion completes the record");
  ok(row.currentStep === 8,
    `…and currentStep stays at the last VALID step  [${row.currentStep}] — it used to become 9, rendering "Step 9 of 8" with an empty body`);
  ok(row.currentStep <= row.totalSteps, "…never past totalSteps");
  ok(row.completedAt instanceof Date, "…and the completion is timestamped");

  // Re-completing a step already done must not duplicate it or rewind.
  await fake.completeOnboardingStep("u1", 5, { answered: "again" });
  row = rows.get("u1");
  ok(new Set(row.completedSteps).size === row.completedSteps.length, "re-completing a step does not duplicate it");
  ok(row.currentStep === 8, "…and does not rewind a finished wizard");

  // A record whose wizard has a different length must respect its own count.
  rows.set("u2", { userId: "u2", currentStep: 1, totalSteps: 3, completedSteps: [1, 2], stepData: {}, isCompleted: false });
  await fake.completeOnboardingStep("u2", 3);
  ok(rows.get("u2").currentStep === 3 && rows.get("u2").isCompleted === true,
    "a record with its own totalSteps is capped at ITS last step, not at a hardcoded 8");
}

console.log("\n=== Launch completes the final step before it navigates ===");
{
  const launch = page.slice(page.indexOf('data-testid="button-launch"') - 600, page.indexOf('data-testid="button-launch"') + 200);
  ok(!/onClick=\{\(\) => window\.location\.href = "\/"\}/.test(launch),
    "the launch button no longer redirects on its own, leaving step 8 unrecorded forever");
  ok(/onClick=\{handleNext\}/.test(launch),
    "…it completes the step through the same handler every other step uses");
  ok(/disabled=\{isLoading\}/.test(launch), "…and cannot be pressed twice while the completion is in flight");

  const onSuccess = page.slice(page.indexOf("onSuccess: (_, variables)"), page.indexOf("onError:"));
  ok(/stepNumber >= ONBOARDING_STEPS\.length[\s\S]{0,200}window\.location\.href = "\/"/.test(onSuccess),
    "…and the navigation happens in the mutation's success path, so a failed save keeps the operator on the wizard");
}

console.log("\n=== the OTHER exit from step 8 completes it too ===");
{
  // Fixing the footer button left a second door open: the launch step's own
  // body carries a "Go to Dashboard" button, and it was still a raw
  // `window.location.href = "/"`. An operator who pressed the obvious green
  // button in the middle of the page instead of the one in the footer got the
  // original defect back — 7 of 8, permanently.
  const idx = page.indexOf('data-testid="button-go-to-dashboard"');
  ok(idx > 0, "the launch step's Go to Dashboard button located");
  const goto = page.slice(idx - 400, idx + 300);
  ok(!/window\.location\.href/.test(goto),
    "…it does not navigate on its own, bypassing the completion the footer button performs");
  ok(/onClick=\{onFinish\}/.test(goto),
    "…it runs the same completion handler, so either exit records step 8");
  ok(/disabled=\{isLoading\}/.test(goto), "…and is disabled while that completion is in flight");

  // onFinish/isLoading have to actually reach the step, or the assertions above
  // pass against a prop that is never passed.
  ok(/<LaunchStep[^>]*onFinish=\{handleNext\}/.test(page),
    "…and the dispatcher passes handleNext as onFinish, not a local navigation");
  ok(/<LaunchStep[^>]*isLoading=\{isLoading\}/.test(page), "…and passes the in-flight state through");
}

console.log("\n=== the launch step does not certify what it has not checked ===");
{
  const launchStep = page.slice(page.indexOf("function LaunchStep("));
  // Strip JSX comment blocks as well as line comments: the fix's own note
  // quotes the sentence it replaced, and an assertion that trips over the
  // explanation of the defect is not checking the rendered copy.
  const body = launchStep
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, "")
    .split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");
  ok(!/ready for production use/.test(body),
    "the unconditional \"ready for production use\" claim is gone — the wizard ingests no log, delivers no alert and reaches no model, so it cannot certify any of them");
  // The pages are reached either as static links in the step (the 2.1093.0
  // shape) or through the readiness card, whose conditions carry the hrefs
  // from server/readiness.ts — the step must render the card for that to count.
  const readinessSrc = readFileSync(join(ROOT, "server", "readiness.ts"), "utf8");
  const viaCard = /<ReadinessCard\s*\/>/.test(body)
    && /href: "\/log-sources(?:\?tab=add)?"/.test(readinessSrc) && /href: "\/notifications"/.test(readinessSrc) && /href: "\/ai-models"/.test(readinessSrc);
  ok((/log-sources/.test(body) && /notifications/.test(body) && /ai-models/.test(body)) || viaCard,
    "…and the step points at the pages that can actually verify telemetry, alert delivery and AI reachability (statically, or through the readiness card's conditions)");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
