/**
 * Build 57's remediation set: three onboarding defects, a queued AI narrative
 * with no terminal state, a source test that updated nothing an operator could
 * see, and a local Ollama model that could never pass its own connection test.
 *
 * Every one is a screen reporting something that did not happen, or a control
 * whose success was never written down. They are asserted here against source
 * rather than a running stack because each fix is a decision — persist instead
 * of fabricate, cap instead of overflow, poll instead of guess — and a decision
 * is what a revert removes.
 *
 * Usage: npx tsx tests/b57-remediation.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

/** The body of a route handler, from its declaration to the next one. */
function routeBody(src: string, decl: string): string {
  const at = src.indexOf(decl);
  if (at < 0) return "";
  const next = src.indexOf("\n  app.", at + decl.length);
  return src.slice(at, next > 0 ? next : at + 4000);
}

const routes = readRouteSource();
const storage = read("server/storage.ts");
const onboardingPage = read("client/src/pages/onboarding.tsx");
const productionSiem = read("server/routes/productionSiem.ts");
const logSourcesPage = read("client/src/pages/log-sources.tsx");
const offenseDetail = read("client/src/pages/offense-detail.tsx");

// ── ONB-023: completion is written down ─────────────────────────────────────
console.log("\n=== onboarding completion is persisted, not composed in memory ===");
{
  const body = routeBody(routes, 'app.post("/api/onboarding/complete-step"');
  ok(body.length > 0, "POST /api/onboarding/complete-step exists");

  // The defect: the handler built a plausible progress object — completedSteps,
  // isCompleted, timestamps — and returned it with 200 without ever writing a
  // row. Every subsequent GET correctly reported nothing done, so the wizard
  // reset itself on reload and the final screen said the user had completed no
  // steps. A success response is not a success.
  ok(/storage\.completeOnboardingStep\(/.test(body),
    "the handler calls storage.completeOnboardingStep — the response is the persisted row, not a hand-built one");
  ok(!/isCompleted:\s*stepNumber\s*>=\s*8/.test(body),
    "…and no longer derives a completion flag from the request alone");
  ok(/storage\.createOnboardingProgress\(/.test(body),
    "a completion posted before the first GET creates the row and retries rather than 404-ing the user's work");
  ok(/if\s*\(!progress\)\s*\{[\s\S]{0,300}?(throw new Error|res\.status\(500\))/.test(body),
    "…and a second failure is reported as one, rather than answered with a success the database does not agree with");

  // Validation. `!stepNumber` accepted 8.5 and rejected 0; neither matters as
  // much as the fact that an out-of-range step would be written into
  // completedSteps and counted toward completion.
  ok(/Number\.isInteger\(stepNumber\)/.test(body),
    "stepNumber must be an integer — a fractional step would be stored and counted");
  ok(/stepNumber\s*<\s*1\s*\|\|\s*stepNumber\s*>\s*(8|ONBOARDING_TOTAL_STEPS)/.test(body),
    "…and inside the workflow's own bounds");
}

// ── The three surfaces that must agree on how many steps there are ──────────
console.log("\n=== the step count is the same number everywhere ===");
{
  // The server validates 1..8, the client renders ONBOARDING_STEPS, and storage
  // reads totalSteps off the row. If the client ever grows a ninth step, the
  // server rejects it and onboarding can never complete — a deadlock with no
  // error anyone would connect to a step count. Pin them together.
  const stepCount = (() => {
    const m = /const ONBOARDING_STEPS[^=]*=\s*\[/.exec(onboardingPage);
    if (!m) return -1;
    // Start after the opening bracket of the ARRAY — the type annotation
    // `OnboardingStep[]` carries a bracket of its own a few characters earlier.
    let i = m.index + m[0].length, depth = 1, count = 0;
    while (depth > 0 && i < onboardingPage.length) {
      const c = onboardingPage[i];
      if (c === "[") depth++;
      else if (c === "]") depth--;
      else if (c === "{" && depth === 1) count++;
      i++;
    }
    return count;
  })();
  ok(stepCount === 3, `the client declares 3 onboarding steps (found ${stepCount})`);
  // One name, not a literal repeated at the row, the bound and the client:
  // "a magic 8 in three places is how 'Step 9 of 8' gets written".
  ok(/const ONBOARDING_TOTAL_STEPS = 3;/.test(routes),
    "…the server names the step count once, as 3");
  ok(/totalSteps:\s*(8|ONBOARDING_TOTAL_STEPS)/.test(routes),
    "…and the row it creates carries that same count");
  ok(/const totalSteps = existing\.totalSteps \|\| 8/.test(storage),
    "…and storage derives the completion threshold from the row rather than assuming");
}

// ── ONB-025: the last step is the last step ─────────────────────────────────
console.log("\n=== completing the final step does not advance past it ===");
{
  const at = storage.indexOf("async completeOnboardingStep(");
  const body = storage.slice(at, storage.indexOf("async resetOnboardingProgress(", at));
  ok(at > 0 && body.length > 0, "completeOnboardingStep exists");

  // currentStep was unconditionally max(stepNumber + 1, current), so finishing
  // step 8 of 8 wrote 9. The client looks the step up by id, finds nothing, and
  // renders "Step 9 of 8" with an empty body on a COMPLETED onboarding record.
  ok(/currentStep:\s*isCompleted[\s\S]{0,80}?\?\s*totalSteps/.test(body),
    "a completed record parks currentStep at totalSteps — 'Step 9 of 8' has no step to render");
  ok(/Math\.max\(stepNumber \+ 1, existing\.currentStep \|\| 1\)/.test(body),
    "…while an incomplete one still advances, so this is a cap and not a freeze");
  ok(/isCompleted,/.test(body) && /completedAt: new Date\(\)/.test(body),
    "…and completion is still recorded with its timestamp");
}

// ── ONB-024: Launch is a mutation, not a link ───────────────────────────────
console.log("\n=== Launch ExSIEM records the step it completes ===");
{
  // The final button called window.location.href = "/" directly. Step 8 was
  // therefore never posted: onboarding stayed at 7 of 8 forever, for every user
  // who finished it.
  const launch = onboardingPage.slice(
    onboardingPage.indexOf('data-testid="button-launch"') - 400,
    onboardingPage.indexOf('data-testid="button-launch"') + 200,
  );
  ok(/onClick=\{handleNext\}/.test(launch),
    "the launch button runs the completion mutation instead of navigating away from it");
  ok(!/onClick=\{\(\)\s*=>\s*window\.location\.href/.test(launch),
    "…and no longer navigates directly");
  ok(/disabled=\{isLoading\}/.test(launch),
    "…and cannot be pressed twice while the write is in flight");

  const onSuccess = onboardingPage.slice(
    onboardingPage.indexOf("onSuccess: (_, variables)"),
    onboardingPage.indexOf("onError:", onboardingPage.indexOf("onSuccess: (_, variables)")),
  );
  ok(/stepNumber (===|>=) ONBOARDING_STEPS\.length[\s\S]{0,400}?window\.location\.href = "\/"/.test(onSuccess),
    "the redirect happens in the success handler, so it cannot outrun the write");
}

// ── CORE-003: a queued narrative reaches a terminal state ───────────────────
console.log("\n=== a queued AI narrative ends somewhere an analyst can act on ===");
{
  const cardAt = offenseDetail.indexOf("function AIIncidentNarrativeCard");
  const card = offenseDetail.slice(cardAt, offenseDetail.indexOf("\nfunction ", cardAt + 1));

  // POST only enqueues. The card did one refetch after 3 seconds and then went
  // back to "No narrative yet" — the same empty state as never having asked. An
  // analyst with no working AI provider got no signal at all that anything had
  // been attempted, let alone that it had failed.
  ok(/narrativeStatus/.test(card) && /"idle"\s*\|\s*"queued"\s*\|\s*"timed_out"/.test(card),
    "the card tracks idle / queued / timed_out rather than inferring state from an absent note");
  ok(/refetchInterval:\s*narrativeStatus === "queued"/.test(card),
    "it polls while the job is expected to be running…");
  ok(/setNarrativeStatus\("timed_out"\), 60_000/.test(card),
    "…and stops with an explicit timeout instead of polling forever");
  ok(/staleTime:\s*(0|narrativeStatus === "queued" \? 0)/.test(card),
    "…with no client-side staleness to answer a poll from while it is queued");
  ok(!/setTimeout\([\s\S]{0,120}?invalidateQueries[\s\S]{0,80}?\}, 3000\)/.test(card),
    "the single 3-second refetch is gone — it decided the outcome before the worker could produce one");
  // The usual cause on a fresh install is that no model is reachable, and the
  // generator fails in a background job the analyst cannot see. Saying "it did
  // not come back" without saying where to look is only half a terminal state.
  ok(/no model is enabled|Configure a working AI model or API key/.test(card),
    "a timeout tells the analyst what usually causes it…");
  ok(/AI Model Management|\/ai-models/.test(card),
    "…and where to go and fix it");
  ok(/Retry AI Narrative/.test(card),
    "…and offers the retry by name");
  ok(/disabled=\{generateNarrative\.isPending\}/.test(card),
    "…without letting them queue a second job on top of the first");

  // The poll is only as good as the response not being cached (B56-CONFIG-001).
  const narrativeGet = routeBody(routes, 'app.get("/api/offenses/:id/narrative"');
  ok(/no-store/.test(narrativeGet),
    "GET narrative is no-store — a cacheable response would answer every poll from the browser and the note would never arrive");
}

// ── ING-006: a successful test is visible on the thing tested ───────────────
console.log("\n=== a contained source test updates the source it tested ===");
{
  const test = productionSiem.slice(
    productionSiem.indexOf('router.post("/log-sources/:id/test"'),
    productionSiem.indexOf('router.post("/log-sources/:id/test"') + 6000,
  );

  // The synthetic entry goes through the generic writer, which aggregates by
  // source TYPE and has no source id to attribute back. So the test genuinely
  // wrote a row, reported success, and left the card reading "configuring" with
  // zero events and no last-event time — the operator's only evidence that
  // ingestion works said it did not.
  ok(/if \(accepted > 0\)[\s\S]{0,400}?db\.update\(logIngestionSources\)/.test(test),
    "the exact source is updated when the writer accepted the event");
  ok(/lastEventAt: new Date\(\)/.test(test), "…its last-event time is set");
  ok(/eventsReceived: sql`COALESCE\(/.test(test),
    "…its counter increments from whatever is there, including NULL");
  ok(/status: source\.status === "paused" \? "paused" : "active"/.test(test),
    "…it becomes active unless the operator deliberately paused it, which the test must not undo");
  ok(/errorMessage: null/.test(test), "…and a prior error is cleared by a passing test");
  ok(/\.where\(whereClause\)/.test(test),
    "…scoped by the same tenant-checked predicate that loaded it, so a test cannot write across tenants");

  ok(/queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/siem\/log-sources'\] \}\)/.test(logSourcesPage),
    "and the page refetches the inventory after the test, so the change is on screen without a reload");
}

// ── ING-007: the inventory that refetch returns is current ─────────────────
console.log("\n=== the source inventory is never answered from a stale snapshot ===");
{
  const list = productionSiem.slice(
    productionSiem.indexOf('router.get("/log-sources"'),
    productionSiem.indexOf('router.get("/log-sources"') + 3000,
  );
  ok(/res\.set\("Cache-Control", "no-store"\)/.test(list),
    "GET /api/siem/log-sources is no-store — status and counters are operational state, and an invalidation cannot evict a browser-cached response");
  ok(!/max-age=30/.test(list),
    "…the 30-second window that swallowed the post-test refetch is gone");
}

// ── AI-008: a local Ollama model is tested as Ollama ────────────────────────
console.log("\n=== a local /api/chat endpoint is tested with Ollama's own protocol ===");
{
  const fnAt = routes.indexOf("async function testAiModel(");
  const fn = routes.slice(fnAt, routes.indexOf("\nasync function ", fnAt + 1));

  // The UI saves Local / Self-Hosted as modelType "local", so nothing in the
  // record said "ollama". Detection was by hostname, "local" matched none of
  // the cloud branches, and the OpenAI fallback appended its standard path to
  // an endpoint that already had one: POST http://host:port/api/chat/v1/chat/completions.
  // A perfectly healthy local runtime could never pass its own test.
  ok(/const isOllama =/.test(fn), "testAiModel classifies Ollama explicitly");
  // AI-008's requirement is that a local endpoint which NAMES Ollama's own
  // completion path is tested with Ollama's protocol. This originally also
  // matched on `modelType === 'ollama'`, and that signal later proved to be the
  // wrong one: both discovery paths store an Ollama model as `<base>/v1`, so a
  // modelType-"ollama" row was being tested at `/v1/api/chat` — a URL nothing
  // serves — and a working model failed its own connection test. Classification
  // is decided by the endpoint path alone now, which satisfies this finding
  // more strictly, not less. So pin the PROPERTY (the path decides) rather than
  // a copy of the predicate's spelling, which is what made this assertion fail
  // for a fix that improved on it.
  const isOllamaExpr = /const isOllama = ([^;]+);/.exec(fn)?.[1] ?? "";
  ok(/endpointPath|\/api(?:\\\/|\/)/.test(isOllamaExpr),
    `…by the endpoint's own path (${isOllamaExpr.trim().slice(0, 60)})`);
  ok(!/modelType/.test(isOllamaExpr),
    "…and NOT by the declared type alone, which mis-tested every auto-discovered /v1 row");
  ok(/:11434/.test(fn), "…by Ollama's default port");
  ok(/\\\/api\\\/chat\\\/\?\$/.test(fn) || /api\\\/chat/.test(fn),
    "…and by the /api/chat path the UI actually persists, which is what covers a custom port");

  const branch = fn.slice(fn.indexOf("if (isOllama)"), fn.indexOf("} else if (isAnthropic)"));
  ok(branch.length > 0 && fn.indexOf("if (isOllama)") < fn.indexOf("} else {"),
    "the Ollama branch is reached before the OpenAI-compatible fallback");
  ok(/stream: false/.test(branch) && /messages: \[\{ role: 'user'/.test(branch),
    "…and sends Ollama's native chat payload");
  // Comments stripped: this branch's own comment NAMES the bad URL it exists to
  // prevent (`/api/chat/v1/chat/completions`), and an assertion that a fix's
  // explanation makes fail is an assertion nobody can keep.
  const branchCode = branch.replace(/\/\/.*$/gm, "");
  ok(!/v1\/chat\/completions/.test(branchCode),
    "…never appending the OpenAI path to an endpoint that already names its own");
  // (Decided on the URL's PATH — `?x=/api/chat` in a query string no longer counts.)
  ok(/if \(!\/\\\/api\\\/chat\$\/i\.test\(ollamaPath\)\)/.test(branch),
    "an endpoint already ending in /api/chat is used as given, so the test reports the endpoint the operator typed");

  // The SSRF pre-flight runs on the endpoint as configured, and this branch only
  // ever rewrites the PATH — never the host — so the checked target and the
  // requested target stay the same host.
  ok(fn.indexOf("isPublicFetchUrlSafe") < fn.indexOf("const isOllama ="),
    "…and the SSRF checks still run before any provider branch rewrites the path");
  ok(/testedEndpoint: model\.endpoint/.test(fn),
    "the result reports the endpoint actually requested");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} b57-remediation: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
