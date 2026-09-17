/**
 * An empty completion is never a valid inference.
 *
 * v84 observed a bounded Ask AI request return HTTP 200 with a query field while
 * "the recorded inference event was not valid", and classified it as a local
 * provider/model-contract observation rather than a product defect. Reproduced
 * against a stub that returns a well-formed 200 with `content: ""`, the product
 * did something worse than v84 saw: the SEARCH layer behaved perfectly —
 * `queryOrigin: "heuristic"` and the "AI model unavailable — used keyword
 * search" banner — while `ai_inference_events` recorded
 *
 *     selected_model=<the broken model>  valid=TRUE  escalated=false
 *     strategy=single_shot  result_summary=NULL
 *
 * i.e. the audit trail credited a model that produced nothing with a clean,
 * non-escalated, VALID inference.
 *
 * The cause was a three-way AND in `aiModelProvider.chat()`: empty content was
 * only recorded invalid when self-heal was on AND an attempt remained. A plain
 * single-shot call — the common case — and the final self-heal attempt both fell
 * through to `valid: true`.
 *
 * This is the same defect V69-AI-002 fixed for the CONNECTION TEST (which
 * reports an empty completion as `degraded`, "no usable content") and that
 * `aiSmallFirstRouter` already avoids by escalating on invalid output. Only this
 * path disagreed — and it is the path that feeds the harness dashboard, the
 * analyst feedback loop, and the "which model produced this" audit answer.
 *
 * Section A executes the real predicate. Section B pins the two call sites that
 * must use it, so the test and production cannot drift back to two definitions
 * of "empty".
 *
 * Run: npx tsx tests/empty-completion-not-valid.test.ts
 */
import { readFileSync } from "fs";
import { readRouteSource } from "./_route-source";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

// A PLACEHOLDER, not a database. Section A executes the real predicate, which
// means importing server/aiModelProvider, which transitively imports server/db —
// and server/db throws at IMPORT time when DATABASE_URL is unset. This gate runs
// in the DB-free `typecheck-and-tests` lane, so it took that whole job down from
// the moment it was wired in (2.1209.0) until this line existed. Nothing here
// opens a connection: the predicate is pure, and the pool is never used. Same
// placeholder, same reason, as tests/verdict-fidelity.test.ts.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

const { isUsableCompletion } = await import("../server/aiModelProvider");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0;
const failures: string[] = [];
const ok = (cond: boolean, msg: string) => {
  if (cond) pass++;
  else failures.push(msg);
};

// ─────────────────────── A. the predicate, executed ────────────────────────
// Nothing a model can return that is not content may read as usable.
for (const empty of ["", " ", "   ", "\t", "\n", "\r\n", " \t\n ", null, undefined]) {
  ok(
    isUsableCompletion(empty as any) === false,
    `A: ${JSON.stringify(empty)} must NOT be usable content`,
  );
}
// Whitespace-only was the specific disagreement: `!content` accepted "   " as a
// valid inference while the connection test called the same thing degraded.
ok(isUsableCompletion("   ") === false, 'A: whitespace-only ("   ") is not a completion');

// Real content is still usable — the fix must not make every inference invalid.
for (const real of [
  'logs "Failed password" last 7d | head 200',
  "0",
  "no",
  " a ",
  "{}",
]) {
  ok(isUsableCompletion(real) === true, `A: ${JSON.stringify(real)} IS usable content`);
}
// Non-strings are not content either (a provider returning an object/array).
for (const bad of [0, 1, {}, [], true, false]) {
  ok(isUsableCompletion(bad as any) === false, `A: ${JSON.stringify(bad)} is not a completion`);
}

// ─────────── B. both paths use it, and neither hard-codes validity ──────────
const provider = readFileSync(join(ROOT, "server/aiModelProvider.ts"), "utf8");
// The route corpus: the model connection test lives in server/routes/aiModels.ts.
const routes = readRouteSource();

ok(
  /export function isUsableCompletion/.test(provider),
  "B: isUsableCompletion is exported so both paths can share one definition",
);
ok(
  /const emptyCompletion = !isUsableCompletion\(content\)/.test(provider),
  "B: the inference path derives emptiness from the shared predicate",
);
ok(
  /valid: !emptyCompletion/.test(provider),
  "B: the success-path record must report validity from the content, not a literal",
);
ok(
  /error: emptyCompletion \? ['"]empty_response['"] : null/.test(provider),
  "B: an empty completion is recorded with an empty_response error",
);

// The regression in one line: a `valid: true` literal on the success record is
// exactly what credited the broken model. It must not come back.
const successRecord = provider.slice(
  provider.indexOf("const emptyCompletion"),
  provider.indexOf("return { content, modelUsed"),
);
ok(successRecord.length > 0, "B: located the success-path record");
ok(
  !/valid: true/.test(successRecord),
  "B: the success-path record must not hard-code valid: true (that is the defect)",
);

// The connection test must agree with production on what "empty" means.
ok(
  /if \(!isUsableCompletion\(assistantText\)\)/.test(routes),
  "B: the model connection test uses the same predicate",
);
ok(
  !/const assistantText = extractAssistantText\(data\)\.trim\(\);\s*\n\s*if \(assistantText\.length === 0\)/.test(routes),
  "B: the connection test no longer carries its own private definition of empty",
);

// The escalate-and-continue behaviour is unchanged: it still requires self-heal
// with an attempt remaining. Only the truthfulness of the record changed.
ok(
  /if \(emptyCompletion && options\?\.selfHeal && i < maxAttempts - 1\)/.test(provider),
  "B: the escalate branch still requires selfHeal and a remaining attempt",
);

// ─────────────────────────────── report ────────────────────────────────────
console.log(`\nempty-completion-not-valid: ${pass} passed, ${failures.length} failed`);
if (failures.length) {
  console.log("\nFAILURES:");
  failures.forEach((f) => console.log("  ✗ " + f));
  process.exit(1);
}
console.log("An empty completion is never recorded as a valid inference.");
// Importing the provider opens the shared pg pool, which keeps the event loop
// alive even though this gate never queries. Exit explicitly rather than hang.
process.exit(0);
