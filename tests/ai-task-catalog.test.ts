/**
 * Every AI task has a starting prompt, and no prompt argues with the platform.
 *
 * WHAT THIS REPRODUCES — TWO DEFECTS IN ONE PAGE.
 *
 * 1. GAPS. `AI_TASK_TYPES` holds 20 task types. The AI Task Assignments page
 *    carried its own two maps: PROMPT_TEMPLATES had 14 keys and TASK_DETAILS
 *    had 15. So six tasks (report_generation, misp_correlation, triage,
 *    entity_profiling, parser_generation, dashboard_generation) answered the
 *    template picker with "No templates available for this task", and five had
 *    no explanation in the Details popup at all. Two hand-kept maps beside a
 *    canonical registry drift, and these had.
 *
 * 2. THE PROMPTS FOUGHT THE PLATFORM. An assignment's system prompt is a
 *    PREFIX: aiModelProvider.chat builds
 *    `${config.systemPrompt}\n\n${the caller's own system prompt}`, and the
 *    caller's is where the contract lives. The shipped `log_search` templates
 *    told the model to "summarize search results with key insights" — in front
 *    of a prompt demanding one line of ExQL and nothing else. exqlGenerator
 *    then strips fences, hunts for a line that looks like a query, fails
 *    validation and returns null, and the search drops to the heuristic
 *    translator. Picking that template made AI search worse, silently.
 *
 * THE CHECK THAT MATTERS MOST is section 3: the catalog's `routed` flag is
 * compared against the SERVER SOURCES, not trusted. Eight of the twenty task
 * types are assignable and health-testable but requested by no code path, and
 * an operator configuring one deserves to be told.
 *
 * DB-free. Run: npx tsx tests/ai-task-catalog.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** Every .ts under server/, so a dispatch site cannot hide in a submodule. */
function serverSources(): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(join(ROOT, dir)).sort()) {
      const rel = `${dir}/${name}`;
      if (statSync(join(ROOT, rel)).isDirectory()) { walk(rel); continue; }
      if (rel.endsWith(".ts")) out.push(rel);
    }
  };
  walk("server");
  return out;
}

async function main() {
  const { AI_TASK_TYPES } = await import("../shared/schema");
  const { AI_TASK_GUIDE, ROUTED_TASK_TYPES, UNROUTED_TASK_TYPES, templatesFor } =
    await import("../client/src/lib/aiTaskCatalog");

  console.log("\n=== 1. no task type is missing its guidance ===");
  {
    ok(AI_TASK_TYPES.length >= 20, `the shared registry was read  [${AI_TASK_TYPES.length} task types]`);

    const noTemplates = AI_TASK_TYPES.filter((t) => templatesFor(t).length === 0);
    ok(noTemplates.length === 0,
      `every task type has at least one prompt template${noTemplates.length ? `: ${noTemplates.join(", ")} have none` : ""}`);

    const incomplete = AI_TASK_TYPES.filter((t) => {
      const g = AI_TASK_GUIDE[t];
      return !g || !g.phase || !g.controls || !g.details || !g.unassigned;
    });
    ok(incomplete.length === 0,
      `…and a phase, a one-line summary, a Details body and an if-unassigned line${incomplete.length ? `: ${incomplete.join(", ")} incomplete` : ""}`);

    const orphans = Object.keys(AI_TASK_GUIDE).filter((k) => !(AI_TASK_TYPES as readonly string[]).includes(k));
    ok(orphans.length === 0, `no guide entry describes a task that does not exist${orphans.length ? `: ${orphans.join(", ")}` : ""}`);

    // The six that reported "No templates available for this task".
    for (const t of ["report_generation", "misp_correlation", "triage", "entity_profiling", "parser_generation", "dashboard_generation"] as const) {
      ok(templatesFor(t).length > 0, `${t} now has a template  [${templatesFor(t).map((x) => x.name).join(", ")}]`);
    }
  }

  console.log("\n=== 2. a prompt sets standards; it never invents an output format ===");
  {
    const all = AI_TASK_TYPES.flatMap((t) => templatesFor(t).map((x) => ({ task: t, ...x })));
    ok(all.length >= 25, `every template was collected  [${all.length} across ${AI_TASK_TYPES.length} tasks]`);

    const noDefer = all.filter((x) => !/Your instructions are a prefix/.test(x.prompt));
    ok(noDefer.length === 0,
      `every prompt hands the output format back to the platform${noDefer.length ? `: ${noDefer.map((x) => `${x.task}/${x.name}`).join(", ")} do not` : ""}`);

    // The shape the old ones ended on, which is the shape that gets discarded.
    const dictatesFormat = all.filter((x) =>
      /Output structured JSON|Return structured data|Output a structured|Output rules in|Convert to platform-native format/i.test(x.prompt));
    ok(dictatesFormat.length === 0,
      `no prompt dictates a format of its own${dictatesFormat.length ? `: ${dictatesFormat.map((x) => `${x.task}/${x.name}`).join(", ")}` : ""}`);

    const unnamed = all.filter((x) => !x.name.trim() || x.prompt.trim().length < 200);
    ok(unnamed.length === 0,
      `every template is named and substantive${unnamed.length ? `: ${unnamed.map((x) => `${x.task}/${x.name}`).join(", ")}` : ""}`);

    const dupes = AI_TASK_TYPES.filter((t) => {
      const names = templatesFor(t).map((x) => x.name);
      return new Set(names).size !== names.length;
    });
    ok(dupes.length === 0, `no task lists two templates under one name${dupes.length ? `: ${dupes.join(", ")}` : ""}`);
  }

  console.log("\n=== 3. `routed` is checked against the server, not trusted ===");
  {
    // Ground truth: a task type is routed when some server source names it in a
    // chat() call's taskType, or when the severity router returns it.
    const sources = serverSources();
    const corpus = sources
      .filter((p) => !/aiFeedbackService|aiTaskAcl|aiModelCatalog|routes\/productionSiem/.test(p))
      .map((p) => stripComments(read(p)))
      .join("\n");
    ok(sources.length > 100, `every server source was scanned  [${sources.length} files]`);

    const dispatched = new Set<string>();
    for (const m of corpus.matchAll(/taskType:\s*["']([a-z_]+)["']/g)) dispatched.add(m[1]);
    // A caller may name the task through a constant (soarAiSteps.ts:
    // `export const AI_TRIAGE_TASK_TYPE = "triage" as const`, then
    // `taskType: AI_TRIAGE_TASK_TYPE`): resolve SCREAMING_CASE identifiers to the
    // literal they hold, so a real dispatch is not read as "nothing calls it".
    const namedTask = new Map<string, string>();
    for (const m of corpus.matchAll(/\bconst\s+([A-Z][A-Z0-9_]*)\s*=\s*["']([a-z_]+)["']/g)) namedTask.set(m[1], m[2]);
    for (const m of corpus.matchAll(/taskType:\s*([A-Z][A-Z0-9_]*)\b/g)) { const t = namedTask.get(m[1]); if (t) dispatched.add(t); }
    // The severity router (getThreatAnalysisTask) picks a band by score — but
    // it is reached only when a caller sends taskType "threat_analysis" or a
    // threatScore in its chat()/getClientForTask() options, and no caller does
    // (2026-10-12 audit: every live caller names threat_analysis_high). The
    // router's returns used to be counted as dispatch sites, which is what let
    // three idle bands read as live. They count only when such a caller exists.
    const router = corpus.match(/getThreatAnalysisTask\([^)]*\):\s*AiTaskType\s*\{[\s\S]{0,400}?\n  \}/)?.[0] ?? "";
    const scoredCaller = /\{[^{}]*\btaskType:[^{}]*\bthreatScore:[^{}]*\}|\{[^{}]*\bthreatScore:[^{}]*\btaskType:[^{}]*\}/.test(corpus)
      || /taskType:\s*["']threat_analysis["']/.test(corpus);
    if (scoredCaller) for (const m of router.matchAll(/return '([a-z_]+)'/g)) dispatched.add(m[1]);
    ok(router.length > 0, "the severity router was found");
    ok(scoredCaller === dispatched.has("threat_analysis_critical"),
      scoredCaller ? "a caller passes a score, so the router's bands count as dispatched" : "no caller passes a score or the generic task, so the router's bands are NOT dispatched");

    const claimedRouted = new Set<string>(ROUTED_TASK_TYPES);
    const wrongTrue = [...claimedRouted].filter((t) => !dispatched.has(t));
    const wrongFalse = [...UNROUTED_TASK_TYPES].filter((t) => dispatched.has(t));
    ok(wrongTrue.length === 0,
      `no task is advertised as live when nothing calls it${wrongTrue.length ? `: ${wrongTrue.join(", ")}` : ""}`);
    ok(wrongFalse.length === 0,
      `…and none is marked dead while a code path requests it${wrongFalse.length ? `: ${wrongFalse.join(", ")}` : ""}`);
    ok(ROUTED_TASK_TYPES.length + UNROUTED_TASK_TYPES.length === AI_TASK_TYPES.length,
      `every task falls on one side or the other  [${ROUTED_TASK_TYPES.length} routed, ${UNROUTED_TASK_TYPES.length} not]`);
    ok(UNROUTED_TASK_TYPES.length > 0 && UNROUTED_TASK_TYPES.every((t) => /no code path requests this task type today/i.test(AI_TASK_GUIDE[t].details)),
      "…and every unrouted task SAYS so in its own Details body, rather than reading as working");
  }

  console.log("\n=== 4. the log_search prompts stopped fighting the ExQL generator ===");
  {
    const search = templatesFor("log_search");
    ok(search.length >= 1, `log_search has templates  [${search.map((x) => x.name).join(", ")}]`);
    const summarising = search.filter((x) => /summari[sz]e (search )?results|key insights|suggest.*time ranges and filters/i.test(x.prompt));
    ok(summarising.length === 0,
      `none of them tells the model to read or summarise results${summarising.length ? `: ${summarising.map((x) => x.name).join(", ")}` : ""}`);
    ok(search.every((x) => /\bquery and nothing else\b/i.test(x.prompt)),
      "…and each one says to emit the query and nothing else");

    // The consumer this has to agree with.
    const gen = stripComments(read("server/exqlGenerator.ts"));
    ok(/taskType: "log_search"/.test(gen), "server/exqlGenerator.ts is the task's consumer");
    ok(/validateExQL\(exql\)/.test(gen) && /return null/.test(gen),
      "…and it returns null on an invalid query, which is the silent fallback the old templates caused");

    const provider = stripComments(read("server/aiModelProvider.ts"));
    ok(/finalMessages\[0\] = \{ role: 'system', content: `\$\{config\.systemPrompt\}\\n\\n\$\{finalMessages\[0\]\.content\}` \}/.test(provider),
      "the assignment prompt really is PREPENDED to the caller's own — the premise this whole catalog rests on");
  }

  console.log("\n=== 5. the README's counts are the computed ones ===");
  {
    // README headline counts have drifted in this repo before, always in the
    // flattering direction. These three are recomputed here rather than trusted.
    const readme = read("README.md");
    const claim = readme.match(/every one of the (\d+) task types is assignable and health-testable, but (\d+) are driven by a code path today and (\d+) are configuration/);
    ok(claim !== null, "the README states the task counts in a form that can be checked");
    if (claim) {
      ok(Number(claim[1]) === AI_TASK_TYPES.length, `…the total matches  [README ${claim[1]}, actual ${AI_TASK_TYPES.length}]`);
      ok(Number(claim[2]) === ROUTED_TASK_TYPES.length, `…the routed count matches  [README ${claim[2]}, actual ${ROUTED_TASK_TYPES.length}]`);
      ok(Number(claim[3]) === UNROUTED_TASK_TYPES.length, `…and the unrouted count matches  [README ${claim[3]}, actual ${UNROUTED_TASK_TYPES.length}]`);
    }
    ok(/is a \*\*prefix\*\*/.test(readme),
      "…and the README states the rule the templates are written to: the prompt is a prefix");
  }

  console.log("\n=== 6. the page reads the catalog ===");
  {
    const page = stripComments(read("client/src/pages/ai-task-assignments.tsx"));
    ok(/import \{ AI_TASK_GUIDE, templatesFor \} from "@\/lib\/aiTaskCatalog";/.test(page),
      "the page imports the shared catalog");
    ok(!/const PROMPT_TEMPLATES/.test(page) && !/const TASK_DETAILS/.test(page),
      "…and no longer keeps its own two maps to drift apart");
    ok(!/No templates available for this task/.test(page),
      "the “No templates available for this task” line is gone, because it can no longer be true");
    ok(/data-testid="text-prompt-is-a-prefix"/.test(page),
      "…replaced by the thing an admin needs at that moment: the prompt is a prefix");
    ok(/data-testid="notice-task-not-routed"/.test(page) && /!activeDetail\.routed/.test(page),
      "the Details popup says when nothing requests the task");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} ai-task-catalog: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
