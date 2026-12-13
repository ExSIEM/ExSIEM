/**
 * Measure the AI-enhanced plain-English search against the same corpus the
 * built-in translator is held to (tests/fixtures/nl-corpus.ts): every phrasing
 * is sent through generateExQL() — the configured model, with the built-in
 * reading as its draft and its answer checked against the question
 * (server/nlFacts.ts) — and the query that would run is scored by reading it
 * back through the engine.
 *
 *   DATABASE_URL=… npx tsx tools/nl-ai-eval.ts --tenant <tenant-id>      # the tenant's model
 *   DATABASE_URL=… npx tsx tools/nl-ai-eval.ts                           # the platform-wide model
 *
 * Options: --round 1|2|3|4|5 (default all), --limit N, --json <file>, --verbose
 *
 * It makes one or two model calls per phrasing (224 phrasings: up to 448
 * calls), billed to whichever model answers. Nothing is written to the
 * learned-query store. Exit status is 0 whatever the score: this reports, it
 * does not gate — CI holds the model path with a scripted model
 * (tests/nl-ai-answers-are-checked-against-the-question.test.ts).
 */
import { writeFileSync } from "node:fs";
import { CASES, CASES_2, CASES_3, CASES_4, FOUND_BY_MODEL_CHECKS, scoreTranslation, type Want } from "../tests/fixtures/nl-corpus";

const arg = (name: string): string | undefined => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : undefined; };
const tenant = arg("tenant") ?? null;
const round = arg("round");
const limit = Number(arg("limit") ?? 0) || Infinity;
const jsonOut = arg("json");
const verbose = process.argv.includes("--verbose");

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL is required: the model is the one configured in ExSIEM's database."); process.exit(2); }

const ROUNDS: Array<[string, Array<[string, Want]>]> = [["1", CASES], ["2", CASES_2], ["3", CASES_3], ["4", CASES_4], ["5", FOUND_BY_MODEL_CHECKS]];

interface Row {
  round: string; question: string;
  outcome: "ai" | "ai-corrected" | "learned-cache" | "rejected" | "unavailable";
  modelQuery: string | null; builtIn: string; ran: string;
  modelRight: boolean | null; ranRight: boolean; builtInRight: boolean;
  problems: string[]; ms: number; modelUsed?: string;
}

async function main(): Promise<void> {
  const E = await import("../server/exqlEngine");
  const { generateExQL } = await import("../server/exqlGenerator");
  const { translateNaturalLanguageToExQL } = await import("../server/nlHeuristicTranslator");
  const rows: Row[] = [];
  const cases = ROUNDS.filter(([r]) => !round || r === round).flatMap(([r, cs]) => cs.map(([q, w]) => ({ r, q, w }))).slice(0, limit);
  console.log(`Evaluating ${cases.length} phrasings against ${tenant ? `tenant ${tenant}'s model` : "the platform-wide model"}…\n`);

  for (const { r, q, w } of cases) {
    const filters = { timeRange: "24h" };
    const builtIn = translateNaturalLanguageToExQL(q, filters);
    const diag: { fallbackReason?: string; problems?: string[] } = {};
    const t0 = Date.now();
    let g: Awaited<ReturnType<typeof generateExQL>> = null;
    try { g = await generateExQL(q, tenant, null, diag as never, filters); } catch (e) { diag.fallbackReason = "model-unavailable"; diag.problems = [String((e as Error)?.message ?? e)]; }
    const ms = Date.now() - t0;
    const ran = g?.exql ?? builtIn;
    const outcome: Row["outcome"] = g ? (g.origin === "learned-cache" ? "learned-cache" : g.corrected ? "ai-corrected" : "ai")
      : diag.fallbackReason === "model-rejected" ? "rejected" : "unavailable";
    const row: Row = {
      round: r, question: q, outcome, modelQuery: g?.exql ?? null, builtIn, ran,
      modelRight: g ? scoreTranslation(g.exql, w, E).length === 0 : null,
      ranRight: scoreTranslation(ran, w, E).length === 0,
      builtInRight: scoreTranslation(builtIn, w, E).length === 0,
      problems: diag.problems ?? [], ms, modelUsed: g?.modelUsed,
    };
    rows.push(row);
    const mark = row.ranRight ? "✓" : "✗";
    if (verbose || !row.ranRight || outcome === "rejected") {
      console.log(`${mark} [r${r}] ${outcome.padEnd(13)} "${q}"`);
      if (g) console.log(`      model:    ${g.exql}`);
      if (!g || !row.ranRight) console.log(`      built-in: ${builtIn}`);
      if (row.problems.length) console.log(`      why:      ${row.problems.join(" ")}`);
      if (!row.ranRight) console.log(`      wrong:    ${scoreTranslation(ran, w, E).slice(1).join(" | ")}`);
    }
  }

  const n = rows.length;
  const count = (f: (x: Row) => boolean): number => rows.filter(f).length;
  const answered = rows.filter((x) => x.modelQuery !== null);
  const pct = (a: number, b: number): string => (b ? `${((100 * a) / b).toFixed(1)}%` : "—");
  console.log(`
── Outcome of the model call ──
  used as answered          ${count((x) => x.outcome === "ai")}
  used after one correction ${count((x) => x.outcome === "ai-corrected")}
  replayed from the learned store ${count((x) => x.outcome === "learned-cache")}
  rejected → built-in ran   ${count((x) => x.outcome === "rejected")}
  no model answer → built-in ${count((x) => x.outcome === "unavailable")}

── Correct, read back through the engine ──
  the model's answers, where used     ${count((x) => x.modelRight === true)}/${answered.length} (${pct(count((x) => x.modelRight === true), answered.length)})
  what ran (model, or built-in after a rejection)  ${count((x) => x.ranRight)}/${n} (${pct(count((x) => x.ranRight), n)})
  the built-in translator alone       ${count((x) => x.builtInRight)}/${n} (${pct(count((x) => x.builtInRight), n)})
  model right where built-in was wrong  ${count((x) => x.modelRight === true && !x.builtInRight)}
  model wrong where built-in was right  ${count((x) => x.modelRight === false && x.builtInRight)}

  median latency ${[...rows].sort((a, b) => a.ms - b.ms)[Math.floor(n / 2)]?.ms ?? 0} ms per phrasing`);
  console.log("\nThe corpus is what the built-in translator was tuned on, so it is a floor for the model path, not a fair contest: the model earns its place on phrasings outside it.");
  if (jsonOut) { writeFileSync(jsonOut, JSON.stringify(rows, null, 2)); console.log(`\nPer-phrasing results: ${jsonOut}`); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
